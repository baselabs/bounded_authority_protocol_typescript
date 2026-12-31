import { base64urlDecode, boundsNew, sessionBounds, strUtf8, utf8Str, v2, type Bounds, type HistoricalPublicKey,
  type Result, type SigningInput } from "../../src/index.js";
import { certifyCorpus, corpusDir } from "../certification.js";
import { base64url, hash64, jcs } from "../digest.js";
import type { Core, VerdictEntry } from "./types.js";
import { readVectorJson } from "./vector_values.js";

const corpus = "session-bounds";
const dir = corpusDir(corpus);
const raw = (value: string) => base64urlDecode(strUtf8(value));
const verdict = (value: boolean) => value ? "valid" : "invalid";
interface Policy {
  file_system_roots: sessionBounds.SandboxBounds["fileSystemRoots"];
  command_patterns: sessionBounds.SandboxBounds["commandPatterns"];
  network_destinations: sessionBounds.SandboxBounds["networkDestinations"];
  publication?: sessionBounds.SandboxBounds["publication"];
}
interface Key { key_id: string; public_key: string; valid_from: number; valid_before: number | null }
interface Context { working_directory: string; roots: sessionBounds.SessionContext["roots"]; tool_servers: sessionBounds.SessionContext["toolServers"] }
interface Intent extends Context { bounds_digest: string | null; statement_digest: string | null }
interface StatementContext {
  trusted_issuer: Key; issuer: string; audience: string; nonce: string; decision_id: string; build_identity: string;
  clock_skew: number; evaluation_time: number; seen_nonces: string[]; bounds: Readonly<Record<string, number>>;
}
interface BoundContext {
  trusted_issuer: Key; trusted_host: Key; issuer: string; audience: string; target_uri: string; invocation_id: string;
  proof_max_age: number; intent: Intent; session_id: string; session_context: Context; bounds_statement: string; statement_context: StatementContext;
}
interface Row {
  id: string; family: string; kind: "statement" | "acknowledgment" | "session" | "canonical" | "containment";
  context: Context | StatementContext | BoundContext; bounds: Readonly<Record<string, number>>; compact: string; grant_compact: string;
  policy: Policy; recipe?: { count: number }; producer?: boolean;
}

function policy(value: Policy): sessionBounds.SandboxBounds {
  return { fileSystemRoots: value.file_system_roots, commandPatterns: value.command_patterns,
    networkDestinations: value.network_destinations, publication: value.publication ?? null };
}
function context(value: Context, bounds?: Bounds): sessionBounds.SessionContext {
  return { workingDirectory: value.working_directory, roots: value.roots, toolServers: value.tool_servers,
    ...(bounds === undefined ? {} : { bounds }) };
}
function intent(value: Intent): sessionBounds.SessionIntent {
  return { ...context(value), boundsDigest: value.bounds_digest === null ? new Uint8Array() : raw(value.bounds_digest),
    statementDigest: value.statement_digest === null ? new Uint8Array() : raw(value.statement_digest) };
}
function historical(key: Key): HistoricalPublicKey {
  return { keyId: key.key_id, publicKey: raw(key.public_key), validFrom: key.valid_from, validBefore: key.valid_before };
}
function statement(input: StatementContext): sessionBounds.ExpectedBoundsStatement {
  return { trustedIssuer: historical(input.trusted_issuer), issuer: input.issuer, audience: input.audience, nonce: input.nonce,
    decisionId: input.decision_id, buildIdentity: input.build_identity, clockSkew: input.clock_skew, evaluationTime: input.evaluation_time,
    seenNonces: input.seen_nonces, bounds: boundsNew(input.bounds) };
}

function execute(row: Row, holder: Uint8Array, failures: string[]): unknown {
  if (row.kind === "canonical" || row.kind === "containment") {
    const sandbox = row.recipe === undefined ? policy(row.policy) : { fileSystemRoots: Array.from({ length: row.recipe.count },
      (_, index) => ({ path: `/root/${index}`, mode: "read" as const })), commandPatterns: [], networkDestinations: [], publication: null };
    const b = boundsNew(row.bounds);
    if (row.kind === "containment") return { verdict: verdict(sessionBounds.withinBounds(sandbox, context(row.context as Context, b))) };
    const bytes = sessionBounds.canonicalBounds(sandbox, b), digest = sessionBounds.boundsDigest(sandbox, b);
    if (bytes.ok !== digest.ok) failures.push(`${row.id}: canonical policy and digest disagree`);
    return bytes.ok && digest.ok ? { verdict: "valid", canonical: base64url(bytes.value), digest: base64url(digest.value) } : { verdict: "invalid" };
  }
  const compact = strUtf8(row.compact);
  const ctx = row.context as BoundContext;
  const expected = statement(row.kind === "statement" ? row.context as StatementContext : ctx.statement_context);
  const b = expected.bounds;
  const statementCompact = row.kind === "statement" ? compact : strUtf8(ctx.bounds_statement);
  const grant = row.kind === "session" ? strUtf8(row.grant_compact) : new Uint8Array();
  let outcome: unknown;
  let assembled: Result<Uint8Array> | undefined;
  let produced: Result<SigningInput> | undefined;
  const segments = row.compact.split(".");
  if (row.kind === "statement") {
    const decoded = sessionBounds.decodeBoundsStatement(compact, b);
    const result = sessionBounds.checkBoundsStatement(compact, expected);
    if (result.ok && (result.value.trust !== "not_evaluated" || base64url(result.value.statementDigest) !== hash64(compact))) failures.push(`${row.id}: statement facts`);
    if (row.producer && decoded.ok) {
      const { boundsDigest: _digest, version: _version, verification: _verification, ...input } = decoded.value;
      produced = sessionBounds.boundsStatementSigningInput(input, b);
      if (produced.ok) assembled = sessionBounds.assembleBoundsStatement(produced.value, raw(segments[2]!), b);
    }
    outcome = { decode: verdict(decoded.ok), verify: verdict(result.ok) };
  } else if (row.kind === "acknowledgment") {
    const decoded = sessionBounds.decodeEnforcementAcknowledgment(compact, b);
    const result = sessionBounds.checkEnforcementAcknowledgment(compact, { trustedHost: historical(ctx.trusted_host), invocationId: ctx.invocation_id,
      sessionId: ctx.session_id, boundsStatement: statementCompact, statementContext: expected, sessionContext: context(ctx.session_context, b) });
    if (result.ok && (result.value.trust !== "not_evaluated" || base64url(result.value.statementDigest) !== hash64(statementCompact))) failures.push(`${row.id}: acknowledgment facts`);
    if (row.producer && decoded.ok) {
      const { version: _version, verification: _verification, ...input } = decoded.value;
      produced = sessionBounds.enforcementAcknowledgmentSigningInput(input, b);
      if (produced.ok) assembled = sessionBounds.assembleEnforcementAcknowledgment(produced.value, raw(segments[2]!), b);
    }
    outcome = { decode: verdict(decoded.ok), verify: verdict(result.ok) };
  } else {
    const session = intent(ctx.intent);
    const result = sessionBounds.checkSessionProof({ grant, proof: compact }, {
      trustedIssuer: { keyId: ctx.trusted_issuer.key_id, publicKey: raw(ctx.trusted_issuer.public_key) }, issuer: ctx.issuer, audience: ctx.audience,
      targetUri: ctx.target_uri, invocationId: ctx.invocation_id, proofMaxAge: ctx.proof_max_age, intent: session,
      boundsStatement: statementCompact, statementContext: expected,
    });
    if (result.ok && result.value.authorization !== "not_evaluated") failures.push(`${row.id}: session facts`);
    if (row.producer) {
      const claims = JSON.parse(utf8Str(raw(segments[1]!))) as { jti: string; ba_inv: string; iat: number; nonce: string; htu: string };
      produced = sessionBounds.sessionProofSigningInput({ holderPublicKey: holder, grantCompact: grant, proofId: claims.jti, invocationId: claims.ba_inv,
        issuedAt: claims.iat, nonce: claims.nonce, targetUri: claims.htu, intent: session }, b);
      if (produced.ok) assembled = v2.assembleCompact(produced.value, raw(segments[2]!), b);
    }
    outcome = { verify: verdict(result.ok) };
  }
  if (row.producer && (!produced?.ok || !assembled?.ok || utf8Str(assembled.value) !== row.compact ||
    utf8Str(produced.value.protectedSegment) !== segments[0] || utf8Str(produced.value.payloadSegment) !== segments[1])) {
    failures.push(`${row.id}: exact producer bytes`);
  }
  return outcome;
}

export const core: Core = {
  corpus, dir,
  run(source) {
    const certificate = certifyCorpus(source, dir);
    const profile = JSON.parse(utf8Str(source.read(`${dir}/profile.json`))) as { holder_public_key: string };
    const index = JSON.parse(utf8Str(source.read(`${dir}/index.json`))) as { family_counts: Record<string, number> };
    const holder = raw(profile.holder_public_key);
    const fileRows = new Map<string, ReadonlyMap<string, Row>>();
    const families = new Map<string, number>();
    const failures: string[] = [];
    let producers = 0;
    const verdicts = certificate.cases.map((entry): VerdictEntry => {
      if (!fileRows.has(entry.file)) {
        const rows = readVectorJson(source.read(`${dir}/${entry.file}`)) as Row[];
        fileRows.set(entry.file, new Map(rows.map(row => [row.id, row])));
      }
      const row = fileRows.get(entry.file)!.get(entry.id)!;
      const actual = execute(row, holder, failures);
      if (jcs(actual) !== jcs(entry.value)) failures.push(`${entry.id}: session outcome`);
      families.set(row.family, (families.get(row.family) ?? 0) + 1);
      if (row.producer) producers++;
      return [entry.id, actual];
    });
    if (verdicts.length !== 287 || producers !== 20 || jcs(Object.fromEntries(families)) !== jcs(index.family_counts)) failures.push("session case, family or producer count");
    return { corpus, summary: [`${corpus}: ${verdicts.length} cases and ${producers} producer comparisons`], failures, verdicts };
  },
};
