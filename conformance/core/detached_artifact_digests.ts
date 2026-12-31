import { base64urlDecode, detachedArtifact, jsonDecode, MAXIMA, strUtf8, trying, type Bounds, type Result, type Tagged } from "../../src/index.js";
import { canonicalRequestBytes } from "../../src/digest.js";
import { certifyCorpus, corpusDir } from "../certification.js";
import { base64url, hash64, hashHex, jcs } from "../digest.js";
import { CoreAbort, type Core, type CorpusSource, type VerdictEntry } from "./types.js";
import { FloatLexeme, readVectorJson, tagged } from "./vector_values.js";

const corpus = "detached-artifact-digests";
const dir = corpusDir(corpus);
const b64 = (value: string) => base64urlDecode(strUtf8(value));
const hex = (v: Uint8Array) => Array.from(v, n => n.toString(16).padStart(2, "0")).join("");
const digestResult = (value: Result<Uint8Array>) => value.ok ? { verdict: "valid", digest: base64url(value.value) } : { verdict: "invalid" };
const load = <T>(source: CorpusSource, file: string): T => readVectorJson(source.read(`${dir}/${file}`)) as T;

interface Arrival {
  id: string;
  artifact_base64url: string;
  grant_compact: string;
  proof_compact: string;
  expected: {
    trusted_issuer: { key_id: string; public_key: string };
    issuer: string;
    audience: string;
    invocation_id: string;
    operation: string;
    cast_arguments: unknown;
    artifact_digest: string;
    artifact_format: string;
    evaluation_time: number;
    clock_skew: number;
    proof_max_age: number;
    nonce: string | null;
  };
  facts: Record<string, unknown>;
}

interface Recipe {
  kind: string;
  path: string[];
  value?: string | number[] | string[];
  hex_chunks?: string[];
  base64url?: string;
  unit?: string;
  count?: number;
}

interface RecoveryCase {
  id: string;
  surface: string;
  bounds: unknown;
  arrival_id: string;
  members: unknown;
  context: unknown;
  facts_overrides?: Record<string, unknown>;
  remove_fact?: string;
  runtime_argument?: { float_lexeme: string };
  programmatic_mutations?: Recipe[];
  raw_json_base64url?: string;
}

interface IngestionCase {
  id: string;
  raw_json_base64url?: string;
  input: { facts: unknown; record: unknown; bounds: unknown };
  runtime_recipes?: Recipe[];
  facts_provenance: { kind: string; arrival_id?: string; expected_overrides?: Partial<Arrival["expected"]> };
  retained_bytes_recipe?: { arrival_artifact_id?: string; base64url?: string; digest_spelling: string };
  expected: { material?: { preimage_hex_chunks: string[]; digest_hex: string; digest_raw: number[] } };
}

interface Index {
  arrival_count: number;
  case_count: number;
  relation_count: number;
  ingestion: { case_count: number; valid_count: number; invalid_count: number; verified_context_count: number;
    relations_file: string; relation_count: number; encoder_control_files: string[]; encoder_control_count: number };
}

interface Relation {
  left: string;
  right: string;
  relation: string;
}

const hashKeys = new Set(["issuer_key_fingerprint", "holder_thumbprint", "grant_hash", "request_hash", "artifact_digest"]);
const grantTimes: Record<string, string> = { issued_at: "grantIssuedAt", not_before: "grantNotBefore", expires_at: "grantExpiresAt" };

function camel(key: string): string {
  return Object.hasOwn(grantTimes, key) ? grantTimes[key]! : key.replace(/_([a-z])/g, (_, letter: string) => letter.toUpperCase());
}

function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value) && !(value instanceof Uint8Array)
    ? value as Record<string, unknown> : null;
}

function native(value: unknown): unknown {
  const input = record(value);
  if (input === null) return value;
  return Object.fromEntries(Object.entries(input).map(([key, item]) => {
    if (key === "cast_arguments") return [camel(key), tagged(item)];
    if (hashKeys.has(key) && typeof item === "string") return [camel(key), b64(item)];
    if (key === "retention") {
      const retention = record(item);
      if (retention === null) return [key, item];
      return [key, Object.fromEntries(Object.entries(retention).map(([name, field]) =>
        [name === "tag" ? "kind" : name, name === "digest" && typeof field === "string" ? b64(field) : field]))];
    }
    return [camel(key), item];
  }));
}

function limits(value: unknown): Bounds {
  const entries = record(value);
  return (entries === null ? value : { maximum: MAXIMA, overrides: new Map(Object.entries(entries)) }) as Bounds;
}

function chunkBytes(chunks: readonly string[]): Uint8Array {
  const value = chunks.join("");
  if (!/^(?:[0-9a-f]{2})*$/.test(value)) throw new CoreAbort(corpus, "invalid hexadecimal recipe bytes");
  return Uint8Array.from(value.match(/../g) ?? [], part => parseInt(part, 16));
}

function change(root: object, path: string[], value: unknown): void {
  let at = record(root);
  for (const key of path.slice(0, -1)) at = record(at?.[key]);
  if (!at || path.length === 0) throw new CoreAbort(corpus, "malformed recipe path");
  at[path[path.length - 1]!] = value;
}

function restore(input: object, recipes: readonly Recipe[]): void {
  for (const recipe of recipes) {
    let value: unknown;
    switch (recipe.kind) {
      case "integer_decimal": value = Number(recipe.value); break;
      case "float_lexeme": value = new FloatLexeme(Number(recipe.value)); break;
      case "string_code_points": value = String.fromCodePoint(...recipe.value as number[]); break;
      case "utf8_hex_chunks": value = chunkBytes(recipe.value as string[]); break;
      case "invalid_utf8_text": value = chunkBytes(recipe.hex_chunks!); break;
      case "text_repeat": value = recipe.unit!.repeat(recipe.count!); break;
      case "raw_bytes": value = b64(recipe.base64url!); break;
      default: throw new CoreAbort(corpus, `unknown mutation recipe ${recipe.kind}`);
    }
    change(input, recipe.path, value);
  }
}

function verifyArrival(row: Arrival, overrides: Partial<Arrival["expected"]> = {}): detachedArtifact.ArtifactFacts {
  const e = { ...row.expected, ...overrides };
  const expected: detachedArtifact.ExpectedArtifact = {
    trustedIssuer: { keyId: e.trusted_issuer.key_id, publicKey: b64(e.trusted_issuer.public_key) },
    issuer: e.issuer, audience: e.audience, invocationId: e.invocation_id, operation: e.operation,
    castArguments: tagged(e.cast_arguments), artifactDigest: b64(e.artifact_digest), artifactFormat: e.artifact_format,
    evaluationTime: e.evaluation_time, clockSkew: e.clock_skew, proofMaxAge: e.proof_max_age,
    nonce: e.nonce === null ? { kind: "not_required" } : { kind: "required", value: e.nonce },
  };
  const artifact = detachedArtifact.artifactDigest(b64(row.artifact_base64url));
  if (!artifact.ok || base64url(artifact.value) !== e.artifact_digest) throw new CoreAbort(corpus, `${row.id}: artifact digest differs`);
  const facts = detachedArtifact.checkEnvelope(strUtf8(row.grant_compact), strUtf8(row.proof_compact), expected);
  if (!facts.ok || view(facts.value) !== view(native(row.facts))) throw new CoreAbort(corpus, `${row.id}: arrival facts differ`);
  return facts.value;
}

function view(value: unknown): string {
  const entries = record(value);
  if (entries === null) return jcs(value);
  return jcs(Object.fromEntries(Object.entries(entries).map(([key, item]) => [key, item instanceof Uint8Array ? base64url(item) : item])));
}

function executeRecovery(row: RecoveryCase, base: detachedArtifact.ArtifactFacts) {
  restore(row, row.programmatic_mutations ?? []);
  const bounds = limits(row.bounds);
  const facts = { ...base, ...native(row.facts_overrides ?? {}) as object };
  if (row.remove_fact !== undefined) delete (facts as unknown as Record<string, unknown>)[camel(row.remove_fact)];
  const members = native(row.members) as detachedArtifact.RecoveryMembers;
  const context = native(row.context) as detachedArtifact.RecoveryContext;
  const runtime = row.runtime_argument;
  if (runtime !== undefined) {
    const number = runtime.float_lexeme === "nan" ? NaN : runtime.float_lexeme === "inf" ? Infinity : -Infinity;
    const argument: Tagged = { t: "float", v: number };
    Object.assign(members, { castArguments: argument });
    Object.assign(context, { castArguments: argument });
  }
  const byMembers = detachedArtifact.recoveryFingerprint(members, bounds);
  const byFacts = detachedArtifact.recoveryFingerprintForFacts(facts, context, bounds);
  return {
    members: byMembers.ok ? { ...digestResult(byMembers), request: hex(canonicalRequestBytes(members.operation, members.castArguments, bounds)) } : digestResult(byMembers),
    facts: byFacts.ok ? { ...digestResult(byFacts), request: hex(canonicalRequestBytes(facts.operation, context.castArguments, bounds)) } : digestResult(byFacts),
    ...(runtime === undefined ? {} : { boundary: "native" }),
  };
}

function checkRelations(source: CorpusSource, file: string, count: number,
  outcomes: Map<string, readonly (string | undefined)[]>, failures: string[]): void {
  const relations = load<Relation[]>(source, file);
  if (relations.length !== count) throw new CoreAbort(corpus, `${file}: relation count`);
  for (const row of relations) {
    const left = outcomes.get(row.left), right = outcomes.get(row.right);
    if (!left || !right || (row.relation !== "equal" && row.relation !== "different")) {
      throw new CoreAbort(corpus, `${file}: unknown relation or case`);
    }
    if (left.length !== right.length || !left.every((value, i) => value !== undefined && right[i] !== undefined &&
      (value === right[i]) === (row.relation === "equal"))) failures.push(`${row.left}/${row.right}: ${file} differs`);
  }
}

export const core: Core = {
  corpus, dir,
  run(source) {
    const certificate = certifyCorpus(source, dir);
    const index = load<Index>(source, "index.json");
    const arrivals = new Map<string, Arrival>();
    const verified = new Map<string, detachedArtifact.ArtifactFacts>();
    for (const file of ["arrivals-1.json", "arrivals-2.json"]) {
      for (const row of load<Arrival[]>(source, file)) {
        if (arrivals.has(row.id)) throw new CoreAbort(corpus, `duplicate arrival ${row.id}`);
        arrivals.set(row.id, row);
        verified.set(`${row.id}/{}`, verifyArrival(row));
      }
    }
    if (verified.size !== index.arrival_count) throw new CoreAbort(corpus, "arrival count differs");
    const recovery = new Map<string, readonly (string | undefined)[]>();
    const ingestion = new Map<string, readonly (string | undefined)[]>();
    const failures: string[] = [];
    let ingestionValid = 0, ingestionInvalid = 0, recoveryCount = 0;
    const inputs = new Map<string, RecoveryCase | IngestionCase>();
    for (const file of new Set(certificate.cases.map(entry => entry.file))) {
      for (const row of load<(RecoveryCase | IngestionCase)[]>(source, file)) inputs.set(row.id, row);
    }
    const verdicts = certificate.cases.map((entry): VerdictEntry => {
      const row = inputs.get(entry.id);
      if (!row) throw new CoreAbort(corpus, `${entry.id}: missing inputs`);
      const isRecovery = entry.file.startsWith("recovery-cases-");
      if (isRecovery) recoveryCount++;
      let outcome: unknown;
      if (row.raw_json_base64url !== undefined) {
        const parsed = trying(() => jsonDecode(b64(row.raw_json_base64url!)));
        outcome = { verdict: parsed.ok ? "valid" : "invalid", boundary: "json" };
        if (!isRecovery) ingestionInvalid++;
      } else if (isRecovery) {
        const run = row as RecoveryCase;
        const base = verified.get(`${run.arrival_id}/{}`);
        if (!base) throw new CoreAbort(corpus, `${entry.id}: missing recovery arrival`);
        const result = executeRecovery(run, base);
        const digest = (value: typeof result.members) => "digest" in value ? value.digest : undefined;
        recovery.set(entry.id, [digest(result.members), digest(result.facts)]);
        outcome = result;
      } else {
        const run = row as IngestionCase;
        restore(run.input, run.runtime_recipes ?? []);
        const facts = native(run.input.facts) as detachedArtifact.ArtifactFacts;
        const hostRecord = native(run.input.record) as detachedArtifact.IngestionRecord;
        const provenance = run.facts_provenance;
        if (provenance.kind === "verified_arrival") {
          const arrival = arrivals.get(provenance.arrival_id ?? "");
          if (!arrival) throw new CoreAbort(corpus, `${entry.id}: missing ingestion arrival`);
          const overrides = provenance.expected_overrides ?? {};
          const key = `${arrival.id}/${jcs(overrides)}`;
          const value = verified.get(key) ?? verifyArrival(arrival, overrides);
          if (view(value) !== view(facts)) failures.push(`${entry.id}: verified ingestion facts differ`);
          verified.set(key, value);
        } else if (provenance.kind !== "constructed_value_contract") throw new CoreAbort(corpus, `${entry.id}: unknown facts provenance`);
        const recipe = run.retained_bytes_recipe;
        if (recipe !== undefined) {
          const sample = recipe.base64url ?? arrivals.get(recipe.arrival_artifact_id ?? "")?.artifact_base64url;
          if (sample === undefined || hostRecord.retention.kind !== "bytes_digest") throw new CoreAbort(corpus, `${entry.id}: retention recipe requires bytes`);
          const bytes = b64(sample);
          let value: string | undefined;
          if (recipe.digest_spelling === "plain_sha256_demonstration") value = hash64(bytes);
          else if (recipe.digest_spelling === "profile_artifact") {
            const digest = detachedArtifact.artifactDigest(bytes);
            if (digest.ok) value = base64url(digest.value);
          }
          if (value !== base64url(hostRecord.retention.digest)) failures.push(`${entry.id}: retention recipe digest differs`);
        }
        const result = detachedArtifact.ingestionReferenceDigest(facts, hostRecord, limits(run.input.bounds));
        outcome = digestResult(result);
        if (result.ok) {
          ingestionValid++;
          const material = run.expected.material;
          if (material === undefined || hash64(chunkBytes(material.preimage_hex_chunks)) !== base64url(result.value) ||
            material.digest_hex !== hex(result.value) || base64url(Uint8Array.from(material.digest_raw)) !== base64url(result.value)) {
            failures.push(`${entry.id}: ingestion preimage digest differs`);
          }
          ingestion.set(entry.id, [base64url(result.value)]);
        } else ingestionInvalid++;
      }
      if (jcs(outcome) !== jcs(entry.value)) failures.push(`${entry.id}: artifact digest outcome differs`);
      return [entry.id, outcome];
    });
    const ing = index.ingestion;
    if (recoveryCount !== index.case_count || ingestionValid !== ing.valid_count || ingestionInvalid !== ing.invalid_count ||
      verified.size !== ing.verified_context_count) failures.push("artifact digest inventory differs");
    checkRelations(source, "relations.json", index.relation_count, recovery, failures);
    checkRelations(source, ing.relations_file, ing.relation_count, ingestion, failures);
    let controls = 0;
    for (const file of ing.encoder_control_files) {
      for (const row of load<{ case_id: string; mutated_preimage_hex_chunks: string[]; mutated_digest_hex: string }[]>(source, file)) {
        controls++;
        const original = ingestion.get(row.case_id)?.[0];
        const mutated = chunkBytes(row.mutated_preimage_hex_chunks);
        if (original === undefined || hash64(mutated) === original || hashHex(mutated) !== row.mutated_digest_hex) {
          failures.push(`${row.case_id}: omission control differs`);
        }
      }
    }
    if (controls !== ing.encoder_control_count) failures.push("omission control count differs");
    return {
      corpus, summary: [`${corpus}: ${verdicts.length} digest cases, ${verified.size} verified contexts, ${controls} omission controls`],
      failures, verdicts,
    };
  },
};
