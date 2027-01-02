// Runtime-neutral snapshot integrity and execution contract, used by every conformance core.
import catalogue from "./catalogue.json" with { type: "json" };
import { CoreAbort, type CorpusSource, type VerdictEntry } from "./core/types.js";
import { hash64, hashHex, jcs, verdictDigest } from "./digest.js";

export const SNAPSHOT = "priv/conformance";
const paths = Object.values(catalogue).sort();
const manifestPaths: readonly string[] = [
  catalogue.v1, catalogue.v2, catalogue.v3, catalogue["local-loopback-http"],
  catalogue["role-attestation"], catalogue["role-attestation-es256"], catalogue["content-assertion"], catalogue["strict-ed25519"],
  catalogue["string-or-uri"], catalogue["producer-canonicality"], catalogue["selector-float-zero"], catalogue["selector-nesting"],
  catalogue["content-assertion-es256"], catalogue["action-approval"], catalogue["holder-custody-attestation"],
  catalogue["authenticated-operations"], catalogue["detached-artifact"], catalogue["permission-answer"],
  catalogue["session-bounds"],
].sort();
const candidatePins: Readonly<Record<string, string>> = {
  [catalogue["role-attestation-es256"]]: "uVizYhSWaIachDHK3eEcuNZKM4W_MWvfsAs0w4yZyys",
  [catalogue["authenticated-operations"]]: "fZx10h2AQHKOThzL40bG6Umd3ch0fh0ubNWGhq-YM98",
  [catalogue["content-assertion-es256"]]: "K7Qbj7yfvcAmf3KXbVYoC-BUFCDkwUJBymIvHdBx0Ms",
  [catalogue["action-approval"]]: "U4S4aA-2dXNgaWxoicXWs7cG6HKO3Mrm3QxcRoqBmmQ",
  [catalogue["holder-custody-attestation"]]: "b59Jd5LcqLr3eEuj52ugUHcx54WZhuidhl9fiaBLz6o",
};
const frozenPins: Readonly<Record<string, string>> = {
  ...candidatePins,
  [catalogue["selector-nesting"]]: "NuupWgTpjYjs0kOpSdWECyjJxkz3Dr9Znj3EsVr-vhc",
};
const stop = (message: string): never => { throw new CoreAbort("corpus certification", message); };
const json = (source: CorpusSource, path: string): Record<string, unknown> => JSON.parse(new TextDecoder("utf-8", {fatal: true}).decode(source.read(path))) as Record<string, unknown>;
const safe = (path: string) => path.length > 0 && !path.includes("\\") && path.split("/").every(p => p !== "" && p !== "." && p !== "..");
export const corpusDir = (name: keyof typeof catalogue): string => `${SNAPSHOT}/${catalogue[name]}`;
export interface CertifiedCase { id: string; file: string; value: unknown; data: Record<string, unknown> }
export interface Certification { cases: CertifiedCase[]; indexSha: string; path: string }

export function sourcePins(source: CorpusSource): Record<string, string> {
  const pin = json(source, "SOURCE"), candidate = Object.hasOwn(pin, "candidate");
  const keys = ["format", "package", "version", "checksum", "tree_sha256", "indexes", ...(candidate ? ["candidate"] : [])].sort();
  if (jcs(Object.keys(pin).sort()) !== jcs(keys) || pin.format !== "bap-corpus-source/1" || pin.package !== "bounded_authority_protocol") stop("SOURCE: closed format or package mismatch");
  if (candidate ? typeof pin.candidate !== "string" || !/^[a-f0-9]{40}$/.test(pin.candidate) || pin.version !== null || pin.checksum !== null
    : typeof pin.version !== "string" || !/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(pin.version) || typeof pin.checksum !== "string" || !/^[a-f0-9]{64}$/.test(pin.checksum)) stop("SOURCE: invalid release or candidate");
  const indexes = pin.indexes as Record<string, string>;
  if (!indexes || jcs(Object.keys(indexes).sort()) !== jcs(paths) || Object.values(indexes).some(v => typeof v !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(v))) stop("SOURCE: exactly the catalogued index pins required");
  if (typeof pin.tree_sha256 !== "string" || !/^[a-f0-9]{64}$/.test(pin.tree_sha256)) stop("SOURCE: invalid tree_sha256");
  return indexes;
}

// Invalid invocations expose only the seven admission accessors. Full facts are checked on
// covered and outside results. The corpus is pinned by its index, without a Hex verdict entry.
const admittedClaimFields = ["holder_thumbprint", "invocation_id", "operation", "grant_id", "issuer", "matched_audience"];
function holderOutcome(value: unknown): unknown {
  const expected = value as Record<string, unknown>;
  if (expected.holder !== "valid" || expected.classified !== "invalid") return expected;
  const facts = expected.facts as Record<string, unknown>;
  return { ...expected, facts: Object.fromEntries(admittedClaimFields.map(name => [name, facts[name]])) };
}

function recoverySurface(expected: Record<string, unknown>, name: string): unknown {
  const surface = expected[name];
  const outcome = typeof surface === "string" ? expected : surface as Record<string, unknown>;
  const verdict = typeof surface === "string" ? surface : outcome.verdict;
  const material = (typeof surface === "string" ? expected : outcome.material) as Record<string, unknown>;
  return verdict === "valid" ? { verdict, digest: material.fingerprint_base64url, request: material.request_jcs_hex } : { verdict };
}

function artifactDigestOutcome(file: string, entry: Record<string, unknown>): unknown {
  const expected = entry.expected as Record<string, unknown>;
  if (entry.surface === "json_boundary_before_recovery" || entry.surface === "json_boundary_before_ingestion") {
    return { verdict: expected.verdict, boundary: "json" };
  }
  if (file.startsWith("recovery-cases-")) {
    return { members: recoverySurface(expected, "members"), facts: recoverySurface(expected, "facts"),
      ...(entry.runtime_argument === undefined ? {} : { boundary: "native" }) };
  }
  const material = expected.material as { digest_base64url: string } | undefined;
  return material === undefined ? { verdict: expected.verdict } : { verdict: expected.verdict, digest: material.digest_base64url };
}

function queryOutcome(value: unknown): unknown {
  const expected = value as Record<string, unknown>;
  if (expected.verdict !== "valid") return { verdict: expected.verdict };
  const artifact = expected.artifact as Record<string, unknown>;
  const configured = expected.configured_request as Record<string, unknown>;
  return {
    verdict: "valid", projection: (expected.projection_jcs_hex_chunks as string[]).join(""),
    artifact: artifact.verdict === "valid" ? {
      verdict: "valid", bytes: (expected.artifact_base64url_chunks as string[]).join(""), digest: expected.artifact_digest_base64url,
    } : { verdict: "invalid" },
    request: configured.verdict === "valid" ? {
      verdict: "valid", digest: configured.digest_base64url, preimage: (configured.preimage_hex_chunks as string[]).join(""),
    } : { verdict: "invalid" },
  };
}

// Only profile-declared outcome members are selected. Inputs and modifiers never enter a digest.
export function expectedOutcome(path: string, file: string, c: Record<string, unknown>): unknown {
  if (path === catalogue["session-bounds"] && (c.kind === "canonical" || c.kind === "containment")) {
    return c.kind === "canonical" && c.expected === "valid" ? { verdict: "valid", canonical: c.canonical, digest: c.digest } : { verdict: c.expected };
  }
  if (path === catalogue["offline-chain"]) {
    const expected = c.expected as { verdict: string; offline_count: number };
    return expected.verdict === "valid" ? expected : { verdict: expected.verdict };
  }
  if (path === catalogue["cross-surface"]) {
    if (typeof c.request_digest !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(c.request_digest)) stop(`${c.id}: cross-surface request digest`);
    return c.request_digest;
  }
  if (path === catalogue["query-projection"]) return queryOutcome(c.expected);
  if (path === catalogue["permission-answer"] && file === "digest-cases.json") {
    const members = ["digest", "canonical_request", "preimage"];
    if (members.some(name => typeof c[name] !== "string")) stop(`${c.id}: invalid permission digest outcome`);
    return Object.fromEntries(members.map(name => [name, c[name]]));
  }
  if (path === catalogue["detached-artifact-digests"]) return artifactDigestOutcome(file, c);
  if (Object.hasOwn(c, "expected")) {
    const value = path === catalogue["holder-admission"] ? holderOutcome(c.expected) : c.expected;
    jcs(value); return value;
  }
  let members: string[];
  if (path === catalogue["delegated-grant"] || path === catalogue["budget-assertion"]) {
    members = path === catalogue["budget-assertion"] ? ["decode", "verify"] : file === "decode.json" ? ["decode"] : ["verify"];
    if (members.some(key => typeof c[key] !== "boolean")) stop(`${c.id}: invalid delegation or budget outcome`);
  } else if (path === catalogue["offline-grant"] || path === catalogue["consumption-record"]) {
    members = ["decode", path === catalogue["offline-grant"] ? "verify" : "check"];
    if (members.some(name => typeof c[name] !== "boolean")) stop(`${c.id}: invalid grant or record outcomes`);
  } else if (path === catalogue["local-loopback-http"] && file === "profile.json") {
    members = c.valid === true ? ["valid", "normalized"] : ["valid"];
    if (typeof c.valid !== "boolean" || (c.valid === false && Object.hasOwn(c, "normalized"))) stop(`${c.id}: invalid URI outcome schema`);
  } else if ((path === catalogue["local-loopback-http"] && file === "proof-cases.json") || (path === catalogue["strict-ed25519"] && c.surface === "local_loopback_http")) {
    members = ["decode_local", "decode_standard", "envelope_local"];
    if (members.some(k => typeof c[k] !== "boolean")) stop(`${c.id}: invalid loopback outcome schema`);
  } else if ((path === catalogue["role-attestation"] && file === "attestation-cases.json") || ((path === catalogue["strict-ed25519"] || path === catalogue["string-or-uri"]) && c.surface === "role_attestation")) {
    members = ["decode", "verify"];
    if (members.some(k => typeof c[k] !== "boolean")) stop(`${c.id}: invalid attestation outcome schema`);
  } else return stop(`${c.id}: no expected or declared outcome schema`);
  const result = Object.fromEntries(members.map(k => [k, c[k]]));
  jcs(result); return result;
}

export function snapshotDigest(source: CorpusSource): string {
  const files = source.list(SNAPSHOT).sort();
  if (files.some(p => !safe(p)) || new Set(files).size !== files.length) stop("snapshot: unsafe or duplicate path");
  return hashHex(new TextEncoder().encode(jcs(files.map(path => [path, hashHex(source.read(`${SNAPSHOT}/${path}`))]))));
}
export function assertSnapshot(source: CorpusSource): void {
  sourcePins(source);
  if (snapshotDigest(source) !== json(source, "SOURCE").tree_sha256) stop("snapshot tree SHA-256 differs from SOURCE");
}

export function certifyCorpus(source: CorpusSource, dir: string): Certification {
  try {
    const path = dir.slice(SNAPSHOT.length + 1), pins = sourcePins(source);
    if (!paths.includes(path)) stop(`unknown corpus ${path}`);
    const indexSha = hash64(source.read(`${dir}/index.json`));
    if (pins[path] !== indexSha) stop(`${path}/index.json: SOURCE pin mismatch`);
    const index = json(source, `${dir}/index.json`);
    const candidate = Object.hasOwn(candidatePins, path);
    if (Object.hasOwn(frozenPins, path) && indexSha !== frozenPins[path]) stop(`${path}/index.json: frozen profile pin mismatch`);
    const files = index.files as {path: string; cases?: number; bytes?: number; sha256?: string; sha256_base64url?: string}[];
    if (!Array.isArray(files) || files.length === 0) stop(`${path}: no indexed files`);
    const declared = ["index.json", ...files.map(f => f.path)];
    if (declared.some(p => typeof p !== "string" || !safe(p)) || new Set(declared).size !== declared.length) stop(`${path}: duplicate or unsafe indexed path`);
    if (jcs(source.list(dir).sort()) !== jcs([...declared].sort())) stop(`${path}: actual file set differs from index (extra or missing file)`);
    const cases: CertifiedCase[] = [], ids = new Set<string>(), byFile = new Map<string, number>();
    for (const f of files) {
      const bytes = source.read(`${dir}/${f.path}`), major = Object.hasOwn(f, "sha256_base64url");
      if ((major ? hash64(bytes) : hashHex(bytes)) !== (major ? f.sha256_base64url : f.sha256)) stop(`${path}/${f.path}: recorded digest mismatch`);
      if (f.bytes !== undefined && f.bytes !== bytes.length) stop(`${path}/${f.path}: recorded byte count mismatch`);
      let records: Record<string, unknown>[] = [];
      const isArtifactCase = f.path.startsWith("recovery-cases-") || f.path.startsWith("ingestion-cases-");
      const isQueryRelation = path === catalogue["query-projection"] && f.path === "relations.json";
      if (f.path.endsWith(".json") && !isQueryRelation && (path !== catalogue["detached-artifact-digests"] || isArtifactCase)) {
        const text = new TextDecoder("utf-8", {fatal: true}).decode(bytes);
        // The typed corpus distinguishes numbers written with float lexemes from integer inputs.
        const doc: unknown = candidate ? JSON.parse(text, (_key, value: unknown, context?: {source?: string}) => {
          if (typeof value !== "number") return value;
          if (context?.source === undefined) return stop("candidate corpus requires JSON numeric source lexemes");
          return /[.eE]/.test(context.source) ? NaN : value;
        }) : JSON.parse(text);
        if (Array.isArray(doc)) records = doc as Record<string, unknown>[];
        else if (doc && typeof doc === "object") {
          const object = doc as Record<string, unknown>;
          if (Object.hasOwn(object, "cases")) { if (!Array.isArray(object.cases)) stop(`${f.path}: invalid cases`); records = object.cases as Record<string, unknown>[]; }
          else if (path === catalogue["local-loopback-http"] && f.path === "profile.json") { if (!Array.isArray(object.uri_cases)) stop("URI cases missing"); records = object.uri_cases as Record<string, unknown>[]; }
        }
      }
      for (const c of records) {
        const bareId = c.id;
        if (typeof bareId !== "string" || bareId.length === 0) return stop(`${path}: invalid case id`);
        let id = bareId;
        if (path === catalogue["holder-admission"]) {
          if ((c.major !== 1 && c.major !== 2 && c.major !== 3) || (c.binding !== "http" && c.binding !== "artifact") ||
            (c.binding === "artifact" && c.major !== 2)) stop(`${path}/${id}: invalid major or binding`);
          id = `${c.major}/${c.binding}/${bareId}`;
        }
        if (ids.has(id)) return stop(`${path}: duplicate or invalid case id ${id}`);
        ids.add(id); cases.push({id, file: f.path, value: expectedOutcome(path, f.path, c), data: c});
      }
      byFile.set(f.path, records.length);
      if (f.cases !== undefined && (!Number.isSafeInteger(f.cases) || records.length !== f.cases)) stop(`${f.path}: per-file case count mismatch`);
    }
    const ingestion = index.ingestion as { case_count: number } | undefined;
    const total = (path === catalogue["detached-artifact-digests"] ? Number(index.case_count) + Number(ingestion?.case_count) : undefined)
      ?? index.total_cases ?? index.case_count ?? (candidate ? files.reduce((n, f) => n + (f.cases ?? 0), 0) : undefined) ?? (path === catalogue["local-loopback-http"] ? Number(index.proof_cases) + Number(index.uri_cases)
      : path === catalogue["role-attestation"] ? index.attestation_cases
      : path === catalogue["signed-response-http"] ? Number(index.response_cases) + Number(index.body_digest_cases)
      : path === catalogue["detached-artifact"] || path === catalogue["permission-answer"] ? Number(index.proof_cases) + Number(index.digest_cases)
      : path === catalogue["offline-grant"] ? 72
      : path === catalogue["cross-surface"] ? 6
      : path === catalogue["offline-chain"] ? 12
      : path === catalogue["delegated-grant"] ? 90
      : path === catalogue["budget-assertion"] ? 87
      : path === catalogue["budget-window"] ? Number(index.attestation_cases) + Number(index.equivocation_cases) +
        Number(index.grant_digest_cases) + Number(index.headroom_cases) + Number(index.successor_cases)
      : path === catalogue["consumption-record"] ? 31
      : Number(index.assertion_cases) + Number(index.digest_cases) + Number(index.successor_cases));
    if (!Number.isSafeInteger(total) || cases.length !== total) stop(`${path}: total case count mismatch`);
    const checkCount = (key: string, names: string[]) => { if (names.reduce((n, f) => n + (byFile.get(f) ?? 0), 0) !== index[key]) stop(`${path}: ${key} count mismatch`); };
    if (path === catalogue["local-loopback-http"]) { checkCount("uri_cases", ["profile.json"]); checkCount("proof_cases", ["proof-cases.json"]); }
    if (path === catalogue["role-attestation"]) checkCount("attestation_cases", ["attestation-cases.json"]);
    if (path === catalogue["content-assertion"]) { checkCount("assertion_cases", ["assertion-structure-cases.json", "assertion-verification-cases.json"]); checkCount("digest_cases", ["digest-cases.json"]); checkCount("successor_cases", ["successor-cases.json"]); }
    if (path === catalogue["permission-answer"]) {
      checkCount("proof_cases", files.filter(file => file.path.startsWith("proof-cases-")).map(file => file.path));
      checkCount("digest_cases", ["digest-cases.json"]);
    }
    if (path === catalogue["detached-artifact"]) {
      checkCount("proof_cases", ["proof-cases.json", "proof-edge-cases.json"]);
      checkCount("digest_cases", ["digest-cases.json"]);
    }
    if (path === catalogue["budget-window"]) {
      checkCount("attestation_cases", ["attestation-claim-cases.json", "attestation-structure-cases.json", "attestation-verification-cases.json"]);
      for (const name of ["equivocation", "grant_digest", "headroom", "successor"]) checkCount(`${name}_cases`, [`${name.replaceAll("_", "-")}-cases.json`]);
    }
    if (path === catalogue["signed-response-http"]) {
      checkCount("body_digest_cases", ["body-digest-cases.json"]);
      checkCount("response_cases", ["response-structure-cases.json", "response-claim-cases.json", "response-verification-cases.json", "response-bound-cases.json"]);
    }
    if (index.applicability !== undefined) {
      const matrix = index.applicability as Record<string, Record<string, unknown>>;
      if (jcs(Object.keys(matrix).sort()) !== jcs([...new Set(cases.map(c => c.data.surface))].sort())) stop(`${path}: applicability is not total over surfaces`);
      const classes = Object.keys(Object.values(matrix)[0] ?? {}).sort();
      for (const [surface, row] of Object.entries(matrix)) {
        if (jcs(Object.keys(row).sort()) !== jcs(classes)) stop(`${surface}: applicability is not total over classes`);
        for (const [kind, cell] of Object.entries(row)) {
          const count = cases.filter(c => c.data.surface === surface && c.data.class === kind).length;
          if (typeof cell === "number" ? !Number.isSafeInteger(cell) || cell < 1 || count !== cell : !cell || typeof cell !== "object" || Object.keys(cell).join() !== "n_a" || typeof (cell as {n_a?: unknown}).n_a !== "string" || (cell as {n_a: string}).n_a.length === 0 || count !== 0) stop(`${surface}/${kind}: applicability mismatch`);
        }
      }
      if (cases.some(c => typeof c.data.class !== "string" || !classes.includes(c.data.class))) stop(`${path}: undeclared case class`);
    }
    assertSnapshot(source);
    return {cases, indexSha, path};
  } catch (error) { if (error instanceof CoreAbort) throw error; return stop(`${dir}: ${String(error)}`); }
}
export const expectedVerdicts = (source: CorpusSource, dir: string): VerdictEntry[] => certifyCorpus(source, dir).cases.map(c => [c.id, c.value]);

// Every unique execution resolves to its unique declaring file. Then impose index order.
export function completeVerdicts(source: CorpusSource, dir: string, executed: readonly VerdictEntry[]): VerdictEntry[] {
  const certificate = certifyCorpus(source, dir), values = new Map<string, unknown>();
  for (const [id, value] of executed) { if (values.has(id)) stop(`${certificate.path}: duplicate executed id ${id}`); values.set(id, value); }
  if (values.size !== certificate.cases.length || certificate.cases.some(c => !values.has(c.id))) stop(`${certificate.path}: executed ids differ from certified set (skip or unknown id)`);
  return certificate.cases.map(c => [c.id, values.get(c.id)]);
}
export function assertVerdictDigest(source: CorpusSource, dir: string, executed: readonly VerdictEntry[]): string {
  const certificate = certifyCorpus(source, dir), ordered = completeVerdicts(source, dir, executed);
  if (jcs(ordered) !== jcs(executed)) stop(`${certificate.path}: verdicts are not in index order`);
  const digest = verdictDigest(ordered), expected = verdictDigest(certificate.cases.map(c => [c.id, c.value]));
  if (digest !== expected) stop(`${certificate.path}: verdict digest mismatch (${digest} != ${expected})`);
  let reference: VerdictEntry[] | undefined;
  if (Object.hasOwn(candidatePins, certificate.path)) {
    const index = json(source, `${dir}/index.json`);
    const qualified = ordered.map(([id, outcome], i) => [`${certificate.cases[i]!.file}/${id}`, outcome] as const);
    const hexDigest = (rows: readonly VerdictEntry[]) => hashHex(new TextEncoder().encode(jcs(rows)));
    if (hexDigest(qualified) !== index.verdict_sha256) stop(`${certificate.path}: frozen profile verdict digest mismatch`);
    const approval = certificate.path === catalogue["action-approval"];
    reference = qualified.filter((_, i) => {
      const c = certificate.cases[i]!;
      return c.data.owner !== "sdk_helper" && !(approval && c.file === "helper-cases.json");
    });
    if (hexDigest(reference) !== index.elixir_verdict_sha256) stop(`${certificate.path}: reference verdict digest mismatch`);
  }
  if (source.list(SNAPSHOT).includes("verdict-digests.json")) {
    const doc = json(source, `${SNAPSHOT}/verdict-digests.json`), corpora = doc.corpora as Record<string, unknown>;
    if (doc.format !== "bap-corpus-verdict-digests/1" || jcs(Object.keys(doc).sort()) !== jcs(["corpora", "format"]) || !corpora || jcs(Object.keys(corpora).sort()) !== jcs(manifestPaths)) stop("published verdict-digests.json: invalid format or corpus inventory");
    // The Hex profile entries certify the Elixir reference projection of the executed SDK outcomes.
    const pin = {
      index_sha256_base64url: certificate.indexSha,
      case_count: reference?.length ?? certificate.cases.length,
      verdict_digest_sha256_base64url: reference ? verdictDigest(reference) : digest,
      ...(reference ? {sdk_owned_case_count: certificate.cases.length - reference.length} : {}),
    };
    if (manifestPaths.includes(certificate.path) && jcs(corpora[certificate.path]) !== jcs(pin)) stop(`${certificate.path}: published verdict digest mismatch`);
  }
  return digest;
}
