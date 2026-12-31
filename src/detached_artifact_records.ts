import { digestEqual } from "#crypto";
import { coerceBounds, MAXIMUM_BOUNDS, resolve, type Bounds } from "./bounds.js";
import { bytes, identifier, integer, object } from "./content_assertion_stages.js";
import type { ArtifactFacts } from "./detached_artifact.js";
import { artifactHash, invocationId, operation, shape } from "./detached_artifact_fields.js";
import { canonicalRequestBytes } from "./digest.js";
import { sha256, sha256Concat } from "./ed25519.js";
import { assert, trying, type Result } from "./error.js";
import { jcsEncode } from "./jcs.js";
import { strUtf8, utf8Str, type Tagged } from "./json.js";
import { REQUEST_PREFIX } from "./v2.js";

const RECOVERY = strUtf8("BAP-ARTIFACT-PROOF\0RECOVERY\0");
const INGESTION = strUtf8("BAP-ARTIFACT-PROOF\0INGESTION\0");
const CONTEXT = ["authorityScope", "callerIdentity", "castArguments"];
const RECOVERY_MEMBERS = [...CONTEXT, "invocationId", "grantHash", "artifactDigest", "artifactFormat", "operation"];
const FACT_FIELDS = ["version", "issuer", "grantId", "matchedAudience", "issuerKeyFingerprint", "holderThumbprint",
  "grantIssuedAt", "grantNotBefore", "grantExpiresAt", "proofId", "invocationId", "operation", "proofIssuedAt",
  "grantHash", "requestHash", "artifactDigest", "artifactFormat", "authorization"];

/**
 * Independently derived host context for looking up an earlier artifact invocation.
 * @category Detached artifacts
 */
export interface RecoveryContext {
  /** Authenticated scope under which the host reserves invocations. */
  readonly authorityScope: string;
  /** Stable, authenticated caller identity. */
  readonly callerIdentity: string;
  /** Tagged invocation arguments derived by the host. */
  readonly castArguments: Tagged;
}

/**
 * Closed value describing the stable identity of work submitted with an artifact proof.
 * @category Detached artifacts
 */
export interface RecoveryMembers extends RecoveryContext {
  /** Lowercase invocation UUID. */
  readonly invocationId: string;
  /** Raw nonzero digest of the exact grant compact. */
  readonly grantHash: Uint8Array;
  /** Raw nonzero artifact digest. */
  readonly artifactDigest: Uint8Array;
  /** Exact artifact projection format. */
  readonly artifactFormat: string;
  /** Operation resolved by the host. */
  readonly operation: string;
}

/**
 * Evidence about the retained content associated with an observed invocation.
 * @category Detached artifacts
 */
export type Retention = {
  /** Retention by profile digest of exact retained bytes. */
  readonly kind: "bytes_digest";
  /** Raw nonzero detached artifact digest of those bytes. */
  readonly digest: Uint8Array;
} | {
  /** Retention by a host-managed immutable storage generation. */
  readonly kind: "immutable_pointer";
  /** Opaque location string. */
  readonly location: string;
  /** Opaque immutable generation string. */
  readonly generation: string;
};

/**
 * Host-recorded arrival evidence for an ingestion reference.
 * @category Detached artifacts
 */
export interface IngestionRecord {
  /** Stable identifier assigned by the host to this observed record. */
  readonly recordId: string;
  /** Host-recorded arrival evaluation time in Unix seconds. */
  readonly evaluationTime: number;
  /** Exact retained content digest or immutable pointer. */
  readonly retention: Retention;
}

function validateFacts(facts: ArtifactFacts, b: Bounds): void {
  object(facts);
  const hooks: readonly PropertyKey[] = ["toJSON", "toString", Symbol.toPrimitive, Symbol.for("nodejs.util.inspect.custom")];
  const keys = Reflect.ownKeys(facts).filter(name => {
    const field = Object.getOwnPropertyDescriptor(facts, name);
    return !hooks.includes(name) || field?.enumerable !== false || typeof field.value !== "function";
  });
  assert(keys.length === FACT_FIELDS.length && keys.every(name => typeof name === "string" && FACT_FIELDS.includes(name)),
    "artifact record: facts shape");
  assert(facts.version === 2 && facts.authorization === "not_evaluated", "artifact record: facts markers");
  for (const id of [facts.issuer, facts.grantId, facts.matchedAudience, facts.proofId]) identifier(id, b);
  invocationId(facts.invocationId);
  operation(facts.operation, b);
  operation(facts.artifactFormat, b);
  for (const hash of [facts.issuerKeyFingerprint, facts.holderThumbprint, facts.requestHash]) bytes(hash, 32);
  artifactHash(facts.grantHash);
  artifactHash(facts.artifactDigest);
  // Recovery does not encode these timestamps. Ingestion adds an integer magnitude check
  // before encoding. The coherence check is common to both uses.
  assert([facts.grantIssuedAt, facts.grantNotBefore, facts.grantExpiresAt, facts.proofIssuedAt].every(Number.isInteger) &&
    facts.grantIssuedAt < facts.grantExpiresAt && facts.grantNotBefore < facts.grantExpiresAt,
    "artifact record: facts times");
}

function uint64(value: number): Uint8Array {
  assert(Number.isSafeInteger(value) && value >= 0, "artifact record: length");
  const bytes = new Uint8Array(8);
  new DataView(bytes.buffer).setBigUint64(0, BigInt(value));
  return bytes;
}

function int64(value: number, b: Bounds): Uint8Array {
  integer(value, b);
  const bytes = new Uint8Array(8);
  new DataView(bytes.buffer).setBigInt64(0, BigInt(value));
  return bytes;
}

function framed(parts: readonly Uint8Array[], wrap = false): Uint8Array[] {
  const total = parts.reduce((length, part) => length + part.length + 8, 0);
  assert(Number.isSafeInteger(total), "artifact record: frame size");
  const frames = wrap ? [uint64(total)] : [];
  for (const part of parts) frames.push(uint64(part.length), part);
  return frames;
}

function canonical(members: RecoveryMembers, b: Bounds): Uint8Array {
  identifier(members.authorityScope, b);
  identifier(members.callerIdentity, b);
  invocationId(members.invocationId);
  artifactHash(members.grantHash);
  artifactHash(members.artifactDigest);
  operation(members.operation, b);
  operation(members.artifactFormat, b);
  jcsEncode(members.castArguments, b);
  return canonicalRequestBytes(members.operation, members.castArguments, b);
}

function recovery(members: RecoveryMembers, request: Uint8Array): Uint8Array {
  const frames = framed([strUtf8(members.authorityScope), strUtf8(members.callerIdentity), strUtf8(members.invocationId),
    members.grantHash, members.artifactDigest, strUtf8(members.artifactFormat), request]);
  return sha256Concat([RECOVERY, ...frames]);
}

/**
 * Fingerprints a proposed recovery lookup under the caller's authenticated identity and scope.
 * @category Detached artifacts
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { detachedArtifact } from "@bounded-authority-protocol/verifier";
 * const digest = new Uint8Array(32).fill(1);
 * const fingerprint = detachedArtifact.recoveryFingerprint({ authorityScope: "records", callerIdentity: "caller",
 *   invocationId: "123e4567-e89b-42d3-a456-426614174000", grantHash: digest, artifactDigest: digest,
 *   artifactFormat: "record/1", operation: "record.read", castArguments: { t: "object", v: new Map() } });
 * assert.ok(fingerprint.ok);
 * assert.equal(fingerprint.value.length, 32);
 * ```
 */
export function recoveryFingerprint(members: RecoveryMembers, bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => {
    shape(members, RECOVERY_MEMBERS);
    return recovery(members, canonical(members, coerceBounds(bounds)));
  });
}

/**
 * Checks the facts' request binding before computing the same recovery fingerprint.
 * @category Detached artifacts
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { detachedArtifact } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(detachedArtifact.recoveryFingerprintForFacts({} as detachedArtifact.ArtifactFacts, {
 *   authorityScope: "records", callerIdentity: "caller", castArguments: { t: "object", v: new Map() },
 * }), { ok: false });
 * ```
 */
export function recoveryFingerprintForFacts(facts: ArtifactFacts, context: RecoveryContext,
  bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => {
    const b = coerceBounds(bounds);
    validateFacts(facts, b);
    shape(context, CONTEXT);
    const { invocationId, grantHash, artifactDigest, artifactFormat, operation } = facts;
    const members = { ...context, invocationId, grantHash, artifactDigest, artifactFormat, operation };
    const request = canonical(members, b);
    assert(digestEqual(sha256(REQUEST_PREFIX, request), facts.requestHash), "artifact record: facts request hash");
    return recovery(members, request);
  });
}

function retainedText(value: unknown, maximum: number): Uint8Array {
  assert(typeof value === "string" && value.length > 0 && value.length <= maximum, "artifact record: retained text");
  const bytes = strUtf8(value);
  assert(bytes.length <= maximum && utf8Str(bytes) === value, "artifact record: retained text bytes");
  return bytes;
}

function retentionFrames(retention: Retention, b: Bounds): Uint8Array[] {
  object(retention);
  if (retention.kind === "bytes_digest") {
    shape(retention, ["kind", "digest"]);
    artifactHash(retention.digest);
    return [Uint8Array.of(0), ...framed([retention.digest])];
  }
  assert(retention.kind === "immutable_pointer", "artifact record: retention kind");
  shape(retention, ["kind", "location", "generation"]);
  const location = retainedText(retention.location, resolve(b, "retention_location_bytes"));
  const generation = retainedText(retention.generation, resolve(b, "object_version_bytes"));
  return [Uint8Array.of(1), ...framed([location, generation])];
}

/**
 * Hashes the exact artifact facts and host retention record for an observed arrival.
 * @category Detached artifacts
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { detachedArtifact } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(detachedArtifact.ingestionReferenceDigest({} as detachedArtifact.ArtifactFacts, {
 *   recordId: "arrival-1", evaluationTime: 10,
 *   retention: { kind: "immutable_pointer", location: "record-1", generation: "revision-7" },
 * }), { ok: false });
 * ```
 */
export function ingestionReferenceDigest(facts: ArtifactFacts, record: IngestionRecord,
  bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => {
    const b = coerceBounds(bounds);
    validateFacts(facts, b);
    shape(record, ["recordId", "evaluationTime", "retention"]);
    identifier(record.recordId, b);
    const factFields = [int64(facts.version, b), strUtf8(facts.issuer), strUtf8(facts.grantId), strUtf8(facts.matchedAudience),
      facts.issuerKeyFingerprint, facts.holderThumbprint, int64(facts.grantIssuedAt, b), int64(facts.grantNotBefore, b),
      int64(facts.grantExpiresAt, b), strUtf8(facts.proofId), strUtf8(facts.invocationId), strUtf8(facts.operation),
      int64(facts.proofIssuedAt, b), facts.grantHash, facts.requestHash, facts.artifactDigest, strUtf8(facts.artifactFormat)];
    const recordFields = [strUtf8(record.recordId), int64(record.evaluationTime, b)];
    return sha256Concat([INGESTION, ...framed(factFields, true), ...framed(recordFields, true), ...retentionFrames(record.retention, b)]);
  });
}
