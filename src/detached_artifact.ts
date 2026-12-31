/**
 * Verifies a major-2 grant and holder proof for independently hashed artifact bytes.
 * @module detachedArtifact
 */
import { digestEqual } from "#crypto";
import { base64urlEncode } from "./base64url.js";
import { coerceBounds, MAXIMUM_BOUNDS, resolve, type Bounds } from "./bounds.js";
import { assembleSegments, parseCompact, scanCompact, type SigningInput } from "./compact.js";
import { bytes, digest, exact, identifier, int, integer, kid, object, string } from "./content_assertion_stages.js";
import { acceptablePublicKey, sha256, verifyStrict } from "./ed25519.js";
import { assert, trying, type Result } from "./error.js";
import type { EnvelopeFacts } from "./facts.js";
import type { ExpectedHolder, ExpectedInvocation, HolderAdmission } from "./holder_admission.js";
import { admitArtifact, bindArtifactRequest, classifyArtifactRequest } from "./holder_admission_context.js";
import { jcsEncode } from "./jcs.js";
import { jsonDecode, strUtf8, utf8Str, type Tagged } from "./json.js";
import { jwkDecodePublic, jwkEncodePublic, publicKeyThumbprintRaw } from "./jwk.js";
import { redactedInspection } from "./redact.js";
import { parseSelector, requestDigest, verifyGrant, type ProofProducer, type Selector } from "./v2.js";

export { artifactDigest, artifactDigestFinal, artifactDigestInit, artifactDigestUpdate } from "./detached_artifact_digest.js";
export type { ArtifactDigestState } from "./detached_artifact_digest.js";

const TYPE = "ba+artifact-proof";
const CLAIMS = ["v", "jti", "iat", "ba_inv", "ba_op", "ath", "ba_req", "ba_art", "ba_art_f"];
const HOLDER = ["trustedIssuer", "issuer", "audience", "evaluationTime", "clockSkew", "proofMaxAge", "nonce", "artifactDigest", "artifactFormat"];
const INVOCATION = ["invocationId", "operation", "castArguments"];
const PRODUCER = ["holderPublicKey", "proofId", "issuedAt", "grantCompact", "artifactDigest", "artifactFormat", ...INVOCATION];

/**
 * Inputs for externally signing a holder proof bound to one detached artifact and invocation.
 * @category Detached artifacts
 */
export interface Proof extends Omit<ProofProducer, "method" | "targetUri"> {
  /** Nonzero raw digest computed over independently obtained artifact bytes. */
  readonly artifactDigest: Uint8Array;
  /** Exact application projection format, one to 128 printable ASCII bytes. */
  readonly artifactFormat: string;
}

/**
 * Bounded decoded proof claims. Signature and trust remain unevaluated.
 * @category Detached artifacts
 */
export interface DecodedProof {
  /** Wire major, fixed to 2. */
  readonly version: 2;
  /** Bounded proof identifier. */
  readonly proofId: string;
  /** Proof issuance in Unix seconds. */
  readonly issuedAt: number;
  /** Challenge string or null for unchallenged mode. */
  readonly nonce: string | null;
  /** Lowercase invocation UUID. */
  readonly invocationId: string;
  /** Operation identified by the proof. */
  readonly operation: string;
  /** Raw SHA-256 of the exact grant compact. */
  readonly grantHash: Uint8Array;
  /** Raw major-2 request digest. */
  readonly requestHash: Uint8Array;
  /** Raw Ed25519 public key supplied with the proof. */
  readonly holderPublicKey: Uint8Array;
  /** Raw RFC 7638 thumbprint of the holder JWK. */
  readonly holderThumbprint: Uint8Array;
  /** Raw detached artifact digest. */
  readonly artifactDigest: Uint8Array;
  /** Exact signed projection format. */
  readonly artifactFormat: string;
  /** Parsing makes no verification claim. */
  readonly verification: "not_evaluated";
}

/**
 * Host-derived context for authenticating a detached holder before casting arguments.
 * @category Detached artifacts
 */
export interface ExpectedArtifactHolder extends Omit<ExpectedHolder, "method" | "targetUri"> {
  /** Digest of the exact received artifact, computed with an artifact digest helper. */
  readonly artifactDigest: Uint8Array;
  /** Format selected by the caller. */
  readonly artifactFormat: string;
}

/**
 * Host-derived artifact and invocation context for a combined envelope check.
 * @category Detached artifacts
 */
export interface ExpectedArtifact extends ExpectedArtifactHolder, ExpectedInvocation {}

/**
 * Verified bindings for a detached artifact and covered request. Inspection redacts values.
 * @category Detached artifacts
 */
export interface ArtifactFacts extends Omit<EnvelopeFacts, "uri"> {
  /** Wire major, fixed to 2. */
  readonly version: 2;
  /** Raw detached artifact digest checked against the host's digest. */
  readonly artifactDigest: Uint8Array;
  /** Exact projection format checked against host context. */
  readonly artifactFormat: string;
}

/**
 * Verified detached artifact bindings for a request outside the grant.
 * @category Detached artifacts
 */
export interface OutsideFacts extends Omit<ArtifactFacts, "classification"> {
  /** Distinguishes an outside request from a covered one. */
  readonly classification: "outside";
}

/**
 * A covered detached request, an outside request, or a closed invalid result.
 * @category Detached artifacts
 */
export type ArtifactRequestClassification = Result<ArtifactFacts> | {
  /** The grant does not cover the bound request. */
  readonly ok: false;
  /** Verified bindings without a reason for the refusal. */
  readonly outside: OutsideFacts;
};

function shape(input: unknown, required: readonly string[], optional?: string): void {
  object(input);
  assert(required.every(key => Object.hasOwn(input, key)) && Reflect.ownKeys(input).every(key =>
    typeof key === "string" && (key === optional || required.includes(key))), "detached artifact: members");
}

function operation(value: unknown, b: Bounds): asserts value is string {
  assert(typeof value === "string" && value.length > 0 && value.length <= resolve(b, "operation_bytes") && !/[^\x20-\x7e]/.test(value),
    "detached artifact: operation or format");
}

function invocationId(value: unknown): asserts value is string {
  assert(typeof value === "string" && value.length === 36 &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value),
    "detached artifact: invocation id");
}

function artifactHash(value: unknown): asserts value is Uint8Array {
  bytes(value, 32);
  assert(value.some(byte => byte !== 0), "detached artifact: zero digest");
}

function nonce(value: unknown, b: Bounds): asserts value is string {
  assert(typeof value === "string" && value.length > 0 && value.length <= resolve(b, "nonce_bytes"), "detached artifact: nonce");
  const raw = strUtf8(value);
  assert(utf8Str(raw) === value && raw.length <= resolve(b, "nonce_bytes"), "detached artifact: nonce bytes");
}

function invocationDigest(expected: ExpectedInvocation, b: Bounds): Uint8Array {
  invocationId(expected.invocationId);
  operation(expected.operation, b);
  jcsEncode(expected.castArguments, b);
  const hash = requestDigest(expected.operation, expected.castArguments, b);
  assert(hash.ok, "detached artifact: request digest");
  return hash.value;
}

function parseProof(proof: Uint8Array, b: Bounds) {
  assert(proof instanceof Uint8Array, "detached artifact: proof bytes");
  scanCompact(proof, b);
  assert(resolve(b, "decoded_segment_bytes") >= 64, "detached artifact: signature segment bound");
  const segments = parseCompact(proof, b);
  const header = exact(jsonDecode(segments.protectedBytes, b), ["alg", "typ", "jwk"]);
  assert(string(header.v.get("typ")) === TYPE && string(header.v.get("alg")) === "EdDSA", "detached artifact: proof profile");
  const jwk = header.v.get("jwk")!;
  const key = jwkDecodePublic(jcsEncode(jwk, b), b);
  assert(key.ok, "detached artifact: public holder JWK");
  const decoded = jsonDecode(segments.payloadBytes, b);
  const hasNonce = decoded.t === "object" && decoded.v.has("nonce");
  const payload = exact(decoded, hasNonce ? [...CLAIMS, "nonce"] : CLAIMS).v;
  assert(int(payload.get("v")) === 2, "detached artifact: wire major");
  const proofId = string(payload.get("jti"));
  identifier(proofId, b);
  const invocation = string(payload.get("ba_inv"));
  invocationId(invocation);
  const name = string(payload.get("ba_op"));
  const format = string(payload.get("ba_art_f"));
  operation(name, b);
  operation(format, b);
  const artifactDigest = digest(payload.get("ba_art"));
  artifactHash(artifactDigest);
  const proofNonce = hasNonce ? string(payload.get("nonce")) : null;
  if (proofNonce !== null) nonce(proofNonce, b);
  const claims: DecodedProof = {
    version: 2, proofId, issuedAt: int(payload.get("iat")), nonce: proofNonce, invocationId: invocation, operation: name,
    grantHash: digest(payload.get("ath")), requestHash: digest(payload.get("ba_req")), holderPublicKey: key.value,
    holderThumbprint: publicKeyThumbprintRaw(key.value), artifactDigest, artifactFormat: format, verification: "not_evaluated",
  };
  return { segments, claims };
}

function validateHolder(expected: ExpectedArtifactHolder, b: Bounds): void {
  const issuer = expected.trustedIssuer;
  shape(issuer, ["keyId", "publicKey"]);
  kid(issuer.keyId, b);
  assert(!/[^A-Za-z0-9._~-]/.test(issuer.keyId), "detached artifact: key id");
  bytes(issuer.publicKey, 32);
  assert(acceptablePublicKey(issuer.publicKey), "detached artifact: trusted key");
  artifactHash(expected.artifactDigest);
  operation(expected.artifactFormat, b);
  identifier(expected.issuer, b);
  identifier(expected.audience, b);
  assert(Number.isSafeInteger(expected.evaluationTime), "detached artifact: evaluation time");
  assert(Number.isInteger(expected.clockSkew) && expected.clockSkew >= 0 && expected.clockSkew <= resolve(b, "clock_skew"),
    "detached artifact: skew");
  assert(Number.isInteger(expected.proofMaxAge) && expected.proofMaxAge > 0 && expected.proofMaxAge <= resolve(b, "proof_max_age"),
    "detached artifact: proof maximum age");
  object(expected.nonce);
  if (expected.nonce.kind === "required") {
    shape(expected.nonce, ["kind", "value"]);
    nonce(expected.nonce.value, b);
  } else {
    shape(expected.nonce, ["kind"]);
    assert(expected.nonce.kind === "not_required", "detached artifact: nonce mode");
  }
}

function authenticate(grant: Uint8Array, proof: Uint8Array, expected: ExpectedArtifactHolder, bounds: Bounds) {
  assert(grant instanceof Uint8Array && proof instanceof Uint8Array, "detached artifact: credential bytes");
  const verified = verifyGrant(grant, expected.trustedIssuer, { ...expected, bounds });
  assert(verified.ok, "detached artifact: grant");
  const { segments, claims } = parseProof(proof, bounds);
  scanCompact(grant, bounds);
  const grantHash = sha256(grant);
  assert(digestEqual(claims.grantHash, grantHash) && digestEqual(claims.holderThumbprint, verified.value.holderThumbprint) &&
    digestEqual(claims.artifactDigest, expected.artifactDigest) && claims.artifactFormat === expected.artifactFormat,
    "detached artifact: proof target bindings");
  const { evaluationTime, clockSkew, proofMaxAge } = expected;
  assert(claims.issuedAt >= evaluationTime - proofMaxAge - clockSkew && claims.issuedAt <= evaluationTime + clockSkew,
    "detached artifact: proof freshness");
  const challenge = expected.nonce.kind === "required" ? expected.nonce.value : null;
  assert(claims.nonce === challenge, "detached artifact: nonce binding");
  assert(verifyStrict(segments.signingInput, segments.signature, claims.holderPublicKey), "detached artifact: holder signature");
  // verifyGrant has already admitted each operation and selector structurally. Retain the parsed
  // constraints from the verified compact for the later invocation check.
  const payload = jsonDecode(parseCompact(grant, bounds).payloadBytes, bounds);
  assert(payload.t === "object", "detached artifact: grant payload");
  const values = payload.v.get("operations");
  assert(values?.t === "array", "detached artifact: operations");
  const operations = new Map<string, readonly Selector[]>();
  for (const value of values.v) {
    const op = exact(value, ["name", "selectors"]).v;
    const selectors = op.get("selectors");
    assert(selectors?.t === "array", "detached artifact: grant selectors");
    operations.set(string(op.get("name")), selectors.v.map(selector => parseSelector(selector, bounds)));
  }
  const { issuer, grantId, issuerKeyFingerprint, holderThumbprint, matchedAudience, issuedAt, notBefore, expiresAt } = verified.value;
  const facts: ArtifactFacts = {
    version: 2, issuer, grantId, issuerKeyFingerprint, holderThumbprint, matchedAudience,
    grantIssuedAt: issuedAt, grantNotBefore: notBefore, grantExpiresAt: expiresAt, authorization: "not_evaluated",
    proofId: claims.proofId, invocationId: claims.invocationId, operation: claims.operation, grantHash: claims.grantHash,
    requestHash: claims.requestHash, proofIssuedAt: claims.issuedAt, artifactDigest: claims.artifactDigest, artifactFormat: claims.artifactFormat,
  };
  return { facts, operations, bounds, holderPublicKey: claims.holderPublicKey };
}

const text = (value: string): Tagged => ({ t: "string", v: strUtf8(value) });
const encoded = (value: Uint8Array): Tagged => ({ t: "string", v: base64urlEncode(value) });

/**
 * Produces the exact JWS segments for externally signing an artifact proof.
 * @category Detached artifacts
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { detachedArtifact } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(detachedArtifact.proofSigningInput({} as detachedArtifact.Proof), { ok: false });
 * ```
 */
export function proofSigningInput(proof: Proof, bounds: Bounds = MAXIMUM_BOUNDS): Result<SigningInput> {
  return trying(() => {
    shape(proof, PRODUCER, "nonce");
    const b = coerceBounds(bounds);
    bytes(proof.holderPublicKey, 32);
    const jwk = jsonDecode(jwkEncodePublic(proof.holderPublicKey, b), b);
    identifier(proof.proofId, b);
    integer(proof.issuedAt, b);
    artifactHash(proof.artifactDigest);
    operation(proof.artifactFormat, b);
    assert(proof.grantCompact instanceof Uint8Array, "detached artifact: grant bytes");
    scanCompact(proof.grantCompact, b);
    const request = invocationDigest(proof, b);
    const header = jcsEncode({ t: "object", v: new Map([["alg", text("EdDSA")], ["typ", text(TYPE)], ["jwk", jwk]]) }, b);
    const claims = new Map<string, Tagged>([
      ["v", { t: "int", v: 2 }], ["jti", text(proof.proofId)], ["iat", { t: "int", v: proof.issuedAt }],
      ["ba_inv", text(proof.invocationId)], ["ba_op", text(proof.operation)], ["ath", encoded(sha256(proof.grantCompact))],
      ["ba_req", encoded(request)], ["ba_art", encoded(proof.artifactDigest)], ["ba_art_f", text(proof.artifactFormat)],
    ]);
    if (proof.nonce !== undefined) {
      nonce(proof.nonce, b);
      claims.set("nonce", text(proof.nonce));
    }
    const payload = jcsEncode({ t: "object", v: claims }, b);
    jsonDecode(header, b);
    jsonDecode(payload, b);
    assert(header.length <= resolve(b, "decoded_segment_bytes") && payload.length <= resolve(b, "decoded_segment_bytes"),
      "detached artifact: decoded segment bound");
    const protectedSegment = base64urlEncode(header);
    const payloadSegment = base64urlEncode(payload);
    assert(Math.max(protectedSegment.length, payloadSegment.length, 86) <= resolve(b, "encoded_segment_bytes") &&
      protectedSegment.length + payloadSegment.length + 88 <= resolve(b, "compact_bytes"), "detached artifact: compact bound");
    return { kind: "detached_artifact_proof", protectedSegment, payloadSegment };
  });
}

/**
 * Assembles a detached proof using the original signing segments and a canonical Ed25519 signature.
 * @category Detached artifacts
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { detachedArtifact, type SigningInput } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(detachedArtifact.assembleCompact({} as SigningInput, new Uint8Array(64)), { ok: false });
 * ```
 */
export function assembleCompact(input: SigningInput, signature: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => {
    shape(input, ["kind", "protectedSegment", "payloadSegment"]);
    const b = coerceBounds(bounds);
    assert(input.kind === "detached_artifact_proof" && input.protectedSegment instanceof Uint8Array &&
      input.payloadSegment instanceof Uint8Array, "detached artifact: signing input");
    bytes(signature, 64);
    assert(Math.max(input.protectedSegment.length, input.payloadSegment.length, 86) <= resolve(b, "encoded_segment_bytes") &&
      input.protectedSegment.length + input.payloadSegment.length + 88 <= resolve(b, "compact_bytes"), "detached artifact: compact bound");
    const compact = assembleSegments(input, signature);
    assert(compact.ok, "detached artifact: assembly");
    parseProof(compact.value, b);
    return compact.value;
  });
}

/**
 * Decodes a bounded artifact proof for diagnostics without authenticating it.
 * @category Detached artifacts
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { detachedArtifact } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(detachedArtifact.decodeProof(new Uint8Array()), { ok: false });
 * ```
 */
export function decodeProof(proof: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<DecodedProof> {
  return trying(() => redactedInspection(parseProof(proof, coerceBounds(bounds)).claims, "ApplicationProfile.DetachedArtifact.DecodedProof"));
}

/**
 * Authenticates the grant and proof, then checks the exact invocation and selector coverage.
 * @category Detached artifacts
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { detachedArtifact } from "@bounded-authority-protocol/verifier";
 * const empty = new Uint8Array();
 * assert.deepEqual(detachedArtifact.checkEnvelope(empty, empty, {} as detachedArtifact.ExpectedArtifact), { ok: false });
 * ```
 */
export function checkEnvelope(grant: Uint8Array, proof: Uint8Array, expected: ExpectedArtifact): Result<ArtifactFacts> {
  return trying(() => {
    shape(expected, [...HOLDER, ...INVOCATION], "bounds");
    const bounds = coerceBounds(expected.bounds === undefined ? MAXIMUM_BOUNDS : expected.bounds);
    validateHolder(expected, bounds);
    const requestHash = invocationDigest(expected, bounds);
    const result = bindArtifactRequest(authenticate(grant, proof, expected, bounds), expected, requestHash);
    assert(result.ok, "detached artifact: grant operation or selector");
    return result.value;
  });
}

/**
 * Authenticates a detached holder before the application casts the request arguments.
 * @category Detached artifacts
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { detachedArtifact } from "@bounded-authority-protocol/verifier";
 * const empty = new Uint8Array();
 * assert.deepEqual(detachedArtifact.verifyHolder(empty, empty, {} as detachedArtifact.ExpectedArtifactHolder), { ok: false });
 * ```
 */
export function verifyHolder(grant: Uint8Array, proof: Uint8Array, expected: ExpectedArtifactHolder): Result<HolderAdmission> {
  return trying(() => {
    shape(expected, HOLDER, "bounds");
    const bounds = coerceBounds(expected.bounds === undefined ? MAXIMUM_BOUNDS : expected.bounds);
    validateHolder(expected, bounds);
    return admitArtifact(authenticate(grant, proof, expected, bounds));
  });
}

/**
 * Checks that this admitted artifact invocation is covered by its grant.
 * @category Detached artifacts
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { detachedArtifact, type ExpectedInvocation, type HolderAdmission } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(detachedArtifact.checkRequest({} as HolderAdmission, {} as ExpectedInvocation), { ok: false });
 * ```
 */
export function checkRequest(admission: HolderAdmission, expected: ExpectedInvocation): Result<ArtifactFacts> {
  const result = classifyRequest(admission, expected);
  return result.ok ? result : { ok: false };
}

/**
 * Distinguishes covered, outside, and invalid requests for the admitted artifact.
 * @category Detached artifacts
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { detachedArtifact, type ExpectedInvocation, type HolderAdmission } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(detachedArtifact.classifyRequest({} as HolderAdmission, {} as ExpectedInvocation), { ok: false });
 * ```
 */
export function classifyRequest(admission: HolderAdmission, expected: ExpectedInvocation): ArtifactRequestClassification {
  return classifyArtifactRequest(admission, expected, invocationDigest);
}
