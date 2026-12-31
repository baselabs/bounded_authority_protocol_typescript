import { digestEqual } from "#crypto";
import { base64urlEncode } from "./base64url.js";
import { coerceBounds, MAXIMUM_BOUNDS, type Bounds } from "./bounds.js";
import type { SigningInput } from "./compact.js";
import { digest, string } from "./content_assertion_stages.js";
import { artifactHash, operation, shape } from "./detached_artifact_fields.js";
import { assert, trying, type Result } from "./error.js";
import type { EnvelopeFacts } from "./facts.js";
import type { ExpectedHolder, ExpectedInvocation, HolderAdmission } from "./holder_admission.js";
import { admitArtifact, bindArtifactRequest, classifyArtifactRequest } from "./holder_admission_context.js";
import { strUtf8 } from "./json.js";
import { redactedInspection } from "./redact.js";
import { standardGrant, verifyParsedGrant, type ProofProducer } from "./v2.js";
import { assembleV2Proof, buildV2Proof, invocationDigest, parseV2Proof, validateHolder, verifyHolderProof } from "./v2_holder_proof.js";

const TYPE = "ba+artifact-proof";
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

function parseProof(proof: Uint8Array, b: Bounds) {
  const { segments, claims, payload } = parseV2Proof(proof, b, TYPE, ["ba_art", "ba_art_f"], false);
  const artifactDigest = digest(payload.get("ba_art"));
  const artifactFormat = string(payload.get("ba_art_f"));
  artifactHash(artifactDigest);
  operation(artifactFormat, b);
  return { segments, claims: { ...claims, artifactDigest, artifactFormat } };
}

function validateArtifactHolder(expected: ExpectedArtifactHolder, b: Bounds): void {
  artifactHash(expected.artifactDigest);
  operation(expected.artifactFormat, b);
  validateHolder(expected, b);
}

function authenticate(grant: Uint8Array, proof: Uint8Array, expected: ExpectedArtifactHolder, bounds: Bounds, parseGrant = standardGrant) {
  assert(grant instanceof Uint8Array && proof instanceof Uint8Array, "detached artifact: credential bytes");
  const parsed = parseGrant(grant, bounds);
  const verified = verifyParsedGrant(parsed, expected.trustedIssuer, expected, bounds);
  const { segments, claims } = parseProof(proof, bounds);
  assert(digestEqual(claims.artifactDigest, expected.artifactDigest) && claims.artifactFormat === expected.artifactFormat,
    "detached artifact: proof target bindings");
  verifyHolderProof(grant, segments, claims, verified, expected, bounds);
  const { issuer, grantId, issuerKeyFingerprint, holderThumbprint, matchedAudience, issuedAt, notBefore, expiresAt } = verified;
  const facts: ArtifactFacts = {
    version: 2, issuer, grantId, issuerKeyFingerprint, holderThumbprint, matchedAudience,
    grantIssuedAt: issuedAt, grantNotBefore: notBefore, grantExpiresAt: expiresAt, authorization: "not_evaluated",
    proofId: claims.proofId, invocationId: claims.invocationId, operation: claims.operation, grantHash: claims.grantHash,
    requestHash: claims.requestHash, proofIssuedAt: claims.issuedAt, artifactDigest: claims.artifactDigest, artifactFormat: claims.artifactFormat,
  };
  return { facts, operations: parsed.operations, bounds, holderPublicKey: claims.holderPublicKey };
}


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
    artifactHash(proof.artifactDigest);
    operation(proof.artifactFormat, b);
    return buildV2Proof(proof, b, TYPE, "detached_artifact_proof", [
      ["ba_art", { t: "string", v: base64urlEncode(proof.artifactDigest) }],
      ["ba_art_f", { t: "string", v: strUtf8(proof.artifactFormat) }],
    ]);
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
    const b = coerceBounds(bounds);
    const compact = assembleV2Proof(input, signature, b, "detached_artifact_proof");
    parseProof(compact, b);
    return compact;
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
  return checkEnvelopeForGrantProfile(grant, proof, expected);
}

/** @internal */
export function checkEnvelopeForGrantProfile(grant: Uint8Array, proof: Uint8Array, expected: ExpectedArtifact,
  parseGrant = standardGrant): Result<ArtifactFacts> {
  return trying(() => {
    shape(expected, [...HOLDER, ...INVOCATION], "bounds");
    const bounds = coerceBounds(expected.bounds === undefined ? MAXIMUM_BOUNDS : expected.bounds);
    validateArtifactHolder(expected, bounds);
    const requestHash = invocationDigest(expected, bounds);
    const result = bindArtifactRequest(authenticate(grant, proof, expected, bounds, parseGrant), expected, requestHash);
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
    validateArtifactHolder(expected, bounds);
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
