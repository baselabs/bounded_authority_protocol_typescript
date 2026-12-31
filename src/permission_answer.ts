/**
 * Verifies a holder's selected answer to an independently retained permission request.
 * @module permissionAnswer
 */
import { digestEqual } from "#crypto";
import { coerceBounds, MAXIMUM_BOUNDS, resolve, type Bounds } from "./bounds.js";
import type { SigningInput } from "./compact.js";
import { integer } from "./content_assertion_stages.js";
import { artifactHash, invocationId, shape } from "./detached_artifact_fields.js";
import type { DecodedProof as ArtifactProof } from "./detached_artifact_proof.js";
import { sha256Concat } from "./ed25519.js";
import { assert, trying, type Result } from "./error.js";
import type { EnvelopeFacts } from "./facts.js";
import type { ExpectedHolder } from "./holder_admission.js";
import type { Tagged } from "./json.js";
import { APPROVE, opaque, projection, requestMaterial } from "./permission_answer_request.js";
import { redacted, redactedInspection } from "./redact.js";
import { classifySelectors } from "./selector.js";
import { standardGrant, verifyParsedGrant, type ProofProducer } from "./v2.js";
import { assembleV2Proof, buildV2Proof, invocationDigest, parseV2Proof, validateHolder, verifyHolderProof } from "./v2_holder_proof.js";

const TYPE = "ba+permission-answer-proof";
const KIND = "permission_answer_proof";

/**
 * Complete normalized operation and session the host presented for approval.
 * @category Permission answers
 */
export interface Request {
  /** The underlying operation the host asks the holder to approve. */
  readonly operation: string;
  /** Complete typed arguments of the underlying operation. */
  readonly castArguments: Tagged;
  /** Exact opaque session identifier. */
  readonly sessionId: string;
}

/**
 * Raw compacts and selected option independently obtained from the received answer.
 * @category Permission answers
 */
export interface Envelope {
  /** Exact major-2 grant compact. */
  readonly grant: Uint8Array;
  /** Exact permission-answer holder compact. */
  readonly proof: Uint8Array;
  /** Exact option identifier from the received selected outcome. */
  readonly selectedOption: string;
}

/**
 * Host-pinned request, option set, and trusted verification context.
 * @category Permission answers
 */
export interface ExpectedAnswer extends Omit<ExpectedHolder, "method" | "targetUri"> {
  /** Lowercase UUID of the pending invocation. */
  readonly invocationId: string;
  /** The pending permission request retained by the host. */
  readonly request: Request;
  /** Nonempty, duplicate-free option identifiers for that pending request. */
  readonly allowedOptions: readonly string[];
}

/**
 * Fields for preparing an externally signed permission answer.
 * @category Permission answers
 */
export interface Proof extends Omit<ProofProducer, "method" | "targetUri" | "operation" | "castArguments"> {
  /** The complete pending request and session. */
  readonly request: Request;
  /** Exact option the holder chooses for this invocation. */
  readonly selectedOption: string;
}

/**
 * Parsed permission-answer proof claims with no signature or trust evaluation.
 * @category Permission answers
 */
export type DecodedProof = Omit<ArtifactProof, "artifactDigest" | "artifactFormat">;

/**
 * Verified answer bindings. Authorization remains the host's responsibility.
 * @category Permission answers
 */
export interface PermissionAnswerFacts extends Omit<EnvelopeFacts, "uri"> {
  /** Wire major, fixed to 2. */
  readonly version: 2;
  /** Raw permission-request digest over the expected request and session. */
  readonly requestDigest: Uint8Array;
  /** Underlying operation the host presented for approval. */
  readonly requestOperation: string;
  /** Exact expected session identity bound by the answer. */
  readonly sessionId: string;
  /** Exact option selected in the independently received result. */
  readonly selectedOption: string;
}

function parsedProof(compact: Uint8Array, bounds: Bounds) {
  const proof = parseV2Proof(compact, bounds, TYPE, [], true);
  assert(proof.claims.operation === APPROVE, "permission answer: approval operation");
  artifactHash(proof.claims.grantHash);
  artifactHash(proof.claims.requestHash);
  return proof;
}

/**
 * Hashes a pending request and session in the permission-answer request domain.
 * @category Permission answers
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { permissionAnswer } from "@bounded-authority-protocol/verifier";
 * const digest = permissionAnswer.requestDigest({ operation: "record.read", sessionId: "session-1",
 *   castArguments: { t: "object", v: new Map() } });
 * assert.ok(digest.ok);
 * assert.equal(digest.value.length, 32);
 * ```
 */
export function requestDigest(request: Request, bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => sha256Concat(requestMaterial(request, coerceBounds(bounds)).preimage));
}

/**
 * Produces exact JWS signing segments for the holder's selected option.
 * @category Permission answers
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { permissionAnswer } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(permissionAnswer.proofSigningInput({} as permissionAnswer.Proof), { ok: false });
 * ```
 */
export function proofSigningInput(proof: Proof, bounds: Bounds = MAXIMUM_BOUNDS): Result<SigningInput> {
  return trying(() => {
    shape(proof, ["holderPublicKey", "grantCompact", "proofId", "invocationId", "issuedAt", "request", "selectedOption"], "nonce");
    const b = coerceBounds(bounds);
    assert(proof.grantCompact instanceof Uint8Array, "permission answer: grant bytes");
    standardGrant(proof.grantCompact, b);
    const { castArguments } = projection(proof.request, proof.selectedOption, b);
    return buildV2Proof({ ...proof, operation: APPROVE, castArguments }, b, TYPE, KIND, []);
  });
}

/**
 * Assembles a permission answer from its signing input and a canonical Ed25519 signature.
 * @category Permission answers
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { permissionAnswer, type SigningInput } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(permissionAnswer.assembleCompact({} as SigningInput, new Uint8Array(64)), { ok: false });
 * ```
 */
export function assembleCompact(input: SigningInput, signature: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => {
    const b = coerceBounds(bounds);
    const compact = assembleV2Proof(input, signature, b, KIND);
    parsedProof(compact, b);
    return compact;
  });
}

/**
 * Decodes a bounded permission-answer proof for diagnostics.
 * @category Permission answers
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { permissionAnswer } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(permissionAnswer.decodeProof(new Uint8Array()), { ok: false });
 * ```
 */
export function decodeProof(compact: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<DecodedProof> {
  return trying(() => redactedInspection(parsedProof(compact, coerceBounds(bounds)).claims, "PermissionAnswer.DecodedProof"));
}

/**
 * Verifies a permission answer against the pending request, selected option, and issuer key.
 * @category Permission answers
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { permissionAnswer } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(permissionAnswer.checkEnvelope({} as permissionAnswer.Envelope, {} as permissionAnswer.ExpectedAnswer), { ok: false });
 * ```
 */
export function checkEnvelope(envelope: Envelope, expected: ExpectedAnswer): Result<PermissionAnswerFacts> {
  return trying(() => {
    shape(envelope, ["grant", "proof", "selectedOption"]);
    shape(expected, ["trustedIssuer", "issuer", "audience", "invocationId", "request", "allowedOptions", "evaluationTime", "clockSkew",
      "proofMaxAge", "nonce"], "bounds");
    const b = coerceBounds(expected.bounds === undefined ? MAXIMUM_BOUNDS : expected.bounds);
    assert(envelope.grant instanceof Uint8Array && envelope.grant.length > 0 && envelope.proof instanceof Uint8Array && envelope.proof.length > 0,
      "permission answer: credential bytes");
    validateHolder(expected, b);
    integer(expected.evaluationTime, b);
    invocationId(expected.invocationId);
    const selected = envelope.selectedOption;
    opaque(selected, b);
    const options = expected.allowedOptions;
    assert(Array.isArray(options) && options.length > 0 && options.length <= resolve(b, "array_items"), "permission answer: option count");
    for (const option of options) opaque(option, b);
    assert(new Set(options).size === options.length && options.includes(selected), "permission answer: selected option");
    const { digest, castArguments } = projection(expected.request, selected, b);
    const requestHash = invocationDigest({ invocationId: expected.invocationId, operation: APPROVE, castArguments }, b);
    const grant = standardGrant(envelope.grant, b);
    const checked = verifyParsedGrant(grant, expected.trustedIssuer, expected, b);
    const { segments, claims } = parsedProof(envelope.proof, b);
    assert(claims.invocationId === expected.invocationId && digestEqual(claims.requestHash, requestHash), "permission answer: invocation binding");
    verifyHolderProof(envelope.grant, segments, claims, checked, expected, b);
    const selectors = grant.operations.get(APPROVE);
    assert(selectors !== undefined && classifySelectors(selectors, castArguments, b, true) === "match", "permission answer: grant selectors");
    const facts: PermissionAnswerFacts = {
      version: 2, issuer: checked.issuer, grantId: checked.grantId, issuerKeyFingerprint: checked.issuerKeyFingerprint,
      holderThumbprint: checked.holderThumbprint, matchedAudience: checked.matchedAudience, grantIssuedAt: checked.issuedAt,
      grantNotBefore: checked.notBefore, grantExpiresAt: checked.expiresAt, authorization: "not_evaluated", proofId: claims.proofId,
      proofIssuedAt: claims.issuedAt, invocationId: claims.invocationId, operation: claims.operation, grantHash: claims.grantHash,
      requestHash: claims.requestHash, requestDigest: digest, requestOperation: expected.request.operation,
      sessionId: expected.request.sessionId, selectedOption: selected,
    };
    return redacted(facts, "PermissionAnswer.PermissionAnswerFacts");
  });
}
