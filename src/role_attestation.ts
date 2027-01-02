/**
 * The bap-role-attestation/1 sibling profile binds a distinct public subject key to issuer or holder
 * for a bounded window under an already-trusted Ed25519 attestor. Select explicitly: no grant profile
 * parses these bytes. Verification proves a signature and context only; trust and operational
 * enrollment remain host policy.
 * @see https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-role-attestation-v1.md#3-verification-contract
 * @module roleAttestation
 */
import type { Result } from "./error.js";
import type { SigningInput } from "./compact.js";
import type { Bounds } from "./bounds.js";
import type { HistoricalPublicKey } from "./v1.js";
import * as stages from "./role_attestation_stages.js";

/**
 * An already-trusted Ed25519 attestor key and its half-open historical validity window. Raw keys are
 * 32 bytes; endpoints are integer Unix seconds, with null for an unbounded upper endpoint.
 * @see https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-role-attestation-v1.md#3-verification-contract
 * @category Keys and trust
 */
export type AttestorKey = HistoricalPublicKey;

/**
 * Explicit attestor trust, subject identity and evaluation time for role verification. Success proves
 * a signature and window, but does not enroll the subject or operationally authorize its role.
 * @see https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-role-attestation-v1.md#3-verification-contract
 * @category Role attestations
 */
export interface ExpectedAttestation {
  /** Already-trusted attestor public key and its half-open validity window. */
  readonly attestor: AttestorKey;
  /** Subject kid, 1 to 128 permitted ASCII bytes. Verification rejects equality with the attestor kid. */
  readonly subjectKeyId: string;
  /** Raw 32-byte acceptable Ed25519 subject key. Verification rejects self-attestation by key material. */
  readonly subjectPublicKey: Uint8Array;
  /** Host-supplied integer Unix seconds. The verifier reads no clock. */
  readonly now: number;
  /** Optional tightened resource limits; omission uses the profile maxima. */
  readonly bounds?: Bounds;
}

/**
 * Unsigned, grant-unbound role attestation for a distinct subject key. Verification requires
 * [notBefore, expiresAt) to fit within the attestor window. Signing remains external.
 * @see https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-role-attestation-v1.md#3-verification-contract
 * @category Role attestations
 */
export interface AttestationProducer {
  /** Protected-header kid, 1 to 128 ASCII bytes in the protocol key-id character class. */
  readonly keyId: string;
  /** Artifact StringOrURI identifier, 1 to 512 UTF-8 bytes. */
  readonly jti: string;
  /** Subject kid, 1 to 128 permitted ASCII bytes. Verification rejects equality with the attestor kid. */
  readonly subjectKeyId: string;
  /** Raw 32-byte acceptable Ed25519 subject key. Verification rejects self-attestation by key material. */
  readonly subjectPublicKey: Uint8Array;
  /** Attested role, exactly issuer or holder. Operational enrollment remains host policy. */
  readonly role: "issuer" | "holder";
  /** Inclusive validity lower endpoint in integer Unix seconds. */
  readonly notBefore: number;
  /** Exclusive attestation expiry in integer Unix seconds. No clock skew applies. */
  readonly expiresAt: number;
}

/**
 * Canonical role-attestation claims after bounded decoding only. Signature, key window and expected
 * subject remain unverified. These values cannot enroll a key or authorize a role.
 * @see https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-role-attestation-v1.md#3-verification-contract
 * @category Role attestations
 */
export interface AttestationDecoded {
  /** Protected-header kid, 1 to 128 ASCII bytes in the protocol key-id character class. */
  readonly keyId: string;
  /** Artifact StringOrURI identifier, 1 to 512 UTF-8 bytes. */
  readonly jti: string;
  /** Subject kid, 1 to 128 permitted ASCII bytes. Verification rejects equality with the attestor kid. */
  readonly subjectKeyId: string;
  /** Raw 32-byte acceptable Ed25519 subject key. Verification rejects self-attestation by key material. */
  readonly subjectPublicKey: Uint8Array;
  /** Attested role, exactly issuer or holder. Operational enrollment remains host policy. */
  readonly role: string;
  /** Inclusive validity lower endpoint in integer Unix seconds. */
  readonly notBefore: number;
  /** Exclusive attestation expiry in integer Unix seconds. No clock skew applies. */
  readonly expiresAt: number;
  /** No cryptographic verification has run. Parsing alone establishes no trust or execution authority. */
  readonly verification: "not_evaluated";
}

/**
 * Role facts after signature, subject and validity-window checks. Fingerprints are raw 32-byte RFC
 * 7638 thumbprints. Trust remains unevaluated; there is no authorization marker or execution meaning.
 * @see https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-role-attestation-v1.md#3-verification-contract
 * @category Role attestations
 */
export interface AttestationFacts {
  /** Role-attestation profile version 1, not the npm package version. */
  readonly version: 1;
  /** Attestor protected-header kid, 1 to 128 permitted ASCII bytes. */
  readonly attestorKeyId: string;
  /** Raw 32-byte RFC 7638 thumbprint of the attestor public key. */
  readonly attestorKeyFingerprint: Uint8Array;
  /** Subject kid, 1 to 128 permitted ASCII bytes. Verification rejects equality with the attestor kid. */
  readonly subjectKeyId: string;
  /** Raw 32-byte RFC 7638 thumbprint of the subject public key. */
  readonly subjectKeyFingerprint: Uint8Array;
  /** Attested role, exactly issuer or holder. Operational enrollment remains host policy. */
  readonly role: string;
  /** Artifact StringOrURI identifier, 1 to 512 UTF-8 bytes. */
  readonly jti: string;
  /** Inclusive validity lower endpoint in integer Unix seconds. */
  readonly notBefore: number;
  /** Exclusive attestation expiry in integer Unix seconds. No clock skew applies. */
  readonly expiresAt: number;
  /** Completed verification stage only; conveys no key trust, replay reservation or execution authority. */
  readonly verification: "signature_and_window";
  /** Always not_evaluated. The caller owns trust selection and policy. */
  readonly trust: "not_evaluated";
}

/**
 * Builds the signing input of a `bap-role-attestation/1` attestation: the attestor binds a subject
 * key to the `issuer` or `holder` role for `[notBefore, expiresAt)`.
 * @see https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-role-attestation-v1.md#4-public-verification-contract
 * @returns Canonical protected and payload base64url segments for the role attestation in a success Result. Sign their exact dot-separated ASCII bytes externally. Failure is value-free { ok: false } for invalid, over-limit or mismatched inputs.
 * @category Role attestations
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { generateKeyPairSync, sign } from "node:crypto";
 * import { roleAttestation } from "@bounded-authority-protocol/verifier";
 *
 * const subject = Buffer.from(generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" }).x!, "base64url");
 * const input = roleAttestation.attestationSigningInput({
 *   keyId: "root-1", jti: "att-7", subjectKeyId: "agent-key-3", subjectPublicKey: subject,
 *   role: "holder", notBefore: 100, expiresAt: 200,
 * });
 * assert.ok(input.ok);
 * const attestor = generateKeyPairSync("ed25519");
 * const signature = sign(null, Buffer.concat([input.value.protectedSegment, Buffer.from("."), input.value.payloadSegment]), attestor.privateKey);
 * const compact = roleAttestation.assembleAttestationCompact(input.value, signature);
 * assert.ok(compact.ok);
 *
 * const decoded = roleAttestation.decodeAttestation(compact.value);
 * assert.ok(decoded.ok);
 * assert.equal(decoded.value.role, "holder");
 * assert.equal(decoded.value.verification, "not_evaluated");
 * ```
 */
export function attestationSigningInput(attestation: AttestationProducer, bounds?: Bounds): Result<SigningInput> {
  return stages.attestationSigningInput(stages.EDDSA, attestation, bounds);
}

/**
 * Joins a role-attestation signing input and a 64-byte signature into a compact JWS and re-parses
 * it. It does not verify the signature.
 * @see https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-role-attestation-v1.md#4-public-verification-contract
 * @returns Exact ASCII role-attestation compact bytes in a success Result, without signature verification. Failure is value-free { ok: false } for invalid, over-limit or mismatched inputs.
 * @category Role attestations
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { generateKeyPairSync, sign } from "node:crypto";
 * import { roleAttestation } from "@bounded-authority-protocol/verifier";
 *
 * const subject = Buffer.from(generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" }).x!, "base64url");
 * const input = roleAttestation.attestationSigningInput({
 *   keyId: "root-1", jti: "att-7", subjectKeyId: "agent-key-3", subjectPublicKey: subject,
 *   role: "holder", notBefore: 100, expiresAt: 200,
 * });
 * assert.ok(input.ok);
 * const attestor = generateKeyPairSync("ed25519");
 * const signature = sign(null, Buffer.concat([input.value.protectedSegment, Buffer.from("."), input.value.payloadSegment]), attestor.privateKey);
 * const compact = roleAttestation.assembleAttestationCompact(input.value, signature);
 * assert.ok(compact.ok);
 *
 * const decoded = roleAttestation.decodeAttestation(compact.value);
 * assert.ok(decoded.ok);
 * assert.equal(decoded.value.role, "holder");
 * assert.equal(decoded.value.verification, "not_evaluated");
 * ```
 */
export function assembleAttestationCompact(input: SigningInput, signature: Uint8Array, bounds?: Bounds): Result<Uint8Array> {
  return stages.assembleAttestationCompact(stages.EDDSA, input, signature, bounds);
}

/**
 * Parses and validates a role attestation's structure and coherent nbf/exp window, without
 * signature, historical-key-window or current-time verification (`verification: "not_evaluated"`).
 * @see https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-role-attestation-v1.md#4-public-verification-contract
 * @returns Canonical attestation claims in a success Result, with verification not_evaluated. Failure is value-free { ok: false } for invalid, over-limit or mismatched inputs.
 * @category Role attestations
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import * as api from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(api.roleAttestation.decodeAttestation(api.strUtf8("invalid")), { ok: false });
 * ```
 */
export function decodeAttestation(compact: Uint8Array, bounds?: Bounds): Result<AttestationDecoded> {
  return stages.decodeAttestation(stages.EDDSA, compact, bounds);
}

/**
 * Verifies a role attestation under the attestor key: signature, subject key id and key, no
 * self-attestation, window containment in the attestor key's validity, and `nbf <= now < exp`.
 * Facts carry `trust: "not_evaluated"`.
 * @see https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-role-attestation-v1.md#4-public-verification-contract
 * @returns Redacted AttestationFacts in a success Result after signature, subject and window checks; trust remains not_evaluated. Failure is value-free { ok: false } for invalid, over-limit or mismatched inputs.
 * @category Role attestations
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
 * import { roleAttestation, verifyGrant } from "@bounded-authority-protocol/verifier";
 *
 * const raw = (key: KeyObject): Uint8Array => Buffer.from(key.export({ format: "jwk" }).x!, "base64url");
 * const root = generateKeyPairSync("ed25519"); // the attestor, for example an organization's root key
 * const issuerKey = generateKeyPairSync("ed25519"); // the subject
 *
 * // The root key attests that "issuer-2026-10" may act as an issuer from t=1000 until t=2000.
 * const input = roleAttestation.attestationSigningInput({
 *   keyId: "root-2026",
 *   jti: "attestation-0001",
 *   subjectKeyId: "issuer-2026-10",
 *   subjectPublicKey: raw(issuerKey.publicKey),
 *   role: "issuer",
 *   notBefore: 1_000,
 *   expiresAt: 2_000,
 * });
 * assert.ok(input.ok);
 * const message = Buffer.concat([input.value.protectedSegment, Buffer.from("."), input.value.payloadSegment]);
 * const attestation = roleAttestation.assembleAttestationCompact(input.value, sign(null, message, root.privateKey));
 * assert.ok(attestation.ok);
 *
 * // The verifier supplies the attestor key it trusts (with its validity window), the subject it
 * // expects, and the time.
 * const expected = {
 *   attestor: { keyId: "root-2026", publicKey: raw(root.publicKey), validFrom: 0, validBefore: null },
 *   subjectKeyId: "issuer-2026-10",
 *   subjectPublicKey: raw(issuerKey.publicKey),
 *   now: 1_500,
 * };
 * const facts = roleAttestation.verifyAttestation(attestation.value, expected);
 * assert.ok(facts.ok);
 * assert.equal(facts.value.role, "issuer");
 * assert.equal(facts.value.verification, "signature_and_window");
 * assert.equal(facts.value.trust, "not_evaluated");
 *
 * // The window is half-open: [notBefore, expiresAt).
 * assert.deepEqual(roleAttestation.verifyAttestation(attestation.value, { ...expected, now: 2_000 }), { ok: false });
 * // A different subject key under the same key id rejects.
 * assert.deepEqual(
 *   roleAttestation.verifyAttestation(attestation.value, { ...expected, subjectPublicKey: raw(generateKeyPairSync("ed25519").publicKey) }),
 *   { ok: false },
 * );
 * // An attestation is not a grant, and a grant verifier refuses it.
 * assert.deepEqual(
 *   verifyGrant(attestation.value, { keyId: "root-2026", publicKey: raw(root.publicKey) },
 *     { issuer: "root-2026", audience: "x", evaluationTime: 1_500, clockSkew: 0 }),
 *   { ok: false },
 * );
 * ```
 */
export function verifyAttestation(compact: Uint8Array, expected: ExpectedAttestation): Result<AttestationFacts> {
  return stages.verifyAttestation(stages.EDDSA, compact, expected);
}
