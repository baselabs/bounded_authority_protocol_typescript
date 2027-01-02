/**
 * The bap-role-attestation-es256/1 profile binds a P-256 subject key to the issuer or holder role
 * for a bounded window under a trusted P-256 attestor.
 * @see https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-role-attestation-es256-v1.md
 * @module roleAttestationEs256
 */
import type { Bounds } from "./bounds.js";
import type { SigningInput } from "./compact.js";
import type { Result } from "./error.js";
import { redactedInspection } from "./redact.js";
import type * as eddsa from "./role_attestation.js";
import * as stages from "./role_attestation_stages.js";

/** A trusted attestor with a raw 65-byte uncompressed SEC1 public key. */
export type AttestorKey = eddsa.AttestorKey;

/** Expected subject, trusted attestor and caller-supplied evaluation time. */
export interface ExpectedAttestation extends eddsa.ExpectedAttestation {
  /** Trusted P-256 attestor and its half-open validity window. */
  readonly attestor: AttestorKey;
  /** Raw 65-byte uncompressed SEC1 P-256 subject key. */
  readonly subjectPublicKey: Uint8Array;
}

/** Unsigned claims for a P-256 role attestation. */
export interface AttestationProducer extends eddsa.AttestationProducer {
  /** Raw 65-byte uncompressed SEC1 P-256 subject key. */
  readonly subjectPublicKey: Uint8Array;
}

/** Canonical ES256 role-attestation segments and the exact bytes to sign. */
export interface AttestationSigningInput extends SigningInput {
  /** Selects the ES256 role-attestation assembler. */
  readonly kind: "role_attestation_es256";
  /** ASCII protected segment, a period, and the payload segment. */
  readonly message: Uint8Array;
}

/** Canonical ES256 role claims with verification unevaluated. */
export interface AttestationDecoded extends eddsa.AttestationDecoded {
  /** Wire profile version. */
  readonly version: 1;
  /** Raw 65-byte uncompressed SEC1 P-256 subject key. */
  readonly subjectPublicKey: Uint8Array;
}

/** Verified ES256 role claims with raw RFC 7638 P-256 thumbprints. */
export type AttestationFacts = eddsa.AttestationFacts;

/**
 * Produce canonical signing segments and exact signing bytes for an external ES256 signer.
 * @category Role attestations
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { roleAttestationEs256 } from "@bounded-authority-protocol/verifier";
 * const result = roleAttestationEs256.attestationSigningInput({
 *   keyId: "root", jti: "role-1", subjectKeyId: "subject",
 *   subjectPublicKey: new Uint8Array(65), role: "holder", notBefore: 10, expiresAt: 20,
 * });
 * assert.deepEqual(result, { ok: false });
 * ```
 */
export function attestationSigningInput(input: AttestationProducer, bounds?: Bounds): Result<AttestationSigningInput> {
  return stages.attestationSigningInput(stages.ES256, input, bounds);
}

/**
 * Assemble exact signing segments with a raw 64-byte low-S signature. The signature equation is
 * checked during verification.
 * @category Role attestations
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { roleAttestationEs256 } from "@bounded-authority-protocol/verifier";
 * const empty = new Uint8Array();
 * const input: roleAttestationEs256.AttestationSigningInput = {
 *   kind: "role_attestation_es256", protectedSegment: empty, payloadSegment: empty, message: empty,
 * };
 * assert.deepEqual(roleAttestationEs256.assembleAttestationCompact(input, new Uint8Array(64)), { ok: false });
 * ```
 */
export function assembleAttestationCompact(input: SigningInput, signature: Uint8Array, bounds?: Bounds): Result<Uint8Array> {
  return stages.assembleAttestationCompact(stages.ES256, input, signature, bounds);
}

/**
 * Decode the bounded, canonical ES256 role claims and signature framing.
 * @category Role attestations
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { roleAttestationEs256 } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(roleAttestationEs256.decodeAttestation(new Uint8Array()), { ok: false });
 * ```
 */
export function decodeAttestation(compact: Uint8Array, bounds?: Bounds): Result<AttestationDecoded> {
  const result = stages.decodeAttestation(stages.ES256, compact, bounds);
  if (!result.ok) return result;
  return {
    ok: true,
    value: redactedInspection({ version: 1 as const, ...result.value }, "RoleAttestation.ES256.V1.DecodedAttestation"),
  };
}

/**
 * Verify the signature, subject binding, and validity windows. The resulting facts carry
 * `trust: "not_evaluated"`.
 * @category Role attestations
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { roleAttestationEs256 } from "@bounded-authority-protocol/verifier";
 * const publicKey = new Uint8Array(65);
 * assert.deepEqual(roleAttestationEs256.verifyAttestation(new Uint8Array(), {
 *   attestor: { keyId: "root", publicKey, validFrom: 0, validBefore: null },
 *   subjectKeyId: "subject", subjectPublicKey: publicKey, now: 10,
 * }), { ok: false });
 * ```
 */
export function verifyAttestation(compact: Uint8Array, expected: ExpectedAttestation): Result<AttestationFacts> {
  return stages.verifyAttestation(stages.ES256, compact, expected);
}
