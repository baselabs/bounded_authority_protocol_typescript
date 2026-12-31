import { digestEqual } from "#crypto";
import { base64urlEncode } from "./base64url.js";
import { resolve, type Bounds } from "./bounds.js";
import { assembleSegments, type SigningInput } from "./compact.js";
import {
  bounded, bytes, checkAssemblyBounds, digest, EDDSA, equal, exact, identifier, int,
  integer, kid, object, parseFraming, parseHeader, string, validateHistoricalKey,
} from "./content_assertion_stages.js";
import { sha256 } from "./ed25519.js";
import { assert, trying, type Result } from "./error.js";
import { jcsEncode } from "./jcs.js";
import { jsonDecode, strUtf8, type Tagged } from "./json.js";
import { publicKeyThumbprintRaw } from "./jwk.js";
import { redacted, redactedInspection } from "./redact.js";
import type { HistoricalPublicKey } from "./v1.js";

const TYPE = "ba+signed-response";
const BODY_PREFIX = strUtf8("BAP1-RESPONSE-BODY\0");
const CLAIMS = ["v", "iss", "aud", "iat", "status", "request_digest", "body_digest", "context_digest", "provenance"];
const RESPONSE = ["responderKeyId", "iss", "aud", "iat", "status", "requestDigest", "content", "contextDigest", "provenance"];

/**
 * Producer fields for one signed HTTP response.
 * @category Signed HTTP responses
 */
export interface SignedResponse {
  /** Public key ID enrolled for the responder. */
  readonly responderKeyId: string;
  /** Responder identity. */
  readonly iss: string;
  /** Requester identity. */
  readonly aud: string;
  /** Signature issuance time in Unix seconds. */
  readonly iat: number;
  /** Final HTTP status from 200 through 599. */
  readonly status: number;
  /** Nonzero raw 32-byte identity of the authenticated request. */
  readonly requestDigest: Uint8Array;
  /** Exact content bytes before content coding. */
  readonly content: Uint8Array;
  /** Nonzero raw 32-byte identity of the host context. */
  readonly contextDigest: Uint8Array;
  /** Up to eight distinct opaque tokens in signed order. */
  readonly provenance: readonly string[];
}

/**
 * Trusted responder and expected bindings from the caller's current exchange.
 * @category Signed HTTP responses
 */
export interface ExpectedSignedResponse {
  /** Independently enrolled responder key and issuance window. */
  readonly responder: HistoricalPublicKey;
  /** Expected responder identity. */
  readonly issuer: string;
  /** Expected requester identity. */
  readonly audience: string;
  /** Raw nonzero request digest pinned by the caller. */
  readonly requestDigest: Uint8Array;
  /** Observed final HTTP status. */
  readonly status: number;
  /** Exact received content after removing content coding. */
  readonly content: Uint8Array;
  /** Raw nonzero host-context digest pinned by the caller. */
  readonly contextDigest: Uint8Array;
  /** Optional tighter ceilings. */
  readonly bounds?: Bounds;
}

/**
 * Claims carried by a signed HTTP response.
 * @category Signed HTTP responses
 */
export type ResponseClaims = Omit<SignedResponse, "content"> & {
  /** Wire version. */
  readonly version: 1;
  /** Raw 32-byte digest of the exact HTTP content. */
  readonly bodyDigest: Uint8Array;
};

/**
 * Bounded response claims parsed without verifying the signature.
 * @category Signed HTTP responses
 */
export interface DecodedSignedResponse extends ResponseClaims {
  /** Decoding makes no verification claim. */
  readonly verification: "not_evaluated";
}

/**
 * Verified signature and response bindings. Inspection redacts values.
 * @category Signed HTTP responses
 */
export interface SignedResponseFacts extends ResponseClaims {
  /** Raw RFC 7638 thumbprint of the caller's responder key. */
  readonly responderKeyFingerprint: Uint8Array;
  /** Raw SHA-256 of the exact received response compact. */
  readonly digest: Uint8Array;
  /** Signature, time containment, and caller-supplied bindings match. */
  readonly verification: "signature_and_binding";
  /** The caller owns trust policy. */
  readonly trust: "not_evaluated";
}

function shape(input: unknown, required: readonly string[], optional?: string): void {
  object(input);
  const fields = Reflect.ownKeys(input);
  assert(required.every(key => Object.hasOwn(input, key)) &&
    fields.every(key => typeof key === "string" && (key === optional || required.includes(key))), "signed response: members");
}

function validStatus(status: unknown): void {
  assert(typeof status === "number" && Number.isInteger(status) && status >= 200 && status <= 599,
    "signed response: status");
}

function nonzero(value: unknown): void {
  bytes(value, 32);
  assert(value.some(byte => byte !== 0), "signed response: zero digest");
}

function validateContent(content: unknown, b: Bounds): asserts content is Uint8Array {
  assert(content instanceof Uint8Array && content.length <= resolve(b, "response_body_bytes"), "signed response: content");
}

function validateProvenance(value: unknown): void {
  assert(Array.isArray(value) && value.length <= 8, "signed response: provenance count");
  for (const token of value) {
    assert(typeof token === "string" && token.length >= 1 && token.length <= 256 && !/[^A-Za-z0-9._~:@/+=-]/.test(token),
      "signed response: provenance token");
  }
  assert(new Set(value).size === value.length, "signed response: duplicate provenance");
}

function validateClaims(claims: Omit<ResponseClaims, "version" | "bodyDigest">, b: Bounds): void {
  kid(claims.responderKeyId, b);
  assert(!/[^A-Za-z0-9._~-]/.test(claims.responderKeyId), "signed response: key id");
  identifier(claims.iss, b);
  identifier(claims.aud, b);
  integer(claims.iat, b);
  validStatus(claims.status);
  nonzero(claims.requestDigest);
  nonzero(claims.contextDigest);
  validateProvenance(claims.provenance);
}

const taggedString = (value: string): Tagged => ({ t: "string", v: strUtf8(value) });
const taggedInt = (value: number): Tagged => ({ t: "int", v: value });
const taggedDigest = (value: Uint8Array): Tagged => ({ t: "string", v: base64urlEncode(value) });
const taggedObject = (fields: Record<string, Tagged>): Tagged => ({ t: "object", v: new Map(Object.entries(fields)) });

function parse(compact: Uint8Array, b: Bounds) {
  const segments = parseFraming(compact, b);
  const header = parseHeader(segments.protectedBytes, b);
  assert(header.alg === "EdDSA" && header.typ === TYPE, "signed response: profile");
  const payload = exact(jsonDecode(segments.payloadBytes, b), CLAIMS);
  assert(int(payload.v.get("v")) === 1 && equal(jcsEncode(payload, b), segments.payloadBytes), "signed response: canonical payload");
  const provenance = payload.v.get("provenance");
  assert(provenance?.t === "array", "signed response: provenance array");
  const claims: ResponseClaims = {
    version: 1, responderKeyId: header.keyId, iss: string(payload.v.get("iss")), aud: string(payload.v.get("aud")),
    iat: int(payload.v.get("iat")), status: int(payload.v.get("status")), requestDigest: digest(payload.v.get("request_digest")),
    bodyDigest: digest(payload.v.get("body_digest")), contextDigest: digest(payload.v.get("context_digest")),
    provenance: provenance.v.map(string),
  };
  validateClaims(claims, b);
  return { segments, claims };
}

/** @internal */
export function hashBody(content: Uint8Array): Uint8Array {
  return sha256(BODY_PREFIX, content);
}

/**
 * Hashes the exact bounded HTTP content, including empty content, in the response body domain.
 * @category Signed HTTP responses
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { signedResponse } from "@bounded-authority-protocol/verifier";
 * const digest = signedResponse.bodyDigest(new Uint8Array());
 * assert.ok(digest.ok);
 * assert.equal(digest.value.length, 32);
 * ```
 */
export function bodyDigest(content: Uint8Array, bounds?: Bounds): Result<Uint8Array> {
  return trying(() => {
    validateContent(content, bounded(bounds));
    return hashBody(content);
  });
}

/**
 * Produces canonical JWS segments for signing with an external Ed25519 key.
 * @category Signed HTTP responses
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { signedResponse } from "@bounded-authority-protocol/verifier";
 * const digest = new Uint8Array(32).fill(1);
 * const prepared = signedResponse.responseSigningInput({ responderKeyId: "responder", iss: "responder",
 *   aud: "requester", iat: 10, status: 204, requestDigest: digest, contextDigest: digest,
 *   content: new Uint8Array(), provenance: [] });
 * assert.ok(prepared.ok);
 * assert.equal(prepared.value.kind, "signed_response");
 * ```
 */
export function responseSigningInput(response: SignedResponse, bounds?: Bounds): Result<SigningInput> {
  return trying(() => {
    const b = bounded(bounds);
    shape(response, RESPONSE);
    validateClaims(response, b);
    validateContent(response.content, b);
    const header = taggedObject({ alg: taggedString("EdDSA"), kid: taggedString(response.responderKeyId), typ: taggedString(TYPE) });
    const payload = taggedObject({
      v: taggedInt(1), iss: taggedString(response.iss), aud: taggedString(response.aud), iat: taggedInt(response.iat),
      status: taggedInt(response.status), request_digest: taggedDigest(response.requestDigest),
      body_digest: taggedDigest(hashBody(response.content)), context_digest: taggedDigest(response.contextDigest),
      provenance: { t: "array", v: response.provenance.map(taggedString) },
    });
    const protectedBytes = jcsEncode(header, b);
    const payloadBytes = jcsEncode(payload, b);
    jsonDecode(protectedBytes, b);
    jsonDecode(payloadBytes, b);
    const protectedSegment = base64urlEncode(protectedBytes);
    const payloadSegment = base64urlEncode(payloadBytes);
    checkAssemblyBounds(protectedSegment.length, payloadSegment.length, b);
    return { kind: "signed_response", protectedSegment, payloadSegment };
  });
}

/**
 * Assembles this profile's exact JWS segments and a canonical raw Ed25519 signature.
 * @category Signed HTTP responses
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { signedResponse } from "@bounded-authority-protocol/verifier";
 * const empty = new Uint8Array();
 * assert.deepEqual(signedResponse.assembleCompact({ kind: "signed_response", protectedSegment: empty,
 *   payloadSegment: empty }, new Uint8Array(64)), { ok: false });
 * ```
 */
export function assembleCompact(input: SigningInput, signature: Uint8Array, bounds?: Bounds): Result<Uint8Array> {
  return trying(() => {
    const b = bounded(bounds);
    shape(input, ["kind", "protectedSegment", "payloadSegment"]);
    assert(input.kind === "signed_response" && input.protectedSegment instanceof Uint8Array && input.payloadSegment instanceof Uint8Array,
      "signed response: signing input");
    bytes(signature, 64);
    checkAssemblyBounds(input.protectedSegment.length, input.payloadSegment.length, b);
    const compact = assembleSegments(input, signature);
    assert(compact.ok, "signed response: assembly");
    parse(compact.value, b);
    return compact.value;
  });
}

/**
 * Decodes canonical profile claims for diagnostics.
 * @category Signed HTTP responses
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { signedResponse, strUtf8 } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(signedResponse.decodeResponse(strUtf8("response")), { ok: false });
 * ```
 */
export function decodeResponse(compact: Uint8Array, bounds?: Bounds): Result<DecodedSignedResponse> {
  return trying(() => redactedInspection({ ...parse(compact, bounded(bounds)).claims, verification: "not_evaluated" as const },
    "SignedResponse.V1.DecodedSignedResponse"));
}

/**
 * Hashes the received compact after validating its profile and canonical structure.
 * @category Signed HTTP responses
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { signedResponse, strUtf8 } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(signedResponse.responseDigest(strUtf8("response")), { ok: false });
 * ```
 */
export function responseDigest(compact: Uint8Array, bounds?: Bounds): Result<Uint8Array> {
  return trying(() => {
    parse(compact, bounded(bounds));
    return sha256(compact);
  });
}

/**
 * Verifies the response with the caller's enrolled key, expected bindings, and observed content.
 * @category Signed HTTP responses
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { signedResponse } from "@bounded-authority-protocol/verifier";
 * const empty = new Uint8Array();
 * const digest = new Uint8Array(32).fill(1);
 * assert.deepEqual(signedResponse.verifyResponse(empty, { issuer: "responder", audience: "requester", status: 204,
 *   responder: { keyId: "responder", publicKey: new Uint8Array(32), validFrom: 0, validBefore: null },
 *   requestDigest: digest, contextDigest: digest, content: empty }), { ok: false });
 * ```
 */
export function verifyResponse(compact: Uint8Array, expected: ExpectedSignedResponse): Result<SignedResponseFacts> {
  return verifyResponseWithBodyHash(compact, expected, hashBody);
}

/** @internal */
export function verifyResponseWithBodyHash(compact: Uint8Array, expected: ExpectedSignedResponse,
  bodyHash: typeof hashBody): Result<SignedResponseFacts> {
  return trying(() => {
    shape(expected, ["responder", "issuer", "audience", "requestDigest", "status", "content", "contextDigest"], "bounds");
    const b = bounded(expected.bounds);
    const key = expected.responder;
    shape(key, ["keyId", "publicKey", "validFrom", "validBefore"]);
    validateHistoricalKey(key, b, EDDSA);
    assert(!/[^A-Za-z0-9._~-]/.test(key.keyId), "signed response: key id");
    identifier(expected.issuer, b);
    identifier(expected.audience, b);
    validStatus(expected.status);
    nonzero(expected.requestDigest);
    nonzero(expected.contextDigest);
    validateContent(expected.content, b);
    const { segments, claims } = parse(compact, b);
    assert(claims.responderKeyId === key.keyId && claims.iss === expected.issuer && claims.aud === expected.audience &&
      claims.status === expected.status && digestEqual(claims.requestDigest, expected.requestDigest) &&
      digestEqual(claims.contextDigest, expected.contextDigest), "signed response: expected bindings");
    assert(key.validFrom <= claims.iat && (key.validBefore === null || claims.iat < key.validBefore), "signed response: key window");
    assert(EDDSA.verify(segments.signingInput, segments.signature, key.publicKey), "signed response: signature");
    assert(digestEqual(claims.bodyDigest, bodyHash(expected.content)), "signed response: body binding");
    return redacted({ ...claims, responderKeyFingerprint: publicKeyThumbprintRaw(key.publicKey), digest: sha256(compact),
      verification: "signature_and_binding" as const, trust: "not_evaluated" as const }, "SignedResponse.V1.SignedResponseFacts");
  });
}
