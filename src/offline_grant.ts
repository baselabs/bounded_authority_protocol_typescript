/**
 * Canonical major-2 grants with signed offline use limits.
 * @module offlineGrant
 */
import { coerceBounds, MAXIMUM_BOUNDS, resolve, type Bounds } from "./bounds.js";
import { assembleSegments, type SigningInput } from "./compact.js";
import { bytes, object } from "./content_assertion_stages.js";
import { shape } from "./detached_artifact_fields.js";
import { assert, trying, type Result } from "./error.js";
import { sha256 } from "./ed25519.js";
import type { EnvelopeFacts as StandardEnvelopeFacts, GrantDecoded, GrantFacts, KeyLocator } from "./facts.js";
import { parseOfflineGrant, produceOfflineGrant, type Limits } from "./offline_grant_codec.js";
import { redacted, redactedInspection } from "./redact.js";
import { checkHttpEnvelope, verifyParsedGrant, type ExpectedGrant, type ExpectedRequest, type GrantProducer, type Selector, type TrustedIssuer } from "./v2.js";

export type { Limits } from "./offline_grant_codec.js";
const GRANT_FIELDS = ["keyId", "issuer", "grantId", "audiences", "issuedAt", "notBefore", "expiresAt", "holderThumbprint", "operations", "limits"];

/**
 * Major-2 issuer signing fields with the closed offline extension.
 * @category Offline grants
 */
export interface Grant extends GrantProducer {
  /** Ceilings for offline use of this grant. */
  readonly limits: Limits;
}

/**
 * Parsed major-2 grant claims and typed operations.
 * @category Offline grants
 */
export interface OfflineGrantClaims extends GrantDecoded {
  /** Exact major-2 wire version. */
  readonly version: 2;
  /** Operations and selectors carried by the presented grant. */
  readonly operations: readonly DecodedOperation[];
}

/**
 * Parsed name and selectors for one operation.
 * @category Offline grants
 */
export interface DecodedOperation {
  /** Operation identifier. */
  readonly name: string;
  /** Conjunction of the operation's signed constraints. */
  readonly selectors: readonly Selector[];
}

/**
 * Structurally valid offline claims whose signatures are unevaluated.
 * @category Offline grants
 */
export interface DecodedGrant {
  /** Presented grant claims and selectors. */
  readonly grant: OfflineGrantClaims;
  /** Presented offline ceilings. */
  readonly limits: Limits;
}

/**
 * Verified major-2 grant facts and its signed offline window.
 * @category Offline grants
 */
export interface Facts {
  /** Signature and scope facts with authorization unevaluated. */
  readonly grant: GrantFacts;
  /** Exclusive end of offline use, applied by the host without skew. */
  readonly windowEnd: number;
}

/**
 * One signed offline counter scope and its use limits.
 * @category Offline grants
 */
export interface PathEntry {
  /** Raw SHA-256 of the exact signed grant compact. */
  readonly digest: Uint8Array;
  /** Maximum count per matched audience. */
  readonly count: number;
  /** Maximum minor-unit value of one use. */
  readonly value: number;
}

/**
 * Verified request bindings and offline counter scope. Host authorization remains unevaluated.
 * @category Offline grants
 */
export interface EnvelopeFacts {
  /** Authenticated major-2 grant and standard HTTP holder proof bindings. */
  readonly envelope: StandardEnvelopeFacts;
  /** Exclusive offline window end, applied by the host without skew. */
  readonly windowEnd: number;
  /** Root use counter keyed by the same digest used for delegated reservations. */
  readonly offlinePath: readonly [PathEntry];
}

/**
 * Produces exact JWS signing segments for an offline grant.
 * @category Offline grants
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { offlineGrant } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(offlineGrant.grantSigningInput({} as offlineGrant.Grant), { ok: false });
 * ```
 */
export function grantSigningInput(grant: Grant, bounds: Bounds = MAXIMUM_BOUNDS): Result<SigningInput> {
  return trying(() => {
    shape(grant, GRANT_FIELDS);
    const { limits, ...ordinary } = grant;
    return produceOfflineGrant(ordinary, limits, coerceBounds(bounds));
  });
}

/**
 * Assembles and validates an offline grant from its supplied raw Ed25519 signature.
 * @category Offline grants
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { offlineGrant, type SigningInput } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(offlineGrant.assembleCompact({} as SigningInput, new Uint8Array(64)), { ok: false });
 * ```
 */
export function assembleCompact(input: SigningInput, signature: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => {
    shape(input, ["kind", "protectedSegment", "payloadSegment"]);
    const b = coerceBounds(bounds);
    bytes(signature, 64);
    assert(input.kind === "offline_grant" && input.protectedSegment instanceof Uint8Array &&
      input.payloadSegment instanceof Uint8Array, "offline grant: signing input");
    assert(Math.max(input.protectedSegment.length, input.payloadSegment.length, 86) <= resolve(b, "encoded_segment_bytes") &&
      input.protectedSegment.length + input.payloadSegment.length + 88 <= resolve(b, "compact_bytes"), "offline grant: compact bounds");
    const compact = assembleSegments(input, signature);
    assert(compact.ok, "offline grant: assembly");
    parseOfflineGrant(compact.value, b);
    return compact.value;
  });
}

/**
 * Decodes offline claims and signed limits for diagnostics.
 * @category Offline grants
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { offlineGrant } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(offlineGrant.decodeGrant(new Uint8Array()), { ok: false });
 * ```
 */
export function decodeGrant(compact: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<DecodedGrant> {
  return trying(() => {
    const parsed = parseOfflineGrant(compact, coerceBounds(bounds));
    const operations = [...parsed.operations].map(([name, selectors]) => ({ name, selectors }));
    return redactedInspection({ grant: { ...parsed.decoded, version: 2, operations }, limits: parsed.limits }, "OfflineGrant.DecodedGrant");
  });
}

/**
 * Returns an untrusted key ID for finding independently enrolled issuer keys.
 * @category Offline grants
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { offlineGrant } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(offlineGrant.untrustedKeyLocator(new Uint8Array()), { ok: false });
 * ```
 */
export function untrustedKeyLocator(compact: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<KeyLocator> {
  return trying(() => ({ keyId: parseOfflineGrant(compact, coerceBounds(bounds)).decoded.keyId, trust: "not_evaluated" }));
}

/**
 * Verifies an offline grant against an independently trusted issuer and expected context.
 * @category Offline grants
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { offlineGrant, v2 } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(offlineGrant.verifyGrant(new Uint8Array(), {} as v2.TrustedIssuer, {} as v2.ExpectedGrant), { ok: false });
 * ```
 */
export function verifyGrant(compact: Uint8Array, trusted: TrustedIssuer, expected: ExpectedGrant): Result<Facts> {
  return trying(() => {
    object(expected);
    const b = coerceBounds(expected.bounds === undefined ? MAXIMUM_BOUNDS : expected.bounds);
    const parsed = parseOfflineGrant(compact, b);
    const facts = verifyParsedGrant(parsed, trusted, expected, b);
    return redacted({ grant: redacted(facts, "V2.GrantFacts"), windowEnd: parsed.limits.windowEnd }, "OfflineGrant.Facts");
  });
}

/**
 * Verifies a standard HTTP holder proof over an offline grant and returns its counter scope.
 * @category Offline grants
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { offlineGrant, v2 } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(offlineGrant.checkEnvelope(new Uint8Array(), new Uint8Array(), {} as v2.ExpectedRequest), { ok: false });
 * ```
 */
export function checkEnvelope(grant: Uint8Array, proof: Uint8Array, expected: ExpectedRequest): Result<EnvelopeFacts> {
  return trying(() => {
    object(expected);
    const b = coerceBounds(expected.bounds === undefined ? MAXIMUM_BOUNDS : expected.bounds);
    const parsed = parseOfflineGrant(grant, b);
    const result = checkHttpEnvelope(grant, proof, { ...expected, bounds: b }, () => parsed);
    assert(result.ok, "offline grant: envelope");
    const { count, value, windowEnd } = parsed.limits;
    return redacted({ envelope: result.value, windowEnd, offlinePath: [{ digest: sha256(grant), count, value }] as const },
      "OfflineGrant.EnvelopeFacts");
  });
}
