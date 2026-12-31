import { base64urlDecode, base64urlEncode } from "./base64url.js";
import { resolve, type Bounds } from "./bounds.js";
import { parseCompact, scanCompact, type SigningInput } from "./compact.js";
import { equal, exact, int, integer, parseHeader, string } from "./content_assertion_stages.js";
import { shape } from "./detached_artifact_fields.js";
import { assert } from "./error.js";
import { jcsEncode } from "./jcs.js";
import { jsonDecode, strUtf8, type Tagged } from "./json.js";
import { decodeGrantPayload, grantSigningInput as standardInput, readGrantOperations, type GrantProducer, type ParsedV2Grant } from "./v2.js";

const OFFLINE_TYPE = "ba+cap-offline";
const FIELDS = ["cnt", "cur", "fresh", "max", "win"];
const MAX_EXPOSURE = 9_223_372_036_854_775_807n;

/**
 * Issuer-signed ceilings and withdrawal-evidence freshness for an offline grant.
 * @category Offline grants
 */
export interface Limits {
  /** Maximum count per matched audience. */
  readonly count: number;
  /** Three uppercase ASCII letters naming the minor-unit currency. */
  readonly currency: string;
  /** Maximum minor-unit value of one use. */
  readonly value: number;
  /** Exclusive offline window end in Unix seconds. */
  readonly windowEnd: number;
  /** Maximum age of withdrawal evidence in seconds. */
  readonly freshness: number;
}

function validateLimits(limits: Limits, issuedAt: number, expiresAt: number, audiences: number, bounds: Bounds): void {
  shape(limits, ["count", "currency", "value", "windowEnd", "freshness"]);
  for (const positive of [limits.count, limits.value, limits.freshness]) {
    integer(positive, bounds);
    assert(positive > 0, "offline grant: positive limits");
  }
  integer(limits.windowEnd, bounds);
  assert(issuedAt < limits.windowEnd && limits.windowEnd <= expiresAt, "offline grant: window");
  assert(typeof limits.currency === "string" && limits.currency.length === 3 && !/[^A-Z]/.test(limits.currency), "offline grant: currency");
  assert(BigInt(limits.count) * BigInt(limits.value) * BigInt(audiences) <= MAX_EXPOSURE, "offline grant: exposure");
}

/** @internal */
export function decodeOfflineLimits(value: Tagged, issuedAt: number, expiresAt: number, audiences: number, b: Bounds): Limits {
  const fields = exact(value, FIELDS).v;
  const limits = {
    count: int(fields.get("cnt")), currency: string(fields.get("cur")), freshness: int(fields.get("fresh")),
    value: int(fields.get("max")), windowEnd: int(fields.get("win")),
  };
  validateLimits(limits, issuedAt, expiresAt, audiences, b);
  return limits;
}

const wireString = (value: string): Tagged => ({ t: "string", v: strUtf8(value) });
const wireInt = (value: number): Tagged => ({ t: "int", v: value });

/** @internal */
export function encodeOfflineLimits(limits: Limits, issuedAt: number, expiresAt: number, audiences: number, b: Bounds): Tagged {
  validateLimits(limits, issuedAt, expiresAt, audiences, b);
  return { t: "object", v: new Map([["cnt", wireInt(limits.count)], ["cur", wireString(limits.currency)],
    ["fresh", wireInt(limits.freshness)], ["max", wireInt(limits.value)], ["win", wireInt(limits.windowEnd)]]) };
}

function claims(protectedBytes: Uint8Array, payloadBytes: Uint8Array, b: Bounds) {
  const header = parseHeader(protectedBytes, b);
  assert(header.alg === "EdDSA" && header.typ === OFFLINE_TYPE && !/[^A-Za-z0-9._~-]/.test(header.keyId), "offline grant: profile and key id");
  const payload = jsonDecode(payloadBytes, b);
  assert(payload.t === "object" && equal(jcsEncode(payload, b), payloadBytes), "offline grant: canonical payload");
  const offline = payload.v.get("ba_offline");
  assert(offline !== undefined, "offline grant: missing limits");
  const fields = new Map(payload.v);
  fields.delete("ba_offline");
  const ordinary: Tagged = { t: "object", v: fields };
  const decoded = decodeGrantPayload(ordinary, b, header.keyId);
  const limits = decodeOfflineLimits(offline, decoded.issuedAt, decoded.expiresAt, decoded.audiences.length, b);
  return { decoded, limits, operations: readGrantOperations(ordinary, b) };
}

/** @internal */
export function parseOfflineGrant(compact: Uint8Array, b: Bounds): ParsedV2Grant & { readonly limits: Limits } {
  assert(compact instanceof Uint8Array, "offline grant: compact bytes");
  scanCompact(compact, b);
  assert(resolve(b, "decoded_segment_bytes") >= 64, "offline grant: signature segment bound");
  const segments = parseCompact(compact, b);
  return { segments, ...claims(segments.protectedBytes, segments.payloadBytes, b) };
}

/** @internal */
export function produceOfflineGrant(grant: GrantProducer, limits: Limits, b: Bounds): SigningInput {
  const ordinary = standardInput(grant, b);
  assert(ordinary.ok, "offline grant: grant producer fields");
  const decodedLimit = resolve(b, "decoded_segment_bytes");
  const header = jsonDecode(base64urlDecode(ordinary.value.protectedSegment, decodedLimit), b);
  const payload = jsonDecode(base64urlDecode(ordinary.value.payloadSegment, decodedLimit), b);
  assert(header.t === "object" && payload.t === "object", "offline grant: signing segments");
  const headerFields = new Map(header.v), payloadFields = new Map(payload.v);
  headerFields.set("typ", wireString(OFFLINE_TYPE));
  payloadFields.set("ba_offline", encodeOfflineLimits(limits, grant.issuedAt, grant.expiresAt, grant.audiences.length, b));
  const protectedBytes = jcsEncode({ t: "object", v: headerFields }, b), payloadBytes = jcsEncode({ t: "object", v: payloadFields }, b);
  assert(protectedBytes.length <= decodedLimit && payloadBytes.length <= decodedLimit, "offline grant: decoded segments");
  const protectedSegment = base64urlEncode(protectedBytes), payloadSegment = base64urlEncode(payloadBytes);
  assert(Math.max(protectedSegment.length, payloadSegment.length, 86) <= resolve(b, "encoded_segment_bytes") &&
    protectedSegment.length + payloadSegment.length + 88 <= resolve(b, "compact_bytes"), "offline grant: compact bounds");
  claims(protectedBytes, payloadBytes, b);
  return { kind: "offline_grant", protectedSegment, payloadSegment };
}
