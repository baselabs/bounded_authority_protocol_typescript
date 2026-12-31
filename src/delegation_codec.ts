import { base64urlDecode, base64urlEncode } from "./base64url.js";
import { resolve, type Bounds } from "./bounds.js";
import { parseCompact, scanCompact, type SigningInput } from "./compact.js";
import { bytes, equal, exact, int, integer, string } from "./content_assertion_stages.js";
import { artifactHash, shape } from "./detached_artifact_fields.js";
import { sha256 } from "./ed25519.js";
import { assert, InvalidError } from "./error.js";
import { jcsEncode } from "./jcs.js";
import { jsonDecode, strUtf8, utf8Str, type Tagged } from "./json.js";
import { jwkDecodePublic, jwkEncodePublic, publicKeyThumbprintRaw } from "./jwk.js";
import { decodeOfflineLimits, encodeOfflineLimits, parseOfflineGrant, type Limits } from "./offline_grant_codec.js";
import { decodeGrantPayload, grantSigningInput, readGrantOperations, standardGrant, type GrantProducer, type ParsedV2Grant } from "./v2.js";

const type = "ba+cap-delegated";
const text = (value: string): Tagged => ({ t: "string", v: strUtf8(value) });

/** The exact signed fields for a delegated major-2 grant. */
export interface Grant extends Omit<GrantProducer, "keyId"> {
  /** Exact grant compact signed by the previous issuer or holder. */
  readonly parentCompact: Uint8Array;
  /** Raw public key of the parent holder signing a child. */
  readonly signerPublicKey: Uint8Array;
  /** Remaining delegated depth on a link, or verified path depth in facts. */
  readonly depth: number;
  /** Signed offline ceilings when the child has them. */
  readonly offline: Limits | null;
}

/** @internal */
export interface ParsedDelegation extends ParsedV2Grant {
  /** SHA-256 of the exact parent compact. */
  readonly parentDigest: Uint8Array;
  /** Raw public key of the parent holder signing a child. */
  readonly signerPublicKey: Uint8Array;
  /** Remaining delegated depth on a link, or verified path depth in facts. */
  readonly depth: number;
  /** Signed offline ceilings and withdrawal age, when present. */
  readonly limits: Limits | null;
}

/** @internal */
export function parseDelegatedGrant(compact: Uint8Array, b: Bounds): ParsedDelegation {
  assert(compact instanceof Uint8Array && resolve(b, "decoded_segment_bytes") >= 64, "delegation: compact bytes");
  scanCompact(compact, b);
  const segments = parseCompact(compact, b);
  const h = exact(jsonDecode(segments.protectedBytes, b), ["alg", "jwk", "typ"]);
  assert(string(h.v.get("alg")) === "EdDSA" && string(h.v.get("typ")) === type &&
    equal(jcsEncode(h, b), segments.protectedBytes), "delegation: canonical header");
  const jwk = jwkDecodePublic(jcsEncode(h.v.get("jwk")!, b), b);
  assert(jwk.ok, "delegation: signer key");
  const signerPublicKey = jwk.value;
  const signerId = utf8Str(base64urlEncode(publicKeyThumbprintRaw(signerPublicKey)));
  const p = jsonDecode(segments.payloadBytes, b);
  assert(p.t === "object" && equal(jcsEncode(p, b), segments.payloadBytes), "delegation: canonical payload");
  const parentDigest = base64urlDecode(strUtf8(string(p.v.get("ba_dlg"))), 32);
  artifactHash(parentDigest);
  const depth = int(p.v.get("ba_depth"));
  assert(depth >= 0 && depth <= 16, "delegation: depth");
  const offline = p.v.get("ba_offline");
  const fields = new Map(p.v);
  for (const field of ["ba_dlg", "ba_depth", "ba_offline"]) fields.delete(field);
  const ordinary: Tagged = { t: "object", v: fields };
  const decoded = decodeGrantPayload(ordinary, b, signerId);
  const limits = offline === undefined ? null : decodeOfflineLimits(offline, decoded.issuedAt, decoded.expiresAt, decoded.audiences.length, b);
  return { segments, decoded, operations: readGrantOperations(ordinary, b), parentDigest, signerPublicKey, depth, limits };
}

/** @internal */
export function parseRootGrant(compact: Uint8Array, bounds: Bounds): ParsedV2Grant & { readonly limits: Limits | null } {
  assert(compact instanceof Uint8Array, "root grant: compact bytes");
  try {
    return { ...standardGrant(compact, bounds), limits: null };
  } catch (error) {
    if (!(error instanceof InvalidError)) throw error;
    return parseOfflineGrant(compact, bounds);
  }
}

/** @internal */
export function prepareDelegatedGrant(value: Grant, b: Bounds): SigningInput {
  shape(value, ["parentCompact", "signerPublicKey", "issuer", "grantId", "audiences", "issuedAt", "notBefore", "expiresAt",
    "holderThumbprint", "operations", "depth", "offline"]);
  const { parentCompact, signerPublicKey, depth, offline, ...ordinary } = value;
  assert(parentCompact instanceof Uint8Array, "delegation: parent compact bytes");
  scanCompact(parentCompact, b);
  bytes(signerPublicKey, 32);
  integer(depth, b);
  assert(depth >= 0 && depth <= 16, "delegation: depth");
  const standard = grantSigningInput({ ...ordinary, keyId: utf8Str(base64urlEncode(publicKeyThumbprintRaw(signerPublicKey))) }, b);
  assert(standard.ok, "delegation: inherited grant fields");
  const jwk = jsonDecode(jwkEncodePublic(signerPublicKey, b), b);
  const maxDecoded = resolve(b, "decoded_segment_bytes");
  const payload = jsonDecode(base64urlDecode(standard.value.payloadSegment, maxDecoded), b);
  assert(payload.t === "object", "delegation: grant payload");
  const fields = new Map(payload.v);
  fields.set("ba_dlg", text(utf8Str(base64urlEncode(sha256(parentCompact)))));
  fields.set("ba_depth", { t: "int", v: depth });
  if (offline !== null) fields.set("ba_offline", encodeOfflineLimits(offline, ordinary.issuedAt, ordinary.expiresAt, ordinary.audiences.length, b));
  const header: Tagged = { t: "object", v: new Map([["alg", text("EdDSA")], ["typ", text(type)], ["jwk", jwk]]) };
  const hb = jcsEncode(header, b), pb = jcsEncode({ t: "object", v: fields }, b);
  assert(Math.max(hb.length, pb.length, 64) <= maxDecoded, "delegation: decoded segments");
  // The produced extended objects must meet decoder bounds as well as encoder bounds.
  jsonDecode(hb, b);
  jsonDecode(pb, b);
  const protectedSegment = base64urlEncode(hb), payloadSegment = base64urlEncode(pb);
  assert(Math.max(protectedSegment.length, payloadSegment.length, 86) <= resolve(b, "encoded_segment_bytes") &&
    protectedSegment.length + payloadSegment.length + 88 <= resolve(b, "compact_bytes"), "delegation: compact bounds");
  return { kind: "delegated_grant", protectedSegment, payloadSegment };
}
