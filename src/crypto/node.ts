// The node:crypto backend (contract: ./backend.ts). These are the bodies that lived in ../ed25519.ts and
// ../es256.ts through 0.6.0, moved without a behavior change. This is the only module in the package
// that imports node:crypto (test/decoupling.test.ts) or uses Buffer.
import { constants, createHash, createPublicKey, timingSafeEqual, verify as verifySig, type Hash, type KeyObject } from "node:crypto";
import { base64urlEncode } from "../base64url.js";
import { utf8Str } from "../json.js";
import { checkedParts } from "./parts.js";
import type { BackendId, BackendPublicKey, HashSnapshot } from "./types.js";

/** @internal */
export const BACKEND_ID: BackendId = "node";

const asKeyObject = (key: BackendPublicKey): KeyObject => key as unknown as KeyObject;
const asBackendKey = (key: KeyObject): BackendPublicKey => key as unknown as BackendPublicKey;

/** @internal */
export function sha256(...parts: Uint8Array[]): Uint8Array {
  const h = createHash("sha256");
  for (const p of checkedParts(parts)) h.update(Buffer.from(p.buffer, p.byteOffset, p.byteLength));
  return new Uint8Array(h.digest());
}

/** @internal */
export function sha256Concat(parts: readonly Uint8Array[]): Uint8Array {
  const h = createHash("sha256");
  for (const p of checkedParts(parts)) h.update(Buffer.from(p.buffer, p.byteOffset, p.byteLength));
  return new Uint8Array(h.digest());
}

function snapshot(hash: Hash): HashSnapshot {
  return {
    copy: () => snapshot(hash.copy()),
    update: chunk => { hash.update(chunk); },
    digest: () => new Uint8Array(hash.digest()),
  };
}

/** @internal */
export function sha256Snapshot(): HashSnapshot {
  return snapshot(createHash("sha256"));
}

// The SPKI DER for an Ed25519 public key: SEQUENCE { AlgId, BIT STRING <32 raw bytes> }. The 12-byte
// prefix is the RFC 8410 SubjectPublicKeyInfo header for Ed25519.
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/** @internal */
export function ed25519Key(raw32: Uint8Array): BackendPublicKey {
  return asBackendKey(createPublicKey({ key: Buffer.concat([SPKI_PREFIX, Buffer.from(raw32)]), format: "der", type: "spki" }));
}

// OpenSSL's Ed25519 verify computes the cofactorless equation (RFC 8032 section 5.1.7 without the
// cofactor), which is what rule S1 requires.
/** @internal */
export function ed25519Cofactorless(key: BackendPublicKey, message: Uint8Array, sig64: Uint8Array): boolean {
  return verifySig(undefined, Buffer.from(message), asKeyObject(key), Buffer.from(sig64));
}

// Imported through the key's EC JWK spelling; OpenSSL validates the point again (defense in depth). The
// width and the 0x04 prefix are checked first: the JWK spelling carries only x and y, so a hybrid
// (0x06/0x07) or any other prefix would otherwise import as the same point.
/** @internal */
export function p256Key(rawSec1_65: Uint8Array): BackendPublicKey {
  if (!(rawSec1_65 instanceof Uint8Array) || rawSec1_65.length !== 65 || rawSec1_65[0] !== 0x04) {
    throw new TypeError("node backend: uncompressed SEC1 P-256 key required");
  }
  const jwk = {
    kty: "EC" as const,
    crv: "P-256" as const,
    x: utf8Str(base64urlEncode(rawSec1_65.subarray(1, 33))),
    y: utf8Str(base64urlEncode(rawSec1_65.subarray(33, 65))),
  };
  return asBackendKey(createPublicKey({ key: jwk, format: "jwk" }));
}

// The raw P1363 r || s form through dsaEncoding "ieee-p1363"; DER is never a wire spelling.
/** @internal */
export function p256Verify(key: BackendPublicKey, message: Uint8Array, sig64: Uint8Array): boolean {
  return verifySig("sha256", Buffer.from(message), { key: asKeyObject(key), dsaEncoding: "ieee-p1363" }, Buffer.from(sig64));
}

/** @internal */
export function digestEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}

/** @internal */
export function rs256Verify(modulus: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  try {
    const key = createPublicKey({ format: "jwk", key: { kty: "RSA", n: utf8Str(base64urlEncode(modulus)), e: "AQAB" } });
    return verifySig("sha256", message, { key, padding: constants.RSA_PKCS1_PADDING }, signature);
  } catch {
    return false;
  }
}
