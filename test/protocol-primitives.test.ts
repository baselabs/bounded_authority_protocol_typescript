import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { test } from "node:test";
import {
  MAXIMA, boundsNew, deniedPublicKeyFingerprint, deniedPublicKeyFingerprints, es256VerifyStrict,
  jsonDecode, matchAll, sha256, strUtf8, type Selector, type Tagged, v2, v3,
} from "../src/index.js";

const args = jsonDecode(strUtf8('{"count":2,"details":{"one":1,"two":2.0}}'));

test("selector lists validate every selector and keep integer and float equality distinct", () => {
  const mismatch: Selector = { kind: "equals", path: ["count"], value: { t: "int", v: 1 } };
  const malformed: Selector = { kind: "one_of", path: ["count"], values: [null as unknown as Tagged] };
  const matches: Selector = { kind: "equals", path: ["details"], value: jsonDecode(strUtf8('{"two":2.0,"one":1}')) };
  const wrongTag: Selector = { ...matches, value: jsonDecode(strUtf8('{"two":2,"one":1}')) };
  for (const matcher of [matchAll, v2.matchAll, v3.matchAll]) {
    assert.equal(matcher([matches], args).ok, true);
    assert.deepEqual(matcher([wrongTag], args), { ok: false });
    assert.deepEqual(matcher([mismatch, malformed], args), { ok: false });
    assert.deepEqual(matcher([matches, malformed], args), { ok: false });
    assert.deepEqual(matcher([], args), { ok: false });
    assert.deepEqual(matcher([matches, matches], args, boundsNew({ selectors: 1 })), { ok: false });
    assert.deepEqual(matcher([{ kind: "all" }], { t: "object", v: null } as unknown as Tagged), { ok: false });
  }
});

test("major 2 and 3 selector lists evaluate inclusive ranges within the same numeric tag", () => {
  for (const matcher of [v2.matchAll, v3.matchAll]) {
    assert.equal(matcher([{ kind: "gte", path: ["count"], value: { t: "int", v: 2 } }], args).ok, true);
    assert.deepEqual(matcher([{ kind: "gte", path: ["count"], value: { t: "float", v: 2 } }], args), { ok: false });
  }
});

test("ES256 helpers convert provider DER bytes for strict verification", () => {
  const signer = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = signer.publicKey.export({ format: "jwk" });
  const key = Buffer.concat([Uint8Array.of(4), Buffer.from(jwk.x!, "base64url"), Buffer.from(jwk.y!, "base64url")]);
  const message = strUtf8("exact bytes");
  const der = sign("sha256", message, signer.privateKey);
  assert.equal(v3.acceptablePublicKey(key), true);
  const raw = v3.derToRaw(der);
  assert.ok(raw.ok);
  const lowS = v3.normalizeLowS(raw.value);
  assert.ok(lowS.ok);
  assert.equal(v3.canonicalSignature(lowS.value), true);
  assert.equal(es256VerifyStrict(message, lowS.value, key), true);
  assert.equal(es256VerifyStrict(strUtf8("different bytes"), lowS.value, key), false);
  assert.deepEqual(v3.normalizeLowS(lowS.value), lowS);
  assert.deepEqual(v3.derToRaw(Buffer.concat([der, Uint8Array.of(0)])), { ok: false });
  assert.deepEqual(v3.derToRaw(Uint8Array.of(48, 7, 2, 2, 0, 1, 2, 1, 1)), { ok: false });
  assert.deepEqual(v3.derToRaw(null as unknown as Uint8Array), { ok: false });
  assert.deepEqual(v3.normalizeLowS(new Uint8Array(64)), { ok: false });
  assert.equal(v3.acceptablePublicKey(Uint8Array.of(4)), false);
});

test("published fixture deny set includes retired fingerprints and invalid wire keys", () => {
  const fingerprints = deniedPublicKeyFingerprints();
  assert.equal(fingerprints.length, 1255);
  assert.deepEqual(fingerprints, [...new Set(fingerprints)].sort());
  assert.ok(fingerprints.every(deniedPublicKeyFingerprint));
  assert.equal(deniedPublicKeyFingerprint("ogRZbCR5KTrPFCAfuYmCMwj0w7Yuk3Lr6YWQWfpkbf0"), true);
  const x = Buffer.alloc(32).toString("base64url");
  const invalidKeyFingerprint = Buffer.from(sha256(strUtf8(JSON.stringify({ crv: "Ed25519", kty: "OKP", x })))).toString("base64url");
  assert.equal(deniedPublicKeyFingerprint(invalidKeyFingerprint), true);
  assert.equal(deniedPublicKeyFingerprint(fingerprints[0]?.slice(1)), false);
  assert.equal(deniedPublicKeyFingerprint(null), false);
  assert.equal(deniedPublicKeyFingerprint(new Uint8Array(32)), false);
});

test("response, artifact and retained location bounds may only tighten", () => {
  assert.equal(MAXIMA.response_body_bytes, 16_777_216);
  assert.equal(MAXIMA.artifact_bytes, 1_073_741_824);
  assert.equal(MAXIMA.retention_location_bytes, 8_192);
  for (const name of ["response_body_bytes", "artifact_bytes", "retention_location_bytes"] as const) {
    assert.equal(boundsNew({ [name]: 1 }).overrides.get(name), 1);
    assert.throws(() => boundsNew({ [name]: MAXIMA[name] + 1 }), { name: "InvalidError" });
  }
});
