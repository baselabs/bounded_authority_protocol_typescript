import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { test } from "node:test";
import { base64urlEncode, offlineGrant, publicKeyThumbprintRaw, sha256, strUtf8, utf8Str, v2, type SigningInput } from "../src/index.js";

const raw = (key: KeyObject) => Buffer.from(key.export({ format: "jwk" }).x!, "base64url");
const message = (input: SigningInput) => Buffer.concat([input.protectedSegment, strUtf8("."), input.payloadSegment]);
const refused = { ok: false };

function fixture() {
  const issuer = generateKeyPairSync("ed25519"), holder = generateKeyPairSync("ed25519");
  const holderPublicKey = raw(holder.publicKey);
  const producer: offlineGrant.Grant = {
    keyId: "root", issuer: "issuer", grantId: "offline-1", audiences: ["claimant", "other"], issuedAt: 10, notBefore: 20, expiresAt: 100,
    holderThumbprint: utf8Str(base64urlEncode(publicKeyThumbprintRaw(holderPublicKey))), operations: [{ name: "record.read", selectors: ["all"] }],
    limits: { windowEnd: 50, count: 8, currency: "USD", value: 50, freshness: 15 },
  };
  const input = offlineGrant.grantSigningInput(producer);
  assert.ok(input.ok);
  const grant = offlineGrant.assembleCompact(input.value, sign(null, message(input.value), issuer.privateKey));
  assert.ok(grant.ok);
  const expected: v2.ExpectedRequest = {
    issuer: "issuer", audience: "claimant", evaluationTime: 21, clockSkew: 0, trustedIssuer: { keyId: "root", publicKey: raw(issuer.publicKey) },
    method: "POST", targetUri: "https://example.test/read", invocationId: "123e4567-e89b-42d3-a456-426614174001",
    operation: "record.read", castArguments: { t: "object", v: new Map() }, proofMaxAge: 20, nonce: { kind: "not_required" },
  };
  const proofInput = v2.proofSigningInput({
    holderPublicKey, proofId: "proof-1", grantCompact: grant.value, issuedAt: 21, method: expected.method, targetUri: expected.targetUri,
    invocationId: expected.invocationId, operation: expected.operation, castArguments: expected.castArguments,
  });
  assert.ok(proofInput.ok);
  const proof = v2.assembleCompact(proofInput.value, sign(null, message(proofInput.value), holder.privateKey));
  assert.ok(proof.ok);
  return { grant: grant.value, proof: proof.value, expected, producer, input: input.value };
}

test("offline grant and HTTP proof are bound to exact bytes and a per-audience reservation", () => {
  const { grant, proof, expected, producer } = fixture();
  const result = offlineGrant.checkEnvelope(grant, proof, expected);
  assert.ok(result.ok);
  assert.equal(result.value.envelope.authorization, "not_evaluated");
  assert.equal(result.value.windowEnd, producer.limits.windowEnd);
  assert.deepEqual(result.value.offlinePath, [{ digest: sha256(grant), count: producer.limits.count, value: producer.limits.value }]);
  assert.deepEqual(v2.checkEnvelope(grant, proof, expected), refused);
  assert.deepEqual(offlineGrant.checkEnvelope(grant, proof, { ...expected, evaluationTime: 19 }), refused);
  assert.deepEqual(offlineGrant.checkEnvelope(grant, proof, { ...expected, evaluationTime: 100 }), refused);
  assert.deepEqual(offlineGrant.checkEnvelope(grant, proof, { ...expected, audience: "wrong" }), refused);
  const other = generateKeyPairSync("ed25519");
  assert.deepEqual(offlineGrant.checkEnvelope(grant, proof, { ...expected, trustedIssuer: { keyId: "root", publicKey: raw(other.publicKey) } }), refused);
  const modified = new Uint8Array(grant);
  const start = modified.lastIndexOf(46) + 1;
  modified[start] = modified[start] === 65 ? 66 : 65;
  assert.deepEqual(offlineGrant.checkEnvelope(modified, proof, expected), refused);
});

test("offline producer refuses malformed records and multiple-audience exposure above int64", () => {
  const { grant, producer, input } = fixture();
  const limits = { ...producer.limits, count: 2 ** 26, value: 2 ** 36 };
  assert.ok(offlineGrant.grantSigningInput({ ...producer, limits, audiences: ["claimant"] }).ok);
  assert.deepEqual(offlineGrant.grantSigningInput({ ...producer, limits }), refused);
  assert.deepEqual(offlineGrant.grantSigningInput({ ...producer, limits: { ...producer.limits, count: 0 } }), refused);
  assert.deepEqual(offlineGrant.grantSigningInput({ ...producer, limits: { ...producer.limits, currency: "usd" } }), refused);
  assert.deepEqual(offlineGrant.grantSigningInput({ ...producer, limits: null as unknown as offlineGrant.Limits }), refused);
  assert.deepEqual(offlineGrant.assembleCompact(input, new Uint8Array(64)), refused);
  assert.deepEqual(offlineGrant.decodeGrant(null as unknown as Uint8Array), refused);
  assert.deepEqual(offlineGrant.untrustedKeyLocator(grant), { ok: true, value: { keyId: "root", trust: "not_evaluated" } });
});
