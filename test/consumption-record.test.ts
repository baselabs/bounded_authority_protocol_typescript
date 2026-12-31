import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { test } from "node:test";
import { base64urlEncode, detachedArtifact, offlineGrant, publicKeyThumbprintRaw, strUtf8, utf8Str, v2, type SigningInput } from "../src/index.js";

const raw = (key: KeyObject) => Buffer.from(key.export({ format: "jwk" }).x!, "base64url");
const message = (input: SigningInput) => Buffer.concat([input.protectedSegment, strUtf8("."), input.payloadSegment]);
const recordApi = detachedArtifact.consumptionRecord;
const record: detachedArtifact.consumptionRecord.ConsumptionRecord = {
  amount: 8, unit: "count", endpoint: "endpoint", eventTime: 20, grantId: "grant-1",
  invocationId: "123e4567-e89b-42d3-a456-426614174001", operation: "record.read", sequence: 1,
};
const refused = { ok: false };

for (const profile of ["ordinary", "offline"] as const) {
  test(`${profile} grant binds the holder to all eight independent journal fields`, () => {
    const issuer = generateKeyPairSync("ed25519"), holder = generateKeyPairSync("ed25519");
    const producer: v2.GrantProducer = {
      keyId: "root", issuer: "issuer", grantId: record.grantId, audiences: ["audience"], issuedAt: 10, notBefore: 10, expiresAt: 100,
      holderThumbprint: utf8Str(base64urlEncode(publicKeyThumbprintRaw(raw(holder.publicKey)))),
      operations: [{ name: record.operation, selectors: ["all"] }],
    };
    const input = profile === "ordinary" ? v2.grantSigningInput(producer) : offlineGrant.grantSigningInput({ ...producer,
      limits: { count: 2, currency: "USD", value: 10, windowEnd: 50, freshness: 20 } });
    assert.ok(input.ok);
    const sig = sign(null, message(input.value), issuer.privateKey);
    const grant = (profile === "ordinary" ? v2 : offlineGrant).assembleCompact(input.value, sig);
    assert.ok(grant.ok);
    const artifact = recordApi.encode(record);
    assert.ok(artifact.ok);
    const decoded = recordApi.decode(artifact.value);
    assert.ok(decoded.ok);
    assert.deepEqual(recordApi.encode(decoded.value), artifact);
    const digest = detachedArtifact.artifactDigest(artifact.value);
    assert.ok(digest.ok);
    const castArguments = { t: "object" as const, v: new Map() };
    const proofInput = detachedArtifact.proofSigningInput({ holderPublicKey: raw(holder.publicKey), grantCompact: grant.value,
      proofId: "proof-1", issuedAt: 20, invocationId: record.invocationId, operation: record.operation, castArguments,
      artifactDigest: digest.value, artifactFormat: "io.bounded-authority/consumption-record" });
    assert.ok(proofInput.ok);
    const proof = detachedArtifact.assembleCompact(proofInput.value, sign(null, message(proofInput.value), holder.privateKey));
    assert.ok(proof.ok);
    const expected: detachedArtifact.consumptionRecord.Expected = { record, trustedIssuer: { keyId: "root", publicKey: raw(issuer.publicKey) },
      issuer: "issuer", audience: "audience", castArguments, evaluationTime: 20, clockSkew: 0, proofMaxAge: 15, nonce: { kind: "not_required" } };
    const verified = recordApi.check(grant.value, proof.value, artifact.value, expected);
    assert.ok(verified.ok);
    assert.equal(verified.value.authorization, "not_evaluated");
    for (const changes of [{ amount: 9 }, { unit: "bytes" }, { endpoint: "other" }, { eventTime: 21 }, { grantId: "other-grant" },
      { invocationId: "123e4567-e89b-42d3-a456-426614174002" }, { operation: "record.write" }, { sequence: 2 }]) {
      const changed = { ...record, ...changes };
      assert.deepEqual(recordApi.check(grant.value, proof.value, artifact.value, { ...expected, record: changed }), refused);
      const encoded = recordApi.encode(changed);
      assert.ok(encoded.ok);
      assert.deepEqual(recordApi.check(grant.value, proof.value, encoded.value, { ...expected, record: changed }), refused);
    }
    assert.deepEqual(recordApi.check(grant.value, proof.value, artifact.value, { ...expected, audience: "other" }), refused);
    assert.deepEqual(recordApi.check(grant.value, proof.value, artifact.value, { ...expected, evaluationTime: 100 }), refused);
    assert.deepEqual(recordApi.check(grant.value, proof.value, artifact.value, null as unknown as typeof expected), refused);
  });
}

test("consumption records refuse malformed and noncanonical bytes", () => {
  assert.deepEqual(recordApi.encode({ ...record, amount: -1 }), refused);
  assert.deepEqual(recordApi.encode(null as unknown as typeof record), refused);
  assert.deepEqual(recordApi.decode(null as unknown as Uint8Array), refused);
  const artifact = recordApi.encode(record);
  assert.ok(artifact.ok);
  assert.deepEqual(recordApi.decode(strUtf8(` ${utf8Str(artifact.value)}`)), refused);
});
