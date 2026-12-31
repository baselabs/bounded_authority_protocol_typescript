import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { test } from "node:test";
import { base64urlEncode, jsonDecode, permissionAnswer, publicKeyThumbprintRaw, strUtf8, utf8Str, v2, type SigningInput } from "../src/index.js";

const refused = { ok: false };
const raw = (key: KeyObject) => Buffer.from(key.export({ format: "jwk" }).x!, "base64url");
const message = (input: SigningInput) => Buffer.concat([input.protectedSegment, strUtf8("."), input.payloadSegment]);

function answer() {
  const issuer = generateKeyPairSync("ed25519"), holder = generateKeyPairSync("ed25519");
  const holderPublicKey = raw(holder.publicKey);
  const invocationId = "123e4567-e89b-42d3-a456-426614174001";
  const request: permissionAnswer.Request = { sessionId: "session / opaque: value", operation: "record.read",
    castArguments: jsonDecode(strUtf8('{"count":3}')) };
  const grantInput = v2.grantSigningInput({ keyId: "issuer-1", issuer: "issuer", grantId: "grant-1", audiences: ["audience"],
    issuedAt: 10, notBefore: 12, expiresAt: 40, holderThumbprint: utf8Str(base64urlEncode(publicKeyThumbprintRaw(holderPublicKey))),
    operations: [{ name: "ba.acp.permission.approve", selectors: [{ kind: "equals", path: ["selected_option"], value: { t: "string", v: strUtf8("once") } }] }],
  });
  assert.ok(grantInput.ok);
  const grant = v2.assembleCompact(grantInput.value, sign(null, message(grantInput.value), issuer.privateKey));
  assert.ok(grant.ok);
  const producer: permissionAnswer.Proof = { holderPublicKey, grantCompact: grant.value, proofId: "answer-1", invocationId, issuedAt: 13,
    request, selectedOption: "once", nonce: "challenge" };
  const input = permissionAnswer.proofSigningInput(producer);
  assert.ok(input.ok);
  const proof = permissionAnswer.assembleCompact(input.value, sign(null, message(input.value), holder.privateKey));
  assert.ok(proof.ok);
  const envelope: permissionAnswer.Envelope = { grant: grant.value, proof: proof.value, selectedOption: "once" };
  const expected: permissionAnswer.ExpectedAnswer = { trustedIssuer: { keyId: "issuer-1", publicKey: raw(issuer.publicKey) },
    issuer: "issuer", audience: "audience", invocationId, request, allowedOptions: ["once", "deny"], evaluationTime: 13, clockSkew: 0,
    proofMaxAge: 20, nonce: { kind: "required", value: "challenge" } };
  return { envelope, expected, producer, input: input.value, signer: holder.privateKey };
}

test("a real selected answer binds the grant, request, session, option, and pending invocation", () => {
  const { envelope, expected, producer, signer } = answer();
  const result = permissionAnswer.checkEnvelope(envelope, expected);
  assert.ok(result.ok);
  assert.equal(result.value.authorization, "not_evaluated");
  assert.equal(result.value.selectedOption, "once");
  assert.equal(result.value.requestOperation, "record.read");
  assert.deepEqual(v2.decodeProof(envelope.proof), refused);
  assert.deepEqual(permissionAnswer.checkEnvelope({ ...envelope, selectedOption: "deny" }, expected), refused);
  const denied = permissionAnswer.proofSigningInput({ ...producer, selectedOption: "deny" });
  assert.ok(denied.ok);
  const signedDenial = permissionAnswer.assembleCompact(denied.value, sign(null, message(denied.value), signer));
  assert.ok(signedDenial.ok);
  assert.deepEqual(permissionAnswer.checkEnvelope({ ...envelope, proof: signedDenial.value, selectedOption: "deny" }, expected), refused);

  const { request } = expected;
  for (const updated of [{ ...request, operation: "record.write" }, { ...request, sessionId: "another session" },
    { ...request, castArguments: jsonDecode(strUtf8('{"count":3.0}')) }]) {
    assert.deepEqual(permissionAnswer.checkEnvelope(envelope, { ...expected, request: updated }), refused);
  }
  const other = generateKeyPairSync("ed25519");
  for (const changes of [{ audience: "other" }, { evaluationTime: 11 }, { evaluationTime: 40 },
    { invocationId: "123e4567-e89b-42d3-a456-426614174002" }, { trustedIssuer: { keyId: "issuer-1", publicKey: raw(other.publicKey) } },
    { allowedOptions: ["once", "once"] }, { nonce: { kind: "required", value: "changed" } as const }]) {
    assert.deepEqual(permissionAnswer.checkEnvelope(envelope, { ...expected, ...changes }), refused);
  }
  const changed = new Uint8Array(envelope.proof);
  const signature = changed.lastIndexOf(46) + 1;
  changed[signature] = changed[signature] === 65 ? 66 : 65;
  assert.deepEqual(permissionAnswer.checkEnvelope({ ...envelope, proof: changed }, expected), refused);
});

test("permission-answer helpers refuse malformed request and context values", () => {
  const { envelope, expected, producer, input } = answer();
  assert.deepEqual(permissionAnswer.requestDigest({ ...expected.request, sessionId: "session\u007f" }), refused);
  assert.deepEqual(permissionAnswer.requestDigest({ ...expected.request, sessionId: "session\u0080" }), refused);
  assert.deepEqual(permissionAnswer.requestDigest({ ...expected.request, nonce: "extra" } as typeof expected.request), refused);
  assert.deepEqual(permissionAnswer.proofSigningInput({ ...producer, request: null as unknown as typeof producer.request }), refused);
  assert.deepEqual(permissionAnswer.assembleCompact(input, null as unknown as Uint8Array), refused);
  assert.deepEqual(permissionAnswer.checkEnvelope(null as unknown as typeof envelope, expected), refused);
  assert.deepEqual(permissionAnswer.checkEnvelope(envelope, { ...expected, allowedOptions: ["once", "\ud800"] }), refused);
});
