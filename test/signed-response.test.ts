import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { test } from "node:test";
import { boundsNew, signedResponse, strUtf8, type SigningInput } from "../src/index.js";

function signedResponseFixture() {
  const key = generateKeyPairSync("ed25519");
  const publicKey = Buffer.from(key.publicKey.export({ format: "jwk" }).x!, "base64url");
  const response: signedResponse.SignedResponse = {
    responderKeyId: "responder-1", iss: "urn:example:responder", aud: "urn:example:requester",
    iat: 10, status: 200, requestDigest: new Uint8Array(32).fill(1), contextDigest: new Uint8Array(32).fill(2),
    content: strUtf8("the exact response"), provenance: ["build=1", "contract=1"],
  };
  const expected: signedResponse.ExpectedSignedResponse = {
    responder: { keyId: response.responderKeyId, publicKey, validFrom: 10, validBefore: 11 },
    issuer: response.iss, audience: response.aud, status: response.status, content: response.content,
    requestDigest: response.requestDigest, contextDigest: response.contextDigest,
  };
  const input = signedResponse.responseSigningInput(response);
  assert.ok(input.ok);
  const signature = sign(null, Buffer.concat([input.value.protectedSegment, strUtf8("."), input.value.payloadSegment]), key.privateKey);
  const compact = signedResponse.assembleCompact(input.value, signature);
  assert.ok(compact.ok);
  return { response, expected, input: input.value, signature, compact: compact.value };
}

const refused = { ok: false };

test("signed responses bind the responder, requester, request, context, status, and exact content", () => {
  const { expected, compact } = signedResponseFixture();
  const verification = signedResponse.verifyResponse(compact, expected);
  assert.ok(verification.ok);
  assert.equal(verification.value.trust, "not_evaluated");
  assert.equal(verification.value.verification, "signature_and_binding");
  assert.deepEqual(verification.value.provenance, ["build=1", "contract=1"]);
  assert.throws(() => JSON.stringify(verification.value), { name: "InvalidError" });
  const { responder } = expected;
  const other = generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" });
  const overrides = [
    { issuer: "urn:example:wrong" }, { audience: "urn:example:wrong" }, { status: 201 },
    { requestDigest: new Uint8Array(32).fill(3) }, { contextDigest: new Uint8Array(32).fill(3) },
    { content: strUtf8("the exact responsf") }, { content: new Uint8Array() },
    { responder: { ...responder, keyId: "other" } },
    { responder: { ...responder, publicKey: Buffer.from(other.x!, "base64url") } },
    { responder: { ...responder, validFrom: 11, validBefore: null } },
    { responder: { ...responder, validFrom: 9, validBefore: 10 } },
    { bounds: boundsNew({ response_body_bytes: 1 }) },
  ];
  for (const override of overrides) assert.deepEqual(signedResponse.verifyResponse(compact, { ...expected, ...override }), refused);
});

test("signed response refuses an unchanged signature after provenance or time changes", () => {
  const { response, expected, signature } = signedResponseFixture();
  for (const override of [{ provenance: [...response.provenance].reverse() }, { iat: response.iat + 1 }]) {
    const input = signedResponse.responseSigningInput({ ...response, ...override });
    assert.ok(input.ok);
    const replaced = signedResponse.assembleCompact(input.value, signature);
    assert.ok(replaced.ok);
    assert.ok(signedResponse.decodeResponse(replaced.value).ok);
    assert.deepEqual(signedResponse.verifyResponse(replaced.value, { ...expected,
      responder: { ...expected.responder, validBefore: 12 } }), refused);
  }
});

test("signed response rejects malformed runtime input with a closed result", () => {
  const { response, expected, compact, input, signature } = signedResponseFixture();
  assert.deepEqual(signedResponse.verifyResponse(compact, null as unknown as typeof expected), refused);
  assert.deepEqual(signedResponse.verifyResponse(compact, { ...expected, responder: null as unknown as typeof expected.responder }), refused);
  assert.deepEqual(signedResponse.verifyResponse(compact, { ...expected, extra: 1 } as typeof expected), refused);
  assert.deepEqual(signedResponse.bodyDigest(null as unknown as Uint8Array), refused);
  assert.deepEqual(signedResponse.decodeResponse(null as unknown as Uint8Array), refused);
  assert.deepEqual(signedResponse.assembleCompact(null as unknown as SigningInput, signature), refused);
  assert.deepEqual(signedResponse.assembleCompact(input, null as unknown as Uint8Array), refused);
  assert.deepEqual(signedResponse.responseSigningInput({ ...response, provenance: ["line\n"] }), refused);
  assert.deepEqual(signedResponse.responseSigningInput({ ...response, provenance: new Array<string>(1) }), refused);
  assert.deepEqual(signedResponse.responseSigningInput({ ...response, responderKeyId: "responder\n" }), refused);
});
