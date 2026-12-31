import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { test } from "node:test";
import { approvalDocument, base64urlEncode, jsonDecode, strUtf8, utf8Str, v2 } from "../src/index.js";

const refused = { ok: false };
const b64 = (bytes: Uint8Array) => utf8Str(base64urlEncode(bytes));
const hash = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest();
const grant: v2.GrantProducer = { keyId: "issuer-key", issuer: "issuer", grantId: "grant-1", audiences: ["service"], issuedAt: 10,
  notBefore: 11, expiresAt: 60, holderThumbprint: b64(new Uint8Array(32).fill(3)), operations: [{ name: "read", selectors: ["all"] }] };
const context = { domain: "public", environment: "sandbox", realm: "local", application: "records" };

function makeDocument() {
  const payload = approvalDocument.grantPayload(2, grant);
  assert.ok(payload.ok);
  const invocation = approvalDocument.invocationDigest(payload.value, "read", jsonDecode(strUtf8("{}")));
  assert.ok(invocation.ok);
  const input: approvalDocument.Document = { context, requester: "requester", initiator: "initiator", basis: { kind: "authority_profile", path: "read" },
    profileRevision: "policy-v1", grant: payload.value, effects: [{ kind: "absent", operation: "read" }],
    form: { kind: "one_operation", invocation: invocation.value }, expiresAt: 60 };
  const document = approvalDocument.encode(input);
  assert.ok(document.ok);
  return { input, bytes: document.value };
}

for (const algorithm of ["es256", "rs256"] as const) {
  test(`authenticates ${algorithm} passkey answers and refuses changes in the trusted ceremony`, () => {
    const fixture = makeDocument();
    const documentDigest = approvalDocument.digest(fixture.bytes);
    assert.ok(documentDigest.ok);
    const keys = algorithm === "es256" ? generateKeyPairSync("ec", { namedCurve: "prime256v1" }) :
      generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 65_537 });
    const jwk = keys.publicKey.export({ format: "jwk" });
    const publicKey: approvalDocument.PublicKey = algorithm === "es256" ? { algorithm, point:
      Buffer.concat([Uint8Array.of(4), Buffer.from(jwk.x!, "base64url"), Buffer.from(jwk.y!, "base64url")]) } :
      { algorithm, modulus: Buffer.from(jwk.n!, "base64url"), exponent: 65_537 };
    const nonce = new Uint8Array(32).fill(4), credentialId = Uint8Array.of(1, 2, 3);
    const rpId = "example.com", origin = "https://example.com";
    const challenge: approvalDocument.Challenge = { documentDigest: documentDigest.value, nonce, caseId: "case", revision: 2,
      slot: "slot-1", role: "operator", action: "approve" };
    const challengeValue = approvalDocument.challenge(challenge);
    assert.ok(challengeValue.ok);
    const clientDataJson = strUtf8(JSON.stringify({ type: "webauthn.get", origin, challenge: b64(challengeValue.value), crossOrigin: false }));
    const authenticatorData = new Uint8Array(37);
    authenticatorData.set(hash(strUtf8(rpId)));
    authenticatorData[32] = 0x05;
    new DataView(authenticatorData.buffer).setUint32(33, 42);
    const signature = sign("sha256", Buffer.concat([authenticatorData, hash(clientDataJson)]), keys.privateKey);
    const answer = approvalDocument.encodeAnswer({ credentialId, nonce, authenticatorData, clientDataJson, signature });
    assert.ok(answer.ok);
    const { documentDigest: _digest, ...challengeContext } = challenge;
    const e: approvalDocument.ExpectedAnswer = { ...challengeContext, context, person: "holder", rpId, origin, time: 20, separation: "required",
      credential: { credentialId, publicKey, person: "holder", validFrom: 15, validBefore: 40 } };
    const facts = approvalDocument.verifyAnswer(fixture.bytes, answer.value, e);
    assert.ok(facts.ok);
    assert.equal(facts.value.signCount, 42);
    assert.equal(facts.value.trust, "not_evaluated");
    assert.throws(() => JSON.stringify(facts.value), { name: "InvalidError" });
    for (const changes of [{ caseId: "another" }, { revision: 3 }, { slot: "another" }, { role: "another" }, { action: "refuse" as const },
      { nonce: new Uint8Array(32).fill(5) }, { origin: "https://other.example" }, { rpId: "other.example" }, { time: 14 }, { time: 40 },
      { time: 60 }, { separation: "unknown" as typeof e.separation }, { credential: { ...e.credential, credentialId: Uint8Array.of(4) } }]) {
      assert.deepEqual(approvalDocument.verifyAnswer(fixture.bytes, answer.value, { ...e, ...changes }), refused);
    }
    const wrong = new Uint8Array(signature);
    wrong[wrong.length - 1] = wrong[wrong.length - 1]! ^ 1;
    const wrongAnswer = approvalDocument.encodeAnswer({ credentialId, nonce, authenticatorData, clientDataJson, signature: wrong });
    assert.ok(wrongAnswer.ok);
    assert.deepEqual(approvalDocument.verifyAnswer(fixture.bytes, wrongAnswer.value, e), refused);
    assert.deepEqual(approvalDocument.verifyAnswer(fixture.bytes, answer.value, null as unknown as typeof e), refused);
  });
}

test("one operation refuses all beside equality and the original payload remains issuable", () => {
  const mixed = approvalDocument.grantPayload(2, { ...grant, operations: [{ name: "read", selectors: ["all", { kind: "equals", path: ["count"], value: { t: "int", v: 1 } }] }] });
  assert.ok(mixed.ok);
  assert.deepEqual(approvalDocument.invocationDigest(mixed.value, "read", jsonDecode(strUtf8('{"count":1}'))), refused);
  const document = makeDocument();
  assert.deepEqual(approvalDocument.encode({ ...document.input, grant: mixed.value }), refused);
  const original = approvalDocument.grantSigningInput(document.bytes, grant.keyId);
  const expected = v2.grantSigningInput(grant);
  assert.ok(original.ok && expected.ok);
  assert.deepEqual(original.value, expected.value);
});
