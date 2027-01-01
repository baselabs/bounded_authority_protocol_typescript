import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { test } from "node:test";
import { inspect } from "node:util";
import { approvalDocument, approvalDocumentV2, base64urlEncode, contentAssertion, effectStatement, strUtf8, utf8Str } from "../src/index.js";

const refused = { ok: false };
const b64 = (bytes: Uint8Array) => utf8Str(base64urlEncode(bytes));
const hash = (bytes: Uint8Array) => new Uint8Array(createHash("sha256").update(bytes).digest());
function take<T>(result: { readonly ok: true; readonly value: T } | { readonly ok: false }): T {
  assert.ok(result.ok);
  return result.value;
}

const termsDigest = hash(strUtf8('{"format":"records.example/export-terms/1","max_rows":500}'));
const changedTerms = hash(strUtf8('{"format":"records.example/export-terms/1","max_rows":50000}'));
const malformed: readonly (readonly [string, unknown])[] = [
  ["undefined", undefined], ["null", null], ["empty", new Uint8Array()], ["short", termsDigest.slice(0, 31)],
  ["long", Uint8Array.of(...termsDigest, 0)], ["zero", new Uint8Array(32)], ["text", b64(termsDigest)],
];

const context = { domain: "public", environment: "sandbox", realm: "local", application: "records" };
const grant = take(approvalDocument.grantPayload(2, { keyId: "issuer-key", issuer: "issuer", grantId: "grant-1", audiences: ["service"],
  issuedAt: 10, notBefore: 11, expiresAt: 60, holderThumbprint: b64(new Uint8Array(32).fill(3)), operations: [{ name: "read", selectors: ["all"] }] }));
const input: approvalDocument.Document = { context, requester: "requester", initiator: "initiator", basis: { kind: "authority_profile", path: "read" },
  profileRevision: "policy-v1", grant, effects: [{ kind: "absent", operation: "read" }], form: { kind: "standing", cap: null }, expiresAt: 60 };
const first = take(approvalDocument.encode(input));
const second = take(approvalDocumentV2.encode({ ...input, termsDigest }));

const passkey = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const jwk = passkey.publicKey.export({ format: "jwk" });
const point = Buffer.concat([Uint8Array.of(4), Buffer.from(jwk.x!, "base64url"), Buffer.from(jwk.y!, "base64url")]);
const nonce = new Uint8Array(32).fill(4), credentialId = Uint8Array.of(1, 2, 3);
const ceremony = { caseId: "case", revision: 2, slot: "slot-1", role: "operator", action: "approve" as const, nonce };
const rpId = "example.com", origin = "https://example.com";
function answerTo(documentDigest: Uint8Array): Uint8Array {
  const challenge = take(approvalDocument.challenge({ ...ceremony, documentDigest }));
  const clientDataJson = strUtf8(JSON.stringify({ type: "webauthn.get", origin, challenge: b64(challenge), crossOrigin: false }));
  const authenticatorData = new Uint8Array(37);
  authenticatorData.set(hash(strUtf8(rpId)));
  authenticatorData[32] = 0x05;
  const signature = sign("sha256", Buffer.concat([authenticatorData, hash(clientDataJson)]), passkey.privateKey);
  return take(approvalDocument.encodeAnswer({ credentialId, nonce, authenticatorData, clientDataJson, signature }));
}
const firstAnswer = answerTo(take(approvalDocument.digest(first)));
const secondAnswer = answerTo(take(approvalDocumentV2.digest(second)));
const firstExpected: approvalDocument.ExpectedAnswer = { ...ceremony, context, person: "holder", rpId, origin, time: 20, separation: "required",
  credential: { credentialId, publicKey: { algorithm: "es256", point }, person: "holder", validFrom: 15, validBefore: 40 } };
const secondExpected: approvalDocumentV2.ExpectedAnswer = { ...firstExpected, termsDigest };

test("an answer verifies only with the digest of the host's stored terms", () => {
  const facts = take(approvalDocumentV2.verifyAnswer(second, secondAnswer, secondExpected));
  assert.equal(facts.version, 2);
  assert.deepEqual(facts.termsDigest, termsDigest);
  assert.deepEqual(facts.documentDigest, take(approvalDocumentV2.digest(second)));
  assert.equal(facts.trust, "not_evaluated");
  assert.deepEqual(approvalDocumentV2.verifyAnswer(second, secondAnswer, { ...secondExpected, termsDigest: changedTerms }), refused);
  assert.deepEqual(approvalDocumentV2.verifyAnswer(second, secondAnswer, firstExpected as approvalDocumentV2.ExpectedAnswer), refused, "missing");
  for (const [name, value] of malformed) {
    assert.deepEqual(approvalDocumentV2.verifyAnswer(second, secondAnswer, { ...secondExpected, termsDigest: value as Uint8Array }), refused, name);
  }
});

test("a grant signing input needs the digest of the host's stored terms", () => {
  const signing = take(approvalDocumentV2.grantSigningInput(second, termsDigest, "issuer-key"));
  assert.deepEqual(signing, take(approvalDocument.grantSigningInput(first, "issuer-key")), "the issued grant bytes do not depend on the revision");
  assert.deepEqual(approvalDocumentV2.grantSigningInput(second, changedTerms, "issuer-key"), refused);
  for (const [name, value] of malformed) {
    assert.deepEqual(approvalDocumentV2.grantSigningInput(second, value as Uint8Array, "issuer-key"), refused, name);
  }
});

test("an answer to one document does not verify for the same document with other terms", () => {
  const changed = take(approvalDocumentV2.encode({ ...input, termsDigest: changedTerms }));
  const expected = { ...secondExpected, termsDigest: changedTerms };
  assert.ok(approvalDocumentV2.verifyAnswer(changed, answerTo(take(approvalDocumentV2.digest(changed))), expected).ok);
  assert.deepEqual(approvalDocumentV2.verifyAnswer(changed, secondAnswer, expected), refused);
});

test("a document needs one well-formed terms digest", () => {
  const decoded = take(approvalDocumentV2.decode(second));
  assert.deepEqual(decoded.termsDigest, termsDigest);
  assert.deepEqual(approvalDocumentV2.encode(decoded), { ok: true, value: second });
  assert.deepEqual(approvalDocumentV2.encode(input as approvalDocumentV2.Document), refused, "missing");
  for (const [name, value] of malformed) {
    assert.deepEqual(approvalDocumentV2.encode({ ...input, termsDigest: value as Uint8Array }), refused, name);
  }
  const received = (member: string) => strUtf8(utf8Str(second).replace(JSON.stringify(b64(termsDigest)), () => member));
  assert.ok(approvalDocumentV2.decode(received(JSON.stringify(b64(changedTerms)))).ok);
  for (const member of ["null", '""', JSON.stringify(b64(new Uint8Array(32))), JSON.stringify(b64(termsDigest.slice(0, 31))),
    JSON.stringify(b64(termsDigest) + "=")]) {
    assert.deepEqual(approvalDocumentV2.decode(received(member)), refused, member);
  }
});

test("each revision's functions accept their own document and refuse the other's", () => {
  const revisions: readonly { own: Uint8Array; other: Uint8Array; run: (raw: Uint8Array) => readonly { readonly ok: boolean }[] }[] = [
    { own: first, other: second, run: raw => [approvalDocument.decode(raw), approvalDocument.decodeGrant(raw),
      approvalDocument.digest(raw), approvalDocument.grantSigningInput(raw, "issuer-key"),
      approvalDocument.verifyAnswer(raw, raw === first ? firstAnswer : secondAnswer, firstExpected)] },
    { own: second, other: first, run: raw => [approvalDocumentV2.decode(raw), approvalDocumentV2.decodeGrant(raw),
      approvalDocumentV2.digest(raw), approvalDocumentV2.grantSigningInput(raw, termsDigest, "issuer-key"),
      approvalDocumentV2.verifyAnswer(raw, raw === first ? firstAnswer : secondAnswer, secondExpected)] },
  ];
  for (const { own, other, run } of revisions) {
    assert.ok(run(own).every(result => result.ok));
    assert.ok(run(other).every(result => !result.ok));
  }
});

test("revision 1 keeps its functions, document bytes and facts", () => {
  assert.deepEqual(Object.keys(approvalDocument).sort(), ["challenge", "decode", "decodeAnswer", "decodeGrant", "digest", "encode", "encodeAnswer",
    "grantPayload", "grantSigningInput", "invocationDigest", "verifyAnswer"]);
  assert.equal(second.length - first.length, 61);
  const facts = take(approvalDocument.verifyAnswer(first, firstAnswer, firstExpected));
  assert.equal(facts.version, 1);
  assert.equal(Object.hasOwn(facts, "termsDigest"), false);
  assert.deepEqual(approvalDocument.verifyAnswer(first, firstAnswer, secondExpected), refused);
  assert.deepEqual(approvalDocument.encode({ ...input, termsDigest } as approvalDocument.Document), refused);
});

test("decoded documents and answer facts redact their values", () => {
  const facts = take(approvalDocumentV2.verifyAnswer(second, secondAnswer, secondExpected));
  assert.equal(inspect(facts), "#BoundedAuthorityProtocol.ApprovalDocument.V2.AnswerFacts<redacted>");
  assert.equal(inspect(take(approvalDocumentV2.decode(second))), "#BoundedAuthorityProtocol.ApprovalDocument.V2.Document<redacted>");
  assert.ok(Object.isFrozen(facts));
  assert.throws(() => JSON.stringify(facts), { name: "InvalidError" });
  assert.throws(() => String(facts), { name: "InvalidError" });
});

test("an effect statement binds the document that carries the approved terms", () => {
  const signer = generateKeyPairSync("ed25519");
  const publicKey = Buffer.from(signer.publicKey.export({ format: "jwk" }).x!, "base64url");
  const content = take(effectStatement.encode({ application: "records", operation: "read",
    request: { kind: "grant", digest: take(effectStatement.grantDigest(grant)) }, target: { id: "file-1", version: "7" },
    preconditions: null, purpose: "approval", effect: "Read the file." }));
  const signing = take(contentAssertion.assertionSigningInput({ attestorKeyId: "application-key", jti: "effect-1", iss: "application-issuer",
    aud: "approver", sub: "grant-1", profile: "io.bounded-authority/effect-statement", profileDigest: effectStatement.profileDigest(),
    contentDigest: take(contentAssertion.contentDigest(content)), gen: 1, prev: new Uint8Array(32), iat: 10, nbf: 12, exp: 50 }));
  const assertion = take(contentAssertion.assembleCompact(signing,
    sign(null, Buffer.concat([signing.protectedSegment, strUtf8("."), signing.payloadSegment]), signer.privateKey)));
  const stated: approvalDocument.Document = { ...input,
    effects: [{ operation: "read", kind: "statement", digest: take(contentAssertion.assertionDigest(assertion)) }] };
  const expect = (documentDigest: Uint8Array): effectStatement.Expected => ({ documentDigest, issuer: "application-issuer", audience: "approver",
    purpose: "approval", time: 20, attestor: { keyId: "application-key", publicKey, validFrom: 0, validBefore: 60 } });
  const one = take(approvalDocument.encode(stated)), oneDigest = take(approvalDocument.digest(one));
  const two = take(approvalDocumentV2.encode({ ...stated, termsDigest })), twoDigest = take(approvalDocumentV2.digest(two));
  const changed = take(approvalDocumentV2.encode({ ...stated, termsDigest: changedTerms }));

  const facts = take(approvalDocumentV2.verifyEffectStatement(two, assertion, content, expect(twoDigest)));
  assert.deepEqual(facts.documentDigest, twoDigest);
  assert.ok(approvalDocumentV2.verifyEffectStatement(changed, assertion, content, expect(take(approvalDocumentV2.digest(changed)))).ok);
  assert.deepEqual(approvalDocumentV2.verifyEffectStatement(changed, assertion, content, expect(twoDigest)), refused);

  assert.ok(effectStatement.verify(one, assertion, content, expect(oneDigest)).ok);
  assert.deepEqual(approvalDocumentV2.verifyEffectStatement(one, assertion, content, expect(oneDigest)), refused);
  assert.deepEqual(effectStatement.verify(two, assertion, content, expect(twoDigest)), refused);
});
