import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { test } from "node:test";
import { approvalDocument, contentAssertion, effectStatement, strUtf8 } from "../src/index.js";

const refused = { ok: false };

test("a signed effect binds the exact application, request, document and attestor", () => {
  const signer = generateKeyPairSync("ed25519");
  const publicKey = Buffer.from(signer.publicKey.export({ format: "jwk" }).x!, "base64url");
  const grant = approvalDocument.grantPayload(2, { keyId: "iss", issuer: "issuer", grantId: "read-1", audiences: ["service"], issuedAt: 10,
    notBefore: 12, expiresAt: 60, operations: [{ name: "read", selectors: ["all"] }], holderThumbprint: publicKey.toString("base64url") });
  assert.ok(grant.ok);
  const grantDigest = effectStatement.grantDigest(grant.value);
  assert.ok(grantDigest.ok);
  const statement: effectStatement.Statement = { application: "records", operation: "read", request: { kind: "grant", digest: grantDigest.value },
    target: { id: "file-1", version: "7" }, preconditions: null, purpose: "approval", effect: "Read the file." };
  const bytes = effectStatement.encode(statement);
  assert.ok(bytes.ok);
  const contentDigest = contentAssertion.contentDigest(bytes.value);
  assert.ok(contentDigest.ok);
  const keyId = "application-key";
  const input = contentAssertion.assertionSigningInput({ attestorKeyId: keyId, jti: "effect-1", iss: "application-issuer", aud: "approver",
    sub: "read-1", profile: "io.bounded-authority/effect-statement", profileDigest: effectStatement.profileDigest(), contentDigest: contentDigest.value,
    gen: 1, prev: new Uint8Array(32), iat: 10, nbf: 12, exp: 50 });
  assert.ok(input.ok);
  const signature = sign(null, Buffer.concat([input.value.protectedSegment, strUtf8("."), input.value.payloadSegment]), signer.privateKey);
  const compact = contentAssertion.assembleCompact(input.value, signature);
  assert.ok(compact.ok);
  const assertionDigest = contentAssertion.assertionDigest(compact.value);
  assert.ok(assertionDigest.ok);
  const document = approvalDocument.encode({ context: { domain: "local", environment: "work", realm: "staff", application: "records" },
    requester: "requester", initiator: null, basis: { kind: "authority_profile", path: "read" }, profileRevision: "1", grant: grant.value,
    effects: [{ operation: "read", kind: "statement", digest: assertionDigest.value }], form: { kind: "standing", cap: null }, expiresAt: 60 });
  assert.ok(document.ok);
  const documentDigest = approvalDocument.digest(document.value);
  assert.ok(documentDigest.ok);
  const expected: effectStatement.Expected = { documentDigest: documentDigest.value, attestor: { keyId, publicKey, validFrom: 0, validBefore: 60 },
    issuer: "application-issuer", audience: "approver", purpose: "approval", time: 20 };
  const facts = effectStatement.verify(document.value, compact.value, bytes.value, expected);
  assert.ok(facts.ok);
  assert.equal(facts.value.trust, "not_evaluated");
  for (const changes of [{ purpose: "other" }, { application: "other" }, { effect: "Write the file." },
    { target: { id: "file-1", version: "8" } }, { preconditions: new Uint8Array(32).fill(7) }]) {
    const changed = effectStatement.encode({ ...statement, ...changes });
    assert.ok(changed.ok);
    assert.deepEqual(effectStatement.verify(document.value, compact.value, changed.value, expected), refused);
  }
  for (const changes of [{ issuer: "other" }, { audience: "other" }, { time: 11 }, { time: 50 },
    { documentDigest: createHash("sha256").update(document.value).digest() },
    { attestor: { ...expected.attestor, publicKey: new Uint8Array(32) } }]) {
    assert.deepEqual(effectStatement.verify(document.value, compact.value, bytes.value, { ...expected, ...changes }), refused);
  }
  assert.deepEqual(effectStatement.verify(document.value, compact.value, bytes.value, null as unknown as typeof expected), refused);
});
