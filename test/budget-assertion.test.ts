import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { test } from "node:test";
import { base64urlEncode, budgetAssertion, delegation, publicKeyThumbprintRaw, strUtf8, utf8Str, v2, type Result, type SigningInput } from "../src/index.js";

const refused = { ok: false };
const exceeded = { ok: false, error: "exceeded" };
const raw = (key: KeyObject) => Buffer.from(key.export({ format: "jwk" }).x!, "base64url");
const digest = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest();
function signed(result: Result<SigningInput>, key: KeyObject, assemble: typeof v2.assembleCompact) {
  assert.ok(result.ok);
  const input = result.value;
  const sig = sign(null, Buffer.concat([input.protectedSegment, strUtf8("."), input.payloadSegment]), key);
  const compact = assemble(input, sig);
  assert.ok(compact.ok);
  return compact.value;
}

function accounting() {
  const root = generateKeyPairSync("ed25519"), holder = generateKeyPairSync("ed25519");
  const keyId = "root";
  const rootKey = { keyId, publicKey: raw(root.publicKey), validFrom: 0, validBefore: null };
  const fields: v2.GrantProducer = { keyId, issuer: "issuer", grantId: "root", audiences: ["A", "B"], issuedAt: 10, notBefore: 11, expiresAt: 80,
    holderThumbprint: utf8Str(base64urlEncode(publicKeyThumbprintRaw(raw(holder.publicKey)))), operations: [{ name: "read", selectors: ["all"] }] };
  const grant = signed(v2.grantSigningInput(fields), root.privateKey, v2.assembleCompact);
  const { keyId: _keyId, ...childFields } = fields;
  const childGrant = signed(delegation.grantSigningInput({ ...childFields, grantId: "child", audiences: ["A"], parentCompact: grant,
    signerPublicKey: raw(holder.publicKey), depth: 0, offline: null }), holder.privateKey, delegation.assembleCompact);
  const assertion: budgetAssertion.Assertion = { keyId, jti: "assertion", iss: "issuer", aud: "A", grantDigest: digest(grant), currency: "USD",
    cap: 100, spent: 60, seq: 5, windowStart: 15, windowEnd: 60, iat: 14 };
  const issue = (changes: Partial<budgetAssertion.Assertion>) => signed(budgetAssertion.signingInput({ ...assertion, ...changes }), root.privateKey, budgetAssertion.assembleCompact);
  const expected: budgetAssertion.Expected = { rootKeys: [rootKey], issuer: "issuer", audience: "A", minSeq: 5, now: 20 };
  return { issue, expected, grant, childGrant };
}

test("budget headroom binds verified bytes and omits spent totals from facts", () => {
  const { issue, expected, grant, childGrant } = accounting();
  const compact = issue({});
  const fulfilled = budgetAssertion.verify(compact, grant, expected);
  assert.ok(fulfilled.ok);
  const facts = fulfilled.value;
  assert.ok(!Object.hasOwn(facts, "spent"));
  assert.equal(facts.trust, "not_evaluated");
  assert.deepEqual(budgetAssertion.headroom(compact, facts, 16), { ok: true, value: 24 });
  assert.deepEqual(budgetAssertion.headroom(compact, facts, 41), exceeded);
  assert.deepEqual(budgetAssertion.headroom(issue({ spent: 59 }), facts, 0), exceeded);
  assert.deepEqual(budgetAssertion.headroom(compact, { ...facts, extra: true } as typeof facts, 0), exceeded);
  assert.deepEqual(budgetAssertion.verify(compact, childGrant, expected), refused);
  assert.deepEqual(budgetAssertion.verify(compact, null as unknown as Uint8Array, expected), refused);
  const wrongPublicKey = raw(generateKeyPairSync("ed25519").publicKey);
  for (const changes of [{ now: 14 }, { now: 60 }, { issuer: "other" }, { audience: "B" }, { minSeq: 6 },
    { rootKeys: [{ ...expected.rootKeys[0]!, publicKey: wrongPublicKey }] }, { rootKeys: [{ ...expected.rootKeys[0]!, validBefore: 14 }] }]) {
    assert.deepEqual(budgetAssertion.verify(compact, grant, { ...expected, ...changes }), refused);
  }
});

test("an exhausted parent cannot give a child new headroom", () => {
  const { issue, expected, grant, childGrant } = accounting();
  const { minSeq, ...context } = expected;
  const floors = { ...context, parentMinSeq: minSeq, childMinSeq: minSeq };
  const link = (childAssertion: Uint8Array, parentAssertion = issue({})) => budgetAssertion.verifyLink({
    parentGrant: grant, childGrant, parentAssertion, childAssertion,
  }, floors);
  const child = { grantDigest: digest(childGrant), windowStart: 17, windowEnd: 59, cap: 50, spent: 10 };
  assert.ok(link(issue(child)).ok);
  assert.deepEqual(link(issue(child), issue({ spent: 100 })), refused);
  assert.deepEqual(link(issue({ ...child, spent: 9 })), refused);
  for (const changes of [{ grantDigest: digest(grant) }, { currency: "EUR" }, { windowEnd: 61 }, { windowStart: 14 }, { aud: "B" }, { seq: 4 }]) {
    assert.deepEqual(link(issue({ ...child, ...changes })), refused);
  }
});
