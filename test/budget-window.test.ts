import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { test } from "node:test";
import { budgetAssertion, budgetWindow, strUtf8 } from "../src/index.js";

const refused = { ok: false };
function fixture() {
  const signer = generateKeyPairSync("ed25519");
  const grant = strUtf8("e30.e30.AA");
  const grantDigest = budgetWindow.grantDigest(grant);
  assert.ok(grantDigest.ok);
  assert.deepEqual([...grantDigest.value], [...createHash("sha256").update(grant).digest()]);
  const claims: budgetWindow.BudgetWindow = { attestorKeyId: "meter", jti: "allotment-1", iss: "issuer", aud: "acceptor", budget: "ops",
    unit: "requests", grantDigest: grantDigest.value, allot: 6, seq: 1, windowStart: 10, windowEnd: 40, iat: 11, nbf: 12, exp: 30 };
  const expected: budgetWindow.ExpectedBudgetWindow = { attestor: { keyId: claims.attestorKeyId,
    publicKey: Buffer.from(signer.publicKey.export({ format: "jwk" }).x!, "base64url"), validFrom: 11, validBefore: 40 },
    issuer: claims.iss, audience: claims.aud, budget: claims.budget, unit: claims.unit, grantDigest: grantDigest.value,
    minSeq: 1, maxAge: 20, now: 20 };
  function mint(changes: Partial<budgetWindow.BudgetWindow> = {}) {
    const input = budgetWindow.attestationSigningInput({ ...claims, ...changes });
    assert.ok(input.ok);
    const segments = input.value;
    const signature = sign(null, Buffer.concat([segments.protectedSegment, strUtf8("."), segments.payloadSegment]), signer.privateKey);
    const compact = budgetWindow.assembleCompact(segments, signature);
    assert.ok(compact.ok);
    return compact.value;
  }
  return { mint, expected };
}

test("verified allotments bind meter, grant, time, sequence and exact signature", () => {
  const { mint, expected } = fixture();
  const compact = mint();
  const checked = budgetWindow.verifyAttestation(compact, expected);
  assert.ok(checked.ok);
  assert.deepEqual(budgetWindow.allotmentHeadroom(checked.value, 6), { ok: true, value: 0 });
  assert.deepEqual(budgetWindow.allotmentHeadroom(checked.value, 7), { ok: false, error: "exceeded" });
  assert.equal(checked.value.trust, "not_evaluated");
  assert.deepEqual(budgetAssertion.decode(compact), refused);
  for (const changes of [{ now: 11 }, { now: 30 }, { maxAge: 8 }, { audience: "other" }, { unit: "dollars" }, { minSeq: 2 },
    { grantDigest: new Uint8Array(32) }, { attestor: { ...expected.attestor, validBefore: 29 } },
    { attestor: { ...expected.attestor, publicKey: new Uint8Array(32) } }]) {
    assert.deepEqual(budgetWindow.verifyAttestation(compact, { ...expected, ...changes }), refused);
  }
  const tampered = new Uint8Array(compact), offset = tampered.lastIndexOf(46) + 1;
  tampered[offset] = tampered[offset] === 65 ? 66 : 65;
  assert.deepEqual(budgetWindow.verifyAttestation(tampered, expected), refused);
  assert.deepEqual(budgetWindow.verifyAttestation(compact, null as unknown as budgetWindow.ExpectedBudgetWindow), refused);
  assert.deepEqual(budgetWindow.grantDigest(17 as unknown as Uint8Array), refused);
});

test("successor and equivocation compare complete facts for one lineage", () => {
  const { mint, expected } = fixture();
  const first = budgetWindow.verifyAttestation(mint(), expected);
  const fork = budgetWindow.verifyAttestation(mint({ allot: 3 }), expected);
  const next = budgetWindow.verifyAttestation(mint({ seq: 2, iat: 12, allot: 0 }), expected);
  const overlap = budgetWindow.verifyAttestation(mint({ seq: 2, iat: 12, windowEnd: 41 }), expected);
  assert.ok(first.ok && fork.ok && next.ok && overlap.ok);
  assert.equal(budgetWindow.equivocation(first.value, fork.value), true);
  assert.equal(budgetWindow.equivocation(first.value, next.value), false);
  assert.ok(budgetWindow.verifySuccessor(first.value, next.value).ok);
  assert.deepEqual(budgetWindow.verifySuccessor(first.value, overlap.value), refused);
  assert.deepEqual(budgetWindow.verifySuccessor(next.value, first.value), refused);
  assert.equal(budgetWindow.equivocation(first.value, {} as budgetWindow.BudgetWindowFacts), false);
  assert.deepEqual(budgetWindow.allotmentHeadroom({ ...first.value, allot: -1 }, 0), { ok: false, error: "exceeded" });
});
