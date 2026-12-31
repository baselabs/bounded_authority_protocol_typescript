---
title: Verify a budget window
group: How-to
---

# Verify a budget window

Use a budget window when a meter allots a quantity to one service and keeps the overall totals
private. Verify the request first. Supply the exact grant compact, the meter's enrolled historical
key, the expected issuer, audience, budget and unit, the stored sequence floor, a maximum age,
and the host's current time.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { base64urlEncode, publicKeyThumbprintRaw, strUtf8, utf8Str, v2,
  budgetWindow, type Result, type SigningInput } from "@bounded-authority-protocol/verifier";

const raw = (key: KeyObject) => Buffer.from(key.export({ format: "jwk" }).x!, "base64url");
const thumbprint = (key: KeyObject) => utf8Str(base64urlEncode(publicKeyThumbprintRaw(raw(key))));
function signed(prepared: Result<SigningInput>, key: KeyObject, assemble = v2.assembleCompact) {
  assert.ok(prepared.ok);
  const input = prepared.value;
  const message = Buffer.concat([input.protectedSegment, strUtf8("."), input.payloadSegment]);
  const compact = assemble(input, sign(null, message, key));
  assert.ok(compact.ok);
  return compact.value;
}

const issuer = generateKeyPairSync("ed25519");
const holder = generateKeyPairSync("ed25519");
const grant = signed(v2.grantSigningInput({
  keyId: "issuer-1", issuer: "issuer", grantId: "jobs", audiences: ["jobs-service"],
  issuedAt: 10, notBefore: 10, expiresAt: 100, holderThumbprint: thumbprint(holder.publicKey),
  operations: [{ name: "job.start", selectors: ["all"] }],
}), issuer.privateKey);

const digest = budgetWindow.grantDigest(grant);
assert.ok(digest.ok);
const meter = generateKeyPairSync("ed25519");
const compact = signed(budgetWindow.attestationSigningInput({
  attestorKeyId: "meter-1", jti: "allotment-1", iss: "meter", aud: "jobs-service",
  budget: "gpu", unit: "gpu-second", grantDigest: digest.value, allot: 600, seq: 1,
  windowStart: 10, windowEnd: 40, iat: 11, nbf: 12, exp: 30,
}), meter.privateKey, budgetWindow.assembleCompact);

const expected: budgetWindow.ExpectedBudgetWindow = {
  attestor: { keyId: "meter-1", publicKey: raw(meter.publicKey), validFrom: 0, validBefore: 60 },
  issuer: "meter", audience: "jobs-service", budget: "gpu", unit: "gpu-second",
  grantDigest: digest.value, minSeq: 1, maxAge: 20, now: 20,
};
const facts = budgetWindow.verifyAttestation(compact, expected);
assert.ok(facts.ok);
assert.equal(facts.value.trust, "not_evaluated");
assert.deepEqual(budgetWindow.allotmentHeadroom(facts.value, 450), { ok: true, value: 150 });
assert.deepEqual(budgetWindow.verifyAttestation(compact, { ...expected, audience: "other" }), { ok: false });
assert.deepEqual(budgetWindow.allotmentHeadroom(facts.value, 601), { ok: false, error: "exceeded" });
```

Pass the total drawn in the window, including the proposed request, to `allotmentHeadroom`.
Zero allotment pauses the meter. Keep the accepted sequence floor and total draw in durable
storage. Check replay, revocation and policy before reserving the draw atomically and acting.
The verifier has no record of what has been drawn.

Use `verifySuccessor` to compare verified windows in the same lineage and `equivocation` to
identify distinct attestations at one sequence. Use a [budget assertion](verify-a-budget-assertion.md)
when the issuer shares the ceiling and spent amounts.

[Specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-budget-window-v1.md)
