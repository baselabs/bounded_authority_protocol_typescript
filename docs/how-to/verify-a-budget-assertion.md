---
title: Verify a budget assertion
group: How-to
---

# Verify a budget assertion

Use a signed budget assertion when an issuer shares the total ceiling and spending on a grant.
After verifying the request, take the exact root grant bytes, historical issuer keys, expected
issuer and audience, current time, and the sequence floor from your durable state. Use the
same floor across audiences of a grant.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { base64urlEncode, publicKeyThumbprintRaw, strUtf8, utf8Str, v2,
  budgetAssertion, sha256, type Result, type SigningInput } from "@bounded-authority-protocol/verifier";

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

const compact = signed(budgetAssertion.signingInput({
  keyId: "issuer-1", jti: "assertion-7", iss: "issuer", aud: "jobs-service",
  grantDigest: sha256(grant), currency: "USD", cap: 50_000, spent: 42_000,
  seq: 7, windowStart: 15, windowEnd: 60, iat: 14,
}), issuer.privateKey, budgetAssertion.assembleCompact);

const facts = budgetAssertion.verify(compact, grant, {
  rootKeys: [{ keyId: "issuer-1", publicKey: raw(issuer.publicKey), validFrom: 0, validBefore: null }],
  issuer: "issuer", audience: "jobs-service", minSeq: 7, now: 20,
});
assert.ok(facts.ok);
assert.equal(facts.value.trust, "not_evaluated");
assert.deepEqual(budgetAssertion.headroom(compact, facts.value, 3_000), { ok: true, value: 5_000 });
assert.deepEqual(budgetAssertion.headroom(compact, facts.value, 9_000), { ok: false, error: "exceeded" });
```

Use the same assertion bytes for `headroom`. Amounts are in the smallest unit of the currency.
The window ends at `windowEnd` with no skew. Keep the accepted sequence floor across restarts.

With a [verified delegation](verify-a-delegation.md), check each parent and child assertion
pair with `verifyLink`. Before acting, apply live policy and revocation, reserve the invocation
against replay, and reserve spending against every applicable ancestor in one durable transaction.
The signed totals cannot establish current balances. Use a [budget window](verify-a-budget-window.md)
when the issuer keeps its totals private.

[Specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-budget-assertion.md)
