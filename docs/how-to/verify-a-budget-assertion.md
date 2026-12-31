---
title: Verify a budget assertion
group: How-to
---

# Verify a budget assertion

Use `budgetAssertion.verify` after checking the request envelope. Provide the exact received root
grant and assertion compacts, explicitly trusted historical root keys, the issuer and audience,
the persisted minimum sequence, and the evaluation time. An assertion's window is half-open and
uses no skew.

```ts
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { budgetAssertion } from "@bounded-authority-protocol/verifier";

const input = budgetAssertion.signingInput({ keyId: "issuer-1", jti: "assertion-61", iss: "issuer", aud: "service",
  grantDigest: createHash("sha256").update("example grant compact").digest(), currency: "USD",
  cap: 5_000, spent: 1_250, seq: 61, windowStart: 100, windowEnd: 160, iat: 100 });
assert.ok(input.ok);
assert.equal(input.value.kind, "budget_assertion");
```

With verified facts and the same bytes, `headroom` returns the remaining capacity after a proposed
amount or `{ ok: false, error: "exceeded" }`. For a previously verified delegation, use `verifyLink`
to verify one parent and child assertion pair. Check every link whose budget applies to the request.
Persist sequence floors and reserve total spending across every ancestor before acting. See the
[budget-assertion specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-budget-assertion.md).
