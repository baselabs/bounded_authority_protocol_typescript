---
title: Verify a budget window
group: How-to
---

# Verify a budget window

Use `budgetWindow` when a configured meter issues an allotment to a durable draw state. First
verify the request through its contract-major. Hash the exact grant compact with `grantDigest`,
then pass that digest, meter configuration, expected draw-state identity, sequence floor, maximum
age and evaluation time to `verifyAttestation`.

```ts
import assert from "node:assert/strict";
import { budgetWindow, strUtf8 } from "@bounded-authority-protocol/verifier";

const framedExample = budgetWindow.grantDigest(strUtf8("e30.e30.AA"));
assert.ok(framedExample.ok);
assert.equal(framedExample.value.length, 32);
assert.deepEqual(budgetWindow.grantDigest(strUtf8("incomplete.compact")), { ok: false });
```

Use `allotmentHeadroom` with the host's total draw for the window, including the requested amount.
Zero allotment pauses the meter. Store the accepted sequence floor and update durable draw state
before acting. `verifySuccessor` checks ordering and compatible windows, and `equivocation`
detects distinct signed attestations at one sequence in the same lineage.

The issuer prepares the exact JWS with `attestationSigningInput` and assembles it with
`assembleCompact` after signing. See the
[budget-window specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-budget-window-v1.md).
