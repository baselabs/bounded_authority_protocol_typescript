---
title: Verify a delegation
group: How-to
---

# Verify a delegation

Use `delegation.checkEnvelope` when a holder presents a delegation chain and a standard major-2
proof bound to the final grant. Supply the issuer's historical root keys, the intended audience,
chain depth limit, withdrawal freshness limit, and the host's independent request context. Each
link binds its exact parent compact and the parent's holder. Scope and offline ceilings can only
narrow.

The issuer signs a `contentAssertion` over the bytes produced by `withdrawalContent`. Its subject
is the base64url SHA-256 digest of the root grant. Use `io.bounded-authority/withdrawal-list` as the
profile identifier and SHA-256 of that identifier as its profile digest. Require a fresh signed list
even if the list is empty. The profile's content digest is `contentAssertion.contentDigest`.

```ts
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { delegation } from "@bounded-authority-protocol/verifier";

const rootDigest = createHash("sha256").update("example root compact").digest();
const emptyList = delegation.withdrawalContent(rootDigest, []);
assert.ok(emptyList.ok);
assert.deepEqual([...emptyList.value], [...rootDigest]);
```

A holder uses `grantSigningInput` and `assembleCompact` to prepare and assemble a signed link.
`checkChain` checks delegation and withdrawal evidence alone. Use each entry of a verified
`offlinePath` in root-to-leaf order to reserve every ancestor's count atomically, keyed by link
digest and matched audience. The host verifies live state and decides whether to act. See the
[delegation specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-delegated-grant.md).
