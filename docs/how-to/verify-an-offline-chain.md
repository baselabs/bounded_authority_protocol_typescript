---
title: Verify an offline chain
group: How-to
---

# Verify an offline chain

Use the major-1 offline chain functions when a host records consumption that occurred during an
issuer outage. A marked row commits to `offline: true`. It keeps the ordinary chain prefix, so the
next row links to the marked bytes. The range can contain both kinds of rows.

```ts
import assert from "node:assert/strict";
import { checkOfflineChain, encodeOfflineConsumptionEntry } from "@bounded-authority-protocol/verifier";

const chainId = "audit:receipts";
const previousHash = new Uint8Array(32);
const marked = encodeOfflineConsumptionEntry({ chainId, sequence: 1, previousHash, commitment: new Uint8Array(32) });
assert.ok(marked.ok);
const boundary = { chainId, firstSequence: 1, lastSequence: 1, rowCount: 1, previousHash, lastHash: marked.value.hash };
const verified = checkOfflineChain({ ...boundary, rows: [marked.value.bytes] }, boundary);
assert.ok(verified.ok);
assert.equal(verified.value.offlineCount, 1);
```

For archival, sign the boundary anchors using `boundaryAnchorSigningInput` and frame the range
with `encodeOfflineAnchoredExport`. Use `verifyOfflineAnchoredExport` with the archive digest,
object version, independently expected boundaries and historical keys from the host. When the
host has only trusted historical keys, `countOfflineEntries` derives boundaries from the archive
and verifies their signatures, key windows and every row. The host supplies its own archive
identity and retention policy.

The ordinary major-1 chain and archive functions reject marked rows. See the
[offline-chain specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-offline-chain.md).
