---
title: Verify an evidence archive
group: How-to
---

# Verify an evidence archive

Use `evidenceArchive.verifyGeneration` with the exact inventory bytes, its content assertion,
trusted historical signer, and expected subject and schedule. Choose a retained trusted time or
`"asserted"` to check the assertion at its signed not-before time. The inventory records what
its signer declared at capture. A retained checkpoint lets you check subsequent generations.

```ts
import assert from "node:assert/strict";
import { evidenceArchive, strUtf8 } from "@bounded-authority-protocol/verifier";

const held = evidenceArchive.measurePart([strUtf8("record "), strUtf8("bytes")]);
assert.ok(held.ok);
assert.equal(held.value.length, 12);
const subject = evidenceArchive.lineageSubject("evidence-stream", "daily");
assert.ok(subject.ok);
assert.equal(subject.value.length, 43);
```

Measure all held parts and use `verifyParts` to check that the set equals the inventory. Use
`readRecords` to read one committed page. `verifySegment` checks the archived chain under its
named major and reports whether its first key was pinned, reached by verified transitions, or
vouched for by the inventory signer. A caller can require independent key provenance. To accept
additional witness receipts, verify the amendment and each returned witness against its pinned
witness key. Retain the result of `verifyNext` as the next lineage checkpoint.

Producers encode homogeneous pages with `encodeRecords` and inventories with `encodeInventory`.
Use `lineageSubject` and `profileDigest` when building the inventory's content assertion. See the
[evidence-archive specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-evidence-archive.md).
