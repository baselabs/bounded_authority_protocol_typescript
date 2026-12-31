---
title: Verify an offline chain
group: How-to
---

# Verify an offline chain

Use the major-1 offline chain functions to check how many recorded uses were marked offline.
Each marked row commits to `offline: true`. The range can also include ordinary rows. For
signed archives, enroll historical chain keys and their windows independently. Keep the expected
archive digest, immutable object version and boundaries when the host has them.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import {
  assembleCompact, boundaryAnchorSigningInput, checkOfflineChain, countOfflineEntries,
  encodeConsumptionEntry, encodeOfflineAnchoredExport, encodeOfflineConsumptionEntry,
  publicKeyThumbprintRaw, strUtf8, verifyOfflineAnchoredExport, type ExpectedAnchor,
} from "@bounded-authority-protocol/verifier";

const chainId = "audit:receipts";
const zero = new Uint8Array(32);
const first = encodeConsumptionEntry({ chainId, sequence: 1, previousHash: zero, commitment: zero });
assert.ok(first.ok);
const second = encodeOfflineConsumptionEntry({ chainId, sequence: 2, previousHash: first.value.hash, commitment: zero });
assert.ok(second.ok);
const chain = { chainId, firstSequence: 1, lastSequence: 2, rowCount: 2, previousHash: zero, lastHash: second.value.hash };
const rows = [first.value.bytes, second.value.bytes];
const checked = checkOfflineChain({ ...chain, rows }, chain);
assert.ok(checked.ok);
assert.equal(checked.value.offlineCount, 1);

const signer = generateKeyPairSync("ed25519");
const publicKey = Buffer.from(signer.publicKey.export({ format: "jwk" }).x!, "base64url");
const keyId = "archive-1";
const keyFingerprint = publicKeyThumbprintRaw(publicKey);
const startAnchor = { anchorId: "start", chainId, sequence: 0, chainHash: zero, keyId, anchoredAt: 10, keyFingerprint };
const endAnchor = { anchorId: "end", chainId, sequence: 2, chainHash: chain.lastHash, keyId, anchoredAt: 20, keyFingerprint };
function signedAnchor(anchor: ExpectedAnchor) {
  const { keyFingerprint: _fingerprint, ...fields } = anchor;
  const input = boundaryAnchorSigningInput({ ...fields, publicKey });
  assert.ok(input.ok);
  const message = Buffer.concat([input.value.protectedSegment, strUtf8("."), input.value.payloadSegment]);
  const compact = assembleCompact(input.value, sign(null, message, signer.privateKey));
  assert.ok(compact.ok);
  return compact.value;
}
const expected = { chain, startAnchor, endAnchor, transitions: [], digest: zero, objectVersion: "receipt-v1" };
const archive = encodeOfflineAnchoredExport({
  ...chain, rows, startAnchor: signedAnchor(startAnchor), endAnchor: signedAnchor(endAnchor), transitions: [],
}, expected);
assert.ok(archive.ok);
const held = { chunks: [archive.value.archive], version: "receipt-v1" };
const keys = { keys: [{ keyId, publicKey, validFrom: 1, validBefore: null }] };
const verified = verifyOfflineAnchoredExport(held, keys, { ...expected, digest: archive.value.digest });
assert.ok(verified.ok);
const counted = countOfflineEntries(held, keys);
assert.ok(counted.ok);
assert.equal(counted.value.offlineCount, verified.value.offlineCount);
assert.equal(counted.value.facts.authorization, "not_evaluated");

const changed = Uint8Array.from(archive.value.archive);
changed[changed.length - 8] = changed[changed.length - 8]! ^ 1;
assert.deepEqual(countOfflineEntries({ ...held, chunks: [changed] }, keys), { ok: false });
```

Use `countOfflineEntries` when you have trusted historical keys and no independent boundaries.
It authenticates the archive's own boundaries and counts the marked rows between them. When you
have retained expected values, use `verifyOfflineAnchoredExport` to check archive identity and
range as well. Supply anchor times and key windows in the same unit.

The count covers the recorded range. The host keeps the journal and still enforces replay,
revocation, count and value reservations, and authorization when it
[accepts an offline grant](verify-an-offline-grant.md).

See the [offline-chain specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-offline-chain.md)
and [Verify an evidence archive](verify-an-evidence-archive.md).
