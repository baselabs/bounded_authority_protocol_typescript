---
title: Verify an evidence archive
group: How-to
---

# Verify an evidence archive

Use an evidence archive to hand a recipient evidence they can check offline. Enroll the signer's
historical public key and key window independently. Retain the expected issuer, audience, subject,
schedule, any trusted capture time, and the last accepted generation as a checkpoint.

## Sign the inventory and verify the held bytes

Encode record pages, measure each part, and list the parts in ascending order by reference.
Sign the content assertion over the exact inventory. The receiver measures the parts it
actually holds before reading any records.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { contentAssertion, evidenceArchive, strUtf8 } from "@bounded-authority-protocol/verifier";

const page = evidenceArchive.encodeRecords("outcome", [{
  kind: "outcome", ref: "outcome-1",
  values: { decision: "decision-1", state: "indeterminate", effect: "unknown", atUs: 120 },
}]);
assert.ok(page.ok);
const measured = evidenceArchive.measurePart([page.value]);
assert.ok(measured.ok);
const subject = "audit-stream", schedule = "daily";
const inventory = evidenceArchive.encodeInventory({
  subject, schedule, run: "capture-1", capturedAtUs: 120, more: false, amends: null,
  parts: [{ ref: "outcomes", kind: "outcome", records: 1, ...measured.value }],
});
assert.ok(inventory.ok);
const lineage = evidenceArchive.lineageSubject(subject, schedule);
const digest = contentAssertion.contentDigest(inventory.value);
assert.ok(lineage.ok && digest.ok);

const signer = generateKeyPairSync("ed25519");
const input = contentAssertion.assertionSigningInput({
  attestorKeyId: "capture-key", jti: "capture-1", iss: "capture", aud: "reader",
  sub: lineage.value, profile: "io.bounded-authority/evidence-archive",
  profileDigest: evidenceArchive.profileDigest(), contentDigest: digest.value,
  gen: 1, prev: new Uint8Array(32), iat: 10, nbf: 11, exp: 30,
});
assert.ok(input.ok);
const message = Buffer.concat([input.value.protectedSegment, strUtf8("."), input.value.payloadSegment]);
const assertion = contentAssertion.assembleCompact(input.value, sign(null, message, signer.privateKey));
assert.ok(assertion.ok);

const publicKey = Buffer.from(signer.publicKey.export({ format: "jwk" }).x!, "base64url");
const facts = evidenceArchive.verifyGeneration(inventory.value, assertion.value, {
  subject, schedule, issuer: "capture", audience: "reader",
  signer: { keyId: "capture-key", publicKey, validFrom: 0, validBefore: 40 },
  time: { kind: "at", now: 20 },
});
assert.ok(facts.ok);
assert.equal(facts.value.historyFrom, 1);
assert.equal(facts.value.trust, "not_evaluated");

const held = evidenceArchive.measurePart([page.value.subarray(0, 13), page.value.subarray(13)]);
assert.ok(held.ok);
assert.ok(evidenceArchive.verifyParts(facts.value, [{ ref: "outcomes", ...held.value }]).ok);
const records = evidenceArchive.readRecords(facts.value, "outcomes", page.value);
assert.ok(records.ok);
const record = records.value[0];
assert.ok(record?.kind === "outcome");
assert.equal(record.values.effect, "unknown");
assert.deepEqual(evidenceArchive.verifyParts(facts.value, []), { ok: false });
```

Keep the result of `verifyNext` as the next checkpoint to detect replay, gaps or forks in the
lineage you observe. Use `"asserted"` for a historical read when you have no trusted time.
That mode checks the signed not-before time and cannot detect backdating with a retired key.

Use `verifySegment` with pinned historical chain keys to establish where a consumption segment's
first key came from. An inventory signer's voucher alone may be insufficient for your policy.
Verify a late witness amendment and each receipt using its independently pinned witness key.
The archive preserves events as recorded, including unknown effects. The host sets trust and
retention policy and decides whether the checked evidence is sufficient for its use.

See the [evidence-archive specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-evidence-archive.md)
and try the [signed evidence archives notebook](../notebooks/evidence-archives.ipynb).
