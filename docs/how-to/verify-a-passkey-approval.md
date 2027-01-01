---
title: Verify a passkey approval
group: How-to
---

# Verify a passkey approval

Use a passkey to record a person's approval or refusal of one exact proposed grant. Before
requesting an answer, save the approval document, case, revision, slot, role, action and fresh
single-use nonce. Verify against your service's RP ID and origin, current time, and the public
key and validity window from the assigned person's trusted credential registration.

## Prepare the challenge and verify the answer

This example uses a throwaway P-256 key to generate the same byte fields a browser returns.
In production, give the raw challenge to `navigator.credentials.get` with user verification
required. Preserve `rawId`, `authenticatorData`, `clientDataJSON` and `signature` as returned.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { approvalDocument, jsonDecode, publicKeyThumbprintRaw, sha256, strUtf8 } from "@bounded-authority-protocol/verifier";

const holder = generateKeyPairSync("ed25519");
const holderKey = Buffer.from(holder.publicKey.export({ format: "jwk" }).x!, "base64url");
const payload = approvalDocument.grantPayload(2, {
  keyId: "issuer-1", issuer: "issuer", grantId: "grant-1", audiences: ["records"],
  issuedAt: 10, notBefore: 11, expiresAt: 60,
  holderThumbprint: Buffer.from(publicKeyThumbprintRaw(holderKey)).toString("base64url"),
  operations: [{ name: "record.read", selectors: ["all"] }],
});
assert.ok(payload.ok);
const invocation = approvalDocument.invocationDigest(payload.value, "record.read", jsonDecode(strUtf8("{}")));
assert.ok(invocation.ok);
const context = { domain: "public", environment: "sandbox", realm: "local", application: "records" };
const document = approvalDocument.encode({
  context, requester: "requester", initiator: "initiator",
  basis: { kind: "authority_profile", path: "read" }, profileRevision: "policy-1",
  grant: payload.value, effects: [{ kind: "absent", operation: "record.read" }],
  form: { kind: "one_operation", invocation: invocation.value }, expiresAt: 60,
});
assert.ok(document.ok);
const digest = approvalDocument.digest(document.value);
assert.ok(digest.ok);
const ceremony = { caseId: "case-1", revision: 1, slot: "slot-1", role: "operator", action: "approve" as const,
  nonce: randomBytes(32) };
const challenge = approvalDocument.challenge({ ...ceremony, documentDigest: digest.value });
assert.ok(challenge.ok);

const passkey = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const credentialId = Uint8Array.of(1, 2, 3);
const rpId = "records.example";
const origin = "https://records.example";
const clientDataJson = strUtf8(JSON.stringify({
  type: "webauthn.get", challenge: Buffer.from(challenge.value).toString("base64url"), origin, crossOrigin: false,
}));
const authenticatorData = new Uint8Array(37);
authenticatorData.set(sha256(strUtf8(rpId)));
authenticatorData[32] = 0x05; // User present and verified.
new DataView(authenticatorData.buffer).setUint32(33, 1);
const signature = sign("sha256", Buffer.concat([authenticatorData, sha256(clientDataJson)]), passkey.privateKey);
const answer = approvalDocument.encodeAnswer({ credentialId, nonce: ceremony.nonce, authenticatorData, clientDataJson, signature });
assert.ok(answer.ok);

const jwk = passkey.publicKey.export({ format: "jwk" });
const point = Buffer.concat([Uint8Array.of(4), Buffer.from(jwk.x!, "base64url"), Buffer.from(jwk.y!, "base64url")]);
const expected: approvalDocument.ExpectedAnswer = {
  ...ceremony, context, person: "approver-1", rpId, origin, time: 20, separation: "required",
  credential: { credentialId, person: "approver-1", publicKey: { algorithm: "es256", point }, validFrom: 15, validBefore: 40 },
};
const facts = approvalDocument.verifyAnswer(document.value, answer.value, expected);
assert.ok(facts.ok);
assert.equal(facts.value.signCount, 1);
assert.equal(facts.value.trust, "not_evaluated");
assert.deepEqual(approvalDocument.verifyAnswer(document.value, answer.value, {
  ...expected, origin: "https://other.example",
}), { ok: false });
```

For a one-operation grant with arguments, cover every argument leaf with an equality selector
on the leaf or an ancestor. Use the sole `all` selector for empty arguments. A host can require
a [signed effect statement](verify-an-effect-statement.md) before showing the document.

Consume the ceremony nonce once and track credential status and counter policy in the host.
Check approver eligibility, separation and quorum before issuance. A verified `refuse` answer
records the refusal. After approval, `grantSigningInput` prepares the issuer header over the
document's unchanged grant payload.

When the approval must also cover conditions your service enforces outside the grant, follow
[Approve a grant with host terms](approve-with-host-terms.md).

See the [approval-document specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-approval-document.md)
and [Verify an evidence archive](verify-an-evidence-archive.md).
