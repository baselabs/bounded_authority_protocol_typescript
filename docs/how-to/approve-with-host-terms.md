---
title: Approve a grant with host terms
group: How-to
---

# Approve a grant with host terms

Use this guide when your service enforces conditions that a grant cannot express, and a person's
passkey approval must cover them. You store the conditions as terms and put their digest in the
document the person approves. Verification refuses the answer, and the issuer signing input refuses
the grant, when the digest of your stored terms differs.

Read [Verify a passkey approval](verify-a-passkey-approval.md) first. It explains the ceremony and
the trusted credential. This guide uses `approvalDocumentV2`, which accepts only revision 2
documents. The challenge, answer encoding, grant payload and invocation digest are the same in both
revisions, so those calls stay on `approvalDocument`.

## Define the terms

Choose a format for your terms and put its name inside the bytes, so the same bytes cannot mean
something else under another format. Store the exact bytes and hash those. Terms can only add limits
to the grant.

## Approve, issue and refuse changed terms

This example limits an export to one destination and 500 rows. A throwaway P-256 key generates the
byte fields a browser returns, and a throwaway Ed25519 key stands in for the issuer's signer.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { approvalDocument, approvalDocumentV2, jcsEncode, jsonDecode, publicKeyThumbprintRaw, sha256, strUtf8, v2 } from "@bounded-authority-protocol/verifier";

// Your service stores these bytes with the case.
const encodeTerms = (destination: string, maxRows: number) => jcsEncode(jsonDecode(strUtf8(JSON.stringify({
  format: "records.example/export-terms/1", destination, max_rows: maxRows,
}))));
const storedTerms = encodeTerms("archive-1", 500);

// Propose the grant and put the terms digest in the document.
const holder = generateKeyPairSync("ed25519");
const holderKey = Buffer.from(holder.publicKey.export({ format: "jwk" }).x!, "base64url");
const payload = approvalDocument.grantPayload(2, {
  keyId: "issuer-1", issuer: "issuer", grantId: "grant-1", audiences: ["records"],
  issuedAt: 10, notBefore: 11, expiresAt: 60,
  holderThumbprint: Buffer.from(publicKeyThumbprintRaw(holderKey)).toString("base64url"),
  operations: [{ name: "records.export", selectors: ["all"] }],
});
assert.ok(payload.ok);
const context = { domain: "public", environment: "sandbox", realm: "local", application: "records" };
const document = approvalDocumentV2.encode({
  context, requester: "requester", initiator: "initiator",
  basis: { kind: "authority_profile", path: "export" }, profileRevision: "policy-1",
  grant: payload.value, effects: [{ kind: "absent", operation: "records.export" }],
  form: { kind: "standing", cap: null }, expiresAt: 60, termsDigest: sha256(storedTerms),
});
assert.ok(document.ok);

// Before the challenge, check the saved document against your stored terms again.
const proposed = approvalDocumentV2.decode(document.value);
assert.ok(proposed.ok);
assert.deepEqual(Buffer.from(proposed.value.termsDigest), Buffer.from(sha256(storedTerms)));
const digest = approvalDocumentV2.digest(document.value);
assert.ok(digest.ok);
const ceremony = { caseId: "case-1", revision: 1, slot: "slot-1", role: "operator", action: "approve" as const,
  nonce: randomBytes(32) };
const challenge = approvalDocument.challenge({ ...ceremony, documentDigest: digest.value });
assert.ok(challenge.ok);

// The browser returns these fields from navigator.credentials.get.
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

// Verify the answer with the digest of your stored terms.
const jwk = passkey.publicKey.export({ format: "jwk" });
const point = Buffer.concat([Uint8Array.of(4), Buffer.from(jwk.x!, "base64url"), Buffer.from(jwk.y!, "base64url")]);
const expected: approvalDocumentV2.ExpectedAnswer = {
  ...ceremony, context, person: "approver-1", rpId, origin, time: 20, separation: "required",
  credential: { credentialId, person: "approver-1", publicKey: { algorithm: "es256", point }, validFrom: 15, validBefore: 40 },
  termsDigest: sha256(storedTerms),
};
const facts = approvalDocumentV2.verifyAnswer(document.value, answer.value, expected);
assert.ok(facts.ok);
assert.equal(facts.value.version, 2);
assert.equal(facts.value.action, "approve");
assert.equal(facts.value.trust, "not_evaluated");

// Issue only from the document the person approved.
const approved = approvalDocumentV2.digest(document.value);
assert.ok(approved.ok);
assert.deepEqual(approved.value, facts.value.documentDigest);
const input = approvalDocumentV2.grantSigningInput(document.value, sha256(storedTerms), "issuer-1");
assert.ok(input.ok);
const issuer = generateKeyPairSync("ed25519");
const grant = v2.assembleCompact(input.value,
  sign(null, Buffer.concat([input.value.protectedSegment, strUtf8("."), input.value.payloadSegment]), issuer.privateKey));
assert.ok(grant.ok);

// Someone raises the stored limit after the approval. Both calls refuse.
const changed = sha256(encodeTerms("archive-1", 50_000));
assert.deepEqual(approvalDocumentV2.verifyAnswer(document.value, answer.value, { ...expected, termsDigest: changed }), { ok: false });
assert.deepEqual(approvalDocumentV2.grantSigningInput(document.value, changed, "issuer-1"), { ok: false });
```

Set the expected `termsDigest` from the terms your service stores. A digest copied from the document
always matches and proves nothing about your terms. To change the terms, prepare a new document and
ask for a new approval.

Record in the case that it uses revision 2, and choose the namespace from that record. No function
selects the revision from received bytes, and each revision refuses the other's documents.

## Verify an effect statement

Call `approvalDocumentV2.verifyEffectStatement` with the same arguments as
[`effectStatement.verify`](verify-an-effect-statement.md). Its expected document digest covers the
terms.

## Enforce and keep the terms

- Show the person the terms that the digest covers, together with the grant.
- Issue only from the document whose digest equals `documentDigest` in the facts. Another document
  can carry the same terms digest and a different grant.
- Enforce the terms at every use of the grant. The grant has no reference to them, so a service that
  sees only the grant cannot know that they exist.
- Keep the exact terms bytes and the approved document as long as you keep the evidence of the approval.

A verified answer grants nothing by itself. The host still consumes the nonce once and applies its
slot, eligibility, revocation and quorum rules.

See the [approval-document specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-approval-document.md#revision-2-host-terms)
for every host duty.
