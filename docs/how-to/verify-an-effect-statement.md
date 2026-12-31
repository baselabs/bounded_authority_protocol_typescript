---
title: Verify an effect statement
group: How-to
---

# Verify an effect statement

Use an effect statement to show an approver what the application says a proposed grant will do.
Keep the proposed document's digest, expected purpose and approval context. Enroll the
application's historical attestor key separately, and supply the expected issuer, audience
and time when verifying.

Bind either the exact invocation digest or the standing grant payload digest. Include the target
version and, when available, the digest of preconditions. Sign a content assertion over the
statement bytes, then bind the exact assertion digest into that operation's approval entry.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { approvalDocument, contentAssertion, effectStatement, publicKeyThumbprintRaw, strUtf8 } from "@bounded-authority-protocol/verifier";

const signer = generateKeyPairSync("ed25519");
const publicKey = Buffer.from(signer.publicKey.export({ format: "jwk" }).x!, "base64url");
const grant = approvalDocument.grantPayload(2, { keyId: "iss", issuer: "issuer", grantId: "read-1", audiences: ["service"], issuedAt: 10,
  notBefore: 12, expiresAt: 60, operations: [{ name: "read", selectors: ["all"] }], holderThumbprint: Buffer.from(publicKeyThumbprintRaw(publicKey)).toString("base64url") });
assert.ok(grant.ok);
const grantDigest = effectStatement.grantDigest(grant.value);
assert.ok(grantDigest.ok);
const statement: effectStatement.Statement = { application: "records", operation: "read", request: { kind: "grant", digest: grantDigest.value },
  target: { id: "file-1", version: "7" }, preconditions: null, purpose: "approval", effect: "Read the file." };
const bytes = effectStatement.encode(statement);
assert.ok(bytes.ok);
const contentDigest = contentAssertion.contentDigest(bytes.value);
assert.ok(contentDigest.ok);
const keyId = "application-key";
const input = contentAssertion.assertionSigningInput({ attestorKeyId: keyId, jti: "effect-1", iss: "application-issuer", aud: "approver",
  sub: "read-1", profile: "io.bounded-authority/effect-statement", profileDigest: effectStatement.profileDigest(), contentDigest: contentDigest.value,
  gen: 1, prev: new Uint8Array(32), iat: 10, nbf: 12, exp: 50 });
assert.ok(input.ok);
const signature = sign(null, Buffer.concat([input.value.protectedSegment, strUtf8("."), input.value.payloadSegment]), signer.privateKey);
const compact = contentAssertion.assembleCompact(input.value, signature);
assert.ok(compact.ok);
const assertionDigest = contentAssertion.assertionDigest(compact.value);
assert.ok(assertionDigest.ok);
const document = approvalDocument.encode({ context: { domain: "local", environment: "work", realm: "staff", application: "records" },
  requester: "requester", initiator: null, basis: { kind: "authority_profile", path: "read" }, profileRevision: "1", grant: grant.value,
  effects: [{ operation: "read", kind: "statement", digest: assertionDigest.value }], form: { kind: "standing", cap: null }, expiresAt: 60 });
assert.ok(document.ok);
const documentDigest = approvalDocument.digest(document.value);
assert.ok(documentDigest.ok);
const expected: effectStatement.Expected = { documentDigest: documentDigest.value, attestor: { keyId, publicKey, validFrom: 0, validBefore: 60 },
  issuer: "application-issuer", audience: "approver", purpose: "approval", time: 20 };
const facts = effectStatement.verify(document.value, compact.value, bytes.value, expected);
assert.ok(facts.ok);
assert.equal(facts.value.trust, "not_evaluated");
assert.equal(facts.value.target.version, "7");

const changed = effectStatement.encode({ ...statement, target: { id: "file-1", version: "8" } });
assert.ok(changed.ok);
assert.deepEqual(effectStatement.verify(document.value, compact.value, changed.value, expected), { ok: false });
```

Display the effect as untrusted text. Verification proves what the attestor signed about the
named grant and target. Check live attestor status and the current target version or preconditions
before relying on it. The host still verifies the [approval](verify-a-passkey-approval.md),
decides policy and reserves any invocation before executing it.

See the [effect-statement specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-effect-statement.md).
