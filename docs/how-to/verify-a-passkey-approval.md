---
title: Verify a passkey approval
group: How-to
---

# Verify a passkey approval

Build the grant payload with `approvalDocument.grantPayload`. For one operation, compute
`invocationDigest` with every argument covered by the equality selectors, or use the sole `all`
selector for empty arguments. Encode the exact proposed grant and its ordered effect declarations.

Use `digest` over the encoded document and a fresh host nonce to create the WebAuthn challenge.
The challenge also binds the case, revision, slot, role, and requested action.

```ts
import assert from "node:assert/strict";
import { approvalDocument } from "@bounded-authority-protocol/verifier";

const challenge = approvalDocument.challenge({ documentDigest: new Uint8Array(32).fill(1),
  caseId: "case-4", revision: 1, slot: "reviewer", role: "operator", action: "approve", nonce: new Uint8Array(32).fill(2) });
assert.ok(challenge.ok);
assert.equal(challenge.value.length, 32);
```

Use a random single-use nonce in the application. Pass the original authenticator data, client
JSON and signature through `encodeAnswer`, then call `verifyAnswer` with the trusted credential
and independent ceremony context. A verified refusal records the `refuse` action. Apply host
eligibility, separation and quorum policy before issuing the approved grant. `grantSigningInput`
builds the issuer header over the document's unchanged grant payload.

See the [approval-document specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-approval-document.md).
