---
title: Verify an effect statement
group: How-to
---

# Verify an effect statement

An application can attach signed effect text to each operation in a proposed grant. Use
`effectStatement.encode` with the target ID and version, expected purpose, and either the exact
invocation digest or `grantDigest` over the standing grant payload. Include the optional digest of
preconditions when available.

```ts
import assert from "node:assert/strict";
import { effectStatement } from "@bounded-authority-protocol/verifier";

const content = effectStatement.encode({ application: "records", operation: "read",
  request: { kind: "invocation", digest: new Uint8Array(32).fill(1) }, target: { id: "record-4", version: "7" },
  preconditions: null, purpose: "approval", effect: "Reads record 4." });
assert.ok(content.ok);
const decoded = effectStatement.decode(content.value);
assert.ok(decoded.ok);
assert.equal(decoded.value.target.version, "7");
```

Sign the exact content digest using `contentAssertion` with profile
`io.bounded-authority/effect-statement`, `effectStatement.profileDigest()`, and the grant ID as the
subject. Bind the exact assertion digest into the corresponding operation's approval document
entry. Call `effectStatement.verify` with the exact document, assertion, content, trusted attestor
and independent purpose. Display the verified effect as untrusted text. See the
[effect-statement specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-effect-statement.md).
