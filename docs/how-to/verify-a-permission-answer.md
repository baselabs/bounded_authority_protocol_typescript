---
title: Verify a permission answer
group: How-to
---

# Verify a permission answer

Use `permissionAnswer` when an ACP holder answers a pending permission request. Pin the request's
operation, complete typed arguments, session ID, invocation UUID and available option identifiers
when the host presents the request.

```ts
import assert from "node:assert/strict";
import { jsonDecode, permissionAnswer, strUtf8 } from "@bounded-authority-protocol/verifier";

const read = { operation: "record.read", sessionId: "session-1", castArguments: jsonDecode(strUtf8('{"id":"record-1"}')) };
const digest = permissionAnswer.requestDigest(read);
assert.ok(digest.ok);
assert.equal(digest.value.length, 32);
const otherSession = permissionAnswer.requestDigest({ ...read, sessionId: "session-2" });
assert.ok(otherSession.ok);
assert.notDeepEqual(otherSession.value, digest.value);
```

For a received `selected` outcome, pass the raw grant and holder proof plus the selected option
from the outcome to `permissionAnswer.checkEnvelope`. Supply the pending context independently.
The grant covers the fixed operation `ba.acp.permission.approve`. Its selectors can constrain the
underlying operation, typed arguments, session, request digest, and selected option.

The holder builds the exact JWS signing input with `proofSigningInput` and calls `assembleCompact`
with the resulting Ed25519 signature. The host verifies ACP correlation and reserves the pending
invocation atomically before applying the verified answer. See the
[permission-answer specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-permission-answer.md).
