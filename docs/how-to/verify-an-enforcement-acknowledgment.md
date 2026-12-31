---
title: Verify an enforcement acknowledgment
group: How-to
---

# Verify an enforcement acknowledgment

After configuring the sandbox, a host can attest how it mediates each canonical policy member.
Use `enforcementAcknowledgmentSigningInput` and `assembleEnforcementAcknowledgment` to produce
its exact host-signed compact. Record the invocation ID and session ID alongside the statement
and policy digests from the verified issuer statement.

```ts
import assert from "node:assert/strict";
import { sessionBounds } from "@bounded-authority-protocol/verifier";

const input = sessionBounds.enforcementAcknowledgmentSigningInput({
  hostKeyId: "host-a", sessionId: "session-1", invocationId: "123e4567-e89b-42d3-a456-426614174000", issuedAt: 20,
  boundsDigest: new Uint8Array(32).fill(1), statementDigest: new Uint8Array(32).fill(2),
  mechanisms: [
    { member: "/file_system_roots", mechanism: "deny-all" }, { member: "/command_patterns", mechanism: "deny-all" },
    { member: "/network_destinations", mechanism: "deny-all" }, { member: "/publication", mechanism: "deny-all" },
  ],
});
assert.ok(input.ok);
```

Supply the exact issuer statement, expected session configuration and a trusted host key to
`checkEnforcementAcknowledgment`. It checks coverage for each category and each member, including
the publication broker when present. The host owns actual mediation. See the
[session-bounds specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-session-bounds.md).
