---
title: Verify session bounds
group: How-to
---

# Verify session bounds

Use `sessionBounds.checkSessionProof` to check a standard major-2 grant and proof for the fixed
operation `ba.acp.session.create`. Provide the raw issuer bounds statement, its expected build,
nonce, decision ID, historical issuer key, and the session configuration chosen by the host.
The verifier recomputes both exact digests and checks filesystem and tool-server containment.

```ts
import assert from "node:assert/strict";
import { sessionBounds } from "@bounded-authority-protocol/verifier";

const policy: sessionBounds.SandboxBounds = {
  fileSystemRoots: [{ path: "/work", mode: "read" }], commandPatterns: [], networkDestinations: [],
};
const context: sessionBounds.SessionContext = {
  workingDirectory: "/work/reports", roots: [{ path: "/work/reports", mode: "read" }], toolServers: [],
};
assert.equal(sessionBounds.withinBounds(policy, context), true);
assert.ok(sessionBounds.boundsDigest(policy).ok);
```

The issuer calls `boundsStatementSigningInput` and `assembleBoundsStatement`. The holder uses
`sessionProofSigningInput` with the two digests from `checkBoundsStatement` and assembles the
standard proof with `v2.assembleCompact`. A host reserves the nonce and invocation and applies
its configured sandbox before starting the session. See the
[session-bounds specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-session-bounds.md).
