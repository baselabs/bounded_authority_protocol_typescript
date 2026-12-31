---
title: Prepare an MCP tool call for verification
group: How-to
---

# Prepare an MCP tool call for verification

Use `toolCallArtifact.prepare` on the exact received JSON-RPC bytes. Configure the operation name,
required capabilities, and any additional metadata keys your host accepts as transit metadata.
The artifact format fixes the MCP revision to `2026-07-28`.

```ts
import assert from "node:assert/strict";
import { strUtf8, toolCallArtifact, utf8Str } from "@bounded-authority-protocol/verifier";

// These compact-shaped strings demonstrate preparation only.
const frame = strUtf8(JSON.stringify({
  jsonrpc: "2.0", id: 1, method: "tools/call",
  params: {
    name: "record.read", arguments: { count: 3 },
    _meta: {
      "io.bounded-authority/capability-authorization": { grant: "h.p.s", proof: "h.p.s" },
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientCapabilities": {},
    },
  },
}));
const prepared = toolCallArtifact.prepare(frame, {
  artifactFormat: "io.bounded-authority/mcp-tool-call", operation: "record.read",
  requiredCapabilities: [], transitMetadataKeys: [],
});
assert.ok(prepared.ok);
assert.equal(utf8Str(prepared.value.artifact), '{"arguments":{"count":3},"name":"record.read"}');
assert.equal(prepared.value.verification, "not_evaluated");
```

Pass the prepared `credentials` to `detachedArtifact.checkEnvelope` together with the prepared
digest, format and `castArguments`. Derive the remaining verification context from the host. Use
`dispatchParameters` from this same preparation after enforcing host authorization and replay
policy. A change to input responses or request state changes the artifact and requires a new
invocation ID.

Only top-level parameter metadata is removed. An `_meta` member within tool arguments stays in
the artifact. Argument tags come from decoding the canonical bytes, so `3.0` becomes integer `3`.
See the [tool-call artifact specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-tool-call-artifact.md).
