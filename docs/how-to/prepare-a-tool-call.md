---
title: Prepare an MCP tool call for verification
group: How-to
---

# Prepare an MCP tool call for verification

Use `toolCallArtifact.prepare` on the exact received JSON-RPC bytes. Configure the tool's operation
name, required capabilities and any additional transit metadata keys the host accepts. The
artifact fixes the MCP revision to `2026-07-28`. Keep the expected invocation, trusted issuer,
audience, arrival time and nonce policy for the subsequent detached envelope check.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { base64urlEncode, publicKeyThumbprintRaw, strUtf8, utf8Str, v2,
  detachedArtifact, jsonDecode, toolCallArtifact, type Result, type SigningInput } from "@bounded-authority-protocol/verifier";

const raw = (key: KeyObject) => Buffer.from(key.export({ format: "jwk" }).x!, "base64url");
const thumbprint = (key: KeyObject) => utf8Str(base64urlEncode(publicKeyThumbprintRaw(raw(key))));
function signed(prepared: Result<SigningInput>, key: KeyObject, assemble = v2.assembleCompact) {
  assert.ok(prepared.ok);
  const input = prepared.value;
  const message = Buffer.concat([input.protectedSegment, strUtf8("."), input.payloadSegment]);
  const compact = assemble(input, sign(null, message, key));
  assert.ok(compact.ok);
  return compact.value;
}

const issuer = generateKeyPairSync("ed25519");
const holder = generateKeyPairSync("ed25519");
const artifactFormat = "io.bounded-authority/mcp-tool-call";
const operation = "record.read";
const invocationId = "123e4567-e89b-42d3-a456-426614174001";
const args = { count: 3 };
const grant = signed(v2.grantSigningInput({
  keyId: "issuer-1", issuer: "issuer", grantId: "tool-grant", audiences: ["tools"],
  issuedAt: 8, notBefore: 10, expiresAt: 40, holderThumbprint: thumbprint(holder.publicKey),
  operations: [{ name: operation, selectors: ["all"] }],
}), issuer.privateKey);

// The sender prepares the canonical artifact before adding the credentials to the frame.
const artifact = strUtf8(JSON.stringify({ arguments: args, name: operation }));
const digest = detachedArtifact.artifactDigest(artifact);
assert.ok(digest.ok);
const proof = signed(detachedArtifact.proofSigningInput({
  holderPublicKey: raw(holder.publicKey), grantCompact: grant, proofId: "proof-1",
  invocationId, issuedAt: 12, operation, castArguments: jsonDecode(strUtf8(JSON.stringify(args))),
  artifactDigest: digest.value, artifactFormat,
}), holder.privateKey, detachedArtifact.assembleCompact);

function prepare(count: number) {
  return toolCallArtifact.prepare(strUtf8(JSON.stringify({
    jsonrpc: "2.0", id: 1, method: "tools/call",
    params: {
      name: operation, arguments: { count },
      _meta: {
        "io.bounded-authority/capability-authorization": { grant: utf8Str(grant), proof: utf8Str(proof) },
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
      },
    },
  })), { artifactFormat, operation, requiredCapabilities: [], transitMetadataKeys: [] });
}
function verify(call: toolCallArtifact.PreparedToolCall) {
  return detachedArtifact.checkEnvelope(call.credentials.grant, call.credentials.proof, {
    trustedIssuer: { keyId: "issuer-1", publicKey: raw(issuer.publicKey) }, issuer: "issuer", audience: "tools",
    invocationId, operation, castArguments: call.castArguments, artifactDigest: call.artifactDigest, artifactFormat,
    evaluationTime: 12, clockSkew: 0, proofMaxAge: 30, nonce: { kind: "not_required" },
  });
}

const prepared = prepare(3);
assert.ok(prepared.ok);
assert.deepEqual(prepared.value.artifact, artifact);
assert.equal(prepared.value.verification, "not_evaluated");
const checked = verify(prepared.value);
assert.ok(checked.ok);
assert.equal(checked.value.authorization, "not_evaluated");
const changed = prepare(4);
assert.ok(changed.ok);
assert.deepEqual(verify(changed.value), { ok: false });
```

Prepare and verify the frame before using its `dispatchParameters`. The host checks live
revocation and authorization, and reserves the invocation against replay before dispatch.
A change to input responses or request state changes the artifact and requires a new invocation.

Only top-level parameter metadata is removed. An `_meta` member within tool arguments stays in
the artifact. Argument tags come from decoding the canonical bytes, so `3.0` becomes integer `3`.
See the [tool-call artifact specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-tool-call-artifact.md)
and [Verify a detached artifact](verify-a-detached-artifact.md).
