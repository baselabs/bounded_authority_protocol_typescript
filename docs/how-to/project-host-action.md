---
title: Project a host action
group: How-to
---

# Project a host action

Use `hostProjection` when a typed host action needs one argument value for both the BAP request
commitment and selector evaluation. Supply the action declaration and the values your host has
resolved for that request.

Declare every effect-bearing field, including path and relationship identities. Keep each declared
group closed. A missing optional field and an explicit null both project to null, so the action
must give those requests the same effect. Use `ciphertextDigest` for a declared `ciphertext_digest`
field, passing the exact ciphertext bytes.

```ts
import assert from "node:assert/strict";
import { hostProjection, jsonDecode, strUtf8, v2 } from "@bounded-authority-protocol/verifier";

const group = { optional: false, type: { object: {} } };
const declaration: hostProjection.Declaration = {
  resourceType: "file", action: "view", version: "1",
  members: {
    environment: { optional: false, type: "string" },
    path: { optional: false, type: { object: { id: { optional: false, type: "string" } } } },
    relationships: group, attributes: group, arguments: group, derived: group,
  },
};
const input = jsonDecode(strUtf8(JSON.stringify({
  environment: "development", path: { id: "report" }, relationships: {}, attributes: {},
  arguments: {}, derived: {},
})));
const projected = hostProjection.project(declaration, input);
assert.ok(projected.ok);
const digest = v2.requestDigest("file.view", projected.value);
assert.ok(digest.ok);
assert.equal(digest.value.length, 32);
```

Use the same projection as `castArguments` when verifying the request. The host chooses the action
version and supplies its own resolved values. See the [host projection specification][spec] for
canonical decimal, timestamp, enumeration, and ciphertext encodings.

[spec]: https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-host-projection.md
