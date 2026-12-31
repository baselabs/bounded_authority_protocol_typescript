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

Before verifying, retrieve the grant issuer from the trusted key store and keep the expected
audience, request context, arrival time and pending invocation.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { base64urlEncode, publicKeyThumbprintRaw, strUtf8, utf8Str, v2,
  hostProjection, jsonDecode, type Result, type SigningInput } from "@bounded-authority-protocol/verifier";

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

const operation = "file.view";
const grant = signed(v2.grantSigningInput({
  keyId: "issuer-1", issuer: "issuer", grantId: "view-grant", audiences: ["files"],
  issuedAt: 8, notBefore: 10, expiresAt: 40, holderThumbprint: thumbprint(holder.publicKey),
  operations: [{ name: operation, selectors: [{ kind: "equals", path: ["path", "id"],
    value: { t: "string", v: strUtf8("report") } }] }],
}), issuer.privateKey);
const request = {
  operation, invocationId: "123e4567-e89b-42d3-a456-426614174001", method: "POST",
  targetUri: "https://files.example/view",
};
const proof = signed(v2.proofSigningInput({
  ...request, holderPublicKey: raw(holder.publicKey), grantCompact: grant, proofId: "proof-1",
  castArguments: projected.value, issuedAt: 12,
}), holder.privateKey);
const expected: v2.ExpectedRequest = {
  ...request, castArguments: projected.value, trustedIssuer: { keyId: "issuer-1", publicKey: raw(issuer.publicKey) },
  issuer: "issuer", audience: "files", evaluationTime: 12, clockSkew: 0,
  proofMaxAge: 30, nonce: { kind: "not_required" },
};
const checked = v2.checkEnvelope(grant, proof, expected);
assert.ok(checked.ok);
assert.equal(checked.value.authorization, "not_evaluated");

const other = hostProjection.project(declaration, jsonDecode(strUtf8(JSON.stringify({
  environment: "development", path: { id: "other-report" }, relationships: {},
  attributes: {}, arguments: {}, derived: {},
}))));
assert.ok(other.ok);
assert.deepEqual(v2.checkEnvelope(grant, proof, { ...expected, castArguments: other.value }), { ok: false });
```

Use the projection of the same values that will be dispatched. Before the host acts, it checks
live revocation and policy, and reserves the invocation. See the [host projection specification][spec]
for canonical decimal, timestamp, enumeration, and ciphertext encodings, and
[Verify a holder](verify-a-holder.md) if the host chooses a schema by holder identity.

[spec]: https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-host-projection.md
