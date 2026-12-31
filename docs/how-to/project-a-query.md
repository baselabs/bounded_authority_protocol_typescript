---
title: Project a schema-resolved query
group: How-to
---

# Project a schema-resolved query

Use `queryProjection.project` when the host needs to bind the resolved fields, arguments, filter,
sort and page of a client query. Supply the query after engine coercion and schema defaults and
before policy restrictions. Each numeric descriptor declares its intended tag. A JavaScript
number inside `['float', value]` is a binary64 float, including an integral value.

Keep the expected invocation, trusted issuer and audience, host time, and nonce policy for the
detached check. At dispatch, obtain a fresh projection from the engine using the same schema.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { base64urlEncode, publicKeyThumbprintRaw, strUtf8, utf8Str, v2,
  detachedArtifact, queryProjection, type Result, type SigningInput } from "@bounded-authority-protocol/verifier";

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
const query: queryProjection.NormalizedQuery = {
  resource: "records", field: "list", arguments: [["minimum", ["float", 3]]],
  filter: ["true"], selections: [["name"], ["createdAt"]],
  sort: [[["createdAt"], "desc"]], page: { limit: 10 },
};
function project(input: typeof query) {
  const projected = queryProjection.project(input);
  assert.ok(projected.ok);
  const bytes = queryProjection.artifact(projected.value);
  assert.ok(bytes.ok);
  return { arguments: projected.value, bytes: bytes.value };
}
const sender = project(query);
const operation = "records.list";
const invocationId = "123e4567-e89b-42d3-a456-426614174001";
const artifactFormat = "io.bounded-authority/query-projection";
const digest = detachedArtifact.artifactDigest(sender.bytes);
assert.ok(digest.ok);
const grant = signed(v2.grantSigningInput({
  keyId: "issuer-1", issuer: "issuer", grantId: "query-grant", audiences: ["records"],
  issuedAt: 8, notBefore: 10, expiresAt: 40, holderThumbprint: thumbprint(holder.publicKey),
  operations: [{ name: operation, selectors: ["all"] }],
}), issuer.privateKey);
const proof = signed(detachedArtifact.proofSigningInput({
  holderPublicKey: raw(holder.publicKey), grantCompact: grant, proofId: "proof-1", issuedAt: 12,
  operation, invocationId, castArguments: sender.arguments, artifactFormat, artifactDigest: digest.value,
}), holder.privateKey, detachedArtifact.assembleCompact);

function verify(received: Uint8Array) {
  const decoded = queryProjection.decode(received);
  const receivedDigest = detachedArtifact.artifactDigest(received);
  assert.ok(decoded.ok && receivedDigest.ok);
  return detachedArtifact.checkEnvelope(grant, proof, {
    trustedIssuer: { keyId: "issuer-1", publicKey: raw(issuer.publicKey) }, issuer: "issuer", audience: "records",
    operation, invocationId, castArguments: decoded.value, artifactFormat, artifactDigest: receivedDigest.value,
    evaluationTime: 12, clockSkew: 0, proofMaxAge: 30, nonce: { kind: "not_required" },
  });
}

const checked = verify(sender.bytes);
assert.ok(checked.ok);
assert.equal(checked.value.authorization, "not_evaluated");
const forDispatch = project(query);
assert.deepEqual(forDispatch.bytes, sender.bytes);
const widened = project({ ...query, page: { limit: 100 } });
assert.deepEqual(verify(widened.bytes), { ok: false });
```

Compare the engine's projection to the verified bytes before applying host policy restrictions.
Widening the query requires new verification. Before dispatch, check live policy and revocation,
and reserve the invocation against replay. The verified projection supplies the request binding.

See the [query re-projection contract](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/topics/implementers/query-reprojection.md)
and [Verify a detached artifact](verify-a-detached-artifact.md).
