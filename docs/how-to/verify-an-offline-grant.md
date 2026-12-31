---
title: Verify an offline grant
group: How-to
---

# Verify an offline grant

Use `offlineGrant.checkEnvelope` with the received grant and standard major-2 HTTP proof. Pass
the independently trusted root issuer and the same expected request context you use for ordinary
major-2 verification, with the receiver's clock, nonce policy and pending invocation. Read `windowEnd` and `offlinePath` after verification.

Compare the host's clock with the exclusive `windowEnd` without adding skew. Use the path entry's
grant digest and verified audience as the durable counter key. Apply the signed value and count
ceilings, and check offline withdrawal evidence and live host policy at the authority boundary.
Direct and delegated use of a root must share its counter.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { base64urlEncode, publicKeyThumbprintRaw, strUtf8, utf8Str, v2,
  offlineGrant, jsonDecode, sha256, type Result, type SigningInput } from "@bounded-authority-protocol/verifier";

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
const grant = signed(offlineGrant.grantSigningInput({
  keyId: "root", issuer: "issuer", grantId: "offline-1", audiences: ["reader"],
  issuedAt: 10, notBefore: 20, expiresAt: 100, holderThumbprint: thumbprint(holder.publicKey),
  operations: [{ name: "record.read", selectors: ["all"] }],
  limits: { count: 5, currency: "USD", value: 25, windowEnd: 50, freshness: 20 },
}), issuer.privateKey, offlineGrant.assembleCompact);
const request = {
  method: "POST", targetUri: "https://example.test/read", invocationId: "123e4567-e89b-42d3-a456-426614174001",
  operation: "record.read", castArguments: jsonDecode(strUtf8('{"id":"record-1"}')),
};
const proof = signed(v2.proofSigningInput({
  ...request, holderPublicKey: raw(holder.publicKey), proofId: "proof-1", grantCompact: grant, issuedAt: 21,
}), holder.privateKey);
const expected: v2.ExpectedRequest = {
  ...request, trustedIssuer: { keyId: "root", publicKey: raw(issuer.publicKey) },
  issuer: "issuer", audience: "reader", evaluationTime: 21, clockSkew: 0,
  proofMaxAge: 20, nonce: { kind: "not_required" },
};
const verified = offlineGrant.checkEnvelope(grant, proof, expected);
assert.ok(verified.ok);
assert.equal(verified.value.envelope.authorization, "not_evaluated");
assert.equal(verified.value.windowEnd, 50);
assert.deepEqual(verified.value.offlinePath, [{ digest: sha256(grant), count: 5, value: 25 }]);
assert.deepEqual(offlineGrant.checkEnvelope(grant, proof, { ...expected, audience: "other" }), { ok: false });
```

`untrustedKeyLocator` returns a lookup hint. Resolve it in the host's enrolled root key set and
verify the original compact. For the wire and exposure rules, see the
[offline grant specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-offline-grant.md).

Reserve the invocation and a count and value before acting. See [Verify a delegation](verify-a-delegation.md)
for ancestor scopes and [Verify an offline chain](verify-an-offline-chain.md) to check recorded uses.
