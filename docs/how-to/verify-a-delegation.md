---
title: Verify a delegation
group: How-to
---

# Verify a delegation

Use delegation when a holder passes a smaller part of a major-2 grant to another holder.
Each link binds its exact parent compact and can only narrow its operations, selectors,
audiences, time window, remaining depth, and offline ceilings. At the receiver, supply
historical root keys, the intended issuer and audience, time, a depth limit, the maximum
withdrawal age, and the independently observed request context.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { base64urlEncode, publicKeyThumbprintRaw, strUtf8, utf8Str, v2,
  contentAssertion, delegation, jsonDecode, sha256, type Result, type SigningInput } from "@bounded-authority-protocol/verifier";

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

const worker = generateKeyPairSync("ed25519");
const timing = { issuer: "issuer", audiences: ["jobs-service"], issuedAt: 10, notBefore: 12, expiresAt: 90 };
const operation = "job.start";
const operations: v2.OperationInput[] = [{ name: operation, selectors: ["all"] }];
const root = signed(v2.grantSigningInput({
  ...timing, keyId: "issuer-1", grantId: "root", holderThumbprint: thumbprint(holder.publicKey), operations,
}), issuer.privateKey);
const leaf = signed(delegation.grantSigningInput({
  ...timing, expiresAt: 80, grantId: "worker", holderThumbprint: thumbprint(worker.publicKey),
  signerPublicKey: raw(holder.publicKey), parentCompact: root, depth: 0, offline: null, operations,
}), holder.privateKey, delegation.assembleCompact);

const rootDigest = sha256(root);
const profile = "io.bounded-authority/withdrawal-list";
function withdrawalList(withdrawn: readonly Uint8Array[]): delegation.Chain {
  const content = delegation.withdrawalContent(rootDigest, withdrawn);
  assert.ok(content.ok);
  const digest = contentAssertion.contentDigest(content.value);
  assert.ok(digest.ok);
  const assertion = signed(contentAssertion.assertionSigningInput({
    attestorKeyId: "issuer-1", jti: withdrawn.length ? "withdrawals-2" : "withdrawals-1",
    iss: "issuer", aud: "jobs-service", sub: utf8Str(base64urlEncode(rootDigest)),
    profile, profileDigest: sha256(strUtf8(profile)), contentDigest: digest.value,
    gen: 1, prev: new Uint8Array(32), iat: 30, nbf: 30, exp: 70,
  }), issuer.privateKey, contentAssertion.assembleCompact);
  return { grants: [root, leaf], withdrawalContent: content.value, withdrawalAssertion: assertion };
}

const expected: delegation.Expected = {
  rootKeys: [{ keyId: "issuer-1", publicKey: raw(issuer.publicKey), validFrom: 0, validBefore: null }],
  issuer: "issuer", audience: "jobs-service", evaluationTime: 40, clockSkew: 0,
  maxDepth: 1, maxWithdrawalAge: 15,
};
const chain = withdrawalList([]);
const checked = delegation.checkChain(chain, expected);
assert.ok(checked.ok);
assert.equal(checked.value.depth, 1);

const request = {
  method: "POST", targetUri: "https://jobs.example/start", operation,
  invocationId: "123e4567-e89b-42d3-a456-426614174001",
  castArguments: jsonDecode(strUtf8('{"id":"job-1"}')),
};
const proof = signed(v2.proofSigningInput({
  ...request, holderPublicKey: raw(worker.publicKey), proofId: "proof-1", grantCompact: leaf, issuedAt: 40,
}), worker.privateKey);
const leafContext: delegation.ExpectedLeaf = { ...request, proofMaxAge: 20, nonce: { kind: "not_required" } };
const verified = delegation.checkEnvelope(chain, proof, expected, leafContext);
assert.ok(verified.ok);
assert.equal(verified.value.envelope.authorization, "not_evaluated");
assert.deepEqual(delegation.checkEnvelope(withdrawalList([sha256(leaf)]), proof, expected, leafContext), { ok: false });
```

The issuer signs a fresh withdrawal list even when it is empty. Use the list your host accepts
as current and cap its age by how long a withdrawn link may still be usable. A holder key found
in the chain never joins the trusted issuer set.

For an [offline grant](verify-an-offline-grant.md), reserve each entry of `offlinePath` in
root-to-leaf order, keyed by the entry's digest and the matched audience. Apply the exclusive
offline deadline, reserve the invocation, check revocation and decide whether to act in the host.
Use [budget assertions](verify-a-budget-assertion.md) if the request also draws against a budget.

[Specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-delegated-grant.md)
