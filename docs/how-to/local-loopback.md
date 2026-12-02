---
title: "Local-loopback development"
group: How-to
---

# Local-loopback development

Use this guide when building a local development server. The local-loopback proof profile
covers development processes reached by literal
`127.0.0.1` or `[::1]` HTTP addresses. It is major 1 only and uses `ba+loopback-proof`, never
`dpop+jwt`. Hostnames, remote IP addresses, query strings and fragments refuse. The audience
remains an independently selected identifier; an HTTP loopback target does not turn it into trust.

A server-issued nonce is mandatory. Deliver the challenge over the actual local connection,
keep its lifecycle in the host, and reconstruct the method, canonical literal target and arguments
from that connection. Loopback is not authentication: other local processes can reach the server.
Still enroll trusted keys, reserve invocations, check revocation and apply policy. Never silently
fall back from HTTPS to this profile.

The [complete runnable recipe](../examples/local-loopback.ts) generates fresh keys, signs a nonce-bound
proof, verifies it, and asserts wrong-nonce, missing-nonce, standard-profile and remote-target
refusals. The [notebook](../notebooks/local-loopback.ipynb) runs the same example in a fresh Deno kernel.

## Verify a loopback grant and proof

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID, sign, type KeyObject } from "node:crypto";
import {
  assembleCompact, assembleLocalLoopbackHttpCompact, checkEnvelope, checkLocalLoopbackHttpEnvelope,
  decodeLocalLoopbackHttpProof, decodeProof, grantSigningInput, jwkFromPublicKey,
  localLoopbackHttpProofSigningInput, localLoopbackHttpUriNormalize, strUtf8, thumbprint, utf8Str,
  type SigningInput, type Tagged,
} from "@bounded-authority-protocol/verifier";

const raw = (key: KeyObject): Uint8Array => Buffer.from(key.export({ format: "jwk" }).x!, "base64url");
const message = (i: SigningInput): Uint8Array => Buffer.concat([i.protectedSegment, Buffer.from("."), i.payloadSegment]);
const issuer = generateKeyPairSync("ed25519");
const holder = generateKeyPairSync("ed25519");

const normal = localLoopbackHttpUriNormalize(strUtf8("http://127.0.0.1:80/dev/./run"));
assert.ok(normal.ok);
assert.equal(utf8Str(normal.value), "http://127.0.0.1/dev/run");
assert.deepEqual(localLoopbackHttpUriNormalize(strUtf8("http://localhost:8080/")), { ok: false });

const g = grantSigningInput({
  keyId: "dev-issuer", issuer: "https://issuer.example", grantId: "grant-dev", audiences: ["http://127.0.0.1:8080"],
  issuedAt: 1_000, notBefore: 1_000, expiresAt: 9_000,
  holderThumbprint: thumbprint(jwkFromPublicKey(raw(holder.publicKey))),
  operations: [{ name: "build.run", selectors: ["all"] }],
});
assert.ok(g.ok);
const grant = assembleCompact(g.value, sign(null, message(g.value), issuer.privateKey));
assert.ok(grant.ok);

const castArguments: Tagged = { t: "object", v: new Map() };
const invocationId = randomUUID();
const p = localLoopbackHttpProofSigningInput({
  holderPublicKey: raw(holder.publicKey), proofId: "proof-dev-1", method: "POST",
  targetUri: "http://127.0.0.1:8080/build", issuedAt: 1_100, invocationId, operation: "build.run",
  grantCompact: grant.value, castArguments, nonce: "dev-nonce-1",
});
assert.ok(p.ok);
const proof = assembleLocalLoopbackHttpCompact(p.value, sign(null, message(p.value), holder.privateKey));
assert.ok(proof.ok);

const expected = {
  trustedIssuer: { keyId: "dev-issuer", publicKey: raw(issuer.publicKey) },
  issuer: "https://issuer.example", audience: "http://127.0.0.1:8080", method: "POST",
  targetUri: "http://127.0.0.1:8080/build", invocationId, operation: "build.run", castArguments,
  evaluationTime: 1_120, clockSkew: 60, proofMaxAge: 300, nonce: { kind: "required" as const, value: "dev-nonce-1" },
};
assert.ok(checkLocalLoopbackHttpEnvelope(grant.value, proof.value, expected).ok);
assert.deepEqual(checkEnvelope(grant.value, proof.value, expected), { ok: false }); // not a dpop+jwt proof
assert.equal(decodeLocalLoopbackHttpProof(proof.value).ok, true);
assert.deepEqual(decodeProof(proof.value), { ok: false });
```
