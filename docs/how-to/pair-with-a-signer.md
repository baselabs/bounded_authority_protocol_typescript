---
title: "Pair with a signer"
group: How-to
---

# Pair with a signer

This guide shows issuer, holder, and resource-server developers how to produce a signed grant
and proof with the [companion signer](https://www.npmjs.com/package/@bounded-authority-protocol/signer)
and verify them with this package. Use a key handle backed by your own custody in production.
The example generates local demonstration keys.

Select the same [wire contract-major](../topics/contract-majors.md) at each boundary. The
[signer's changelog](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/CHANGELOG.md)
lists the verifier package range used by the signer.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID, sign, type KeyObject } from "node:crypto";
import { signGrant, signReport, type KeyHandle } from "@bounded-authority-protocol/signer";
import { checkEnvelope, jwkFromPublicKey, thumbprint, type Tagged } from "@bounded-authority-protocol/verifier";

const rawPublicKey = (key: KeyObject): Uint8Array =>
  Buffer.from(key.export({ format: "jwk" }).x!, "base64url");

// A KeyHandle routes sign() to your own custody. These in-process keys stand in for a KMS or HSM.
function handleFor(pair: { publicKey: KeyObject; privateKey: KeyObject }, role?: "issuer"): KeyHandle {
  const publicKey = rawPublicKey(pair.publicKey);
  return {
    sign: (message) => sign(null, message, pair.privateKey),
    publicKey: () => publicKey,
    thumbprint: () => thumbprint(jwkFromPublicKey(publicKey)),
    // Grants need an atomic issuer-role identity; a holder handle cannot sign one.
    ...(role === "issuer" ? { signingIdentity: () => ({ role, keyId: "issuer-key", publicKey }) } : {}),
  };
}
const issuer = generateKeyPairSync("ed25519");
const holder = generateKeyPairSync("ed25519");
const holderHandle = handleFor(holder);

// Issuer: mint a grant for the holder's key.
const grant = await signGrant(
  {
    issuer: "https://issuer.example",
    grantId: "grant-0002",
    audiences: ["https://calendar.example"],
    issuedAt: 1_760_000_000,
    notBefore: 1_760_000_000,
    expiresAt: 1_760_086_400,
    holderThumbprint: await holderHandle.thumbprint(),
    operations: [{ name: "events.create", selectors: [{ kind: "equals", path: ["calendar"], value: { t: "string", v: new TextEncoder().encode("team") } }] }],
  },
  handleFor(issuer, "issuer"),
);
if (!grant.ok) throw new Error(`signing failed: ${grant.error}`);

// Holder: bind one invocation of that grant with a proof.
const invocationId = randomUUID(); // a lowercase RFC 4122 UUID, as the wire requires
const castArguments: Tagged = {
  t: "object",
  v: new Map<string, Tagged>([["calendar", { t: "string", v: new TextEncoder().encode("team") }]]),
};
const envelope = await signReport(
  { grantCompact: grant.value.grant, operation: "events.create", method: "POST",
    targetUri: "https://calendar.example/events", invocationId, castArguments },
  holderHandle,
  { issuedAt: 1_760_000_030 },
);
if (!envelope.ok) throw new Error(`signing failed: ${envelope.error}`);

// Resource: this package, and nothing else. Facts, never a decision.
const result = checkEnvelope(envelope.value.grant, envelope.value.proof, {
  trustedIssuer: { keyId: "issuer-key", publicKey: rawPublicKey(issuer.publicKey) },
  issuer: "https://issuer.example",
  audience: "https://calendar.example",
  method: "POST",
  targetUri: "https://calendar.example/events",
  invocationId,
  operation: "events.create",
  castArguments,
  evaluationTime: 1_760_000_060,
  clockSkew: 60,
  proofMaxAge: 300,
  nonce: { kind: "not_required" },
});
assert.ok(result.ok);
assert.equal(result.value.operation, "events.create");
```

The signer checks the returned signature against its resolved public key before assembly. See
the [signer documentation](https://github.com/baselabs/bounded_authority_signer_typescript#readme)
for its key-handle and failure contract. The
[envelope playground](https://baselabs.github.io/bounded_authority_signer_typescript/) runs
the flow in a browser.
