---
title: Verify a holder before casting arguments
group: How-to
---

# Verify a holder before casting arguments

Use staged verification when your HTTP receiver needs a verified holder identity to choose a
request version before casting arguments. Choose one contract major for both stages. Keep the
enrolled issuer key, incoming method and target, arrival time, and pending invocation and nonce
state in the host.

1. Call `verifyHolder` with the raw grant and proof and the host's trusted issuer, time, nonce,
   method and normalized target. This checks both signatures and the holder binding.
2. Read `holderAdmission.holderThumbprint` to choose the version. Cast the request and call the
   same major's `checkRequest` with the admission, invocation ID, operation and tagged arguments.
3. Apply host authorization and check live revocation. Reserve the invocation under the host's
   replay policy before acting.

The following example shows major 2 with real signed credentials. A receiver obtains the grant
and proof from its HTTP request and supplies the trusted issuer key independently.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import {
  base64urlEncode, holderAdmission, jsonDecode, publicKeyThumbprintRaw, strUtf8, utf8Str, v2,
  type SigningInput,
} from "@bounded-authority-protocol/verifier";

const signer = generateKeyPairSync("ed25519");
const holder = generateKeyPairSync("ed25519");
const issuerKey = Buffer.from(signer.publicKey.export({ format: "jwk" }).x!, "base64url");
const holderKey = Buffer.from(holder.publicKey.export({ format: "jwk" }).x!, "base64url");
const holderThumbprint = utf8Str(base64urlEncode(publicKeyThumbprintRaw(holderKey)));
function assemble(input: SigningInput, key: typeof signer.privateKey): Uint8Array {
  const message = Buffer.concat([input.protectedSegment, strUtf8("."), input.payloadSegment]);
  const signed = v2.assembleCompact(input, sign(null, message, key));
  assert.ok(signed.ok);
  return signed.value;
}

const issuer = "urn:example:issuer";
const audience = "urn:example:files";
const targetUri = "https://files.example/view";
const method = "POST";
const operation = "file.view";
const invocationId = "123e4567-e89b-42d3-a456-426614174001";
const castArguments = jsonDecode(strUtf8('{"id":"report"}'));
const grantInput = v2.grantSigningInput({
  keyId: "issuer-1", grantId: "grant-1", issuer, audiences: [audience], holderThumbprint,
  issuedAt: 10, notBefore: 10, expiresAt: 30, operations: [{ name: operation, selectors: ["all"] }],
});
assert.ok(grantInput.ok);
const grant = assemble(grantInput.value, signer.privateKey);
const proofInput = v2.proofSigningInput({
  holderPublicKey: holderKey, issuedAt: 12, proofId: "proof-1", grantCompact: grant,
  targetUri, method, operation, invocationId, castArguments,
});
assert.ok(proofInput.ok);
const proof = assemble(proofInput.value, holder.privateKey);

const admission = v2.verifyHolder(grant, proof, {
  trustedIssuer: { keyId: "issuer-1", publicKey: issuerKey }, issuer, audience, method, targetUri,
  evaluationTime: 12, clockSkew: 0, proofMaxAge: 30, nonce: { kind: "not_required" },
});
assert.ok(admission.ok);
assert.equal(holderAdmission.holderThumbprint(admission.value).length, 32);
const verified = v2.checkRequest(admission.value, { invocationId, operation, castArguments });
assert.ok(verified.ok);
assert.equal(verified.value.authorization, "not_evaluated");
const wrongArguments = jsonDecode(strUtf8('{"id":"another-file"}'));
assert.deepEqual(v2.checkRequest(admission.value, {
  invocationId, operation, castArguments: wrongArguments,
}), { ok: false });
```

Use `classifyRequest` when a caller needs to distinguish a verified request outside the grant
from invalid input. Its outside result carries verified bindings. Reserve the invocation before
recording such a refusal, since the same fresh proof can return it again. Keep the admission
inside the verifier's current request flow.

If the cast arguments are already available, use `checkEnvelope`. For typed host actions,
see [Project a host action](project-host-action.md).

For artifacts without an HTTP target, use the staged calls in `detachedArtifact`. See
[Verify a detached artifact](verify-a-detached-artifact.md).

See the [holder admission specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-holder-admission.md).
