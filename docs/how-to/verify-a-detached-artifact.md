---
title: Verify a detached artifact
group: How-to
---

# Verify a detached artifact

Use `detachedArtifact` for a file, queue message or pipe without an HTTP target. Hash the exact
received bytes under the application's size limit before transforming them. The receiver supplies
its trusted issuer, audience, expected invocation, operation and typed arguments, artifact format,
arrival time, proof age and nonce policy. Keep the pending invocation and replay state outside
the verifier.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { base64urlEncode, publicKeyThumbprintRaw, strUtf8, utf8Str, v2,
  boundsNew, detachedArtifact, jsonDecode, type Result, type SigningInput } from "@bounded-authority-protocol/verifier";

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

const limits = boundsNew({ artifact_bytes: 64 });
const artifact = strUtf8('{"count":3}');
const invocation = {
  invocationId: "123e4567-e89b-42d3-a456-426614174001",
  operation: "record.read",
  castArguments: jsonDecode(artifact),
};
const grant = signed(v2.grantSigningInput({
  keyId: "issuer-1", issuer: "issuer", grantId: "grant-1", audiences: ["records"],
  issuedAt: 8, notBefore: 10, expiresAt: 40, holderThumbprint: thumbprint(holder.publicKey),
  operations: [{ name: invocation.operation, selectors: ["all"] }],
}), issuer.privateKey);

const digest = detachedArtifact.artifactDigest(artifact, limits);
assert.ok(digest.ok);
const artifactFormat = "example-record/1";
const proof = signed(detachedArtifact.proofSigningInput({
  ...invocation, artifactFormat, artifactDigest: digest.value,
  holderPublicKey: raw(holder.publicKey), grantCompact: grant, proofId: "proof-1", issuedAt: 12,
}), holder.privateKey, detachedArtifact.assembleCompact);

// The receiver derives these values again from the received bytes and host context.
function verify(received: Uint8Array) {
  const receivedDigest = detachedArtifact.artifactDigest(received, limits);
  assert.ok(receivedDigest.ok);
  return detachedArtifact.checkEnvelope(grant, proof, {
    ...invocation, castArguments: jsonDecode(received), artifactFormat, artifactDigest: receivedDigest.value,
    trustedIssuer: { keyId: "issuer-1", publicKey: raw(issuer.publicKey) }, issuer: "issuer", audience: "records",
    evaluationTime: 12, clockSkew: 0, proofMaxAge: 15, nonce: { kind: "not_required" }, bounds: limits,
  });
}
const checked = verify(artifact);
assert.ok(checked.ok);
assert.equal(checked.value.authorization, "not_evaluated");
assert.equal(checked.value.proofId, "proof-1");
assert.deepEqual(verify(strUtf8('{ "count":3 }')), { ok: false });
```

The changed file still casts to the same arguments. Its byte digest differs, so verification fails.
For a stream, call `artifactDigestInit`, apply `artifactDigestUpdate` to each chunk and finish
with `artifactDigestFinal`. Stop on the first error.

If the holder determines which schema to cast, use `verifyHolder` and then `checkRequest` with
the host-derived invocation. See [Verify a holder](verify-a-holder.md) for the staged flow. Before
confirming receipt or acting, check revocation and policy, and reserve the invocation against replay
in durable storage. Keep the original bytes if the host will need later proof of receipt.

See the [detached artifact specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-detached-artifact.md),
[tool-call guide](prepare-a-tool-call.md), or [query projection guide](project-a-query.md).

## Identify recovery and retention records

Use `recoveryFingerprint` with the host's authenticated scope and stable caller identity to look up
earlier work. `recoveryFingerprintForFacts` accepts those same host values and typed arguments
alongside artifact facts. It checks the request digest before deriving the fingerprint. Re-signing
the same invocation does not change its recovery fingerprint.

Use `ingestionReferenceDigest` when recording an observed arrival and how it was retained. Supply
a stable record ID, the host's arrival evaluation time, and either a profile digest of the retained
bytes or an opaque storage location with an immutable generation. A different observed proof or
retention record can change this digest even when the recovery fingerprint matches.

## Verify a consumption record

Use `consumptionRecord.encode` within `detachedArtifact` to encode the amount, unit, endpoint,
recorded event time, grant ID, invocation ID, operation, and sequence as canonical bytes.
Sign their detached artifact digest with format `io.bounded-authority/consumption-record`.

At the receiver, call `detachedArtifact.consumptionRecord.check` with the raw grant and proof,
the exact received artifact bytes, and the host's journal record and verification context.
The check accepts ordinary major-2 and offline grants. Read quantities from the checked record
and apply host policy to the verified facts.
