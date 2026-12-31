---
title: Verify a detached artifact
group: How-to
---

# Verify a detached artifact

Use `detachedArtifact` to bind a major-2 holder proof to exact artifact bytes and typed invocation
arguments. Compute the artifact digest from the received bytes before any normalization or
projection. Supply the exact projection format selected by the host.

```ts
import assert from "node:assert/strict";
import { boundsNew, detachedArtifact, strUtf8 } from "@bounded-authority-protocol/verifier";

const limits = boundsNew({ artifact_bytes: 64 });
const start = detachedArtifact.artifactDigestInit(limits);
assert.ok(start.ok);
const first = detachedArtifact.artifactDigestUpdate(start.value, strUtf8("exact "));
assert.ok(first.ok);
const last = detachedArtifact.artifactDigestUpdate(first.value, strUtf8("artifact bytes"));
assert.ok(last.ok);
const digest = detachedArtifact.artifactDigestFinal(last.value);
assert.ok(digest.ok);
assert.deepEqual(digest, detachedArtifact.artifactDigest(strUtf8("exact artifact bytes"), limits));
```

Call `checkEnvelope(grant, proof, expected)` when the host already has the typed arguments. Pass an
independently trusted issuer, issuer and audience, the expected artifact digest and format, the
invocation ID and operation, the typed arguments, expected time, skew, proof age and nonce mode.

If the host selects its input schema after authenticating the holder, pass the same context without
invocation ID, operation or arguments to `verifyHolder`. Read the holder claims through
`holderAdmission`, then call `checkRequest` with the host's invocation ID, operation and typed
arguments. `classifyRequest` can distinguish an authenticated request outside the grant from an
invalid proof or request. Keep the admission within that request flow.

Send the verification result to the host's policy and replay boundary before acting. For the exact
claims and digest domains, see the
[detached artifact specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-detached-artifact.md).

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
