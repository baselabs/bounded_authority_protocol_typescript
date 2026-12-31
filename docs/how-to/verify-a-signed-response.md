---
title: Verify a signed HTTP response
group: How-to
---

# Verify a signed HTTP response

Use `signedResponse.verifyResponse` to check a final HTTP status and exact content against an
independently enrolled Ed25519 responder, a request digest, and a host-context digest. Pass the
content bytes after your transport removes any content coding. Preserve those bytes through
verification before decoding the application's response format.

The request digest must commit to an authenticated request and be unique to that request. The host
chooses and versions the request and context digest input formats. To authenticate a response
header, include its expected value in the host-context digest. The responder signs at most one
final response for a request digest.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { sha256, signedResponse, strUtf8 } from "@bounded-authority-protocol/verifier";

const key = generateKeyPairSync("ed25519");
const requestDigest = sha256(strUtf8("example authenticated request 1"));
const contextDigest = sha256(strUtf8("example context 1"));
const content = strUtf8('{"status":"received"}');
const input = signedResponse.responseSigningInput({
  responderKeyId: "response-key-1", iss: "urn:example:responder", aud: "urn:example:requester",
  iat: 10, status: 200, requestDigest, contextDigest, content, provenance: ["format=1"],
});
assert.ok(input.ok);
const { protectedSegment, payloadSegment } = input.value;
const signature = sign(null, Buffer.concat([protectedSegment, strUtf8("."), payloadSegment]), key.privateKey);
const compact = signedResponse.assembleCompact(input.value, signature);
assert.ok(compact.ok);

const publicKey = Buffer.from(key.publicKey.export({ format: "jwk" }).x!, "base64url");
const expected = {
  responder: { keyId: "response-key-1", publicKey, validFrom: 0, validBefore: 20 },
  issuer: "urn:example:responder", audience: "urn:example:requester",
  status: 200, requestDigest, contextDigest, content,
};
const verified = signedResponse.verifyResponse(compact.value, expected);
assert.ok(verified.ok);
assert.equal(verified.value.trust, "not_evaluated");
assert.deepEqual(verified.value.provenance, ["format=1"]);
assert.deepEqual(signedResponse.verifyResponse(compact.value, {
  ...expected, content: strUtf8('{"status":"processed"}'),
}), { ok: false });
```

The sample uses a local key to show both halves. In a verifier, retain the responder key and
window independently of the received response. Signature time must be inside that half-open
window. The caller chooses keys appropriate for the live exchange or historical verification.
Keep the outstanding authenticated request, its host context and whether its response has already
been processed. Apply live responder policy and revocation before accepting the response, and
record a processed response once if it triggers a local effect.

Use `bodyDigest` for the profile's domain-separated hash of bounded content bytes. Empty content
is valid. Use `responseDigest` to identify the exact compact after checking its profile and
structure. For wire rules and host obligations, see the
[signed HTTP response specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-signed-response-http-v1.md).

See [Verify a holder](verify-a-holder.md) when the request also uses a holder proof.
