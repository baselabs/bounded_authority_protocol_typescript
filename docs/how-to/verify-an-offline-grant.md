---
title: Verify an offline grant
group: How-to
---

# Verify an offline grant

Use `offlineGrant.checkEnvelope` with the received grant and standard major-2 HTTP proof. Pass
the independently trusted root issuer and the same expected request context you use for ordinary
major-2 verification. Read `windowEnd` and `offlinePath` after verification.

Compare the host's clock with the exclusive `windowEnd` without adding skew. Use the path entry's
grant digest and verified audience as the durable counter key. Apply the signed value and count
ceilings, and check offline withdrawal evidence and live host policy at the authority boundary.
Direct and delegated use of a root must share its counter.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { offlineGrant, publicKeyThumbprintRaw, base64urlEncode, strUtf8, utf8Str, v2 } from "@bounded-authority-protocol/verifier";

const issuer = generateKeyPairSync("ed25519");
const holderKey = generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" });
const input = offlineGrant.grantSigningInput({
  keyId: "root", issuer: "issuer", grantId: "grant-1", audiences: ["reader"], issuedAt: 10,
  notBefore: 10, expiresAt: 100, operations: [{ name: "record.read", selectors: ["all"] }],
  holderThumbprint: utf8Str(base64urlEncode(publicKeyThumbprintRaw(Buffer.from(holderKey.x!, "base64url")))),
  limits: { count: 5, currency: "USD", value: 25, windowEnd: 50, freshness: 20 },
});
assert.ok(input.ok);
const bytes = Buffer.concat([input.value.protectedSegment, strUtf8("."), input.value.payloadSegment]);
const signed = offlineGrant.assembleCompact(input.value, sign(null, bytes, issuer.privateKey));
assert.ok(signed.ok);
assert.equal(v2.decodeGrant(signed.value).ok, false);
const publicKey = Buffer.from(issuer.publicKey.export({ format: "jwk" }).x!, "base64url");
const verified = offlineGrant.verifyGrant(signed.value, { keyId: "root", publicKey },
  { issuer: "issuer", audience: "reader", evaluationTime: 12, clockSkew: 0 });
assert.ok(verified.ok);
assert.equal(verified.value.windowEnd, 50);
```

`untrustedKeyLocator` returns a lookup hint. Resolve it in the host's enrolled root key set and
verify the original compact. For the wire and exposure rules, see the
[offline grant specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-offline-grant.md).
