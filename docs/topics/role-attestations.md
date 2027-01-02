---
title: "Role attestations"
group: Topics
---

# Role attestations

This topic explains how to verify issuer and holder roles when enrolling keys.

A role attestation binds a subject key ID and public key to the `issuer` or `holder` role
for a bounded window. Choose the profile that matches the keys and protected header.

| Namespace | Keys | Protected `typ` |
|---|---|---|
| `roleAttestation` | Ed25519, 32 raw bytes | `ba+role-attestation` |
| `roleAttestationEs256` | P-256, 65 uncompressed SEC1 bytes | `ba+role-attestation-es256` |

Both profiles expose `attestationSigningInput`, `assembleAttestationCompact`, `decodeAttestation`,
and `verifyAttestation`. Each entry point accepts the selected profile's bytes. The examples
run on Node.js.

## Verify an Ed25519 role attestation

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { roleAttestation, verifyGrant } from "@bounded-authority-protocol/verifier";

const raw = (key: KeyObject): Uint8Array => Buffer.from(key.export({ format: "jwk" }).x!, "base64url");
const root = generateKeyPairSync("ed25519"); // the attestor, for example an organization's root key
const issuerKey = generateKeyPairSync("ed25519"); // the subject

// The root key attests that "issuer-2026-10" may act as an issuer from t=1000 until t=2000.
const input = roleAttestation.attestationSigningInput({
  keyId: "root-2026",
  jti: "attestation-0001",
  subjectKeyId: "issuer-2026-10",
  subjectPublicKey: raw(issuerKey.publicKey),
  role: "issuer",
  notBefore: 1_000,
  expiresAt: 2_000,
});
assert.ok(input.ok);
const message = Buffer.concat([input.value.protectedSegment, Buffer.from("."), input.value.payloadSegment]);
const attestation = roleAttestation.assembleAttestationCompact(input.value, sign(null, message, root.privateKey));
assert.ok(attestation.ok);

// The verifier supplies the attestor key it trusts (with its validity window), the subject it
// expects, and the time.
const expected = {
  attestor: { keyId: "root-2026", publicKey: raw(root.publicKey), validFrom: 0, validBefore: null },
  subjectKeyId: "issuer-2026-10",
  subjectPublicKey: raw(issuerKey.publicKey),
  now: 1_500,
};
const facts = roleAttestation.verifyAttestation(attestation.value, expected);
assert.ok(facts.ok);
assert.equal(facts.value.role, "issuer");
assert.equal(facts.value.verification, "signature_and_window");
assert.equal(facts.value.trust, "not_evaluated");

// The window is half-open: [notBefore, expiresAt).
assert.deepEqual(roleAttestation.verifyAttestation(attestation.value, { ...expected, now: 2_000 }), { ok: false });
// A different subject key under the same key id rejects.
assert.deepEqual(
  roleAttestation.verifyAttestation(attestation.value, { ...expected, subjectPublicKey: raw(generateKeyPairSync("ed25519").publicKey) }),
  { ok: false },
);
// An attestation is not a grant, and a grant verifier refuses it.
assert.deepEqual(
  verifyGrant(attestation.value, { keyId: "root-2026", publicKey: raw(root.publicKey) },
    { issuer: "root-2026", audience: "x", evaluationTime: 1_500, clockSkew: 0 }),
  { ok: false },
);
```

## Verify a P-256 role attestation

Pass the exact `message` bytes from `attestationSigningInput` to your signer. Assembly expects
a raw 64-byte `r || s` signature in low-S form. Use `v3.normalizeLowS` if the signer returns a
raw signature whose S value may be high.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { roleAttestationEs256, v3 } from "@bounded-authority-protocol/verifier";

function sec1(key: KeyObject): Uint8Array {
  const { x, y } = key.export({ format: "jwk" });
  return Buffer.concat([Uint8Array.of(4), Buffer.from(x!, "base64url"), Buffer.from(y!, "base64url")]);
}

const attestor = generateKeyPairSync("ec", { namedCurve: "P-256" });
const subject = generateKeyPairSync("ec", { namedCurve: "P-256" });
const subjectPublicKey = sec1(subject.publicKey);
const input = roleAttestationEs256.attestationSigningInput({
  keyId: "root", jti: "role-1", subjectKeyId: "holder-key", subjectPublicKey,
  role: "holder", notBefore: 100, expiresAt: 200,
});
assert.ok(input.ok);

const signature = v3.normalizeLowS(sign("sha256", input.value.message, {
  key: attestor.privateKey, dsaEncoding: "ieee-p1363",
}));
assert.ok(signature.ok);
const compact = roleAttestationEs256.assembleAttestationCompact(input.value, signature.value);
assert.ok(compact.ok);

const facts = roleAttestationEs256.verifyAttestation(compact.value, {
  attestor: { keyId: "root", publicKey: sec1(attestor.publicKey), validFrom: 0, validBefore: 300 },
  subjectKeyId: "holder-key", subjectPublicKey, now: 150,
});
assert.ok(facts.ok);
assert.equal(facts.value.role, "holder");
assert.equal(facts.value.trust, "not_evaluated");
```

## What `verifyAttestation` checks

- The full compact fits both `anchor_bytes` (8,192 bytes by default) and `compact_bytes`.
- The header is exactly `{alg, kid, typ}` with the algorithm and type of the selected profile.
  The payload is exactly `{v, jti, key_id, public_key, role, nbf, exp}`. Both use canonical JSON.
- The header `kid` equals `expected.attestor.keyId` and the signature verifies under the attestor key.
- The payload's `key_id` equals `expected.subjectKeyId` and its `public_key` equals
  `expected.subjectPublicKey` byte for byte.
- It is not a self-attestation: the subject's key and key id both differ from the attestor's.
- The attestation window sits inside the attestor key's window (`nbf >= validFrom`, and
  `exp <= validBefore` when the key's window is bounded), and `nbf <= now < exp`.
- `role` is `issuer` or `holder`; times and the attestor window are integers within 2^53 - 1.

`AttestationFacts` carries the attestor and subject key ids and RFC 7638 fingerprints, the role,
`jti` and window, with `trust: "not_evaluated"` and no authorization marker. Whether the attestor
key is one you trust for this purpose, and what the role permits in your system, are your
decisions. `decodeAttestation` parses an attestation without checking its signature or window
(`verification: "not_evaluated"`), for display only.

See the [Ed25519 specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-role-attestation-v1.md)
and the [ES256 specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-role-attestation-es256-v1.md)
for the complete wire rules.

## Decode role claims

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { roleAttestation } from "@bounded-authority-protocol/verifier";

const subject = Buffer.from(generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" }).x!, "base64url");
const input = roleAttestation.attestationSigningInput({
  keyId: "root-1", jti: "att-7", subjectKeyId: "agent-key-3", subjectPublicKey: subject,
  role: "holder", notBefore: 100, expiresAt: 200,
});
assert.ok(input.ok);
const attestor = generateKeyPairSync("ed25519");
const signature = sign(null, Buffer.concat([input.value.protectedSegment, Buffer.from("."), input.value.payloadSegment]), attestor.privateKey);
const compact = roleAttestation.assembleAttestationCompact(input.value, signature);
assert.ok(compact.ok);

const decoded = roleAttestation.decodeAttestation(compact.value);
assert.ok(decoded.ok);
assert.equal(decoded.value.role, "holder");
assert.equal(decoded.value.verification, "not_evaluated");
```
