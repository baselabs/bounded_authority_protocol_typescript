---
title: "Content assertions"
group: Topics
---

# Content assertions

This topic explains content verification for publishers and applications that consume signed
artifacts. A content assertion (`bap-content-assertion/1`) is a signed statement about exact content
bytes: an attestor key binds the content's digest to an issuer, one audience, a stable subject
(the lineage the content belongs to), a pinned semantic profile, a generation number with its
predecessor, and a validity window.

Typical uses are a published configuration, a policy document
or a model card that a runtime must load only in a version its publisher signed, and only in
order. The verifier never parses the content; it checks that the digest you computed over the
exact bytes you hold is the one the attestor signed. The functions are in the `contentAssertion`
namespace and use major 1's Ed25519 mechanics with their own `typ`, `ba+content-assertion`.
## Publish and verify one assertion

```ts
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { boundsNew, contentAssertion, strUtf8 } from "@bounded-authority-protocol/verifier";

const raw = (key: KeyObject): Uint8Array => Buffer.from(key.export({ format: "jwk" }).x!, "base64url");
const publisher = generateKeyPairSync("ed25519");

// The semantic profile: an identifier, plus the digest of the schema document it names.
const profile = "urn:example:triage-config:1";
const profileDigest = createHash("sha256").update("triage-config schema, revision 1").digest();

// The exact bytes the runtime will load.
const content = strUtf8(JSON.stringify({ model: "triage-v4", threshold: 0.82 }));
const contentDigest = contentAssertion.contentDigest(content); // SHA-256("BAP1-CONTENT\0" || content)
assert.ok(contentDigest.ok);

const input = contentAssertion.assertionSigningInput({
  attestorKeyId: "publisher-1",
  jti: "config-triage-0001",
  iss: "https://publisher.example",
  aud: "https://runtime.example",
  sub: "config:triage",
  profile,
  profileDigest,
  contentDigest: contentDigest.value,
  gen: 1, // the first generation...
  prev: new Uint8Array(32), // ...has the all-zero predecessor
  iat: 1_000,
  nbf: 1_000,
  exp: 90_000,
});
assert.ok(input.ok);
const message = Buffer.concat([input.value.protectedSegment, Buffer.from("."), input.value.payloadSegment]);
const assertion = contentAssertion.assembleCompact(input.value, sign(null, message, publisher.privateKey));
assert.ok(assertion.ok);

// The runtime: digest the bytes it actually holds, then verify against its own expectations.
const expected = {
  attestor: { keyId: "publisher-1", publicKey: raw(publisher.publicKey), validFrom: 0, validBefore: null },
  issuer: "https://publisher.example",
  audience: "https://runtime.example",
  subject: "config:triage",
  profile,
  profileDigest,
  contentDigest: contentDigest.value,
  now: 5_000,
  bounds: boundsNew(), // required here; boundsNew() means the profile maximum
};
const facts = contentAssertion.verifyAssertion(assertion.value, expected);
assert.ok(facts.ok);
assert.equal(facts.value.gen, 1);
assert.equal(facts.value.trust, "not_evaluated");

// One changed byte of content is a different digest, and the assertion no longer matches it.
const edited = contentAssertion.contentDigest(strUtf8(JSON.stringify({ model: "triage-v4", threshold: 0.5 })));
assert.ok(edited.ok);
assert.deepEqual(contentAssertion.verifyAssertion(assertion.value, { ...expected, contentDigest: edited.value }), { ok: false });
```

`verifyAssertion` accepts only if the header is exactly `{alg: "EdDSA", kid, typ:
"ba+content-assertion"}` and the payload exactly `{v, jti, iss, aud, sub, profile, profile_digest,
content_digest, gen, prev, iat, nbf, exp}`, both canonical; `kid` equals the attestor's key id;
`iss`, `aud`, `sub`, `profile` and both digests equal the expected values; `iat` and `nbf` are not
before the attestor key's `validFrom` and `exp` is not after its `validBefore` (when bounded);
`nbf <= now < exp`; and the signature verifies under the attestor key (rule S1). An assertion is at
most 8,192 bytes, and content at most 65,536 bytes (`content_bytes`, which you can tighten).

`ContentAssertionFacts` repeats the signed fields and adds the attestor key fingerprint and
`digest`, the SHA-256 of the exact assertion bytes. Read fields by name: inspection prints the
facts as `#BoundedAuthorityProtocol.ContentAssertion.V1.ContentAssertionFacts<redacted>`, and
`JSON.stringify` and `String()` of the facts throw (see the
[reference](https://baselabs.github.io/bounded_authority_protocol_typescript/api/)). Retain the original compact and its
expected context in a protected store when you need to authenticate a later lineage step.
Keep the trusted public key and the historical acceptance time with that context.

## Successors

A new version of the same subject is a new assertion with `gen` one higher and `prev` set to the
predecessor's `digest`. Call
`verifySuccessor(predecessorCompact, predecessorExpected, successorCompact, successorExpected)`
to authenticate both assertions. Use the predecessor's historical key and acceptance time and the
successor's own key and evaluation time. The verifier checks the issuer, audience, subject, profile,
and profile digest for equality. It also requires consecutive generations, the exact predecessor
digest, non-decreasing issuance time, and a distinct `jti`. Success returns both verified facts
values under `predecessor` and `successor`; rejection returns `{ ok: false }`.

```ts
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { boundsNew, contentAssertion, strUtf8 } from "@bounded-authority-protocol/verifier";

const raw = (key: KeyObject): Uint8Array => Buffer.from(key.export({ format: "jwk" }).x!, "base64url");
const publisher = generateKeyPairSync("ed25519");
const attestor = { keyId: "publisher-1", publicKey: raw(publisher.publicKey), validFrom: 0, validBefore: null };
const profileDigest = createHash("sha256").update("retention-policy schema 3").digest();
const bounds = boundsNew();

function publish(text: string, gen: number, prev: Uint8Array, iat: number) {
  const contentDigest = contentAssertion.contentDigest(strUtf8(text));
  assert.ok(contentDigest.ok);
  const input = contentAssertion.assertionSigningInput({
    attestorKeyId: "publisher-1", jti: `retention-policy-${gen}`, iss: "https://records.example",
    aud: "https://archive.example", sub: "policy:retention", profile: "urn:example:retention:3",
    profileDigest, contentDigest: contentDigest.value, gen, prev, iat, nbf: iat, exp: iat + 86_400,
  });
  assert.ok(input.ok);
  const message = Buffer.concat([input.value.protectedSegment, Buffer.from("."), input.value.payloadSegment]);
  const compact = contentAssertion.assembleCompact(input.value, sign(null, message, publisher.privateKey));
  assert.ok(compact.ok);
  const expected = {
    attestor, issuer: "https://records.example", audience: "https://archive.example", subject: "policy:retention",
    profile: "urn:example:retention:3", profileDigest, contentDigest: contentDigest.value, now: iat + 10, bounds,
  };
  const facts = contentAssertion.verifyAssertion(compact.value, expected);
  assert.ok(facts.ok);
  return { compact: compact.value, expected, facts: facts.value };
}

const first = publish("keep invoices 7 years", 1, new Uint8Array(32), 1_000);
const second = publish("keep invoices 10 years", 2, first.facts.digest, 2_000);
const pair = contentAssertion.verifySuccessor(first.compact, first.expected, second.compact, second.expected);
assert.ok(pair.ok);
assert.equal(pair.value.successor.gen, 2);

// Skipping a generation, or naming the wrong predecessor, rejects.
const third = publish("keep invoices 5 years", 3, second.facts.digest, 3_000);
assert.deepEqual(contentAssertion.verifySuccessor(first.compact, first.expected, third.compact, third.expected), { ok: false });
const fork = publish("keep invoices 1 year", 2, new Uint8Array(32).fill(9), 2_500);
assert.deepEqual(contentAssertion.verifySuccessor(first.compact, first.expected, fork.compact, fork.expected), { ok: false });
```

## Other functions

- `decodeAssertion(compact, bounds?)` parses and validates the structure without the signature or
  any context and returns the fields with `verification: "not_evaluated"`, for display.
- `assertionDigest(compact, bounds?)` checks the structure and returns the SHA-256 of the exact
  compact bytes (the value a successor's `prev` must carry). It makes no signature claim.

## What stays with you

Validate the content against its schema before you act on it: a valid signature says who published
these bytes, not that they are well formed. Decide which attestor keys you trust and for which
subjects, keep the highest generation you have accepted per subject (so an old but still valid
assertion cannot roll you back), and handle forks, first-version bootstrap and revocation by your
own policy. The verifier does not derive key windows or walk key transitions. The full rules are
in the
[content-assertion profile specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-content-assertion-v1.md).

## Select ES256 explicitly

Use `contentAssertionEs256` when the enrolled signing backend uses
P-256. Supply a raw uncompressed 65-byte SEC1 public key. Use a raw 64-byte low-S signature for
assembly and leave hashing and signing to the external backend. The verifier checks the original
JWS signing input and fingerprints the admitted public key using its P-256 JWK thumbprint.

The ES256 compact has its own protected type and signing-input kind. Configure the suite
independently of the presented compact. Each suite has its own lineage. To enroll a lineage
under another suite, start at generation one with an all-zero predecessor. The exact content
digest uses the same domain under both suites.

## Approve one request revision

In `actionApproval`, an approval record binds the action and exact resource
set for one subject and request revision. Publish documentation, activate a configuration, or
authorize access to selected records by choosing the action and resources in host policy. The
approver role is checked against both the host's role set for that operation and the enrolled
key's current roles.

1. Encode the record with `actionApproval.encodeRecord`. Authoring can explicitly sort and
   deduplicate a resource list. Wire input must already be canonical. Ordering uses unsigned
   UTF-8 bytes, and strings retain their original Unicode spelling.
2. Sign a content assertion with `profile: actionApproval.PROFILE`,
   `profileDigest: actionApproval.profileDigest()`, `sub` equal to the request ID, and
   the content digest of the exact record bytes. Enroll the signer for the executing host's
   audience and keep key custody outside the verifier.
3. Select `verifyEddsa` or `verifyEs256` from the configured operation. Supply the expected
   audience, request ID, revision digest, subject, action, exact ordered resource set, and
   eligible approver roles. Pass trusted current time and the snapshot for that suite and trust
   domain. A stale snapshot is refused even if the artifact is within its signed window.
4. Use the verified facts to claim the exact request revision. The optional host helpers
   query revocation once followed by replay once on a pure success. Their read-only checks
   do not replace the atomic execution transaction.

Use the diagnostic code in host-local logs. Use `actionApproval.presenterResult` for
presenter-facing results. Its failure code is always `invalid`. Approval values are available through named accessors inside the host. Default inspection,
JSON rendering, object spread and structured cloning keep nested values private.

The [offline example](../examples/action-approval.ts) shows atomic execution and delivery
reconciliation. See the [API reference](https://baselabs.github.io/bounded_authority_protocol_typescript/api/) for callable surfaces
and the [wire contract](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-action-approval-v1.md)
for exact bytes and diagnostic precedence.

## Keep content and grant decoding separate

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { contentAssertion, sha256, strUtf8 } from "@bounded-authority-protocol/verifier";

const content = contentAssertion.contentDigest(strUtf8("route table v12"));
assert.ok(content.ok);
const input = contentAssertion.assertionSigningInput({
  attestorKeyId: "ops-1", jti: "routes-12", iss: "https://ops.example", aud: "https://edge.example",
  sub: "routes:eu", profile: "urn:example:routes:2", profileDigest: sha256(strUtf8("routes schema 2")),
  contentDigest: content.value, gen: 1, prev: new Uint8Array(32), iat: 10, nbf: 10, exp: 20,
});
assert.ok(input.ok);
const signer = generateKeyPairSync("ed25519");
const signature = sign(null, Buffer.concat([input.value.protectedSegment, Buffer.from("."), input.value.payloadSegment]), signer.privateKey);
const compact = contentAssertion.assembleCompact(input.value, signature);
assert.ok(compact.ok);

const decoded = contentAssertion.decodeAssertion(compact.value);
assert.ok(decoded.ok);
assert.equal(decoded.value.sub, "routes:eu");
const digest = contentAssertion.assertionDigest(compact.value);
assert.ok(digest.ok);
assert.deepEqual(digest.value, sha256(compact.value));
assert.deepEqual(contentAssertion.contentDigest(new Uint8Array(0)), { ok: false }); // empty content
```
