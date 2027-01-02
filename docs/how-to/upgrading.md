---
title: "Upgrade the verifier"
group: How-to
---

# Upgrade the verifier

Use this guide to migrate an existing verifier integration. Start at your installed release
line and apply the relevant changes through the current release. See [Compatibility](../topics/compatibility.md)
for supported releases and [Changelog](../../CHANGELOG.md) for release history.

| Earlier release line | Route to the current API |
|---|---|
| 0.1.x | upgrade all the way; use explicit dispatch structs and strict limits, then follow the 0.8, 1.x and 2.x changes below |
| 0.2.x | re-run the certified corpora on your host, use explicit namespaces, then follow the later breaking boundaries |
| 0.3.x | retain exact selector type tags; take the later strict-key and producer rules below |
| 0.4.x | retain explicit role/content profile selection; take the later strict-key and producer rules |
| 0.5.x | replace permissive Ed25519 assumptions with rule S1 and enrollment subgroup checks |
| 0.6.x | use the portable/backend-neutral public API, then migrate producer signatures and facts serialization |
| 0.7.x | migrate 0.8 producer signature framing, checked JWKs, UTF-8 errors and facts serialization |
| 0.8.x | close every deep import at 1.0; select namespaces from the root, then apply the 2.0 selector rules |
| 1.x | apply the selector float-zero and producer integral-float changes below |
| 2.0.x | opt in to the new profiles as needed, then apply the succession migration |
| 2.1.x | migrate lineage verification to signed compacts and separate expected contexts |
| 3.1.x | no code change is needed; adopt approval document revision 2 when an approval must cover host terms |
| 3.2.x | no code change is needed unless you lower `anchor_bytes` |

## From 3.2 to 3.3

Update the dependency to `^3.3.0` and run your integration tests. Existing imports, functions and
types carry forward.

If you pass a lowered `anchor_bytes` limit to `roleAttestation`, a compact longer than that limit is
now refused. Earlier releases applied only `compact_bytes` there. Raise `anchor_bytes` if your
attestations need the room.

To verify an issuer or holder role signed with P-256, use `roleAttestationEs256`. See
[Role attestations](../topics/role-attestations.md). Each namespace refuses the other suite's
attestations.

## From 3.1 to 3.2

Update the dependency to `^3.2.0` and run your integration tests. No code change is needed.
`approvalDocument` keeps its bytes, functions, types and verdicts.

To have a passkey approval cover conditions your service enforces outside the grant, use
`approvalDocumentV2` for new cases. Follow [Approve a grant with host terms](approve-with-host-terms.md).
Record the document revision in each case, and keep `approvalDocument` for cases that already use
revision 1. Each namespace refuses the other revision's documents.

## From 2.1.x

Update to `^3.0.0`. Both `contentAssertion.verifySuccessor` and
`contentAssertionEs256.verifySuccessor` take four arguments in the same order. Pass the
predecessor compact and its expected context, then the successor compact and its expected
context. Use the predecessor's historical acceptance time and the public key trusted at that
time. Read the verified pair from `result.value.predecessor` and `result.value.successor` after
checking `result.ok`. The original compacts and the trusted contexts are the inputs to retain
for future lineage checks. See [the succession example](../topics/content-assertions.md#successors).

## From 2.0.x

Update the dependency to `^2.1.0` and run your integration tests. Existing imports and wire
contract-majors carry forward. StringOrURI identifiers with bracketed hosts require IPv6 literals.

- Select `contentAssertionEs256` for [ES256 content assertions](../topics/content-assertions.md#select-es256-explicitly).
  Use a separate lineage when enrolling a subject under the ES256 suite.
- Use `actionApproval` to [verify approval for one request revision](../topics/content-assertions.md#approve-one-request-revision).
  Configure the assertion suite and eligible approver roles in host policy.
- Use `holderCustodyAttestation` to [verify the custody class of an Ed25519 holder key](../topics/holder-custody-attestations.md)
  against a trusted attestor and an expected holder binding.

## Before 1.0

From 0.8 onward, assemblers refuse noncanonical signatures that no conforming signer emits.
Sign the exact protected/payload segments with real keys; normalize P-256 signatures to low-S in
the signer. Do not replace old placeholders with another arbitrary 64-byte value. Checked public
JWK helpers refuse extra members and unacceptable points; `utf8Str` now throws `InvalidError` for
invalid UTF-8. All facts refuse generic serialization and coercion: use an explicit approved-field
projection for events and a protected, enumerated schema for persisted lineage state.

From 1.0 onward, all `dist/...` deep imports are closed. Import namespaces and public types from
the package root. [Executed migration checks](../examples/upgrade.ts) cover real signing, malformed
signature framing, root imports, deep-import refusal and safe facts projection. The existing
[contract-major recipes](../topics/contract-majors.md) cover low-S ES256. There are no compatibility shims.
See [CHANGELOG.md](../../CHANGELOG.md) for the complete historical changes.

## From 1.x

2.0.0 carries one change: the protocol's erratum 6, the selector float-zero
soundness repair. The exports, the types, the error shape and every other verdict are 1.0.0's,
and no wire contract-major changes. It is a package major only because 1.0.0 promised one for any
verdict change ([Changelog](../../CHANGELOG.md)).

## What changes

| Where | 1.0.0 | 2.0.0 |
|---|---|---|
| Grant decode (`decodeGrant`, `verifyGrant`, `checkEnvelope`, `parseSelector`; root, `v2` and `v3`) | accepts an `equals` value or `one_of` member holding a float-tagged zero (`0.0`, `-0.0`, `-0e0`, `1e-400`) at any depth | rejects it with the closed error |
| Grant producer (`grantSigningInput`; root, `v2` and `v3`) | accepts a selector value holding a float-tagged integral number (`0.0`, `10.0`, `{ t: "float", v: 3 }`) in any kind | refuses it with `{ ok: false }` |

Range-bound (`lte`, `gte`) decoding and comparison, the inert members of `all`, integer zero, and
floats with a fractional part are unchanged. The producer row does apply to range bounds: re-issue
a grant whose `lte` or `gte` bound is a float-tagged integral number (`{ t: "float", v: 10 }`) with
an integer bound. The [Verify requests](verify-requests.md#arguments-and-selectors)
guide has a runnable example of both rows.

## Who is affected

- **Resource servers** reject a grant whose signed selector holds a float-tagged zero. No
  conforming producer writes one: JCS writes a float zero as `0`, which decodes as an integer. Such
  a grant comes only from a producer that does not write JCS. Before the repair, conforming
  verifiers disagreed on whether `0.0` and `-0.0` were the same selector value, so a constraint
  the issuer signed could be enforced by one host and not by another.
- **Issuers** that build grants with `grantSigningInput` (directly, or through a signer that calls
  it) get `{ ok: false }` for a selector value holding a float-tagged integral number. 1.0.0
  signed it, but JCS wrote it as integer text, so the signed grant held an integer: it matched
  integer arguments, never the float the issuer meant. Use `{ t: "int", v: 3 }` when you mean an
  integer, or a float with a fractional part.
- **Grants already issued by a conforming producer**, including 1.0.0's, are unaffected: their
  bytes hold integers where the input held integral floats, and they verify under 2.0.0 exactly
  as under 1.0.0.

To find selector values your issuer would now have refused, walk them with the same rule the
producer applies. This runs on 1.x and 2.x alike:

```ts
import assert from "node:assert/strict";
import { jsonDecode, strUtf8, type Tagged } from "@bounded-authority-protocol/verifier";

// True when a selector value holds a float-tagged integral number at any depth: 2.0.0's grant
// producer refuses it, and a float-tagged zero in an equals value or one_of member also fails decode.
function holdsIntegralFloat(value: Tagged): boolean {
  switch (value.t) {
    case "float": return Number.isInteger(value.v);
    case "array": return value.v.some(holdsIntegralFloat);
    case "object": return [...value.v.values()].some(holdsIntegralFloat);
    default: return false;
  }
}

// Selector values as your issuer configures them, decoded with the tag-preserving jsonDecode.
const configured = {
  "rooms.book": '{"capacity":4}',
  "sensors.calibrate": '{"offset":0.0}',
  "reports.export": '{"formats":["pdf","csv"],"scale":1.5}',
  "jobs.retry": '{"limits":{"attempts":3.0}}',
};
const affected = Object.entries(configured)
  .filter(([, json]) => holdsIntegralFloat(jsonDecode(strUtf8(json))))
  .map(([operation]) => operation);
assert.deepEqual(affected, ["sensors.calibrate", "jobs.retry"]);
```

## Steps

1. Run a check like the one above over the selector values your issuers emit, and change each
   hit to an integer or to a float with a fractional part.
2. Move the dependency to `^3.0.0` and apply the [succession migration](#from-21x).
3. Run your integration tests.

If you use the companion signer, check the range in the [signer's changelog](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/CHANGELOG.md). Installing a verifier outside that range can leave two verifier versions in the dependency tree.
