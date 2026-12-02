---
title: Integrator usage rules
group: Project
---

# Integrator usage rules

Use these rules when adding or editing a TypeScript verifier integration. See
[Compatibility](docs/topics/compatibility.md) before choosing a runtime or package release.

## Select the profile and trust inputs

- Import the package root. Select its root, `v2`, `v3`, or the explicit profile namespace from
  host configuration. Refuse an artifact outside that profile.
- Supply enrolled public keys, integer Unix seconds, and independently reconstructed request
  context. Use a decoded key locator only to select among enrolled keys.
- Enroll acceptable, torsion-free Ed25519 keys. Use the checked P-256 helpers for contract-major 3.

Keep method, target URI, operation, and cast arguments from the request the service handles.

```ts
import assert from "node:assert/strict";
import { jsonDecode, requestDigest, strUtf8 } from "@bounded-authority-protocol/verifier";

const actualBody = strUtf8('{"count":1}');
const claimedBody = strUtf8('{"count":1.0}');

// Correct: compute the expected digest from the body's tagged JSON.
const expected = requestDigest("notes.list", jsonDecode(actualBody));

// Incorrect: take the expected arguments from a claim.
const claimDerived = requestDigest("notes.list", jsonDecode(claimedBody));

assert.ok(expected.ok && claimDerived.ok);
assert.notDeepEqual(expected.value, claimDerived.value);
```

## Use closed results for admission

- Check `ok` before reading `value`. Refuse admission on a closed failure.
- Reserve the invocation durably through grant expiry plus the largest accepted skew. Use the
  store's authoritative clock and retain a live reservation on retry.
- Apply live revocation and host policy before execution. Refuse admission when storage or
  key distribution fails. Treat browser verification as display output.
- Project approved fields for logging and responses. Keep detailed approval diagnostics local.

```ts
import assert from "node:assert/strict";
import { decodeGrant, strUtf8, type GrantDecoded, type Result } from "@bounded-authority-protocol/verifier";

const result = decodeGrant(strUtf8("invalid compact"));

function inspect(decoded: Result<GrantDecoded>): string | undefined {
  // Correct: access a decoded claim after checking the result.
  return decoded.ok ? decoded.value.grantId : undefined;
}

// Incorrect: read result.value before checking result.ok.
assert.equal(inspect(result), undefined);
```

## Keep signing and content policy with the host

- Generate demonstration keys only in examples. Pass public keys and signatures to the verifier.
- Select the approval suite and reconstruct the expected request from host policy. Commit both
  claims with the exact request effect or its durable intent.
- Validate signed content against the application's schema. Store rollback and fork protection
  separately from verification.
