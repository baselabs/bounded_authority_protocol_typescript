---
title: Verify an enforcement acknowledgment
group: How-to
---

# Verify an enforcement acknowledgment

Use a host acknowledgment after the Agent Client Protocol (ACP) host applies the session's
sandbox. The client supplies the issuer's original bounds statement and trusted statement
context, the enrolled host key and validity window, the invocation and resulting session IDs,
and the actual session configuration. Keep these values from the verified session exchange.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { strUtf8, v2,
  sessionBounds, type Result, type SigningInput } from "@bounded-authority-protocol/verifier";

const raw = (key: KeyObject) => Buffer.from(key.export({ format: "jwk" }).x!, "base64url");
function signed(prepared: Result<SigningInput>, key: KeyObject, assemble = v2.assembleCompact) {
  assert.ok(prepared.ok);
  const input = prepared.value;
  const message = Buffer.concat([input.protectedSegment, strUtf8("."), input.payloadSegment]);
  const compact = assemble(input, sign(null, message, key));
  assert.ok(compact.ok);
  return compact.value;
}

const issuer = generateKeyPairSync("ed25519");
const issuerKeyId = "issuer-1";
const policy: sessionBounds.SandboxBounds = {
  fileSystemRoots: [{ path: "/work", mode: "read" }],
  commandPatterns: [], networkDestinations: [],
};
const session = {
  workingDirectory: "/work/reports", roots: [{ path: "/work/reports", mode: "read" as const }], toolServers: [],
};
const statementInput: sessionBounds.BoundsStatement = {
  issuerKeyId, issuer: "issuer", audience: "service", buildIdentity: "build-1",
  decisionId: "request-1", nonce: "fresh", issuedAt: 10, notBefore: 11, expiresAt: 60, sandboxBounds: policy,
};
const statement = signed(sessionBounds.boundsStatementSigningInput(statementInput), issuer.privateKey,
  sessionBounds.assembleBoundsStatement);
const statementContext: sessionBounds.ExpectedBoundsStatement = {
  trustedIssuer: { keyId: issuerKeyId, publicKey: raw(issuer.publicKey), validFrom: 0, validBefore: null },
  issuer: "issuer", audience: "service", buildIdentity: "build-1", decisionId: "request-1",
  nonce: "fresh", evaluationTime: 20, clockSkew: 0, seenNonces: [],
};
const bounds = sessionBounds.checkBoundsStatement(statement, statementContext);
assert.ok(bounds.ok);

const invocationId = "123e4567-e89b-42d3-a456-426614174000";

const host = generateKeyPairSync("ed25519");
const ack: sessionBounds.EnforcementAcknowledgment = {
  hostKeyId: "host-1", invocationId, sessionId: "session-1", issuedAt: 21,
  boundsDigest: bounds.value.boundsDigest, statementDigest: bounds.value.statementDigest,
  mechanisms: [
    { member: "/command_patterns", mechanism: "deny-all" },
    { member: "/file_system_roots", mechanism: "filesystem-mediation" },
    { member: "/file_system_roots/0", mechanism: "filesystem-mediation" },
    { member: "/network_destinations", mechanism: "deny-all" },
    { member: "/publication", mechanism: "deny-all" },
  ],
};
function hostSign(value: sessionBounds.EnforcementAcknowledgment) {
  return signed(sessionBounds.enforcementAcknowledgmentSigningInput(value), host.privateKey,
    sessionBounds.assembleEnforcementAcknowledgment);
}
const expected: sessionBounds.ExpectedAcknowledgment = {
  trustedHost: { keyId: "host-1", publicKey: raw(host.publicKey), validFrom: 0, validBefore: 60 },
  invocationId, sessionId: "session-1", boundsStatement: statement, statementContext, sessionContext: session,
};
const facts = sessionBounds.checkEnforcementAcknowledgment(hostSign(ack), expected);
assert.ok(facts.ok);
assert.equal(facts.value.sessionId, "session-1");
assert.equal(facts.value.trust, "not_evaluated");

const missingRoot = hostSign({ ...ack, mechanisms: ack.mechanisms.filter(entry => entry.member !== "/file_system_roots/0") });
assert.deepEqual(sessionBounds.checkEnforcementAcknowledgment(missingRoot, expected), { ok: false });
```

Each policy category and each member has a corresponding mechanism. A configured publication
broker also needs its own entry. The verifier checks this signed claim about enforcement.
The host must apply the mechanisms before it signs, and the client must check live policy,
revocation and session correlation before sending work. Keep nonce and invocation replay
reservations with the host's session state.

See the [session-bounds specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-session-bounds.md)
and [Verify session bounds](verify-session-bounds.md).
