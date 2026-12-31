---
title: Verify session bounds
group: How-to
---

# Verify session bounds

Use session bounds to check that an Agent Client Protocol (ACP) session starts within an issuer's
signed policy. The host supplies its trusted issuer keys and windows, expected build and decision
ID, current time, stored nonce and invocation, and the working directory, roots and tool servers
from the actual request.

The issuer signs a bounds statement. The holder signs a major-2 proof for
`ba.acp.session.create` that binds the session settings, the policy digest, the exact statement
digest and the statement nonce.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { base64urlEncode, publicKeyThumbprintRaw, strUtf8, utf8Str, v2,
  sessionBounds, type Result, type SigningInput } from "@bounded-authority-protocol/verifier";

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

const intent: sessionBounds.SessionIntent = {
  ...session, boundsDigest: bounds.value.boundsDigest, statementDigest: bounds.value.statementDigest,
};
const grant = signed(v2.grantSigningInput({
  keyId: issuerKeyId, issuer: "issuer", grantId: "grant-1", audiences: ["service"], issuedAt: 10,
  notBefore: 11, expiresAt: 60, holderThumbprint: thumbprint(holder.publicKey),
  operations: [{ name: "ba.acp.session.create", selectors: ["all"] }],
}), issuer.privateKey);
const targetUri = "https://service.example/session";
function holderProof(requested: sessionBounds.SessionIntent) {
  return signed(sessionBounds.sessionProofSigningInput({
    grantCompact: grant, holderPublicKey: raw(holder.publicKey), proofId: "proof-1",
    issuedAt: 20, invocationId, targetUri, nonce: "fresh", intent: requested,
  }), holder.privateKey);
}
const expected: sessionBounds.ExpectedSession = {
  trustedIssuer: { keyId: issuerKeyId, publicKey: raw(issuer.publicKey) },
  issuer: "issuer", audience: "service", targetUri, invocationId, proofMaxAge: 20,
  intent, boundsStatement: statement, statementContext,
};
const facts = sessionBounds.checkSessionProof({ grant, proof: holderProof(intent) }, expected);
assert.ok(facts.ok);
assert.equal(facts.value.authorization, "not_evaluated");

const wider = { ...intent, roots: [{ path: "/work/reports", mode: "write" as const }] };
assert.deepEqual(sessionBounds.checkSessionProof({ grant, proof: holderProof(wider) }, {
  ...expected, intent: wider,
}), { ok: false });
```

The wider request has a valid holder signature and fails because the issuer allows read access.
Use `checkSessionProof` for this profile so the statement, its digests and containment are checked.

The client sends the statement, grant and proof with `session/new`. The host checks live
revocation and policy, reserves the nonce and invocation atomically, then installs the sandbox.
These facts leave both admission and enforcement to the host. Before sending work, a client can
[verify the host's acknowledgment](verify-an-enforcement-acknowledgment.md). A resumed or changed
session needs a fresh check.

See the [session-bounds specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-session-bounds.md)
and [Verify a permission answer](verify-a-permission-answer.md).
