---
title: Verify a permission answer
group: How-to
---

# Verify a permission answer

Use `permissionAnswer` when an Agent Client Protocol (ACP) client answers a pending permission
request. Before presenting options, store the session ID, operation, typed arguments, invocation
UUID, allowed option IDs and nonce. Verify with the enrolled issuer key, expected issuer and
audience, current time and proof age. Take the selected option from the ACP outcome.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { base64urlEncode, publicKeyThumbprintRaw, strUtf8, utf8Str, v2,
  jsonDecode, permissionAnswer, type Result, type SigningInput } from "@bounded-authority-protocol/verifier";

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

const invocationId = "123e4567-e89b-42d3-a456-426614174001";
const request: permissionAnswer.Request = {
  sessionId: "session-1", operation: "record.read", castArguments: jsonDecode(strUtf8('{"count":3}')),
};
const grant = signed(v2.grantSigningInput({
  keyId: "issuer-1", issuer: "issuer", grantId: "grant-1", audiences: ["records"],
  issuedAt: 10, notBefore: 12, expiresAt: 40, holderThumbprint: thumbprint(holder.publicKey),
  operations: [{
    name: "ba.acp.permission.approve",
    selectors: [{ kind: "equals", path: ["selected_option"], value: { t: "string", v: strUtf8("once") } }],
  }],
}), issuer.privateKey);
const proof = signed(permissionAnswer.proofSigningInput({
  holderPublicKey: raw(holder.publicKey), grantCompact: grant, proofId: "answer-1", issuedAt: 13,
  invocationId, request, selectedOption: "once", nonce: "challenge",
}), holder.privateKey, permissionAnswer.assembleCompact);

const envelope = { grant, proof, selectedOption: "once" };
const expected: permissionAnswer.ExpectedAnswer = {
  trustedIssuer: { keyId: "issuer-1", publicKey: raw(issuer.publicKey) },
  issuer: "issuer", audience: "records", invocationId, request, allowedOptions: ["once", "deny"],
  evaluationTime: 13, clockSkew: 0, proofMaxAge: 20, nonce: { kind: "required", value: "challenge" },
};
const checked = permissionAnswer.checkEnvelope(envelope, expected);
assert.ok(checked.ok);
assert.equal(checked.value.selectedOption, "once");
assert.equal(checked.value.requestOperation, "record.read");
assert.equal(checked.value.authorization, "not_evaluated");
assert.deepEqual(permissionAnswer.checkEnvelope({ ...envelope, selectedOption: "deny" }, expected), { ok: false });
```

The grant and proof travel under `permission_answer` in
`_meta["io.bounded-authority/agent-client-binding"]`. Refuse cancelled or unknown outcomes before
calling the verifier. A grant for the underlying operation alone cannot answer a permission
request. Its answering grant needs the operation `ba.acp.permission.approve`.

Check live revocation, correlation and policy. Reserve the pending invocation atomically before
applying the answer. The same proof can verify again under the same expected context. A change to
the operation, session or meaning of an option requires a new pending request.

See the [permission-answer specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-permission-answer.md)
and [Verify session bounds](verify-session-bounds.md).
