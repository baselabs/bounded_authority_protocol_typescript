import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { test } from "node:test";
import { base64urlEncode, publicKeyThumbprintRaw, sessionBounds, strUtf8, utf8Str, v2, type Result, type SigningInput } from "../src/index.js";

const refused = { ok: false };
const raw = (key: KeyObject) => Buffer.from(key.export({ format: "jwk" }).x!, "base64url");
const policy: sessionBounds.SandboxBounds = { fileSystemRoots: [{ path: "/work", mode: "read" }], commandPatterns: [], networkDestinations: [] };
const working = { workingDirectory: "/work/folder", roots: [{ path: "/work/folder", mode: "read" as const }], toolServers: [] };
const invocationId = "123e4567-e89b-42d3-a456-426614174000";
const targetUri = "https://service.example/session";
function compact(result: Result<SigningInput>, key: KeyObject, assemble: typeof v2.assembleCompact) {
  assert.ok(result.ok);
  const input = result.value;
  const signature = sign(null, Buffer.concat([input.protectedSegment, strUtf8("."), input.payloadSegment]), key);
  const resultBytes = assemble(input, signature);
  assert.ok(resultBytes.ok);
  return resultBytes.value;
}
function setup() {
  const issuer = generateKeyPairSync("ed25519"), holder = generateKeyPairSync("ed25519"), host = generateKeyPairSync("ed25519");
  const issuerKeyId = "issuer-a";
  const statementInput: sessionBounds.BoundsStatement = { issuerKeyId, issuer: "issuer", audience: "service", buildIdentity: "build-1",
    decisionId: "request-1", nonce: "fresh", issuedAt: 10, notBefore: 11, expiresAt: 60, sandboxBounds: policy };
  const statementContext: sessionBounds.ExpectedBoundsStatement = { trustedIssuer: { keyId: issuerKeyId, publicKey: raw(issuer.publicKey), validFrom: 0, validBefore: null },
    issuer: statementInput.issuer, audience: statementInput.audience, buildIdentity: statementInput.buildIdentity, decisionId: statementInput.decisionId,
    nonce: statementInput.nonce, evaluationTime: 20, clockSkew: 0, seenNonces: [] };
  const statement = compact(sessionBounds.boundsStatementSigningInput(statementInput), issuer.privateKey, sessionBounds.assembleBoundsStatement);
  const checked = sessionBounds.checkBoundsStatement(statement, statementContext);
  assert.ok(checked.ok);
  const intent: sessionBounds.SessionIntent = { ...working, boundsDigest: checked.value.boundsDigest, statementDigest: checked.value.statementDigest };
  const issuerKey = { keyId: issuerKeyId, publicKey: raw(issuer.publicKey) };
  const grant = compact(v2.grantSigningInput({ keyId: issuerKeyId, issuer: "issuer", grantId: "grant", audiences: ["service"], issuedAt: 10, notBefore: 11, expiresAt: 60,
    holderThumbprint: utf8Str(base64urlEncode(publicKeyThumbprintRaw(raw(holder.publicKey)))), operations: [{ name: "ba.acp.session.create", selectors: ["all"] }] }),
  issuer.privateKey, v2.assembleCompact);
  const mintProof = (requested: sessionBounds.SessionIntent) => compact(sessionBounds.sessionProofSigningInput({ grantCompact: grant,
    holderPublicKey: raw(holder.publicKey), proofId: "proof", issuedAt: 20, invocationId, targetUri, nonce: "fresh", intent: requested }),
  holder.privateKey, v2.assembleCompact);
  const proofContext: sessionBounds.ExpectedSession = { trustedIssuer: issuerKey, issuer: "issuer", audience: "service", targetUri, invocationId,
    proofMaxAge: 20, intent, boundsStatement: statement, statementContext };
  const hostKeyId = "host-a";
  const ack: sessionBounds.EnforcementAcknowledgment = { hostKeyId, boundsDigest: intent.boundsDigest, statementDigest: intent.statementDigest,
    invocationId, sessionId: "session-1", issuedAt: 21, mechanisms: [
      { member: "/publication", mechanism: "deny-all" }, { member: "/network_destinations", mechanism: "deny-all" },
      { member: "/file_system_roots", mechanism: "filesystem-mediation" }, { member: "/file_system_roots/0", mechanism: "filesystem-mediation" },
      { member: "/command_patterns", mechanism: "deny-all" },
    ] };
  const mintAck = (value: sessionBounds.EnforcementAcknowledgment) => compact(sessionBounds.enforcementAcknowledgmentSigningInput(value), host.privateKey,
    sessionBounds.assembleEnforcementAcknowledgment);
  const expectedAck: sessionBounds.ExpectedAcknowledgment = { trustedHost: { keyId: hostKeyId, publicKey: raw(host.publicKey), validFrom: 0, validBefore: null },
    invocationId, sessionId: ack.sessionId, boundsStatement: statement, statementContext, sessionContext: working };
  return { statement, statementContext, grant, intent, mintProof, proofContext, ack, mintAck, expectedAck };
}

test("session statements and holder proofs bind an independently contained configuration", () => {
  const { statement, statementContext, grant, intent, mintProof, proofContext } = setup();
  const proof = mintProof(intent);
  const result = sessionBounds.checkSessionProof({ grant, proof }, proofContext);
  assert.ok(result.ok);
  assert.equal(result.value.authorization, "not_evaluated");
  for (const updates of [{ nonce: "changed" }, { buildIdentity: "another" }, { decisionId: "another" }, { audience: "another" },
    { evaluationTime: 10 }, { evaluationTime: 60 }, { seenNonces: ["fresh"] },
    { trustedIssuer: { ...statementContext.trustedIssuer, publicKey: new Uint8Array(32) } }]) {
    assert.deepEqual(sessionBounds.checkBoundsStatement(statement, { ...statementContext, ...updates }), refused);
  }
  const wider = { ...intent, roots: [{ path: "/work/folder", mode: "write" as const }] };
  assert.deepEqual(sessionBounds.checkSessionProof({ grant, proof: mintProof(wider) }, { ...proofContext, intent: wider }), refused);
  assert.deepEqual(sessionBounds.checkSessionProof({ grant, proof }, { ...proofContext, targetUri: "https://service.example/other" }), refused);
  assert.equal(sessionBounds.withinBounds(policy, { workingDirectory: "/work-other", roots: [{ path: "/work-other", mode: "read" }], toolServers: [] }), false);
  assert.equal(sessionBounds.withinBounds(policy, null as unknown as sessionBounds.SessionContext), false);
});

test("host acknowledgment verifies exact policy, statement, invocation, and mechanism coverage", () => {
  const { ack, mintAck, expectedAck } = setup();
  const compact = mintAck(ack);
  const verified = sessionBounds.checkEnforcementAcknowledgment(compact, expectedAck);
  assert.ok(verified.ok);
  assert.equal(verified.value.trust, "not_evaluated");
  assert.deepEqual(sessionBounds.decodeBoundsStatement(compact), refused);
  assert.deepEqual(sessionBounds.checkEnforcementAcknowledgment(compact, { ...expectedAck, sessionId: "session-2" }), refused);
  const substituted = mintAck({ ...ack, statementDigest: new Uint8Array(32).fill(1) });
  assert.deepEqual(sessionBounds.checkEnforcementAcknowledgment(substituted, expectedAck), refused);
  const incomplete = mintAck({ ...ack, mechanisms: ack.mechanisms.slice(1) });
  assert.deepEqual(sessionBounds.checkEnforcementAcknowledgment(incomplete, expectedAck), refused);
  const badKey = { ...expectedAck.trustedHost, validBefore: ack.issuedAt };
  assert.deepEqual(sessionBounds.checkEnforcementAcknowledgment(compact, { ...expectedAck, trustedHost: badKey }), refused);
  assert.deepEqual(sessionBounds.checkEnforcementAcknowledgment(null as unknown as Uint8Array, expectedAck), refused);
});
