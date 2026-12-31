import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { test } from "node:test";
import {
  base64urlDecode, base64urlEncode, boundsNew, checkRequest, detachedArtifact, holderAdmission,
  jsonDecode, publicKeyThumbprintRaw, strUtf8, utf8Str, v2, v3,
  type ExpectedHolder, type ExpectedInvocation, type SigningInput,
} from "../src/index.js";

const refused = { ok: false };
const raw = (key: KeyObject): Uint8Array => Buffer.from(key.export({ format: "jwk" }).x!, "base64url");
const message = (input: SigningInput) => Buffer.concat([input.protectedSegment, strUtf8("."), input.payloadSegment]);

function fixture() {
  const issuer = generateKeyPairSync("ed25519");
  const holder = generateKeyPairSync("ed25519");
  const holderPublicKey = raw(holder.publicKey);
  const digest = detachedArtifact.artifactDigest(strUtf8("exact received artifact"));
  assert.ok(digest.ok);
  const artifactDigest = digest.value;
  const issuerId = "urn:example:issuer", audience = "urn:example:audience";
  const invocation: ExpectedInvocation = {
    invocationId: "123e4567-e89b-42d3-a456-426614174001", operation: "record.read",
    castArguments: jsonDecode(strUtf8('{"count":3}')),
  };
  const grantInput = v2.grantSigningInput({
    keyId: "issuer-1", issuer: issuerId, grantId: "grant-1", audiences: [audience], issuedAt: 8, notBefore: 10, expiresAt: 40,
    holderThumbprint: utf8Str(base64urlEncode(publicKeyThumbprintRaw(holderPublicKey))),
    operations: [{ name: invocation.operation, selectors: [{ kind: "equals", path: ["count"], value: { t: "int", v: 3 } }] }],
  });
  assert.ok(grantInput.ok);
  const grant = v2.assembleCompact(grantInput.value, sign(null, message(grantInput.value), issuer.privateKey));
  assert.ok(grant.ok);
  const producer: detachedArtifact.Proof = {
    ...invocation, proofId: "proof-identifier", issuedAt: 12, holderPublicKey, grantCompact: grant.value,
    artifactDigest, artifactFormat: "example-record/1",
  };
  const input = detachedArtifact.proofSigningInput(producer);
  assert.ok(input.ok);
  const proof = detachedArtifact.assembleCompact(input.value, sign(null, message(input.value), holder.privateKey));
  assert.ok(proof.ok);
  const expected: detachedArtifact.ExpectedArtifactHolder = {
    trustedIssuer: { keyId: "issuer-1", publicKey: raw(issuer.publicKey) },
    issuer: issuerId, audience, evaluationTime: 12, clockSkew: 0, proofMaxAge: 15, nonce: { kind: "not_required" },
    artifactDigest, artifactFormat: producer.artifactFormat,
  };
  return { grant: grant.value, proof: proof.value, input: input.value, producer, expected, invocation, holder };
}

test("artifact digest snapshots can branch, finalize repeatedly, and survive a refused update", () => {
  const init = detachedArtifact.artifactDigestInit(boundsNew({ artifact_bytes: 3 }));
  assert.ok(init.ok);
  assert.deepEqual(detachedArtifact.artifactDigestFinal(init.value), refused);
  const prefix = detachedArtifact.artifactDigestUpdate(init.value, strUtf8("a"));
  assert.ok(prefix.ok);
  const empty = detachedArtifact.artifactDigestUpdate(prefix.value, new Uint8Array());
  assert.ok(empty.ok);
  assert.deepEqual(detachedArtifact.artifactDigestFinal(empty.value), detachedArtifact.artifactDigest(strUtf8("a")));
  assert.deepEqual(detachedArtifact.artifactDigestUpdate(prefix.value, strUtf8("too big")), refused);
  for (const suffix of ["bc", "de"]) {
    const chunk = strUtf8(suffix);
    const branch = detachedArtifact.artifactDigestUpdate(prefix.value, chunk);
    assert.ok(branch.ok);
    chunk.fill(0);
    assert.deepEqual(detachedArtifact.artifactDigestFinal(branch.value), detachedArtifact.artifactDigest(strUtf8(`a${suffix}`)));
  }
  assert.deepEqual(detachedArtifact.artifactDigestFinal(prefix.value), detachedArtifact.artifactDigest(strUtf8("a")));
  assert.deepEqual(detachedArtifact.artifactDigestFinal({} as detachedArtifact.ArtifactDigestState), refused);
});

test("artifact proof commits to the exact grant, artifact, format and typed invocation", () => {
  const { grant, proof, expected, invocation, producer } = fixture();
  const covered = detachedArtifact.checkEnvelope(grant, proof, { ...expected, ...invocation });
  assert.ok(covered.ok);
  assert.equal(covered.value.authorization, "not_evaluated");
  assert.equal(covered.value.proofId, "proof-identifier");
  assert.ok(detachedArtifact.decodeProof(proof).ok);
  assert.deepEqual(v2.decodeProof(proof), refused);
  assert.deepEqual(detachedArtifact.proofSigningInput({ ...producer, proofId: "" }), refused);
  assert.deepEqual(detachedArtifact.proofSigningInput({ ...producer, proofId: "x".repeat(513) }), refused);
  const alternative = generateKeyPairSync("ed25519");
  const overrides = [
    { artifactDigest: new Uint8Array(32).fill(1) }, { artifactFormat: "example-record/2" },
    { invocationId: "123e4567-e89b-42d3-a456-426614174002" }, { operation: "record.write" },
    { castArguments: jsonDecode(strUtf8('{"count":3.0}')) },
    { issuer: "urn:example:other" }, { audience: "urn:example:other" },
    { nonce: { kind: "required", value: "challenge" } as const }, { evaluationTime: 9 }, { evaluationTime: 40 },
    { trustedIssuer: { ...expected.trustedIssuer, publicKey: raw(alternative.publicKey) } },
  ];
  for (const override of overrides) assert.deepEqual(detachedArtifact.checkEnvelope(grant, proof, { ...expected, ...invocation, ...override }), refused);
  for (const [changed, other, isGrant] of [[grant, proof, true], [proof, grant, false]] as const) {
    const modified = new Uint8Array(changed);
    const signature = modified.lastIndexOf(46) + 1;
    modified[signature] = modified[signature] === 65 ? 66 : 65;
    assert.deepEqual(detachedArtifact.checkEnvelope(isGrant ? modified : other, isGrant ? other : modified, { ...expected, ...invocation }), refused);
  }
  assert.deepEqual(detachedArtifact.verifyHolder(grant, proof, { ...expected, extra: true } as typeof expected), refused);
  assert.deepEqual(detachedArtifact.verifyHolder(grant, proof, { ...expected, trustedIssuer: null as unknown as typeof expected.trustedIssuer }), refused);
  assert.deepEqual(detachedArtifact.proofSigningInput({ ...producer, castArguments: { t: "array", v: null } } as unknown as typeof producer), refused);
  assert.deepEqual(detachedArtifact.decodeProof(null as unknown as Uint8Array), refused);
});

test("detached compact assembly preserves the exact noncanonical signed segments", () => {
  const { grant, input, expected, invocation, holder } = fixture();
  const payload = base64urlDecode(input.payloadSegment);
  const noncanonical = { ...input, payloadSegment: base64urlEncode(strUtf8(` ${utf8Str(payload)} `)) };
  const signature = sign(null, message(noncanonical), holder.privateKey);
  const compact = detachedArtifact.assembleCompact(noncanonical, signature);
  assert.ok(compact.ok);
  assert.equal(utf8Str(compact.value), `${utf8Str(noncanonical.protectedSegment)}.${utf8Str(noncanonical.payloadSegment)}.${utf8Str(base64urlEncode(signature))}`);
  assert.ok(detachedArtifact.checkEnvelope(grant, compact.value, { ...expected, ...invocation }).ok);
});

test("holder admissions refuse cross-binding use even in major 2 and retain admitted values", () => {
  const { grant, proof, expected, invocation, producer, holder } = fixture();
  const admission = detachedArtifact.verifyHolder(grant, proof, expected);
  assert.ok(admission.ok);
  const normal = detachedArtifact.checkRequest(admission.value, invocation);
  assert.ok(normal.ok);
  assert.deepEqual(holderAdmission.holderPublicKey(admission.value), new Uint8Array(producer.holderPublicKey));
  assert.deepEqual(checkRequest(admission.value, invocation), refused);
  assert.deepEqual(v2.checkRequest(admission.value, invocation), refused);
  assert.deepEqual(v3.checkRequest(admission.value, invocation), refused);

  const { artifactDigest, artifactFormat, ...common } = expected;
  const target: Pick<ExpectedHolder, "method" | "targetUri"> = { method: "POST", targetUri: "https://files.example/read" };
  const httpProof = v2.proofSigningInput({ ...target, ...invocation, holderPublicKey: producer.holderPublicKey,
    proofId: producer.proofId, issuedAt: producer.issuedAt, grantCompact: grant });
  assert.ok(httpProof.ok);
  const compact = v2.assembleCompact(httpProof.value, sign(null, message(httpProof.value), holder.privateKey));
  assert.ok(compact.ok);
  const http = v2.verifyHolder(grant, compact.value, { ...common, ...target });
  assert.ok(http.ok);
  assert.deepEqual(detachedArtifact.classifyRequest(http.value, invocation), refused);

  grant.fill(0);
  proof.fill(0);
  artifactDigest.fill(0);
  assert.deepEqual(detachedArtifact.checkRequest(admission.value, invocation), normal);
  assert.equal(normal.value.artifactFormat, artifactFormat);
});

test("recovery binds tagged arguments and stable work identity while ingestion binds observed evidence", () => {
  const { grant, proof, expected, invocation } = fixture();
  const result = detachedArtifact.checkEnvelope(grant, proof, { ...expected, ...invocation });
  assert.ok(result.ok);
  const facts = result.value;
  const context = { authorityScope: "records", callerIdentity: "reader", castArguments: invocation.castArguments };
  const { invocationId, grantHash, artifactDigest, artifactFormat, operation } = facts;
  const members = { ...context, invocationId, grantHash, artifactDigest, artifactFormat, operation };
  const byMembers = detachedArtifact.recoveryFingerprint(members);
  assert.ok(byMembers.ok);
  assert.deepEqual(detachedArtifact.recoveryFingerprintForFacts(facts, context), byMembers);
  const changedProof = { ...facts, proofId: "a-later-arrival", proofIssuedAt: facts.proofIssuedAt + 1 };
  assert.deepEqual(detachedArtifact.recoveryFingerprintForFacts(changedProof, context), byMembers);
  assert.deepEqual(detachedArtifact.recoveryFingerprintForFacts(facts, { ...context,
    castArguments: jsonDecode(strUtf8('{"count":3.0}')) }), refused);
  assert.deepEqual(detachedArtifact.recoveryFingerprintForFacts({ ...facts, grantExpiresAt: facts.grantIssuedAt }, context), refused);

  const record = { recordId: "arrival-1", evaluationTime: 13, retention: { kind: "bytes_digest" as const, digest: artifactDigest } };
  const observed = detachedArtifact.ingestionReferenceDigest(facts, record);
  assert.ok(observed.ok);
  const later = detachedArtifact.ingestionReferenceDigest(changedProof, record);
  assert.ok(later.ok);
  assert.notDeepEqual(later, observed);
  assert.notDeepEqual(detachedArtifact.ingestionReferenceDigest(facts, { ...record, evaluationTime: 14 }), observed);
  const retained = detachedArtifact.ingestionReferenceDigest(facts, { ...record,
    retention: { kind: "immutable_pointer", location: "records/current\0", generation: "revision 1" } });
  assert.ok(retained.ok);
  assert.notDeepEqual(retained, observed);
  assert.deepEqual(detachedArtifact.ingestionReferenceDigest(facts, { ...record,
    retention: { kind: "immutable_pointer", location: "x".repeat(8193), generation: "revision 1" } }), refused);
  assert.deepEqual(detachedArtifact.ingestionReferenceDigest(facts, null as unknown as typeof record), refused);
  const hidden = Object.defineProperty({ ...facts }, "extra", { value: true });
  assert.deepEqual(detachedArtifact.ingestionReferenceDigest(hidden, record), refused);
});
