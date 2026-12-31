import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { test } from "node:test";
import {
  base64urlEncode, boundsNew, checkRequest, holderAdmission, jsonDecode, publicKeyThumbprintRaw, semanticIdentity, strUtf8, utf8Str, v2, v3,
  type ExpectedHolder, type ExpectedInvocation, type MaximaKey, type SelectorInput, type SigningInput, type Tagged,
} from "../src/index.js";
import * as v1 from "../src/v1.js";
import { matchAll } from "../src/selector.js";

const issuer = "urn:example:issuer";
const audience = "urn:example:audience";
const operation = "file.view";
const targetUri = "https://files.example/invoke";
const invocationId = "123e4567-e89b-42d3-a456-426614174001";
const method = "POST";

function signedRequest(granted = operation, argumentsJson = '{"count":2}',
  major: 1 | 2 | 3 = 2, selectors: SelectorInput[] = ["all"]) {
  const facade = major === 1 ? v1 : major === 2 ? v2 : v3;
  const issuerKey = major === 3 ? generateKeyPairSync("ec", { namedCurve: "P-256" }) : generateKeyPairSync("ed25519");
  const holderKey = major === 3 ? generateKeyPairSync("ec", { namedCurve: "P-256" }) : generateKeyPairSync("ed25519");
  function rawKey(key: typeof issuerKey.publicKey): Uint8Array {
    const jwk = key.export({ format: "jwk" });
    const x = Buffer.from(jwk.x!, "base64url");
    return major === 3 ? Buffer.concat([Uint8Array.of(4), x, Buffer.from(jwk.y!, "base64url")]) : x;
  }
  const rawIssuer = rawKey(issuerKey.publicKey);
  const rawHolder = rawKey(holderKey.publicKey);
  const thumbprint = major === 3 ? v3.publicKeyThumbprintRaw(rawHolder) : publicKeyThumbprintRaw(rawHolder);
  const grantInput = facade.grantSigningInput({
    keyId: "issuer-1", issuer, grantId: "grant-1", audiences: [audience], issuedAt: 10,
    notBefore: 10, expiresAt: 30, holderThumbprint: utf8Str(base64urlEncode(thumbprint)),
    operations: [{ name: granted, selectors }],
  });
  assert.ok(grantInput.ok);
  function compact(input: SigningInput, key: typeof issuerKey.privateKey): Uint8Array {
    const message = Buffer.concat([input.protectedSegment, strUtf8("."), input.payloadSegment]);
    const signature = major === 3
      ? v3.normalizeLowS(sign("sha256", message, { key, dsaEncoding: "ieee-p1363" }))
      : { ok: true as const, value: sign(null, message, key) };
    assert.ok(signature.ok);
    const assembled = facade.assembleCompact(input, signature.value);
    assert.ok(assembled.ok);
    return assembled.value;
  }
  const grant = compact(grantInput.value, issuerKey.privateKey);
  const castArguments = jsonDecode(strUtf8(argumentsJson));
  const proofInput = facade.proofSigningInput({
    holderPublicKey: rawHolder, proofId: "proof-1", issuedAt: 12, method, targetUri,
    invocationId, operation, castArguments, grantCompact: grant,
  });
  assert.ok(proofInput.ok);
  const proof = compact(proofInput.value, holderKey.privateKey);
  const expected: ExpectedHolder = {
    trustedIssuer: { keyId: "issuer-1", publicKey: rawIssuer }, issuer, audience, method, targetUri,
    evaluationTime: 12, clockSkew: 0, proofMaxAge: 30, nonce: { kind: "not_required" },
    bounds: boundsNew({ selectors: 64 }),
  };
  const invocation: ExpectedInvocation = { invocationId, operation, castArguments };
  return { grant, proof, expected, invocation, rawHolder, thumbprint };
}

test("holder and request stages agree with the combined verifier and preserve the admitted context", () => {
  const { grant, proof, expected, invocation, rawHolder, thumbprint } = signedRequest();
  const combined = v2.checkEnvelope(grant, proof, { ...expected, ...invocation });
  const admission = v2.verifyHolder(grant, proof, expected);
  assert.ok(admission.ok);
  assert.ok(combined.ok);
  assert.deepEqual(v2.checkRequest(admission.value, invocation), combined);
  assert.equal(holderAdmission.operation(admission.value), operation);
  assert.equal(holderAdmission.invocationId(admission.value), invocationId);
  assert.equal(holderAdmission.audience(admission.value), audience);
  assert.equal(holderAdmission.issuer(admission.value), issuer);
  assert.equal(holderAdmission.grantId(admission.value), "grant-1");
  assert.deepEqual(holderAdmission.holderPublicKey(admission.value), new Uint8Array(rawHolder));
  assert.deepEqual(holderAdmission.holderThumbprint(admission.value), thumbprint);
  assert.throws(() => JSON.stringify(admission.value), { name: "InvalidError" });
  assert.deepEqual(checkRequest(admission.value, invocation), { ok: false });
  assert.deepEqual(v3.checkRequest(admission.value, invocation), { ok: false });

  grant.fill(0);
  proof.fill(0);
  expected.trustedIssuer.publicKey.fill(0);
  (expected.bounds!.overrides as Map<MaximaKey, number>).set("selectors", 1);
  (expected.bounds!.overrides as Map<MaximaKey, number>).set("jcs_bytes", 1);
  holderAdmission.holderPublicKey(admission.value).fill(0);
  holderAdmission.holderThumbprint(admission.value).fill(0);
  const first = v2.checkRequest(admission.value, invocation);
  assert.ok(first.ok);
  first.value.requestHash.fill(0);
  assert.deepEqual(v2.checkRequest(admission.value, invocation), combined);
});

test("outside requires matching proof bindings and gives no selector reason", () => {
  const { grant, proof, expected, invocation } = signedRequest("file.store");
  const admission = v2.verifyHolder(grant, proof, expected);
  assert.ok(admission.ok);
  const outcome = v2.classifyRequest(admission.value, invocation);
  assert.equal(outcome.ok, false);
  assert.ok("outside" in outcome);
  assert.equal(outcome.outside.classification, "outside");
  assert.equal(outcome.outside.authorization, "not_evaluated");
  assert.equal(outcome.outside.operation, operation);
  assert.deepEqual(v2.checkRequest(admission.value, invocation), { ok: false });
  assert.deepEqual(v2.classifyRequest(admission.value, { ...invocation, castArguments: { t: "null" } }), { ok: false });
  assert.deepEqual(v2.classifyRequest(admission.value, { ...invocation, operation: "file.store" }), { ok: false });
  assert.deepEqual(v2.classifyRequest(admission.value, { ...invocation, invocationId: "wrong" }), { ok: false });
  assert.deepEqual(v2.classifyRequest({ ...admission.value }, invocation), { ok: false });
});

test("holder preflight and signature verification refuse invalid contexts and exact-byte changes", () => {
  const { grant, proof, expected } = signedRequest();
  const alternative = generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" });
  assert.deepEqual(v2.verifyHolder(grant, proof, { ...expected, evaluationTime: 9 }), { ok: false });
  assert.deepEqual(v2.verifyHolder(grant, proof, { ...expected, evaluationTime: 30 }), { ok: false });
  assert.deepEqual(v2.verifyHolder(grant, proof, { ...expected, audience: "urn:example:wrong" }), { ok: false });
  assert.deepEqual(v2.verifyHolder(grant, proof, { ...expected, method: "PUT" }), { ok: false });
  assert.deepEqual(v2.verifyHolder(grant, proof, { ...expected, targetUri: "https://files.example/other" }), { ok: false });
  assert.deepEqual(v2.verifyHolder(grant, proof, { ...expected, nonce: { kind: "required", value: "nonce" } }), { ok: false });
  const trustedIssuer = { ...expected.trustedIssuer, publicKey: Buffer.from(alternative.x!, "base64url") };
  assert.deepEqual(v2.verifyHolder(grant, proof, { ...expected, trustedIssuer }), { ok: false });
  assert.deepEqual(v2.verifyHolder(grant, proof, null as unknown as ExpectedHolder), { ok: false });
  const mutated = new Uint8Array(proof);
  const signatureStart = mutated.lastIndexOf(0x2e) + 1;
  mutated[signatureStart] = mutated[signatureStart] === 65 ? 66 : 65;
  assert.deepEqual(v2.verifyHolder(grant, mutated, expected), { ok: false });
});

function nestedCandidate(depth: number): Tagged {
  let candidate: Tagged = { t: "int", v: 5 };
  for (let i = 0; i < depth; i++) candidate = { t: "array", v: [candidate] };
  return candidate;
}

for (const [major, facade, match] of [[1, v1, matchAll], [2, v2, v2.matchAll], [3, v3, v3.matchAll]] as const) {
  test(`major ${major} compares a nested one_of candidate within the JSON value bound`, () => {
    const nested = nestedCandidate(17);
    const selector = { kind: "one_of" as const, path: ["count"], values: [nested, { t: "int", v: 3 } as const] };
    assert.throws(() => semanticIdentity(nested), { name: "InvalidError" });
    for (const [number, covered] of [["3", true], ["3.0", false], ["4", false]] as const) {
      const { grant, proof, expected, invocation } = signedRequest(operation, `{"count":${number}}`, major, [selector]);
      assert.equal(facade.selectorMatches(selector, invocation.castArguments), covered);
      assert.equal(match([selector], invocation.castArguments).ok, covered);
      const admission = facade.verifyHolder(grant, proof, expected);
      assert.ok(admission.ok);
      const classified = facade.classifyRequest(admission.value, invocation);
      assert.equal(classified.ok, covered);
      if (!covered) assert.ok("outside" in classified);
      assert.deepEqual(facade.checkRequest(admission.value, invocation), facade.checkEnvelope(grant, proof, { ...expected, ...invocation }));
    }
    const { invocation } = signedRequest();
    const overDepth = { ...selector, values: [nestedCandidate(33), ...selector.values] };
    assert.throws(() => facade.selectorMatches(overDepth, invocation.castArguments), { name: "InvalidError" });
    assert.deepEqual(match([selector, overDepth], invocation.castArguments), { ok: false });
    const floatZero = { ...selector, values: [{ t: "float", v: 0 } as const] };
    assert.deepEqual(match([selector, floatZero], invocation.castArguments), { ok: false });
  });
}
