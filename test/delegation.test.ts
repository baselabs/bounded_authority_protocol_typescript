import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { test } from "node:test";
import { base64urlDecode, base64urlEncode, contentAssertion, delegation, jsonDecode, offlineGrant, publicKeyThumbprintRaw, strUtf8, utf8Str, v2,
  type Result, type SigningInput } from "../src/index.js";

const refused = { ok: false };
const op = "records.use";
const keyId = "root-1";
const audience = "service";
const issuer = "issuer";
const format = "io.bounded-authority/withdrawal-list";
const compactDigest = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest();
const encoded = (bytes: Uint8Array) => utf8Str(base64urlEncode(bytes));
const raw = (key: KeyObject) => Buffer.from(key.export({ format: "jwk" }).x!, "base64url");
const thumb = (key: KeyObject) => encoded(publicKeyThumbprintRaw(raw(key)));
const castArguments = jsonDecode(strUtf8('{"limits":{"a":1,"b":2}}'));
const selector = (object: string): v2.SelectorInput => ({ kind: "equals", path: ["limits"], value: jsonDecode(strUtf8(object)) });

function compact(prepare: Result<SigningInput>, key: KeyObject, assemble: typeof v2.assembleCompact): Uint8Array {
  assert.ok(prepare.ok);
  const i = prepare.value;
  const signature = sign(null, Buffer.concat([i.protectedSegment, strUtf8("."), i.payloadSegment]), key);
  const result = assemble(i, signature);
  assert.ok(result.ok);
  return result.value;
}

function fixture() {
  const rootKey = generateKeyPairSync("ed25519"), parentKey = generateKeyPairSync("ed25519"), middleKey = generateKeyPairSync("ed25519"), leafKey = generateKeyPairSync("ed25519");
  const timing = { issuer, audiences: [audience], issuedAt: 10, notBefore: 12, expiresAt: 90 };
  const limits = { count: 5, value: 99, currency: "USD", windowEnd: 80, freshness: 20 };
  const operations = [{ name: op, selectors: [selector('{"a":1,"b":2}')] }];
  const root = compact(offlineGrant.grantSigningInput({ ...timing, keyId, grantId: "root", holderThumbprint: thumb(parentKey.publicKey),
    operations, limits }), rootKey.privateKey, offlineGrant.assembleCompact);
  const midLimits = { ...limits, count: 3, value: 60, windowEnd: 70, freshness: 15 };
  const middle = compact(delegation.grantSigningInput({ ...timing, grantId: "middle", holderThumbprint: thumb(middleKey.publicKey),
    signerPublicKey: raw(parentKey.publicKey), parentCompact: root, depth: 1, offline: midLimits,
    operations: [{ name: op, selectors: [selector('{"b":2,"a":1}')] }] }), parentKey.privateKey, delegation.assembleCompact);
  const leafLimits = { ...midLimits, count: 2, value: 40, windowEnd: 65, freshness: 10 };
  const leafInput: delegation.Grant = { ...timing, grantId: "leaf", holderThumbprint: thumb(leafKey.publicKey),
    signerPublicKey: raw(middleKey.publicKey), parentCompact: middle, depth: 0, offline: leafLimits, operations };
  const makeLeaf = (changes: Partial<delegation.Grant> = {}) => compact(delegation.grantSigningInput({ ...leafInput, ...changes }),
    middleKey.privateKey, delegation.assembleCompact);
  const expected: delegation.Expected = { rootKeys: [{ keyId, publicKey: raw(rootKey.publicKey), validFrom: 1, validBefore: null }],
    issuer, audience, maxDepth: 2, maxWithdrawalAge: 50, evaluationTime: 40, clockSkew: 0 };
  const list = (leaf: Uint8Array, iat: number, withdrawn: readonly Uint8Array[] = []): delegation.Chain => {
    const rootDigest = compactDigest(root);
    const content = delegation.withdrawalContent(rootDigest, withdrawn);
    assert.ok(content.ok);
    const digest = contentAssertion.contentDigest(content.value);
    assert.ok(digest.ok);
    const input = contentAssertion.assertionSigningInput({ attestorKeyId: keyId, jti: "withdrawals", iss: issuer, aud: audience,
      sub: encoded(rootDigest), profile: format, profileDigest: compactDigest(strUtf8(format)), contentDigest: digest.value,
      gen: 1, prev: new Uint8Array(32), iat, nbf: iat, exp: 70 });
    const assertion = compact(input, rootKey.privateKey, contentAssertion.assembleCompact);
    return { grants: [root, middle, leaf], withdrawalContent: content.value, withdrawalAssertion: assertion };
  };
  const context: delegation.ExpectedLeaf = { method: "POST", targetUri: "https://service.example/use", operation: op, castArguments,
    invocationId: "123e4567-e89b-42d3-a456-426614174000", proofMaxAge: 30, nonce: { kind: "not_required" } };
  const leafProof = (grantCompact: Uint8Array) => compact(v2.proofSigningInput({ holderPublicKey: raw(leafKey.publicKey), proofId: "leaf-proof",
    method: context.method, targetUri: context.targetUri, operation: context.operation, castArguments, invocationId: context.invocationId,
    grantCompact, issuedAt: 40 }), leafKey.privateKey, v2.assembleCompact);
  return { root, middle, makeLeaf, expected, list, context, leafProof };
}

test("offline leaf authenticates each ancestor counter and a standard proof", () => {
  const { root, middle, makeLeaf, expected, list, context, leafProof } = fixture();
  const leaf = makeLeaf();
  const chain = list(leaf, 30);
  const proof = leafProof(leaf);
  const verified = delegation.checkEnvelope(chain, proof, expected, context);
  assert.ok(verified.ok);
  const path = verified.value.chain.offlinePath;
  assert.ok(path);
  assert.deepEqual(path.map(entry => [encoded(entry.digest), entry.count, entry.value]), [
    [encoded(compactDigest(root)), 5, 99], [encoded(compactDigest(middle)), 3, 60], [encoded(compactDigest(leaf)), 2, 40],
  ]);
  assert.equal(verified.value.chain.offlineWindowEnd, 65);
  assert.equal(verified.value.envelope.authorization, "not_evaluated");
  assert.deepEqual(delegation.checkEnvelope(chain, proof, expected, { ...context, targetUri: "https://service.example/other" }), refused);
  assert.deepEqual(delegation.checkEnvelope(chain, leafProof(middle), expected, context), refused);
  assert.deepEqual(v2.decodeGrant(leaf), refused);
  assert.deepEqual(delegation.checkChain(list(leaf, 29), expected), refused);
  assert.deepEqual(delegation.checkChain(list(leaf, 30, [compactDigest(middle)]), expected), refused);
  assert.deepEqual(delegation.checkChain({ ...chain, withdrawalContent: new Uint8Array(32) }, expected), refused);
  assert.deepEqual(delegation.checkChain({ ...chain, withdrawalAssertion: new Uint8Array(0) }, expected), refused);
});

test("an online leaf keeps ancestor freshness and refuses wider or wrongly bound links", () => {
  const { root, makeLeaf, list, expected } = fixture();
  const leaf = makeLeaf({ offline: null });
  const chain = list(leaf, 25);
  const verified = delegation.checkChain(chain, expected);
  assert.ok(verified.ok);
  assert.equal(verified.value.offlinePath, null);
  assert.equal(verified.value.offlineWindowEnd, null);
  assert.deepEqual(delegation.checkChain(list(leaf, 24), expected), refused);
  assert.deepEqual(delegation.checkChain(list(leaf, 41), expected), refused);
  assert.deepEqual(delegation.checkChain(chain, { ...expected, evaluationTime: 91 }), refused);
  const wrongKey = raw(generateKeyPairSync("ed25519").publicKey);
  assert.deepEqual(delegation.checkChain(chain, { ...expected, audience: "other" }), refused);
  assert.deepEqual(delegation.checkChain(chain, { ...expected, rootKeys: [{ ...expected.rootKeys[0]!, publicKey: wrongKey }] }), refused);
  for (const changes of [{ parentCompact: root }, { depth: 1 }, { expiresAt: 91 }, { audiences: [audience, "wide"] },
    { operations: [{ name: op, selectors: [selector('{"a":1,"b":3}')] }] }]) {
    assert.deepEqual(delegation.checkChain(list(makeLeaf({ ...changes, offline: null }), 30), expected), refused);
  }
  const floatZero = delegation.grantSigningInput({ parentCompact: root, signerPublicKey: wrongKey, holderThumbprint: encoded(wrongKey),
    depth: 0, issuer, grantId: "zero", audiences: [audience], issuedAt: 10, notBefore: 10, expiresAt: 11, offline: null,
    operations: [{ name: op, selectors: [selector('{"a":0.0}')] }] });
  assert.deepEqual(floatZero, refused);
  assert.deepEqual(delegation.checkChain(null as unknown as delegation.Chain, expected), refused);
  assert.deepEqual(delegation.withdrawalContent(new Uint8Array(32), [new Uint8Array(32), new Uint8Array(32)]), refused);
});


test("a child cannot replace a root's float-zero range bound with integer zero", () => {
  const issuerKey = generateKeyPairSync("ed25519"), holder = generateKeyPairSync("ed25519"), receiver = generateKeyPairSync("ed25519");
  const fields = { issuer, audiences: [audience], issuedAt: 10, notBefore: 12, expiresAt: 90 };
  const range: v2.SelectorInput = { kind: "gte", path: ["remaining"], value: { t: "int", v: 0 } };
  const unaffected = { name: "records.list", selectors: ["all" as const] };
  const prepared = v2.grantSigningInput({ ...fields, keyId, grantId: "legacy-root", holderThumbprint: thumb(holder.publicKey),
    operations: [{ name: op, selectors: [range] }, unaffected] });
  assert.ok(prepared.ok);
  const parsed = utf8Str(base64urlDecode(prepared.value.payloadSegment));
  assert.match(parsed, /"value":0/);
  // Sign the JSON float lexeme as received on the ordinary major-2 wire.
  const floatPayload = base64urlEncode(strUtf8(parsed.replace('"value":0', '"value":0.0')));
  const root = compact({ ok: true, value: { ...prepared.value, payloadSegment: floatPayload } }, issuerKey.privateKey, v2.assembleCompact);
  const publicKey = raw(issuerKey.publicKey);
  const rootKey = { keyId, publicKey, validFrom: 0, validBefore: null };
  assert.ok(v2.verifyGrant(root, { keyId, publicKey }, { issuer, audience, evaluationTime: 25, clockSkew: 0 }).ok);
  const rootDigest = compactDigest(root);
  const content = delegation.withdrawalContent(rootDigest, []);
  assert.ok(content.ok);
  const hashed = contentAssertion.contentDigest(content.value);
  assert.ok(hashed.ok);
  const assertion = compact(contentAssertion.assertionSigningInput({ attestorKeyId: keyId, jti: "withdrawal", iss: issuer, aud: audience,
    sub: encoded(rootDigest), profile: format, profileDigest: compactDigest(strUtf8(format)), contentDigest: hashed.value,
    gen: 1, prev: new Uint8Array(32), iat: 20, nbf: 20, exp: 60 }), issuerKey.privateKey, contentAssertion.assembleCompact);
  const child = (operations: v2.OperationInput[]) => compact(delegation.grantSigningInput({ ...fields, grantId: "child-zero",
    parentCompact: root, signerPublicKey: raw(holder.publicKey), holderThumbprint: thumb(receiver.publicKey), depth: 0, offline: null, operations }),
  holder.privateKey, delegation.assembleCompact);
  const check = (leaf: Uint8Array) => delegation.checkChain({ grants: [root, leaf], withdrawalAssertion: assertion, withdrawalContent: content.value },
    { rootKeys: [rootKey], issuer, audience, maxDepth: 1, maxWithdrawalAge: 10, evaluationTime: 25, clockSkew: 0 });
  assert.ok(check(child([unaffected])).ok);
  assert.deepEqual(check(child([{ name: op, selectors: [range] }])), refused);
});
