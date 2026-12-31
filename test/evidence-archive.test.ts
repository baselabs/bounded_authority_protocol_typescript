import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { test } from "node:test";
import { contentAssertion, evidenceArchive, publicKeyThumbprintRaw, strUtf8, v2, v3, type Result, type SigningInput } from "../src/index.js";

const refused = { ok: false };
const zero: Uint8Array = new Uint8Array(32);
const profile = "io.bounded-authority/evidence-archive";
const raw = (key: KeyObject, major: 2 | 3) => {
  const jwk = key.export({ format: "jwk" });
  const x = Buffer.from(jwk.x!, "base64url");
  return major === 2 ? x : Buffer.concat([Uint8Array.of(4), x, Buffer.from(jwk.y!, "base64url")]);
};
function signed(input: Result<SigningInput>, key: KeyObject, assemble: typeof v2.assembleCompact, major: 2 | 3 = 2) {
  assert.ok(input.ok);
  const signing = Buffer.concat([input.value.protectedSegment, strUtf8("."), input.value.payloadSegment]);
  let signature: Uint8Array;
  if (major === 2) signature = sign(null, signing, key);
  else {
    const normalized = v3.normalizeLowS(sign("sha256", signing, { key, dsaEncoding: "ieee-p1363" }));
    assert.ok(normalized.ok);
    signature = normalized.value;
  }
  const result = assemble(input.value, signature);
  assert.ok(result.ok);
  return result.value;
}

function issuer() {
  const key = generateKeyPairSync("ed25519");
  const signer = { keyId: "inventory-signer", publicKey: raw(key.publicKey, 2), validFrom: 0, validBefore: 80 };
  const ctx: evidenceArchive.ExpectedGeneration = { signer, subject: "stream", schedule: "daily", issuer: "authority", audience: "recipient", time: { kind: "at", now: 21 } };
  const subject = evidenceArchive.lineageSubject(ctx.subject, ctx.schedule);
  assert.ok(subject.ok);
  const sub = subject.value;
  return (inventory: evidenceArchive.Inventory, gen = 1, prev: Uint8Array = zero) => {
    const bytes = evidenceArchive.encodeInventory(inventory);
    assert.ok(bytes.ok);
    const content = contentAssertion.contentDigest(bytes.value);
    assert.ok(content.ok);
    const input = contentAssertion.assertionSigningInput({ attestorKeyId: signer.keyId, jti: `inventory-${gen}`, iss: ctx.issuer, aud: ctx.audience,
      sub, profile, profileDigest: evidenceArchive.profileDigest(), contentDigest: content.value, gen, prev, iat: 10, nbf: 12, exp: 50 });
    const assertion = signed(input, key.privateKey, contentAssertion.assembleCompact);
    const verified = evidenceArchive.verifyGeneration(bytes.value, assertion, ctx);
    assert.ok(verified.ok);
    return { facts: verified.value, bytes: bytes.value, assertion, ctx };
  };
}

for (const major of [2, 3] as const) {
  test(`major ${major} segments authenticate a signed start-key change from a separate key chain`, () => {
    const api = major === 2 ? v2 : v3;
    const pair = () => major === 2 ? generateKeyPairSync("ed25519") : generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const previous = pair(), next = pair();
    const a = { keyId: "a", publicKey: raw(previous.publicKey, major), validFrom: 0, validBefore: null };
    const b = { keyId: "b", publicKey: raw(next.publicKey, major), validFrom: 10, validBefore: null };
    const transition = signed(api.keyTransitionSigningInput({ transitionId: "move", chainId: "key-chain", effectiveAt: 10,
      currentKeyId: a.keyId, currentPublicKey: a.publicKey, nextKeyId: b.keyId, nextPublicKey: b.publicKey }), previous.privateKey, api.assembleCompact, major);
    const chainId = "consumption";
    const encoded = api.encodeConsumptionEntry({ chainId, sequence: 1, previousHash: zero, commitment: new Uint8Array(32).fill(1) });
    assert.ok(encoded.ok);
    const chain = { chainId, firstSequence: 1, lastSequence: 1, rowCount: 1, previousHash: zero, lastHash: encoded.value.hash };
    const keyFingerprint = major === 2 ? publicKeyThumbprintRaw(b.publicKey) : v3.publicKeyThumbprintRaw(b.publicKey);
    const startAnchor = { anchorId: "start", chainId, sequence: 0, chainHash: zero, anchoredAt: 20, keyId: b.keyId, keyFingerprint };
    const endAnchor = { anchorId: "end", chainId, sequence: 1, chainHash: chain.lastHash, anchoredAt: 30, keyId: b.keyId, keyFingerprint };
    const produceAnchor = (context: typeof startAnchor) => {
      const { keyFingerprint: _fingerprint, ...fields } = context;
      return signed(api.boundaryAnchorSigningInput({ ...fields, publicKey: b.publicKey }), next.privateKey, api.assembleCompact, major);
    };
    const archived = api.encodeAnchoredExport({ ...chain, rows: [encoded.value.bytes], startAnchor: produceAnchor(startAnchor),
      endAnchor: produceAnchor(endAnchor), transitions: [] }, { chain, startAnchor, endAnchor, transitions: [] });
    assert.ok(archived.ok);
    const chunks = [archived.value.archive];
    const measured = evidenceArchive.measurePart(chunks);
    assert.ok(measured.ok);
    const { facts } = issuer()({ subject: "stream", schedule: "daily", run: "run-1", capturedAtUs: 30_000_000, more: false, amends: null,
      parts: [{ ref: "segment", kind: "segment", records: 1, ...measured.value }] });
    const context: evidenceArchive.Record<"segment_context"> = { kind: "segment_context", ref: "ctx", values: {
      segment: "segment", major, unit: "seconds", objectVersion: "version-1", chain, startAnchor, endAnchor, transitions: [], keys: [b],
    } };
    const proof: evidenceArchive.Record<"key_transition"> = { kind: "key_transition", ref: "move", values: { major, unit: "seconds", compact: transition, nextKey: b } };
    const pin: evidenceArchive.ChainPin = { key: a, major, unit: "seconds", chain: "key-chain" };
    const succeeded = evidenceArchive.verifySegment(facts, chunks, context, [pin], [proof]);
    assert.ok(succeeded.ok);
    assert.equal(succeeded.value.startKey, "succeeded");
    assert.equal(succeeded.value.trust, "not_evaluated");
    const vouched = evidenceArchive.verifySegment(facts, chunks, context, [pin], []);
    assert.ok(vouched.ok);
    assert.equal(vouched.value.startKey, "vouched");
    assert.deepEqual(evidenceArchive.verifySegment(facts, chunks, context, [{ ...pin, chain: "other" }], [proof]), refused);
    const endPin = { ...pin, key: { ...b, validBefore: 30 } };
    assert.deepEqual(evidenceArchive.verifySegment(facts, chunks, context, [pin, endPin], [proof]), refused);
    assert.deepEqual(evidenceArchive.verifySegment(facts, chunks, context, [pin, { ...endPin, unit: "microseconds" }], [proof]), refused);
  });
}

test("verified record pages can reference segments outside the inventory", () => {
  const record: evidenceArchive.Record<"removal"> = { kind: "removal", ref: "removal-1", values: { segment: "older", chain: "ledger", firstSequence: 1,
    lastSequence: 1, rowCount: 1, previousHash: zero, lastHash: new Uint8Array(32).fill(5), digest: new Uint8Array(32).fill(9), atUs: 10 } };
  const ctx: evidenceArchive.Record<"segment_context"> = { kind: "segment_context", ref: "context-1", values: { segment: "older", major: 2, unit: "seconds",
    objectVersion: "v", chain: { chainId: "ledger", firstSequence: 1, lastSequence: 1, rowCount: 1, previousHash: zero, lastHash: record.values.lastHash },
    startAnchor: { anchorId: "start", chainId: "ledger", anchoredAt: 1, sequence: 0, chainHash: zero, keyId: "arch", keyFingerprint: record.values.lastHash },
    endAnchor: { anchorId: "end", chainId: "ledger", anchoredAt: 2, sequence: 1, chainHash: record.values.lastHash, keyId: "arch", keyFingerprint: record.values.lastHash },
    transitions: [], keys: [{ keyId: "arch", publicKey: raw(generateKeyPairSync("ed25519").publicKey, 2), validFrom: 0, validBefore: null }],
  } };
  const removal = evidenceArchive.encodeRecords("removal", [record]);
  const context = evidenceArchive.encodeRecords("segment_context", [ctx]);
  assert.ok(removal.ok && context.ok);
  const a = evidenceArchive.measurePart([context.value]), b = evidenceArchive.measurePart([removal.value]);
  assert.ok(a.ok && b.ok);
  const mint = issuer();
  const inventory: evidenceArchive.Inventory = { subject: "stream", schedule: "daily", run: "run-1", capturedAtUs: 10, amends: null, more: true,
    parts: [{ ref: "context", kind: "segment_context", records: 1, ...a.value }, { ref: "removal", kind: "removal", records: 1, ...b.value }] };
  const first = mint(inventory);
  assert.ok(evidenceArchive.readRecords(first.facts, "context", context.value).ok);
  assert.ok(evidenceArchive.readRecords(first.facts, "removal", removal.value).ok);
  assert.deepEqual(evidenceArchive.readRecords(first.facts, "removal", context.value), refused);
  assert.ok(evidenceArchive.verifyParts(first.facts, [{ ref: "removal", ...b.value }, { ref: "context", ...a.value }]).ok);
  assert.deepEqual(evidenceArchive.verifyParts(first.facts, [{ ref: "context", ...a.value }]), refused);
  const next = mint({ ...inventory, capturedAtUs: 11, more: false, parts: [] }, 2, first.facts.assertion.digest);
  const continued = evidenceArchive.verifyNext(first.facts, next.facts);
  assert.ok(continued.ok);
  assert.equal(continued.value.historyFrom, 1);
  assert.deepEqual(evidenceArchive.verifyGeneration(first.bytes, first.assertion, { ...first.ctx, time: { kind: "at", now: 50 } }), refused);
  assert.deepEqual(evidenceArchive.verifyGeneration(first.bytes, first.assertion, { ...first.ctx, audience: "other" }), refused);
  assert.deepEqual(evidenceArchive.verifyGeneration(first.bytes, first.assertion, { ...first.ctx, signer: { ...first.ctx.signer, publicKey: zero } }), refused);
  assert.deepEqual(evidenceArchive.verifyGeneration(first.bytes, first.assertion, { ...first.ctx, time: { kind: "at", now: 11 } }), refused);
  assert.deepEqual(evidenceArchive.readRecords(null as unknown as evidenceArchive.GenerationFacts, "context", context.value), refused);
});
