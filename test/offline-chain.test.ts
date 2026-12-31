import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { test } from "node:test";
import {
  assembleCompact, boundaryAnchorSigningInput, checkChain, checkOfflineChain, countOfflineEntries, encodeAnchoredExport,
  encodeConsumptionEntry, encodeOfflineAnchoredExport, encodeOfflineConsumptionEntry, publicKeyThumbprintRaw, strUtf8,
  utf8Str, verifyAnchoredExport, verifyOfflineAnchoredExport, type ExpectedAnchor, type ExpectedExport,
} from "../src/index.js";

const refused = { ok: false };
const chainId = "audit:receipts";
const zero = new Uint8Array(32);

function mixedRows() {
  const first = encodeConsumptionEntry({ chainId, sequence: 1, previousHash: zero, commitment: zero });
  assert.ok(first.ok);
  const second = encodeOfflineConsumptionEntry({ chainId, sequence: 2, previousHash: first.value.hash, commitment: zero });
  assert.ok(second.ok);
  const chain = { chainId, firstSequence: 1, lastSequence: 2, rowCount: 2, previousHash: zero, lastHash: second.value.hash };
  return { chain, rows: [first.value.bytes, second.value.bytes] };
}

function signBoundary(anchor: ExpectedAnchor, publicKey: Uint8Array, privateKey: KeyObject): Uint8Array {
  const { anchorId, anchoredAt, chainId, chainHash, sequence, keyId } = anchor;
  const input = boundaryAnchorSigningInput({ anchorId, anchoredAt, chainId, chainHash, sequence, keyId, publicKey });
  assert.ok(input.ok);
  const signature = sign(null, Buffer.concat([input.value.protectedSegment, strUtf8("."), input.value.payloadSegment]), privateKey);
  const compact = assembleCompact(input.value, signature);
  assert.ok(compact.ok);
  return compact.value;
}

test("offline ranges authenticate exactly the marked rows and ordinary ranges refuse them", () => {
  const { rows, chain } = mixedRows();
  const checked = checkOfflineChain({ rows, ...chain }, chain);
  assert.ok(checked.ok);
  assert.equal(checked.value.offlineCount, 1);
  assert.equal(checked.value.facts.trust, "not_evaluated");
  assert.deepEqual(checkChain({ rows, ...chain }, chain), refused);
  const marked = utf8Str(rows[1]!);
  assert.match(marked, /"offline":true/);
  for (const replacement of ['"offline":false', '"offline":1', '"offline":null', '"offline":true,"offline":true']) {
    const modified = strUtf8(marked.replace('"offline":true', replacement));
    assert.deepEqual(checkOfflineChain({ ...chain, rows: [rows[0]!, modified] }, chain), refused);
  }
  assert.deepEqual(checkOfflineChain({ ...chain, rows: [rows[1]!, rows[0]!] }, chain), refused);
});

test("counting a mixed archive verifies both signed boundaries and ordered rows", () => {
  const { rows, chain } = mixedRows();
  const signer = generateKeyPairSync("ed25519");
  const keyId = "archive-1";
  const publicKey = Buffer.from(signer.publicKey.export({ format: "jwk" }).x!, "base64url");
  const keyFingerprint = publicKeyThumbprintRaw(publicKey);
  const startAnchor = { anchorId: "start", chainId, sequence: 0, chainHash: zero, keyId, anchoredAt: 10, keyFingerprint };
  const endAnchor = { anchorId: "end", chainId, sequence: 2, chainHash: chain.lastHash, keyId, anchoredAt: 20, keyFingerprint };
  const input = { ...chain, rows, startAnchor: signBoundary(startAnchor, publicKey, signer.privateKey),
    endAnchor: signBoundary(endAnchor, publicKey, signer.privateKey), transitions: [] };
  const ctx: ExpectedExport = { chain, startAnchor, endAnchor, transitions: [], digest: zero, objectVersion: "receipt-v1" };
  assert.deepEqual(encodeAnchoredExport(input, ctx), refused);
  const archive = encodeOfflineAnchoredExport(input, ctx);
  assert.ok(archive.ok);
  const { archive: bytes, digest } = archive.value;
  const archived = { chunks: [bytes.subarray(0, 16), bytes.subarray(16)], version: ctx.objectVersion };
  const keys = { keys: [{ publicKey, keyId, validFrom: 1, validBefore: null }] };
  assert.deepEqual(verifyAnchoredExport(archived, keys, { ...ctx, digest }), refused);
  const verified = verifyOfflineAnchoredExport(archived, keys, { ...ctx, digest });
  assert.ok(verified.ok);
  const counted = countOfflineEntries(archived, keys);
  assert.ok(counted.ok);
  assert.equal(counted.value.offlineCount, verified.value.offlineCount);
  assert.equal(counted.value.facts.authorization, "not_evaluated");
  assert.deepEqual(verifyOfflineAnchoredExport(archived, keys, { ...ctx, digest, objectVersion: "other" }), refused);
  assert.deepEqual(countOfflineEntries(archived, { keys: [{ ...keys.keys[0]!, validBefore: 20 }] }), refused);
  const changed = new Uint8Array(bytes);
  changed[changed.length - 8] = changed[changed.length - 8]! ^ 1;
  assert.deepEqual(countOfflineEntries({ ...archived, chunks: [changed] }, keys), refused);
});
