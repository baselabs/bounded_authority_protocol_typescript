// SPDX-License-Identifier: Apache-2.0
/** Signed evidence generations, committed record pages and anchored exports. @module evidenceArchive */
import { approvalIdentifier } from "./approval_document_codec.js";
import { base64urlEncode } from "./base64url.js";
import { coerceBounds, MAXIMUM_BOUNDS, resolve, type Bounds } from "./bounds.js";
import { parseCompact } from "./compact.js";
import * as contentAssertion from "./content_assertion.js";
import { factsSuccessor, bytes, digest, equal, int, integer, string } from "./content_assertion_stages.js";
import { shape } from "./detached_artifact_fields.js";
import { framed } from "./digest_frames.js";
import { sha256, sha256Concat, verifyStrict } from "./ed25519.js";
import { assert, trying, type Result } from "./error.js";
import { evidenceProfile, encodeRecords, readInventory, recordPage, type EvidenceRecord, type Inventory, type Major, type Part, type Unit } from "./evidence_archive_codec.js";
import type { AnchoredExportFacts } from "./facts.js";
import { jsonDecode, strUtf8, utf8Str } from "./json.js";
import { publicKeyThumbprintRaw } from "./jwk.js";
import { assertFactFields, redacted } from "./redact.js";
import { arrayBound } from "./session_policy.js";
import { verifyAnchoredExport, verifyKeyTransition, type ExpectedKeyTransition, type HistoricalPublicKey } from "./v1.js";
import * as v2 from "./v2.js";
import * as v3 from "./v3.js";

export { decodeInventory, encodeInventory, encodeRecords } from "./evidence_archive_codec.js";
export type { EvidenceRecord as Record, Inventory, Major, Part, PartKind, RecordKind, RecordValues, Unit } from "./evidence_archive_codec.js";
const lineageDomain = strUtf8("BAP-EVIDENCE-ARCHIVE\0LINEAGE\0");
const witnessDomain = strUtf8("BA-WITNESS\0");
const generationFields = ["version", "inventory", "assertion", "time", "historyFrom", "runState", "lastCapturedAtUs", "trust"];

/** Verify at a trusted time or at the assertion's signed not-before time. */
export type Time = "asserted" | {
  /** Explicit variant or profile identifier. */
  readonly kind: "at";
  /** Caller-supplied evaluation time. */
  readonly now: number;
};
/** Current state of the last capture run observed in the lineage. */
export type RunState = {
  /** Explicit variant or profile identifier. */
  readonly kind: "open" | "closed";
  /** Opaque capture-run identifier. */
  readonly run: string;
} | {
  /** Explicit variant or profile identifier. */
  readonly kind: "unknown";
};

/** Caller-selected trust and lineage context for one inventory assertion. */
export interface ExpectedGeneration {
  /** Caller-selected historical inventory signer. */
  readonly signer: HistoricalPublicKey;
  /** Issuer from the signed object or independent caller context. */
  readonly issuer: string;
  /** Audience from independent caller context. */
  readonly audience: string;
  /** Opaque owner identity of the evidence stream. */
  readonly subject: string;
  /** Opaque capture-schedule identifier. */
  readonly schedule: string;
  /** Host-selected verification instant or assertion time mode. */
  readonly time: Time;
  /** Caller-selected tighter verification limits. */
  readonly bounds?: Bounds;
}

/** Verified inventory and retained capture state. */
export interface GenerationFacts {
  /** Wire revision or exact opaque object version. */
  readonly version: 1;
  /** Canonical inventory bound by the verified assertion. */
  readonly inventory: Inventory;
  /** Verified content assertion for the inventory. */
  readonly assertion: contentAssertion.ContentAssertionFacts;
  /** Host-selected verification instant or assertion time mode. */
  readonly time: "asserted" | "at";
  /** Generation number of the first retained checkpoint. */
  readonly historyFrom: number;
  /** Last capture-run state carried across amendments. */
  readonly runState: RunState;
  /** Latest retained capture time in microseconds. */
  readonly lastCapturedAtUs: number;
  /** Caller trust policy remains unevaluated. */
  readonly trust: "not_evaluated";
}

/** Exact bytes commitment and total length of a held part. */
export interface Measurement {
  /** Raw SHA-256 or the profile-specific digest of the bound bytes. */
  readonly digest: Uint8Array;
  /** Length of the exact part bytes. */
  readonly length: number;
}

/** A measured part addressed by its archive reference. */
export interface HeldPart extends Measurement {
  /** Unique subject-scoped reference. */
  readonly ref: string;
}

/** An exact record page addressed by its archive reference. */
export interface HeldPage {
  /** Unique subject-scoped reference. */
  readonly ref: string;
  /** Exact retained record-page bytes. */
  readonly bytes: Uint8Array;
}

/** A caller-pinned chain key with independent validity limits and time unit. */
export interface ChainPin {
  /** Pinned historical public key. */
  readonly key: HistoricalPublicKey;
  /** Explicit anchored-export wire major. */
  readonly major: Major;
  /** Time or budget unit named by the signed profile. */
  readonly unit: Unit;
  /** Consumption or signing-key chain identifier or verified chain facts. */
  readonly chain: string;
}

/** Verified segment and how its start key relates to the caller's pins. */
export interface SegmentFacts {
  /** Verified anchored-export bindings for the segment. */
  readonly export: AnchoredExportFacts | v2.AnchoredExportFacts | v3.AnchoredExportFacts;
  /** How the first segment key relates to the caller’s pins. */
  readonly startKey: "pinned" | "succeeded" | "vouched";
  /** Caller trust policy remains unevaluated. */
  readonly trust: "not_evaluated";
}

function lineage(subject: string, schedule: string): string {
  return utf8Str(base64urlEncode(sha256(lineageDomain, ...framed([strUtf8(subject), strUtf8(schedule)]))));
}

/**
 * Returns the exact profile identity digest used in content assertions.
 * @category Evidence archives
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { evidenceArchive } from "@bounded-authority-protocol/verifier";
 * assert.equal(evidenceArchive.profileDigest().length, 32);
 * ```
 */
export function profileDigest(): Uint8Array {
  return sha256(strUtf8(evidenceProfile));
}

/**
 * Returns the content assertion subject for one subject and schedule.
 * @category Evidence archives
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { evidenceArchive } from "@bounded-authority-protocol/verifier";
 * const subject = evidenceArchive.lineageSubject("stream", "daily");
 * assert.ok(subject.ok);
 * assert.equal(subject.value.length, 43);
 * ```
 */
export function lineageSubject(subject: string, schedule: string, bounds: Bounds = MAXIMUM_BOUNDS): Result<string> {
  return trying(() => {
    const b = coerceBounds(bounds);
    approvalIdentifier(subject, b);
    approvalIdentifier(schedule, b);
    return lineage(subject, schedule);
  });
}

function measure(chunks: readonly Uint8Array[], b: Bounds): Measurement {
  arrayBound(chunks, resolve(b, "archive_chunks"));
  assert(chunks.length > 0, "evidence archive: nonempty part");
  let length = 0;
  for (const chunk of chunks) {
    assert(chunk instanceof Uint8Array && chunk.length > 0, "evidence archive: nonempty chunk");
    length += chunk.length;
    assert(length <= resolve(b, "archive_bytes"), "evidence archive: total part size");
  }
  return { digest: sha256Concat(chunks), length };
}

/**
 * Measures the exact concatenated bytes of a nonempty chunk list.
 * @category Evidence archives
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { evidenceArchive, strUtf8 } from "@bounded-authority-protocol/verifier";
 * const measure = evidenceArchive.measurePart([strUtf8("ab"), strUtf8("c")]);
 * assert.ok(measure.ok);
 * assert.equal(measure.value.length, 3);
 * ```
 */
export function measurePart(chunks: readonly Uint8Array[], bounds: Bounds = MAXIMUM_BOUNDS): Result<Measurement> {
  return trying(() => measure(chunks, coerceBounds(bounds)));
}

function runState(inventory: Inventory, previous: RunState): RunState {
  return inventory.amends === null ? { kind: inventory.more ? "open" : "closed", run: inventory.run } : previous;
}

/**
 * Checks exact inventory bytes and their signed content assertion under independent trust.
 * @category Evidence archives
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { evidenceArchive } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(evidenceArchive.verifyGeneration(new Uint8Array(), new Uint8Array(), {} as evidenceArchive.ExpectedGeneration), { ok: false });
 * ```
 */
export function verifyGeneration(bytes: Uint8Array, assertion: Uint8Array, expected: ExpectedGeneration): Result<GenerationFacts> {
  return trying(() => {
    shape(expected, ["signer", "issuer", "audience", "subject", "schedule", "time"], "bounds");
    const b = coerceBounds(expected.bounds === undefined ? MAXIMUM_BOUNDS : expected.bounds);
    shape(expected.signer, ["keyId", "publicKey", "validFrom", "validBefore"]);
    const inventory = readInventory(bytes, b);
    assert(inventory.subject === expected.subject && inventory.schedule === expected.schedule, "evidence archive: pinned lineage");
    const checkedContent = contentAssertion.contentDigest(bytes, b);
    assert(checkedContent.ok, "evidence archive: inventory digest");
    let now: number;
    let time: GenerationFacts["time"];
    if (expected.time === "asserted") {
      const decoded = contentAssertion.decodeAssertion(assertion, b);
      assert(decoded.ok, "evidence archive: asserted time");
      now = decoded.value.nbf;
      time = "asserted";
    } else {
      shape(expected.time, ["kind", "now"]);
      assert(expected.time.kind === "at", "evidence archive: time mode");
      now = expected.time.now;
      time = "at";
    }
    const verified = contentAssertion.verifyAssertion(assertion, { attestor: expected.signer, issuer: expected.issuer, audience: expected.audience,
      subject: lineage(inventory.subject, inventory.schedule), profile: evidenceProfile, profileDigest: profileDigest(), contentDigest: checkedContent.value,
      now, bounds: b });
    assert(verified.ok, "evidence archive: inventory assertion");
    return redacted<GenerationFacts>({ version: 1, inventory, assertion: verified.value, time, historyFrom: verified.value.gen,
      runState: runState(inventory, { kind: "unknown" }), lastCapturedAtUs: inventory.capturedAtUs, trust: "not_evaluated" }, "EvidenceArchive.GenerationFacts");
  });
}

function generation(value: GenerationFacts): Inventory {
  assertFactFields(value, generationFields);
  assert(value.version === 1 && value.trust === "not_evaluated" && (value.time === "asserted" || value.time === "at"), "evidence archive: verified generation markers");
  assertFactFields(value.inventory, ["subject", "schedule", "run", "capturedAtUs", "more", "amends", "parts"]);
  return value.inventory;
}

function partsOf(facts: GenerationFacts): readonly Part[] {
  const { parts } = generation(facts);
  arrayBound(parts, 256);
  for (const part of parts) {
    assertFactFields(part, ["ref", "kind", "digest", "length", "records"]);
    approvalIdentifier(part.ref, MAXIMUM_BOUNDS);
    bytes(part.digest, 32);
    assert(Number.isSafeInteger(part.length) && part.length > 0 && Number.isSafeInteger(part.records) && part.records > 0, "evidence archive: part shape");
  }
  return parts;
}

/**
 * Checks the direct successor relation and carries forward the retained checkpoint.
 * @category Evidence archives
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { evidenceArchive } from "@bounded-authority-protocol/verifier";
 * const missing = {} as evidenceArchive.GenerationFacts;
 * assert.deepEqual(evidenceArchive.verifyNext(missing, missing), { ok: false });
 * ```
 */
export function verifyNext(previous: GenerationFacts, next: GenerationFacts, bounds: Bounds = MAXIMUM_BOUNDS): Result<GenerationFacts> {
  return trying(() => {
    const b = coerceBounds(bounds);
    const before = generation(previous), after = generation(next);
    factsSuccessor(previous.assertion, next.assertion, b);
    assert(before.subject === after.subject && before.schedule === after.schedule, "evidence archive: successor lineage");
    integer(previous.lastCapturedAtUs, MAXIMUM_BOUNDS);
    integer(after.capturedAtUs, MAXIMUM_BOUNDS);
    assert(Number.isSafeInteger(previous.historyFrom) && previous.historyFrom > 0 && previous.historyFrom <= previous.assertion.gen,
      "evidence archive: checkpoint generation");
    const state = previous.runState;
    assert(state !== null && typeof state === "object" && ["unknown", "open", "closed"].includes(state.kind), "evidence archive: capture run state");
    if (state.kind === "unknown") shape(state, ["kind"]);
    else {
      shape(state, ["kind", "run"]);
      approvalIdentifier(state.run, MAXIMUM_BOUNDS);
    }
    assert(after.amends !== null || (after.capturedAtUs >= previous.lastCapturedAtUs &&
      (state.kind === "unknown" || (state.kind === "open" ? state.run === after.run : state.run !== after.run))), "evidence archive: capture continuation");
    return redacted<GenerationFacts>({ ...next, historyFrom: previous.historyFrom, runState: runState(after, state),
      lastCapturedAtUs: Math.max(previous.lastCapturedAtUs, after.capturedAtUs) }, "EvidenceArchive.GenerationFacts");
  });
}

/**
 * Checks exact set equality between measured parts and the verified inventory.
 * @category Evidence archives
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { evidenceArchive } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(evidenceArchive.verifyParts({} as evidenceArchive.GenerationFacts, []), { ok: false });
 * ```
 */
export function verifyParts(facts: GenerationFacts, held: readonly HeldPart[]): Result<void> {
  return trying(() => {
    const parts = partsOf(facts);
    arrayBound(held, 256);
    assert(held.length === parts.length, "evidence archive: held part count");
    const unseen = new Map(parts.map(part => [part.ref, part]));
    assert(unseen.size === parts.length, "evidence archive: distinct inventory parts");
    for (const value of held) {
      shape(value, ["ref", "digest", "length"]);
      const part = unseen.get(value.ref);
      bytes(value.digest, 32);
      assert(part !== undefined && equal(part.digest, value.digest) && part.length === value.length, "evidence archive: held part bytes");
      unseen.delete(value.ref);
    }
  });
}

function matchedPart(parts: readonly Part[], ref: string, chunks: readonly Uint8Array[], b: Bounds): Part {
  const part = parts.find(part => part.ref === ref);
  assert(part !== undefined, "evidence archive: declared part");
  const measured = measure(chunks, b);
  assert(measured.length === part.length && equal(measured.digest, part.digest), "evidence archive: exact part bytes");
  return part;
}

function recordAgrees(record: EvidenceRecord, parts: readonly Part[]): boolean {
  switch (record.kind) {
    case "segment_context": case "removal": {
      const part = parts.find(item => item.ref === record.values.segment);
      return part === undefined || (part.kind === "segment" && (record.kind === "segment_context" || equal(part.digest, record.values.digest)));
    }
    case "witness": case "witness_obligation": {
      const part = parts.find(item => item.ref === record.values.part);
      return part === undefined || equal(part.digest, record.values.digest);
    }
    default: return true;
  }
}

function readPage(parts: readonly Part[], ref: string, bytes: Uint8Array, b: Bounds): EvidenceRecord[] {
  const part = matchedPart(parts, ref, [bytes], b);
  const page = recordPage(bytes, b);
  assert(page.kind === part.kind && page.records.length === part.records && page.records.every(record => recordAgrees(record, parts)), "evidence archive: page bindings");
  return page.records;
}

/**
 * Reads record values only after authenticating the exact page under the verified inventory.
 * @category Evidence archives
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { evidenceArchive } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(evidenceArchive.readRecords({} as evidenceArchive.GenerationFacts, "p-1", new Uint8Array()), { ok: false });
 * ```
 */
export function readRecords(facts: GenerationFacts, ref: string, bytes: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<readonly EvidenceRecord[]> {
  return trying(() => readPage(partsOf(facts), ref, bytes, coerceBounds(bounds)));
}

function sameKey(a: HistoricalPublicKey, b: HistoricalPublicKey): boolean {
  return a.keyId === b.keyId && equal(a.publicKey, b.publicKey);
}

function pinnedKey(key: HistoricalPublicKey, major: Major, unit: Unit, pins: readonly ChainPin[]): HistoricalPublicKey {
  let validFrom = key.validFrom, validBefore = key.validBefore;
  for (const pin of pins) {
    if (pin.major !== major || !sameKey(pin.key, key)) continue;
    assert(pin.unit === unit, "evidence archive: pinned key time unit");
    validFrom = Math.max(validFrom, pin.key.validFrom);
    if (pin.key.validBefore !== null) validBefore = validBefore === null ? pin.key.validBefore : Math.min(validBefore, pin.key.validBefore);
  }
  return { ...key, validFrom, validBefore };
}

function verifyTransitionPath(pin: ChainPin, pins: readonly ChainPin[], records: readonly EvidenceRecord<"key_transition">[],
  endKey: HistoricalPublicKey, startTime: number, b: Bounds): boolean {
  let key = pinnedKey(pin.key, pin.major, pin.unit, pins);
  let last: number | undefined;
  const verify = pin.major === 1 ? verifyKeyTransition : pin.major === 2 ? v2.verifyKeyTransition : v3.verifyKeyTransition;
  for (const record of records) {
    const value = record.values;
    assert(value.major === pin.major && value.unit === pin.unit, "evidence archive: transition major and time unit");
    const next = pinnedKey(value.nextKey, pin.major, pin.unit, pins);
    const fields = jsonDecode(parseCompact(value.compact, b).payloadBytes, b);
    assert(fields.t === "object", "evidence archive: transition payload");
    const effectiveAt = int(fields.v.get("effective_at"));
    assert(last === undefined || effectiveAt >= last, "evidence archive: transition ordering");
    const expected: ExpectedKeyTransition = { transitionId: string(fields.v.get("transition_id")), chainId: pin.chain, effectiveAt,
      currentKeyId: key.keyId, currentKeyFingerprint: digest(fields.v.get("from_key_fingerprint")), nextKeyId: next.keyId,
      nextKeyFingerprint: digest(fields.v.get("to_key_fingerprint")), bounds: b };
    assert(verify(value.compact, key, next, expected).ok, "evidence archive: authenticated transition");
    key = next;
    last = effectiveAt;
  }
  return last !== undefined && startTime >= last && sameKey(key, endKey);
}

function pinShape(pin: ChainPin): void {
  shape(pin, ["key", "major", "unit", "chain"]);
  shape(pin.key, ["keyId", "publicKey", "validFrom", "validBefore"]);
  assert(pin.major === 1 || pin.major === 2 || pin.major === 3, "evidence archive: pin major");
  assert(pin.unit === "seconds" || pin.unit === "microseconds", "evidence archive: pin unit");
  assert(typeof pin.key.keyId === "string" && pin.key.publicKey instanceof Uint8Array && Number.isSafeInteger(pin.key.validFrom) &&
    (pin.key.validBefore === null || Number.isSafeInteger(pin.key.validBefore)), "evidence archive: pin key shape");
}

/**
 * Checks a segment’s exact bytes, archived boundaries, key windows and optional succession path.
 * @category Evidence archives
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { evidenceArchive } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(evidenceArchive.verifySegment({} as evidenceArchive.GenerationFacts, [], {} as evidenceArchive.Record<"segment_context">, [], []), { ok: false });
 * ```
 */
export function verifySegment(facts: GenerationFacts, chunks: readonly Uint8Array[], record: EvidenceRecord<"segment_context">,
  pins: readonly ChainPin[], transitions: readonly EvidenceRecord<"key_transition">[], bounds: Bounds = MAXIMUM_BOUNDS): Result<SegmentFacts> {
  return trying(() => {
    const b = coerceBounds(bounds);
    assert(encodeRecords("segment_context", [record], b).ok, "evidence archive: segment context");
    assert(Array.isArray(pins), "evidence archive: key pins");
    for (const pin of pins) pinShape(pin);
    arrayBound(transitions, 256);
    for (const transition of transitions) assert(encodeRecords("key_transition", [transition], b).ok, "evidence archive: transition record");
    const context = record.values;
    const part = matchedPart(partsOf(facts), context.segment, chunks, b);
    assert(part.kind === "segment", "evidence archive: segment part kind");
    const narrowed = context.keys.map(key => pinnedKey(key, context.major, context.unit, pins));
    const archived = { chunks: [...chunks], version: context.objectVersion };
    const expected = { chain: { ...context.chain, bounds: b }, startAnchor: { ...context.startAnchor, bounds: b }, endAnchor: { ...context.endAnchor, bounds: b },
      transitions: context.transitions.map(transition => ({ ...transition, bounds: b })), digest: part.digest, objectVersion: context.objectVersion, bounds: b };
    const verify = context.major === 1 ? verifyAnchoredExport : context.major === 2 ? v2.verifyAnchoredExport : v3.verifyAnchoredExport;
    const verified = verify(archived, { keys: narrowed }, expected);
    assert(verified.ok && verified.value.rowCount === part.records, "evidence archive: anchored segment and row count");
    const first = context.keys[0]!;
    let startKey: SegmentFacts["startKey"];
    if (transitions.length === 0) {
      startKey = pins.some(pin => pin.major === context.major && sameKey(pin.key, first)) ? "pinned" : "vouched";
    } else {
      const succeeded = pins.some(pin => {
        if (pin.major !== context.major || pin.unit !== context.unit) return false;
        const result = trying(() => verifyTransitionPath(pin, pins, transitions, first, context.startAnchor.anchoredAt, b));
        return result.ok && result.value;
      });
      assert(succeeded, "evidence archive: verified start key succession");
      startKey = "succeeded";
    }
    return redacted<SegmentFacts>({ export: verified.value, startKey, trust: "not_evaluated" }, "EvidenceArchive.SegmentFacts");
  });
}

/**
 * Verifies one independently pinned witness’s receipt over the expected part digest.
 * @category Evidence archives
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { evidenceArchive } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(evidenceArchive.verifyWitness({} as evidenceArchive.Record<"witness">, new Uint8Array(32), new Uint8Array(32)), { ok: false });
 * ```
 */
export function verifyWitness(record: EvidenceRecord<"witness">, expectedDigest: Uint8Array, key: Uint8Array,
  bounds: Bounds = MAXIMUM_BOUNDS): Result<void> {
  return trying(() => {
    const b = coerceBounds(bounds);
    assert(encodeRecords("witness", [record], b).ok, "evidence archive: witness record");
    bytes(expectedDigest, 32);
    bytes(key, 32);
    const value = record.values;
    assert(equal(value.digest, expectedDigest) && equal(value.keyFingerprint, publicKeyThumbprintRaw(key)), "evidence archive: witness bindings");
    const message = new Uint8Array(witnessDomain.length + 64 + 8);
    message.set(witnessDomain);
    const hex = Array.from(value.digest, byte => byte.toString(16).padStart(2, "0")).join("");
    message.set(strUtf8(hex), witnessDomain.length);
    new DataView(message.buffer).setBigInt64(witnessDomain.length + 64, BigInt(value.witnessedAtUs));
    assert(verifyStrict(message, value.signature, key), "evidence archive: witness signature");
  });
}

/**
 * Checks an amendment against its capture and returns its exact witnessed records.
 * @category Evidence archives
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { evidenceArchive } from "@bounded-authority-protocol/verifier";
 * const missing = {} as evidenceArchive.GenerationFacts;
 * assert.deepEqual(evidenceArchive.verifyAmendment(missing, missing, []), { ok: false });
 * ```
 */
export function verifyAmendment(original: GenerationFacts, amendment: GenerationFacts, pages: readonly HeldPage[],
  bounds: Bounds = MAXIMUM_BOUNDS): Result<readonly EvidenceRecord<"witness">[]> {
  return trying(() => {
    const b = coerceBounds(bounds);
    const captureParts = partsOf(original), amendmentParts = partsOf(amendment);
    const capture = original.inventory, update = amendment.inventory;
    bytes(original.assertion?.digest, 32);
    assert(capture.amends === null && update.amends instanceof Uint8Array && equal(update.amends, original.assertion.digest) &&
      original.assertion.sub === amendment.assertion?.sub && original.assertion.gen < amendment.assertion.gen &&
      update.run === capture.run && update.capturedAtUs === capture.capturedAtUs && !update.more && amendmentParts.length > 0 &&
      amendmentParts.every(part => part.kind === "witness"), "evidence archive: amendment lineage and capture bindings");
    arrayBound(pages, 256);
    assert(pages.length === amendmentParts.length, "evidence archive: amendment pages");
    const records: EvidenceRecord<"witness">[] = [];
    for (const [i, page] of pages.entries()) {
      shape(page, ["ref", "bytes"]);
      assert(page.ref === amendmentParts[i]!.ref, "evidence archive: ordered amendment pages");
      for (const record of readPage(amendmentParts, page.ref, page.bytes, b)) {
        assert(record.kind === "witness" && captureParts.some(part => part.ref === record.values.part && equal(part.digest, record.values.digest)),
          "evidence archive: witness binds an original part");
        records.push(record);
      }
    }
    return records;
  });
}
