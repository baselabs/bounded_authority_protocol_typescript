// SPDX-License-Identifier: Apache-2.0
import { approvalIdentifier, canonical, readDigest } from "./approval_document_codec.js";
import { base64urlDecode, base64urlEncode } from "./base64url.js";
import { coerceBounds, MAXIMUM_BOUNDS, resolve, type Bounds } from "./bounds.js";
import { exact, int, integer, string } from "./content_assertion_stages.js";
import { assert, type Result, trying } from "./error.js";
import { strUtf8, utf8Str, type Tagged } from "./json.js";
import { assertFactFields, redactedInspection } from "./redact.js";
import { arrayBound, compareBytes, text, wireArray, wireEncode, wireMap, wireText } from "./session_policy.js";
import type { ExpectedAnchor, ExpectedChain, ExpectedKeyTransition, HistoricalPublicKey } from "./v1.js";

/** @internal */
export const evidenceProfile = "io.bounded-authority/evidence-archive";

/** The time unit used by the signed chain and all its historical key windows. */
export type Unit = "seconds" | "microseconds";
/** Historical anchored-export wire major. */
export type Major = 1 | 2 | 3;

/** All record kinds and their exact value fields. */
export interface RecordValues {
  decision: { atUs: number; verdict: "allow" | "deny"; reason: string | null; execution: string; verification: string;
    grant: string | null; invocation: string | null; request: Uint8Array | null; binding: Uint8Array | null;
    bindingKind: string | null; proof: Uint8Array | null; artifactFormat: string | null;
    verifier: { package: string; profile: string; corpus: string; build: string; atUs: number } | null };
  outcome: { decision: string; state: "completed" | "failed" | "indeterminate"; effect: "confirmed" | "not_executed" | "unknown"; atUs: number };
  revocation: { targetKind: "grant" | "issuer_key"; target: string; atUs: number; effectiveAtUs: number | null; keyFingerprint: Uint8Array | null };
  consumption: { decision: string; chain: string; sequence: number; segment: string | null; commitment: Uint8Array | null };
  segment_context: { segment: string; major: Major; unit: Unit; objectVersion: string; chain: Omit<ExpectedChain, "bounds">;
    startAnchor: Omit<ExpectedAnchor, "bounds">; endAnchor: Omit<ExpectedAnchor, "bounds">; transitions: readonly Omit<ExpectedKeyTransition, "bounds">[];
    keys: readonly HistoricalPublicKey[] };
  anchor: { major: Major; unit: Unit; compact: Uint8Array };
  key_transition: { major: Major; unit: Unit; compact: Uint8Array; nextKey: HistoricalPublicKey };
  key_epoch: { chain: string; effectiveAtUs: number; previousKey: string; nextKey: string };
  removal: { segment: string; chain: string; firstSequence: number; lastSequence: number; rowCount: number;
    previousHash: Uint8Array; lastHash: Uint8Array; digest: Uint8Array; atUs: number };
  witness: { part: string; digest: Uint8Array; witnessedAtUs: number; signature: Uint8Array; keyFingerprint: Uint8Array; class: "operator" | "independent" };
  witness_obligation: { part: string; digest: Uint8Array; state: "pending" | "failed"; atUs: number };
}

/** Kind of a page of evidence records. */
export type RecordKind = keyof RecordValues;
/** One typed record in a verified page. */
export type EvidenceRecord<K extends RecordKind = RecordKind> = { [Kind in K]: {
  readonly kind: Kind;
  readonly ref: string;
  readonly values: Readonly<RecordValues[Kind]>;
} }[K];
/** Kind of an inventoried evidentiary part. */
export type PartKind = RecordKind | "segment" | "statement";
/** Exact-byte commitment for one part of an evidence generation. */
export interface Part {
  readonly ref: string;
  readonly kind: PartKind;
  readonly digest: Uint8Array;
  readonly length: number;
  readonly records: number;
}
/** Inventory of one capture or amendment in an evidence lineage. */
export interface Inventory {
  readonly subject: string;
  readonly schedule: string;
  readonly run: string;
  readonly capturedAtUs: number;
  readonly more: boolean;
  readonly amends: Uint8Array | null;
  readonly parts: readonly Part[];
}

interface Field<T> {
  read(value: Tagged | undefined, bounds: Bounds): T;
  write(value: unknown, bounds: Bounds): Tagged;
}

type Fields = Readonly<Record<string, Field<unknown>>>;
type Values<F extends Fields> = { [K in keyof F]: F[K] extends Field<infer T> ? T : never };

function field<T>(read: Field<T>["read"], tag: (value: T) => Tagged, convert: (value: unknown) => T): Field<T> {
  return { read, write(value, b) {
    const wire = tag(convert(value));
    read(wire, b);
    return wire;
  } };
}

function checked<T>(value: unknown, condition: boolean): T {
  assert(condition, "evidence archive: field type or bounds");
  return value as T;
}

function stringField(validate: (value: string, bounds: Bounds) => void): Field<string> {
  return field((value, b) => {
    const s = string(value);
    validate(s, b);
    return s;
  }, wireText, value => {
    assert(typeof value === "string" && utf8Str(strUtf8(value)) === value, "evidence archive: Unicode field");
    return value;
  });
}
const id = stringField(approvalIdentifier);
const version = stringField((value, b) => text(value, resolve(b, "object_version_bytes")));
const code = stringField(value => assert(value.length <= 64 && /^[a-z]/.test(value) && !/[^a-z0-9_]/.test(value), "evidence archive: code"));
const compact = field((value, b) => {
  const s = string(value);
  text(s, resolve(b, "anchor_bytes"));
  return strUtf8(s);
}, value => ({ t: "string", v: value }), value => checked<Uint8Array>(value, value instanceof Uint8Array));

function numberField(minimum: number, maximum = Number.MAX_SAFE_INTEGER): Field<number> {
  return field((value, b) => {
    const n = int(value);
    integer(n, b);
    return checked<number>(n, n >= minimum && n <= maximum);
  }, value => ({ t: "int", v: value }), value => checked<number>(value, typeof value === "number"));
}
const time = numberField(Number.MIN_SAFE_INTEGER);
const positive = numberField(1);
const count = numberField(0);
const major = numberField(1, 3) as Field<Major>;
const flag = field(value => {
  assert(value?.t === "bool", "evidence archive: boolean");
  return value.v;
}, value => ({ t: "bool", v: value }), value => checked<boolean>(value, typeof value === "boolean"));

function byteField(widths: readonly number[], nonzero = false): Field<Uint8Array> {
  return field(value => {
    if (nonzero) return readDigest(value);
    assert(value?.t === "string", "evidence archive: bytes field");
    const bytes = base64urlDecode(value.v, widths[widths.length - 1]!);
    assert(widths.includes(bytes.length), "evidence archive: bytes width");
    return bytes;
  }, value => ({ t: "string", v: base64urlEncode(value) }), value => checked<Uint8Array>(value, value instanceof Uint8Array && widths.includes(value.length)));
}
const digest = byteField([32], true), hash = byteField([32]), signature = byteField([64]), publicKey = byteField([32, 65]);

function oneOf<const T extends readonly string[]>(...values: T): Field<T[number]> {
  return field(value => {
    const s = string(value);
    return checked<T[number]>(s, values.includes(s));
  }, wireText, value => checked<T[number]>(value, typeof value === "string" && values.includes(value)));
}
const unit = oneOf("seconds", "microseconds");

function nullable<T>(child: Field<T>): Field<T | null> {
  return {
    read: (value, b) => value?.t === "null" ? null : child.read(value, b),
    write: (value, b) => value === null ? { t: "null" } : child.write(value, b),
  };
}

function list<T>(child: Field<T>, min: number, max: number): Field<readonly T[]> {
  return {
    read(value, b) {
      assert(value?.t === "array" && value.v.length >= min && value.v.length <= max, "evidence archive: list length");
      return value.v.map(value => child.read(value, b));
    },
    write(value, b) {
      arrayBound(value, Math.min(max, resolve(b, "array_items")));
      assert(value.length >= min, "evidence archive: list length");
      return wireArray(value.map(entry => child.write(entry, b)));
    },
  };
}

function object<F extends Fields>(fields: F): Field<Values<F>> {
  const keys = Object.keys(fields);
  const members = keys.map(key => ({ key, wire: key.replace(/[A-Z]/g, ch => "_" + ch.toLowerCase()), codec: fields[key]! }));
  const wireKeys = members.map(member => member.wire);
  return {
    read(value, b) {
      assert(value !== undefined, "evidence archive: object field");
      const map = exact(value, wireKeys).v;
      return Object.fromEntries(members.map(({ key, wire, codec }) => [key, codec.read(map.get(wire), b)])) as Values<F>;
    },
    write(value, b) {
      assertFactFields(value, keys);
      const values = value as Record<string, unknown>;
      return wireMap(Object.fromEntries(members.map(({ key, wire, codec }) => [wire, codec.write(values[key], b)])));
    },
  };
}

const key = object({ keyId: id, publicKey, validFrom: time, validBefore: nullable(time) });
const anchor = object({ anchorId: id, anchoredAt: time, chainId: id, sequence: count, chainHash: hash, keyId: id, keyFingerprint: digest });
const chain = object({ chainId: id, firstSequence: positive, lastSequence: positive, rowCount: positive, previousHash: hash, lastHash: digest });
const transition = object({ transitionId: id, chainId: id, effectiveAt: time, currentKeyId: id, currentKeyFingerprint: digest, nextKeyId: id, nextKeyFingerprint: digest });
const codecs: { [K in RecordKind]: Field<RecordValues[K]> } = {
  decision: object({ atUs: time, verdict: oneOf("allow", "deny"), reason: nullable(code), execution: code, verification: code, grant: nullable(id),
    invocation: nullable(id), request: nullable(digest), binding: nullable(digest), bindingKind: nullable(code), proof: nullable(digest),
    artifactFormat: nullable(id), verifier: nullable(object({ package: id, profile: id, corpus: id, build: id, atUs: time })) }),
  outcome: object({ decision: id, state: oneOf("completed", "failed", "indeterminate"), effect: oneOf("confirmed", "not_executed", "unknown"), atUs: time }),
  revocation: object({ targetKind: oneOf("grant", "issuer_key"), target: id, atUs: time, effectiveAtUs: nullable(time), keyFingerprint: nullable(digest) }),
  consumption: object({ decision: id, chain: id, sequence: positive, segment: nullable(id), commitment: nullable(digest) }),
  segment_context: object({ segment: id, major, unit, objectVersion: version, chain, startAnchor: anchor, endAnchor: anchor,
    transitions: list(transition, 0, 256), keys: list(key, 1, 257) }),
  anchor: object({ major, unit, compact }),
  key_transition: object({ major, unit, compact, nextKey: key }),
  key_epoch: object({ chain: id, effectiveAtUs: time, previousKey: id, nextKey: id }),
  removal: object({ segment: id, chain: id, firstSequence: positive, lastSequence: positive, rowCount: positive, previousHash: hash, lastHash: digest, digest, atUs: time }),
  witness: object({ part: id, digest, witnessedAtUs: time, signature, keyFingerprint: digest, class: oneOf("operator", "independent") }),
  witness_obligation: object({ part: id, digest, state: oneOf("pending", "failed"), atUs: time }),
};
const recordKinds = Object.keys(codecs) as RecordKind[];
const part = object({ ref: id, kind: oneOf(...recordKinds, "segment", "statement"), digest, length: positive, records: positive });
const inventory = object({ subject: id, schedule: id, run: id, capturedAtUs: time, more: flag, amends: nullable(digest), parts: list(part, 0, 256) });
const profileFields = { v: { t: "int", v: 1 } as const, profile: wireText(evidenceProfile) };

function itemsInOrder(values: readonly { ref: string }[]): void {
  for (let i = 1; i < values.length; i++) assert(compareBytes(strUtf8(values[i - 1]!.ref), strUtf8(values[i]!.ref)) < 0, "evidence archive: ordered references");
}

function contentObject(bytes: Uint8Array, b: Bounds): Map<string, Tagged> {
  assert(bytes instanceof Uint8Array && bytes.length <= resolve(b, "content_bytes"), "evidence archive: content size");
  const root = canonical(bytes, b);
  assert(root.t === "object" && int(root.v.get("v")) === 1 && string(root.v.get("profile")) === evidenceProfile, "evidence archive: profile");
  const fields = new Map(root.v);
  fields.delete("v");
  fields.delete("profile");
  return fields;
}

/** @internal */
export function readInventory(bytes: Uint8Array, b: Bounds): Inventory {
  const value = inventory.read({ t: "object", v: contentObject(bytes, b) }, b);
  itemsInOrder(value.parts);
  for (const part of value.parts) {
    const limit = resolve(b, part.kind === "segment" ? "archive_bytes" : "content_bytes");
    const records = part.kind === "segment" ? resolve(b, "chain_rows") : part.kind === "statement" ? 1 : 256;
    assert(part.length <= limit && part.records <= records, "evidence archive: part bounds");
  }
  assert(value.amends === null || (!value.more && value.parts.length > 0 && value.parts.every(part => part.kind === "witness")), "evidence archive: amendment inventory");
  return redactedInspection(value, "EvidenceArchive.Inventory");
}

/** Encodes one closed inventory in canonical bytes ready for a content assertion. */
export function encodeInventory(value: Inventory, bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => {
    const b = coerceBounds(bounds);
    const fields = inventory.write(value, b);
    assert(fields.t === "object", "evidence archive: inventory fields");
    const root = wireMap(profileFields);
    for (const [name, value] of fields.v) root.v.set(name, value);
    const bytes = wireEncode(root, b);
    readInventory(bytes, b);
    return bytes;
  });
}

/** Decodes canonical inventory contents with signature and trust unevaluated. */
export function decodeInventory(bytes: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<Inventory> {
  return trying(() => readInventory(bytes, coerceBounds(bounds)));
}

function validateRecord(record: EvidenceRecord): void {
  switch (record.kind) {
    case "decision":
      assert((record.values.reason === null) === (record.values.verdict === "allow") &&
        (record.values.binding === null) === (record.values.bindingKind === null), "evidence archive: decision related fields");
      break;
    case "revocation": assert(record.values.targetKind === "issuer_key" || record.values.keyFingerprint === null, "evidence archive: revocation fingerprint"); break;
    case "removal": assert(record.values.rowCount === record.values.lastSequence - record.values.firstSequence + 1, "evidence archive: removal range"); break;
    case "segment_context": {
      const v = record.values;
      assert(v.keys.length === v.transitions.length + 1 && v.keys.every(key => key.publicKey.length === (v.major === 3 ? 65 : 32)), "evidence archive: segment key widths");
      break;
    }
    case "key_transition": assert(record.values.nextKey.publicKey.length === (record.values.major === 3 ? 65 : 32), "evidence archive: transition key width"); break;
  }
}

/** @internal */
export function readRecord<K extends RecordKind>(kind: K, tagged: Tagged, b: Bounds): EvidenceRecord<K> {
  assert(tagged.t === "object" && Object.hasOwn(codecs, kind), "evidence archive: record kind and object");
  const fields = new Map(tagged.v);
  const ref = id.read(fields.get("ref"), b);
  fields.delete("ref");
  const value = { kind, ref, values: codecs[kind].read({ t: "object", v: fields }, b) } as EvidenceRecord<K>;
  validateRecord(value as EvidenceRecord);
  return redactedInspection(value, "EvidenceArchive.Record");
}

/** @internal */
export function recordPage(bytes: Uint8Array, b: Bounds): { kind: RecordKind; records: EvidenceRecord[] } {
  const fields = exact({ t: "object", v: contentObject(bytes, b) }, ["kind", "records"]).v;
  const kind = oneOf(...recordKinds).read(fields.get("kind"), b);
  const values = fields.get("records");
  assert(values?.t === "array" && values.v.length >= 1 && values.v.length <= 256, "evidence archive: page records");
  const records = values.v.map(value => readRecord(kind, value, b));
  itemsInOrder(records);
  return { kind, records };
}

/** Encodes an ordered page containing one through 256 records of a single kind. */
export function encodeRecords<K extends RecordKind>(kind: K, records: readonly EvidenceRecord<K>[], bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => {
    const b = coerceBounds(bounds);
    assert(typeof kind === "string" && Object.hasOwn(codecs, kind), "evidence archive: record kind");
    arrayBound(records, Math.min(256, resolve(b, "array_items")));
    assert(records.length > 0, "evidence archive: nonempty page");
    const values = records.map(record => {
      assertFactFields(record, ["kind", "ref", "values"]);
      assert(record.kind === kind, "evidence archive: homogeneous page");
      const values = codecs[kind].write(record.values, b);
      assert(values.t === "object", "evidence archive: record values");
      const fields = new Map(values.v);
      fields.set("ref", id.write(record.ref, b));
      return { t: "object", v: fields } as const;
    });
    const bytes = wireEncode(wireMap({ ...profileFields, kind: wireText(kind), records: wireArray(values) }), b);
    recordPage(bytes, b);
    return bytes;
  });
}
