/**
 * Projects declared, typed host action inputs into the arguments bound by a BAP request.
 * @module hostProjection
 */
import { base64urlDecode, base64urlEncode } from "./base64url.js";
import { coerceBounds, MAXIMUM_BOUNDS, resolve, type Bounds } from "./bounds.js";
import { typedProject } from "./digest.js";
import { sha256 } from "./ed25519.js";
import { assert, fail, trying, type Result } from "./error.js";
import { jcsEncode } from "./jcs.js";
import { strUtf8, utf8Str, type Tagged } from "./json.js";

/**
 * Closed member type declaration, including fractional timestamp precision.
 * @category Host projection
 */
export type MemberType = "string" | "boolean" | "integer" | "float" | "decimal" | "ciphertext_digest" |
  {
    /** Timestamp with this many fractional second digits. */
    readonly timestamp: number;
  } | {
    /** Closed list of permitted strings. */
    readonly enum: readonly string[];
  } | {
    /** Array whose elements all have this type. */
    readonly array: MemberType;
  } | {
    /** Nested object with its own closed schema. */
    readonly object: Members;
  };

/**
 * Presence and type for one declared action-context member.
 * @category Host projection
 */
export interface Member {
  /** Whether omission and explicit null both project to null. */
  readonly optional: boolean;
  /** Declared scalar or nested type. */
  readonly type: MemberType;
}

/**
 * Closed schema keyed by case-sensitive member names.
 * @category Host projection
 */
export type Members = Readonly<Record<string, Member>>;

/**
 * Versioned declaration for one host operation.
 * @category Host projection
 */
export interface Declaration {
  /** Resource type in the operation identifier. */
  readonly resourceType: string;
  /** Action in the operation identifier. */
  readonly action: string;
  /** Exact host API version. */
  readonly version: string;
  /** Environment and five closed object groups. */
  readonly members: Members;
}

const groups = ["path", "relationships", "attributes", "arguments", "derived"] as const;
const contextMembers = ["environment", ...groups];
const scalarTags = { string: "string", integer: "int", float: "float", boolean: "bool" } as const;
const digestDomain = strUtf8("BAP-HOST-PROJECTION\0CIPHERTEXT\0");

function isRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object") return false;
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === null || prototype === Object.prototype;
}

function exact(value: unknown, fields: readonly string[]): void {
  assert(isRecord(value) && Reflect.ownKeys(value).length === fields.length &&
    fields.every(field => Object.hasOwn(value, field)), "host projection: members");
}

function text(value: unknown, maximum: number): void {
  assert(typeof value === "string" && value.length > 0 && value.length <= maximum, "host projection: text");
  const bytes = strUtf8(value);
  assert(bytes.length <= maximum && utf8Str(bytes) === value, "host projection: text bytes");
}

function match(pattern: RegExp, value: string): boolean {
  return pattern.exec(value)?.[0] === value;
}

function validateType(type: MemberType, bounds: Bounds, depth: number, remaining: number): number {
  assert(depth <= resolve(bounds, "depth") && remaining > 0, "host projection: declaration bounds");
  const left = remaining - 1;
  if (typeof type === "string") {
    assert(Object.hasOwn(scalarTags, type) || type === "decimal" || type === "ciphertext_digest", "host projection: type");
    return left;
  }
  assert(isRecord(type) && Reflect.ownKeys(type).length === 1, "host projection: type members");
  if ("timestamp" in type) {
    assert(Number.isInteger(type.timestamp) && type.timestamp >= 0 && type.timestamp <= 6, "host projection: precision");
    return left;
  }
  if ("enum" in type) {
    assert(Array.isArray(type.enum) && type.enum.length > 0 &&
      type.enum.length <= Math.min(left, resolve(bounds, "array_items")), "host projection: enum count");
    for (const label of type.enum) text(label, resolve(bounds, "string_bytes"));
    assert(new Set(type.enum).size === type.enum.length, "host projection: enum duplicate");
    return left - type.enum.length;
  }
  if ("array" in type) return validateType(type.array, bounds, depth + 1, left);
  assert("object" in type && isRecord(type.object), "host projection: object type");
  const schema: Members = type.object;
  const entries = Object.entries(schema);
  assert(entries.length <= resolve(bounds, "object_members"), "host projection: object members");
  let budget = left;
  for (const [name, member] of entries) {
    text(name, resolve(bounds, "key_bytes"));
    exact(member, ["optional", "type"]);
    assert(typeof member.optional === "boolean", "host projection: optional flag");
    budget = validateType(member.type, bounds, depth + 1, budget);
  }
  return budget;
}

function validate(declaration: Declaration, bounds: Bounds): void {
  exact(declaration, ["resourceType", "action", "version", "members"]);
  for (const id of [declaration.resourceType, declaration.action]) {
    text(id, resolve(bounds, "string_bytes"));
    assert(match(/^[a-z][a-z0-9_-]*$/, id), "host projection: operation identity");
  }
  assert(declaration.resourceType.length + 1 + declaration.action.length <= resolve(bounds, "operation_bytes"),
    "host projection: operation bounds");
  text(declaration.version, resolve(bounds, "string_bytes"));
  exact(declaration.members, contextMembers);
  validateType({ object: declaration.members }, bounds, 0, resolve(bounds, "total_nodes"));
  const environment = declaration.members.environment!;
  assert(!environment.optional && environment.type === "string", "host projection: environment type");
  for (const group of groups) {
    const member = declaration.members[group]!;
    assert(!member.optional && typeof member.type === "object" && "object" in member.type, "host projection: group type");
  }
}

function timestamp(value: string, precision: number): boolean {
  if (value.length !== (precision === 0 ? 20 : 21 + precision)) return false;
  const fields = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,6})?Z$/.exec(value);
  if (fields?.[0] !== value) return false;
  const year = Number(fields[1]), month = Number(fields[2]), day = Number(fields[3]);
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
  return days !== undefined && day >= 1 && day <= days &&
    Number(fields[4]) <= 23 && Number(fields[5]) <= 59 && Number(fields[6]) <= 59;
}

function projectValue(type: MemberType, value: Tagged, bounds: Bounds, budget: { remaining: number }): Tagged {
  assert(--budget.remaining >= 0, "host projection: projected nodes");
  if (typeof type === "object") {
    if ("object" in type) {
      assert(value.t === "object", "host projection: object");
      for (const key of value.v.keys()) assert(Object.hasOwn(type.object, key), "host projection: extra member");
      const members = new Map<string, Tagged>();
      for (const [key, descriptor] of Object.entries(type.object)) {
        const field = value.v.get(key);
        if (descriptor.optional && (field === undefined || field.t === "null")) {
          assert(--budget.remaining >= 0, "host projection: projected nodes");
          members.set(key, { t: "null" });
        } else {
          assert(field !== undefined, "host projection: missing member");
          members.set(key, projectValue(descriptor.type, field, bounds, budget));
        }
      }
      return { t: "object", v: members };
    }
    if ("array" in type) {
      assert(value.t === "array", "host projection: array");
      return { t: "array", v: value.v.map(item => projectValue(type.array, item, bounds, budget)) };
    }
    assert(value.t === "string", "host projection: text member");
    const label = utf8Str(value.v);
    assert("enum" in type ? type.enum.includes(label) : timestamp(label, type.timestamp), "host projection: text member value");
  } else if (type === "decimal") {
    assert(value.t === "string", "host projection: decimal");
    const number = utf8Str(value.v);
    assert(number !== "-0" && match(/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]*[1-9])?$/, number), "host projection: decimal form");
  } else if (type === "ciphertext_digest") {
    assert(value.t === "string" && value.v.length <= resolve(bounds, "encoded_segment_bytes"), "host projection: digest text");
    const bytes = base64urlDecode(value.v, resolve(bounds, "decoded_segment_bytes"));
    assert(bytes.length === 32 && bytes.some(byte => byte !== 0),
      "host projection: digest bytes");
  } else {
    assert(value.t === scalarTags[type], "host projection: scalar tag");
  }
  return value.t === "string" ? { t: "string", v: new Uint8Array(value.v) } : { ...value };
}

/**
 * Checks the complete host operation declaration, including nested types and bounds.
 * @category Host projection
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { hostProjection } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(hostProjection.validateDeclaration({ resourceType: "file", action: "view", version: "1", members: {} }), { ok: false });
 * ```
 */
export function validateDeclaration(declaration: Declaration, bounds: Bounds = MAXIMUM_BOUNDS): Result<void> {
  return trying(() => validate(declaration, coerceBounds(bounds)));
}

/**
 * Projects the declared host members and operation identity into tagged request arguments.
 * @category Host projection
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { hostProjection, jsonDecode, strUtf8 } from "@bounded-authority-protocol/verifier";
 * const group = { optional: false, type: { object: {} } };
 * const declaration = { resourceType: "file", action: "view", version: "1", members: {
 *   environment: { optional: false, type: "string" as const }, path: group, relationships: group,
 *   attributes: group, arguments: group, derived: group,
 * } };
 * const members = jsonDecode(strUtf8('{"environment":"development","path":{},"relationships":{},"attributes":{},"arguments":{},"derived":{}}'));
 * assert.equal(hostProjection.project(declaration, members).ok, true);
 * ```
 */
export function project(declaration: Declaration, input: Tagged, bounds: Bounds = MAXIMUM_BOUNDS): Result<Tagged> {
  return trying(() => {
    const limits = coerceBounds(bounds);
    validate(declaration, limits);
    jcsEncode(input, limits);
    const result = projectValue({ object: declaration.members }, input, limits, { remaining: resolve(limits, "total_nodes") - 3 });
    if (result.t !== "object") fail("host projection: root object");
    const members = new Map(result.v);
    const environment = members.get("environment");
    assert(environment?.t === "string" && environment.v.length > 0, "host projection: environment");
    members.set("resource_type", { t: "string", v: strUtf8(declaration.resourceType) });
    members.set("action", { t: "string", v: strUtf8(declaration.action) });
    members.set("version", { t: "string", v: strUtf8(declaration.version) });
    const projection: Tagged = { t: "object", v: members };
    jcsEncode(typedProject(projection), limits);
    return projection;
  });
}

/**
 * Encodes a host projection using the major-2 tagged value codec.
 * @category Host projection
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { hostProjection, strUtf8 } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(hostProjection.canonicalBytes({ t: "null" }), { ok: true, value: strUtf8('["null"]') });
 * ```
 */
export function canonicalBytes(projected: Tagged, bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => {
    jcsEncode(projected, bounds);
    return jcsEncode(typedProject(projected), bounds);
  });
}

/**
 * Computes the base64url digest of exact nonempty ciphertext bytes for a host context member.
 * @category Host projection
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { hostProjection } from "@bounded-authority-protocol/verifier";
 * const digest = hostProjection.ciphertextDigest(Uint8Array.of(2, 3, 5));
 * assert.ok(digest.ok);
 * assert.equal(digest.value.length, 43);
 * ```
 */
export function ciphertextDigest(ciphertext: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<string> {
  return trying(() => {
    const maximum = resolve(coerceBounds(bounds), "artifact_bytes");
    assert(ciphertext instanceof Uint8Array && ciphertext.length >= 1 && ciphertext.length <= maximum,
      "host projection: ciphertext bytes");
    const digest = sha256(digestDomain, ciphertext);
    assert(digest.some(byte => byte !== 0), "host projection: zero digest");
    return utf8Str(base64urlEncode(digest));
  });
}
