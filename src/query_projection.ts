/**
 * Projects an already coerced client query into typed arguments and canonical detached artifact bytes.
 * @module queryProjection
 */
import { coerceBounds, MAXIMUM_BOUNDS, resolve, type Bounds } from "./bounds.js";
import { equal, exact, object, string } from "./content_assertion_stages.js";
import { canonicalRequestBytes, typedProject } from "./digest.js";
import { assert, fail, trying, type Result } from "./error.js";
import { jcsEncode } from "./jcs.js";
import { jsonDecode, strUtf8, utf8Str, type Tagged } from "./json.js";

const FIELDS = ["resource", "field", "arguments", "filter", "selections", "sort", "page"];
const COMPARISONS = new Set(["eq", "ne", "lt", "lte", "gt", "gte"]);

/**
 * Complete projected query in the tagged JSON argument algebra.
 * @category Query projection
 */
export interface ObjectValue {
  /** Tagged JSON object. */
  readonly t: "object";
  /** Decoded member names mapped to tagged values. */
  readonly v: ReadonlyMap<string, Tagged>;
}

/**
 * Coerced schema value. The descriptor carries the explicit number tag.
 * @category Query projection
 */
export type SourceValue = readonly ["null"] | readonly ["boolean", boolean] | readonly ["integer" | "float", number] |
  readonly ["string" | "enum", string] | readonly ["list", readonly SourceValue[]] | readonly ["object", SourceMembers];

/**
 * Source members with each name present at most once.
 * @category Query projection
 */
export type SourceMembers = readonly (readonly [string, SourceValue])[];

/**
 * Nonempty path through resolved field names.
 * @category Query projection
 */
export type FieldPath = readonly string[];

/**
 * Closed normalized filter whose literals already have schema types.
 * @category Query projection
 */
export type Filter = readonly ["true" | "false"] | readonly ["and" | "or", readonly Filter[]] | readonly ["not", Filter] |
  readonly ["is_null", FieldPath] | readonly ["eq" | "ne" | "lt" | "lte" | "gt" | "gte", FieldPath, SourceValue] |
  readonly ["in", FieldPath, readonly SourceValue[]];

/**
 * Client query after engine coercion and defaults, before server policy.
 * @category Query projection
 */
export interface NormalizedQuery {
  /** Exact opaque resource name. */
  readonly resource: string;
  /** Exact resolved root schema field. */
  readonly field: string;
  /** Coerced arguments, preserving omission and explicit null. */
  readonly arguments: SourceMembers;
  /** Resolved filter constructed with the closed operator set. */
  readonly filter: Filter;
  /** Resolved paths selected by the query. */
  readonly selections: readonly FieldPath[];
  /** Sort paths and directions in precedence order. */
  readonly sort: readonly (readonly [FieldPath, "asc" | "desc"])[];
  /** Present limit and offset after engine defaults. */
  readonly page: {
    /** Largest number of rows the query may return. */
    readonly limit?: number;
    /** Number of leading rows the query skips. */
    readonly offset?: number;
  };
}

function text(value: unknown, maximum: number, nonempty = false): Uint8Array {
  assert(typeof value === "string" && value.length <= maximum, "query projection: text");
  const bytes = strUtf8(value);
  assert(bytes.length <= maximum && (!nonempty || bytes.length > 0) && utf8Str(bytes) === value, "query projection: text bytes");
  return bytes;
}

function sourceArray(value: unknown, maximum: number): readonly unknown[] {
  assert(Array.isArray(value) && value.length <= maximum, "query projection: source array");
  return value;
}

function arity(values: readonly unknown[], length: number): void {
  assert(values.length === length, "query projection: arity");
}

const array = (v: Tagged[]): Tagged => ({ t: "array", v });
const members = (entries: readonly (readonly [string, Tagged])[]): ObjectValue => ({ t: "object", v: new Map(entries) });

class Projection {
  private nodes: number;
  private readonly depth: number;
  private readonly items: number;
  private readonly memberCount: number;
  private readonly keyBytes: number;
  private readonly stringBytes: number;
  private readonly pathSegments: number;
  private readonly integerMagnitude: number;
  private readonly floatMagnitude: number;

  constructor(bounds: Bounds) {
    this.nodes = resolve(bounds, "total_nodes");
    this.depth = resolve(bounds, "depth");
    this.items = resolve(bounds, "array_items");
    this.memberCount = resolve(bounds, "object_members");
    this.keyBytes = resolve(bounds, "key_bytes");
    this.stringBytes = resolve(bounds, "string_bytes");
    this.pathSegments = resolve(bounds, "path_segments");
    this.integerMagnitude = resolve(bounds, "integer_magnitude");
    this.floatMagnitude = resolve(bounds, "float_magnitude");
  }

  private enter(depth: number, container = false): void {
    assert(--this.nodes >= 0 && (container ? depth < this.depth : depth <= this.depth), "query projection: source traversal bound");
  }

  private string(value: unknown, depth: number, nonempty = false): Tagged {
    this.enter(depth);
    return { t: "string", v: text(value, this.stringBytes, nonempty) };
  }

  private path(value: unknown, depth: number): Tagged {
    this.enter(depth, true);
    const parts = sourceArray(value, Math.min(this.pathSegments, this.items));
    assert(parts.length > 0, "query projection: empty path");
    return array(Array.from(parts, child => this.string(child, depth + 1, true)));
  }

  private object(value: unknown, depth: number): ObjectValue {
    this.enter(depth, true);
    const entries = new Map<string, Tagged>();
    for (const field of sourceArray(value, this.memberCount)) {
      const pair = sourceArray(field, 2);
      arity(pair, 2);
      const name = utf8Str(text(pair[0], this.keyBytes));
      assert(!entries.has(name), "query projection: duplicate source member");
      entries.set(name, this.value(pair[1], depth + 1));
    }
    return { t: "object", v: entries };
  }

  private value(input: unknown, depth: number): Tagged {
    const parts = sourceArray(input, 2);
    const [kind, value] = parts;
    arity(parts, kind === "null" ? 1 : 2);
    switch (kind) {
      case "null": this.enter(depth); return { t: "null" };
      case "boolean":
        this.enter(depth);
        assert(typeof value === "boolean", "query projection: Boolean source");
        return { t: "bool", v: value };
      case "integer":
        this.enter(depth);
        assert(typeof value === "number" && Number.isSafeInteger(value) && Math.abs(value) <= this.integerMagnitude,
          "query projection: integer source");
        return { t: "int", v: value };
      case "float":
        this.enter(depth);
        assert(typeof value === "number" && Number.isFinite(value) && Math.abs(value) <= this.floatMagnitude, "query projection: float source");
        return { t: "float", v: value };
      case "string": case "enum": return this.string(value, depth, kind === "enum");
      case "list":
        this.enter(depth, true);
        return array(Array.from(sourceArray(value, this.items), child => this.value(child, depth + 1)));
      case "object": return this.object(value, depth);
      default: return fail("query projection: source descriptor");
    }
  }

  private filter(value: unknown, depth: number): Tagged {
    this.enter(depth, true);
    const parts = sourceArray(value, Math.min(this.items, 3));
    const [operator, argument, operand] = parts;
    assert(typeof operator === "string" && operator.length <= 7, "query projection: filter operator");
    const tag = this.string(operator, depth + 1);
    if (operator === "true" || operator === "false") {
      arity(parts, 1);
      return array([tag]);
    }
    if (operator === "not" || operator === "is_null") {
      arity(parts, 2);
      return array([tag, operator === "not" ? this.filter(argument, depth + 1) : this.path(argument, depth + 1)]);
    }
    if (operator === "and" || operator === "or") {
      arity(parts, 2);
      this.enter(depth + 1, true);
      return array([tag, array(Array.from(sourceArray(argument, this.items), child => this.filter(child, depth + 2)))]);
    }
    arity(parts, 3);
    const path = this.path(argument, depth + 1);
    if (operator === "in") {
      this.enter(depth + 1, true);
      return array([tag, path, array(Array.from(sourceArray(operand, this.items), child => this.value(child, depth + 2)))]);
    }
    assert(COMPARISONS.has(operator), "query projection: unknown filter operator");
    return array([tag, path, this.value(operand, depth + 1)]);
  }

  private selections(value: unknown, depth: number): Tagged {
    this.enter(depth, true);
    return array(Array.from(sourceArray(value, this.items), path => this.path(path, depth + 1)));
  }

  private sort(value: unknown, depth: number): Tagged {
    this.enter(depth, true);
    return array(Array.from(sourceArray(value, this.items), item => {
      const pair = sourceArray(item, Math.min(2, this.items));
      arity(pair, 2);
      this.enter(depth + 1, true);
      return array([this.path(pair[0], depth + 2), this.string(pair[1], depth + 2)]);
    }));
  }

  private page(value: unknown, depth: number): Tagged {
    object(value);
    assert(Object.getPrototypeOf(value) === null || Object.getPrototypeOf(value) === Object.prototype, "query projection: page object");
    this.enter(depth, true);
    const keys = Reflect.ownKeys(value);
    assert(keys.length <= this.memberCount, "query projection: page members");
    const result = new Map<string, Tagged>();
    for (const key of keys) {
      assert(key === "limit" || key === "offset", "query projection: page member");
      text(key, this.keyBytes);
      const item = value[key];
      this.enter(depth + 1);
      assert(typeof item === "number" && Number.isSafeInteger(item) && item >= 0 && item <= this.integerMagnitude, "query projection: page integer");
      result.set(key, { t: "int", v: item });
    }
    return { t: "object", v: result };
  }

  build(query: NormalizedQuery): ObjectValue {
    object(query);
    assert(Reflect.ownKeys(query).length === FIELDS.length && FIELDS.every(key => Object.hasOwn(query, key)) &&
      FIELDS.length <= this.memberCount, "query projection: source members");
    for (const key of FIELDS) text(key, this.keyBytes);
    this.enter(0, true);
    return members([
      ["resource", this.string(query.resource, 1, true)], ["field", this.string(query.field, 1, true)],
      ["arguments", this.object(query.arguments, 1)], ["filter", this.filter(query.filter, 1)],
      ["selections", this.selections(query.selections, 1)], ["sort", this.sort(query.sort, 1)], ["page", this.page(query.page, 1)],
    ]);
  }
}

function compare(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return a.length - b.length;
}

const typedBytes = (value: Tagged, bounds: Bounds) => jcsEncode(typedProject(value), bounds);

function ordered(items: readonly Tagged[], bounds: Bounds, unique: boolean, strict: boolean): Tagged[] {
  const keyed = items.map(value => ({ value, bytes: typedBytes(value, bounds) }));
  if (!strict) keyed.sort((a, b) => compare(a.bytes, b.bytes));
  const result: Tagged[] = [];
  let previous: Uint8Array | undefined;
  for (const { value, bytes } of keyed) {
    const order = previous === undefined ? -1 : compare(previous, bytes);
    assert(!strict || (order <= 0 && (!unique || order < 0)), "query projection: canonical collection order");
    if (!unique || order !== 0) result.push(value);
    previous = bytes;
  }
  return result;
}

function arrayItems(value: Tagged | undefined): Tagged[] {
  assert(value?.t === "array", "query projection: array value");
  return value.v;
}

function validatePath(value: Tagged | undefined, bounds: Bounds): Tagged {
  const path = arrayItems(value);
  assert(path.length > 0 && path.length <= resolve(bounds, "path_segments"), "query projection: path length");
  for (const part of path) assert(part.t === "string" && part.v.length > 0, "query projection: path segment");
  return value!;
}

function normalizeFilter(value: Tagged, bounds: Bounds, strict: boolean): Tagged {
  const parts = arrayItems(value);
  const [tag, argument, operand] = parts;
  const op = string(tag);
  if (op === "true" || op === "false") {
    arity(parts, 1);
    return value;
  }
  if (op === "not") {
    arity(parts, 2);
    return array([tag!, normalizeFilter(argument!, bounds, strict)]);
  }
  if (op === "and" || op === "or") {
    arity(parts, 2);
    const children = arrayItems(argument);
    assert(children.length > 0, "query projection: Boolean children");
    const normalized = children.map(child => normalizeFilter(child, bounds, strict));
    return array([tag!, array(ordered(normalized, bounds, false, strict))]);
  }
  if (op === "is_null") {
    arity(parts, 2);
    validatePath(argument, bounds);
    return value;
  }
  arity(parts, 3);
  validatePath(argument, bounds);
  if (op === "in") {
    const values = arrayItems(operand);
    assert(values.length > 0 && values.every(item => item.t !== "null"), "query projection: membership values");
    return array([tag!, argument!, array(ordered(values, bounds, true, strict))]);
  }
  assert(COMPARISONS.has(op) && ((op !== "eq" && op !== "ne") || operand?.t !== "null"), "query projection: comparison");
  return value;
}

function normalize(value: Tagged, bounds: Bounds, strict: boolean): ObjectValue {
  // Bound the raw tree before computing any typed ordering keys or traversing a caller-supplied tree.
  jcsEncode(value, bounds);
  const source = exact(value, FIELDS).v;
  for (const name of ["resource", "field"]) assert(string(source.get(name)).length > 0, "query projection: root identity");
  assert(source.get("arguments")?.t === "object", "query projection: arguments");
  const page = source.get("page");
  assert(page?.t === "object", "query projection: page");
  for (const [key, number] of page.v) {
    assert((key === "limit" || key === "offset") && number.t === "int" && number.v >= 0, "query projection: page value");
  }
  const filters = normalizeFilter(source.get("filter")!, bounds, strict);
  const selections = arrayItems(source.get("selections"));
  for (const path of selections) validatePath(path, bounds);
  const selected = ordered(selections, bounds, true, strict);
  const paths = new Set<string>();
  for (const pair of arrayItems(source.get("sort"))) {
    const order = arrayItems(pair);
    arity(order, 2);
    const path = validatePath(order[0], bounds), direction = string(order[1]);
    const key = utf8Str(typedBytes(path, bounds));
    assert((direction === "asc" || direction === "desc") && !paths.has(key), "query projection: sort");
    paths.add(key);
  }
  const result = new Map(source);
  result.set("filter", filters);
  result.set("selections", array(selected));
  return { t: "object", v: result };
}

function invert(value: Tagged, bounds: Bounds): Tagged {
  const parts = arrayItems(value);
  const kind = string(parts[0]);
  if (kind === "null") {
    arity(parts, 1);
    return { t: "null" };
  }
  arity(parts, 2);
  const payload = parts[1]!;
  if (kind === "boolean" && payload.t === "bool" || kind === "integer" && payload.t === "int" || kind === "string" && payload.t === "string") return payload;
  if (kind === "float" && (payload.t === "float" || payload.t === "int")) {
    assert(Math.abs(payload.v) <= resolve(bounds, "float_magnitude"), "query projection: float magnitude");
    return { t: "float", v: payload.v };
  }
  if (kind === "array" && payload.t === "array") return array(payload.v.map(item => invert(item, bounds)));
  if (kind === "object" && payload.t === "object") return members([...payload.v].map(([key, field]) => [key, invert(field, bounds)]));
  return fail("query projection: typed token");
}

function render(query: ObjectValue, bounds: Bounds): Uint8Array {
  canonicalRequestBytes("q", query, bounds);
  const encoded = typedBytes(query, bounds);
  assert(encoded.length <= Math.min(resolve(bounds, "json_bytes"), resolve(bounds, "artifact_bytes")), "query projection: artifact size");
  return encoded;
}

/**
 * Projects the host's schema-resolved query and checks necessary major-2 request capacity.
 * @category Query projection
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { queryProjection } from "@bounded-authority-protocol/verifier";
 * const query = queryProjection.project({ resource: "records", field: "read", arguments: [["ratio", ["float", 3]]],
 *   filter: ["true"], selections: [["name"]], sort: [], page: {} });
 * assert.ok(query.ok);
 * ```
 */
export function project(query: NormalizedQuery, bounds: Bounds = MAXIMUM_BOUNDS): Result<ObjectValue> {
  return trying(() => {
    const b = coerceBounds(bounds);
    const output = normalize(new Projection(b).build(query), b, false);
    canonicalRequestBytes("q", output, b);
    return output;
  });
}

/**
 * Encodes a normalized tagged query as canonical typed artifact bytes.
 * @category Query projection
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { queryProjection } from "@bounded-authority-protocol/verifier";
 * const args = queryProjection.project({ resource: "record", field: "read", arguments: [], filter: ["true"], selections: [], sort: [], page: {} });
 * assert.ok(args.ok);
 * assert.ok(queryProjection.artifact(args.value).ok);
 * ```
 */
export function artifact(value: Tagged, bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => {
    const b = coerceBounds(bounds);
    const encoded = render(normalize(value, b, true), b);
    // jsonDecode applies the fixed number maxima. JCS writes the float 3.0 as the integer 3, so apply the
    // caller's own limits to the bytes that decode will read back.
    jcsEncode(jsonDecode(encoded, b), b);
    return encoded;
  });
}

/**
 * Decodes exact canonical typed artifact bytes without changing the declared argument tags.
 * @category Query projection
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { queryProjection, strUtf8 } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(queryProjection.decode(strUtf8("{}")), { ok: false });
 * ```
 */
export function decode(bytes: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<ObjectValue> {
  return trying(() => {
    const b = coerceBounds(bounds);
    assert(bytes instanceof Uint8Array && bytes.length <= resolve(b, "artifact_bytes"), "query projection: artifact bytes");
    const decoded = jsonDecode(bytes, b);
    assert(equal(jcsEncode(decoded, b), bytes), "query projection: canonical artifact bytes");
    const output = normalize(invert(decoded, b), b, true);
    assert(equal(render(output, b), bytes), "query projection: inverse artifact bytes");
    return output;
  });
}
