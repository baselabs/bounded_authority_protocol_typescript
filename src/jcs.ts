import { fail } from "./error.js";
import { resolve, coerceBounds, MAXIMUM_BOUNDS, type Bounds, type MaximaKey } from "./bounds.js";
import { strUtf8, utf8Str, type Tagged } from "./json.js";

// Encode the tagged JSON algebra as RFC 8785 canonical UTF-8 bytes under JSON and output
// bounds. Validate Unicode, escape strings exactly, sort object names by unsigned UTF-16 code
// units and preserve array order. ECMAScript number formatting provides the shortest binary64
// round-trip spelling, including negative zero as 0. Numeric tags retain semantic identity even
// when integer and float values serialize identically. See REQ1-JSON-jcs-exact.

/**
 * Encodes a tagged value as RFC 8785 canonical JSON bytes. Throws `InvalidError` on a value over
 * the limits or invalid Unicode.
 * @see https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-v1.md#json
 * @returns RFC 8785 canonical UTF-8 JSON bytes.
 * @throws InvalidError when the documented representation or resource limits are violated.
 * @category Canonical bytes
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import * as api from "@bounded-authority-protocol/verifier";
 * assert.equal(api.utf8Str(api.jcsEncode(api.jsonDecode(api.strUtf8('{"b":2,"a":1}')))), '{"a":1,"b":2}');
 * ```
 */
export function jcsEncode(value: Tagged, bounds: Bounds = MAXIMUM_BOUNDS): Uint8Array {
  // Re-validate caller-supplied bounds (Bounds is structural; a hand-crafted override can widen
  // limits past MAXIMA). Mirrors the reference's Bounds.coerce.
  const b = coerceBounds(bounds);
  const parts: Uint8Array[] = [];
  emit(value, parts, b, 0, 0);
  let total = 0;
  for (const p of parts) total += p.length;
  if (total > resolve(b, "jcs_bytes" as MaximaKey)) fail("jcs: jcs_bytes bound");
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

// Emit one tagged value as RFC 8785 bytes, enforcing every per-node resource bound DURING encode
// (mirrors jcs.ex:27-101 encode_value). Returns the updated node count. Per-node invariants:
//   scalars: level <= depth (NOT <); int/float magnitude; string byte_size <= string_bytes.
//   array/object: level < depth (children at level+1); length <= array_items/object_members;
//     object key byte_size <= key_bytes. total_nodes incremented + checked at every node.
function emit(value: Tagged, parts: Uint8Array[], bounds: Bounds, level: number, nodes: number): number {
  const depth = resolve(bounds, "depth" as MaximaKey);
  if (value === null || typeof value !== "object") fail("jcs: tagged value required");
  switch (value.t) {
    case "null":
      if (level > depth) fail("jcs: depth bound");
      parts.push(STR_NULL);
      return nextNode(nodes, bounds);
    case "bool":
      if (typeof value.v !== "boolean" || level > depth) fail("jcs: boolean");
      parts.push(value.v ? STR_TRUE : STR_FALSE);
      return nextNode(nodes, bounds);
    case "int":
      // The reference guard is `when is_integer(value)` (jcs.ex:38); a non-integer int-tag value
      // (1.5, or bool) must fail closed, not canonicalize. Number.isInteger rejects floats and
      // booleans.
      if (!Number.isInteger(value.v) || level > depth || Math.abs(value.v) > resolve(bounds, "integer_magnitude" as MaximaKey)) fail("jcs: integer bound");
      parts.push(strUtf8(formatInt(value.v)));
      return nextNode(nodes, bounds);
    case "float":
      if (!Number.isFinite(value.v) || level > depth || Math.abs(value.v) > resolve(bounds, "float_magnitude" as MaximaKey)) fail("jcs: float bound");
      parts.push(strUtf8(formatFloat(value.v)));
      return nextNode(nodes, bounds);
    case "string":
      // The decoder already validated UTF-8 + string_bytes; re-check here so a
      // programmatically-built over-bound value (not from the decoder) is rejected at encode,
      // matching jcs.ex:57-59. the reference guard is `String.valid?(value)` (jcs.ex:58) which
      // rejects invalid UTF-8. A programmatically-built JString with invalid bytes would otherwise
      // reach escapeString → the fatal TextDecoder and throw TypeError past the closed-Result
      // contract. Validate UTF-8 here and fail closed (Err) instead.
      if (!(value.v instanceof Uint8Array) || level > depth || value.v.length > resolve(bounds, "string_bytes" as MaximaKey) || !isValidUtf8(value.v)) fail("jcs: string bound");
      parts.push(escapeString(value.v, bounds));
      return nextNode(nodes, bounds);
    case "array": {
      if (!Array.isArray(value.v) || level >= depth || value.v.length > resolve(bounds, "array_items" as MaximaKey)) fail("jcs: array bound");
      let n = nextNode(nodes, bounds);
      parts.push(LBRACKET);
      for (let i = 0; i < value.v.length; i++) {
        if (i > 0) parts.push(COMMA);
        n = emit(value.v[i]!, parts, bounds, level + 1, n);
      }
      parts.push(RBRACKET);
      return n;
    }
    case "object": {
      if (!(value.v instanceof Map) || level >= depth || value.v.size > resolve(bounds, "object_members" as MaximaKey)) fail("jcs: object bound");
      const keyBytes = resolve(bounds, "key_bytes" as MaximaKey);
      let n = nextNode(nodes, bounds);
      // RFC 8785 §3.2.3: object names sorted by unsigned UTF-16 code unit sequence.
      const names = [...value.v.keys()];
      for (const name of names) {
        if (typeof name !== "string") fail("jcs: object member name");
        const bytes = strUtf8(name);
        if (bytes.length > keyBytes || utf8Str(bytes) !== name) fail("jcs: object member name");
      }
      names.sort(utf16Sort);
      parts.push(LBRACE);
      for (let i = 0; i < names.length; i++) {
        if (i > 0) parts.push(COMMA);
        const name = names[i]!;
        parts.push(escapeString(strUtf8(name), bounds));
        parts.push(COLON);
        n = emit(value.v.get(name)!, parts, bounds, level + 1, n);
      }
      parts.push(RBRACE);
      return n;
    }
    default: fail("jcs: unknown tag");
  }
}

function nextNode(nodes: number, bounds: Bounds): number {
  const next = nodes + 1;
  if (next > resolve(bounds, "total_nodes" as MaximaKey)) fail("jcs: total_nodes bound");
  return next;
}

const STR_NULL = strUtf8("null");
const STR_TRUE = strUtf8("true");
const STR_FALSE = strUtf8("false");
const LBRACE = strUtf8("{");
const RBRACE = strUtf8("}");
const LBRACKET = strUtf8("[");
const RBRACKET = strUtf8("]");
const COMMA = strUtf8(",");
const COLON = strUtf8(":");

function formatInt(n: number): string {
  return String(n);
}

// RFC 8785 §3.2.2: shortest representation. JS Number stringification produces the shortest
// round-tripping decimal; JSON.stringify emits it without exponent where V8 would. Both match the
// ECMAScript binary64 text the Elixir JCS produces (which also implements §3.2.2).
function formatFloat(n: number): string {
  if (!Number.isFinite(n)) fail("jcs: non-finite float");
  return JSON.stringify(n);
}

// RFC 8785 §3.2.2.1 string escaping: mandatory-escape chars (< 0x20, 0x22 ", 0x5c \, 0x7f DEL) +
// UTF-8 for the rest. The escapeString function below applies this inline.

// The short escapes per RFC 8785 §3.2.2.1 (b, f, n, r, t + the two structural " \).
const SHORT_ESCAPES: Record<number, string> = {
  0x08: "\\b",
  0x09: "\\t",
  0x0a: "\\n",
  0x0c: "\\f",
  0x0d: "\\r",
  0x22: "\\\"",
  0x5c: "\\\\",
};

// UTF-8 validity check that does NOT throw: the reference's String.valid? (jcs.ex:58) rejects
// invalid UTF-8 at encode. The fatal TextDecoder in escapeString throws TypeError on invalid bytes,
// escaping the closed-Result contract; this gate lets jcsEncode fail closed instead. Walks the byte
// stream validating leading/multi-byte sequences (RFC 3629).
function isValidUtf8(bytes: Uint8Array): boolean {
  let i = 0;
  while (i < bytes.length) {
    const b0 = bytes[i]!;
    if (b0 < 0x80) { i++; continue; }
    let need: number;
    let min: number;
    if ((b0 & 0xe0) === 0xc0) { need = 1; min = 0x80; }
    else if ((b0 & 0xf0) === 0xe0) { need = 2; min = 0x800; }
    else if ((b0 & 0xf8) === 0xf0) { need = 3; min = 0x10000; }
    else return false; // invalid leading byte (continuation, or 0xf8+)
    if (i + need >= bytes.length) return false; // truncated
    // The lead byte carries 5, 4 or 3 payload bits for need = 1, 2 or 3 (masks 0x1f, 0x0f, 0x07).
    let cp = b0 & (0x7f >> (need + 1));
    for (let j = 1; j <= need; j++) {
      const bj = bytes[i + j]!;
      if ((bj & 0xc0) !== 0x80) return false; // not a continuation byte
      cp = (cp << 6) | (bj & 0x3f);
    }
    if (cp < min) return false; // over-long encoding
    if (cp >= 0xd800 && cp <= 0xdfff) return false; // lone surrogate
    if (cp > 0x10ffff) return false; // out of range
    i += 1 + need;
  }
  return true;
}

function escapeString(bytes: Uint8Array, bounds: Bounds): Uint8Array {
  const out: number[] = [0x22 /* " */];
  // Decode UTF-8 to code points so \uXXXX escaping (for < 0x20 and lone surrogates) is correct.
  const s = utf8Str(bytes); // keeps a leading U+FEFF; the bytes were validated above
  for (let i = 0; i < s.length; i++) {
    const cp = s.codePointAt(i)!;
    if (cp > 0xffff) {
      // Emit astral code points as four-byte UTF-8 sequences. RFC 8785 preserves these
      // characters without Unicode escape sequences.
      appendUtf8Bytes(cp, out);
      i++; // surrogate pair consumed 2 code units
    } else if (cp < 0x20) {
      const short = SHORT_ESCAPES[cp];
      if (short !== undefined) {
        for (let j = 0; j < short.length; j++) out.push(short.charCodeAt(j));
      } else {
        appendU(cp, out);
      }
    } else if (cp === 0x22 || cp === 0x5c) {
      const short = SHORT_ESCAPES[cp]!;
      for (let j = 0; j < short.length; j++) out.push(short.charCodeAt(j));
    } else if (cp === 0x7f) {
      // Emit DEL (0x7f) unchanged. RFC 8785 requires escaping U+0000 through U+001F, quotation
      // marks and backslashes; DEL is outside that set. This preserves exact signing and
      // request-digest bytes.
      out.push(0x7f);
    } else {
      appendUtf8Bytes(cp, out);
    }
  }
  out.push(0x22 /* " */);
  const result = new Uint8Array(out);
  // string_bytes bound applies to the decoded value; the escaped form can be longer. We check the
  // raw bytes against string_bytes at decode time, so no re-check here.
  void bounds;
  return result;
}

function appendU(cp: number, out: number[]): void {
  const hex = "\\u" + cp.toString(16).padStart(4, "0");
  for (let i = 0; i < hex.length; i++) out.push(hex.charCodeAt(i));
}

function appendUtf8Bytes(cp: number, out: number[]): void {
  if (cp < 0x80) out.push(cp);
  else if (cp < 0x800) {
    out.push(0xc0 | (cp >> 6));
    out.push(0x80 | (cp & 0x3f));
  } else if (cp < 0x10000) {
    out.push(0xe0 | (cp >> 12));
    out.push(0x80 | ((cp >> 6) & 0x3f));
    out.push(0x80 | (cp & 0x3f));
  } else {
    // Emit astral code points as four-byte UTF-8 sequences. RFC 8785 preserves these characters
    // without Unicode escape sequences.
    out.push(0xf0 | (cp >> 18));
    out.push(0x80 | ((cp >> 12) & 0x3f));
    out.push(0x80 | ((cp >> 6) & 0x3f));
    out.push(0x80 | (cp & 0x3f));
  }
}

// Unsigned UTF-16 code-unit comparison (RFC 8785 §3.2.3). Compare by char code of each UTF-16 unit.
function utf16Sort(a: string, b: string): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const ca = a.charCodeAt(i);
    const cb = b.charCodeAt(i);
    if (ca !== cb) return ca - cb;
  }
  return a.length - b.length;
}
