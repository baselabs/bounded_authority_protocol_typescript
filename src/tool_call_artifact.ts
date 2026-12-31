/**
 * Prepares exact detached artifact bytes and projected parameters from one MCP tool call.
 * @module toolCallArtifact
 */
import { coerceBounds, MAXIMUM_BOUNDS, resolve, type Bounds } from "./bounds.js";
import { scanCompact } from "./compact.js";
import { exact, object, string } from "./content_assertion_stages.js";
import { artifactDigest } from "./detached_artifact_digest.js";
import { canonicalRequestBytes } from "./digest.js";
import { assert, trying, type Result } from "./error.js";
import { jcsEncode } from "./jcs.js";
import { jsonDecode, strUtf8, utf8Str, type Tagged } from "./json.js";
import { redacted } from "./redact.js";
import { metadataPrefix, validParameters } from "./tool_call_schema.js";

const FORMAT = "io.bounded-authority/mcp-tool-call";
const REVISION = "2026-07-28";
const CARRIER = "io.bounded-authority/capability-authorization";
const PROTOCOL = "io.modelcontextprotocol/protocolVersion";
const CAPABILITIES = "io.modelcontextprotocol/clientCapabilities";
const FIXED = new Set([CARRIER, PROTOCOL, CAPABILITIES, "io.modelcontextprotocol/clientInfo", "progressToken", "io.modelcontextprotocol/logLevel"]);
const OVERRIDES = new Set(["name", "arguments", "projection", "format", "artifact_format", "authority", "skip-check"]);
const PARAMS = new Set(["_meta", "name", "arguments", "inputResponses", "requestState"]);
const CONTEXT = ["artifactFormat", "operation", "requiredCapabilities", "transitMetadataKeys"];

/**
 * Host-selected projection format, operation, and accepted metadata for a tool call.
 * @category Tool-call artifacts
 */
export interface ToolCallContext {
  /** Exact artifact format, `io.bounded-authority/mcp-tool-call`. */
  readonly artifactFormat: string;
  /** Configured name of the operation the frame invokes. */
  readonly operation: string;
  /** Object paths that must exist in the caller's per-request capabilities. */
  readonly requiredCapabilities: readonly (readonly string[])[];
  /** Exact additional metadata keys to admit and remove from the prepared call. */
  readonly transitMetadataKeys: readonly string[];
}

/**
 * Raw credentials carried by a tool call.
 * @category Tool-call artifacts
 */
export interface ToolCallCredentials {
  /** Exact received grant compact bytes. */
  readonly grant: Uint8Array;
  /** Exact received holder proof compact bytes. */
  readonly proof: Uint8Array;
}

/**
 * Canonical parameters and raw credentials prepared for detached artifact verification.
 * @category Tool-call artifacts
 */
export interface PreparedToolCall {
  /** Exact canonical JSON parameters with top-level metadata removed. */
  readonly artifact: Uint8Array;
  /** Raw 32-byte detached artifact digest. */
  readonly artifactDigest: Uint8Array;
  /** Exact format selected by the host. */
  readonly artifactFormat: string;
  /** Operation selected by the host and matched by the frame. */
  readonly operation: string;
  /** Tagged arguments read back from the canonical parameters. */
  readonly castArguments: Extract<Tagged, { t: "object" }>;
  /** Raw compact grant and proof for subsequent verification. */
  readonly credentials: ToolCallCredentials;
  /** Complete tagged parameters read back from canonical bytes. */
  readonly dispatchParameters: Extract<Tagged, { t: "object" }>;
  /** Preparation makes no verification claim. */
  readonly verification: "not_evaluated";
}

function iJsonText(value: string): void {
  for (const character of value) {
    const cp = character.codePointAt(0)!;
    assert(!(cp >= 0xfdd0 && cp <= 0xfdef) && (cp & 0xffff) < 0xfffe, "tool call: Unicode noncharacter");
  }
}

function scanIJson(value: Tagged): void {
  if (value.t === "string") iJsonText(utf8Str(value.v));
  if (value.t === "array") for (const child of value.v) scanIJson(child);
  if (value.t === "object") {
    for (const [key, child] of value.v) {
      iJsonText(key);
      scanIJson(child);
    }
  }
}

function contextKey(key: unknown, b: Bounds): asserts key is string {
  const limit = resolve(b, "key_bytes");
  assert(typeof key === "string" && key.length <= limit, "tool call: context key");
  const data = strUtf8(key);
  assert(data.length <= limit && utf8Str(data) === key, "tool call: context key bytes");
  iJsonText(key);
}

function validateContext(context: ToolCallContext, b: Bounds): Set<string> {
  object(context);
  assert(Reflect.ownKeys(context).length === CONTEXT.length && CONTEXT.every(key => Object.hasOwn(context, key)), "tool call: context shape");
  const operationLimit = resolve(b, "operation_bytes");
  assert(context.artifactFormat === FORMAT && FORMAT.length <= operationLimit, "tool call: artifact format");
  assert(typeof context.operation === "string" && context.operation.length > 0 && context.operation.length <= operationLimit &&
    !/[^\x20-\x7e]/.test(context.operation), "tool call: configured operation");
  const items = resolve(b, "array_items");
  assert(Array.isArray(context.requiredCapabilities) && context.requiredCapabilities.length <= items, "tool call: capability paths");
  for (const path of context.requiredCapabilities) {
    assert(Array.isArray(path) && path.length > 0 && path.length <= resolve(b, "path_segments"), "tool call: capability path");
    for (const part of path) contextKey(part, b);
  }
  assert(Array.isArray(context.transitMetadataKeys) && context.transitMetadataKeys.length <= Math.min(items, 16), "tool call: transit keys");
  const transit = new Set<string>();
  for (const key of context.transitMetadataKeys) {
    contextKey(key, b);
    const labels = metadataPrefix(key)?.map(label => label.toLowerCase());
    assert(labels !== undefined && !FIXED.has(key) && !OVERRIDES.has(key) && labels.join(".") !== "io.bounded-authority" &&
      labels[1] !== "mcp" && labels[1] !== "modelcontextprotocol", "tool call: reserved or invalid transit key");
    transit.add(key);
  }
  return transit;
}

function members(value: Tagged | undefined): Extract<Tagged, { t: "object" }> {
  assert(value?.t === "object", "tool call: object required");
  return value;
}

function inspectFrame(raw: Uint8Array, b: Bounds): Extract<Tagged, { t: "object" }> {
  const frame = jsonDecode(raw, b);
  scanIJson(frame);
  const fields = exact(frame, ["jsonrpc", "id", "method", "params"]).v;
  const id = fields.get("id");
  assert((id?.t === "string" || id?.t === "int") && string(fields.get("jsonrpc")) === "2.0" &&
    string(fields.get("method")) === "tools/call", "tool call: JSON-RPC request");
  const params = members(fields.get("params"));
  assert([...params.v.keys()].every(key => PARAMS.has(key)) && validParameters(params), "tool call: request parameters");
  return params;
}

function readCarriage(params: Extract<Tagged, { t: "object" }>, context: ToolCallContext, transit: ReadonlySet<string>, b: Bounds): ToolCallCredentials {
  assert(string(params.v.get("name")) === context.operation, "tool call: operation binding");
  const metadata = members(params.v.get("_meta")).v;
  assert([...metadata.keys()].every(key => FIXED.has(key) || transit.has(key)) &&
    string(metadata.get(PROTOCOL)) === REVISION, "tool call: metadata revision and members");
  const capabilities = members(metadata.get(CAPABILITIES));
  for (const path of context.requiredCapabilities) {
    let node: Tagged | undefined = capabilities;
    for (const key of path) {
      node = members(node).v.get(key);
      assert(node !== undefined, "tool call: required capability");
    }
  }
  const carrier = exact(members(metadata.get(CARRIER)), ["grant", "proof"]).v;
  const grant = carrier.get("grant"), proof = carrier.get("proof");
  assert(grant?.t === "string" && proof?.t === "string", "tool call: carried credentials");
  scanCompact(grant.v, b);
  scanCompact(proof.v, b);
  return redacted({ grant: grant.v, proof: proof.v }, "V1.Credentials");
}

/**
 * Validates a raw MCP tool call and prepares the exact bytes for detached artifact verification.
 * @category Tool-call artifacts
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { strUtf8, toolCallArtifact } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(toolCallArtifact.prepare(strUtf8('{}'), { artifactFormat: "io.bounded-authority/mcp-tool-call",
 *   operation: "file.read", requiredCapabilities: [], transitMetadataKeys: [] }), { ok: false });
 * ```
 */
export function prepare(raw: Uint8Array, context: ToolCallContext, bounds: Bounds = MAXIMUM_BOUNDS): Result<PreparedToolCall> {
  return trying(() => {
    assert(raw instanceof Uint8Array, "tool call: frame bytes");
    const b = coerceBounds(bounds);
    const transit = validateContext(context, b);
    const params = inspectFrame(raw, b);
    const credentials = readCarriage(params, context, transit, b);
    const unsigned = new Map(params.v);
    unsigned.delete("_meta");
    const artifact = jcsEncode({ t: "object", v: unsigned }, b);
    const dispatchParameters = members(jsonDecode(artifact, b));
    const args = dispatchParameters.v.get("arguments");
    const castArguments = args === undefined ? { t: "object" as const, v: new Map<string, Tagged>() } : members(args);
    canonicalRequestBytes(context.operation, castArguments, b);
    const digest = artifactDigest(artifact, b);
    assert(digest.ok, "tool call: artifact digest");
    return redacted({ artifact, artifactDigest: digest.value, artifactFormat: context.artifactFormat, operation: context.operation,
      castArguments, credentials, dispatchParameters, verification: "not_evaluated" as const },
    "ApplicationProfile.DetachedArtifact.ToolCall.PreparedToolCall");
  });
}
