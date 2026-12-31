import { base64urlEncode } from "./base64url.js";
import { coerceBounds, MAXIMUM_BOUNDS, resolve, type Bounds } from "./bounds.js";
import { equal } from "./content_assertion_stages.js";
import { artifactHash, shape } from "./detached_artifact_fields.js";
import { framed } from "./digest_frames.js";
import { sha256 } from "./ed25519.js";
import { assert, trying, type Result } from "./error.js";
import { jcsEncode } from "./jcs.js";
import { jsonDecode, strUtf8, utf8Str, type Tagged } from "./json.js";
import { uriNormalize } from "./uri.js";

const domain = strUtf8("BAP-SESSION-BOUNDS\0BOUNDS\0");
const policyKeys = ["file_system_roots", "command_patterns", "network_destinations"];
const contextFields = ["workingDirectory", "roots", "toolServers"];

/** One canonical absolute filesystem root and its requested mode. */
export interface Root {
  /** Filesystem root or schema path. */
  readonly path: string;
  /** Requested read or write access. */
  readonly mode: "read" | "write";
}

/** An executable with exact positional arguments and an optional final rest marker. */
export interface CommandPattern {
  /** Canonical absolute executable path. */
  readonly executable: string;
  /** Exact positional arguments and optional final remainder marker. */
  readonly arguments: readonly (string | {
    /** Matches any remainder of the command arguments. */
    readonly rest: true;
  })[];
}

/** A local tool-server command or a normalized remote HTTPS destination. */
export type ToolServer = {
  /** Exact configured identifier. */
  readonly name: string;
  /** Canonical local executable path. */
  readonly command: string;
  /** Exact arguments for a local server command. */
  readonly args: readonly string[];
  /** Empty environment declaration for a local tool server. */
  readonly env: readonly [];
} | {
  /** Exact configured identifier. */
  readonly name: string;
  /** Explicit remote tool-server transport. */
  readonly type: "http" | "sse";
  /** Normalized HTTPS endpoint of a remote tool server. */
  readonly url: string;
  /** Empty header declaration for a remote server. */
  readonly headers: readonly [];
};

/** Filesystem, process, network and publication bounds declared by an issuer. */
export interface SandboxBounds {
  /** Permitted filesystem roots with their read or write modes. */
  readonly fileSystemRoots: readonly Root[];
  /** Permitted executables and their argument patterns. */
  readonly commandPatterns: readonly CommandPattern[];
  /** Allowed normalized HTTPS destinations. */
  readonly networkDestinations: readonly string[];
  /** Optional publication broker restriction. */
  readonly publication?: {
    /** Normalized HTTPS endpoint of the publication broker. */
    readonly broker: string;
  } | null;
}

/** Session configuration chosen by the host for containment checking. */
export interface SessionContext {
  /** Requested canonical absolute working directory. */
  readonly workingDirectory: string;
  /** Requested filesystem roots in the planned session. */
  readonly roots: readonly Root[];
  /** Requested local and remote tool servers. */
  readonly toolServers: readonly ToolServer[];
  /** Caller-selected tighter verification limits. */
  readonly bounds?: Bounds;
}

/** Session configuration bound to both the policy and the exact signed statement. */
export interface SessionIntent extends Omit<SessionContext, "bounds"> {
  /** Raw digest of the canonical sandbox policy. */
  readonly boundsDigest: Uint8Array;
  /** SHA-256 of the exact signed bounds statement. */
  readonly statementDigest: Uint8Array;
}

/** @internal */
export const wireText = (value: string): Tagged => ({ t: "string", v: strUtf8(value) });
/** @internal */
export const wireMap = (members: Record<string, Tagged>): { t: "object"; v: Map<string, Tagged> } => ({ t: "object", v: new Map(Object.entries(members)) });
/** @internal */
export const wireArray = (values: Tagged[]): Tagged => ({ t: "array", v: values });
/** @internal */
export const wireDigest = (digest: Uint8Array): Tagged => ({ t: "string", v: base64urlEncode(digest) });

/** @internal */
export function text(value: unknown, max: number, empty = false): asserts value is string {
  assert(typeof value === "string" && value.length <= max, "session: text");
  const encoded = strUtf8(value);
  assert((empty || encoded.length > 0) && encoded.length <= max && utf8Str(encoded) === value, "session: text bound");
}

/** @internal */
export function opaque(value: unknown, b: Bounds): asserts value is string {
  text(value, resolve(b, "identifier_bytes"));
  assert(!/[\x00-\x1f\x7f-\x9f]/.test(value), "session: opaque identifier");
}

/** @internal */
export function arrayBound(value: unknown, limit: number): asserts value is readonly unknown[] {
  assert(Array.isArray(value) && value.length <= limit && Array.from(value).every((_, index) => Object.hasOwn(value, index)), "session: array bound");
}

/** @internal */
export function wireEncode(value: Tagged, bounds: Bounds): Uint8Array {
  const bytes = jcsEncode(value, bounds);
  jsonDecode(bytes, bounds);
  return bytes;
}

/** @internal */
export function compareBytes(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return a.length - b.length;
}

function sortByBytes<T>(values: readonly T[], key: (value: T) => Uint8Array): T[] {
  const pairs = values.map(value => ({ value, sort: key(value) })).sort((a, b) => compareBytes(a.sort, b.sort));
  for (let i = 1; i < pairs.length; i++) assert(!equal(pairs[i - 1]!.sort, pairs[i]!.sort), "session: distinct values");
  return pairs.map(pair => pair.value);
}

function path(value: unknown, b: Bounds): asserts value is string {
  text(value, resolve(b, "string_bytes"));
  assert(value.startsWith("/") && !/[\\\x00-\x1f\x7f]/.test(value), "session: absolute path");
  if (value === "/") return;
  const segments = value.slice(1).split("/");
  assert(segments.length <= resolve(b, "path_segments") && segments.every(segment => segment !== "" && segment !== "." && segment !== ".."), "session: path segments");
}

function destination(value: unknown, b: Bounds): asserts value is string {
  text(value, resolve(b, "uri_bytes"));
  const bytes = strUtf8(value);
  const uri = uriNormalize(bytes, b);
  assert(uri.ok && equal(uri.value, bytes) && !value.includes("*") && !/^https:\/\/\[(?:v[0-9a-f]+\.|[^\]]*%)/i.test(value), "session: normalized destination");
}

function argument(value: unknown, b: Bounds): asserts value is string {
  text(value, resolve(b, "string_bytes"), true);
  assert(!value.includes("\0"), "session: command argument");
}

function roots(values: readonly Root[], b: Bounds): Root[] {
  arrayBound(values, Math.min(64, resolve(b, "array_items")));
  for (const root of values) {
    shape(root, ["path", "mode"]);
    path(root.path, b);
    assert(root.mode === "read" || root.mode === "write", "session: root mode");
  }
  return sortByBytes(values, root => strUtf8(root.path));
}

function rootWire(root: Root): Tagged {
  return wireMap({ path: wireText(root.path), mode: wireText(root.mode) });
}

function commandWire(pattern: CommandPattern): Tagged {
  return wireMap({ executable: wireText(pattern.executable), arguments: wireArray(pattern.arguments.map(value =>
    typeof value === "string" ? wireText(value) : wireMap({ rest: { t: "bool", v: true } }))) });
}

/** @internal */
export function canonicalPolicy(policy: SandboxBounds, b: Bounds) {
  shape(policy, ["fileSystemRoots", "commandPatterns", "networkDestinations"], "publication");
  const fs = roots(policy.fileSystemRoots, b);
  const maximum = resolve(b, "array_items");
  arrayBound(policy.commandPatterns, Math.min(64, maximum));
  arrayBound(policy.networkDestinations, Math.min(64, maximum));
  for (const command of policy.commandPatterns) {
    shape(command, ["executable", "arguments"]);
    path(command.executable, b);
    arrayBound(command.arguments, maximum);
    for (const [index, value] of command.arguments.entries()) {
      if (typeof value === "string") argument(value, b);
      else {
        shape(value, ["rest"]);
        assert(value.rest === true && index === command.arguments.length - 1, "session: final rest marker");
      }
    }
  }
  for (const value of policy.networkDestinations) destination(value, b);
  const commands = sortByBytes(policy.commandPatterns, command => wireEncode(commandWire(command), b));
  const network = sortByBytes(policy.networkDestinations, strUtf8);
  const publication = policy.publication ?? null;
  if (publication !== null) {
    shape(publication, ["broker"]);
    destination(publication.broker, b);
  }
  assert(4 + fs.length + commands.length + network.length + Number(publication !== null) <= maximum, "session: policy member budget");
  const value = { fileSystemRoots: fs, commandPatterns: commands, networkDestinations: network, publication };
  const wire = wireMap({ file_system_roots: wireArray(fs.map(rootWire)), command_patterns: wireArray(commands.map(commandWire)),
    network_destinations: wireArray(network.map(wireText)), ...(publication === null ? {} : { publication: wireMap({ broker: wireText(publication.broker) }) }) });
  return { policy: value, wire, bytes: wireEncode(wire, b) };
}

function native(tagged: Tagged): unknown {
  switch (tagged.t) {
    case "object": return Object.fromEntries([...tagged.v].map(([name, value]) => [name, native(value)]));
    case "array": return tagged.v.map(native);
    case "string": return utf8Str(tagged.v);
    case "null": return null;
    case "bool": case "int": case "float": return tagged.v;
  }
}

/** @internal */
export function policyFromWire(wire: Tagged | undefined, b: Bounds) {
  assert(wire?.t === "object", "session: policy object");
  const values = native(wire) as { file_system_roots: SandboxBounds["fileSystemRoots"]; command_patterns: SandboxBounds["commandPatterns"];
    network_destinations: SandboxBounds["networkDestinations"]; publication?: SandboxBounds["publication"] };
  shape(values, policyKeys, "publication");
  assert(!Object.hasOwn(values, "publication") || values.publication !== null, "session: explicit publication broker");
  const policy = canonicalPolicy({ fileSystemRoots: values.file_system_roots, commandPatterns: values.command_patterns,
    networkDestinations: values.network_destinations, publication: values.publication ?? null }, b);
  assert(equal(policy.bytes, jcsEncode(wire, b)), "session: sorted policy");
  return policy;
}

/** @internal */
export function policyDigest(bytes: Uint8Array): Uint8Array {
  return sha256(domain, ...framed([bytes]));
}

/**
 * Validates and sorts the policy, returning exact canonical bytes.
 * @category Session bounds
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { sessionBounds } from "@bounded-authority-protocol/verifier";
 * assert.ok(sessionBounds.canonicalBounds({ fileSystemRoots: [], commandPatterns: [], networkDestinations: [] }).ok);
 * ```
 */
export function canonicalBounds(policy: SandboxBounds, bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => canonicalPolicy(policy, coerceBounds(bounds)).bytes);
}

/**
 * Returns the framed digest of the canonical policy.
 * @category Session bounds
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { sessionBounds } from "@bounded-authority-protocol/verifier";
 * const digest = sessionBounds.boundsDigest({ fileSystemRoots: [], commandPatterns: [], networkDestinations: [] });
 * assert.ok(digest.ok);
 * assert.equal(digest.value.length, 32);
 * ```
 */
export function boundsDigest(policy: SandboxBounds, bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => policyDigest(canonicalPolicy(policy, coerceBounds(bounds)).bytes));
}

function covered(path: string, mode: Root["mode"], roots: readonly Root[]): boolean {
  return roots.some(root => (mode === "read" || root.mode === "write") && (root.path === "/" || path === root.path || path.startsWith(root.path + "/")));
}

function serverWire(server: ToolServer, b: Bounds): Tagged {
  assert(server !== null && typeof server === "object", "session: server object");
  if ("type" in server) {
    shape(server, ["name", "type", "url", "headers"]);
    assert(server.type === "http" || server.type === "sse", "session: remote server type");
    destination(server.url, b);
    arrayBound(server.headers, 0);
    return wireMap({ name: wireText(server.name), type: wireText(server.type), url: wireText(server.url), headers: wireArray([]) });
  }
  shape(server, ["name", "command", "args", "env"]);
  path(server.command, b);
  arrayBound(server.args, resolve(b, "array_items"));
  for (const value of server.args) argument(value, b);
  arrayBound(server.env, 0);
  return wireMap({ name: wireText(server.name), command: wireText(server.command), args: wireArray(server.args.map(wireText)), env: wireArray([]) });
}

/** @internal */
export function sessionContext(input: Omit<SessionContext, "bounds">, b: Bounds) {
  path(input.workingDirectory, b);
  const requested = roots(input.roots, b);
  assert(covered(input.workingDirectory, "read", requested), "session: working directory outside requested roots");
  arrayBound(input.toolServers, Math.min(64, resolve(b, "array_items")));
  for (const server of input.toolServers) {
    assert(server !== null && typeof server === "object", "session: server object");
    opaque(server.name, b);
  }
  const servers = sortByBytes(input.toolServers, server => strUtf8(server.name));
  const value = { roots: requested, toolServers: servers };
  const wire = wireMap({ working_directory: wireText(input.workingDirectory), roots: wireArray(requested.map(rootWire)),
    tool_servers: wireArray(servers.map(server => serverWire(server, b))) });
  wireEncode(wire, b);
  return { value, wire };
}

/** @internal */
export function contains(policy: SandboxBounds, context: Pick<SessionContext, "roots" | "toolServers">): boolean {
  return context.roots.every(root => covered(root.path, root.mode, policy.fileSystemRoots)) && context.toolServers.every(server => {
    if ("type" in server) return policy.networkDestinations.includes(server.url);
    return covered(server.command, "read", policy.fileSystemRoots) && policy.commandPatterns.some(pattern => {
      if (pattern.executable !== server.command) return false;
      const rest = typeof pattern.arguments[pattern.arguments.length - 1] === "object";
      const length = pattern.arguments.length - Number(rest);
      return (rest ? server.args.length >= length : server.args.length === length) &&
        pattern.arguments.slice(0, length).every((value, index) => value === server.args[index]);
    });
  });
}

/**
 * Checks that all requested roots and tool servers fit the supplied sandbox bounds.
 * @category Session bounds
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { sessionBounds } from "@bounded-authority-protocol/verifier";
 * const policy = { fileSystemRoots: [{ path: "/work", mode: "read" as const }], commandPatterns: [], networkDestinations: [] };
 * assert.equal(sessionBounds.withinBounds(policy, { workingDirectory: "/work", roots: policy.fileSystemRoots, toolServers: [] }), true);
 * ```
 */
export function withinBounds(policy: SandboxBounds, context: SessionContext): boolean {
  const result = trying(() => {
    shape(context, contextFields, "bounds");
    const b = coerceBounds(context.bounds ?? MAXIMUM_BOUNDS);
    return contains(canonicalPolicy(policy, b).policy, sessionContext(context, b).value);
  });
  return result.ok && result.value;
}

/**
 * Constructs the canonical typed arguments of a major-2 session-create request.
 * @category Session bounds
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { sessionBounds } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(sessionBounds.sessionArguments({} as sessionBounds.SessionIntent), { ok: false });
 * ```
 */
export function sessionArguments(intent: SessionIntent, bounds: Bounds = MAXIMUM_BOUNDS): Result<Tagged> {
  return trying(() => {
    shape(intent, [...contextFields, "boundsDigest", "statementDigest"]);
    const b = coerceBounds(bounds);
    artifactHash(intent.boundsDigest);
    artifactHash(intent.statementDigest);
    const { wire } = sessionContext(intent, b);
    wire.v.set("bounds_digest", wireDigest(intent.boundsDigest));
    wire.v.set("statement_digest", wireDigest(intent.statementDigest));
    wireEncode(wire, b);
    return wire;
  });
}
