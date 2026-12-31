import { utf8Str, type Tagged } from "./json.js";
import { definitions } from "./tool_call_schema_data.js";

type JsonType = "array" | "boolean" | "integer" | "number" | "object" | "string";

/** @internal */
export interface Definition {
  readonly $ref?: string;
  readonly type?: JsonType | readonly JsonType[];
  readonly anyOf?: readonly Definition[];
  readonly const?: string;
  readonly enum?: readonly string[];
  readonly required?: readonly string[];
  readonly properties?: Readonly<Record<string, Definition>>;
  readonly additionalProperties?: Definition;
  readonly items?: Definition;
  readonly minimum?: number;
  readonly maximum?: number;
}

const name = /^[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?$/;
const label = /^[A-Za-z](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/;

/** @internal */
export function metadataPrefix(key: string): string[] | null {
  const parts = key.split("/");
  if (parts.length > 2) return null;
  const member = parts[parts.length - 1]!;
  if (member !== "" && name.exec(member)?.[0] !== member) return null;
  if (parts.length === 1) return [];
  const labels = parts[0]!.split(".");
  return labels.every(value => label.exec(value)?.[0] === value) ? labels : null;
}

function matchesType(value: Tagged, type: JsonType): boolean {
  switch (type) {
    case "boolean": return value.t === "bool";
    case "integer": return value.t === "int" || (value.t === "float" && Number.isInteger(value.v));
    case "number": return value.t === "int" || value.t === "float";
    default: return value.t === type;
  }
}

function named(value: Tagged, name: string): boolean {
  if (!matches(value, definitions[name]!)) return false;
  if (value.t !== "object") return true;
  if (name === "MetaObject" || name === "RequestMetaObject") {
    return [...value.v.keys()].every(key => metadataPrefix(key) !== null);
  }
  if (name === "ClientCapabilities") {
    const extensions = value.v.get("extensions");
    if (extensions?.t === "object") return [...extensions.v.keys()].every(key => (metadataPrefix(key)?.length ?? 0) > 0);
  }
  if (name === "Root") {
    const uri = value.v.get("uri");
    return uri?.t === "string" && utf8Str(uri.v).startsWith("file://");
  }
  return true;
}

function matches(value: Tagged, schema: Definition): boolean {
  if (schema.$ref !== undefined && !named(value, schema.$ref)) return false;
  if (typeof schema.type === "string" && !matchesType(value, schema.type)) return false;
  if (Array.isArray(schema.type) && !schema.type.some(type => matchesType(value, type))) return false;
  if (schema.anyOf !== undefined && !schema.anyOf.some(option => matches(value, option))) return false;
  if (schema.const !== undefined && (value.t !== "string" || utf8Str(value.v) !== schema.const)) return false;
  if (schema.enum !== undefined && (value.t !== "string" || !schema.enum.includes(utf8Str(value.v)))) return false;
  if (value.t === "int" || value.t === "float") {
    if (schema.minimum !== undefined && value.v < schema.minimum) return false;
    if (schema.maximum !== undefined && value.v > schema.maximum) return false;
  }
  if (value.t === "array" && schema.items !== undefined) {
    const item = schema.items;
    if (!value.v.every(child => matches(child, item))) return false;
  }
  if (value.t === "object") {
    if (schema.required?.some(key => !value.v.has(key))) return false;
    for (const [key, member] of value.v) {
      const rule = schema.properties && Object.hasOwn(schema.properties, key) ? schema.properties[key] : schema.additionalProperties;
      if (rule !== undefined && !matches(member, rule)) return false;
    }
  }
  return true;
}

/** @internal */
export function validParameters(value: Tagged): boolean {
  return named(value, "CallToolRequestParams");
}
