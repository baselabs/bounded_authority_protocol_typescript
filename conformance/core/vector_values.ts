import { strUtf8, type Tagged } from "../../src/json.js";
import { CoreAbort } from "./types.js";

export class FloatLexeme {
  constructor(readonly value: number) {}
}

// Preserve the wire's number tags even when a corpus file exceeds the protocol JSON limits.
export function readVectorJson(bytes: Uint8Array): unknown {
  const raw = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  return JSON.parse(raw, (_key, value: unknown, context?: { source?: string }) => {
    if (typeof value !== "number") return value;
    if (context?.source === undefined) throw new CoreAbort("corpus input", "numeric source lexeme missing");
    return /[.eE]/.test(context.source) ? new FloatLexeme(value) : value;
  });
}

export function tagged(value: unknown): Tagged {
  if (value === null) return { t: "null" };
  if (typeof value === "boolean") return { t: "bool", v: value };
  if (typeof value === "number") return { t: "int", v: value };
  if (typeof value === "string") return { t: "string", v: strUtf8(value) };
  if (value instanceof Uint8Array) return { t: "string", v: value };
  if (value instanceof FloatLexeme) return { t: "float", v: value.value };
  if (Array.isArray(value)) return { t: "array", v: value.map(tagged) };
  if (typeof value === "object") {
    return { t: "object", v: new Map(Object.entries(value).map(([key, child]) => [key, tagged(child)])) };
  }
  throw new CoreAbort("corpus input", "unrecognized JSON value");
}
