import { resolve, type Bounds } from "./bounds.js";
import { bytes, object } from "./content_assertion_stages.js";
import { assert } from "./error.js";

/** @internal */
export function shape(input: unknown, required: readonly string[], optional?: string): void {
  object(input);
  assert(required.every(key => Object.hasOwn(input, key)) && Reflect.ownKeys(input).every(key =>
    typeof key === "string" && (key === optional || required.includes(key))), "detached artifact: members");
}

/** @internal */
export function operation(value: unknown, b: Bounds): asserts value is string {
  assert(typeof value === "string" && value.length > 0 && value.length <= resolve(b, "operation_bytes") && !/[^\x20-\x7e]/.test(value),
    "detached artifact: operation or format");
}

/** @internal */
export function invocationId(value: unknown): asserts value is string {
  assert(typeof value === "string" && value.length === 36 &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value),
    "detached artifact: invocation id");
}

/** @internal */
export function artifactHash(value: unknown): asserts value is Uint8Array {
  bytes(value, 32);
  assert(value.some(byte => byte !== 0), "detached artifact: zero digest");
}

