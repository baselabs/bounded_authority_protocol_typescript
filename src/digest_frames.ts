import { assert } from "./error.js";

function uint64(value: number): Uint8Array {
  assert(Number.isSafeInteger(value) && value >= 0, "digest frame: length");
  const bytes = new Uint8Array(8);
  new DataView(bytes.buffer).setBigUint64(0, BigInt(value));
  return bytes;
}

/** @internal */
export function framed(parts: readonly Uint8Array[], wrap = false): Uint8Array[] {
  const total = parts.reduce((length, part) => length + part.length + 8, 0);
  assert(Number.isSafeInteger(total), "digest frame: frame size");
  const frames = wrap ? [uint64(total)] : [];
  for (const part of parts) frames.push(uint64(part.length), part);
  return frames;
}

