import type { Bounds } from "./bounds.js";
import { EDDSA, validateHistoricalKey } from "./content_assertion_stages.js";
import { shape } from "./detached_artifact_fields.js";
import { acceptablePublicKey } from "./ed25519.js";
import { assert } from "./error.js";
import type { HistoricalPublicKey } from "./v1.js";

/** @internal */
export function validateRootKeys(keys: readonly HistoricalPublicKey[], bounds: Bounds): ReadonlyMap<string, HistoricalPublicKey> {
  assert(Array.isArray(keys) && keys.length >= 1 && keys.length <= 16, "roots: key count");
  const roots = new Map<string, HistoricalPublicKey>();
  for (const key of keys) {
    shape(key, ["keyId", "publicKey", "validFrom", "validBefore"]);
    validateHistoricalKey(key, bounds, EDDSA);
    assert(acceptablePublicKey(key.publicKey) && !roots.has(key.keyId), "roots: accepted keys with distinct key ids");
    roots.set(key.keyId, key);
  }
  return roots;
}

/** @internal */
export function issuedInWindow(issuedAt: number, key: HistoricalPublicKey): boolean {
  return issuedAt >= key.validFrom && (key.validBefore === null || issuedAt < key.validBefore);
}
