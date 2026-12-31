import { sha256Snapshot } from "#crypto";
import { coerceBounds, MAXIMUM_BOUNDS, resolve, type Bounds } from "./bounds.js";
import type { HashSnapshot } from "./crypto/types.js";
import { sha256 } from "./ed25519.js";
import { assert, trying, type Result } from "./error.js";
import { strUtf8 } from "./json.js";
import { redacted } from "./redact.js";

const PREFIX = strUtf8("BAP-ARTIFACT-PROOF\0ARTIFACT\0");
declare const artifactDigestState: unique symbol;

/**
 * Immutable in-memory SHA-256 state for one prefix of an artifact.
 * @category Detached artifacts
 */
export interface ArtifactDigestState {
  /** Opaque identity of a state obtained from this module. */
  readonly [artifactDigestState]: true;
}

interface State {
  readonly hash: HashSnapshot;
  readonly length: number;
  readonly limit: number;
}

const states = new WeakMap<ArtifactDigestState, State>();

function save(state: State): ArtifactDigestState {
  const handle = redacted({} as ArtifactDigestState, "ArtifactDigestState");
  states.set(handle, state);
  return handle;
}

/**
 * Hashes bounded nonempty artifact bytes in the detached artifact domain.
 * @category Detached artifacts
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { detachedArtifact, strUtf8 } from "@bounded-authority-protocol/verifier";
 * const result = detachedArtifact.artifactDigest(strUtf8("report"));
 * assert.ok(result.ok);
 * assert.equal(result.value.length, 32);
 * ```
 */
export function artifactDigest(artifact: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => {
    const maximum = resolve(coerceBounds(bounds), "artifact_bytes");
    assert(artifact instanceof Uint8Array && artifact.length > 0 && artifact.length <= maximum, "artifact digest: bytes");
    return sha256(PREFIX, artifact);
  });
}

/**
 * Initializes an immutable incremental artifact digest state.
 * @category Detached artifacts
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { detachedArtifact } from "@bounded-authority-protocol/verifier";
 * assert.ok(detachedArtifact.artifactDigestInit().ok);
 * ```
 */
export function artifactDigestInit(bounds: Bounds = MAXIMUM_BOUNDS): Result<ArtifactDigestState> {
  return trying(() => {
    const limit = resolve(coerceBounds(bounds), "artifact_bytes");
    const hash = sha256Snapshot();
    hash.update(PREFIX);
    return save({ hash, length: 0, limit });
  });
}

/**
 * Returns a new state after hashing a bounded chunk. An empty chunk has no effect.
 * @category Detached artifacts
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { detachedArtifact, strUtf8 } from "@bounded-authority-protocol/verifier";
 * const start = detachedArtifact.artifactDigestInit();
 * assert.ok(start.ok);
 * assert.ok(detachedArtifact.artifactDigestUpdate(start.value, strUtf8("report")).ok);
 * ```
 */
export function artifactDigestUpdate(state: ArtifactDigestState, chunk: Uint8Array): Result<ArtifactDigestState> {
  return trying(() => {
    const prefix = states.get(state);
    assert(prefix !== undefined && chunk instanceof Uint8Array, "artifact digest: state and chunk");
    assert(chunk.length <= prefix.limit - prefix.length, "artifact digest: limit");
    if (chunk.length === 0) return state;
    const hash = prefix.hash.copy();
    hash.update(chunk);
    return save({ hash, length: prefix.length + chunk.length, limit: prefix.limit });
  });
}

/**
 * Returns the digest of a nonempty state without consuming it.
 * @category Detached artifacts
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { detachedArtifact, strUtf8 } from "@bounded-authority-protocol/verifier";
 * const start = detachedArtifact.artifactDigestInit();
 * assert.ok(start.ok);
 * const state = detachedArtifact.artifactDigestUpdate(start.value, strUtf8("report"));
 * assert.ok(state.ok);
 * assert.deepEqual(detachedArtifact.artifactDigestFinal(state.value), detachedArtifact.artifactDigest(strUtf8("report")));
 * ```
 */
export function artifactDigestFinal(state: ArtifactDigestState): Result<Uint8Array> {
  return trying(() => {
    const current = states.get(state);
    assert(current !== undefined && current.length > 0, "artifact digest: nonempty state");
    return current.hash.copy().digest();
  });
}
