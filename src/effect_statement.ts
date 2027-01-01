// SPDX-License-Identifier: Apache-2.0
/** Exact effect statements authenticated by signed content assertions. @module effectStatement */
import { b64, checkedDocument, grantTerms, protocolBounds as bounds } from "./approval_document_codec.js";
import type { Bounds } from "./bounds.js";
import type { ExpectedContentAssertion } from "./content_assertion.js";
import { artifactHash, shape } from "./detached_artifact_fields.js";
import { sha256 } from "./ed25519.js";
import { checkedContent, hashGrant, int, PROFILE, verifyStatement } from "./effect_statement_stages.js";
import { trying, type Result } from "./error.js";
import { jcsEncode } from "./jcs.js";
import { strUtf8, type Tagged } from "./json.js";
import { assertFactFields, redactedInspection } from "./redact.js";
import { wireMap as obj, wireText as str } from "./session_policy.js";

/** Effect content recorded for one application operation and target version. */
export interface Statement {
  /** Application name in the approval context. */
  readonly application: string;
  /** Exact operation name. */
  readonly operation: string;
  /** Bound invocation or grant digest, or recorded request digest. */
  readonly request: {
    /** Explicit variant or profile identifier. */
    readonly kind: "invocation" | "grant";
    /** Raw SHA-256 or the profile-specific digest of the bound bytes. */
    readonly digest: Uint8Array;
  };
  /** Named operation target and its exact version, or recorded revocation target. */
  readonly target: {
    /** Application identifier of the target. */
    readonly id: string;
    /** Wire revision or exact opaque object version. */
    readonly version: string;
  };
  /** Exact preconditions digest, or null when omitted. */
  readonly preconditions: Uint8Array | null;
  /** Purpose for which effect content was signed. */
  readonly purpose: string;
  /** Recorded effect state or stated effect text. */
  readonly effect: string;
}

/** Caller-pinned document, identity, purpose and verification time. */
export interface Expected {
  /** Digest of the exact approval document. */
  readonly documentDigest: Uint8Array;
  /** Caller-selected historical attestor key. */
  readonly attestor: ExpectedContentAssertion["attestor"];
  /** Issuer from the signed object or independent caller context. */
  readonly issuer: string;
  /** Audience from independent caller context. */
  readonly audience: string;
  /** Purpose for which effect content was signed. */
  readonly purpose: string;
  /** Host-selected verification instant or assertion time mode. */
  readonly time: number;
  /** Caller-selected tighter verification limits. */
  readonly bounds?: Bounds;
}

/** Verified effect content and exact assertion binding. */
export interface Facts extends Statement {
  /** Wire revision or exact opaque object version. */
  readonly version: 1;
  /** Digest of the exact signed assertion. */
  readonly assertionDigest: Uint8Array;
  /** Digest of the exact approval document. */
  readonly documentDigest: Uint8Array;
  /** Public key identifier in the protected header. */
  readonly attestorKeyId: string;
  /** Caller trust policy remains unevaluated. */
  readonly trust: "not_evaluated";
}

/**
 * Hashes the exact payload proposed by a standing approval document.
 * @category Effect statements
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { effectStatement } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(effectStatement.grantDigest(new Uint8Array()), { ok: false });
 * ```
 */
export function grantDigest(payload: Uint8Array, limits?: Bounds): Result<Uint8Array> {
  return trying(() => {
    grantTerms(payload, bounds(limits));
    return hashGrant(payload);
  });
}

/**
 * Returns the application-profile digest for a content assertion.
 * @category Effect statements
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { effectStatement } from "@bounded-authority-protocol/verifier";
 * assert.equal(effectStatement.profileDigest().length, 32);
 * ```
 */
export function profileDigest(): Uint8Array {
  return sha256(strUtf8(PROFILE));
}

/**
 * Decodes the canonical effect content.
 * @category Effect statements
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { effectStatement } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(effectStatement.decode(new Uint8Array()), { ok: false });
 * ```
 */
export function decode(content: Uint8Array, limits?: Bounds): Result<Statement> {
  return trying(() => redactedInspection(checkedContent(content, bounds(limits)), "EffectStatement.Statement"));
}

/**
 * Encodes the exact description to bind in the application’s assertion.
 * @category Effect statements
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { effectStatement } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(effectStatement.encode({} as effectStatement.Statement), { ok: false });
 * ```
 */
export function encode(statement: Statement, limits?: Bounds): Result<Uint8Array> {
  return trying(() => {
    const b = bounds(limits);
    assertFactFields(statement, ["application", "operation", "request", "target", "preconditions", "purpose", "effect"]);
    shape(statement.request, ["kind", "digest"]);
    shape(statement.target, ["id", "version"]);
    artifactHash(statement.request.digest);
    if (statement.preconditions !== null) artifactHash(statement.preconditions);
    const preconditions: Tagged = statement.preconditions === null ? {t: "null"} : str(b64(statement.preconditions));
    const raw = jcsEncode(obj({v: int(1), profile: str(PROFILE), application: str(statement.application),
      operation: str(statement.operation), purpose: str(statement.purpose), effect: str(statement.effect),
      request: obj({kind: str(statement.request.kind), digest: str(b64(statement.request.digest))}),
      target: obj({id: str(statement.target.id), version: str(statement.target.version)}), preconditions}), b);
    checkedContent(raw, b);
    return raw;
  });
}

/**
 * Checks the exact effect assertion, content, operation and caller-pinned document.
 * @category Effect statements
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { effectStatement } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(effectStatement.verify(new Uint8Array(), new Uint8Array(), new Uint8Array(), {} as effectStatement.Expected), { ok: false });
 * ```
 */
export function verify(raw: Uint8Array, assertion: Uint8Array, content: Uint8Array, expected: Expected): Result<Facts> {
  return trying(() => verifyStatement(checkedDocument, raw, assertion, content, expected));
}
