/** Holder-signed attenuation of a trusted major-2 grant. @module delegation */
import { base64urlEncode } from "./base64url.js";
import { coerceBounds, MAXIMUM_BOUNDS, resolve, type Bounds } from "./bounds.js";
import { assembleSegments, type SigningInput } from "./compact.js";
import { contentDigest, decodeAssertion, verifyAssertion } from "./content_assertion.js";
import { bytes, equal, integer, string } from "./content_assertion_stages.js";
import { parseDelegatedGrant, parseRootGrant, prepareDelegatedGrant, type Grant } from "./delegation_codec.js";
import { shape } from "./detached_artifact_fields.js";
import { sha256, verifyStrict } from "./ed25519.js";
import { assert, trying, type Result } from "./error.js";
import type { EnvelopeFacts as RequestFacts } from "./facts.js";
import { jsonDecode, strUtf8, utf8Str, type Tagged } from "./json.js";
import { publicKeyThumbprintRaw } from "./jwk.js";
import type { DecodedOperation, OfflineGrantClaims, PathEntry } from "./offline_grant.js";
import type { Limits } from "./offline_grant_codec.js";
import { redacted, redactedInspection } from "./redact.js";
import { issuedInWindow, validateRootKeys } from "./root_keys.js";
import { sameValue } from "./selector.js";
import type { HistoricalPublicKey } from "./v1.js";
import { checkHttpEnvelope, verifyParsedGrant, type ExpectedRequest, type ParsedV2Grant } from "./v2.js";

export type { Grant } from "./delegation_codec.js";
const format = "io.bounded-authority/withdrawal-list";
const token = (bytes: Uint8Array) => utf8Str(base64urlEncode(bytes));

/** Structurally decoded link with verification unevaluated. */
export interface DecodedGrant {
  /** Exact proposed grant payload, or the named grant reference in a record. */
  readonly grant: OfflineGrantClaims;
  /** SHA-256 of the exact parent compact. */
  readonly parentDigest: Uint8Array;
  /** Raw public key of the parent holder signing a child. */
  readonly signerPublicKey: Uint8Array;
  /** Remaining delegated depth on a link, or verified path depth in facts. */
  readonly depth: number;
  /** Signed offline ceilings and withdrawal age, when present. */
  readonly limits: Limits | null;
}

/** Root-to-leaf presented bytes and the issuer's signed withdrawal evidence. */
export interface Chain {
  /** Exact root-to-leaf grant compacts in order. */
  readonly grants: readonly Uint8Array[];
  /** Exact root-signed content assertion over the withdrawal bytes. */
  readonly withdrawalAssertion: Uint8Array;
  /** Root digest followed by the exact ordered withdrawn digests. */
  readonly withdrawalContent: Uint8Array;
}

/** Independent trust, freshness and time context for a delegation chain. */
export interface Expected {
  /** Already-trusted historical issuer keys. */
  readonly rootKeys: readonly HistoricalPublicKey[];
  /** Issuer from the signed object or independent caller context. */
  readonly issuer: string;
  /** Audience from independent caller context. */
  readonly audience: string;
  /** Maximum number of allowed delegation links. */
  readonly maxDepth: number;
  /** Maximum age of the signed withdrawal evidence in seconds. */
  readonly maxWithdrawalAge: number;
  /** Caller-supplied Unix time in seconds. */
  readonly evaluationTime: number;
  /** Explicit permitted time skew in seconds. */
  readonly clockSkew: number;
  /** Caller-selected tighter verification limits. */
  readonly bounds?: Bounds;
}

/** Independent request context for the standard DPoP proof at a delegated leaf. */
export type ExpectedLeaf = Pick<ExpectedRequest, "method" | "targetUri" | "invocationId" | "operation" | "castArguments" | "proofMaxAge" | "nonce">;

/** Redacted, non-authorizing bindings after chain and withdrawal verification. */
export interface ChainFacts {
  /** Wire revision or exact opaque object version. */
  readonly version: 2;
  /** SHA-256 of the exact issuer grant compact. */
  readonly rootDigest: Uint8Array;
  /** SHA-256 of the exact delegated leaf compact. */
  readonly leafDigest: Uint8Array;
  /** Issuer from the signed object or independent caller context. */
  readonly issuer: string;
  /** Raw thumbprint of the authenticated issuer root key. */
  readonly rootKeyFingerprint: Uint8Array;
  /** Raw thumbprint of the holder key in the verified grant. */
  readonly holderThumbprint: Uint8Array;
  /** Audience matched against independent context. */
  readonly matchedAudience: string;
  /** Remaining delegated depth on a link, or verified path depth in facts. */
  readonly depth: number;
  /** Content digest of the authenticated withdrawal list. */
  readonly withdrawalDigest: Uint8Array;
  /** Signed issue time of the withdrawal assertion. */
  readonly withdrawalIssuedAt: number;
  /** Exclusive offline window end, or null for an online leaf. */
  readonly offlineWindowEnd: number | null;
  /** Root-to-leaf offline counter scopes, or null for an online leaf. */
  readonly offlinePath: readonly PathEntry[] | null;
  /** Host authorization remains unevaluated. */
  readonly authorization: "not_evaluated";
}

/** Redacted delegation and request bindings. */
export interface EnvelopeFacts {
  /** Consumption or signing-key chain identifier or verified chain facts. */
  readonly chain: ChainFacts;
  /** Authenticated request bindings with authorization unevaluated. */
  readonly envelope: RequestFacts;
}

/**
 * Prepares exact canonical holder signing segments for a delegated grant.
 * @category Delegation
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { delegation } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(delegation.grantSigningInput({} as delegation.Grant), { ok: false });
 * ```
 */
export function grantSigningInput(grant: Grant, bounds: Bounds = MAXIMUM_BOUNDS): Result<SigningInput> {
  return trying(() => prepareDelegatedGrant(grant, coerceBounds(bounds)));
}

/**
 * Assembles a delegated grant with a caller-supplied Ed25519 signature.
 * @category Delegation
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { delegation, type SigningInput } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(delegation.assembleCompact({} as SigningInput, new Uint8Array()), { ok: false });
 * ```
 */
export function assembleCompact(input: SigningInput, signature: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => {
    shape(input, ["kind", "protectedSegment", "payloadSegment"]);
    const b = coerceBounds(bounds);
    bytes(signature, 64);
    assert(input.kind === "delegated_grant" && input.protectedSegment instanceof Uint8Array && input.payloadSegment instanceof Uint8Array &&
      input.protectedSegment.length + input.payloadSegment.length + 88 <= resolve(b, "compact_bytes"), "delegation: signing input");
    const result = assembleSegments(input, signature);
    assert(result.ok, "delegation: assembly");
    parseDelegatedGrant(result.value, b);
    return result.value;
  });
}

/**
 * Decodes untrusted delegated-grant claims for diagnostics.
 * @category Delegation
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { delegation } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(delegation.decodeGrant(new Uint8Array()), { ok: false });
 * ```
 */
export function decodeGrant(compact: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<DecodedGrant> {
  return trying(() => {
    const { decoded, operations, parentDigest, signerPublicKey, depth, limits } = parseDelegatedGrant(compact, coerceBounds(bounds));
    const claims: DecodedOperation[] = [...operations].map(([name, selectors]) => ({ name, selectors }));
    return redactedInspection<DecodedGrant>({ grant: { ...decoded, version: 2, operations: claims }, parentDigest, signerPublicKey, depth, limits }, "Delegation.DecodedGrant");
  });
}

function ascending(a: Uint8Array, b: Uint8Array): boolean {
  for (let index = 0; index < a.length; index++) {
    if (a[index] !== b[index]) return a[index]! < b[index]!;
  }
  return false;
}

/**
 * Encodes the root digest followed by strictly ascending distinct withdrawn digests.
 * @category Delegation
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { delegation } from "@bounded-authority-protocol/verifier";
 * const list = delegation.withdrawalContent(new Uint8Array(32).fill(1), []);
 * assert.ok(list.ok);
 * assert.equal(list.value.length, 32);
 * ```
 */
export function withdrawalContent(root: Uint8Array, withdrawn: readonly Uint8Array[], bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => {
    const b = coerceBounds(bounds);
    bytes(root, 32);
    assert(Array.isArray(withdrawn) && (withdrawn.length + 1) * 32 <= resolve(b, "content_bytes"), "delegation: withdrawal count");
    const out = new Uint8Array((withdrawn.length + 1) * 32);
    out.set(root);
    let previous: Uint8Array | undefined;
    let offset = 32;
    for (const digest of withdrawn) {
      bytes(digest, 32);
      assert(previous === undefined || ascending(previous, digest), "delegation: sorted withdrawal digests");
      out.set(digest, offset);
      offset += 32;
      previous = digest;
    }
    return out;
  });
}

function rawOperations(grant: ParsedV2Grant, b: Bounds): ReadonlyMap<string, readonly Tagged[]> {
  const payload = jsonDecode(grant.segments.payloadBytes, b);
  assert(payload.t === "object", "delegation: inherited operations");
  const operations = payload.v.get("operations");
  assert(operations?.t === "array", "delegation: inherited operations");
  const out = new Map<string, readonly Tagged[]>();
  for (const operation of operations.v) {
    assert(operation.t === "object", "delegation: inherited operation");
    const selectors = operation.v.get("selectors");
    assert(selectors?.t === "array", "delegation: inherited selectors");
    out.set(string(operation.v.get("name")), selectors.v);
  }
  return out;
}

function limitsContained(parent: Limits | null, child: Limits | null): boolean {
  return child === null || (parent !== null && child.count <= parent.count && child.value <= parent.value &&
    child.currency === parent.currency && child.windowEnd <= parent.windowEnd && child.freshness <= parent.freshness);
}

function checkAttenuation(parent: ParsedV2Grant & { limits: Limits | null }, child: ReturnType<typeof parseDelegatedGrant>,
  b: Bounds): void {
  assert(child.decoded.notBefore >= parent.decoded.notBefore && child.decoded.expiresAt <= parent.decoded.expiresAt &&
    child.decoded.audiences.every(audience => parent.decoded.audiences.includes(audience)) && limitsContained(parent.limits, child.limits),
  "delegation: attenuated claims");
  const prior = rawOperations(parent, b);
  for (const [name, candidates] of rawOperations(child, b)) {
    const required = prior.get(name);
    assert(required !== undefined && required.every(selector => candidates.some(candidate => sameValue(candidate, selector))), "delegation: attenuated selectors");
  }
}

function checkWithdrawal(content: Uint8Array, root: Uint8Array, compactDigests: readonly Uint8Array[], b: Bounds): void {
  assert(content instanceof Uint8Array && content.length >= 32 && content.length <= resolve(b, "content_bytes") &&
    content.length % 32 === 0 && equal(content.subarray(0, 32), root), "delegation: withdrawal content");
  let previous: Uint8Array | undefined;
  for (let i = 32; i < content.length; i += 32) {
    const digest = content.subarray(i, i + 32);
    assert((previous === undefined || ascending(previous, digest)) && !compactDigests.some(link => equal(link, digest)), "delegation: withdrawn or unsorted digest");
    previous = digest;
  }
}

function verifyChain(chain: Chain, expected: Expected) {
  shape(chain, ["grants", "withdrawalAssertion", "withdrawalContent"]);
  shape(expected, ["rootKeys", "issuer", "audience", "maxDepth", "maxWithdrawalAge", "evaluationTime", "clockSkew"], "bounds");
  const b = coerceBounds(expected.bounds ?? MAXIMUM_BOUNDS);
  integer(expected.evaluationTime, b);
  integer(expected.maxWithdrawalAge, b);
  assert(expected.maxWithdrawalAge > 0 && Number.isInteger(expected.clockSkew) && expected.clockSkew >= 0 && expected.clockSkew <= resolve(b, "clock_skew") &&
    Number.isInteger(expected.maxDepth) && expected.maxDepth >= 1 && expected.maxDepth <= 16, "delegation: expected limits");
  assert(Array.isArray(chain.grants) && chain.grants.length >= 2 && chain.grants.length <= expected.maxDepth + 1, "delegation: chain length");
  for (const compact of chain.grants) assert(compact instanceof Uint8Array && compact.length <= resolve(b, "compact_bytes"), "delegation: grant bytes");
  const keys = validateRootKeys(expected.rootKeys, b);
  const root = parseRootGrant(chain.grants[0]!, b);
  const key = keys.get(root.decoded.keyId);
  assert(key !== undefined && issuedInWindow(root.decoded.issuedAt, key), "delegation: trusted root at issuance");
  const rootFacts = verifyParsedGrant(root, { keyId: key.keyId, publicKey: key.publicKey }, {
    issuer: expected.issuer, audience: root.decoded.audiences[0]!, evaluationTime: expected.evaluationTime, clockSkew: expected.clockSkew,
  }, b);
  const rootDigest = sha256(chain.grants[0]!);
  const digests = [rootDigest];
  const offlinePath: PathEntry[] = [];
  let maxAge = expected.maxWithdrawalAge;
  if (root.limits !== null) {
    maxAge = Math.min(maxAge, root.limits.freshness);
    offlinePath.push({ digest: rootDigest, count: root.limits.count, value: root.limits.value });
  }
  let parent = root;
  let depth = expected.maxDepth;
  let leaf: ReturnType<typeof parseDelegatedGrant> | undefined;
  for (let index = 1; index < chain.grants.length; index++) {
    const compact = chain.grants[index]!;
    const child = parseDelegatedGrant(compact, b);
    const parentThumbprint = publicKeyThumbprintRaw(child.signerPublicKey);
    assert(equal(child.parentDigest, digests[index - 1]!) && equal(parentThumbprint, parent.decoded.holderThumbprint) &&
      !expected.rootKeys.some(rootKey => equal(rootKey.publicKey, child.signerPublicKey)) && child.depth < depth &&
      verifyStrict(child.segments.signingInput, child.segments.signature, child.signerPublicKey), "delegation: signed parent link");
    checkAttenuation(parent, child, b);
    const digest = sha256(compact);
    digests.push(digest);
    if (child.limits !== null) {
      maxAge = Math.min(maxAge, child.limits.freshness);
      offlinePath.push({ digest, count: child.limits.count, value: child.limits.value });
    }
    parent = child;
    leaf = child;
    depth = child.depth;
  }
  assert(leaf !== undefined && leaf.decoded.issuer === expected.issuer && leaf.decoded.audiences.includes(expected.audience) &&
    leaf.decoded.issuedAt <= expected.evaluationTime + expected.clockSkew && leaf.decoded.notBefore <= expected.evaluationTime + expected.clockSkew &&
    leaf.decoded.expiresAt > expected.evaluationTime - expected.clockSkew, "delegation: live leaf audience");
  checkWithdrawal(chain.withdrawalContent, rootDigest, digests, b);
  const content = contentDigest(chain.withdrawalContent, b);
  assert(content.ok, "delegation: withdrawal content digest");
  const assertion = decodeAssertion(chain.withdrawalAssertion, b);
  assert(assertion.ok, "delegation: withdrawal assertion");
  const attestor = keys.get(assertion.value.attestorKeyId);
  assert(attestor !== undefined && expected.evaluationTime - assertion.value.iat <= maxAge, "delegation: fresh withdrawal assertion");
  const verified = verifyAssertion(chain.withdrawalAssertion, { attestor, issuer: expected.issuer, audience: expected.audience,
    subject: token(rootDigest), profile: format, profileDigest: sha256(strUtf8(format)), contentDigest: content.value,
    now: expected.evaluationTime, bounds: b });
  assert(verified.ok, "delegation: trusted withdrawal assertion");
  const facts = redacted<ChainFacts>({ version: 2, rootDigest, leafDigest: digests[digests.length - 1]!, issuer: expected.issuer,
    rootKeyFingerprint: rootFacts.issuerKeyFingerprint, holderThumbprint: leaf.decoded.holderThumbprint, matchedAudience: expected.audience,
    depth: chain.grants.length - 1, withdrawalDigest: content.value, withdrawalIssuedAt: assertion.value.iat,
    offlineWindowEnd: leaf.limits?.windowEnd ?? null, offlinePath: leaf.limits === null ? null : offlinePath,
    authorization: "not_evaluated" }, "Delegation.ChainFacts");
  return { facts, leaf, bounds: b };
}

/**
 * Authenticates the whole chain and its fresh signed withdrawal list.
 * @category Delegation
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { delegation } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(delegation.checkChain({ grants: [], withdrawalAssertion: new Uint8Array(), withdrawalContent: new Uint8Array() }, {} as delegation.Expected), { ok: false });
 * ```
 */
export function checkChain(chain: Chain, expected: Expected): Result<ChainFacts> {
  return trying(() => verifyChain(chain, expected).facts);
}

/**
 * Verifies the whole chain and a standard major-2 holder proof over its exact leaf.
 * @category Delegation
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { delegation } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(delegation.checkEnvelope({} as delegation.Chain, new Uint8Array(), {} as delegation.Expected, {} as delegation.ExpectedLeaf), { ok: false });
 * ```
 */
export function checkEnvelope(chain: Chain, proof: Uint8Array, expected: Expected, context: ExpectedLeaf): Result<EnvelopeFacts> {
  return trying(() => {
    shape(context, ["method", "targetUri", "invocationId", "operation", "castArguments", "proofMaxAge", "nonce"]);
    const { facts, leaf, bounds } = verifyChain(chain, expected);
    const envelope = checkHttpEnvelope(chain.grants[chain.grants.length - 1]!, proof, { ...context,
      trustedIssuer: { keyId: leaf.decoded.keyId, publicKey: leaf.signerPublicKey }, issuer: expected.issuer, audience: expected.audience,
      evaluationTime: expected.evaluationTime, clockSkew: expected.clockSkew, bounds }, () => leaf);
    assert(envelope.ok, "delegation: leaf envelope");
    return redacted({ chain: facts, envelope: envelope.value }, "Delegation.EnvelopeFacts");
  });
}
