// SPDX-License-Identifier: Apache-2.0
import { rs256Verify } from "#crypto";
import { base64urlDecode, base64urlEncode } from "./base64url.js";
import { coerceBounds, MAXIMUM_BOUNDS, resolve as limit, type Bounds } from "./bounds.js";
import type { SigningInput } from "./compact.js";
import { equal as equalBytes, int as number, integer, kid as keyId, object as record, string } from "./content_assertion_stages.js";
import { artifactHash, shape } from "./detached_artifact_fields.js";
import { sha256 } from "./ed25519.js";
import { assert, trying, type Result } from "./error.js";
import { derToRaw, es256VerifyStrict, normalizeLowS } from "./es256.js";
import type { GrantDecoded } from "./facts.js";
import { jcsEncode } from "./jcs.js";
import { jsonDecode, strUtf8, utf8Str, type Tagged } from "./json.js";
import { assertFactFields, redacted, redactedInspection } from "./redact.js";
import { matchAll as matchV1, parseSelector as parseV1Selector, type Selector as SelectorV1 } from "./selector.js";
import { compareBytes, text, wireMap as obj, wireText as str } from "./session_policy.js";
import { decodeGrantPayload as decodePayloadV1, grantSigningInput as signV1, requestDigest as requestV1, type GrantProducer } from "./v1.js";
import * as v2 from "./v2.js";
import * as v3 from "./v3.js";

export const protocolBounds = (value?: Bounds) => coerceBounds(value === undefined ? MAXIMUM_BOUNDS : value);
export const b64 = (value: Uint8Array) => utf8Str(base64urlEncode(value));
const int = (value: number): Tagged => ({ t: "int", v: value });
export function requireApproval(condition: unknown): asserts condition {
  assert(condition, "approval document: invalid member or binding");
}
function valueOf<T>(result: Result<T>): T {
  requireApproval(result.ok);
  return result.value;
}
export function members(value: Tagged | undefined): ReadonlyMap<string, Tagged> {
  requireApproval(value?.t === "object");
  return value.v;
}
function array(value: Tagged | undefined): readonly Tagged[] {
  requireApproval(value?.t === "array");
  return value.v;
}
export function closed(fields: ReadonlyMap<string, Tagged>, keys: readonly string[]): void {
  requireApproval(fields.size === keys.length && keys.every(key => fields.has(key)));
}

const DOCUMENT = "io.bounded-authority/approval-document";
const ANSWER = "io.bounded-authority/approval-answer";
const DOC_DOMAIN = "BAP-APPROVAL-DOCUMENT\0DOCUMENT\0";
const CHALLENGE_DOMAIN = "BAP-APPROVAL-DOCUMENT\0CHALLENGE\0";
/** Caller-pinned domain, environment, realm and application for an approval. */
export interface Context {
  /** Host isolation boundary for approval. */
  readonly domain: string;
  /** Environment from the host’s approval context. */
  readonly environment: string;
  /** Realm from the host’s approval context. */
  readonly realm: string;
  /** Application name in the approval context. */
  readonly application: string;
}

/** Null-capable maximums for a standing approval grant. */
export interface Cap {
  /** Duration of a standing cap window in seconds. */
  readonly windowSeconds: number;
  /** Maximum use count in the cap window, when present. */
  readonly maxCount: number | null;
  /** Argument path for totals, paired with a maximum. */
  readonly sumPath: readonly string[] | null;
  /** Maximum summed amount for the bound path, when present. */
  readonly maxSum: number | null;
  /** Argument path for counting distinct values, paired with its maximum. */
  readonly distinctPath: readonly string[] | null;
  /** Maximum number of distinct path values, when present. */
  readonly maxDistinct: number | null;
  /** Whether host policy releases the cap on a final result. */
  readonly releaseOnFinalResult: boolean;
}

/** Canonical approval document with the exact proposed grant payload. */
export interface Document {
  /** Expected or encoded approval context. */
  readonly context: Context;
  /** Person who requested the grant. */
  readonly requester: string;
  /** Person who initiated the work, when recorded. */
  readonly initiator: string | null;
  /** Policy revision or parent grant that supplies the basis. */
  readonly basis: {
    /** Explicit variant or profile identifier. */
    readonly kind: "parent_grant";
    /** Grant identifier of the parent. */
    readonly id: string;
  } | {
    /** Explicit variant or profile identifier. */
    readonly kind: "authority_profile";
    /** Filesystem root or schema path. */
    readonly path: string;
  };
  /** Immutable approval policy revision. */
  readonly profileRevision: string;
  /** Exact proposed grant payload, or the named grant reference in a record. */
  readonly grant: Uint8Array;
  /** Effect declarations in the signed grant’s operation order. */
  readonly effects: readonly ({
    /** Exact operation name. */
    readonly operation: string;
    /** Explicit variant or profile identifier. */
    readonly kind: "absent";
  } | {
    /** Exact operation name. */
    readonly operation: string;
    /** Explicit variant or profile identifier. */
    readonly kind: "statement";
    /** Raw SHA-256 or the profile-specific digest of the bound bytes. */
    readonly digest: Uint8Array;
  })[];
  /** One-operation binding or standing cap. */
  readonly form: {
    /** Explicit variant or profile identifier. */
    readonly kind: "one_operation";
    /** Exact invocation digest or recorded invocation reference. */
    readonly invocation: Uint8Array;
  } | {
    /** Explicit variant or profile identifier. */
    readonly kind: "standing";
    /** Signed ceiling or the standing form’s cap rules. */
    readonly cap: Cap | null;
  };
  /** Exclusive expiry in Unix seconds. */
  readonly expiresAt: number;
}

/** Standard grant payload claims and typed operation constraints. */
export interface GrantTerms extends Omit<GrantDecoded, "keyId" | "verification"> {
  /** Wire revision or exact opaque object version. */
  readonly version: 1 | 2 | 3;
  /** Typed operation names and their selector lists. */
  readonly operations: readonly GrantOperation[];
}

/** One operation and its typed selector conjunction. */
export interface GrantOperation {
  /** Exact configured identifier. */
  readonly name: string;
  /** Conjunction of the operation’s signed selectors. */
  readonly selectors: readonly (SelectorV1 | v2.Selector | v3.Selector)[];
}

/** Independent document and slot bindings used as the WebAuthn challenge. */
export interface Challenge {
  /** Digest of the exact approval document. */
  readonly documentDigest: Uint8Array;
  /** Caller’s approval case identifier. */
  readonly caseId: string;
  /** Document revision in the approval case. */
  readonly revision: number;
  /** Host-assigned slot for one approval answer. */
  readonly slot: string;
  /** Independent role assigned to the response slot. */
  readonly role: string;
  /** Choice authenticated by the challenge. */
  readonly action: "approve" | "refuse";
  /** Expected single-use ceremony challenge. */
  readonly nonce: Uint8Array;
}

/** Original authenticator assertion delivered by the browser. */
export interface Answer {
  /** Expected single-use ceremony challenge. */
  readonly nonce: Uint8Array;
  /** Exact enrolled WebAuthn credential ID. */
  readonly credentialId: Uint8Array;
  /** Original authenticator assertion data. */
  readonly authenticatorData: Uint8Array;
  /** Exact original client data JSON bytes. */
  readonly clientDataJson: Uint8Array;
  /** Exact raw signature bytes supplied by the producer. */
  readonly signature: Uint8Array;
}

/** Trusted ES256 or RS256 passkey public material. */
export type PublicKey = {
  /** Algorithm selected independently by the enrolled credential. */
  readonly algorithm: "es256";
  /** Uncompressed SEC1 P-256 public point. */
  readonly point: Uint8Array;
} | {
  /** Algorithm selected independently by the enrolled credential. */
  readonly algorithm: "rs256";
  /** Unsigned RSA modulus in big-endian bytes. */
  readonly modulus: Uint8Array;
  /** RSA public exponent, required to equal 65537. */
  readonly exponent: number;
};

/** One trusted credential enrolled for a person. */
export interface Credential {
  /** Exact enrolled WebAuthn credential ID. */
  readonly credentialId: Uint8Array;
  /** Approved person identity from host context. */
  readonly person: string;
  /** Public verification key only. */
  readonly publicKey: PublicKey;
  /** Inclusive key-window start. */
  readonly validFrom: number;
  /** Exclusive key-window end, or null when unbounded. */
  readonly validBefore: number | null;
}

/** Independent trusted identity, ceremony, context and time for a passkey answer. */
export interface ExpectedAnswer extends Omit<Challenge, "documentDigest"> {
  /** Expected or encoded approval context. */
  readonly context: Context;
  /** Approved person identity from host context. */
  readonly person: string;
  /** Caller-expected WebAuthn relying-party ID. */
  readonly rpId: string;
  /** Caller-expected exact WebAuthn origin. */
  readonly origin: string;
  /** Host-selected verification instant or assertion time mode. */
  readonly time: number;
  /** Caller-selected separation rule for an approval. */
  readonly separation: "required" | "not_required";
  /** Explicitly trusted passkey credential. */
  readonly credential: Credential;
  /** Caller-selected tighter verification limits. */
  readonly bounds?: Bounds;
}

/** Redacted facts binding an authenticated approve or refuse answer. */
export interface AnswerFacts extends Challenge {
  /** Wire revision or exact opaque object version. */
  readonly version: 1;
  /** Expected or encoded approval context. */
  readonly context: Context;
  /** Approved person identity from host context. */
  readonly person: string;
  /** Exact enrolled WebAuthn credential ID. */
  readonly credentialId: Uint8Array;
  /** Caller-expected WebAuthn relying-party ID. */
  readonly rpId: string;
  /** Caller-expected exact WebAuthn origin. */
  readonly origin: string;
  /** Authenticator sign counter, returned without judgment. */
  readonly signCount: number;
  /** Signed authenticator backup eligibility flag. */
  readonly backupEligible: boolean;
  /** Signed authenticator backup state. */
  readonly backedUp: boolean;
  /** Identifier of the grant bound by the verification. */
  readonly grantId: string;
  /** Caller trust policy remains unevaluated. */
  readonly trust: "not_evaluated";
}

const contextKeys = ["domain", "environment", "realm", "application"] as const;
const documentKeys = ["v", "profile", "context", "requester", "initiator", "basis", "profile_revision",
  "grant", "effects", "form", "expires_at"];
export const documentFields = ["context", "requester", "initiator", "basis", "profileRevision", "grant", "effects", "form", "expiresAt"];
export const expectedAnswerFields = ["context", "caseId", "revision", "slot", "role", "action", "person", "nonce", "rpId", "origin", "time",
  "separation", "credential"];
const capKeys = ["window_seconds", "max_count", "sum_path", "max_sum", "distinct_path",
  "max_distinct", "release_on_final_result"];
const answerKeys = ["nonce", "credentialId", "authenticatorData", "clientDataJson", "signature"];
const challengeKeys = ["documentDigest", "caseId", "revision", "slot", "role", "action", "nonce"];

function concatenate(...values: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const result = new Uint8Array(values.reduce((size, bytes) => size + bytes.length, 0));
  let offset = 0;
  for (const value of values) {
    result.set(value, offset);
    offset += value.length;
  }
  return result;
}

function domainHash(domain: string, value: Uint8Array): Uint8Array {
  return sha256(strUtf8(domain), value);
}

export function approvalIdentifier(value: unknown, b: Bounds): asserts value is string {
  text(value, limit(b, "identifier_bytes"));
  requireApproval(!/[\x00-\x1f\x7f]/.test(value));
}

function readId(value: Tagged | undefined, b: Bounds): string {
  const id = string(value);
  approvalIdentifier(id, b);
  return id;
}

export function canonical(value: Uint8Array, b: Bounds): Tagged {
  requireApproval(value instanceof Uint8Array && value.length <= limit(b, "json_bytes"));
  const parsed = jsonDecode(value, b);
  requireApproval(equalBytes(value, jcsEncode(parsed, b)));
  return parsed;
}

export function rawRange(value: unknown, min: number, max: number): asserts value is Uint8Array {
  requireApproval(value instanceof Uint8Array && value.length >= min && value.length <= max);
}

function readBytes(value: Tagged | undefined, min: number, max: number): Uint8Array {
  requireApproval(value?.t === "string");
  const raw = base64urlDecode(value.v, max);
  rawRange(raw, min, max);
  return raw;
}

export function readDigest(value: Tagged | undefined): Uint8Array {
  const raw = readBytes(value, 32, 32);
  artifactHash(raw);
  return raw;
}

function nullable<T>(value: Tagged | undefined, parse: (value: Tagged | undefined) => T): T | null {
  return value?.t === "null" ? null : parse(value);
}

function readContext(value: Tagged | undefined, b: Bounds): Context {
  const f = members(value);
  closed(f, contextKeys);
  return {domain: readId(f.get("domain"), b), environment: readId(f.get("environment"), b),
    realm: readId(f.get("realm"), b), application: readId(f.get("application"), b)};
}

function signingHeader(major: number, kid: string, b: Bounds): Uint8Array {
  return jcsEncode(obj({alg: str(major === 3 ? "ES256" : "EdDSA"), kid: str(kid), typ: str("ba+cap")}), b);
}

export function grantTerms(payload: Uint8Array, b: Bounds): GrantTerms {
  rawRange(payload, 1, limit(b, "decoded_segment_bytes"));
  requireApproval(Math.ceil(payload.length * 4 / 3) <= limit(b, "encoded_segment_bytes"));
  const value = canonical(payload, b);
  const fields = members(value);
  const major = number(fields.get("v"));
  requireApproval(major === 1 || major === 2 || major === 3);
  const decoded = major === 1 ? decodePayloadV1(value, b, "") : major === 2 ? v2.decodeGrantPayload(value, b, "") : v3.decodeGrantPayload(value, b, "");
  const { issuer, grantId, audiences, issuedAt, notBefore, expiresAt, holderThumbprint } = decoded;
  const parse = major === 1 ? parseV1Selector : major === 2 ? v2.parseSelector : v3.parseSelector;
  const operations = array(fields.get("operations")).map(entry => {
    const fields = members(entry);
    return { name: string(fields.get("name")), selectors: array(fields.get("selectors")).map(selector => parse(selector, b)) };
  });
  return { version: major, issuer, grantId, audiences, issuedAt, notBefore, expiresAt, holderThumbprint, operations };
}

function singleOperation(terms: GrantTerms): GrantOperation["selectors"] {
  requireApproval(terms.operations.length === 1);
  const selectors = terms.operations[0]!.selectors;
  requireApproval((selectors.length === 1 && selectors[0]!.kind === "all") ||
    (selectors.some(selector => selector.kind === "equals") && selectors.every(selector => ["equals", "lte", "gte"].includes(selector.kind))));
  return selectors;
}

function covered(object: ReadonlyMap<string, Tagged>, equals: readonly (readonly string[])[],
  prefix: readonly string[] = []): boolean {
  for (const [key, value] of object) {
    const path = [...prefix, key];
    if (equals.some((id) => id.length === path.length && id.every((part, index) => part === path[index]))) continue;
    if (value.t !== "object" || value.v.size === 0 || !covered(value.v, equals, path)) return false;
  }
  return true;
}

/**
 * Checks a complete one-operation binding and derives its request digest.
 * @category Approval documents
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { approvalDocument } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(approvalDocument.invocationDigest(new Uint8Array(), "read", { t: "object", v: new Map() }), { ok: false });
 * ```
 */
export function invocationDigest(payload: Uint8Array, operation: string, args: Tagged, limits?: Bounds): Result<Uint8Array> {
  return trying(() => {
    const b = protocolBounds(limits);
    const terms = grantTerms(payload, b);
    const selectors = singleOperation(terms);
    requireApproval(terms.operations[0]!.name === operation);
    const request = terms.version === 1 ? requestV1 : terms.version === 2 ? v2.requestDigest : v3.requestDigest;
    const digest = valueOf(request(operation, args, b));
    const fields = members(args);
    const matches = terms.version === 1 ? matchV1(selectors as readonly SelectorV1[], args, b) :
      terms.version === 2 ? v2.matchAll(selectors, args, b) : v3.matchAll(selectors, args, b);
    requireApproval(matches.ok);
    const paths = selectors.flatMap(selector => selector.kind === "equals" ? [selector.path] : []);
    requireApproval(fields.size === 0 ? selectors.length === 1 && selectors[0]!.kind === "all" : covered(fields, paths));
    return digest;
  });
}

/**
 * Produces the exact proposed grant payload for the selected contract major.
 * @category Approval documents
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { approvalDocument, v2 } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(approvalDocument.grantPayload(2, {} as v2.GrantProducer), { ok: false });
 * ```
 */
export function grantPayload(...input:
  [version: 1, producer: GrantProducer, limits?: Bounds] |
  [version: 2, producer: v2.GrantProducer, limits?: Bounds] |
  [version: 3, producer: v3.GrantProducer, limits?: Bounds]
): Result<Uint8Array> {
  const [version, producer, limits] = input;
  return trying(() => {
    const b = protocolBounds(limits);
    const result = version === 1 ? signV1(producer, b) : version === 2 ?
      v2.grantSigningInput(producer, b) : version === 3 ? v3.grantSigningInput(producer, b) : {ok: false as const};
    const payload = base64urlDecode(valueOf(result).payloadSegment, limit(b, "decoded_segment_bytes"));
    grantTerms(payload, b);
    return payload;
  });
}

function readCap(value: Tagged | undefined, b: Bounds): Cap {
  const f = members(value);
  closed(f, capKeys);
  const windowSeconds = number(f.get("window_seconds"));
  const maxCount = nullable(f.get("max_count"), number);
  const maxSum = nullable(f.get("max_sum"), number);
  const maxDistinct = nullable(f.get("max_distinct"), number);
  for (const n of [windowSeconds, maxCount, maxSum, maxDistinct]) if (n !== null) integer(n, b);
  const release = f.get("release_on_final_result");
  function readPath(value: Tagged | undefined, max: number | null): readonly string[] | null {
    const path = nullable(value, (item) => array(item).map(string));
    requireApproval((path === null) === (max === null));
    if (path) {
      requireApproval(path.length >= 1 && path.length <= limit(b, "path_segments"));
      for (const name of path) text(name, limit(b, "key_bytes"));
    }
    return path;
  }
  requireApproval(windowSeconds >= 1 && (maxCount === null || maxCount >= 1) &&
    (maxSum === null || maxSum >= 0) && (maxDistinct === null || maxDistinct >= 1) &&
    (maxCount !== null || maxSum !== null || maxDistinct !== null) && release?.t === "bool");
  return {windowSeconds, maxCount, maxSum, maxDistinct, releaseOnFinalResult: release.v,
    sumPath: readPath(f.get("sum_path"), maxSum), distinctPath: readPath(f.get("distinct_path"), maxDistinct)};
}

export interface CheckedDocument {
  readonly document: Document;
  readonly terms: GrantTerms;
}

export function checkedDocument(raw: Uint8Array, b: Bounds): CheckedDocument {
  const f = members(canonical(raw, b));
  closed(f, documentKeys);
  return readDocument(f, 1, b);
}

export function checkedDocumentV2(raw: Uint8Array, b: Bounds): CheckedDocument & {readonly termsDigest: Uint8Array} {
  const f = members(canonical(raw, b));
  closed(f, [...documentKeys, "terms_digest"]);
  return {...readDocument(f, 2, b), termsDigest: readDigest(f.get("terms_digest"))};
}

function readDocument(f: ReadonlyMap<string, Tagged>, version: 1 | 2, b: Bounds): CheckedDocument {
  requireApproval(number(f.get("v")) === version && string(f.get("profile")) === DOCUMENT);
  const grant = jcsEncode(f.get("grant")!, b);
  const terms = grantTerms(grant, b);
  const entries = array(f.get("effects"));
  requireApproval(entries.length === terms.operations.length);
  const effects = entries.map((effect, index): Document["effects"][number] => {
    const e = members(effect);
    const operation = string(e.get("operation"));
    requireApproval(operation === terms.operations[index]!.name);
    if (string(e.get("kind")) === "absent") {
      closed(e, ["operation", "kind"]);
      return {operation, kind: "absent"};
    }
    requireApproval(string(e.get("kind")) === "statement");
    closed(e, ["operation", "kind", "digest"]);
    return {operation, kind: "statement", digest: readDigest(e.get("digest"))};
  });
  const bf = members(f.get("basis"));
  const kind = string(bf.get("kind"));
  let basis: Document["basis"];
  if (kind === "parent_grant") {
    closed(bf, ["kind", "id"]);
    basis = {kind, id: readId(bf.get("id"), b)};
  } else {
    requireApproval(kind === "authority_profile");
    closed(bf, ["kind", "path"]);
    basis = {kind, path: readId(bf.get("path"), b)};
  }
  const expiresAt = number(f.get("expires_at"));
  integer(expiresAt, b);
  const ff = members(f.get("form"));
  const formKind = string(ff.get("kind"));
  let form: Document["form"];
  if (formKind === "one_operation") {
    closed(ff, ["kind", "invocation"]);
    singleOperation(terms);
    requireApproval(terms.expiresAt <= expiresAt);
    form = {kind: formKind, invocation: readDigest(ff.get("invocation"))};
  } else {
    requireApproval(formKind === "standing");
    closed(ff, ["kind", "cap"]);
    form = {kind: formKind, cap: nullable(ff.get("cap"), (value) => readCap(value, b))};
  }
  return {document: {
    context: readContext(f.get("context"), b), requester: readId(f.get("requester"), b),
    initiator: nullable(f.get("initiator"), (value) => readId(value, b)), basis,
    profileRevision: readId(f.get("profile_revision"), b), grant, effects, form, expiresAt,
  }, terms};
}

/**
 * Decodes a canonical approval document.
 * @category Approval documents
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { approvalDocument } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(approvalDocument.decode(new Uint8Array()), { ok: false });
 * ```
 */
export function decode(raw: Uint8Array, limits?: Bounds): Result<Document> {
  return trying(() => redactedInspection(checkedDocument(raw, protocolBounds(limits)).document, "ApprovalDocument.Document"));
}

/**
 * Reads the standard grant claims and typed operation selectors from an approval document.
 * @category Approval documents
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { approvalDocument } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(approvalDocument.decodeGrant(new Uint8Array()), { ok: false });
 * ```
 */
export function decodeGrant(raw: Uint8Array, limits?: Bounds): Result<GrantTerms> {
  return trying(() => redactedInspection(checkedDocument(raw, protocolBounds(limits)).terms, "ApprovalDocument.GrantTerms"));
}

export function documentDigest(raw: Uint8Array): Uint8Array {
  return domainHash(DOC_DOMAIN, raw);
}

/**
 * Hashes the exact canonical approval document in its own digest domain.
 * @category Approval documents
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { approvalDocument } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(approvalDocument.digest(new Uint8Array()), { ok: false });
 * ```
 */
export function digest(raw: Uint8Array, limits?: Bounds): Result<Uint8Array> {
  return trying(() => {
    checkedDocument(raw, protocolBounds(limits));
    return documentDigest(raw);
  });
}

function capTag(cap: Cap | null, b: Bounds): Tagged {
  if (cap === null) return {t: "null"};
  shape(cap, ["windowSeconds", "maxCount", "sumPath", "maxSum", "distinctPath", "maxDistinct", "releaseOnFinalResult"]);
  const optionalInt = (value: number | null): Tagged => value === null ? {t: "null"} : int(value);
  function optionalPath(value: readonly string[] | null): Tagged {
    if (value === null) return {t: "null"};
    requireApproval(Array.isArray(value) && value.length <= limit(b, "path_segments"));
    return {t: "array", v: value.map(str)};
  }
  return obj({window_seconds: int(cap.windowSeconds), max_count: optionalInt(cap.maxCount),
    max_sum: optionalInt(cap.maxSum), max_distinct: optionalInt(cap.maxDistinct),
    sum_path: optionalPath(cap.sumPath), distinct_path: optionalPath(cap.distinctPath),
    release_on_final_result: {t: "bool", v: cap.releaseOnFinalResult}});
}

function contextTag(context: Context): Tagged {
  shape(context, contextKeys);
  return obj({domain: str(context.domain), environment: str(context.environment), realm: str(context.realm),
    application: str(context.application)});
}

export function documentWire(document: Document, version: 1 | 2, b: Bounds): Record<string, Tagged> {
  const terms = grantTerms(document.grant, b);
  requireApproval(Array.isArray(document.effects) && document.effects.length === terms.operations.length);
  record(document.basis);
  const basis = document.basis;
  requireApproval(basis.kind === "parent_grant" || basis.kind === "authority_profile");
  shape(basis, ["kind", basis.kind === "parent_grant" ? "id" : "path"]);
  record(document.form);
  const form = document.form;
  requireApproval(form.kind === "one_operation" || form.kind === "standing");
  shape(form, ["kind", form.kind === "one_operation" ? "invocation" : "cap"]);
  const effects = document.effects.map((effect: Document["effects"][number]): Tagged => {
    record(effect);
    requireApproval(effect.kind === "absent" || effect.kind === "statement");
    shape(effect, effect.kind === "absent" ? ["operation", "kind"] : ["operation", "kind", "digest"]);
    if (effect.kind === "absent") return obj({operation: str(effect.operation), kind: str(effect.kind)});
    artifactHash(effect.digest);
    return obj({operation: str(effect.operation), kind: str(effect.kind), digest: str(b64(effect.digest))});
  });
  if (form.kind === "one_operation") artifactHash(form.invocation);
  return {
    v: int(version), profile: str(DOCUMENT), context: contextTag(document.context), requester: str(document.requester),
    initiator: document.initiator === null ? {t: "null"} : str(document.initiator),
    basis: basis.kind === "parent_grant" ? obj({kind: str(basis.kind), id: str(basis.id)}) :
      obj({kind: str(basis.kind), path: str(basis.path)}),
    profile_revision: str(document.profileRevision), grant: canonical(document.grant, b), effects: {t: "array", v: effects},
    form: form.kind === "one_operation" ? obj({kind: str(form.kind), invocation: str(b64(form.invocation))}) :
      obj({kind: str(form.kind), cap: capTag(form.cap, b)}),
    expires_at: int(document.expiresAt),
  };
}

/**
 * Encodes one complete approval document in canonical bytes.
 * @category Approval documents
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { approvalDocument } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(approvalDocument.encode({} as approvalDocument.Document), { ok: false });
 * ```
 */
export function encode(document: Document, limits?: Bounds): Result<Uint8Array> {
  return trying(() => {
    const b = protocolBounds(limits);
    assertFactFields(document, documentFields);
    const encoded = jcsEncode(obj(documentWire(document, 1, b)), b);
    checkedDocument(encoded, b);
    return encoded;
  });
}

export function signingInput({document, terms}: CheckedDocument, kid: string, b: Bounds): SigningInput {
  keyId(kid, b);
  const header = signingHeader(terms.version, kid, b);
  jsonDecode(header, b);
  requireApproval(header.length <= limit(b, "decoded_segment_bytes"));
  const protectedSegment = base64urlEncode(header);
  const payloadSegment = base64urlEncode(document.grant);
  requireApproval(Math.max(protectedSegment.length, payloadSegment.length, 86) <= limit(b, "encoded_segment_bytes") &&
    protectedSegment.length + payloadSegment.length + 88 <= limit(b, "compact_bytes") && limit(b, "decoded_segment_bytes") >= 64);
  return { kind: "grant", protectedSegment, payloadSegment };
}

/**
 * Builds an issuer header for the document’s unchanged grant payload.
 * @category Approval documents
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { approvalDocument } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(approvalDocument.grantSigningInput(new Uint8Array(), "issuer-key"), { ok: false });
 * ```
 */
export function grantSigningInput(raw: Uint8Array, kid: string, limits?: Bounds): Result<SigningInput> {
  return trying(() => {
    const b = protocolBounds(limits);
    return signingInput(checkedDocument(raw, b), kid, b);
  });
}

function challengeBytes(value: Challenge, b: Bounds): Uint8Array {
  shape(value, challengeKeys);
  for (const name of [value.caseId, value.slot, value.role]) approvalIdentifier(name, b);
  artifactHash(value.documentDigest);
  artifactHash(value.nonce);
  integer(value.revision, b);
  requireApproval(value.revision >= 1 && (value.action === "approve" || value.action === "refuse"));
  const raw = jcsEncode(obj({digest: str(b64(value.documentDigest)), nonce: str(b64(value.nonce)),
    case_id: str(value.caseId), revision: int(value.revision), slot: str(value.slot),
    role: str(value.role), action: str(value.action)}), b);
  jsonDecode(raw, b);
  return domainHash(CHALLENGE_DOMAIN, raw);
}

/**
 * Builds the exact WebAuthn challenge for one approval ceremony.
 * @category Approval documents
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { approvalDocument } from "@bounded-authority-protocol/verifier";
 * const value = approvalDocument.challenge({ documentDigest: new Uint8Array(32).fill(1), caseId: "case", revision: 1, slot: "slot", role: "reviewer", action: "approve", nonce: new Uint8Array(32).fill(2) });
 * assert.ok(value.ok);
 * assert.equal(value.value.length, 32);
 * ```
 */
export function challenge(value: Challenge, limits?: Bounds): Result<Uint8Array> {
  return trying(() => challengeBytes(value, protocolBounds(limits)));
}

function checkedAnswer(raw: Uint8Array, b: Bounds): Answer {
  const f = members(canonical(raw, b));
  closed(f, ["v", "profile", "nonce", "credential_id", "authenticator_data", "client_data_json", "signature"]);
  requireApproval(number(f.get("v")) === 1 && string(f.get("profile")) === ANSWER);
  return {nonce: readDigest(f.get("nonce")), credentialId: readBytes(f.get("credential_id"), 1, 1023),
    authenticatorData: readBytes(f.get("authenticator_data"), 37, 6144),
    clientDataJson: readBytes(f.get("client_data_json"), 1, 6144), signature: readBytes(f.get("signature"), 1, 512)};
}

/**
 * Decodes the raw client JSON, assertion bytes, signature and challenge nonce.
 * @category Approval documents
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { approvalDocument } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(approvalDocument.decodeAnswer(new Uint8Array()), { ok: false });
 * ```
 */
export function decodeAnswer(raw: Uint8Array, limits?: Bounds): Result<Answer> {
  return trying(() => redactedInspection(checkedAnswer(raw, protocolBounds(limits)), "ApprovalDocument.Answer"));
}

/**
 * Encodes the original authenticator evidence for a passkey answer.
 * @category Approval documents
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { approvalDocument } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(approvalDocument.encodeAnswer({} as approvalDocument.Answer), { ok: false });
 * ```
 */
export function encodeAnswer(answer: Answer, limits?: Bounds): Result<Uint8Array> {
  return trying(() => {
    const b = protocolBounds(limits);
    assertFactFields(answer, answerKeys);
    artifactHash(answer.nonce);
    rawRange(answer.credentialId, 1, 1023);
    rawRange(answer.authenticatorData, 37, 6144);
    rawRange(answer.clientDataJson, 1, 6144);
    rawRange(answer.signature, 1, 512);
    const raw = jcsEncode(obj({v: int(1), profile: str(ANSWER), nonce: str(b64(answer.nonce)),
      credential_id: str(b64(answer.credentialId)), authenticator_data: str(b64(answer.authenticatorData)),
      client_data_json: str(b64(answer.clientDataJson)), signature: str(b64(answer.signature))}), b);
    checkedAnswer(raw, b);
    return raw;
  });
}

function verifySignature(key: PublicKey, message: Uint8Array, signature: Uint8Array): boolean {
  record(key);
  if (key.algorithm === "es256") {
    shape(key, ["algorithm", "point"]);
    const raw = derToRaw(signature);
    if (!raw.ok) return false;
    const normalized = normalizeLowS(raw.value);
    return normalized.ok && es256VerifyStrict(message, normalized.value, key.point);
  }
  requireApproval(key.algorithm === "rs256");
  shape(key, ["algorithm", "modulus", "exponent"]);
  const modulus = key.modulus;
  rawRange(modulus, 256, 512);
  requireApproval(key.exponent === 65_537 && signature.length === modulus.length && modulus[0] !== 0 &&
    (modulus.length > 256 || modulus[0]! >= 128) && (modulus[modulus.length - 1]! & 1) === 1);
  return compareBytes(signature, modulus) < 0 && rs256Verify(modulus, message, signature);
}

export function answerFacts<V extends 1 | 2>(version: V, raw: Uint8Array, {document, terms}: CheckedDocument, answer: Uint8Array,
  expected: ExpectedAnswer, b: Bounds): Omit<AnswerFacts, "version"> & {readonly version: V} {
  const assertion = checkedAnswer(answer, b);
  shape(expected.context, contextKeys);
  requireApproval(contextKeys.every((name) => document.context[name] === expected.context[name]));
  const credential = expected.credential;
  shape(credential, ["credentialId", "person", "publicKey", "validFrom", "validBefore"]);
  rawRange(credential.credentialId, 1, 1023);
  requireApproval(equalBytes(assertion.credentialId, credential.credentialId));
  requireApproval(expected.nonce instanceof Uint8Array && equalBytes(assertion.nonce, expected.nonce));
  const {person, rpId, origin, time} = expected;
  for (const value of [person, rpId, origin]) approvalIdentifier(value, b);
  for (const value of [time, credential.validFrom]) integer(value, b);
  requireApproval(time < document.expiresAt && credential.validFrom <= time && person === credential.person);
  if (credential.validBefore !== null) {
    integer(credential.validBefore, b);
    requireApproval(time < credential.validBefore);
  }
  requireApproval(expected.separation === "not_required" || (expected.separation === "required" &&
    document.initiator !== null && person !== document.initiator && person !== document.requester));
  const digest = documentDigest(raw);
  const inputs: Challenge = {documentDigest: digest, caseId: expected.caseId, revision: expected.revision,
    role: expected.role, slot: expected.slot, action: expected.action, nonce: expected.nonce};
  const token = challengeBytes(inputs, b);
  const client = members(jsonDecode(assertion.clientDataJson, b));
  const cross = client.get("crossOrigin");
  requireApproval(string(client.get("type")) === "webauthn.get" && string(client.get("origin")) === origin &&
    string(client.get("challenge")) === b64(token) && !client.has("topOrigin") && (cross === undefined || (cross.t === "bool" && !cross.v)));
  const auth = assertion.authenticatorData;
  const flags = auth[32]!;
  const backupEligible = (flags & 8) !== 0, backedUp = (flags & 16) !== 0;
  requireApproval(equalBytes(auth.subarray(0,32), sha256(strUtf8(rpId))) && (flags & 5) === 5 &&
    (flags & 64) === 0 && (backupEligible || !backedUp) && ((flags & 128) !== 0) === (auth.length > 37));
  const signatureInput = concatenate(auth, sha256(assertion.clientDataJson));
  requireApproval(verifySignature(credential.publicKey, signatureInput, assertion.signature));
  const signCount = new DataView(auth.buffer, auth.byteOffset, auth.byteLength).getUint32(33);
  return {...inputs, nonce: assertion.nonce, version, context: document.context, person,
    credentialId: assertion.credentialId, rpId, origin, signCount, backupEligible, backedUp,
    grantId: terms.grantId, trust: "not_evaluated"};
}

/**
 * Verifies an approve or refuse answer against an explicitly trusted passkey and ceremony context.
 * @category Approval documents
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { approvalDocument } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(approvalDocument.verifyAnswer(new Uint8Array(), new Uint8Array(), {} as approvalDocument.ExpectedAnswer), { ok: false });
 * ```
 */
export function verifyAnswer(raw: Uint8Array, answer: Uint8Array, expected: ExpectedAnswer): Result<AnswerFacts> {
  return trying(() => {
    shape(expected, expectedAnswerFields, "bounds");
    const b = protocolBounds(expected.bounds);
    const facts: AnswerFacts = answerFacts(1, raw, checkedDocument(raw, b), answer, expected, b);
    return redacted(facts, "ApprovalDocument.AnswerFacts");
  });
}
