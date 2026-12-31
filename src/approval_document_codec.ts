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

const protocolBounds = (value?: Bounds) => coerceBounds(value === undefined ? MAXIMUM_BOUNDS : value);
const b64 = (value: Uint8Array) => utf8Str(base64urlEncode(value));
const int = (value: number): Tagged => ({ t: "int", v: value });
function requireApproval(condition: unknown): asserts condition {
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
export interface Context {
  readonly domain: string;
  readonly environment: string;
  readonly realm: string;
  readonly application: string;
}

export interface Cap {
  readonly windowSeconds: number;
  readonly maxCount: number | null;
  readonly sumPath: readonly string[] | null;
  readonly maxSum: number | null;
  readonly distinctPath: readonly string[] | null;
  readonly maxDistinct: number | null;
  readonly releaseOnFinalResult: boolean;
}

export interface Document {
  readonly context: Context;
  readonly requester: string;
  readonly initiator: string | null;
  readonly basis: {readonly kind: "parent_grant"; readonly id: string} |
    {readonly kind: "authority_profile"; readonly path: string};
  readonly profileRevision: string;
  readonly grant: Uint8Array;
  readonly effects: readonly ({readonly operation: string; readonly kind: "absent"} |
    {readonly operation: string; readonly kind: "statement"; readonly digest: Uint8Array})[];
  readonly form: {readonly kind: "one_operation"; readonly invocation: Uint8Array} |
    {readonly kind: "standing"; readonly cap: Cap | null};
  readonly expiresAt: number;
}

export interface GrantTerms extends Omit<GrantDecoded, "keyId" | "verification"> {
  readonly version: 1 | 2 | 3;
  readonly operations: readonly GrantOperation[];
}

export interface GrantOperation {
  readonly name: string;
  readonly selectors: readonly (SelectorV1 | v2.Selector | v3.Selector)[];
}

export interface Challenge {
  readonly documentDigest: Uint8Array;
  readonly caseId: string;
  readonly revision: number;
  readonly slot: string;
  readonly role: string;
  readonly action: "approve" | "refuse";
  readonly nonce: Uint8Array;
}

export interface Answer {
  readonly nonce: Uint8Array;
  readonly credentialId: Uint8Array;
  readonly authenticatorData: Uint8Array;
  readonly clientDataJson: Uint8Array;
  readonly signature: Uint8Array;
}

export type PublicKey = {readonly algorithm: "es256"; readonly point: Uint8Array} |
  {readonly algorithm: "rs256"; readonly modulus: Uint8Array; readonly exponent: number};

export interface Credential {
  readonly credentialId: Uint8Array;
  readonly person: string;
  readonly publicKey: PublicKey;
  readonly validFrom: number;
  readonly validBefore: number | null;
}

export interface ExpectedAnswer extends Omit<Challenge, "documentDigest"> {
  readonly context: Context;
  readonly person: string;
  readonly rpId: string;
  readonly origin: string;
  readonly time: number;
  readonly separation: "required" | "not_required";
  readonly credential: Credential;
  readonly bounds?: Bounds;
}

export interface AnswerFacts extends Challenge {
  readonly version: 1;
  readonly context: Context;
  readonly person: string;
  readonly credentialId: Uint8Array;
  readonly rpId: string;
  readonly origin: string;
  readonly signCount: number;
  readonly backupEligible: boolean;
  readonly backedUp: boolean;
  readonly grantId: string;
  readonly trust: "not_evaluated";
}

const contextKeys = ["domain", "environment", "realm", "application"] as const;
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
  const { keyId: _keyId, verification: _verification, ...claims } = decoded;
  const parse = major === 1 ? parseV1Selector : major === 2 ? v2.parseSelector : v3.parseSelector;
  const operations = array(fields.get("operations")).map(entry => {
    const fields = members(entry);
    return { name: string(fields.get("name")), selectors: array(fields.get("selectors")).map(selector => parse(selector, b)) };
  });
  return { version: major, ...claims, operations };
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

export function checkedDocument(raw: Uint8Array, b: Bounds): {document: Document; terms: GrantTerms} {
  const f = members(canonical(raw, b));
  closed(f, ["v", "profile", "context", "requester", "initiator", "basis", "profile_revision",
    "grant", "effects", "form", "expires_at"]);
  requireApproval(number(f.get("v")) === 1 && string(f.get("profile")) === DOCUMENT);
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

export function decode(raw: Uint8Array, limits?: Bounds): Result<Document> {
  return trying(() => redactedInspection(checkedDocument(raw, protocolBounds(limits)).document, "ApprovalDocument.Document"));
}

export function decodeGrant(raw: Uint8Array, limits?: Bounds): Result<GrantTerms> {
  return trying(() => redactedInspection(checkedDocument(raw, protocolBounds(limits)).terms, "ApprovalDocument.GrantTerms"));
}

export function documentDigest(raw: Uint8Array): Uint8Array {
  return domainHash(DOC_DOMAIN, raw);
}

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

export function encode(document: Document, limits?: Bounds): Result<Uint8Array> {
  return trying(() => {
    const b = protocolBounds(limits);
    assertFactFields(document, ["context", "requester", "initiator", "basis", "profileRevision", "grant", "effects", "form", "expiresAt"]);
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
    const encoded = jcsEncode(obj({
      v: int(1), profile: str(DOCUMENT), context: contextTag(document.context), requester: str(document.requester),
      initiator: document.initiator === null ? {t: "null"} : str(document.initiator),
      basis: basis.kind === "parent_grant" ? obj({kind: str(basis.kind), id: str(basis.id)}) :
        obj({kind: str(basis.kind), path: str(basis.path)}),
      profile_revision: str(document.profileRevision), grant: canonical(document.grant, b), effects: {t: "array", v: effects},
      form: form.kind === "one_operation" ? obj({kind: str(form.kind), invocation: str(b64(form.invocation))}) :
        obj({kind: str(form.kind), cap: capTag(form.cap, b)}),
      expires_at: int(document.expiresAt),
    }), b);
    checkedDocument(encoded, b);
    return encoded;
  });
}

export function grantSigningInput(raw: Uint8Array, kid: string, limits?: Bounds): Result<SigningInput> {
  return trying(() => {
    const b = protocolBounds(limits);
    const {document, terms} = checkedDocument(raw, b);
    keyId(kid, b);
    const header = signingHeader(terms.version, kid, b);
    jsonDecode(header, b);
    requireApproval(header.length <= limit(b, "decoded_segment_bytes"));
    const protectedSegment = base64urlEncode(header);
    const payloadSegment = base64urlEncode(document.grant);
    requireApproval(Math.max(protectedSegment.length, payloadSegment.length, 86) <= limit(b, "encoded_segment_bytes") &&
      protectedSegment.length + payloadSegment.length + 88 <= limit(b, "compact_bytes") && limit(b, "decoded_segment_bytes") >= 64);
    return { kind: "grant", protectedSegment, payloadSegment };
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

export function decodeAnswer(raw: Uint8Array, limits?: Bounds): Result<Answer> {
  return trying(() => redactedInspection(checkedAnswer(raw, protocolBounds(limits)), "ApprovalDocument.Answer"));
}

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

export function verifyAnswer(raw: Uint8Array, answer: Uint8Array, expected: ExpectedAnswer): Result<AnswerFacts> {
  return trying(() => {
    shape(expected, ["context", "caseId", "revision", "slot", "role", "action", "person", "nonce", "rpId", "origin", "time",
      "separation", "credential"], "bounds");
    const b = protocolBounds(expected.bounds);
    const {document, terms} = checkedDocument(raw, b);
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
    const facts: AnswerFacts = {...inputs, nonce: assertion.nonce, version: 1, context: document.context, person,
      credentialId: assertion.credentialId, rpId, origin, signCount, backupEligible, backedUp,
      grantId: terms.grantId, trust: "not_evaluated"};
    return redacted(facts, "ApprovalDocument.AnswerFacts");
  });
}
