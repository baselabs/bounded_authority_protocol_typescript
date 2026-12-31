// SPDX-License-Identifier: Apache-2.0
/** Exact effect statements authenticated by signed content assertions. @module effectStatement */
import { approvalIdentifier, canonical, checkedDocument, closed, documentDigest, grantTerms, members, readDigest } from "./approval_document_codec.js";
import { base64urlEncode } from "./base64url.js";
import { coerceBounds, MAXIMUM_BOUNDS, resolve, type Bounds } from "./bounds.js";
import * as contentAssertion from "./content_assertion.js";
import { equal as equalBytes, int as number, string } from "./content_assertion_stages.js";
import { artifactHash, operation, shape } from "./detached_artifact_fields.js";
import { sha256 } from "./ed25519.js";
import { assert, trying, type Result } from "./error.js";
import { jcsEncode } from "./jcs.js";
import { strUtf8, utf8Str, type Tagged } from "./json.js";
import { assertFactFields, redacted, redactedInspection } from "./redact.js";
import { text, wireMap as obj, wireText as str } from "./session_policy.js";

const b64 = (bytes: Uint8Array) => utf8Str(base64urlEncode(bytes));
const bounds = (value?: Bounds) => coerceBounds(value === undefined ? MAXIMUM_BOUNDS : value);
const int = (value: number): Tagged => ({ t: "int", v: value });
function check(condition: unknown): asserts condition {
  assert(condition, "effect statement: invalid member or binding");
}
function valueOf<T>(r: Result<T>): T {
  check(r.ok);
  return r.value;
}

const PROFILE = "io.bounded-authority/effect-statement";

export interface Statement {
  readonly application: string;
  readonly operation: string;
  readonly request: {readonly kind: "invocation" | "grant"; readonly digest: Uint8Array};
  readonly target: {readonly id: string; readonly version: string};
  readonly preconditions: Uint8Array | null;
  readonly purpose: string;
  readonly effect: string;
}

export interface Expected {
  readonly documentDigest: Uint8Array;
  readonly attestor: contentAssertion.ExpectedContentAssertion["attestor"];
  readonly issuer: string;
  readonly audience: string;
  readonly purpose: string;
  readonly time: number;
  readonly bounds?: Bounds;
}

export interface Facts extends Statement {
  readonly version: 1;
  readonly assertionDigest: Uint8Array;
  readonly documentDigest: Uint8Array;
  readonly attestorKeyId: string;
  readonly trust: "not_evaluated";
}

function hashGrant(payload: Uint8Array): Uint8Array {
  return sha256(strUtf8("BAP-EFFECT-STATEMENT\0GRANT\0"), payload);
}

export function grantDigest(payload: Uint8Array, limits?: Bounds): Result<Uint8Array> {
  return trying(() => {
    grantTerms(payload, bounds(limits));
    return hashGrant(payload);
  });
}

export function profileDigest(): Uint8Array {
  return sha256(strUtf8(PROFILE));
}

function checkedContent(content: Uint8Array, b: Bounds): Statement {
  const f = members(canonical(content, b));
  closed(f, ["v", "profile", "application", "operation", "purpose", "effect", "preconditions", "request", "target"]);
  check(number(f.get("v")) === 1 && string(f.get("profile")) === PROFILE);
  const application = string(f.get("application")), purpose = string(f.get("purpose"));
  approvalIdentifier(application, b);
  approvalIdentifier(purpose, b);
  const op = string(f.get("operation"));
  operation(op, b);
  const effect = string(f.get("effect"));
  text(effect, resolve(b, "string_bytes"));
  const t = members(f.get("target"));
  closed(t, ["id", "version"]);
  const id = string(t.get("id")), version = string(t.get("version"));
  approvalIdentifier(id, b);
  approvalIdentifier(version, b);
  const r = members(f.get("request"));
  closed(r, ["kind", "digest"]);
  const kind = string(r.get("kind"));
  check(kind === "invocation" || kind === "grant");
  const pre = f.get("preconditions");
  return {application, purpose, operation: op, effect, target: {id, version},
    request: {kind, digest: readDigest(r.get("digest"))}, preconditions: pre?.t === "null" ? null : readDigest(pre)};
}

export function decode(content: Uint8Array, limits?: Bounds): Result<Statement> {
  return trying(() => redactedInspection(checkedContent(content, bounds(limits)), "EffectStatement.Statement"));
}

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

export function verify(raw: Uint8Array, assertion: Uint8Array, content: Uint8Array, expected: Expected): Result<Facts> {
  return trying(() => {
    shape(expected, ["documentDigest", "attestor", "issuer", "audience", "purpose", "time"], "bounds");
    const b = bounds(expected.bounds);
    const {document, terms} = checkedDocument(raw, b);
    const digest = documentDigest(raw);
    artifactHash(expected.documentDigest);
    check(equalBytes(digest, expected.documentDigest));
    const statement = checkedContent(content, b);
    check(statement.application === document.context.application && statement.purpose === expected.purpose);
    const request = document.form.kind === "one_operation" ?
      {kind: "invocation", digest: document.form.invocation} : {kind: "grant", digest: hashGrant(document.grant)};
    check(statement.request.kind === request.kind && equalBytes(statement.request.digest, request.digest));
    const assertionDigest = valueOf(contentAssertion.assertionDigest(assertion, b));
    const entry = document.effects.find(({operation}) => operation === statement.operation);
    check(entry?.kind === "statement" && equalBytes(entry.digest, assertionDigest));
    const signed = valueOf(contentAssertion.verifyAssertion(assertion, {
      attestor: expected.attestor, issuer: expected.issuer, audience: expected.audience,
      subject: terms.grantId, profile: PROFILE, profileDigest: profileDigest(),
      contentDigest: valueOf(contentAssertion.contentDigest(content, b)), now: expected.time, bounds: b,
    }));
    const facts: Facts = {...statement, version: 1, assertionDigest, documentDigest: digest,
      attestorKeyId: signed.attestorKeyId, trust: "not_evaluated"};
    return redacted(facts, "EffectStatement.Facts");
  });
}
