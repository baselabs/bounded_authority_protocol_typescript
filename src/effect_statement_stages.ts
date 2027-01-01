// SPDX-License-Identifier: Apache-2.0
// Statement checks shared by the approval document revisions.
import { approvalIdentifier, canonical, closed, documentDigest, members, protocolBounds, readDigest, type CheckedDocument } from "./approval_document_codec.js";
import { resolve, type Bounds } from "./bounds.js";
import * as contentAssertion from "./content_assertion.js";
import { equal as equalBytes, int as number, string } from "./content_assertion_stages.js";
import { artifactHash, operation, shape } from "./detached_artifact_fields.js";
import { sha256 } from "./ed25519.js";
import type { Expected, Facts, Statement } from "./effect_statement.js";
import { assert, type Result } from "./error.js";
import { strUtf8, type Tagged } from "./json.js";
import { redacted } from "./redact.js";
import { text } from "./session_policy.js";

export const int = (value: number): Tagged => ({ t: "int", v: value });
function check(condition: unknown): asserts condition {
  assert(condition, "effect statement: invalid member or binding");
}
function valueOf<T>(r: Result<T>): T {
  check(r.ok);
  return r.value;
}

export const PROFILE = "io.bounded-authority/effect-statement";

export function hashGrant(payload: Uint8Array): Uint8Array {
  return sha256(strUtf8("BAP-EFFECT-STATEMENT\0GRANT\0"), payload);
}

export function checkedContent(content: Uint8Array, b: Bounds): Statement {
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

export function verifyStatement(read: (raw: Uint8Array, b: Bounds) => CheckedDocument, raw: Uint8Array, assertion: Uint8Array,
  content: Uint8Array, expected: Expected): Facts {
  shape(expected, ["documentDigest", "attestor", "issuer", "audience", "purpose", "time"], "bounds");
  const b = protocolBounds(expected.bounds);
  const {document, terms} = read(raw, b);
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
    subject: terms.grantId, profile: PROFILE, profileDigest: sha256(strUtf8(PROFILE)),
    contentDigest: valueOf(contentAssertion.contentDigest(content, b)), now: expected.time, bounds: b,
  }));
  const facts: Facts = {...statement, version: 1, assertionDigest, documentDigest: digest,
    attestorKeyId: signed.attestorKeyId, trust: "not_evaluated"};
  return redacted(facts, "EffectStatement.Facts");
}
