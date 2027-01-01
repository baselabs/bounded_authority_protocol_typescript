// SPDX-License-Identifier: Apache-2.0
/**
 * Approval documents, revision 2: an exact grant with the digest of the host's own terms.
 * `approvalDocument` supplies the grant payload, invocation digest, challenge and answer encoding,
 * which are the same in both revisions. @module approvalDocumentV2
 */
import { answerFacts, b64, checkedDocumentV2, documentDigest, documentFields, documentWire, expectedAnswerFields, protocolBounds,
  requireApproval, signingInput } from "./approval_document_codec.js";
import type * as approvalDocument from "./approval_document_codec.js";
import type { Bounds } from "./bounds.js";
import type { SigningInput } from "./compact.js";
import { equal as equalBytes } from "./content_assertion_stages.js";
import { artifactHash, shape } from "./detached_artifact_fields.js";
import type * as effectStatement from "./effect_statement.js";
import { verifyStatement } from "./effect_statement_stages.js";
import { trying, type Result } from "./error.js";
import { jcsEncode } from "./jcs.js";
import { assertFactFields, redacted, redactedInspection } from "./redact.js";
import { wireMap as obj, wireText as str } from "./session_policy.js";

/** Canonical approval document with the proposed grant and the digest of the host's terms. */
export interface Document extends approvalDocument.Document {
  /** SHA-256 of the exact terms bytes that the host stores and enforces. */
  readonly termsDigest: Uint8Array;
}

/** Independent answer context and the digest the host computes from its own stored terms. */
export interface ExpectedAnswer extends approvalDocument.ExpectedAnswer {
  /** SHA-256 of the host's stored terms, never copied from the document. */
  readonly termsDigest: Uint8Array;
}

/** Redacted facts binding an authenticated answer to the grant and the host's terms. */
export interface AnswerFacts extends Omit<approvalDocument.AnswerFacts, "version"> {
  /** Approval document revision. */
  readonly version: 2;
  /** Terms digest that the answer covers. */
  readonly termsDigest: Uint8Array;
}

function requireTerms(expected: Uint8Array, approved: Uint8Array): void {
  artifactHash(expected);
  requireApproval(equalBytes(expected, approved));
}

/**
 * Encodes one complete revision 2 approval document in canonical bytes.
 * @category Approval documents
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { approvalDocumentV2 } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(approvalDocumentV2.encode({} as approvalDocumentV2.Document), { ok: false });
 * ```
 */
export function encode(document: Document, limits?: Bounds): Result<Uint8Array> {
  return trying(() => {
    const b = protocolBounds(limits);
    assertFactFields(document, [...documentFields, "termsDigest"]);
    artifactHash(document.termsDigest);
    const encoded = jcsEncode(obj({...documentWire(document, 2, b), terms_digest: str(b64(document.termsDigest))}), b);
    checkedDocumentV2(encoded, b);
    return encoded;
  });
}

/**
 * Decodes a canonical revision 2 approval document. Revision 1 documents are refused.
 * @category Approval documents
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { approvalDocumentV2 } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(approvalDocumentV2.decode(new Uint8Array()), { ok: false });
 * ```
 */
export function decode(raw: Uint8Array, limits?: Bounds): Result<Document> {
  return trying(() => {
    const {document, termsDigest} = checkedDocumentV2(raw, protocolBounds(limits));
    return redactedInspection({...document, termsDigest}, "ApprovalDocument.V2.Document");
  });
}

/**
 * Reads the standard grant claims and typed operation selectors from a revision 2 document.
 * @category Approval documents
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { approvalDocumentV2 } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(approvalDocumentV2.decodeGrant(new Uint8Array()), { ok: false });
 * ```
 */
export function decodeGrant(raw: Uint8Array, limits?: Bounds): Result<approvalDocument.GrantTerms> {
  return trying(() => redactedInspection(checkedDocumentV2(raw, protocolBounds(limits)).terms, "ApprovalDocument.GrantTerms"));
}

/**
 * Hashes the exact canonical revision 2 document for its approval challenge.
 * @category Approval documents
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { approvalDocumentV2 } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(approvalDocumentV2.digest(new Uint8Array()), { ok: false });
 * ```
 */
export function digest(raw: Uint8Array, limits?: Bounds): Result<Uint8Array> {
  return trying(() => {
    checkedDocumentV2(raw, protocolBounds(limits));
    return documentDigest(raw);
  });
}

/**
 * Builds an issuer header for the unchanged grant payload when the document carries the host's terms digest.
 * @category Approval documents
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { approvalDocumentV2 } from "@bounded-authority-protocol/verifier";
 * const termsDigest = new Uint8Array(32).fill(1);
 * assert.deepEqual(approvalDocumentV2.grantSigningInput(new Uint8Array(), termsDigest, "issuer-key"), { ok: false });
 * ```
 */
export function grantSigningInput(raw: Uint8Array, termsDigest: Uint8Array, kid: string, limits?: Bounds): Result<SigningInput> {
  return trying(() => {
    const b = protocolBounds(limits);
    const checked = checkedDocumentV2(raw, b);
    requireTerms(termsDigest, checked.termsDigest);
    return signingInput(checked, kid, b);
  });
}

/**
 * Verifies an approve or refuse answer against a trusted passkey, its ceremony and the host's terms digest.
 * @category Approval documents
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { approvalDocumentV2 } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(approvalDocumentV2.verifyAnswer(new Uint8Array(), new Uint8Array(), {} as approvalDocumentV2.ExpectedAnswer), { ok: false });
 * ```
 */
export function verifyAnswer(raw: Uint8Array, answer: Uint8Array, expected: ExpectedAnswer): Result<AnswerFacts> {
  return trying(() => {
    shape(expected, [...expectedAnswerFields, "termsDigest"], "bounds");
    const b = protocolBounds(expected.bounds);
    const checked = checkedDocumentV2(raw, b);
    requireTerms(expected.termsDigest, checked.termsDigest);
    const facts: AnswerFacts = {...answerFacts(2, raw, checked, answer, expected, b), termsDigest: checked.termsDigest};
    return redacted(facts, "ApprovalDocument.V2.AnswerFacts");
  });
}

/**
 * Verifies one effect statement against a revision 2 document. The expected document digest covers the terms.
 * @category Approval documents
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { approvalDocumentV2, type effectStatement } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(approvalDocumentV2.verifyEffectStatement(new Uint8Array(), new Uint8Array(), new Uint8Array(), {} as effectStatement.Expected), { ok: false });
 * ```
 */
export function verifyEffectStatement(raw: Uint8Array, assertion: Uint8Array, content: Uint8Array,
  expected: effectStatement.Expected): Result<effectStatement.Facts> {
  return trying(() => verifyStatement(checkedDocumentV2, raw, assertion, content, expected));
}
