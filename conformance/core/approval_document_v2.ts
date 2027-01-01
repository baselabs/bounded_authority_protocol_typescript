// Approval document revision 2, with the revision 1 cases that prove each revision refuses the other's documents.
import { approvalDocument, approvalDocumentV2, base64urlDecode, effectStatement, strUtf8, utf8Str } from "../../src/index.js";
import { certifyCorpus, corpusDir } from "../certification.js";
import { base64url, jcs } from "../digest.js";
import { answerOutcome, challenge, documentOutcome, expectedAnswer, type AnswerContext, type Challenge, type DocumentRow, type Revision } from "./approval_document.js";
import { statementOutcome, type StatementRow } from "./effect_statement.js";
import type { Core, VerdictEntry } from "./types.js";
import { readVectorJson } from "./vector_values.js";

const corpus = "approval-document-v2";
const dir = corpusDir(corpus);
const raw = (value: string) => base64urlDecode(strUtf8(value));
interface Row extends DocumentRow, StatementRow {
  id: string; answer: string; inputs: Challenge; terms_digest: string | null; answer_expected: AnswerContext & { terms_digest?: string };
  surface: "document" | "signing_input" | "verify_answer" | "verify_effect" | "revision_1_document" | "revision_1_answer" | "revision_1_effect";
}
const terms = (value: string | null | undefined) => typeof value === "string" ? raw(value) : value as unknown as Uint8Array;

function execute(row: Row, fail: (message: string) => void): Record<string, unknown> {
  switch (row.surface) {
    case "document": {
      const revision: Revision<approvalDocumentV2.Document> = { ...approvalDocumentV2,
        grantSigningInput: (bytes, kid, limits) => approvalDocumentV2.grantSigningInput(bytes, terms(row.terms_digest), kid, limits) };
      const outcome = documentOutcome(row, revision, fail);
      if (outcome.verdict !== "valid") return outcome;
      const decoded = approvalDocumentV2.decode(raw(row.document));
      const token = approvalDocument.challenge(challenge(row.inputs, raw(String(outcome.digest))));
      return { ...outcome, challenge: token.ok ? base64url(token.value) : null,
        terms_digest: decoded.ok ? base64url(decoded.value.termsDigest) : null };
    }
    case "signing_input": {
      // The document decodes in every signing case, so only the supplied terms digest can refuse.
      if (!approvalDocumentV2.decode(raw(row.document)).ok) fail("signing document");
      const input = approvalDocumentV2.grantSigningInput(raw(row.document), terms(row.terms_digest), row.key_id!);
      return input.ok ? { verdict: "valid", signing_input: `${utf8Str(input.value.protectedSegment)}.${utf8Str(input.value.payloadSegment)}` } :
        { verdict: "invalid" };
    }
    case "verify_answer": {
      const expected = { ...expectedAnswer(row.answer_expected), termsDigest: terms(row.answer_expected.terms_digest) };
      const result = approvalDocumentV2.verifyAnswer(raw(row.document), raw(row.answer), expected);
      if (result.ok && result.value.version !== 2) fail("answer version");
      return answerOutcome(row, result, fail);
    }
    case "verify_effect":
      return statementOutcome(row, approvalDocumentV2.verifyEffectStatement, approvalDocumentV2.decode, fail);
    case "revision_1_document":
      return documentOutcome(row, approvalDocument, fail);
    case "revision_1_answer":
      return answerOutcome(row, approvalDocument.verifyAnswer(raw(row.document), raw(row.answer), expectedAnswer(row.answer_expected)), fail);
    case "revision_1_effect":
      return statementOutcome(row, effectStatement.verify, approvalDocument.decode, fail);
    default:
      fail("unknown surface");
      return {};
  }
}

export const core: Core = {
  corpus, dir,
  run(source) {
    const certificate = certifyCorpus(source, dir);
    const inputs = readVectorJson(source.read(`${dir}/cases.json`)) as Row[];
    const byId = new Map(inputs.map(row => [row.id, row]));
    const failures: string[] = [];
    let valid = 0;
    const verdicts = certificate.cases.map((entry): VerdictEntry => {
      const row = byId.get(entry.id)!;
      const fail = (message: string) => { failures.push(`${entry.id}: ${message}`); };
      const actual = execute(row, fail);
      if (actual.verdict === "valid") valid++;
      if (jcs(actual) !== jcs(entry.value)) fail(`${row.surface} verdict or bytes`);
      return [entry.id, actual];
    });
    if (verdicts.length !== 193 || valid !== 48) failures.push("approval document revision 2 case counts");
    return { corpus, summary: [`${corpus}: ${verdicts.length} cases and ${valid} exact comparisons`], failures, verdicts };
  },
};
