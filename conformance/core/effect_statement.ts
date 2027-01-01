import { approvalDocument, base64urlDecode, effectStatement, strUtf8, type Result } from "../../src/index.js";
import { certifyCorpus, corpusDir } from "../certification.js";
import { base64url, jcs } from "../digest.js";
import type { Core, VerdictEntry } from "./types.js";

const corpus = "effect-statement";
const dir = corpusDir(corpus);
const raw = (value: string) => base64urlDecode(strUtf8(value));
export interface StatementRow {
  document: string; assertion: string; content: string;
  statement_expected: { document_digest: string; issuer: string; audience: string; purpose: string; time: number;
    attestor: { key_id: string; public_key: string; valid_from: number; valid_before: number | null } };
}

/** Runs one statement case through the verifier and decoder of one document revision. */
export function statementOutcome(row: StatementRow, verify: typeof effectStatement.verify,
  decode: (raw: Uint8Array) => Result<approvalDocument.Document>, fail: (message: string) => void): Record<string, unknown> {
  const document = raw(row.document), content = raw(row.content);
  const e = row.statement_expected, key = e.attestor;
  const result = verify(document, strUtf8(row.assertion), content, { documentDigest: raw(e.document_digest), issuer: e.issuer,
    audience: e.audience, purpose: e.purpose, time: e.time, attestor: { keyId: key.key_id, publicKey: raw(key.public_key),
      validFrom: key.valid_from, validBefore: key.valid_before } });
  if (!result.ok) return { verdict: "invalid" };
  const facts = result.value;
  const decoded = effectStatement.decode(content), doc = decode(document);
  const encoded = decoded.ok ? effectStatement.encode(decoded.value) : decoded;
  const digest = doc.ok ? effectStatement.grantDigest(doc.value.grant) : doc;
  if (!encoded.ok || base64url(encoded.value) !== row.content || !digest.ok || facts.trust !== "not_evaluated") fail("effect producer or facts");
  return { verdict: "valid", assertion_digest: base64url(facts.assertionDigest), document_digest: base64url(facts.documentDigest),
    key_id: facts.attestorKeyId, profile_digest: base64url(effectStatement.profileDigest()), grant_digest: digest.ok ? base64url(digest.value) : null };
}

export const core: Core = {
  corpus, dir,
  run(source) {
    const certificate = certifyCorpus(source, dir);
    const failures: string[] = [];
    let controls = 0;
    const verdicts = certificate.cases.map((entry): VerdictEntry => {
      const actual = statementOutcome(entry.data as unknown as StatementRow, effectStatement.verify, approvalDocument.decode,
        message => failures.push(`${entry.id}: ${message}`));
      if (actual.verdict === "valid") controls++;
      if (jcs(actual) !== jcs(entry.value)) failures.push(`${entry.id}: effect statement result`);
      return [entry.id, actual];
    });
    if (verdicts.length !== 24 || controls !== 3) failures.push("effect statement case or producer count");
    return { corpus, summary: [`${corpus}: ${verdicts.length} cases and ${controls} exact producer comparisons`], failures, verdicts };
  },
};
