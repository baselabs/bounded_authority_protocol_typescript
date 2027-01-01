import { approvalDocument, base64urlDecode, boundsNew, strUtf8, utf8Str, type Bounds, type Result } from "../../src/index.js";
import { certifyCorpus, corpusDir } from "../certification.js";
import { base64url, jcs } from "../digest.js";
import type { Core, VerdictEntry } from "./types.js";
import { readVectorJson, tagged } from "./vector_values.js";

const corpus = "approval-document";
const dir = corpusDir(corpus);
const raw = (value: string) => base64urlDecode(strUtf8(value));
export interface Challenge {
  digest: string; case_id: string; revision: number; slot: string; role: string; action: approvalDocument.Challenge["action"]; nonce: string; extra?: unknown;
}
interface Credential {
  credential_id: string; person: string; valid_from: number; valid_before: number | null;
  public_key: { algorithm: "es256"; point: string } | { algorithm: "rs256"; modulus: string; exponent: number };
}
export interface AnswerContext extends Omit<Challenge, "digest"> {
  context: approvalDocument.Context; person: string; rp_id: string; origin: string; time: number;
  separation: approvalDocument.ExpectedAnswer["separation"]; credential?: Credential | null;
}
export interface DocumentRow {
  document: string; arguments?: unknown; key_id?: string; limits?: Readonly<Record<string, number>>;
}
interface Row extends DocumentRow {
  id: string; surface: "document" | "invocation" | "challenge" | "verify_answer"; answer: string;
  grant_payload: string; operation: string; inputs: Challenge; answer_expected: AnswerContext;
}
/** The functions of one document revision that read a whole document. */
export interface Revision<D extends approvalDocument.Document> {
  decode(raw: Uint8Array, limits: Bounds): Result<D>;
  decodeGrant(raw: Uint8Array, limits: Bounds): Result<approvalDocument.GrantTerms>;
  digest(raw: Uint8Array, limits: Bounds): Result<Uint8Array>;
  encode(document: D, limits: Bounds): Result<Uint8Array>;
  grantSigningInput(raw: Uint8Array, kid: string, limits: Bounds): ReturnType<typeof approvalDocument.grantSigningInput>;
}
type Fail = (message: string) => void;

export function challenge(row: Omit<Challenge, "digest">, documentDigest: Uint8Array): approvalDocument.Challenge {
  return { documentDigest, caseId: row.case_id, revision: row.revision, slot: row.slot, role: row.role, action: row.action, nonce: raw(row.nonce) };
}
function credential(row: Credential | null | undefined): approvalDocument.Credential {
  if (!row) return row as unknown as approvalDocument.Credential;
  const key = row.public_key;
  const publicKey: approvalDocument.PublicKey = key.algorithm === "es256" ? { algorithm: "es256", point: raw(key.point) } :
    { algorithm: "rs256", modulus: raw(key.modulus), exponent: key.exponent };
  return { credentialId: raw(row.credential_id), person: row.person, validFrom: row.valid_from, validBefore: row.valid_before, publicKey };
}
export function expectedAnswer(e: AnswerContext): approvalDocument.ExpectedAnswer {
  return { context: e.context, caseId: e.case_id, revision: e.revision, slot: e.slot, role: e.role, action: e.action,
    nonce: raw(e.nonce), person: e.person, rpId: e.rp_id, origin: e.origin, time: e.time, separation: e.separation, credential: credential(e.credential) };
}

export function documentOutcome<D extends approvalDocument.Document>(row: DocumentRow, revision: Revision<D>, fail: Fail): Record<string, unknown> {
  const bytes = raw(row.document), bounds = boundsNew(row.limits ?? {});
  const decoded = revision.decode(bytes, bounds);
  const terms = revision.decodeGrant(bytes, bounds);
  const digest = revision.digest(bytes, bounds);
  const input = revision.grantSigningInput(bytes, row.key_id ?? "issuer-1", bounds);
  if (!decoded.ok || !terms.ok || !digest.ok || !input.ok) {
    if (decoded.ok || terms.ok || digest.ok || input.ok) fail("inconsistent document route verdicts");
    return { verdict: "invalid" };
  }
  const rebuilt = revision.encode(decoded.value, bounds);
  if (!rebuilt.ok || base64url(rebuilt.value) !== row.document || base64url(raw(utf8Str(input.value.payloadSegment))) !== base64url(decoded.value.grant) || terms.value.grantId !== "grant-1") {
    fail("document producer or issued grant");
  }
  const invocation = row.arguments === undefined || row.arguments === null ? undefined : approvalDocument.invocationDigest(decoded.value.grant, "read", tagged(row.arguments), bounds);
  if (invocation && !invocation.ok) fail("document invocation");
  return { verdict: "valid", digest: base64url(digest.value), grant_payload: base64url(decoded.value.grant),
    signing_input: `${utf8Str(input.value.protectedSegment)}.${utf8Str(input.value.payloadSegment)}`,
    ...(invocation?.ok ? { invocation: base64url(invocation.value) } : {}) };
}

export function answerOutcome(row: { answer: string; answer_expected: AnswerContext },
  result: Result<Omit<approvalDocument.AnswerFacts, "version"> & { readonly termsDigest?: Uint8Array }>, fail: Fail): Record<string, unknown> {
  if (!result.ok) return { verdict: "invalid" };
  const facts = result.value;
  const token = approvalDocument.challenge(challenge(row.answer_expected, facts.documentDigest));
  const decoded = approvalDocument.decodeAnswer(raw(row.answer));
  const rebuilt = decoded.ok ? approvalDocument.encodeAnswer(decoded.value) : decoded;
  if (!token.ok || !rebuilt.ok || base64url(rebuilt.value) !== row.answer || facts.trust !== "not_evaluated") fail("answer producer or facts");
  return { verdict: "valid", challenge: token.ok ? base64url(token.value) : null,
    facts: { digest: base64url(facts.documentDigest), action: facts.action, sign_count: facts.signCount,
      backup_eligible: facts.backupEligible, backed_up: facts.backedUp,
      ...(facts.termsDigest === undefined ? {} : { terms_digest: base64url(facts.termsDigest) }) } };
}

export const core: Core = {
  corpus, dir,
  run(source) {
    const certificate = certifyCorpus(source, dir);
    const inputs = readVectorJson(source.read(`${dir}/cases.json`)) as Row[];
    const byId = new Map(inputs.map(row => [row.id, row]));
    const failures: string[] = [];
    let docs = 0, answers = 0;
    const verdicts = certificate.cases.map((entry): VerdictEntry => {
      const row = byId.get(entry.id)!;
      const fail: Fail = message => failures.push(`${entry.id}: ${message}`);
      let actual: Record<string, unknown>;
      if (row.surface === "document") {
        actual = documentOutcome(row, approvalDocument, fail);
        if (actual.verdict === "valid") docs++;
      } else if (row.surface === "invocation") {
        const result = approvalDocument.invocationDigest(raw(row.grant_payload), row.operation, tagged(row.arguments));
        actual = result.ok ? { verdict: "valid", invocation: base64url(result.value) } : { verdict: "invalid" };
      } else if (row.surface === "challenge") {
        const input = challenge(row.inputs, raw(row.inputs.digest));
        const result = approvalDocument.challenge(Object.hasOwn(row.inputs, "extra") ? { ...input, extra: row.inputs.extra } as approvalDocument.Challenge : input);
        actual = result.ok ? { verdict: "valid", challenge: base64url(result.value) } : { verdict: "invalid" };
      } else {
        const result = approvalDocument.verifyAnswer(raw(row.document), raw(row.answer), expectedAnswer(row.answer_expected));
        actual = answerOutcome(row, result, fail);
        if (result.ok) answers++;
      }
      if (jcs(actual) !== jcs(entry.value)) fail(`${row.surface} verdict or bytes`);
      return [entry.id, actual];
    });
    if (verdicts.length !== 170 || docs !== 17 || answers !== 16) failures.push("approval document case or producer counts");
    return { corpus, summary: [`${corpus}: ${verdicts.length} cases and ${docs + answers} exact producer comparisons`], failures, verdicts };
  },
};
