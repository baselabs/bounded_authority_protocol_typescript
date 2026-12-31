import { approvalDocument, base64urlDecode, boundsNew, strUtf8, utf8Str } from "../../src/index.js";
import { certifyCorpus, corpusDir } from "../certification.js";
import { base64url, jcs } from "../digest.js";
import type { Core, VerdictEntry } from "./types.js";
import { readVectorJson, tagged } from "./vector_values.js";

const corpus = "approval-document";
const dir = corpusDir(corpus);
const raw = (value: string) => base64urlDecode(strUtf8(value));
interface Challenge {
  digest: string; case_id: string; revision: number; slot: string; role: string; action: approvalDocument.Challenge["action"]; nonce: string; extra?: unknown;
}
interface Credential {
  credential_id: string; person: string; valid_from: number; valid_before: number | null;
  public_key: { algorithm: "es256"; point: string } | { algorithm: "rs256"; modulus: string; exponent: number };
}
interface AnswerContext extends Omit<Challenge, "digest"> {
  context: approvalDocument.Context; person: string; rp_id: string; origin: string; time: number;
  separation: approvalDocument.ExpectedAnswer["separation"]; credential?: Credential | null;
}
interface Row {
  id: string; surface: "document" | "invocation" | "challenge" | "verify_answer";
  document: string; answer: string; arguments?: unknown; key_id: string; limits?: Readonly<Record<string, number>>;
  grant_payload: string; operation: string; inputs: Challenge; answer_expected: AnswerContext;
}
function challenge(row: Omit<Challenge, "digest">, documentDigest: Uint8Array): approvalDocument.Challenge {
  return { documentDigest, caseId: row.case_id, revision: row.revision, slot: row.slot, role: row.role, action: row.action, nonce: raw(row.nonce) };
}
function credential(row: Credential | null | undefined): approvalDocument.Credential {
  if (!row) return row as unknown as approvalDocument.Credential;
  const key = row.public_key;
  const publicKey: approvalDocument.PublicKey = key.algorithm === "es256" ? { algorithm: "es256", point: raw(key.point) } :
    { algorithm: "rs256", modulus: raw(key.modulus), exponent: key.exponent };
  return { credentialId: raw(row.credential_id), person: row.person, validFrom: row.valid_from, validBefore: row.valid_before, publicKey };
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
      let actual: unknown;
      if (row.surface === "document") {
        const bytes = raw(row.document), bounds = boundsNew(row.limits ?? {});
        const decoded = approvalDocument.decode(bytes, bounds);
        const terms = approvalDocument.decodeGrant(bytes, bounds);
        const digest = approvalDocument.digest(bytes, bounds);
        const input = approvalDocument.grantSigningInput(bytes, row.key_id ?? "issuer-1", bounds);
        if (!decoded.ok || !terms.ok || !digest.ok || !input.ok) {
          if (decoded.ok || terms.ok || digest.ok || input.ok) failures.push(`${entry.id}: inconsistent document route verdicts`);
          actual = { verdict: "invalid" };
        } else {
          docs++;
          const rebuilt = approvalDocument.encode(decoded.value, bounds);
          if (!rebuilt.ok || base64url(rebuilt.value) !== row.document || base64url(raw(utf8Str(input.value.payloadSegment))) !== base64url(decoded.value.grant) || terms.value.grantId !== "grant-1") {
            failures.push(`${entry.id}: document producer or issued grant`);
          }
          const invocation = row.arguments === undefined || row.arguments === null ? undefined : approvalDocument.invocationDigest(decoded.value.grant, "read", tagged(row.arguments), bounds);
          if (invocation && !invocation.ok) failures.push(`${entry.id}: document invocation`);
          actual = { verdict: "valid", digest: base64url(digest.value), grant_payload: base64url(decoded.value.grant),
            signing_input: `${utf8Str(input.value.protectedSegment)}.${utf8Str(input.value.payloadSegment)}`,
            ...(invocation?.ok ? { invocation: base64url(invocation.value) } : {}) };
        }
      } else if (row.surface === "invocation") {
        const result = approvalDocument.invocationDigest(raw(row.grant_payload), row.operation, tagged(row.arguments));
        actual = result.ok ? { verdict: "valid", invocation: base64url(result.value) } : { verdict: "invalid" };
      } else if (row.surface === "challenge") {
        const input = challenge(row.inputs, raw(row.inputs.digest));
        const result = approvalDocument.challenge(Object.hasOwn(row.inputs, "extra") ? { ...input, extra: row.inputs.extra } as approvalDocument.Challenge : input);
        actual = result.ok ? { verdict: "valid", challenge: base64url(result.value) } : { verdict: "invalid" };
      } else {
        const e = row.answer_expected;
        const document = raw(row.document), answer = raw(row.answer);
        const expected = { context: e.context, caseId: e.case_id, revision: e.revision, slot: e.slot, role: e.role, action: e.action,
          nonce: raw(e.nonce), person: e.person, rpId: e.rp_id, origin: e.origin, time: e.time, separation: e.separation, credential: credential(e.credential) };
        const result = approvalDocument.verifyAnswer(document, answer, expected);
        if (!result.ok) actual = { verdict: "invalid" };
        else {
          answers++;
          const facts = result.value;
          const token = approvalDocument.challenge(challenge(e, facts.documentDigest));
          const decoded = approvalDocument.decodeAnswer(answer);
          const rebuilt = decoded.ok ? approvalDocument.encodeAnswer(decoded.value) : decoded;
          if (!token.ok || !rebuilt.ok || base64url(rebuilt.value) !== row.answer || facts.trust !== "not_evaluated") failures.push(`${entry.id}: answer producer or facts`);
          actual = { verdict: "valid", challenge: token.ok ? base64url(token.value) : null,
            facts: { digest: base64url(facts.documentDigest), action: facts.action, sign_count: facts.signCount,
              backup_eligible: facts.backupEligible, backed_up: facts.backedUp } };
        }
      }
      if (jcs(actual) !== jcs(entry.value)) failures.push(`${entry.id}: ${row.surface} verdict or bytes`);
      return [entry.id, actual];
    });
    if (verdicts.length !== 170 || docs !== 17 || answers !== 16) failures.push("approval document case or producer counts");
    return { corpus, summary: [`${corpus}: ${verdicts.length} cases and ${docs + answers} exact producer comparisons`], failures, verdicts };
  },
};
