import { base64urlDecode, budgetAssertion, strUtf8, utf8Str, type HistoricalPublicKey } from "../../src/index.js";
import { certifyCorpus, corpusDir } from "../certification.js";
import { jcs } from "../digest.js";
import type { Core, VerdictEntry } from "./types.js";

const corpus = "budget-assertion";
const dir = corpusDir(corpus);
interface Key {
  key_id: string; public_key: string; valid_from: number; valid_before: number | "unbounded";
}
interface Context { issuer: string; audience: string; min_seq: number; now: number }
interface Profile { expected: Context; canonical_header: string; canonical_payload: string }
interface Row { compact: string; grant: string; root_keys: Key[]; expected_overrides: Partial<Context> }
const raw = (value: string) => base64urlDecode(strUtf8(value));

function root(value: Key): HistoricalPublicKey {
  return { keyId: value.key_id, publicKey: raw(value.public_key), validFrom: value.valid_from,
    validBefore: value.valid_before === "unbounded" ? null : value.valid_before };
}

export const core: Core = {
  corpus, dir,
  run(source) {
    const certificate = certifyCorpus(source, dir);
    const profile = JSON.parse(utf8Str(source.read(`${dir}/profile.json`))) as Profile;
    const failures: string[] = [];
    let positives = 0;
    const verdicts = certificate.cases.map((entry): VerdictEntry => {
      const row = entry.data as unknown as Row;
      const compact = strUtf8(row.compact);
      const expected = { ...profile.expected, ...row.expected_overrides };
      const decoded = budgetAssertion.decode(compact);
      const verified = budgetAssertion.verify(compact, strUtf8(row.grant), { rootKeys: row.root_keys.map(root),
        issuer: expected.issuer, audience: expected.audience, minSeq: expected.min_seq, now: expected.now });
      const outcome = { decode: decoded.ok, verify: verified.ok };
      if (jcs(outcome) !== jcs(entry.value)) failures.push(`${entry.id}: decode or verify`);
      if (verified.ok && decoded.ok) {
        positives++;
        const { facts, amount } = { facts: verified.value, amount: decoded.value.cap - decoded.value.spent };
        const exact = budgetAssertion.headroom(compact, facts, amount);
        const exceeded = budgetAssertion.headroom(compact, facts, amount + 1);
        if (!exact.ok || exact.value !== 0 || exceeded.ok || exceeded.error !== "exceeded" || facts.trust !== "not_evaluated" ||
          ["cap", "currency", "spent"].some(field => Object.hasOwn(facts, field))) failures.push(`${entry.id}: headroom or facts`);
      }
      if (entry.id === "valid" && decoded.ok) {
        const { verification: _verification, ...assertion } = decoded.value;
        const input = budgetAssertion.signingInput(assertion);
        if (!input.ok || utf8Str(raw(utf8Str(input.value.protectedSegment))) !== profile.canonical_header ||
          utf8Str(raw(utf8Str(input.value.payloadSegment))) !== profile.canonical_payload) failures.push(`${entry.id}: canonical signing bytes`);
        if (input.ok) {
          const assembled = budgetAssertion.assembleCompact(input.value, raw(row.compact.split(".")[2]!));
          if (!assembled.ok || utf8Str(assembled.value) !== row.compact) failures.push(`${entry.id}: compact assembly`);
        }
      }
      return [entry.id, outcome];
    });
    if (verdicts.length !== 87 || positives !== 7) failures.push("budget assertion count or positive coverage");
    return { corpus, summary: [`${corpus}: ${verdicts.length} cases, ${positives} headroom checks and one producer comparison`], failures, verdicts };
  },
};
