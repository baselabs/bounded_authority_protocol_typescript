import { base64urlDecode, budgetAssertion, decodeGrant, delegation, offlineGrant, strUtf8, utf8Str, v2, v3 } from "../../src/index.js";
import { certifyCorpus, corpusDir } from "../certification.js";
import { base64url, hash64, jcs } from "../digest.js";
import { CoreAbort, type Core, type VerdictEntry } from "./types.js";

const corpus = "delegated-grant";
const dir = corpusDir(corpus);
const raw = (value: string) => base64urlDecode(strUtf8(value));
interface Context {
  issuer: string; audience: string; max_depth: number; max_withdrawal_age: number; evaluation_time: number; clock_skew: number;
}
interface Profile { expected: Context; root_public_key: string }
interface Row {
  grants: string[]; proof: string; withdrawal_assertion: string; withdrawal_content: string; expected_overrides: Partial<Context>;
}
interface BudgetRow {
  parent_assertion: string; parent_grant: string; child_assertion: string; child_grant: string;
  expected_overrides: Partial<{ issuer: string; audience: string; parent_min_seq: number; child_min_seq: number; now: number }>;
}

export const core: Core = {
  corpus, dir,
  run(source) {
    const certificate = certifyCorpus(source, dir);
    const profile = JSON.parse(utf8Str(source.read(`${dir}/profile.json`))) as Profile;
    const rootKeys = [{ keyId: "root", publicKey: raw(profile.root_public_key), validFrom: 0, validBefore: null }];
    const first = certificate.cases.find(entry => entry.file === "cases.json");
    if (!first) throw new CoreAbort(corpus, "missing signed chain control");
    const parentCompact = strUtf8((first.data as unknown as Row).grants[0]!);
    const failures: string[] = [];
    let envelopes = 0;
    let links = 0;
    let decodes = 0;
    const verdicts = certificate.cases.map((entry): VerdictEntry => {
      if (entry.file === "decode.json") {
        decodes++;
        const compact = strUtf8(entry.data.compact as string);
        const result = delegation.decodeGrant(compact);
        const actual = { decode: result.ok };
        if (jcs(actual) !== jcs(entry.value)) failures.push(`${entry.id}: decode verdict`);
        if ([decodeGrant, v2.decodeGrant, v3.decodeGrant, offlineGrant.decodeGrant].some(decode => decode(compact).ok)) failures.push(`${entry.id}: grant profile isolation`);
        if (entry.id === "valid" && result.ok) {
          const { grant, signerPublicKey, depth, limits } = result.value;
          const input = delegation.grantSigningInput({ parentCompact, signerPublicKey, depth, offline: limits, issuer: grant.issuer, grantId: grant.grantId,
            audiences: grant.audiences, holderThumbprint: base64url(grant.holderThumbprint), operations: grant.operations.map(op => ({ name: op.name, selectors: [...op.selectors] })),
            issuedAt: grant.issuedAt, notBefore: grant.notBefore, expiresAt: grant.expiresAt });
          const [h, p, s] = utf8Str(compact).split(".");
          if (!input.ok || utf8Str(input.value.protectedSegment) !== h || utf8Str(input.value.payloadSegment) !== p) failures.push(`${entry.id}: producer signing bytes`);
          if (input.ok) {
            const assembled = delegation.assembleCompact(input.value, raw(s!));
            if (!assembled.ok || utf8Str(assembled.value) !== utf8Str(compact)) failures.push(`${entry.id}: producer compact bytes`);
          }
        }
        return [entry.id, actual];
      }
      if (entry.file === "budget-links.json") {
        links++;
        const row = entry.data as unknown as BudgetRow;
        const e = { issuer: "issuer", audience: "A", parent_min_seq: 3, child_min_seq: 3, now: 200, ...row.expected_overrides };
        const outcome = { verify: budgetAssertion.verifyLink({ parentGrant: strUtf8(row.parent_grant), childGrant: strUtf8(row.child_grant),
          parentAssertion: strUtf8(row.parent_assertion), childAssertion: strUtf8(row.child_assertion) },
        { rootKeys, issuer: e.issuer, audience: e.audience, parentMinSeq: e.parent_min_seq, childMinSeq: e.child_min_seq, now: e.now }).ok };
        if (jcs(outcome) !== jcs(entry.value)) failures.push(`${entry.id}: budget attenuation`);
        return [entry.id, outcome];
      }
      const row = entry.data as unknown as Row;
      const e = { ...profile.expected, ...row.expected_overrides };
      const chain = { grants: row.grants.map(strUtf8), withdrawalAssertion: strUtf8(row.withdrawal_assertion), withdrawalContent: raw(row.withdrawal_content) };
      const expected = { rootKeys, issuer: e.issuer, audience: e.audience, maxDepth: e.max_depth, maxWithdrawalAge: e.max_withdrawal_age,
        evaluationTime: e.evaluation_time, clockSkew: e.clock_skew };
      const result = delegation.checkChain(chain, expected);
      const outcome = { verify: result.ok };
      if (jcs(outcome) !== jcs(entry.value)) failures.push(`${entry.id}: delegated chain`);
      if (result.ok) {
        const { rootDigest, leafDigest, offlinePath } = result.value;
        const rebuilt = delegation.withdrawalContent(rootDigest, Array.from({ length: (chain.withdrawalContent.length - 32) / 32 },
          (_, i) => chain.withdrawalContent.subarray((i + 1) * 32, (i + 2) * 32)));
        if (base64url(rootDigest) !== hash64(chain.grants[0]!) || base64url(leafDigest) !== hash64(chain.grants[chain.grants.length - 1]!) ||
          (offlinePath !== null && (offlinePath.length !== chain.grants.length || offlinePath.some((path, i) => base64url(path.digest) !== hash64(chain.grants[i]!)))) ||
          !rebuilt.ok || base64url(rebuilt.value) !== base64url(chain.withdrawalContent)) failures.push(`${entry.id}: counter path or withdrawal bytes`);
        if (delegation.checkChain(chain, { ...expected, rootKeys: [{ ...rootKeys[0]!, validFrom: 101 }] }).ok) failures.push(`${entry.id}: root issuance window`);
        const checked = delegation.checkEnvelope(chain, strUtf8(row.proof), expected, { method: "POST", targetUri: "https://endpoint.example/accept",
          invocationId: "123e4567-e89b-42d3-a456-426614174000", operation: "accept", castArguments: { t: "object", v: new Map([["amount", { t: "int", v: 10 }]]) },
          proofMaxAge: 60, nonce: { kind: "not_required" } });
        if (!checked.ok || checked.value.chain.authorization !== "not_evaluated" || checked.value.envelope.authorization !== "not_evaluated") failures.push(`${entry.id}: signed leaf envelope`);
        envelopes++;
      }
      return [entry.id, outcome];
    });
    if (verdicts.length !== 90 || envelopes !== 8 || links !== 8 || decodes !== 31) failures.push("delegation case count or positive coverage");
    return { corpus, summary: [`${corpus}: ${verdicts.length} cases, ${envelopes} signed leaf envelopes, and one producer comparison`], failures, verdicts };
  },
};
