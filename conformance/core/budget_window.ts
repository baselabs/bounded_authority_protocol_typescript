import { base64urlDecode, boundsNew, budgetAssertion, budgetWindow, contentAssertion, decodeGrant, decodeLocalLoopbackHttpProof,
  roleAttestation, signedResponse, strUtf8, utf8Str, v2, v3, type Bounds } from "../../src/index.js";
import { trying } from "../../src/error.js";
import { certifyCorpus, corpusDir } from "../certification.js";
import { base64url, hash64, jcs } from "../digest.js";
import type { Core, VerdictEntry } from "./types.js";
import { readVectorJson } from "./vector_values.js";

const corpus = "budget-window";
const dir = corpusDir(corpus);
const raw = (value: string) => base64urlDecode(strUtf8(value));
const verdict = (ok: boolean) => ok ? "valid" : "invalid";
const legacy = { v1_grant: decodeGrant, v2_grant: v2.decodeGrant, v3_grant: v3.decodeGrant, loopback: decodeLocalLoopbackHttpProof,
  role_attestation: roleAttestation.decodeAttestation, content_assertion: contentAssertion.decodeAssertion, signed_response: signedResponse.decodeResponse };
interface ExpectedContext {
  issuer: string; audience: string; budget: string; unit: string; grant_digest: string; min_seq: number; max_age: number; now: number;
  attestor_key_id?: string; attestor_public_key?: string; attestor_valid_from?: number; attestor_valid_before?: number | "unbounded";
}
interface Profile {
  attestors: Record<string, { key_id: string; public_key: string; valid_from: number; valid_before: number | "unbounded" }>;
  grants: Record<string, { grant: string; proof: string }>;
  expected: ExpectedContext;
}
interface RecordInput {
  compact?: string; attestation?: string; attestor?: string; expected_overrides?: Partial<ExpectedContext>;
  facts_overrides?: { digest?: string; trust?: "not_evaluated"; verification?: "signature_and_window"; allot?: number }; use_decoded?: boolean;
}
interface Row extends RecordInput {
  id: string; draw: number; bounds?: Readonly<Record<string, number>>; legacy_accepts?: string[]; a: RecordInput; b: RecordInput;
  predecessor: RecordInput; successor: RecordInput; input: { bounds: Readonly<Record<string, number>>; grant?: string; compact?: string };
}

function expected(profile: Profile, input: RecordInput, bounds: Bounds): budgetWindow.ExpectedBudgetWindow {
  const e = { ...profile.expected, ...input.expected_overrides };
  const key = profile.attestors[input.attestor ?? "primary"]!;
  const until = e.attestor_valid_before ?? key.valid_before;
  return { issuer: e.issuer, audience: e.audience, budget: e.budget, unit: e.unit, grantDigest: raw(e.grant_digest), minSeq: e.min_seq,
    maxAge: e.max_age, now: e.now, bounds, attestor: { keyId: e.attestor_key_id ?? key.key_id, publicKey: raw(e.attestor_public_key ?? key.public_key),
      validFrom: e.attestor_valid_from ?? key.valid_from, validBefore: until === "unbounded" ? null : until } };
}

function facts(profile: Profile, row: RecordInput): budgetWindow.BudgetWindowFacts | undefined {
  const compact = strUtf8(row.compact ?? row.attestation!);
  if (row.use_decoded) {
    const decoded = budgetWindow.decodeAttestation(compact);
    return decoded.ok ? decoded.value as unknown as budgetWindow.BudgetWindowFacts : undefined;
  }
  const verified = budgetWindow.verifyAttestation(compact, expected(profile, row, boundsNew()));
  if (!verified.ok) return undefined;
  if (!row.facts_overrides) return verified.value;
  const { digest, ...changes } = row.facts_overrides;
  return { ...verified.value, ...changes, ...(digest === undefined ? {} : { digest: raw(digest) }) };
}

export const core: Core = {
  corpus, dir,
  run(source) {
    const certificate = certifyCorpus(source, dir);
    const profile = JSON.parse(utf8Str(source.read(`${dir}/profile.json`))) as Profile;
    const files = new Map<string, Map<string, Row>>();
    const failures: string[] = [];
    let producers = 0;
    const verdicts = certificate.cases.map((entry): VerdictEntry => {
      if (!files.has(entry.file)) {
        const sourceRows = readVectorJson(source.read(`${dir}/${entry.file}`)) as Row[];
        files.set(entry.file, new Map(sourceRows.map(row => [row.id, row])));
      }
      const row = files.get(entry.file)!.get(entry.id)!;
      let actual: unknown;
      if (entry.file === "grant-digest-cases.json") {
        const { input } = row;
        const reference = input.grant === undefined ? undefined : profile.grants[input.grant]!;
        const bound = trying(() => boundsNew(input.bounds));
        const result = bound.ok ? budgetWindow.grantDigest(strUtf8(reference?.grant ?? input.compact!), bound.value) : bound;
        actual = result.ok ? { verdict: "valid", digest: base64url(result.value) } : { verdict: "invalid" };
        if (reference && result.ok) {
          const proofPayload = JSON.parse(utf8Str(raw(reference.proof.split(".")[1]!))) as { ath: string };
          if (proofPayload.ath !== base64url(result.value)) failures.push(`${entry.id}: digest differs from proof ath`);
          actual = { verdict: "valid", digest: base64url(result.value), equals_proof_ath_of: input.grant };
        }
      } else if (entry.file === "headroom-cases.json") {
        const result = budgetWindow.allotmentHeadroom(facts(profile, row)!, row.draw);
        actual = result.ok ? { verdict: "ok", headroom: result.value } : { verdict: result.error };
      } else if (entry.file === "equivocation-cases.json") {
        actual = { equivocation: budgetWindow.equivocation(facts(profile, row.a)!, facts(profile, row.b)!) };
      } else if (entry.file === "successor-cases.json") {
        const before = facts(profile, row.predecessor), after = facts(profile, row.successor);
        actual = { predecessor: verdict(before !== undefined), successor: verdict(after !== undefined),
          relation: before && after ? verdict(budgetWindow.verifySuccessor(before, after).ok) : "not_run" };
      } else {
        const compact = strUtf8(row.compact!);
        const bound = trying(() => boundsNew(row.bounds));
        if (!bound.ok) actual = { decode: "invalid", verify: "invalid" };
        else {
          const b = bound.value;
          const decoded = budgetWindow.decodeAttestation(compact, b);
          const verified = budgetWindow.verifyAttestation(compact, expected(profile, row, b));
          actual = { decode: verdict(decoded.ok), verify: verdict(verified.ok) };
          const attestationDigest = budgetWindow.attestationDigest(compact, b);
          if (attestationDigest.ok !== decoded.ok || (attestationDigest.ok && base64url(attestationDigest.value) !== hash64(compact)) ||
            (verified.ok && (base64url(verified.value.digest) !== hash64(compact) || verified.value.trust !== "not_evaluated"))) {
            failures.push(`${entry.id}: attestation digest or trust`);
          }
          for (const [name, decode] of Object.entries(legacy)) {
            if (decode(compact).ok !== (row.legacy_accepts ?? []).includes(name)) failures.push(`${entry.id}: ${name} isolation`);
          }
          if (budgetAssertion.decode(compact).ok) failures.push(`${entry.id}: cumulative budget isolation`);
          if (decoded.ok) {
            producers++;
            const { verification: _verification, version: _version, ...value } = decoded.value;
            const input = budgetWindow.attestationSigningInput(value, b);
            const [h, p, s] = row.compact!.split(".");
            if (!input.ok || h !== utf8Str(input.value.protectedSegment) || p !== utf8Str(input.value.payloadSegment)) failures.push(`${entry.id}: producer signing bytes`);
            if (input.ok) {
              const assembled = budgetWindow.assembleCompact(input.value, raw(s!), b);
              if (!assembled.ok || row.compact !== utf8Str(assembled.value)) failures.push(`${entry.id}: producer compact bytes`);
            }
          }
        }
      }
      if (jcs(actual) !== jcs(entry.value)) failures.push(`${entry.id}: ${entry.file} outcome mismatch`);
      return [entry.id, actual];
    });
    if (verdicts.length !== 205 || producers !== 44) failures.push("budget window case or producer count");
    return { corpus, summary: [`${corpus}: ${verdicts.length} cases and ${producers} producer comparisons`], failures, verdicts };
  },
};
