import { base64urlDecode, boundsNew, detachedArtifact, permissionAnswer, strUtf8, v2 } from "../../src/index.js";
import { requestMaterial } from "../../src/permission_answer_request.js";
import { certifyCorpus, corpusDir } from "../certification.js";
import { base64url, hash64, jcs } from "../digest.js";
import { CoreAbort, type Core, type VerdictEntry } from "./types.js";
import { readVectorJson, tagged } from "./vector_values.js";

const corpus = "permission-answer";
const dir = corpusDir(corpus);
const decode = (text: string) => base64urlDecode(strUtf8(text));
const verdict = (r: { ok: boolean }) => r.ok ? "valid" : "invalid";

interface PendingRequest {
  operation: string;
  cast_arguments: unknown;
  session_id: string;
}

interface Context {
  issuer: string;
  audience: string;
  invocation_id: string;
  request: PendingRequest;
  allowed_options: string[];
  evaluation_time: number;
  clock_skew: number;
  proof_max_age: number;
  nonce: string | null;
}

interface Profile {
  issuer: { key_id: string; public_key: string };
  expected: Context;
  grant_compact: string;
  holder_public_key: string;
}

interface Row {
  id: string;
  request?: PendingRequest;
  projection_limit?: number;
  compact?: string;
  grant_compact?: string;
  expected_overrides?: Partial<Context>;
  selected_option?: string;
  producer?: boolean;
}

function request(value: PendingRequest): permissionAnswer.Request {
  return { operation: value.operation, castArguments: tagged(value.cast_arguments), sessionId: value.session_id };
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
  const joined = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) { joined.set(part, offset); offset += part.length; }
  return joined;
}

export const core: Core = {
  corpus, dir,
  run(source) {
    const certificate = certifyCorpus(source, dir);
    const profile = readVectorJson(source.read(`${dir}/profile.json`)) as Profile;
    const rows = new Map<string, Row>();
    for (const file of new Set(certificate.cases.map(entry => entry.file))) {
      for (const row of readVectorJson(source.read(`${dir}/${file}`)) as Row[]) rows.set(row.id, row);
    }
    const failures: string[] = [];
    const trustedIssuer = { keyId: profile.issuer.key_id, publicKey: decode(profile.issuer.public_key) };
    const holderPublicKey = decode(profile.holder_public_key);
    let producers = 0;
    const verdicts = certificate.cases.map((entry): VerdictEntry => {
      const row = rows.get(entry.id);
      if (!row) throw new CoreAbort(corpus, `${entry.id}: missing inputs`);
      let outcome: Record<string, unknown>;
      if (entry.file === "digest-cases.json") {
        if (!row.request) throw new CoreAbort(corpus, `${entry.id}: missing request`);
        const input = request(row.request);
        const digest = permissionAnswer.requestDigest(input);
        if (!digest.ok) throw new CoreAbort(corpus, `${entry.id}: request digest refused`);
        const material = requestMaterial(input, boundsNew());
        const preimage = concat(material.preimage);
        if (hash64(preimage) !== base64url(digest.value)) failures.push(`${entry.id}: preimage hash differs`);
        outcome = { digest: base64url(digest.value), canonical_request: base64url(material.canonical), preimage: base64url(preimage) };
        if (row.projection_limit !== undefined) {
          const proof = { holderPublicKey, grantCompact: strUtf8(profile.grant_compact), proofId: "urn:example:projection-boundary",
            invocationId: profile.expected.invocation_id, issuedAt: profile.expected.evaluation_time, request: input, selectedOption: "allow" };
          const tightened = boundsNew({ jcs_bytes: row.projection_limit });
          const limited = permissionAnswer.requestDigest(input, tightened);
          if (!limited.ok || base64url(limited.value) !== base64url(digest.value) || !permissionAnswer.proofSigningInput(proof).ok ||
            permissionAnswer.proofSigningInput(proof, tightened).ok) failures.push(`${entry.id}: projection-only bound`);
        }
      } else {
        const e = { ...profile.expected, ...row.expected_overrides };
        const expected: permissionAnswer.ExpectedAnswer = { trustedIssuer, issuer: e.issuer, audience: e.audience,
          invocationId: e.invocation_id, request: request(e.request), allowedOptions: e.allowed_options,
          evaluationTime: e.evaluation_time, clockSkew: e.clock_skew, proofMaxAge: e.proof_max_age,
          nonce: e.nonce === null ? { kind: "not_required" } : { kind: "required", value: e.nonce } };
        const envelope = { grant: strUtf8(row.grant_compact ?? profile.grant_compact), proof: strUtf8(row.compact!),
          selectedOption: row.selected_option ?? "allow" };
        const proof = permissionAnswer.decodeProof(envelope.proof);
        const result = permissionAnswer.checkEnvelope(envelope, expected);
        outcome = { decode: verdict(proof), verify: verdict(result) };
        if (proof.ok && (v2.decodeProof(envelope.proof).ok || detachedArtifact.decodeProof(envelope.proof).ok)) failures.push(`${entry.id}: cross-profile decode`);
        if (result.ok) {
          const digest = permissionAnswer.requestDigest(expected.request);
          if (!proof.ok || !digest.ok || base64url(result.value.requestDigest) !== base64url(digest.value) ||
            result.value.authorization !== "not_evaluated" || result.value.selectedOption !== envelope.selectedOption ||
            result.value.requestOperation !== expected.request.operation || result.value.sessionId !== expected.request.sessionId ||
            base64url(result.value.requestHash) !== base64url(proof.value.requestHash)) failures.push(`${entry.id}: verified facts`);
        }
        if (row.producer === true) {
          producers++;
          if (!proof.ok) failures.push(`${entry.id}: serialization control refused`);
          else {
            const { proofId, invocationId, issuedAt, nonce } = proof.value;
            const input = permissionAnswer.proofSigningInput({ holderPublicKey, proofId, invocationId, issuedAt,
              request: expected.request, selectedOption: envelope.selectedOption, grantCompact: envelope.grant, ...(nonce === null ? {} : { nonce }) });
            const signature = decode(row.compact!.split(".")[2]!);
            const assembled = input.ok ? permissionAnswer.assembleCompact(input.value, signature) : input;
            if (!assembled.ok || base64url(assembled.value) !== base64url(envelope.proof)) failures.push(`${entry.id}: signing bytes`);
          }
        }
      }
      if (jcs(outcome) !== jcs(entry.value)) failures.push(`${entry.id}: permission answer outcome differs`);
      return [entry.id, outcome];
    });
    if (producers !== 9) failures.push(`expected 9 permission-answer producer comparisons, checked ${producers}`);
    return { corpus, summary: [`${corpus}: ${verdicts.length} cases, ${producers} producer comparisons`], failures, verdicts };
  },
};
