import { base64urlDecode, boundsNew, detachedArtifact, strUtf8, type Bounds, type Result } from "../../src/index.js";
import { certifyCorpus, corpusDir } from "../certification.js";
import { base64url, hash64, jcs } from "../digest.js";
import { CoreAbort, type Core, type VerdictEntry } from "./types.js";
import { readVectorJson, tagged } from "./vector_values.js";

const corpus = "detached-artifact";
const dir = corpusDir(corpus);
const decode = (text: string) => base64urlDecode(strUtf8(text));
const verdict = (result: { ok: boolean }) => result.ok ? "valid" : "invalid";
const digestVerdict = (result: Result<Uint8Array>) => result.ok
  ? { verdict: "valid", digest: base64url(result.value) } : { verdict: "invalid" };

interface Context {
  issuer: string;
  audience: string;
  invocation_id: string;
  operation: string;
  cast_arguments: unknown;
  artifact_digest: string;
  artifact_format: string;
  evaluation_time: number;
  clock_skew: number;
  proof_max_age: number;
  nonce: string | null;
}

interface Profile {
  grant_compact: string;
  issuer: { key_id: string; public_key: string };
  expected: Context;
}

interface ProofCase {
  id: string;
  compact: string;
  grant_compact?: string;
  bounds?: Record<string, number>;
  expected_overrides?: Partial<Context>;
}

function stream(artifact: Uint8Array, size: number, limits: Bounds): Result<Uint8Array> {
  let state = detachedArtifact.artifactDigestInit(limits);
  for (let i = 0; state.ok && i < artifact.length; i += size) {
    state = detachedArtifact.artifactDigestUpdate(state.value, artifact.subarray(i, i + size));
  }
  return state.ok ? detachedArtifact.artifactDigestFinal(state.value) : state;
}

function context(profile: Profile, overrides: Partial<Context>, bounds: Bounds): detachedArtifact.ExpectedArtifact {
  const values = { ...profile.expected, ...overrides };
  return {
    trustedIssuer: { keyId: profile.issuer.key_id, publicKey: decode(profile.issuer.public_key) },
    issuer: values.issuer, audience: values.audience, invocationId: values.invocation_id, operation: values.operation,
    castArguments: tagged(values.cast_arguments), artifactDigest: decode(values.artifact_digest), artifactFormat: values.artifact_format,
    evaluationTime: values.evaluation_time, clockSkew: values.clock_skew, proofMaxAge: values.proof_max_age, bounds,
    nonce: values.nonce === null ? { kind: "not_required" } : { kind: "required", value: values.nonce },
  };
}

export const core: Core = {
  corpus, dir,
  run(source) {
    const certificate = certifyCorpus(source, dir);
    const profile = readVectorJson(source.read(`${dir}/profile.json`)) as Profile;
    const inputs = new Map<string, ProofCase>();
    for (const file of ["proof-cases.json", "proof-edge-cases.json"]) {
      for (const row of readVectorJson(source.read(`${dir}/${file}`)) as ProofCase[]) inputs.set(row.id, row);
    }
    const failures: string[] = [];
    let producerChecks = 0;
    const verdicts = certificate.cases.map((entry): VerdictEntry => {
      let actual: unknown;
      if (entry.file === "digest-cases.json") {
        const input = entry.data.input as { artifact_base64: string; bounds: Record<string, number> };
        const bounds = boundsNew(input.bounds);
        const artifact = decode(input.artifact_base64);
        actual = digestVerdict(detachedArtifact.artifactDigest(artifact, bounds));
        for (const size of new Set([1, 7, Math.max(artifact.length, 1)])) {
          if (jcs(digestVerdict(stream(artifact, size, bounds))) !== jcs(actual)) failures.push(`${entry.id}: stream digest at size ${size}`);
        }
      } else {
        const row = inputs.get(entry.id);
        if (!row) throw new CoreAbort(corpus, `${entry.id}: missing proof inputs`);
        const limits = boundsNew(row.bounds);
        const expected = context(profile, row.expected_overrides ?? {}, limits);
        const grant = strUtf8(row.grant_compact ?? profile.grant_compact), proof = strUtf8(row.compact);
        const decoded = detachedArtifact.decodeProof(proof, limits);
        const verified = detachedArtifact.checkEnvelope(grant, proof, expected);
        actual = { decode: verdict(decoded), verify: verdict(verified) };
        if (decoded.ok && verified.ok) {
          producerChecks++;
          const { holderPublicKey, proofId, issuedAt, nonce, invocationId, operation, artifactDigest, artifactFormat } = decoded.value;
          const { castArguments } = expected;
          const input = detachedArtifact.proofSigningInput({ holderPublicKey, proofId, issuedAt, invocationId, operation,
            artifactDigest, artifactFormat, grantCompact: grant, castArguments, ...(nonce === null ? {} : { nonce }) }, limits);
          const signature = decode(row.compact.split(".")[2]!);
          const compact = input.ok ? detachedArtifact.assembleCompact(input.value, signature, limits) : input;
          if (!compact.ok || base64url(compact.value) !== base64url(proof)) failures.push(`${entry.id}: producer bytes`);
          const facts = verified.value;
          if (facts.version !== 2 || facts.authorization !== "not_evaluated" || facts.issuer !== expected.issuer ||
            facts.matchedAudience !== expected.audience || facts.invocationId !== expected.invocationId || facts.operation !== expected.operation ||
            facts.artifactFormat !== expected.artifactFormat || base64url(facts.artifactDigest) !== base64url(expected.artifactDigest) ||
            facts.proofId !== proofId || facts.proofIssuedAt !== issuedAt || base64url(facts.grantHash) !== hash64(grant) ||
            base64url(facts.requestHash) !== base64url(decoded.value.requestHash) ||
            base64url(facts.holderThumbprint) !== base64url(decoded.value.holderThumbprint)) failures.push(`${entry.id}: verified facts`);
        }
      }
      if (jcs(actual) !== jcs(entry.value)) failures.push(`${entry.id}: ${jcs(actual)}`);
      return [entry.id, actual];
    });
    if (producerChecks !== 22) failures.push(`expected 22 producer comparisons, checked ${producerChecks}`);
    return { corpus, summary: [`${corpus}: ${verdicts.length} cases, ${producerChecks} producer comparisons`], failures, verdicts };
  },
};
