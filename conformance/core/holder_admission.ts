import {
  base64urlDecode, boundsNew, checkEnvelope, checkRequest, classifyRequest, detachedArtifact, holderAdmission, strUtf8,
  toolCallArtifact, v2, v3, verifyHolder, type EnvelopeFacts, type ExpectedHolder, type ExpectedInvocation, type HolderAdmission,
} from "../../src/index.js";
import { certifyCorpus, corpusDir } from "../certification.js";
import { base64url, jcs } from "../digest.js";
import { CoreAbort, type Core, type VerdictEntry } from "./types.js";
import { readVectorJson, tagged } from "./vector_values.js";

const corpus = "holder-admission";
const dir = corpusDir(corpus);
const verdict = (result: { ok: boolean }) => result.ok ? "valid" : "invalid";
const decode = (text: string) => base64urlDecode(strUtf8(text));
const http = { 1: { checkEnvelope, checkRequest, classifyRequest, verifyHolder }, 2: v2, 3: v3 };

type CommonHolder = Omit<ExpectedHolder, "method" | "targetUri">;
type AnyFacts = EnvelopeFacts | detachedArtifact.ArtifactFacts | detachedArtifact.OutsideFacts |
  Omit<EnvelopeFacts, "classification"> & { classification: "outside" };

interface Context {
  audience: string;
  bounds: Record<string, number>;
  clock_skew: number;
  evaluation_time: number;
  issuer: string;
  kid: string;
  nonce: string | null;
  proof_max_age: number;
}

interface Row {
  id: string;
  major: 1 | 2 | 3;
  grant: string[];
  proof: string[];
  keys: { issuer_raw: number[] };
  invocation: { cast_arguments: unknown; invocation_id: string; operation: string };
  holder: Context;
}

type Vector = Row & ({ binding: "http"; holder: Context & { method: string; target_uri: string } } |
  { binding: "artifact"; holder: Context & { artifact_digest: string; artifact_format: string }; frame?: string });

function admissionClaims(admission: HolderAdmission) {
  return {
    holder_thumbprint: Array.from(holderAdmission.holderThumbprint(admission)),
    invocation_id: holderAdmission.invocationId(admission),
    operation: holderAdmission.operation(admission),
    grant_id: holderAdmission.grantId(admission),
    issuer: holderAdmission.issuer(admission),
    matched_audience: holderAdmission.audience(admission),
  };
}

function project(facts: AnyFacts) {
  const target = "uri" in facts ? { target_uri: facts.uri } : {
    artifact_digest: base64url(facts.artifactDigest), artifact_format: facts.artifactFormat,
  };
  return {
    ...target, version: facts.version, authorization: facts.authorization, grant_id: facts.grantId, issuer: facts.issuer,
    matched_audience: facts.matchedAudience, issuer_key_fingerprint: Array.from(facts.issuerKeyFingerprint),
    holder_thumbprint: Array.from(facts.holderThumbprint), issued_at: facts.grantIssuedAt, not_before: facts.grantNotBefore,
    expires_at: facts.grantExpiresAt, proof_id: facts.proofId, proof_issued_at: facts.proofIssuedAt, invocation_id: facts.invocationId,
    operation: facts.operation, grant_hash: base64url(facts.grantHash), request_hash: base64url(facts.requestHash),
  };
}

function exercise<E, F extends AnyFacts>(facade: {
  verifyHolder: (grant: Uint8Array, proof: Uint8Array, context: E) => ReturnType<typeof verifyHolder>;
  checkEnvelope: (grant: Uint8Array, proof: Uint8Array, context: E & ExpectedInvocation) => { ok: true; value: F } | { ok: false };
  checkRequest: (admission: HolderAdmission, invocation: ExpectedInvocation) => { ok: true; value: F } | { ok: false };
  classifyRequest: (admission: HolderAdmission, invocation: ExpectedInvocation) =>
    { ok: true; value: F } | { ok: false; outside?: AnyFacts };
}, grant: Uint8Array, proof: Uint8Array, expected: E, invocation: ExpectedInvocation, id: string, failures: string[]) {
  const admission = facade.verifyHolder(grant, proof, expected);
  const combined = facade.checkEnvelope(grant, proof, { ...expected, ...invocation });
  if (!admission.ok) return { holder: "invalid", request: "skipped", classified: "skipped", combined: verdict(combined) };

  const request = facade.checkRequest(admission.value, invocation);
  const classified = facade.classifyRequest(admission.value, invocation);
  const view = (result: typeof combined) => result.ok ? { ok: true, facts: project(result.value) } : { ok: false };
  if (jcs(view(request)) !== jcs(view(combined)) || request.ok !== classified.ok ||
    (request.ok && classified.ok && jcs(view(request)) !== jcs(view(classified)))) failures.push(`${id}: stage agreement`);
  const claims = admissionClaims(admission.value);
  const facts = classified.ok ? project(classified.value) : classified.outside === undefined ? claims : project(classified.outside);
  if (Object.entries(claims).some(([key, value]) => jcs(facts[key as keyof typeof claims]) !== jcs(value))) {
    failures.push(`${id}: admission accessor differs from verified facts`);
  }
  if (!classified.ok && classified.outside !== undefined && classified.outside.classification !== "outside") {
    failures.push(`${id}: outside facts marker`);
  }
  return {
    holder: "valid", request: verdict(request), classified: classified.ok ? "valid" : classified.outside === undefined ? "invalid" : "outside",
    combined: verdict(combined), facts, holder_key_bytes: Array.from(holderAdmission.holderPublicKey(admission.value)),
  };
}

function runVector(row: Vector, id: string, failures: string[]) {
  const context: CommonHolder = {
    trustedIssuer: { keyId: row.holder.kid, publicKey: Uint8Array.from(row.keys.issuer_raw) },
    issuer: row.holder.issuer, audience: row.holder.audience, evaluationTime: row.holder.evaluation_time,
    clockSkew: row.holder.clock_skew, proofMaxAge: row.holder.proof_max_age, bounds: boundsNew(row.holder.bounds),
    nonce: row.holder.nonce === null ? { kind: "not_required" } : { kind: "required", value: row.holder.nonce },
  };
  const invocation: ExpectedInvocation = {
    castArguments: tagged(row.invocation.cast_arguments), invocationId: row.invocation.invocation_id, operation: row.invocation.operation,
  };
  const compactGrant = row.grant.join("."), compactProof = row.proof.join(".");
  const grant = strUtf8(compactGrant), proof = strUtf8(compactProof);
  if (row.binding === "http") {
    return exercise(http[row.major], grant, proof, { ...context, method: row.holder.method, targetUri: row.holder.target_uri }, invocation, id, failures);
  }
  const artifactFormat = row.holder.artifact_format;
  const artifactDigest = decode(row.holder.artifact_digest);
  if (row.frame !== undefined) {
    const bytes = strUtf8(row.frame.replace("GRANT_COMPACT", compactGrant).replace("PROOF_COMPACT", compactProof));
    const prepared = toolCallArtifact.prepare(bytes, { artifactFormat, operation: invocation.operation,
      requiredCapabilities: [], transitMetadataKeys: [] });
    const quantity = prepared.ok ? prepared.value.castArguments.v.get("quantity") : undefined;
    if (!prepared.ok || base64url(prepared.value.artifactDigest) !== row.holder.artifact_digest ||
      quantity?.t !== "int" || quantity.v !== 3) {
      throw new CoreAbort(corpus, `${id}: tool-call preparation differs`);
    }
    const value = prepared.value;
    return exercise(detachedArtifact, value.credentials.grant, value.credentials.proof,
      { ...context, artifactFormat: value.artifactFormat, artifactDigest: value.artifactDigest },
      row.id === "mcp-tool-call" ? { ...invocation, castArguments: value.castArguments } : invocation, id, failures);
  }
  return exercise(detachedArtifact, grant, proof, { ...context, artifactFormat, artifactDigest }, invocation, id, failures);
}

export const core: Core = {
  corpus, dir,
  run(source) {
    const certificate = certifyCorpus(source, dir);
    const cases = readVectorJson(source.read(`${dir}/cases.json`)) as Vector[];
    if (cases.length !== certificate.cases.length) throw new CoreAbort(corpus, "case count differs");
    const failures: string[] = [];
    const verdicts = certificate.cases.map((entry, i): VerdictEntry => {
      const actual = runVector(cases[i]!, entry.id, failures);
      if (jcs(actual) !== jcs(entry.value)) failures.push(`${entry.id}: staged holder outcome differs`);
      return [entry.id, actual];
    });
    return { corpus, summary: [`${corpus}: ${verdicts.length} cases`], failures, verdicts };
  },
};
