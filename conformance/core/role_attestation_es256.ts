import { actionApproval, roleAttestationEs256 as role, strUtf8, utf8Str, type Bounds, type Result,
  type SigningInput } from "../../src/index.js";
import { corpusDir } from "../certification.js";
import { input as approvalInput } from "./action_approval.js";
import { acceptsCompact, candidateCore, check, fixture, project, raw, take } from "./candidate.js";
import { CoreAbort } from "./types.js";

const corpus = "role-attestation-es256";
const dir = corpusDir(corpus);
const profile = "bap-role-attestation-es256/1";
const counts = { assembly: 46, attestation: 182, separation: 28 };

interface Context {
  attestor: { key_id: string; public_key: string; valid_from: number; valid_before: number };
  subject: { key_id: string; public_key: string };
  now: number;
}

interface Overrides {
  attestor_key_id?: string;
  attestor_sec1?: string;
  attestor_valid_from?: number;
  attestor_valid_before?: number | "unbounded";
  subject_key_id?: string;
  subject_sec1?: string;
  now?: number;
}

function expected(context: Context, bounds?: Bounds, overrides: Overrides = {}): role.ExpectedAttestation {
  return {
    attestor: {
      keyId: overrides.attestor_key_id ?? context.attestor.key_id,
      publicKey: raw(overrides.attestor_sec1 ?? context.attestor.public_key),
      validFrom: overrides.attestor_valid_from ?? context.attestor.valid_from,
      validBefore: overrides.attestor_valid_before === "unbounded" ? null :
        overrides.attestor_valid_before ?? context.attestor.valid_before,
    },
    subjectKeyId: overrides.subject_key_id ?? context.subject.key_id,
    subjectPublicKey: raw(overrides.subject_sec1 ?? context.subject.public_key),
    now: overrides.now ?? context.now,
    ...(bounds === undefined ? {} : { bounds }),
  };
}

function result<T>(outcome: Result<T>, projection: (value: T) => unknown, id: string): unknown {
  if (outcome.ok) return projection(outcome.value);
  check(outcome, { ok: false }, `${id}: closed error`);
  return "invalid";
}

function assembly(c: Record<string, unknown>, bounds: Bounds | undefined, id: string): unknown {
  const signing = c.signing_input as Record<string, string>;
  const input = {
    kind: signing.kind as SigningInput["kind"],
    protectedSegment: strUtf8(signing.protected_segment!),
    payloadSegment: strUtf8(signing.payload_segment!),
    message: strUtf8(signing.message!),
  };
  const signature = raw(c.signature as string);
  if (c.producer !== undefined) {
    const p = c.producer as {
      attestor_key_id: string; key_id: string; public_key: string; jti: string;
      role: role.AttestationProducer["role"]; nbf: number; exp: number;
    };
    const actual = take(role.attestationSigningInput({
      keyId: p.attestor_key_id, subjectKeyId: p.key_id, subjectPublicKey: raw(p.public_key),
      jti: p.jti, role: p.role, notBefore: p.nbf, expiresAt: p.exp,
    }, bounds));
    check({
      kind: actual.kind, protected_segment: utf8Str(actual.protectedSegment),
      payload_segment: utf8Str(actual.payloadSegment), message: utf8Str(actual.message),
    }, signing, `${id}: exact signing input`);
    check(result(role.assembleAttestationCompact(actual, signature, bounds), utf8Str, id), c.expected, `${id}: produced compact`);
  }
  return result(role.assembleAttestationCompact(input, signature, bounds), utf8Str, id);
}

function separation(c: Record<string, unknown>, context: Context, id: string): string {
  const foreign = c.foreign as string;
  const candidate = c.candidate as string;
  const foreignBytes = strUtf8(foreign);
  const candidateBytes = strUtf8(candidate);
  const supplied = expected(context);
  check(role.decodeAttestation(foreignBytes), { ok: false }, `${id}: role decode refuses foreign compact`);
  check(role.verifyAttestation(foreignBytes, supplied), { ok: false }, `${id}: role verification refuses foreign compact`);
  check(role.verifyAttestation(candidateBytes, supplied).ok, true, `${id}: role positive control`);

  if (id === "action-approval-eddsa" || id === "action-approval-es256") {
    const { record, context: approval } = approvalInput({ ...c, compact: foreign });
    const verify = id === "action-approval-eddsa" ? actionApproval.verifyEddsa : actionApproval.verifyEs256;
    const withPredicates = id === "action-approval-eddsa"
      ? actionApproval.verifyEddsaWithPredicates : actionApproval.verifyEs256WithPredicates;
    const never = () => false;
    check(verify(record, foreignBytes, approval).ok, true, `${id}: action approval positive control`);
    check(verify(record, candidateBytes, approval).ok, false, `${id}: action approval refuses role compact`);
    check(withPredicates(record, foreignBytes, approval, never, never).ok, true, `${id}: predicate positive control`);
    check(withPredicates(record, candidateBytes, approval, never, never).ok, false, `${id}: predicates refuse role compact`);
  } else {
    check(acceptsCompact(id, foreign), true, `${id}: foreign positive control`);
    check(acceptsCompact(id, candidate), false, `${id}: foreign surface refuses role compact`);
  }
  return "both_reject";
}

export const core = candidateCore(corpus, dir, (source, cases) => {
  const index = JSON.parse(utf8Str(source.read(`${dir}/index.json`))) as { profile: string; revision: number };
  const metadata = JSON.parse(utf8Str(source.read(`${dir}/profile.json`))) as Context & {
    profile: string; revision: number; case_counts: Record<string, number>;
  };
  check(index.profile, profile, "index identity");
  check(index.revision, 1, "index revision");
  check(metadata.profile, profile, "profile identity");
  check(metadata.revision, 1, "profile revision");
  check(metadata.case_counts, counts, "declared case counts");
  const actual = { assembly: 0, attestation: 0, separation: 0 };
  for (const { file, data } of cases) {
    const kind = data.kind;
    if (file !== "attestation-cases.json" || (kind !== "assembly" && kind !== "attestation" && kind !== "separation")) {
      throw new CoreAbort(corpus, `unknown case kind ${String(kind)} in ${file}`);
    }
    actual[kind]++;
  }
  check(actual, counts, "executed case inventory");
  return metadata;
}, ({ id, data: c }, context) => {
  const bounds = "bounds" in c ? (fixture({ bounds: c.bounds }) as { bounds: Bounds }).bounds : undefined;
  switch (c.kind) {
    case "assembly":
      return assembly(c, bounds, id);
    case "attestation": {
      const compact = strUtf8(c.compact as string);
      const decoded = role.decodeAttestation(compact, bounds);
      const verified = role.verifyAttestation(compact, expected(context, bounds, c.expected_overrides as Overrides | undefined));
      return {
        decode: result(decoded, ({ keyId, subjectKeyId, subjectPublicKey, notBefore, expiresAt, ...rest }) =>
          project({ ...rest, attestorKeyId: keyId, keyId: subjectKeyId, publicKey: subjectPublicKey, nbf: notBefore, exp: expiresAt }), id),
        verify: result(verified, ({ notBefore, expiresAt, ...rest }) =>
          project({ ...rest, nbf: notBefore, exp: expiresAt }), id),
      };
    }
    case "separation":
      return separation(c, context, id);
    default:
      throw new CoreAbort(corpus, `unknown case kind ${String(c.kind)}`);
  }
});
