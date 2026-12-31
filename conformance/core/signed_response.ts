import {
  base64urlDecode, contentAssertion, decodeGrant, decodeLocalLoopbackHttpProof, MAXIMA, roleAttestation,
  signedResponse, strUtf8, v2, v3, type Bounds,
} from "../../src/index.js";
import { hashBody, verifyResponseWithBodyHash } from "../../src/signed_response_codec.js";
import { certifyCorpus, corpusDir } from "../certification.js";
import { base64url, computedOutcome, hash64, jcs } from "../digest.js";
import { CoreAbort, type Core, type CorpusSource, type VerdictEntry } from "./types.js";

const corpus = "signed-response-http";
const dir = corpusDir(corpus);
const decode = (encoded: string) => base64urlDecode(strUtf8(encoded));
const verdict = (result: { ok: boolean }) => result.ok ? "valid" : "invalid";
const bounds = (overrides: Readonly<Record<string, number>> = {}): Bounds => ({
  maximum: MAXIMA, overrides: new Map(Object.entries(overrides)) as unknown as Bounds["overrides"],
});

interface BodyInput {
  content_file?: string;
  content_base64url?: string;
  content_generator?: { rule: string; length: number };
  bounds?: Record<string, number>;
}

interface Context {
  issuer: string;
  audience: string;
  status: number;
  request_digest: string;
  context_digest: string;
}

interface Responder {
  key_id: string;
  public_key: string;
  valid_from: number;
  valid_before: number | "unbounded";
}

interface Profile {
  content: { path: string };
  expected: Context;
  responders: Record<string, Responder>;
}

interface ResponseCase {
  compact: string;
  bounds?: Record<string, number>;
  responder?: string;
  legacy_accepts?: string[];
  expected_overrides?: Partial<Context> & {
    content_base64url?: string;
    responder_key_id?: string;
    responder_public_key?: string;
    responder_valid_from?: number;
    responder_valid_before?: number | "unbounded";
  };
}

function body(source: CorpusSource, input: BodyInput): Uint8Array {
  if (input.content_file !== undefined) return source.read(`${dir}/${input.content_file}`);
  if (input.content_base64url !== undefined) return decode(input.content_base64url);
  const recipe = input.content_generator;
  if (recipe?.rule !== "byte_i_is_i_mod_251" || !Number.isSafeInteger(recipe.length) ||
    recipe.length < 0 || recipe.length > MAXIMA.response_body_bytes + 1) throw new CoreAbort(corpus, "unknown body recipe");
  const data = new Uint8Array(recipe.length);
  for (let i = 0; i < data.length; i++) data[i] = i % 251;
  return data;
}

function context(row: ResponseCase, profile: Profile, base: Uint8Array): signedResponse.ExpectedSignedResponse {
  const overrides = row.expected_overrides ?? {};
  const values = { ...profile.expected, ...overrides };
  const key = profile.responders[row.responder ?? "primary"];
  if (!key) throw new CoreAbort(corpus, "unknown responder");
  const validBefore = overrides.responder_valid_before ?? key.valid_before;
  return {
    issuer: values.issuer, audience: values.audience, status: values.status,
    requestDigest: decode(values.request_digest), contextDigest: decode(values.context_digest),
    content: overrides.content_base64url === undefined ? base : decode(overrides.content_base64url),
    bounds: bounds(row.bounds),
    responder: {
      keyId: overrides.responder_key_id ?? key.key_id,
      publicKey: decode(overrides.responder_public_key ?? key.public_key),
      validFrom: overrides.responder_valid_from ?? key.valid_from,
      validBefore: validBefore === "unbounded" ? null : validBefore,
    },
  };
}

export const core: Core = {
  corpus, dir,
  run(source) {
    const certificate = certifyCorpus(source, dir);
    const profile = JSON.parse(new TextDecoder().decode(source.read(`${dir}/profile.json`))) as Profile;
    const base = source.read(`${dir}/${profile.content.path}`);
    const failures: string[] = [];
    let producers = 0;
    const verdicts = certificate.cases.map((entry): VerdictEntry => {
      const pin = entry.value as Record<string, unknown>;
      let outcome: Record<string, unknown>;
      if (entry.file === "body-digest-cases.json") {
        const input = entry.data.input as BodyInput;
        const content = body(source, input);
        const result = signedResponse.bodyDigest(content, bounds(input.bounds));
        const baseDigest = signedResponse.bodyDigest(base);
        if (!baseDigest.ok) throw new CoreAbort(corpus, "baseline body refused");
        outcome = computedOutcome(pin, result.ok ? {
          digest: base64url(result.value), plain_sha256: hash64(content), decoded_digest: base64url(baseDigest.value),
        } : null);
      } else {
        const row = entry.data as unknown as ResponseCase;
        const compact = strUtf8(row.compact);
        const expected = context(row, profile, base);
        const decoded = signedResponse.decodeResponse(compact, expected.bounds);
        let bodyHashes = 0;
        const verified = verifyResponseWithBodyHash(compact, expected, content => {
          bodyHashes++;
          return hashBody(content);
        });
        outcome = { decode: verdict(decoded), verify: verdict(verified), body_hashes: bodyHashes };
        const responseDigest = signedResponse.responseDigest(compact, expected.bounds);
        if (responseDigest.ok !== decoded.ok || (responseDigest.ok && base64url(responseDigest.value) !== hash64(compact))) {
          failures.push(`${entry.id}: compact digest`);
        }
        if (verified.ok && (!decoded.ok || verified.value.trust !== "not_evaluated" ||
          verified.value.verification !== "signature_and_binding" || base64url(verified.value.digest) !== hash64(compact) ||
          jcs(verified.value.provenance) !== jcs(decoded.value.provenance))) failures.push(`${entry.id}: verified facts`);
        const legacy = {
          v1_grant: decodeGrant(compact), v2_grant: v2.decodeGrant(compact), v3_grant: v3.decodeGrant(compact),
          loopback: decodeLocalLoopbackHttpProof(compact), role_attestation: roleAttestation.decodeAttestation(compact),
          content_assertion: contentAssertion.decodeAssertion(compact),
        };
        if (Object.entries(legacy).some(([name, result]) => result.ok !== (row.legacy_accepts ?? []).includes(name))) {
          failures.push(`${entry.id}: profile separation`);
        }
        const bodyDigest = signedResponse.bodyDigest(expected.content, expected.bounds);
        if (decoded.ok && bodyDigest.ok && base64url(bodyDigest.value) === base64url(decoded.value.bodyDigest)) {
          producers++;
          const { responderKeyId, iss, aud, iat, status, requestDigest, contextDigest, provenance } = decoded.value;
          const input = signedResponse.responseSigningInput({ responderKeyId, iss, aud, iat, status, requestDigest, contextDigest,
            provenance, content: expected.content }, expected.bounds);
          const signature = decode(row.compact.split(".")[2]!);
          const assembled = input.ok ? signedResponse.assembleCompact(input.value, signature, expected.bounds) : input;
          if (!assembled.ok || base64url(assembled.value) !== base64url(compact)) failures.push(`${entry.id}: producer bytes`);
        }
      }
      if (jcs(outcome) !== jcs(pin)) failures.push(`${entry.id}: ${jcs(outcome)}`);
      return [entry.id, outcome];
    });
    if (producers !== 55) failures.push(`expected 55 producer comparisons, checked ${producers}`);
    return { corpus, summary: [`${corpus}: ${verdicts.length} cases, ${producers} producer comparisons`], failures, verdicts };
  },
};
