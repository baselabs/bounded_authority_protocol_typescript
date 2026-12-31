import { digestEqual } from "#crypto";
import { base64urlEncode } from "./base64url.js";
import { resolve, type Bounds } from "./bounds.js";
import { assembleSegments, parseCompact, scanCompact, type CompactSegments, type SigningInput } from "./compact.js";
import { bytes, digest, equal, exact, identifier, int, integer, kid, object, string } from "./content_assertion_stages.js";
import { invocationId, operation, shape } from "./detached_artifact_fields.js";
import type { DecodedProof } from "./detached_artifact_proof.js";
import { acceptablePublicKey, sha256, verifyStrict } from "./ed25519.js";
import { assert } from "./error.js";
import type { GrantFacts } from "./facts.js";
import type { ExpectedHolder, ExpectedInvocation } from "./holder_admission.js";
import { jcsEncode } from "./jcs.js";
import { jsonDecode, strUtf8, utf8Str, type Tagged } from "./json.js";
import { jwkDecodePublic, jwkEncodePublic, publicKeyThumbprintRaw } from "./jwk.js";
import { requestDigest, type ProofProducer } from "./v2.js";

type BaseClaims = Omit<DecodedProof, "artifactDigest" | "artifactFormat">;
const CLAIMS = ["v", "jti", "iat", "ba_inv", "ba_op", "ath", "ba_req"];
const text = (value: string): Tagged => ({ t: "string", v: strUtf8(value) });
const encoded = (value: Uint8Array): Tagged => ({ t: "string", v: base64urlEncode(value) });

function nonce(value: unknown, b: Bounds): asserts value is string {
  assert(typeof value === "string" && value.length > 0 && value.length <= resolve(b, "nonce_bytes"), "holder proof: nonce");
  const raw = strUtf8(value);
  assert(utf8Str(raw) === value && raw.length <= resolve(b, "nonce_bytes"), "holder proof: nonce bytes");
}

/** @internal */
export function invocationDigest(expected: ExpectedInvocation, b: Bounds): Uint8Array {
  invocationId(expected.invocationId);
  operation(expected.operation, b);
  jcsEncode(expected.castArguments, b);
  const hash = requestDigest(expected.operation, expected.castArguments, b);
  assert(hash.ok, "holder proof: request digest");
  return hash.value;
}

/** @internal */
export function parseV2Proof(proof: Uint8Array, b: Bounds, typ: string, targetFields: readonly string[], canonical: boolean) {
  assert(proof instanceof Uint8Array, "holder proof: proof bytes");
  scanCompact(proof, b);
  assert(resolve(b, "decoded_segment_bytes") >= 64, "holder proof: signature segment bound");
  const segments = parseCompact(proof, b);
  const header = exact(jsonDecode(segments.protectedBytes, b), ["alg", "typ", "jwk"]);
  assert(string(header.v.get("typ")) === typ && string(header.v.get("alg")) === "EdDSA", "holder proof: proof profile");
  const jwk = header.v.get("jwk")!;
  const key = jwkDecodePublic(jcsEncode(jwk, b), b);
  assert(key.ok, "holder proof: public holder JWK");
  const decoded = jsonDecode(segments.payloadBytes, b);
  const hasNonce = decoded.t === "object" && decoded.v.has("nonce");
  const keys = [...CLAIMS, ...targetFields];
  const checked = exact(decoded, hasNonce ? [...keys, "nonce"] : keys);
  if (canonical) assert(equal(jcsEncode(header, b), segments.protectedBytes) &&
    equal(jcsEncode(checked, b), segments.payloadBytes), "holder proof: canonical bytes");
  const payload = checked.v;
  assert(int(payload.get("v")) === 2, "holder proof: wire major");
  const proofId = string(payload.get("jti"));
  identifier(proofId, b);
  const invocation = string(payload.get("ba_inv"));
  invocationId(invocation);
  const name = string(payload.get("ba_op"));
  operation(name, b);
  const proofNonce = hasNonce ? string(payload.get("nonce")) : null;
  if (proofNonce !== null) nonce(proofNonce, b);
  const claims: BaseClaims = {
    version: 2, proofId, issuedAt: int(payload.get("iat")), nonce: proofNonce, invocationId: invocation, operation: name,
    grantHash: digest(payload.get("ath")), requestHash: digest(payload.get("ba_req")), holderPublicKey: key.value,
    holderThumbprint: publicKeyThumbprintRaw(key.value), verification: "not_evaluated",
  };
  return { segments, claims, payload };
}

/** @internal */
export function validateHolder(expected: Omit<ExpectedHolder, "method" | "targetUri">, b: Bounds): void {
  const issuer = expected.trustedIssuer;
  shape(issuer, ["keyId", "publicKey"]);
  kid(issuer.keyId, b);
  assert(!/[^A-Za-z0-9._~-]/.test(issuer.keyId), "holder proof: key id");
  bytes(issuer.publicKey, 32);
  assert(acceptablePublicKey(issuer.publicKey), "holder proof: trusted key");
  identifier(expected.issuer, b);
  identifier(expected.audience, b);
  assert(Number.isSafeInteger(expected.evaluationTime), "holder proof: evaluation time");
  assert(Number.isInteger(expected.clockSkew) && expected.clockSkew >= 0 && expected.clockSkew <= resolve(b, "clock_skew"),
    "holder proof: skew");
  assert(Number.isInteger(expected.proofMaxAge) && expected.proofMaxAge > 0 && expected.proofMaxAge <= resolve(b, "proof_max_age"),
    "holder proof: proof maximum age");
  object(expected.nonce);
  if (expected.nonce.kind === "required") {
    shape(expected.nonce, ["kind", "value"]);
    nonce(expected.nonce.value, b);
  } else {
    shape(expected.nonce, ["kind"]);
    assert(expected.nonce.kind === "not_required", "holder proof: nonce mode");
  }
}

/** @internal */
export function buildV2Proof(proof: Omit<ProofProducer, "method" | "targetUri">, b: Bounds, typ: string,
  kind: SigningInput["kind"], target: readonly (readonly [string, Tagged])[]): SigningInput {
  bytes(proof.holderPublicKey, 32);
  const jwk = jsonDecode(jwkEncodePublic(proof.holderPublicKey, b), b);
  identifier(proof.proofId, b);
  integer(proof.issuedAt, b);
  assert(proof.grantCompact instanceof Uint8Array, "holder proof: grant bytes");
  scanCompact(proof.grantCompact, b);
  const request = invocationDigest(proof, b);
  const header = jcsEncode({ t: "object", v: new Map([["alg", text("EdDSA")], ["typ", text(typ)], ["jwk", jwk]]) }, b);
  const claims = new Map<string, Tagged>([
    ["v", { t: "int", v: 2 }], ["jti", text(proof.proofId)], ["iat", { t: "int", v: proof.issuedAt }],
    ["ba_inv", text(proof.invocationId)], ["ba_op", text(proof.operation)], ["ath", encoded(sha256(proof.grantCompact))],
    ["ba_req", encoded(request)], ...target,
  ]);
  if (proof.nonce !== undefined) {
    nonce(proof.nonce, b);
    claims.set("nonce", text(proof.nonce));
  }
  const payload = jcsEncode({ t: "object", v: claims }, b);
  jsonDecode(header, b);
  jsonDecode(payload, b);
  assert(header.length <= resolve(b, "decoded_segment_bytes") && payload.length <= resolve(b, "decoded_segment_bytes"),
    "holder proof: decoded segment bound");
  const protectedSegment = base64urlEncode(header);
  const payloadSegment = base64urlEncode(payload);
  assert(Math.max(protectedSegment.length, payloadSegment.length, 86) <= resolve(b, "encoded_segment_bytes") &&
    protectedSegment.length + payloadSegment.length + 88 <= resolve(b, "compact_bytes"), "holder proof: compact bound");
  return { kind, protectedSegment, payloadSegment };
}

/** @internal */
export function assembleV2Proof(input: SigningInput, signature: Uint8Array, b: Bounds, kind: SigningInput["kind"]): Uint8Array {
  shape(input, ["kind", "protectedSegment", "payloadSegment"]);
  assert(input.kind === kind && input.protectedSegment instanceof Uint8Array &&
    input.payloadSegment instanceof Uint8Array, "holder proof: signing input");
  bytes(signature, 64);
  assert(Math.max(input.protectedSegment.length, input.payloadSegment.length, 86) <= resolve(b, "encoded_segment_bytes") &&
    input.protectedSegment.length + input.payloadSegment.length + 88 <= resolve(b, "compact_bytes"), "holder proof: compact bound");
  const compact = assembleSegments(input, signature);
  assert(compact.ok, "holder proof: assembly");
  return compact.value;
}

/** @internal */
export function verifyHolderProof(grant: Uint8Array, segments: CompactSegments, claims: BaseClaims, verified: GrantFacts,
  expected: Omit<ExpectedHolder, "method" | "targetUri">, bounds: Bounds): void {
  scanCompact(grant, bounds);
  const grantHash = sha256(grant);
  assert(digestEqual(claims.grantHash, grantHash) && digestEqual(claims.holderThumbprint, verified.holderThumbprint), "holder proof: grant and holder bindings");
  const { evaluationTime, clockSkew, proofMaxAge } = expected;
  assert(claims.issuedAt >= evaluationTime - proofMaxAge - clockSkew && claims.issuedAt <= evaluationTime + clockSkew,
    "holder proof: freshness");
  const challenge = expected.nonce.kind === "required" ? expected.nonce.value : null;
  assert(claims.nonce === challenge, "holder proof: nonce binding");
  assert(verifyStrict(segments.signingInput, segments.signature, claims.holderPublicKey), "holder proof: signature");
}
