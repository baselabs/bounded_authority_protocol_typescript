/** Signed allotment and sequence for an acceptor's durable draw state. @module budgetWindow */
import { base64urlEncode } from "./base64url.js";
import { coerceBounds, MAXIMUM_BOUNDS, type Bounds } from "./bounds.js";
import { assembleSegments, scanCompact, type SigningInput } from "./compact.js";
import { bytes, checkAssemblyBounds, digest, EDDSA, equal, exact, identifier, int, integer, kid,
  parseFraming, parseHeader, string, validateHistoricalKey } from "./content_assertion_stages.js";
import { shape } from "./detached_artifact_fields.js";
import { sha256, verifyStrict } from "./ed25519.js";
import { assert, trying, type Result } from "./error.js";
import { jcsEncode } from "./jcs.js";
import { jsonDecode, strUtf8, utf8Str, type Tagged } from "./json.js";
import { publicKeyThumbprintRaw } from "./jwk.js";
import { assertFactFields, redacted, redactedInspection } from "./redact.js";
import type { HistoricalPublicKey } from "./v1.js";
import type { Headroom } from "./budget_assertion.js";

export type { Headroom } from "./budget_assertion.js";
const profile = "ba+budget-window";
const identifiers = ["jti", "iss", "aud", "budget", "unit"] as const;
const integers = ["allot", "seq", "iat", "nbf", "exp"] as const;
const producerFields = ["attestorKeyId", "grantDigest", "windowStart", "windowEnd", ...identifiers, ...integers];
const payloadFields = ["v", "grant_digest", "window_start", "window_end", ...identifiers, ...integers];
const factsFields = [...producerFields, "version", "attestorKeyFingerprint", "digest", "verification", "trust"];
const text = (value: string): Tagged => ({ t: "string", v: strUtf8(value) });
const number = (value: number): Tagged => ({ t: "int", v: value });

/** Exact producer fields for one issuer allotment. */
export interface BudgetWindow {
  readonly attestorKeyId: string;
  readonly jti: string;
  readonly iss: string;
  readonly aud: string;
  readonly budget: string;
  readonly unit: string;
  readonly grantDigest: Uint8Array;
  readonly allot: number;
  readonly seq: number;
  readonly windowStart: number;
  readonly windowEnd: number;
  readonly iat: number;
  readonly nbf: number;
  readonly exp: number;
}

/** Structurally decoded claims with signature, window and trust unevaluated. */
export interface DecodedBudgetWindow extends BudgetWindow {
  readonly version: 1;
  readonly verification: "not_evaluated";
}

/** Independently expected meter, grant digest, sequence floor, freshness and time. */
export interface ExpectedBudgetWindow {
  readonly attestor: HistoricalPublicKey;
  readonly issuer: string;
  readonly audience: string;
  readonly budget: string;
  readonly unit: string;
  readonly grantDigest: Uint8Array;
  readonly minSeq: number;
  readonly maxAge: number;
  readonly now: number;
  readonly bounds?: Bounds;
}

/** Verified exact budget-window bindings with trust unevaluated. */
export interface BudgetWindowFacts extends BudgetWindow {
  readonly version: 1;
  readonly attestorKeyFingerprint: Uint8Array;
  readonly digest: Uint8Array;
  readonly verification: "signature_and_window";
  readonly trust: "not_evaluated";
}

function nonnegative(value: unknown, bounds: Bounds): void {
  integer(value, bounds);
  assert(value >= 0 && !Object.is(value, -0), "budget window: nonnegative integer");
}

function validate(claims: BudgetWindow, b: Bounds): void {
  kid(claims.attestorKeyId, b);
  for (const name of identifiers) identifier(claims[name], b);
  bytes(claims.grantDigest, 32);
  for (const name of integers) nonnegative(claims[name], b);
  nonnegative(claims.windowStart, b);
  nonnegative(claims.windowEnd, b);
  assert(claims.seq >= 1 && claims.windowStart <= claims.nbf && claims.nbf < claims.exp &&
    claims.exp <= claims.windowEnd && claims.iat <= claims.nbf, "budget window: structural laws");
}

function parsed(compact: Uint8Array, b: Bounds) {
  const segments = parseFraming(compact, b);
  const header = parseHeader(segments.protectedBytes, b);
  const p = exact(jsonDecode(segments.payloadBytes, b), payloadFields);
  assert(header.alg === "EdDSA" && header.typ === profile && int(p.v.get("v")) === 1 && equal(jcsEncode(p, b), segments.payloadBytes), "budget window: canonical profile");
  const value = {
    attestorKeyId: header.keyId, jti: string(p.v.get("jti")), iss: string(p.v.get("iss")), aud: string(p.v.get("aud")),
    budget: string(p.v.get("budget")), unit: string(p.v.get("unit")), grantDigest: digest(p.v.get("grant_digest")),
    allot: int(p.v.get("allot")), seq: int(p.v.get("seq")), windowStart: int(p.v.get("window_start")), windowEnd: int(p.v.get("window_end")),
    iat: int(p.v.get("iat")), nbf: int(p.v.get("nbf")), exp: int(p.v.get("exp")),
  };
  validate(value, b);
  return { value, segments };
}

/** Produces the exact signing segments for a budget window. */
export function attestationSigningInput(window: BudgetWindow, bounds: Bounds = MAXIMUM_BOUNDS): Result<SigningInput> {
  return trying(() => {
    shape(window, producerFields);
    const b = coerceBounds(bounds);
    validate(window, b);
    const h = jcsEncode({ t: "object", v: new Map([["alg", text("EdDSA")], ["kid", text(window.attestorKeyId)], ["typ", text(profile)]]) }, b);
    const payload = new Map<string, Tagged>([["v", number(1)], ["grant_digest", text(utf8Str(base64urlEncode(window.grantDigest)))],
      ["window_start", number(window.windowStart)], ["window_end", number(window.windowEnd)]]);
    for (const name of identifiers) payload.set(name, text(window[name]));
    for (const name of integers) payload.set(name, number(window[name]));
    const p = jcsEncode({ t: "object", v: payload }, b);
    jsonDecode(h, b);
    jsonDecode(p, b);
    const protectedSegment = base64urlEncode(h), payloadSegment = base64urlEncode(p);
    checkAssemblyBounds(protectedSegment.length, payloadSegment.length, b);
    return { kind: "budget_window", protectedSegment, payloadSegment };
  });
}

/** Assembles a budget-window compact and revalidates its exact canonical bytes. */
export function assembleCompact(input: SigningInput, signature: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => {
    shape(input, ["kind", "protectedSegment", "payloadSegment"]);
    const b = coerceBounds(bounds);
    assert(input.kind === "budget_window" && input.protectedSegment instanceof Uint8Array && input.payloadSegment instanceof Uint8Array,
      "budget window: signing input");
    bytes(signature, 64);
    checkAssemblyBounds(input.protectedSegment.length, input.payloadSegment.length, b);
    const result = assembleSegments(input, signature);
    assert(result.ok, "budget window: assembly");
    parsed(result.value, b);
    return result.value;
  });
}

/** Decodes the closed attestation without verifying it. */
export function decodeAttestation(compact: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<DecodedBudgetWindow> {
  return trying(() => redactedInspection<DecodedBudgetWindow>({ ...parsed(compact, coerceBounds(bounds)).value,
    version: 1, verification: "not_evaluated" }, "BudgetWindow.V1.DecodedBudgetWindow"));
}

/** Checks an attestation's signature, key containment, exact meter, grant, floor, freshness and time. */
export function verifyAttestation(compact: Uint8Array, expected: ExpectedBudgetWindow): Result<BudgetWindowFacts> {
  return trying(() => {
    shape(expected, ["attestor", "issuer", "audience", "budget", "unit", "grantDigest", "minSeq", "maxAge", "now"], "bounds");
    const b = coerceBounds(expected.bounds ?? MAXIMUM_BOUNDS);
    shape(expected.attestor, ["keyId", "publicKey", "validFrom", "validBefore"]);
    validateHistoricalKey(expected.attestor, b, EDDSA);
    for (const id of [expected.issuer, expected.audience, expected.budget, expected.unit]) identifier(id, b);
    for (const value of [expected.minSeq, expected.maxAge, expected.now]) nonnegative(value, b);
    bytes(expected.grantDigest, 32);
    const { value, segments } = parsed(compact, b);
    assert(value.attestorKeyId === expected.attestor.keyId && value.iss === expected.issuer && value.aud === expected.audience &&
      value.budget === expected.budget && value.unit === expected.unit && equal(value.grantDigest, expected.grantDigest), "budget window: expected bindings");
    assert(value.iat >= expected.attestor.validFrom && value.nbf >= expected.attestor.validFrom &&
      (expected.attestor.validBefore === null || value.exp <= expected.attestor.validBefore) && value.nbf <= expected.now && expected.now < value.exp &&
      expected.now - value.iat <= expected.maxAge && value.seq >= expected.minSeq, "budget window: time or sequence");
    assert(verifyStrict(segments.signingInput, segments.signature, expected.attestor.publicKey), "budget window: signature");
    return redacted<BudgetWindowFacts>({ ...value, version: 1, attestorKeyFingerprint: publicKeyThumbprintRaw(expected.attestor.publicKey),
      digest: sha256(compact), verification: "signature_and_window", trust: "not_evaluated" }, "BudgetWindow.V1.BudgetWindowFacts");
  });
}

function validateFacts(facts: BudgetWindowFacts, b: Bounds): void {
  assertFactFields(facts, factsFields);
  validate(facts, b);
  bytes(facts.digest, 32);
  bytes(facts.attestorKeyFingerprint, 32);
  assert(facts.version === 1 && facts.verification === "signature_and_window" && facts.trust === "not_evaluated", "budget window: facts markers");
}

/** Returns the remaining allotment after an integer draw, or the value-free exceeded refusal. */
export function allotmentHeadroom(facts: BudgetWindowFacts, draw: number): Headroom {
  const result = trying(() => {
    validateFacts(facts, MAXIMUM_BOUNDS);
    nonnegative(draw, MAXIMUM_BOUNDS);
    assert(draw <= facts.allot, "budget window: exceeded");
    return facts.allot - draw;
  });
  return result.ok ? result : { ok: false, error: "exceeded" };
}

/** Hashes the exact compact after bounded framing, independently of its grant profile. */
export function grantDigest(compact: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => {
    assert(compact instanceof Uint8Array, "budget window: grant compact bytes");
    scanCompact(compact, coerceBounds(bounds));
    return sha256(compact);
  });
}

/** Hashes the exact structurally valid attestation, without checking its signature. */
export function attestationDigest(compact: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => {
    parsed(compact, coerceBounds(bounds));
    return sha256(compact);
  });
}

/** Checks sequence, issuance and the allowed window partition for one budget lineage. */
export function verifySuccessor(previous: BudgetWindowFacts, next: BudgetWindowFacts, bounds: Bounds = MAXIMUM_BOUNDS): Result<void> {
  return trying(() => {
    const b = coerceBounds(bounds);
    validateFacts(previous, b);
    validateFacts(next, b);
    assert(previous.iss === next.iss && previous.budget === next.budget && previous.unit === next.unit &&
      next.seq > previous.seq && next.iat >= previous.iat &&
      ((next.windowStart === previous.windowStart && next.windowEnd === previous.windowEnd) || next.windowStart >= previous.windowEnd),
    "budget window: successor relation");
  });
}

/** Detects two verified facts for the same issuer, budget and sequence with distinct compact digests. */
export function equivocation(a: BudgetWindowFacts, b: BudgetWindowFacts): boolean {
  const result = trying(() => {
    validateFacts(a, MAXIMUM_BOUNDS);
    validateFacts(b, MAXIMUM_BOUNDS);
    return a.iss === b.iss && a.budget === b.budget && a.seq === b.seq && !equal(a.digest, b.digest);
  });
  return result.ok && result.value;
}
