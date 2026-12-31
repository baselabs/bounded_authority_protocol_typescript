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
  /** Public key identifier in the protected header. */
  readonly attestorKeyId: string;
  /** Signed unique artifact identifier. */
  readonly jti: string;
  /** Exact issuer identity in the signed payload. */
  readonly iss: string;
  /** Exact audience scoped by the signed object. */
  readonly aud: string;
  /** Opaque budget lineage identifier. */
  readonly budget: string;
  /** Time or budget unit named by the signed profile. */
  readonly unit: string;
  /** Digest of the exact signed grant compact. */
  readonly grantDigest: Uint8Array;
  /** Signed allotment in the specified unit. */
  readonly allot: number;
  /** Signed sequence for the corresponding budget scope. */
  readonly seq: number;
  /** Inclusive start of the signed window. */
  readonly windowStart: number;
  /** Exclusive end of the signed window. */
  readonly windowEnd: number;
  /** Signed issue time in Unix seconds. */
  readonly iat: number;
  /** Inclusive start of assertion validity. */
  readonly nbf: number;
  /** Exclusive assertion expiry. */
  readonly exp: number;
}

/** Structurally decoded claims with signature, window and trust unevaluated. */
export interface DecodedBudgetWindow extends BudgetWindow {
  /** Wire revision or exact opaque object version. */
  readonly version: 1;
  /** Completed stage of protocol verification. */
  readonly verification: "not_evaluated";
}

/** Independently expected meter, grant digest, sequence floor, freshness and time. */
export interface ExpectedBudgetWindow {
  /** Caller-selected historical attestor key. */
  readonly attestor: HistoricalPublicKey;
  /** Issuer from the signed object or independent caller context. */
  readonly issuer: string;
  /** Audience from independent caller context. */
  readonly audience: string;
  /** Opaque budget lineage identifier. */
  readonly budget: string;
  /** Time or budget unit named by the signed profile. */
  readonly unit: string;
  /** Digest of the exact signed grant compact. */
  readonly grantDigest: Uint8Array;
  /** The host’s durable minimum sequence for this lineage. */
  readonly minSeq: number;
  /** Maximum assertion age in seconds. */
  readonly maxAge: number;
  /** Caller-supplied evaluation time. */
  readonly now: number;
  /** Caller-selected tighter verification limits. */
  readonly bounds?: Bounds;
}

/** Verified exact budget-window bindings with trust unevaluated. */
export interface BudgetWindowFacts extends BudgetWindow {
  /** Wire revision or exact opaque object version. */
  readonly version: 1;
  /** RFC 7638 thumbprint of the attestor key. */
  readonly attestorKeyFingerprint: Uint8Array;
  /** Raw SHA-256 or the profile-specific digest of the bound bytes. */
  readonly digest: Uint8Array;
  /** Completed stage of protocol verification. */
  readonly verification: "signature_and_window";
  /** Caller trust policy remains unevaluated. */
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

/**
 * Produces exact issuer signing segments for a budget window.
 * @category Budget windows
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { budgetWindow } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(budgetWindow.attestationSigningInput({} as budgetWindow.BudgetWindow), { ok: false });
 * ```
 */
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

/**
 * Assembles a budget-window compact and revalidates its exact canonical bytes.
 * @category Budget windows
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { budgetWindow, type SigningInput } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(budgetWindow.assembleCompact({} as SigningInput, new Uint8Array()), { ok: false });
 * ```
 */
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

/**
 * Decodes the closed attestation with verification unevaluated.
 * @category Budget windows
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { budgetWindow } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(budgetWindow.decodeAttestation(new Uint8Array()), { ok: false });
 * ```
 */
export function decodeAttestation(compact: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<DecodedBudgetWindow> {
  return trying(() => redactedInspection<DecodedBudgetWindow>({ ...parsed(compact, coerceBounds(bounds)).value,
    version: 1, verification: "not_evaluated" }, "BudgetWindow.V1.DecodedBudgetWindow"));
}

/**
 * Checks a budget-window attestation against its meter, grant, key window, freshness, floor and time.
 * @category Budget windows
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { budgetWindow } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(budgetWindow.verifyAttestation(new Uint8Array(), {} as budgetWindow.ExpectedBudgetWindow), { ok: false });
 * ```
 */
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

/**
 * Returns the remaining allotment after an integer draw, or the exceeded refusal.
 * @category Budget windows
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { budgetWindow } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(budgetWindow.allotmentHeadroom({} as budgetWindow.BudgetWindowFacts, 1), { ok: false, error: "exceeded" });
 * ```
 */
export function allotmentHeadroom(facts: BudgetWindowFacts, draw: number): Headroom {
  const result = trying(() => {
    validateFacts(facts, MAXIMUM_BOUNDS);
    nonnegative(draw, MAXIMUM_BOUNDS);
    assert(draw <= facts.allot, "budget window: exceeded");
    return facts.allot - draw;
  });
  return result.ok ? result : { ok: false, error: "exceeded" };
}

/**
 * Hashes the exact compact after bounded framing.
 * @category Budget windows
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { budgetWindow, strUtf8 } from "@bounded-authority-protocol/verifier";
 * const grant = budgetWindow.grantDigest(strUtf8("e30.e30.AA"));
 * assert.ok(grant.ok);
 * assert.equal(grant.value.length, 32);
 * ```
 */
export function grantDigest(compact: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => {
    assert(compact instanceof Uint8Array, "budget window: grant compact bytes");
    scanCompact(compact, coerceBounds(bounds));
    return sha256(compact);
  });
}

/**
 * Hashes the exact structurally valid attestation with verification unevaluated.
 * @category Budget windows
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { budgetWindow } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(budgetWindow.attestationDigest(new Uint8Array()), { ok: false });
 * ```
 */
export function attestationDigest(compact: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => {
    parsed(compact, coerceBounds(bounds));
    return sha256(compact);
  });
}

/**
 * Checks sequence, issuance and the allowed window partition for one budget lineage.
 * @category Budget windows
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { budgetWindow } from "@bounded-authority-protocol/verifier";
 * const missing = {} as budgetWindow.BudgetWindowFacts;
 * assert.deepEqual(budgetWindow.verifySuccessor(missing, missing), { ok: false });
 * ```
 */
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

/**
 * Detects two complete facts for the same issuer, budget and sequence with distinct compact digests.
 * @category Budget windows
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { budgetWindow } from "@bounded-authority-protocol/verifier";
 * const missing = {} as budgetWindow.BudgetWindowFacts;
 * assert.equal(budgetWindow.equivocation(missing, missing), false);
 * ```
 */
export function equivocation(a: BudgetWindowFacts, b: BudgetWindowFacts): boolean {
  const result = trying(() => {
    validateFacts(a, MAXIMUM_BOUNDS);
    validateFacts(b, MAXIMUM_BOUNDS);
    return a.iss === b.iss && a.budget === b.budget && a.seq === b.seq && !equal(a.digest, b.digest);
  });
  return result.ok && result.value;
}
