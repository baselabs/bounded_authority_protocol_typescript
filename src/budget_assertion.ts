/** Issuer-signed ceiling and cumulative spend for an exact grant and audience. @module budgetAssertion */
import { base64urlEncode } from "./base64url.js";
import { coerceBounds, MAXIMUM_BOUNDS, resolve, type Bounds } from "./bounds.js";
import { assembleSegments, type SigningInput } from "./compact.js";
import { bytes, checkAssemblyBounds, digest, equal, exact, identifier, int, integer, kid, parseFraming, parseHeader, string } from "./content_assertion_stages.js";
import { parseDelegatedGrant, parseRootGrant } from "./delegation_codec.js";
import { artifactHash, shape } from "./detached_artifact_fields.js";
import { sha256, verifyStrict } from "./ed25519.js";
import { assert, trying, type Result } from "./error.js";
import type { GrantDecoded } from "./facts.js";
import { jcsEncode } from "./jcs.js";
import { jsonDecode, strUtf8, utf8Str, type Tagged } from "./json.js";
import { publicKeyThumbprintRaw } from "./jwk.js";
import { assertFactFields, redacted, redactedInspection } from "./redact.js";
import { issuedInWindow, validateRootKeys } from "./root_keys.js";
import type { HistoricalPublicKey } from "./v1.js";

const profile = "ba+budget-assertion";
const payloadFields = ["aud", "cap", "cur", "digest", "iat", "iss", "jti", "seq", "spent", "v", "window_end", "window_start"];
const assertionFields = ["keyId", "jti", "iss", "aud", "grantDigest", "currency", "cap", "spent", "seq", "windowStart", "windowEnd", "iat"];
const factFields = ["version", "keyId", "keyFingerprint", "jti", "iss", "aud", "grantDigest", "seq", "windowStart", "windowEnd", "iat",
  "digest", "verification", "trust"];
const text = (value: string): Tagged => ({ t: "string", v: strUtf8(value) });
const number = (value: number): Tagged => ({ t: "int", v: value });

/** Issuer producer fields for a major-2 budget assertion. */
export interface Assertion {
  readonly keyId: string;
  readonly jti: string;
  readonly iss: string;
  readonly aud: string;
  readonly grantDigest: Uint8Array;
  readonly currency: string;
  readonly cap: number;
  readonly spent: number;
  readonly seq: number;
  readonly windowStart: number;
  readonly windowEnd: number;
  readonly iat: number;
}

/** Structurally decoded budget claims with verification unevaluated. */
export interface Decoded extends Assertion {
  readonly verification: "not_evaluated";
}

/** Host-supplied trusted keys, sequence floor and evaluation context. */
export interface Expected {
  readonly rootKeys: readonly HistoricalPublicKey[];
  readonly issuer: string;
  readonly audience: string;
  readonly minSeq: number;
  readonly now: number;
  readonly bounds?: Bounds;
}

/** Exact grant and assertion compacts for one already-verified chain link. */
export interface Link {
  readonly parentAssertion: Uint8Array;
  readonly parentGrant: Uint8Array;
  readonly childAssertion: Uint8Array;
  readonly childGrant: Uint8Array;
}

/** Independent context and sequence floors for a parent and child assertion. */
export interface ExpectedLink extends Omit<Expected, "minSeq"> {
  readonly parentMinSeq: number;
  readonly childMinSeq: number;
}

/** Redacted verified bindings for one budget assertion. */
export interface Facts extends Omit<Assertion, "currency" | "cap" | "spent"> {
  readonly version: 2;
  readonly keyFingerprint: Uint8Array;
  readonly digest: Uint8Array;
  readonly verification: "signature_and_window";
  readonly trust: "not_evaluated";
}

/** Verified bindings for both budget assertions at one delegation link. */
export interface LinkFacts {
  readonly parent: Facts;
  readonly child: Facts;
}

/** Remaining minor units or the single value-free refusal. */
export type Headroom = { readonly ok: true; readonly value: number } | { readonly ok: false; readonly error: "exceeded" };

function nonnegative(value: unknown, bounds: Bounds): asserts value is number {
  integer(value, bounds);
  assert(value >= 0, "budget assertion: nonnegative integer");
}

function validateBindings(value: Omit<Assertion, "currency" | "cap" | "spent">, b: Bounds): void {
  kid(value.keyId, b);
  for (const id of [value.jti, value.iss, value.aud]) identifier(id, b);
  artifactHash(value.grantDigest);
  for (const n of [value.seq, value.windowStart, value.windowEnd, value.iat]) nonnegative(n, b);
  assert(value.seq >= 1 && value.windowStart < value.windowEnd && value.iat < value.windowEnd, "budget assertion: sequence and window");
}

function validateAssertion(value: Assertion, b: Bounds): void {
  validateBindings(value, b);
  nonnegative(value.cap, b);
  nonnegative(value.spent, b);
  assert(value.spent <= value.cap && typeof value.currency === "string" && value.currency.length === 3 && !/[^A-Z]/.test(value.currency), "budget assertion: cap and currency");
}

function parse(compact: Uint8Array, b: Bounds) {
  const segments = parseFraming(compact, b);
  const header = parseHeader(segments.protectedBytes, b);
  const p = exact(jsonDecode(segments.payloadBytes, b), payloadFields);
  assert(header.alg === "EdDSA" && header.typ === profile && int(p.v.get("v")) === 2 &&
    equal(jcsEncode(p, b), segments.payloadBytes), "budget assertion: canonical profile");
  const decoded: Assertion = {
    keyId: header.keyId, jti: string(p.v.get("jti")), iss: string(p.v.get("iss")), aud: string(p.v.get("aud")),
    grantDigest: digest(p.v.get("digest")), currency: string(p.v.get("cur")), cap: int(p.v.get("cap")), spent: int(p.v.get("spent")),
    seq: int(p.v.get("seq")), windowStart: int(p.v.get("window_start")), windowEnd: int(p.v.get("window_end")), iat: int(p.v.get("iat")),
  };
  validateAssertion(decoded, b);
  return { segments, decoded };
}

/** Produces the exact issuer signing segments for a budget assertion. */
export function signingInput(assertion: Assertion, bounds: Bounds = MAXIMUM_BOUNDS): Result<SigningInput> {
  return trying(() => {
    shape(assertion, assertionFields);
    const b = coerceBounds(bounds);
    validateAssertion(assertion, b);
    const { keyId, jti, iss, aud, grantDigest, currency, cap, spent, seq, windowStart, windowEnd, iat } = assertion;
    const header: Tagged = { t: "object", v: new Map([["alg", text("EdDSA")], ["kid", text(keyId)], ["typ", text(profile)]]) };
    const payload: Tagged = { t: "object", v: new Map([
      ["v", number(2)], ["jti", text(jti)], ["iss", text(iss)], ["aud", text(aud)], ["iat", number(iat)], ["seq", number(seq)],
      ["window_start", number(windowStart)], ["window_end", number(windowEnd)], ["digest", text(utf8Str(base64urlEncode(grantDigest)))],
      ["cur", text(currency)], ["cap", number(cap)], ["spent", number(spent)],
    ]) };
    const hb = jcsEncode(header, b), pb = jcsEncode(payload, b);
    jsonDecode(hb, b);
    jsonDecode(pb, b);
    const protectedSegment = base64urlEncode(hb), payloadSegment = base64urlEncode(pb);
    checkAssemblyBounds(protectedSegment.length, payloadSegment.length, b);
    return { kind: "budget_assertion", protectedSegment, payloadSegment };
  });
}

/** Assembles exact previously prepared bytes and a caller-supplied strict Ed25519 signature. */
export function assembleCompact(input: SigningInput, signature: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => {
    shape(input, ["kind", "protectedSegment", "payloadSegment"]);
    const b = coerceBounds(bounds);
    assert(input.kind === "budget_assertion" && input.protectedSegment instanceof Uint8Array && input.payloadSegment instanceof Uint8Array,
      "budget assertion: signing input");
    checkAssemblyBounds(input.protectedSegment.length, input.payloadSegment.length, b);
    bytes(signature, 64);
    const compact = assembleSegments(input, signature);
    assert(compact.ok, "budget assertion: assembly");
    parse(compact.value, b);
    return compact.value;
  });
}

/** Decodes closed canonical claims for diagnostics. */
export function decode(compact: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<Decoded> {
  return trying(() => redactedInspection<Decoded>({ ...parse(compact, coerceBounds(bounds)).decoded, verification: "not_evaluated" }, "BudgetAssertion.Decoded"));
}

function context(value: Omit<Expected, "minSeq">, b: Bounds): ReadonlyMap<string, HistoricalPublicKey> {
  identifier(value.issuer, b);
  identifier(value.audience, b);
  assert(Number.isSafeInteger(value.now), "budget assertion: evaluation time");
  return validateRootKeys(value.rootKeys, b);
}

function verifyParsed(parsed: ReturnType<typeof parse>, compact: Uint8Array, grantCompact: Uint8Array, grant: GrantDecoded,
  expected: Pick<Expected, "issuer" | "audience" | "now">, minSeq: number, roots: ReadonlyMap<string, HistoricalPublicKey>): Facts {
  const { decoded, segments } = parsed;
  const key = roots.get(decoded.keyId);
  assert(key !== undefined && issuedInWindow(decoded.iat, key), "budget assertion: trusted key at issuance");
  assert(equal(decoded.grantDigest, sha256(grantCompact)) && decoded.iss === expected.issuer && decoded.iss === grant.issuer &&
    decoded.aud === expected.audience && grant.audiences.includes(decoded.aud) && decoded.windowEnd <= grant.expiresAt &&
    decoded.windowStart <= expected.now && expected.now < decoded.windowEnd && decoded.seq >= minSeq, "budget assertion: expected bindings");
  assert(verifyStrict(segments.signingInput, segments.signature, key.publicKey), "budget assertion: signature");
  const { keyId, jti, iss, aud, grantDigest, seq, windowStart, windowEnd, iat } = decoded;
  return redacted<Facts>({ version: 2, keyId, keyFingerprint: publicKeyThumbprintRaw(key.publicKey), jti, iss, aud, grantDigest,
    seq, windowStart, windowEnd, iat, digest: sha256(compact), verification: "signature_and_window", trust: "not_evaluated" }, "BudgetAssertion.Facts");
}

/** Verifies an issuer budget assertion bound to the exact signed ordinary or offline root grant. */
export function verify(compact: Uint8Array, grantCompact: Uint8Array, expected: Expected): Result<Facts> {
  return trying(() => {
    shape(expected, ["rootKeys", "issuer", "audience", "minSeq", "now"], "bounds");
    const b = coerceBounds(expected.bounds ?? MAXIMUM_BOUNDS);
    nonnegative(expected.minSeq, b);
    const roots = context(expected, b);
    const parsed = parse(compact, b);
    const grant = parseRootGrant(grantCompact, b);
    const key = roots.get(grant.decoded.keyId);
    assert(key !== undefined && verifyStrict(grant.segments.signingInput, grant.segments.signature, key.publicKey), "budget assertion: root grant signature");
    return verifyParsed(parsed, compact, grantCompact, grant.decoded, expected, expected.minSeq, roots);
  });
}

/** Checks accounting attenuation for one link of a delegation chain verified by the host. */
export function verifyLink(link: Link, expected: ExpectedLink): Result<LinkFacts> {
  return trying(() => {
    shape(link, ["parentAssertion", "parentGrant", "childAssertion", "childGrant"]);
    shape(expected, ["rootKeys", "issuer", "audience", "parentMinSeq", "childMinSeq", "now"], "bounds");
    const b = coerceBounds(expected.bounds ?? MAXIMUM_BOUNDS);
    nonnegative(expected.parentMinSeq, b);
    nonnegative(expected.childMinSeq, b);
    assert(expected.childMinSeq >= expected.parentMinSeq, "budget assertion: child sequence floor");
    const roots = context(expected, b);
    const delegatedParent = trying(() => parseRootGrant(link.parentGrant, b));
    const parentGrant = delegatedParent.ok ? delegatedParent.value : parseDelegatedGrant(link.parentGrant, b);
    const childGrant = parseDelegatedGrant(link.childGrant, b);
    assert(equal(childGrant.parentDigest, sha256(link.parentGrant)), "budget assertion: parent grant link");
    const parent = parse(link.parentAssertion, b), child = parse(link.childAssertion, b);
    const pf = verifyParsed(parent, link.parentAssertion, link.parentGrant, parentGrant.decoded, expected, expected.parentMinSeq, roots);
    const cf = verifyParsed(child, link.childAssertion, link.childGrant, childGrant.decoded, expected, expected.childMinSeq, roots);
    const p = parent.decoded, c = child.decoded;
    assert(c.windowStart >= p.windowStart && c.windowEnd <= p.windowEnd && c.cap <= p.cap && c.currency === p.currency &&
      c.cap - c.spent <= p.cap - p.spent, "budget assertion: link attenuation");
    return redacted({ parent: pf, child: cf }, "BudgetAssertion.LinkFacts");
  });
}

/** Calculates the signed remaining headroom after one amount, for the compact bound to the facts. */
export function headroom(compact: Uint8Array, facts: Facts, amount: number): Headroom {
  const result = trying(() => {
    const b = MAXIMUM_BOUNDS;
    assertFactFields(facts, factFields);
    validateBindings(facts, b);
    artifactHash(facts.keyFingerprint);
    artifactHash(facts.digest);
    assert(facts.version === 2 && facts.verification === "signature_and_window" && facts.trust === "not_evaluated", "budget assertion: verified markers");
    nonnegative(amount, b);
    const { decoded } = parse(compact, b);
    assert(equal(sha256(compact), facts.digest), "budget assertion: matching compact");
    const remaining = decoded.cap - decoded.spent - amount;
    assert(remaining >= 0, "budget assertion: exceeded");
    return remaining;
  });
  return result.ok ? result : { ok: false, error: "exceeded" };
}
