/** Signed sandbox bounds, holder-bound session intent and host enforcement acknowledgments. @module sessionBounds */
import { base64urlEncode } from "./base64url.js";
import { coerceBounds, MAXIMUM_BOUNDS, resolve, type Bounds } from "./bounds.js";
import { assembleSegments, type SigningInput } from "./compact.js";
import { bytes, checkAssemblyBounds, digest, EDDSA, equal, exact, identifier, int, integer, kid, parseFraming, parseHeader,
  string, validateHistoricalKey } from "./content_assertion_stages.js";
import { artifactHash, invocationId, shape } from "./detached_artifact_fields.js";
import { sha256, verifyStrict } from "./ed25519.js";
import { assert, trying, type Result } from "./error.js";
import type { EnvelopeFacts } from "./facts.js";
import { jcsEncode } from "./jcs.js";
import { jsonDecode, type Tagged } from "./json.js";
import { publicKeyThumbprintRaw } from "./jwk.js";
import { redacted, redactedInspection } from "./redact.js";
import { issuedInWindow } from "./root_keys.js";
import { arrayBound, canonicalPolicy, contains, opaque, policyDigest, policyFromWire, sessionArguments, sessionContext, text,
  wireArray, wireDigest, wireEncode, wireMap, wireText, withinBounds, type SandboxBounds, type SessionContext, type SessionIntent } from "./session_policy.js";
import type { HistoricalPublicKey } from "./v1.js";
import { checkEnvelope, decodeGrant, proofSigningInput, type TrustedIssuer } from "./v2.js";

export { boundsDigest, canonicalBounds, sessionArguments, withinBounds } from "./session_policy.js";
export type { CommandPattern, Root, SandboxBounds, SessionContext, SessionIntent, ToolServer } from "./session_policy.js";

const operation = "ba.acp.session.create";
const statementKind = "session_bounds";
const ackKind = "enforcement_acknowledgment";
const profiles = { [statementKind]: "ba+session-bounds", [ackKind]: "ba+enforcement-acknowledgment" };
const statementKeys = ["aud", "bounds", "bounds_digest", "build_identity", "decision_id", "exp", "iat", "iss", "nbf", "nonce", "v"];
const ackKeys = ["ba_inv", "bounds_digest", "iat", "mechanisms", "session_id", "statement_digest", "v"];
const expectedStatementKeys = ["trustedIssuer", "issuer", "audience", "buildIdentity", "nonce", "decisionId", "evaluationTime", "clockSkew", "seenNonces"];
const number = (value: number): Tagged => ({ t: "int", v: value });

/** Signed issuer fields for a canonical policy. */
export interface BoundsStatement {
  /** Key ID from the issuer’s protected header. */
  readonly issuerKeyId: string;
  /** Issuer from the signed object or independent caller context. */
  readonly issuer: string;
  /** Audience from independent caller context. */
  readonly audience: string;
  /** Exact application build identity. */
  readonly buildIdentity: string;
  /** Expected single-use ceremony challenge. */
  readonly nonce: string;
  /** Expected issuer decision reference. */
  readonly decisionId: string;
  /** Signed issue time in Unix seconds. */
  readonly issuedAt: number;
  /** Inclusive start of validity in Unix seconds. */
  readonly notBefore: number;
  /** Exclusive expiry in Unix seconds. */
  readonly expiresAt: number;
  /** Canonical issuer sandbox restrictions. */
  readonly sandboxBounds: SandboxBounds;
}

/** Closed caller-supplied context for a fresh issuer statement. */
export interface ExpectedBoundsStatement {
  /** Explicit already-trusted issuer public key. */
  readonly trustedIssuer: HistoricalPublicKey;
  /** Issuer from the signed object or independent caller context. */
  readonly issuer: string;
  /** Audience from independent caller context. */
  readonly audience: string;
  /** Exact application build identity. */
  readonly buildIdentity: string;
  /** Expected single-use ceremony challenge. */
  readonly nonce: string;
  /** Expected issuer decision reference. */
  readonly decisionId: string;
  /** Caller-supplied Unix time in seconds. */
  readonly evaluationTime: number;
  /** Explicit permitted time skew in seconds. */
  readonly clockSkew: number;
  /** Host-observed nonce history for the statement. */
  readonly seenNonces: readonly string[];
  /** Caller-selected tighter verification limits. */
  readonly bounds?: Bounds;
}

/** Decoded statement and policy digest, with verification unevaluated. */
export interface DecodedBoundsStatement extends BoundsStatement {
  /** Wire revision or exact opaque object version. */
  readonly version: 1;
  /** Raw digest of the canonical sandbox policy. */
  readonly boundsDigest: Uint8Array;
  /** Completed stage of protocol verification. */
  readonly verification: "not_evaluated";
}

/** Host-pinned bindings after checking the issuer statement's signature and context. */
export interface BoundsStatementFacts extends Omit<DecodedBoundsStatement, "verification"> {
  /** Raw thumbprint of the trusted issuer key. */
  readonly issuerKeyFingerprint: Uint8Array;
  /** SHA-256 of the exact signed bounds statement. */
  readonly statementDigest: Uint8Array;
  /** Completed stage of protocol verification. */
  readonly verification: "signature_and_binding";
  /** Caller trust policy remains unevaluated. */
  readonly trust: "not_evaluated";
}

/** Producer input for the major-2 proof on a session creation request. */
export interface SessionProof {
  /** Raw holder public key for the proof. */
  readonly holderPublicKey: Uint8Array;
  /** Exact compact of the applicable grant. */
  readonly grantCompact: Uint8Array;
  /** Holder proof identifier. */
  readonly proofId: string;
  /** Independent invocation UUID. */
  readonly invocationId: string;
  /** Signed issue time in Unix seconds. */
  readonly issuedAt: number;
  /** Expected single-use ceremony challenge. */
  readonly nonce: string;
  /** Exact normalized HTTPS request target. */
  readonly targetUri: string;
  /** Requested session configuration and its two signed digest bindings. */
  readonly intent: SessionIntent;
}

/** Presented ordinary major-2 grant and holder proof. */
export interface Credentials {
  /** Exact proposed grant payload, or the named grant reference in a record. */
  readonly grant: Uint8Array;
  /** Presented holder proof bytes or recorded proof digest. */
  readonly proof: Uint8Array;
}

/** Independent session request context and the issuer statement to reverify. */
export interface ExpectedSession {
  /** Explicit already-trusted issuer public key. */
  readonly trustedIssuer: TrustedIssuer;
  /** Issuer from the signed object or independent caller context. */
  readonly issuer: string;
  /** Audience from independent caller context. */
  readonly audience: string;
  /** Exact normalized HTTPS request target. */
  readonly targetUri: string;
  /** Independent invocation UUID. */
  readonly invocationId: string;
  /** Upper bound on proof age in seconds. */
  readonly proofMaxAge: number;
  /** Requested session configuration and its two signed digest bindings. */
  readonly intent: SessionIntent;
  /** Exact issuer bounds statement compact supplied by the caller. */
  readonly boundsStatement: Uint8Array;
  /** Caller’s exact issuer context for the bounds statement. */
  readonly statementContext: ExpectedBoundsStatement;
}

/** One declared enforcement mechanism for a canonical policy member. */
export interface Mechanism {
  /** JSON-pointer path to one canonical policy member. */
  readonly member: string;
  /** Declared enforcement mechanism. */
  readonly mechanism: "filesystem-mediation" | "process-mediation" | "network-mediation" | "publication-broker" | "deny-all";
}

/** Producer fields for a host-signed enforcement acknowledgment. */
export interface EnforcementAcknowledgment {
  /** Issuer-selected host key identifier. */
  readonly hostKeyId: string;
  /** Raw digest of the canonical sandbox policy. */
  readonly boundsDigest: Uint8Array;
  /** SHA-256 of the exact signed bounds statement. */
  readonly statementDigest: Uint8Array;
  /** Independent invocation UUID. */
  readonly invocationId: string;
  /** Opaque host session ID. */
  readonly sessionId: string;
  /** Signed issue time in Unix seconds. */
  readonly issuedAt: number;
  /** Declared mediation entries for canonical policy member paths. */
  readonly mechanisms: readonly Mechanism[];
}

/** Independent host key, session binding and policy context for an acknowledgment. */
export interface ExpectedAcknowledgment {
  /** Explicit historical public key of the host. */
  readonly trustedHost: HistoricalPublicKey;
  /** Independent invocation UUID. */
  readonly invocationId: string;
  /** Opaque host session ID. */
  readonly sessionId: string;
  /** Exact issuer bounds statement compact supplied by the caller. */
  readonly boundsStatement: Uint8Array;
  /** Caller’s exact issuer context for the bounds statement. */
  readonly statementContext: ExpectedBoundsStatement;
  /** Independent session configuration to compare with bounds. */
  readonly sessionContext: SessionContext;
}

/** Decoded host claims with verification unevaluated. */
export interface DecodedEnforcementAcknowledgment extends EnforcementAcknowledgment {
  /** Wire revision or exact opaque object version. */
  readonly version: 1;
  /** Completed stage of protocol verification. */
  readonly verification: "not_evaluated";
}

/** Verified declarations and bindings for a host acknowledgment. */
export interface EnforcementAcknowledgmentFacts extends Omit<DecodedEnforcementAcknowledgment, "verification"> {
  /** Raw thumbprint of the authenticated host key. */
  readonly hostKeyFingerprint: Uint8Array;
  /** Completed stage of protocol verification. */
  readonly verification: "signature_and_binding";
  /** Caller trust policy remains unevaluated. */
  readonly trust: "not_evaluated";
}

type Kind = typeof statementKind | typeof ackKind;
type StatementFields = Omit<DecodedBoundsStatement, "verification">;
type AcknowledgmentFields = Omit<DecodedEnforcementAcknowledgment, "verification">;

function statementClaims(value: Omit<BoundsStatement, "sandboxBounds">, b: Bounds): void {
  kid(value.issuerKeyId, b);
  for (const id of [value.issuer, value.audience, value.decisionId]) identifier(id, b);
  text(value.buildIdentity, resolve(b, "identifier_bytes"));
  text(value.nonce, resolve(b, "nonce_bytes"));
  for (const time of [value.issuedAt, value.notBefore, value.expiresAt]) integer(time, b);
  assert(value.issuedAt < value.expiresAt && value.notBefore < value.expiresAt, "session: statement time window");
}

function acknowledgmentClaims(value: Omit<EnforcementAcknowledgment, "mechanisms">, b: Bounds): void {
  kid(value.hostKeyId, b);
  invocationId(value.invocationId);
  opaque(value.sessionId, b);
  integer(value.issuedAt, b);
  artifactHash(value.boundsDigest);
  artifactHash(value.statementDigest);
}

function mechanismList(entries: readonly Mechanism[], b: Bounds, ordered: boolean): Mechanism[] {
  arrayBound(entries, resolve(b, "array_items"));
  const members = new Set<string>();
  for (const entry of entries) {
    shape(entry, ["member", "mechanism"]);
    assert(typeof entry.member === "string" &&
      (/^\/(?:file_system_roots|command_patterns|network_destinations)(?:\/(?:0|[1-9][0-9]*))?$/.test(entry.member) ||
        entry.member === "/publication" || entry.member === "/publication/broker") && !/[^\x20-\x7e]/.test(entry.member) &&
      ["filesystem-mediation", "process-mediation", "network-mediation", "publication-broker", "deny-all"].includes(entry.mechanism) &&
      !members.has(entry.member), "session: mechanism entry");
    members.add(entry.member);
  }
  const sorted = [...entries].sort((left, right) => left.member < right.member ? -1 : left.member === right.member ? 0 : 1);
  assert(!ordered || sorted.every((value, i) => value === entries[i]), "session: sorted mechanisms");
  wireEncode(mechanismsWire(sorted), b);
  return sorted;
}

function mechanismsWire(mechanisms: readonly Mechanism[]): Tagged {
  return wireArray(mechanisms.map(({ member, mechanism }) => wireMap({ member: wireText(member), mechanism: wireText(mechanism) })));
}

function signingInput(kind: Kind, id: string, p: Tagged, b: Bounds): SigningInput {
  const header = wireMap({ alg: wireText("EdDSA"), kid: wireText(id), typ: wireText(profiles[kind]) });
  const protectedSegment = base64urlEncode(wireEncode(header, b));
  const payloadSegment = base64urlEncode(wireEncode(p, b));
  checkAssemblyBounds(protectedSegment.length, payloadSegment.length, b);
  return { kind, protectedSegment, payloadSegment };
}

function parsed<T>(kind: Kind, compact: Uint8Array, b: Bounds,
  read: (fields: ReadonlyMap<string, Tagged>, keyId: string, b: Bounds) => T) {
  const segments = parseFraming(compact, b);
  const h = parseHeader(segments.protectedBytes, b);
  const p = exact(jsonDecode(segments.payloadBytes, b), kind === statementKind ? statementKeys : ackKeys);
  assert(h.typ === profiles[kind] && h.alg === "EdDSA" && int(p.v.get("v")) === 1 &&
    equal(jcsEncode(p, b), segments.payloadBytes), "session: canonical profile");
  return { segments, value: read(p.v, h.keyId, b) };
}

function statementFields(p: ReadonlyMap<string, Tagged>, issuerKeyId: string, b: Bounds): StatementFields {
  const value = { issuerKeyId, issuer: string(p.get("iss")), audience: string(p.get("aud")), buildIdentity: string(p.get("build_identity")),
    nonce: string(p.get("nonce")), decisionId: string(p.get("decision_id")), issuedAt: int(p.get("iat")), notBefore: int(p.get("nbf")), expiresAt: int(p.get("exp")) };
  statementClaims(value, b);
  const boundsDigest = digest(p.get("bounds_digest"));
  artifactHash(boundsDigest);
  return { version: 1, ...value, sandboxBounds: policyFromWire(p.get("bounds"), b).policy, boundsDigest };
}

function acknowledgmentFields(p: ReadonlyMap<string, Tagged>, hostKeyId: string, b: Bounds): AcknowledgmentFields {
  const value = { hostKeyId, invocationId: string(p.get("ba_inv")), sessionId: string(p.get("session_id")), issuedAt: int(p.get("iat")),
    boundsDigest: digest(p.get("bounds_digest")), statementDigest: digest(p.get("statement_digest")) };
  acknowledgmentClaims(value, b);
  const wire = p.get("mechanisms");
  assert(wire?.t === "array", "session: acknowledgment mechanisms");
  const mechanisms = wire.v.map(entry => {
    const fields = exact(entry, ["member", "mechanism"]).v;
    return { member: string(fields.get("member")), mechanism: string(fields.get("mechanism")) as Mechanism["mechanism"] };
  });
  return { version: 1, ...value, mechanisms: mechanismList(mechanisms, b, true) };
}

function assemble(kind: Kind, input: SigningInput, signature: Uint8Array, b: Bounds): Uint8Array {
  shape(input, ["kind", "protectedSegment", "payloadSegment"]);
  assert(input.kind === kind && input.protectedSegment instanceof Uint8Array && input.payloadSegment instanceof Uint8Array, "session: signing input");
  bytes(signature, 64);
  checkAssemblyBounds(input.protectedSegment.length, input.payloadSegment.length, b);
  const compact = assembleSegments(input, signature);
  assert(compact.ok, "session: assembly");
  return compact.value;
}

function historical(key: HistoricalPublicKey, b: Bounds): void {
  shape(key, ["keyId", "publicKey", "validFrom", "validBefore"]);
  validateHistoricalKey(key, b, EDDSA);
}

function statement(compact: Uint8Array, expected: ExpectedBoundsStatement): BoundsStatementFacts {
  shape(expected, expectedStatementKeys, "bounds");
  const b = coerceBounds(expected.bounds === undefined ? MAXIMUM_BOUNDS : expected.bounds);
  historical(expected.trustedIssuer, b);
  for (const id of [expected.issuer, expected.audience, expected.decisionId]) identifier(id, b);
  text(expected.buildIdentity, resolve(b, "identifier_bytes"));
  text(expected.nonce, resolve(b, "nonce_bytes"));
  integer(expected.evaluationTime, b);
  assert(Number.isSafeInteger(expected.clockSkew) && expected.clockSkew >= 0 && expected.clockSkew <= resolve(b, "clock_skew"), "session: clock skew");
  arrayBound(expected.seenNonces, resolve(b, "array_items"));
  for (const nonce of expected.seenNonces) text(nonce, resolve(b, "nonce_bytes"));
  assert(new Set(expected.seenNonces).size === expected.seenNonces.length && !expected.seenNonces.includes(expected.nonce), "session: nonce history");
  const { value, segments } = parsed(statementKind, compact, b, statementFields);
  const key = expected.trustedIssuer;
  assert(equal(value.boundsDigest, policyDigest(canonicalPolicy(value.sandboxBounds, b).bytes)) && value.issuerKeyId === key.keyId &&
    value.issuer === expected.issuer && value.audience === expected.audience && value.buildIdentity === expected.buildIdentity &&
    value.nonce === expected.nonce && value.decisionId === expected.decisionId, "session: statement bindings");
  assert(value.issuedAt <= expected.evaluationTime + expected.clockSkew && value.notBefore <= expected.evaluationTime + expected.clockSkew &&
    value.expiresAt > expected.evaluationTime - expected.clockSkew && issuedInWindow(value.issuedAt, key), "session: statement time and key window");
  assert(verifyStrict(segments.signingInput, segments.signature, key.publicKey), "session: statement signature");
  return redacted<BoundsStatementFacts>({ ...value, issuerKeyFingerprint: publicKeyThumbprintRaw(key.publicKey), statementDigest: sha256(compact),
    verification: "signature_and_binding", trust: "not_evaluated" }, "SessionBounds.BoundsStatementFacts");
}

/**
 * Produces canonical issuer signing segments and binds the computed policy digest.
 * @category Session bounds
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { sessionBounds } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(sessionBounds.boundsStatementSigningInput({} as sessionBounds.BoundsStatement), { ok: false });
 * ```
 */
export function boundsStatementSigningInput(value: BoundsStatement, bounds: Bounds = MAXIMUM_BOUNDS): Result<SigningInput> {
  return trying(() => {
    shape(value, ["issuerKeyId", "issuer", "audience", "buildIdentity", "nonce", "decisionId", "issuedAt", "notBefore", "expiresAt", "sandboxBounds"]);
    const b = coerceBounds(bounds);
    statementClaims(value, b);
    const policy = canonicalPolicy(value.sandboxBounds, b);
    return signingInput(statementKind, value.issuerKeyId, wireMap({ v: number(1), iss: wireText(value.issuer), aud: wireText(value.audience),
      build_identity: wireText(value.buildIdentity), nonce: wireText(value.nonce), decision_id: wireText(value.decisionId),
      iat: number(value.issuedAt), nbf: number(value.notBefore), exp: number(value.expiresAt), bounds: policy.wire,
      bounds_digest: wireDigest(policyDigest(policy.bytes)) }), b);
  });
}

/**
 * Assembles and revalidates an issuer bounds statement.
 * @category Session bounds
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { sessionBounds, type SigningInput } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(sessionBounds.assembleBoundsStatement({} as SigningInput, new Uint8Array()), { ok: false });
 * ```
 */
export function assembleBoundsStatement(input: SigningInput, signature: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => {
    const b = coerceBounds(bounds);
    const compact = assemble(statementKind, input, signature, b);
    parsed(statementKind, compact, b, statementFields);
    return compact;
  });
}

/**
 * Decodes the canonical bounds statement with verification unevaluated.
 * @category Session bounds
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { sessionBounds } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(sessionBounds.decodeBoundsStatement(new Uint8Array()), { ok: false });
 * ```
 */
export function decodeBoundsStatement(compact: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<DecodedBoundsStatement> {
  return trying(() => redactedInspection<DecodedBoundsStatement>({ ...parsed(statementKind, compact, coerceBounds(bounds), statementFields).value,
    verification: "not_evaluated" }, "SessionBounds.DecodedBoundsStatement"));
}

/**
 * Verifies the issuer statement against its policy, nonce, trust, and exact caller context.
 * @category Session bounds
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { sessionBounds } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(sessionBounds.checkBoundsStatement(new Uint8Array(), {} as sessionBounds.ExpectedBoundsStatement), { ok: false });
 * ```
 */
export function checkBoundsStatement(compact: Uint8Array, expected: ExpectedBoundsStatement): Result<BoundsStatementFacts> {
  return trying(() => statement(compact, expected));
}

/**
 * Prepares a standard major-2 proof over the exact canonical session arguments.
 * @category Session bounds
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { sessionBounds } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(sessionBounds.sessionProofSigningInput({} as sessionBounds.SessionProof), { ok: false });
 * ```
 */
export function sessionProofSigningInput(value: SessionProof, bounds: Bounds = MAXIMUM_BOUNDS): Result<SigningInput> {
  return trying(() => {
    shape(value, ["holderPublicKey", "grantCompact", "proofId", "invocationId", "issuedAt", "nonce", "targetUri", "intent"]);
    const b = coerceBounds(bounds);
    text(value.nonce, resolve(b, "nonce_bytes"));
    assert(decodeGrant(value.grantCompact, b).ok, "session: major-2 standard grant");
    const args = sessionArguments(value.intent, b);
    assert(args.ok, "session: proof arguments");
    const { holderPublicKey, grantCompact, proofId, invocationId, issuedAt, nonce, targetUri } = value;
    const input = proofSigningInput({ holderPublicKey, grantCompact, proofId, invocationId, issuedAt, nonce, targetUri, method: "POST", operation, castArguments: args.value }, b);
    assert(input.ok, "session: proof signing input");
    return input.value;
  });
}

/**
 * Rechecks the issuer statement and verifies the major-2 session proof and containment.
 * @category Session bounds
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { sessionBounds } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(sessionBounds.checkSessionProof({} as sessionBounds.Credentials, {} as sessionBounds.ExpectedSession), { ok: false });
 * ```
 */
export function checkSessionProof(credentials: Credentials, expected: ExpectedSession): Result<EnvelopeFacts> {
  return trying(() => {
    shape(credentials, ["grant", "proof"]);
    shape(expected, ["trustedIssuer", "issuer", "audience", "targetUri", "invocationId", "proofMaxAge", "intent", "boundsStatement", "statementContext"]);
    const binding = statement(expected.boundsStatement, expected.statementContext);
    const bounds = coerceBounds(expected.statementContext.bounds === undefined ? MAXIMUM_BOUNDS : expected.statementContext.bounds);
    const args = sessionArguments(expected.intent, bounds);
    assert(args.ok && equal(expected.intent.boundsDigest, binding.boundsDigest) && equal(expected.intent.statementDigest, binding.statementDigest) &&
      withinBounds(binding.sandboxBounds, { workingDirectory: expected.intent.workingDirectory, roots: expected.intent.roots, toolServers: expected.intent.toolServers, bounds }),
    "session: bounded intent and statement digests");
    const result = checkEnvelope(credentials.grant, credentials.proof, { trustedIssuer: expected.trustedIssuer,
      issuer: expected.issuer, audience: expected.audience, targetUri: expected.targetUri, invocationId: expected.invocationId,
      method: "POST", operation, castArguments: args.value, evaluationTime: expected.statementContext.evaluationTime,
      clockSkew: expected.statementContext.clockSkew, proofMaxAge: expected.proofMaxAge, nonce: { kind: "required", value: binding.nonce }, bounds });
    assert(result.ok, "session: holder proof");
    return result.value;
  });
}

/**
 * Produces signing segments for a closed host acknowledgment.
 * @category Session bounds
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { sessionBounds } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(sessionBounds.enforcementAcknowledgmentSigningInput({} as sessionBounds.EnforcementAcknowledgment), { ok: false });
 * ```
 */
export function enforcementAcknowledgmentSigningInput(value: EnforcementAcknowledgment, bounds: Bounds = MAXIMUM_BOUNDS): Result<SigningInput> {
  return trying(() => {
    shape(value, ["hostKeyId", "boundsDigest", "statementDigest", "invocationId", "sessionId", "issuedAt", "mechanisms"]);
    const b = coerceBounds(bounds);
    acknowledgmentClaims(value, b);
    return signingInput(ackKind, value.hostKeyId, wireMap({ v: number(1), ba_inv: wireText(value.invocationId), session_id: wireText(value.sessionId),
      iat: number(value.issuedAt), bounds_digest: wireDigest(value.boundsDigest), statement_digest: wireDigest(value.statementDigest),
      mechanisms: mechanismsWire(mechanismList(value.mechanisms, b, false)) }), b);
  });
}

/**
 * Assembles and revalidates a host enforcement acknowledgment.
 * @category Session bounds
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { sessionBounds, type SigningInput } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(sessionBounds.assembleEnforcementAcknowledgment({} as SigningInput, new Uint8Array()), { ok: false });
 * ```
 */
export function assembleEnforcementAcknowledgment(input: SigningInput, signature: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => {
    const b = coerceBounds(bounds);
    const compact = assemble(ackKind, input, signature, b);
    parsed(ackKind, compact, b, acknowledgmentFields);
    return compact;
  });
}

/**
 * Decodes a host enforcement acknowledgment with verification unevaluated.
 * @category Session bounds
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { sessionBounds } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(sessionBounds.decodeEnforcementAcknowledgment(new Uint8Array()), { ok: false });
 * ```
 */
export function decodeEnforcementAcknowledgment(compact: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<DecodedEnforcementAcknowledgment> {
  return trying(() => redactedInspection<DecodedEnforcementAcknowledgment>({ ...parsed(ackKind, compact, coerceBounds(bounds), acknowledgmentFields).value,
    verification: "not_evaluated" }, "SessionBounds.DecodedEnforcementAcknowledgment"));
}

function coveredMechanisms(policy: SandboxBounds, mechanisms: readonly Mechanism[]): boolean {
  const required = new Map<string, readonly Mechanism["mechanism"][]>();
  const categories = [
    ["file_system_roots", "filesystem-mediation", policy.fileSystemRoots.length],
    ["command_patterns", "process-mediation", policy.commandPatterns.length],
    ["network_destinations", "network-mediation", policy.networkDestinations.length],
  ] as const;
  for (const [member, mechanism, count] of categories) {
    required.set(`/${member}`, count === 0 ? [mechanism, "deny-all"] : [mechanism]);
    for (let i = 0; i < count; i++) required.set(`/${member}/${i}`, [mechanism]);
  }
  if (policy.publication === undefined || policy.publication === null) required.set("/publication", ["deny-all"]);
  else {
    required.set("/publication", ["publication-broker"]);
    required.set("/publication/broker", ["publication-broker"]);
  }
  return mechanisms.length === required.size && mechanisms.every(entry => required.get(entry.member)?.includes(entry.mechanism));
}

/**
 * Verifies a host acknowledgment against the exact issuer statement and contained session.
 * @category Session bounds
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { sessionBounds } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(sessionBounds.checkEnforcementAcknowledgment(new Uint8Array(), {} as sessionBounds.ExpectedAcknowledgment), { ok: false });
 * ```
 */
export function checkEnforcementAcknowledgment(compact: Uint8Array, expected: ExpectedAcknowledgment): Result<EnforcementAcknowledgmentFacts> {
  return trying(() => {
    shape(expected, ["trustedHost", "invocationId", "sessionId", "boundsStatement", "statementContext", "sessionContext"]);
    const binding = statement(expected.boundsStatement, expected.statementContext);
    const b = coerceBounds(expected.statementContext.bounds === undefined ? MAXIMUM_BOUNDS : expected.statementContext.bounds);
    shape(expected.sessionContext, ["workingDirectory", "roots", "toolServers"], "bounds");
    coerceBounds(expected.sessionContext.bounds === undefined ? MAXIMUM_BOUNDS : expected.sessionContext.bounds);
    assert(contains(binding.sandboxBounds, sessionContext(expected.sessionContext, b).value), "session: acknowledgment containment");
    const key = expected.trustedHost;
    historical(key, b);
    invocationId(expected.invocationId);
    opaque(expected.sessionId, b);
    const { value, segments } = parsed(ackKind, compact, b, acknowledgmentFields);
    assert(value.hostKeyId === key.keyId && issuedInWindow(value.issuedAt, key) && value.invocationId === expected.invocationId &&
      value.sessionId === expected.sessionId && equal(value.boundsDigest, binding.boundsDigest) && equal(value.statementDigest, binding.statementDigest) &&
      coveredMechanisms(binding.sandboxBounds, value.mechanisms), "session: acknowledgment bindings");
    assert(verifyStrict(segments.signingInput, segments.signature, key.publicKey), "session: acknowledgment signature");
    return redacted<EnforcementAcknowledgmentFacts>({ ...value, hostKeyFingerprint: publicKeyThumbprintRaw(key.publicKey),
      verification: "signature_and_binding", trust: "not_evaluated" }, "SessionBounds.EnforcementAcknowledgmentFacts");
  });
}
