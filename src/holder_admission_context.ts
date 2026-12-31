import { digestEqual } from "#crypto";
import { type Bounds } from "./bounds.js";
import type { ArtifactFacts, ArtifactRequestClassification } from "./detached_artifact.js";
import { assert, fail, trying } from "./error.js";
import { type EnvelopeFacts } from "./facts.js";
import { redacted } from "./redact.js";
import { classifySelectors } from "./selector.js";
import type { ExpectedInvocation, HolderAdmission, RequestClassification } from "./holder_admission.js";
import type { Selector } from "./v2.js";

type RequestFacts = Omit<EnvelopeFacts, "uri">;
interface AdmissionContext<F extends RequestFacts> {
  readonly facts: F;
  readonly holderPublicKey: Uint8Array;
  readonly bounds: Bounds;
  readonly operations: ReadonlyMap<string, readonly Selector[]>;
}

type StoredAdmission = { binding: "http"; context: AdmissionContext<EnvelopeFacts> } |
  { binding: "artifact"; context: AdmissionContext<ArtifactFacts> };
const admissions = new WeakMap<HolderAdmission, StoredAdmission>();

function admit(stored: StoredAdmission): HolderAdmission {
  const admission = redacted<HolderAdmission>({ authorization: "not_evaluated" }, "HolderAdmission");
  const { context } = stored;
  const bounds = { maximum: context.bounds.maximum, overrides: new Map(context.bounds.overrides) };
  admissions.set(admission, stored.binding === "http"
    ? { binding: "http", context: { ...stored.context, bounds } }
    : { binding: "artifact", context: { ...stored.context, bounds } });
  return admission;
}

/** @internal */
export function admitHttp(context: AdmissionContext<EnvelopeFacts>): HolderAdmission {
  return admit({ binding: "http", context });
}

/** @internal */
export function admitArtifact(context: AdmissionContext<ArtifactFacts>): HolderAdmission {
  return admit({ binding: "artifact", context });
}

function read(admission: HolderAdmission): StoredAdmission {
  return admissions.get(admission) ?? fail("holder admission: unknown admission");
}

type DigestInvocation = (expected: ExpectedInvocation, bounds: Bounds) => Uint8Array;

function bindRequest<F extends RequestFacts>(context: AdmissionContext<F>, expected: ExpectedInvocation,
  requestHash: Uint8Array, envelopeName: string, outsideName: string) {
  const facts = context.facts;
  assert(facts.invocationId === expected.invocationId && facts.operation === expected.operation &&
    digestEqual(facts.requestHash, requestHash), "holder admission: invocation binding");
  const selectors = context.operations.get(expected.operation);
  const covered = selectors !== undefined && classifySelectors(selectors, expected.castArguments,
    context.bounds, facts.version !== 1) === "match";
  const copy = Object.fromEntries(Object.entries(facts).map(([name, value]: [string, unknown]) =>
    [name, value instanceof Uint8Array ? new Uint8Array(value) : value])) as F;
  if (covered) return { ok: true as const, value: redacted(copy, envelopeName) };
  const outside = copy as unknown as Omit<F, "classification"> & { readonly classification: "outside" };
  Object.defineProperty(outside, "classification", { value: "outside" });
  return { ok: false as const, outside: redacted(outside, outsideName) };
}

/** @internal */
export function bindHttpRequest(context: AdmissionContext<EnvelopeFacts>, expected: ExpectedInvocation,
  requestHash: Uint8Array): RequestClassification {
  const module = `V${context.facts.version}`;
  return bindRequest(context, expected, requestHash, `${module}.EnvelopeFacts`, `${module}.OutsideFacts`);
}

/** @internal */
export function bindArtifactRequest(context: AdmissionContext<ArtifactFacts>, expected: ExpectedInvocation,
  requestHash: Uint8Array): ArtifactRequestClassification {
  const module = "ApplicationProfile.DetachedArtifact";
  return bindRequest(context, expected, requestHash, `${module}.ArtifactFacts`, `${module}.OutsideFacts`);
}

function validateInvocation(expected: ExpectedInvocation): void {
  assert(expected !== null && typeof expected === "object" && Reflect.ownKeys(expected).length === 3 &&
    ["invocationId", "operation", "castArguments"].every(key => Object.hasOwn(expected, key)),
    "holder admission: expected invocation");
}

/** @internal */
export function classifyHttpRequest(major: 1 | 2 | 3, admission: HolderAdmission,
  expected: ExpectedInvocation, digest: DigestInvocation): RequestClassification {
  const result = trying(() => {
    const stored = read(admission);
    assert(stored.binding === "http" && stored.context.facts.version === major, "holder admission: binding or major mismatch");
    validateInvocation(expected);
    return bindHttpRequest(stored.context, expected, digest(expected, stored.context.bounds));
  });
  return result.ok ? result.value : result;
}

/** @internal */
export function classifyArtifactRequest(admission: HolderAdmission, expected: ExpectedInvocation,
  digest: DigestInvocation): ArtifactRequestClassification {
  const result = trying(() => {
    const stored = read(admission);
    assert(stored.binding === "artifact", "holder admission: binding mismatch");
    validateInvocation(expected);
    return bindArtifactRequest(stored.context, expected, digest(expected, stored.context.bounds));
  });
  return result.ok ? result.value : result;
}

/**
 * Returns the raw thumbprint of the verified holder key.
 * @category Request verification
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { holderAdmission, type HolderAdmission, InvalidError } from "@bounded-authority-protocol/verifier";
 * assert.throws(() => holderAdmission.holderThumbprint({} as HolderAdmission), InvalidError);
 * ```
 */
export function holderThumbprint(admission: HolderAdmission): Uint8Array {
  return new Uint8Array(read(admission).context.facts.holderThumbprint);
}

/**
 * Returns an owned copy of the verified holder public key in its major's native encoding.
 * @category Request verification
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { holderAdmission, type HolderAdmission, InvalidError } from "@bounded-authority-protocol/verifier";
 * assert.throws(() => holderAdmission.holderPublicKey({} as HolderAdmission), InvalidError);
 * ```
 */
export function holderPublicKey(admission: HolderAdmission): Uint8Array {
  return new Uint8Array(read(admission).context.holderPublicKey);
}

/**
 * Returns the invocation identifier bound by the verified proof.
 * @category Request verification
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { holderAdmission, type HolderAdmission, InvalidError } from "@bounded-authority-protocol/verifier";
 * assert.throws(() => holderAdmission.invocationId({} as HolderAdmission), InvalidError);
 * ```
 */
export function invocationId(admission: HolderAdmission): string {
  return read(admission).context.facts.invocationId;
}

/**
 * Returns the operation bound by the verified proof.
 * @category Request verification
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { holderAdmission, type HolderAdmission, InvalidError } from "@bounded-authority-protocol/verifier";
 * assert.throws(() => holderAdmission.operation({} as HolderAdmission), InvalidError);
 * ```
 */
export function operation(admission: HolderAdmission): string {
  return read(admission).context.facts.operation;
}

/**
 * Returns the identifier of the verified grant.
 * @category Request verification
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { holderAdmission, type HolderAdmission, InvalidError } from "@bounded-authority-protocol/verifier";
 * assert.throws(() => holderAdmission.grantId({} as HolderAdmission), InvalidError);
 * ```
 */
export function grantId(admission: HolderAdmission): string {
  return read(admission).context.facts.grantId;
}

/**
 * Returns the verified grant issuer.
 * @category Request verification
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { holderAdmission, type HolderAdmission, InvalidError } from "@bounded-authority-protocol/verifier";
 * assert.throws(() => holderAdmission.issuer({} as HolderAdmission), InvalidError);
 * ```
 */
export function issuer(admission: HolderAdmission): string {
  return read(admission).context.facts.issuer;
}

/**
 * Returns the caller's audience matched by the grant.
 * @category Request verification
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { holderAdmission, type HolderAdmission, InvalidError } from "@bounded-authority-protocol/verifier";
 * assert.throws(() => holderAdmission.audience({} as HolderAdmission), InvalidError);
 * ```
 */
export function audience(admission: HolderAdmission): string {
  return read(admission).context.facts.matchedAudience;
}
