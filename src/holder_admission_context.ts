import { type Bounds } from "./bounds.js";
import { assert, fail, trying, type Result } from "./error.js";
import { type EnvelopeFacts, type OutsideFacts } from "./facts.js";
import { type Tagged } from "./json.js";
import { redacted } from "./redact.js";
import { classifySelectors } from "./selector.js";
import type { ExpectedInvocation, HolderAdmission, RequestClassification } from "./holder_admission.js";
import type { Selector } from "./v2.js";

interface HttpAdmission {
  readonly facts: EnvelopeFacts;
  readonly holderPublicKey: Uint8Array;
  readonly bounds: Bounds;
  readonly operations: ReadonlyMap<string, readonly Selector[]>;
}

const httpAdmissions = new WeakMap<HolderAdmission, HttpAdmission>();

/** @internal */
export function admitHttp(context: HttpAdmission): HolderAdmission {
  const admission = redacted<HolderAdmission>({ authorization: "not_evaluated" }, "HolderAdmission");
  httpAdmissions.set(admission, {
    ...context,
    bounds: { maximum: context.bounds.maximum, overrides: new Map(context.bounds.overrides) },
  });
  return admission;
}

function read(admission: HolderAdmission): HttpAdmission {
  return httpAdmissions.get(admission) ?? fail("holder admission: unknown admission");
}

type DigestInvocation = (expected: ExpectedInvocation, bounds: Bounds) => Uint8Array;

/** @internal */
export function bindHttpRequest(context: HttpAdmission, expected: ExpectedInvocation,
  requestHash: Uint8Array): RequestClassification {
  const facts = context.facts;
  assert(facts.invocationId === expected.invocationId && facts.operation === expected.operation &&
    facts.requestHash.every((byte, index) => byte === requestHash[index]), "holder admission: invocation binding");
  const selectors = context.operations.get(expected.operation);
  const covered = selectors !== undefined && classifySelectors(selectors, expected.castArguments,
    context.bounds, facts.version !== 1) === "match";
  const copy = {
    ...facts,
    issuerKeyFingerprint: new Uint8Array(facts.issuerKeyFingerprint),
    holderThumbprint: new Uint8Array(facts.holderThumbprint),
    grantHash: new Uint8Array(facts.grantHash),
    requestHash: new Uint8Array(facts.requestHash),
  };
  if (covered) return { ok: true, value: redacted(copy, `V${facts.version}.EnvelopeFacts`) };
  const outside = copy as unknown as OutsideFacts;
  Object.defineProperty(outside, "classification", { value: "outside" });
  return { ok: false, outside: redacted(outside, `V${facts.version}.OutsideFacts`) };
}

/** @internal */
export function classifyHttpRequest(major: 1 | 2 | 3, admission: HolderAdmission,
  expected: ExpectedInvocation, digest: DigestInvocation): RequestClassification {
  const result = trying(() => {
    const context = read(admission);
    assert(context.facts.version === major, "holder admission: major mismatch");
    assert(expected !== null && typeof expected === "object" && Reflect.ownKeys(expected).length === 3 &&
      ["invocationId", "operation", "castArguments"].every(key => Object.hasOwn(expected, key)),
      "holder admission: expected invocation");
    return bindHttpRequest(context, expected, digest(expected, context.bounds));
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
  return new Uint8Array(read(admission).facts.holderThumbprint);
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
  return new Uint8Array(read(admission).holderPublicKey);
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
  return read(admission).facts.invocationId;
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
  return read(admission).facts.operation;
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
  return read(admission).facts.grantId;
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
  return read(admission).facts.issuer;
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
  return read(admission).facts.matchedAudience;
}
