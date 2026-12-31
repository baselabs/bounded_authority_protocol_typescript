/**
 * Reads verified holder claims between holder authentication and request binding.
 * @module holderAdmission
 */
import type { EnvelopeFacts, OutsideFacts } from "./facts.js";
import type { Result } from "./error.js";
import type { Tagged } from "./json.js";
import type { ExpectedRequest } from "./v1.js";

export { audience, grantId, holderPublicKey, holderThumbprint, invocationId, issuer, operation } from "./holder_admission_context.js";

/**
 * Trusted issuer, time, nonce and HTTP target selected by the caller before request casting.
 * @category Request verification
 */
export type ExpectedHolder = Omit<ExpectedRequest, "invocationId" | "operation" | "castArguments">;

/**
 * Invocation and operation with the tagged arguments produced by the host cast.
 * @category Request verification
 */
export interface ExpectedInvocation {
  /** Exact invocation identifier from the host's request. */
  readonly invocationId: string;
  /** Operation the host resolved. */
  readonly operation: string;
  /** Tagged arguments the host will use for the operation. */
  readonly castArguments: Tagged;
}

/**
 * A verified admission scoped to the caller and profile. Keep it in memory within one request flow.
 * @category Request verification
 */
export interface HolderAdmission {
  /** Operational authorization remains with the host. */
  readonly authorization: "not_evaluated";
}

/**
 * A covered request, a verified request outside its grant, or a value-free invalid result.
 * @category Request verification
 */
export type RequestClassification = Result<EnvelopeFacts> | {
  /** The request was not covered by the grant. */
  readonly ok: false;
  /** Verified bindings with no selector diagnostics. */
  readonly outside: OutsideFacts;
};

