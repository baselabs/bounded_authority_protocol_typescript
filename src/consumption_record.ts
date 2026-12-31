/**
 * Checks a holder's signed record against the host's independent journal.
 * @module consumptionRecord
 */
import { base64urlDecode } from "./base64url.js";
import { coerceBounds, MAXIMUM_BOUNDS, resolve, type Bounds } from "./bounds.js";
import { scanCompact } from "./compact.js";
import { equal, exact, identifier, int, integer, object, string } from "./content_assertion_stages.js";
import { artifactDigest } from "./detached_artifact_digest.js";
import { invocationId, operation, shape } from "./detached_artifact_fields.js";
import { checkEnvelopeForGrantProfile, type ArtifactFacts, type ExpectedArtifactHolder } from "./detached_artifact_proof.js";
import { assert, trying, type Result } from "./error.js";
import { jcsEncode } from "./jcs.js";
import { jsonDecode, strUtf8, type Tagged } from "./json.js";
import { parseOfflineGrant } from "./offline_grant_codec.js";
import { redactedInspection } from "./redact.js";
import { standardGrant } from "./v2.js";

const FORMAT = "io.bounded-authority/consumption-record";
const WIRE = ["amount", "unit", "endpoint", "event_time", "grant_id", "invocation_id", "operation", "sequence"];
const INPUT = ["amount", "unit", "endpoint", "eventTime", "grantId", "invocationId", "operation", "sequence"];

/**
 * Bounded journal fields covered by the holder's detached signature.
 * @category Consumption records
 */
export interface ConsumptionRecord {
  /** Nonnegative amount expressed in `unit`. */
  readonly amount: number;
  /** Bounded identifier naming the unit of consumption. */
  readonly unit: string;
  /** Endpoint recorded by the host. */
  readonly endpoint: string;
  /** Integral timestamp asserted by the host's journal. */
  readonly eventTime: number;
  /** Identifier of the grant used by the request. */
  readonly grantId: string;
  /** Lowercase UUID of the invocation. */
  readonly invocationId: string;
  /** Name of the operation. */
  readonly operation: string;
  /** Positive sequence in the host's journal. */
  readonly sequence: number;
}

/**
 * Trusted context and the independently recorded journal entry for this use.
 * @category Consumption records
 */
export interface Expected extends Omit<ExpectedArtifactHolder, "artifactDigest" | "artifactFormat"> {
  /** Journal fields independently supplied by the host. */
  readonly record: ConsumptionRecord;
  /** Tagged invocation arguments independently derived by the host. */
  readonly castArguments: Tagged;
}

const text = (value: string): Tagged => ({ t: "string", v: strUtf8(value) });
const number = (value: number): Tagged => ({ t: "int", v: value });

function encodeRecord(record: ConsumptionRecord, b: Bounds): Uint8Array {
  object(record);
  const inspect = Symbol.for("nodejs.util.inspect.custom");
  const keys = Reflect.ownKeys(record).filter(key => key !== inspect ||
    Object.getOwnPropertyDescriptor(record, key)?.enumerable !== false);
  assert(keys.length === INPUT.length && INPUT.every(key => Object.hasOwn(record, key)), "consumption record: fields");
  for (const value of [record.amount, record.eventTime, record.sequence]) integer(value, b);
  assert(record.amount >= 0 && record.sequence >= 1, "consumption record: amount and sequence");
  for (const value of [record.unit, record.endpoint, record.grantId]) identifier(value, b);
  operation(record.operation, b);
  invocationId(record.invocationId);
  const encoded = jcsEncode({ t: "object", v: new Map([
    ["amount", number(record.amount)], ["unit", text(record.unit)], ["endpoint", text(record.endpoint)],
    ["event_time", number(record.eventTime)], ["grant_id", text(record.grantId)], ["invocation_id", text(record.invocationId)],
    ["operation", text(record.operation)], ["sequence", number(record.sequence)],
  ]) }, b);
  assert(encoded.length <= resolve(b, "artifact_bytes"), "consumption record: artifact bounds");
  return encoded;
}

function decodeRecord(encoded: Uint8Array, b: Bounds): ConsumptionRecord {
  assert(encoded instanceof Uint8Array && encoded.length <= resolve(b, "artifact_bytes"), "consumption record: record bytes");
  const p = exact(jsonDecode(encoded, b), WIRE).v;
  const record: ConsumptionRecord = {
    amount: int(p.get("amount")), unit: string(p.get("unit")), endpoint: string(p.get("endpoint")), eventTime: int(p.get("event_time")),
    grantId: string(p.get("grant_id")), invocationId: string(p.get("invocation_id")), operation: string(p.get("operation")), sequence: int(p.get("sequence")),
  };
  assert(equal(encodeRecord(record, b), encoded), "consumption record: canonical bytes");
  return record;
}

/**
 * Encodes the eight journal fields as exact bounded canonical JSON.
 * @category Consumption records
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { detachedArtifact } from "@bounded-authority-protocol/verifier";
 * const bytes = detachedArtifact.consumptionRecord.encode({ amount: 1, unit: "count", endpoint: "endpoint", eventTime: 10,
 *   grantId: "grant-1", invocationId: "123e4567-e89b-42d3-a456-426614174001", operation: "record.read", sequence: 1 });
 * assert.ok(bytes.ok);
 * ```
 */
export function encode(record: ConsumptionRecord, bounds: Bounds = MAXIMUM_BOUNDS): Result<Uint8Array> {
  return trying(() => encodeRecord(record, coerceBounds(bounds)));
}

/**
 * Decodes only an exact canonical consumption record.
 * @category Consumption records
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { detachedArtifact, strUtf8 } from "@bounded-authority-protocol/verifier";
 * assert.deepEqual(detachedArtifact.consumptionRecord.decode(strUtf8("{}")), { ok: false });
 * ```
 */
export function decode(bytes: Uint8Array, bounds: Bounds = MAXIMUM_BOUNDS): Result<ConsumptionRecord> {
  return trying(() => redactedInspection(decodeRecord(bytes, coerceBounds(bounds)), "ConsumptionRecord"));
}

/**
 * Checks exact canonical journal bytes and verifies the holder's detached proof.
 * @category Consumption records
 * @example
 * ```ts
 * import assert from "node:assert/strict";
 * import { detachedArtifact } from "@bounded-authority-protocol/verifier";
 * const empty = new Uint8Array();
 * assert.deepEqual(detachedArtifact.consumptionRecord.check(empty, empty, empty,
 *   {} as detachedArtifact.consumptionRecord.Expected), { ok: false });
 * ```
 */
export function check(grant: Uint8Array, proof: Uint8Array, bytes: Uint8Array, expected: Expected): Result<ArtifactFacts> {
  return trying(() => {
    shape(expected, ["record", "castArguments", "trustedIssuer", "issuer", "audience", "evaluationTime", "clockSkew", "proofMaxAge", "nonce"], "bounds");
    const b = coerceBounds(expected.bounds === undefined ? MAXIMUM_BOUNDS : expected.bounds);
    const record = decodeRecord(bytes, b);
    const { record: journal, ...context } = expected;
    assert(equal(encodeRecord(journal, b), bytes), "consumption record: independent journal mismatch");
    const digest = artifactDigest(bytes, b);
    assert(digest.ok && grant instanceof Uint8Array, "consumption record: artifact and grant bytes");
    scanCompact(grant, b);
    const headerBytes = base64urlDecode(grant.subarray(0, grant.indexOf(46)), resolve(b, "decoded_segment_bytes"));
    const header = exact(jsonDecode(headerBytes, b), ["alg", "kid", "typ"]).v;
    const type = string(header.get("typ"));
    assert(type === "ba+cap" || type === "ba+cap-offline", "consumption record: grant profile");
    const result = checkEnvelopeForGrantProfile(grant, proof, { ...context, artifactDigest: digest.value, artifactFormat: FORMAT,
      invocationId: record.invocationId, operation: record.operation, bounds: b }, type === "ba+cap" ? standardGrant : parseOfflineGrant);
    assert(result.ok && result.value.grantId === record.grantId, "consumption record: grant identity");
    return result.value;
  });
}
