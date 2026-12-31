import { base64urlEncode } from "./base64url.js";
import { resolve, type Bounds } from "./bounds.js";
import { operation, shape } from "./detached_artifact_fields.js";
import { canonicalRequestBytes } from "./digest.js";
import { framed } from "./digest_frames.js";
import { sha256Concat } from "./ed25519.js";
import { assert } from "./error.js";
import { jcsEncode } from "./jcs.js";
import { strUtf8, utf8Str, type Tagged } from "./json.js";
import type { Request } from "./permission_answer.js";

const DOMAIN = strUtf8("BAP-PERMISSION-ANSWER\0REQUEST\0");
const text = (value: string): Tagged => ({ t: "string", v: strUtf8(value) });

/** @internal */
export const APPROVE = "ba.acp.permission.approve";

/** @internal */
export function opaque(value: unknown, b: Bounds): asserts value is string {
  const maximum = resolve(b, "identifier_bytes");
  assert(typeof value === "string" && value.length > 0 && value.length <= maximum && !/[\x00-\x1f\x7f-\x9f]/.test(value),
    "permission answer: opaque identifier");
  const bytes = strUtf8(value);
  assert(bytes.length <= maximum && utf8Str(bytes) === value, "permission answer: identifier bytes");
}

/** @internal */
export function requestMaterial(request: Request, b: Bounds) {
  shape(request, ["operation", "castArguments", "sessionId"]);
  operation(request.operation, b);
  opaque(request.sessionId, b);
  jcsEncode(request.castArguments, b);
  const canonical = canonicalRequestBytes(request.operation, request.castArguments, b);
  return { canonical, preimage: [DOMAIN, ...framed([strUtf8(request.sessionId), canonical])] };
}

/** @internal */
export function projection(request: Request, selected: string, b: Bounds) {
  opaque(selected, b);
  const digest = sha256Concat(requestMaterial(request, b).preimage);
  const castArguments: Tagged = { t: "object", v: new Map([
    ["operation", text(request.operation)], ["arguments", request.castArguments], ["session_id", text(request.sessionId)],
    ["request_digest", { t: "string", v: base64urlEncode(digest) }], ["selected_option", text(selected)],
  ]) };
  canonicalRequestBytes(APPROVE, castArguments, b);
  return { digest, castArguments };
}
