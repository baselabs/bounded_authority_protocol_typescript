import * as api from "../../src/index.js";
import { utf8Str, strUtf8 } from "../../src/json.js";
import { boundsNew } from "../../src/bounds.js";
import { trying } from "../../src/error.js";
import { corpusDir } from "../certification.js";
import { base64url } from "../digest.js";
import { CoreAbort } from "./types.js";
import { acceptsCompact, candidateCore, check, fixture, project, projectAssertion, raw, take } from "./candidate.js";
import { assertionSide, authenticatedCorpus, signedSuccessor } from "./authenticated_operations.js";

const ca = api.contentAssertionEs256;
type Producer = api.contentAssertionEs256.ContentAssertionProducer;
const dir = corpusDir("content-assertion-es256");

export const core = candidateCore("content-assertion-es256", dir, (source, cases) => {
  const {signing} = JSON.parse(utf8Str(source.read(`${dir}/profile.json`))) as {
    signing: {payload: Record<string, unknown>; kid: string; expected: unknown; signature: string; compact: string};
  };
  const producer = fixture({...signing.payload, attestor_key_id: signing.kid}) as Producer;
  const input = take(ca.assertionSigningInput(producer));
  const protected_segment = utf8Str(input.protectedSegment), payload_segment = utf8Str(input.payloadSegment);
  check({kind: input.kind, protected_segment, payload_segment, message: `${protected_segment}.${payload_segment}`}, signing.expected, "exact signing input");
  check(utf8Str(take(ca.assembleCompact(input, raw(signing.signature)))), signing.compact, "exact compact");
  check(api.contentAssertion.assembleCompact(input, raw(signing.signature)).ok, false, "Ed25519 assembler rejects ES256 kind");
  check(api.v3.assembleCompact(input, raw(signing.signature)).ok, false, "grant-major assembler rejects ES256 assertion kind");
  const signed = authenticatedCorpus(source);
  const mapped = signed.legacy["attestation-profiles/content-assertion-es256/v1"]!;
  const signedById = new Map(signed.cases.map(c => [c.id, c.data]));
  check(Object.keys(mapped).sort(), cases.filter(c => c.file === "successor-cases.json").map(c => c.id).sort(), "legacy successor inventory");
  check(new Set(Object.values(mapped)).size, Object.keys(mapped).length, "unique signed replacements");
  return {input, mapped, signedById};
}, ({id, file, data: c}, {input, mapped, signedById}) => {
  switch (file) {
    case "assertion-structure-cases.json": {
      const compact = strUtf8(c.compact as string);
      const bounds = trying(() => boundsNew(c.bounds as Record<string, number>));
      const decoded = bounds.ok ? ca.decodeAssertion(compact, bounds.value) : bounds;
      const digest = bounds.ok ? ca.assertionDigest(compact, bounds.value) : bounds;
      check(digest.ok, decoded.ok, `${id}: structural digest gate`);
      if (!decoded.ok || !digest.ok) return "invalid";
      const projected = project(decoded.value) as Record<string, unknown>;
      delete projected.version;
      delete projected.verification;
      return {...projected, v: 1, digest: base64url(digest.value)};
    }
    case "assertion-verification-cases.json": {
      const result = ca.verifyAssertion(...assertionSide(c));
      return result.ok ? projectAssertion(result.value) : "invalid";
    }
    case "digest-cases.json": {
      const bounds = trying(() => boundsNew(c.bounds as Record<string, number>));
      if (!bounds.ok) return "invalid";
      const content = raw(c.input as string);
      const eddsa = api.contentAssertion.contentDigest(content, bounds.value);
      const es256 = ca.contentDigest(content, bounds.value);
      check(project(eddsa), project(es256), `${id}: shared digest`);
      return es256.ok ? base64url(es256.value) : "invalid";
    }
    case "assembly-cases.json": {
      const result = ca.assembleCompact(input, raw(c.signature as string));
      return result.ok ? utf8Str(result.value) : "invalid";
    }
    case "successor-cases.json": {
      const replacement = signedById.get(mapped[id]!);
      if (replacement === undefined) throw new CoreAbort("candidate conformance", `missing signed replacement for ${id}`);
      return signedSuccessor(replacement).relation;
    }
    case "separation-cases.json":
      return !ca.decodeAssertion(strUtf8(c.foreign as string)).ok &&
        acceptsCompact(id, c.foreign as string) && !acceptsCompact(id, c.candidate as string) ? "both_reject" : "unexpected";
    default: throw new CoreAbort("candidate conformance", `unknown ES256 case family ${file}`);
  }
});
