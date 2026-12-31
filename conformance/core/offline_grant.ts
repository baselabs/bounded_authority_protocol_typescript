import { base64urlDecode, decodeGrant, offlineGrant, strUtf8, utf8Str, v2, v3 } from "../../src/index.js";
import { certifyCorpus, corpusDir } from "../certification.js";
import { base64url, hash64, jcs } from "../digest.js";
import { CoreAbort, type Core, type VerdictEntry } from "./types.js";

const corpus = "offline-grant";
const dir = corpusDir(corpus);
interface Profile {
  root_public_key: string;
  canonical_header: string;
  canonical_payload: string;
  proof: string;
}

export const core: Core = {
  corpus, dir,
  run(source) {
    const certificate = certifyCorpus(source, dir);
    const profile = JSON.parse(new TextDecoder().decode(source.read(`${dir}/profile.json`))) as Profile;
    const trustedIssuer = { keyId: "root", publicKey: base64urlDecode(strUtf8(profile.root_public_key)) };
    const expected = { issuer: "issuer", audience: "endpoint", evaluationTime: 150, clockSkew: 0 };
    const failures: string[] = [];
    const verdicts = certificate.cases.map((entry): VerdictEntry => {
      const compact = strUtf8(entry.data.compact as string);
      const decoded = offlineGrant.decodeGrant(compact);
      const verified = offlineGrant.verifyGrant(compact, trustedIssuer, expected);
      const locator = offlineGrant.untrustedKeyLocator(compact);
      if (locator.ok !== decoded.ok || (locator.ok && decoded.ok &&
        (locator.value.keyId !== decoded.value.grant.keyId || locator.value.trust !== "not_evaluated"))) failures.push(`${entry.id}: key locator`);
      if (decoded.ok && [decodeGrant, v2.decodeGrant, v3.decodeGrant].some(decode => decode(compact).ok)) {
        failures.push(`${entry.id}: ordinary profile accepted offline bytes`);
      }
      const actual = { decode: decoded.ok, verify: verified.ok };
      if (jcs(actual) !== jcs(entry.value)) failures.push(`${entry.id}: grant verdict differs`);
      return [entry.id, actual];
    });
    const first = certificate.cases[0];
    if (!first) throw new CoreAbort(corpus, "missing positive control");
    const compact = strUtf8(first.data.compact as string);
    const decoded = offlineGrant.decodeGrant(compact);
    if (!decoded.ok) throw new CoreAbort(corpus, "positive offline grant refused");
    const { keyId, issuer, grantId, audiences, issuedAt, notBefore, expiresAt, holderThumbprint, operations } = decoded.value.grant;
    const input = offlineGrant.grantSigningInput({ keyId, issuer, grantId, audiences, issuedAt, notBefore, expiresAt,
      holderThumbprint: base64url(holderThumbprint), operations: operations.map(({ name, selectors }) => ({ name, selectors: [...selectors] })),
      limits: decoded.value.limits });
    if (!input.ok || utf8Str(base64urlDecode(input.value.protectedSegment)) !== profile.canonical_header ||
      utf8Str(base64urlDecode(input.value.payloadSegment)) !== profile.canonical_payload) failures.push("offline producer bytes differ");
    else {
      const signature = base64urlDecode(strUtf8(utf8Str(compact).split(".")[2]!));
      const assembled = offlineGrant.assembleCompact(input.value, signature);
      if (!assembled.ok || base64url(assembled.value) !== base64url(compact)) failures.push("offline assembly bytes differ");
    }
    const request = offlineGrant.checkEnvelope(compact, strUtf8(profile.proof), { ...expected, trustedIssuer, method: "POST",
      targetUri: "https://endpoint.example/accept", invocationId: "00112233-4455-4677-8899-aabbccddeeff", operation: "accept",
      castArguments: { t: "object", v: new Map() }, proofMaxAge: 60, nonce: { kind: "not_required" } });
    if (!request.ok || request.value.envelope.authorization !== "not_evaluated" ||
      request.value.windowEnd !== decoded.value.limits.windowEnd || request.value.offlinePath.length !== 1 ||
      base64url(request.value.offlinePath[0].digest) !== hash64(compact) || request.value.offlinePath[0].count !== decoded.value.limits.count ||
      request.value.offlinePath[0].value !== decoded.value.limits.value) failures.push("offline envelope and counter scope");
    return { corpus, summary: [`${corpus}: ${verdicts.length} cases and the signed envelope control`], failures, verdicts };
  },
};
