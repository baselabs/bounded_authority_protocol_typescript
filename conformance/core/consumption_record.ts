import { base64urlDecode, detachedArtifact, strUtf8, utf8Str } from "../../src/index.js";
import { certifyCorpus, corpusDir } from "../certification.js";
import { jcs } from "../digest.js";
import { CoreAbort, type Core, type VerdictEntry } from "./types.js";

const corpus = "consumption-record";
const dir = corpusDir(corpus);
const recordApi = detachedArtifact.consumptionRecord;

interface Case {
  artifact: string;
  grant: string;
  proof: string;
  record: Record<string, unknown>;
}

export const core: Core = {
  corpus, dir,
  run(source) {
    const certificate = certifyCorpus(source, dir);
    const profile = JSON.parse(new TextDecoder().decode(source.read(`${dir}/profile.json`))) as { public_key: string };
    const trustedIssuer = { keyId: "root", publicKey: base64urlDecode(strUtf8(profile.public_key)) };
    const failures: string[] = [];
    const verdicts = certificate.cases.map((entry): VerdictEntry => {
      const row = entry.data as unknown as Case;
      const record = Object.fromEntries(Object.entries(row.record).map(([name, value]) =>
        [name.replace(/_([a-z])/g, (_, letter: string) => letter.toUpperCase()), value])) as unknown as detachedArtifact.consumptionRecord.ConsumptionRecord;
      const bytes = strUtf8(row.artifact), grant = strUtf8(row.grant), proof = strUtf8(row.proof);
      const expected: detachedArtifact.consumptionRecord.Expected = {
        record, trustedIssuer, issuer: "issuer", audience: "A", castArguments: { t: "object", v: new Map() },
        evaluationTime: 150, clockSkew: 0, proofMaxAge: 60, nonce: { kind: "not_required" },
      };
      const decoded = recordApi.decode(bytes);
      const checked = recordApi.check(grant, proof, bytes, expected);
      if (decoded.ok) {
        const encoded = recordApi.encode(decoded.value);
        if (!encoded.ok || utf8Str(encoded.value) !== row.artifact) failures.push(`${entry.id}: encoding differs`);
      }
      if (checked.ok && (checked.value.authorization !== "not_evaluated" || checked.value.grantId !== record.grantId ||
        checked.value.invocationId !== record.invocationId || checked.value.operation !== record.operation)) failures.push(`${entry.id}: verified facts differ`);
      if (entry.id === "offline") {
        const { record: journal, ...context } = expected;
        const digest = detachedArtifact.artifactDigest(bytes);
        if (!digest.ok) throw new CoreAbort(corpus, "offline artifact digest refused");
        if (detachedArtifact.checkEnvelope(grant, proof, { ...context, invocationId: journal.invocationId, operation: journal.operation,
          artifactDigest: digest.value, artifactFormat: "io.bounded-authority/consumption-record" }).ok) failures.push("ordinary detached profile accepted offline grant");
      }
      const actual = { decode: decoded.ok, check: checked.ok };
      if (jcs(actual) !== jcs(entry.value)) failures.push(`${entry.id}: record outcome differs`);
      return [entry.id, actual];
    });
    return { corpus, summary: [`${corpus}: ${verdicts.length} cases`], failures, verdicts };
  },
};
