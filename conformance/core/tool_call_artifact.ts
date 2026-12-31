import { MAXIMA, toolCallArtifact, utf8Str, v2, type Bounds, type Tagged } from "../../src/index.js";
import { certifyCorpus, corpusDir } from "../certification.js";
import { base64url, jcs } from "../digest.js";
import { CoreAbort, type Core, type VerdictEntry } from "./types.js";

const corpus = "tool-call-artifact";
const dir = corpusDir(corpus);

interface Case {
  raw_offset: number;
  raw_bytes: number;
  bounds: Record<string, number>;
  context: {
    artifact_format: string;
    operation: string;
    required_capabilities: string[][];
    transit_metadata_keys: string[];
  };
}

function values(input: Tagged): unknown {
  switch (input.t) {
    case "null": return ["null"];
    case "bool": return ["boolean", input.v];
    case "int": return ["integer", input.v];
    case "float": return ["float", input.v];
    case "string": return ["string", utf8Str(input.v)];
    case "array": return ["array", input.v.map(values)];
    case "object": return ["object", Object.fromEntries([...input.v].map(([key, value]) => [key, values(value)]))];
  }
}

export const core: Core = {
  corpus, dir,
  run(source) {
    const certificate = certifyCorpus(source, dir);
    const frames = source.read(`${dir}/raw-frames.bin`);
    const failures: string[] = [];
    let offset = 0, valid = 0;
    const verdicts = certificate.cases.map((entry): VerdictEntry => {
      const row = entry.data as unknown as Case;
      if (row.raw_offset !== offset || !Number.isSafeInteger(row.raw_bytes) || row.raw_bytes < 0 || row.raw_bytes > frames.length - offset) {
        throw new CoreAbort(corpus, `${entry.id}: inconsistent sidecar range`);
      }
      const raw = frames.subarray(offset, offset + row.raw_bytes);
      offset += row.raw_bytes;
      const { artifact_format, operation, required_capabilities, transit_metadata_keys } = row.context;
      const bounds: Bounds = { maximum: MAXIMA, overrides: new Map(Object.entries(row.bounds)) as unknown as Bounds["overrides"] };
      const prepared = toolCallArtifact.prepare(raw, {
        artifactFormat: artifact_format, operation, requiredCapabilities: required_capabilities, transitMetadataKeys: transit_metadata_keys,
      }, bounds);
      let outcome: Record<string, unknown> = { verdict: "invalid" };
      if (prepared.ok) {
        valid++;
        const result = prepared.value;
        const request = v2.requestDigest(result.operation, result.castArguments, bounds);
        if (!request.ok) throw new CoreAbort(corpus, `${entry.id}: prepared arguments rejected by request digest`);
        outcome = {
          verdict: "valid", artifact_base64url: base64url(result.artifact), artifact_digest_base64url: base64url(result.artifactDigest),
          cast_arguments_typed: values(result.castArguments), dispatch_parameters_typed: values(result.dispatchParameters),
          grant: utf8Str(result.credentials.grant), proof: utf8Str(result.credentials.proof),
          request_digest_base64url: base64url(request.value),
        };
        if (result.verification !== "not_evaluated" || result.artifactFormat !== artifact_format || result.operation !== operation) {
          failures.push(`${entry.id}: preparation context`);
        }
      }
      if (jcs(outcome) !== jcs(entry.value)) failures.push(`${entry.id}: preparation outcome differs`);
      return [entry.id, outcome];
    });
    if (offset !== frames.length) throw new CoreAbort(corpus, "unexecuted sidecar bytes");
    if (valid !== 111) failures.push(`expected 111 accepted frames, accepted ${valid}`);
    return { corpus, summary: [`${corpus}: ${verdicts.length} cases, ${valid} accepted`], failures, verdicts };
  },
};
