import { boundsNew } from "../../src/bounds.js";
import * as hostProjection from "../../src/host_projection.js";
import { jsonDecode } from "../../src/json.js";
import { requestDigest } from "../../src/v1.js";
import { requestDigest as digestV2 } from "../../src/v2.js";
import { requestDigest as digestV3 } from "../../src/v3.js";
import { certifyCorpus, corpusDir } from "../certification.js";
import { base64url, jcs } from "../digest.js";
import { CoreAbort, type Core, type VerdictEntry } from "./types.js";

const corpus = "host-projection";
const dir = corpusDir(corpus);

interface ProjectionVector {
  surface: "project";
  declaration: { resource_type: string; action: string; version: string; members: hostProjection.Members };
}
interface CiphertextVector {
  surface: "ciphertext";
  hex: string;
  limit: number;
}

function hexBytes(value: string): Uint8Array {
  if (!/^(?:[0-9a-f]{2})*$/.test(value)) throw new CoreAbort(corpus, "invalid vector hexadecimal bytes");
  return Uint8Array.from(value.match(/../g) ?? [], byte => parseInt(byte, 16));
}

export const core: Core = {
  corpus,
  dir,
  run(source) {
    const certificate = certifyCorpus(source, dir);
    // Decode the indexed JSON again into tagged values so numeric source lexemes survive.
    const input = jsonDecode(source.read(`${dir}/cases.json`));
    if (input.t !== "array" || input.v.length !== certificate.cases.length) throw new CoreAbort(corpus, "wrong vector array");
    const failures: string[] = [];
    const verdicts = certificate.cases.map((entry, index): VerdictEntry => {
      const vector = entry.data as unknown as ProjectionVector | CiphertextVector;
      let actual: Record<string, unknown>;
      if (vector.surface === "ciphertext") {
        const result = hostProjection.ciphertextDigest(hexBytes(vector.hex), boundsNew({ artifact_bytes: vector.limit }));
        actual = result.ok ? { verdict: "valid", digest: result.value } : { verdict: "invalid" };
      } else if (vector.surface === "project") {
        const { resource_type, action, version, members } = vector.declaration;
        const declaration = { resourceType: resource_type, action, version, members };
        const row = input.v[index];
        const projectionInput = row?.t === "object" ? row.v.get("members") : undefined;
        if (projectionInput === undefined) throw new CoreAbort(corpus, `${entry.id}: missing projection members`);
        const result = hostProjection.project(declaration, projectionInput);
        if (!result.ok) {
          actual = { verdict: "invalid" };
        } else {
          if (!hostProjection.validateDeclaration(declaration).ok) throw new CoreAbort(corpus, `${entry.id}: declaration refused`);
          const bytes = hostProjection.canonicalBytes(result.value);
          if (!bytes.ok) throw new CoreAbort(corpus, `${entry.id}: canonical bytes refused`);
          const operation = `${resource_type}.${action}`;
          const digests = [requestDigest, digestV2, digestV3].map(digest => digest(operation, result.value));
          const request_digests = Object.fromEntries(digests.map((digest, major) => {
            if (!digest.ok) throw new CoreAbort(corpus, `${entry.id}: request digest refused`);
            return [String(major + 1), base64url(digest.value)];
          }));
          actual = { verdict: "valid", bytes: base64url(bytes.value), request_digests };
        }
      } else {
        throw new CoreAbort(corpus, `${entry.id}: unknown vector surface`);
      }
      if (jcs(actual) !== jcs(entry.value)) failures.push(`${entry.id}: projection outcome differs`);
      return [entry.id, actual];
    });
    return { corpus, summary: [`${corpus}: ${verdicts.length} cases`], failures, verdicts };
  },
};
