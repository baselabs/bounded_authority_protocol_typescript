import * as ca from "../../src/content_assertion_es256.js";
import { strUtf8, utf8Str } from "../../src/json.js";
import { certifyCorpus, corpusDir } from "../certification.js";
import { candidateCore, check, fixture, projectAssertion, take } from "./candidate.js";
import type { CorpusSource } from "./types.js";

const corpus = "authenticated-operations";
const dir = corpusDir(corpus);
type LegacyMap = Readonly<Record<string, Readonly<Record<string, string>>>>;

export function authenticatedCorpus(source: CorpusSource) {
  const {cases} = certifyCorpus(source, dir);
  const legacy = JSON.parse(utf8Str(source.read(`${dir}/legacy-map.json`))) as LegacyMap;
  return {cases, legacy};
}

export function assertionSide(artifact: Record<string, unknown>): [Uint8Array, ca.ExpectedContentAssertion] {
  return [
    strUtf8(artifact.compact as string),
    fixture({...artifact.context as object, bounds: {}}) as ca.ExpectedContentAssertion,
  ];
}

export function signedSuccessor(caseData: Record<string, unknown>) {
  const predecessor = assertionSide(caseData.predecessor as Record<string, unknown>);
  const successor = assertionSide(caseData.successor as Record<string, unknown>);
  const first = ca.verifyAssertion(...predecessor);
  const second = ca.verifyAssertion(...successor);
  const result = ca.verifySuccessor(...predecessor, ...successor);
  if (result.ok) {
    check(projectAssertion(result.value.predecessor), projectAssertion(take(first)), "verified predecessor");
    check(projectAssertion(result.value.successor), projectAssertion(take(second)), "verified successor");
  }
  return {
    predecessor: first.ok ? "valid" : "invalid",
    successor: second.ok ? "valid" : "invalid",
    relation: result.ok ? "ok" : "invalid",
  };
}

export const core = candidateCore(corpus, dir, (_source, cases) => {
  check(cases.length, 15, "signed successor count");
}, ({file, data}) => {
  check(file, "signed-successor-cases.json", "signed successor family");
  return signedSuccessor(data);
});
