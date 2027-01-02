import { utf8Str } from "../../src/json.js";
import { corpusDir } from "../certification.js";
import { candidateCore, check } from "./candidate.js";
import { envelopeVerdict } from "./selector_float_zero.js";
import { CoreAbort } from "./types.js";

const corpus = "selector-nesting";
const dir = corpusDir(corpus);
const profile = "bap-selector-nesting/1";
const majors = [1, 2, 3] as const;

export const core = candidateCore(corpus, dir, (source, cases) => {
  const read = (file: string) => JSON.parse(utf8Str(source.read(`${dir}/${file}`))) as Record<string, unknown>;
  const index = read("index.json");
  const metadata = read("profile.json");
  const revision = read("revision.json");
  check(index.profile, profile, "index identity");
  check(index.revision, 1, "index revision");
  check(metadata.profile, profile, "profile identity");
  check(metadata.revision, 1, "profile revision");
  check(metadata.families, ["envelope"], "profile family");
  check(revision.format, "bounded-authority-protocol-selector-nesting-conformance-corpus-revision", "revision format");
  check(revision.revision, 1, "revision number");
  check(index.families, { envelope: 27 }, "case family count");
  for (const major of majors) {
    const file = `cases/envelope/major-${major}.json`;
    check(read(file).family, "envelope", `${file}: case family`);
    const rows = cases.filter(c => c.file === file);
    check(rows.filter(c => c.data.class === "valid").length, 4, `${file}: valid case count`);
    check(rows.filter(c => c.data.class === "invalid_selector").length, 5, `${file}: invalid case count`);
    check(rows.length, 9, `${file}: case count`);
  }
}, ({ id, file, data: c }) => {
  if (c.surface !== "check_envelope" || (c.class !== "valid" && c.class !== "invalid_selector")) {
    throw new CoreAbort(corpus, `${id}: unknown case kind ${String(c.surface)}/${String(c.class)}`);
  }
  const major = c.major;
  if ((major !== 1 && major !== 2 && major !== 3) || file !== `cases/envelope/major-${major}.json`) {
    throw new CoreAbort(corpus, `${id}: unknown or misplaced contract major ${String(major)}`);
  }
  const verdict = envelopeVerdict(major, c.input as Record<string, unknown>, id);
  check(verdict, c.class === "valid" ? "valid" : "invalid", `${id}: case class`);
  return { verdict };
});
