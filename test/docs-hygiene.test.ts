import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { commentProse } from "./comments.js";
import { docFiles, filesUnder } from "./support/documents.js";

const REPO = fileURLToPath(new URL("..", import.meta.url));

// Public readers must be able to follow every normative citation without private records.
const PUBLIC_FILES = [...new Set([
  ...docFiles(REPO), ...filesUnder(REPO).filter((file) => !relative(REPO, file).includes("/") && /\.(?:md|json|js|mjs|yml)$/.test(file)),
  ...["src", "web", "tools", "scripts", ".github/workflows"].flatMap((dir) => filesUnder(join(REPO, dir))),
  ...["test", "conformance", "browser"].flatMap((dir) => filesUnder(join(REPO, dir)))
    .filter((file) => /\.(?:ts|js|mjs)$/.test(file)),
])].filter((file) => /\.(?:md|ts|js|mjs|html|css|json|yml)$/.test(file));
const privateRecord = /(?<![a-z])adrs?(?=$|[^a-z])|architecture[ -]decision[ -]records?/i;

test("private-record hygiene recognizes citation spellings", () => {
  for (const citation of ["ADR", "ADRs", "ADR 14", "ADR-0014", "ADR0014", "ADR_0014", "ADR:0014",
    "ADR#0014", "adr/0014", "docs/adr/0014.md", "local-notes/adr/0014", "architecture decision record"]) {
    assert.ok(privateRecord.test(citation), citation);
  }
  assert.equal(privateRecord.test("address and quadrant"), false);
});

test("private-record comment scanning preserves offsets after templates and regexes", () => {
  const source = [
    'const template = `first ${1} tail`;',
    '// ADR-123 is private',
    'const regex = /[/*]/;',
    '/* docs/adr/456.md is private */',
  ].join("\n");
  const hits = commentProse(source, "probe.ts").split("\n")
    .flatMap((line, i) => privateRecord.test(line) ? [i + 1] : []);
  assert.deepEqual(hits, [2, 4]);
});

test("public prose and source cite no unpublished decision record", () => {
  const hits = PUBLIC_FILES.flatMap((file) =>
    (/\.md$/.test(file) ? readFileSync(file, "utf8") : publicProse(file)).split("\n").flatMap((line, i) =>
      (privateRecord.test(line) || /docs\/adr\/|\bADR[ -]?\d/.test(line)) ? [`${relative(REPO, file)}:${i + 1}: ${line.trim()}`] : []));
  assert.deepEqual(hits, []);
});

// The private-record and spaced-hyphen gates examine source comment trivia at its original
// offsets rather than operators or literals. The private-record gate reads full Markdown,
// including fences; the spaced-hyphen check omits fenced code. The em-dash gate reads raw text.
function publicProse(file: string): string {
  const source = readFileSync(file, "utf8");
  if (/\.(?:ts|js|mjs)$/.test(file)) {
    return commentProse(source, file);
  }
  if (file.endsWith(".css")) return source.replace(/(\/\*[\s\S]*?\*\/)|[^\r\n]/g, (text, comment: string | undefined) => comment ?? " ");
  if (file.endsWith(".html")) return source.replace(/<[^>]*>/g, (tag) => tag.startsWith("<!--") ? tag : tag.replace(/[^\r\n]/g, " "));
  if (file.endsWith(".yml")) return source.split("\n").map((line) => /^\s*#/.test(line) ? line : line.replace(/[^\r\n]/g, " ")).join("\n");
  return source.replace(/^\s*(`{3,}|~{3,})[^\n]*\n[\s\S]*?^\s*\1\s*$/gm, (block) => block.replace(/[^\r\n]/g, " "));
}
const emDash = new RegExp(String.fromCodePoint(0x2014) + "|\\\\u" + "2014", "i");
const proseDash = /[a-z][.,;:!?]?[ \t]+-[ \t]+(?=[a-z])/i;

test("prose hygiene distinguishes sentence dashes from code and subtraction", () => {
  assert.ok(emDash.test("Request bytes " + String.fromCodePoint(0x2014) + " signed exactly."));
  assert.ok(emDash.test("Request bytes " + "\\u" + "2014 signed exactly."));
  assert.ok(proseDash.test("Request bytes - signed exactly."));
  assert.equal(proseDash.test("2^53 - 1; rowCount - 1; - a list item"), false);
});

test("tracked public text contains no em dashes", () => {
  const tracked = spawnSync("git", ["ls-files", "-z"], { cwd: REPO, encoding: "utf8" });
  assert.equal(tracked.status, 0, tracked.stderr);
  // conformance/priv/conformance/ is the immutable corpus/vector/schema snapshot pinned by
  // conformance/SOURCE. Binary files are not text. No source or placeholder file is exempt.
  const files = tracked.stdout.split("\0").filter((file) =>
    file !== "" && !file.startsWith("conformance/priv/conformance/") && existsSync(join(REPO, file)));
  assert.ok(files.includes("test/docs-hygiene.test.ts"), "the tracked-text scan must include itself");
  const hits = files.flatMap((file) => {
    const source = readFileSync(join(REPO, file));
    if (source.includes(0)) return [];
    return source.toString("utf8").split("\n").flatMap((line, i) =>
      emDash.test(line) ? [`${file}:${i + 1}: ${line.trim()}`] : []);
  });
  assert.deepEqual(hits, []);
});

test("public prose uses sentences without spaced hyphen dashes", () => {
  const hits = PUBLIC_FILES.flatMap((file) => publicProse(file).replace(/`[^`]*`/g, "").split("\n")
    .flatMap((line) => proseDash.test(line) ? [`${relative(REPO, file)}: ${line.trim()}`] : []));
  assert.deepEqual(hits, []);
});
