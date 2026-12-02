// CommonMark docs, complete recipe sources and public TSDoc examples are checked against source,
// then executed with real keys, requests and stores. Installed artifacts use test/reader.ts.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";
import { authoredSamples, docFiles as discoverDocs, filesUnder, type Sample } from "./support/documents.js";

const REPO = fileURLToPath(new URL("..", import.meta.url));
const VERIFIER_SOURCE = join(REPO, "src", "index.ts");
const VERIFIER_BUILT = join(REPO, "dist", "src", "index.js");
// The "#crypto" type contract, as the package's "types" condition declares it, mapped to source so
// a program rooted at src/index.ts sees one copy of each branded backend type.
const SOURCE_CRYPTO = { "#crypto": [join(REPO, "src", "crypto", "backend.ts")] };
const SIGNER_ENTRY = realpathSync(fileURLToPath(import.meta.resolve("@bounded-authority-protocol/signer")));
const SIGNER_TYPES = SIGNER_ENTRY.replace(/\.js$/, ".d.ts");
const SPECIFIERS: Record<string, { run: string; types: string }> = {
  "@bounded-authority-protocol/verifier": { run: pathToFileURL(VERIFIER_SOURCE).href, types: VERIFIER_SOURCE },
  "@bounded-authority-protocol/signer": { run: pathToFileURL(SIGNER_ENTRY).href, types: SIGNER_TYPES },
};

const SAMPLES = authoredSamples(REPO);
const label = (s: Sample): string => `${s.doc}:${s.line}`;

function rewrite(code: string, target: "run" | "built" | "types"): string {
  return code.replace(/from "(@bounded-authority-protocol\/[^"]*)"/g, (whole, specifier: string) => {
    const mapped = SPECIFIERS[specifier];
    assert.ok(mapped !== undefined, `unsupported package import ${specifier}`);
    if (target === "types") return whole;
    if (target === "built" && specifier === "@bounded-authority-protocol/verifier") return `from "${pathToFileURL(VERIFIER_BUILT).href}"`;
    return `from "${mapped.run}"`;
  });
}
const usesSigner = (s: Sample): boolean => s.code.includes('from "@bounded-authority-protocol/signer"');

test("the docs carry samples (a known-positive for the fence scan)", () => {
  assert.ok(SAMPLES.some((s) => s.doc === "README.md"), "README.md has no ts sample");
  assert.ok(SAMPLES.length >= 37, `only ${SAMPLES.length} samples found`);
});

test("document discovery includes tracked files and excludes untracked workspace state", () => {
  const dir = mkdtempSync(join(tmpdir(), "bap-docs-tracked-"));
  try {
    execFileSync("git", ["init", "--quiet", dir]);
    mkdirSync(join(dir, "docs"));
    mkdirSync(join(dir, "local-state"));
    writeFileSync(join(dir, ".gitignore"), "local-state/\n");
    writeFileSync(join(dir, "README.md"), "# Guide\n");
    writeFileSync(join(dir, "AGENTS.md"), "Contributor instructions.\n");
    writeFileSync(join(dir, "docs", "guide with spaces.md"), "# Tracked guide\n");
    writeFileSync(join(dir, "docs", "untracked.md"), "# Untracked guide\n");
    writeFileSync(join(dir, "local-state", "notes.md"), "# Local notes\n");
    execFileSync("git", ["add", "--", ".gitignore", "README.md", "AGENTS.md", "docs/guide with spaces.md"], { cwd: dir });
    assert.deepEqual(filesUnder(join(dir, "docs")), [join(dir, "docs", "guide with spaces.md")]);
    assert.deepEqual(discoverDocs(dir).map((file) => relative(dir, file)).sort(), ["README.md", "docs/guide with spaces.md"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("every docs sample typechecks under strict settings against the source", () => {
  const dir = mkdtempSync(join(tmpdir(), "bap-docs-types-"));
  try {
    const files = SAMPLES.map((s, i) => {
      const file = join(dir, `sample-${i}.mts`);
      writeFileSync(file, rewrite(s.code, "types"));
      return file;
    });
    const options: ts.CompilerOptions = {
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.NodeNext,
      moduleResolution: ts.ModuleResolutionKind.NodeNext,
      strict: true,
      noUncheckedIndexedAccess: true,
      exactOptionalPropertyTypes: true,
      skipLibCheck: true,
      noEmit: true,
      lib: ["lib.es2022.d.ts"],
      types: ["node"],
      typeRoots: [join(REPO, "node_modules", "@types")],
      paths: { ...SOURCE_CRYPTO, ...Object.fromEntries(Object.entries(SPECIFIERS).map(([name, m]) => [name, [m.types]])) },
    };
    const program = ts.createProgram(files, options);
    const diagnostics = ts.getPreEmitDiagnostics(program).map((d) => {
      const at = d.file === undefined ? "" : (() => {
        const index = files.indexOf(d.file.fileName);
        const { line } = d.file.getLineAndCharacterOfPosition(d.start ?? 0);
        return index >= 0 ? `${label(SAMPLES[index]!)} (+${line + 1}): ` : `${d.file.fileName}:${line + 1}: `;
      })();
      return at + ts.flattenDiagnosticMessageText(d.messageText, "\n");
    });
    assert.deepEqual(diagnostics, []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

for (const sample of SAMPLES) {
  test(`docs sample runs: ${label(sample)}`, async () => {
    const dir = mkdtempSync(join(tmpdir(), "bap-docs-run-"));
    try {
      const file = join(dir, "sample.mts");
      if (!usesSigner(sample) && !sample.doc.endsWith(".ts")) {
        writeFileSync(file, rewrite(sample.code, "run"));
        await import(pathToFileURL(file).href);
        return;
      }
      assert.ok(existsSync(VERIFIER_BUILT), "dist/ is missing: run pnpm build first (pnpm test does)");
      writeFileSync(file, rewrite(sample.code, "built"));
      // Pass the parent's conditions without registering the source hook in the built-package run.
      const conditions = process.execArgv.filter((a) => a.startsWith("--conditions="));
      const child = spawnSync(process.execPath, [...conditions, "--import", "tsx/esm", file], { cwd: REPO, encoding: "utf8" });
      assert.equal(child.status, 0, `${label(sample)} failed:\n${child.stderr}`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
}
