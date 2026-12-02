import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import semver from "semver";
import ts from "typescript";
import { parse } from "yaml";
import { readBudgets } from "./bundle-size.mjs";

const json = (path) => JSON.parse(readFileSync(path, "utf8"));
const pkg = json("package.json");
const projectFiles = execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], {
  encoding: "utf8",
}).split("\0").filter((path) => path && existsSync(path));

assert.equal(pkg.name, "@bounded-authority-protocol/verifier");
assert.ok(semver.valid(pkg.version), "package version must be valid");
assert.equal(pkg.license, "Apache-2.0");
assert.equal(pkg.publishConfig?.access, "public");
assert.equal(pkg.type, "module");
assert.equal(pkg.sideEffects, false);
assert.equal(pkg.main, "dist/src/index.js");
assert.equal(pkg.types, "dist/src/index.d.ts");
assert.deepEqual(pkg.exports, {
  ".": { types: "./" + pkg.types, default: "./" + pkg.main },
  "./package.json": "./package.json",
  "./dist/src/crypto/*": null,
});
assert.deepEqual(Object.keys(pkg.imports["#crypto"]), [
  "bap-portable", "deno", "bun", "workerd", "worker", "node", "types", "default",
]);

const declared = new Set(pkg.files);
const sourceGroups = new Set(["docs/tutorials", "docs/how-to", "docs/topics", "docs/notebooks", "docs/examples"]);
const rootDocuments = ["LICENSE", "NOTICE", "README.md"];
assert.equal(declared.size, pkg.files.length, "package files must be unique");
assert.ok(declared.has("dist"), "package must ship the generated verifier");
const docs = json("typedoc.json").projectDocuments;
for (const path of docs.filter((path) => !path.includes("/"))) rootDocuments.push(path);
for (const entry of declared) {
  if (entry === "dist") continue;
  assert.ok(sourceGroups.has(entry) || rootDocuments.includes(entry), `unexpected package files entry: ${entry}`);
  assert.ok(projectFiles.some((path) => path === entry || path.startsWith(entry + "/")), `missing package files entry: ${entry}`);
}

function checkTargets(value) {
  if (value !== null && typeof value === "object") {
    for (const target of Object.values(value)) checkTargets(target);
  } else if (typeof value === "string") {
    if (value === "./package.json") return;
    assert.match(value, /^\.\/dist\/src\/.+\.(?:d\.ts|js)$/);
    const source = value.slice("./dist/".length).replace(/\.(?:d\.ts|js)$/, ".ts");
    assert.ok(projectFiles.includes(source), `package target ${value} has no source ${source}`);
  } else {
    assert.equal(value, null, "package export targets must be strings, objects or null");
  }
}
checkTargets(pkg.exports);
checkTargets(pkg.imports);

const notebooks = json("docs/notebooks/registry.json").notebooks;
for (const path of [
  ...rootDocuments, "docs/notebooks/registry.json", ...docs,
  ...notebooks.map(({ file }) => join("docs/notebooks", file)),
  ...projectFiles.filter((file) => file.startsWith("docs/examples/")),
]) {
  assert.ok(projectFiles.includes(path), `missing package input: ${path}`);
  assert.ok([...declared].some((entry) => path === entry || path.startsWith(entry + "/")), `package files omit ${path}`);
}

const imports = new Set();
const runtimeImports = new Set();
const scriptWords = Object.values(pkg.scripts).join("\n").split(/[^\w.-]+/);
for (const path of projectFiles.filter((file) => /\.[cm]?[jt]sx?$/.test(file))) {
  const source = readFileSync(path, "utf8");
  for (const { fileName } of ts.preProcessFile(source, true, true).importedFiles) {
    const parts = fileName.split("/");
    const name = parts.slice(0, fileName.startsWith("@") ? 2 : 1).join("/");
    imports.add(name);
    if (path.startsWith("src/")) runtimeImports.add(name);
  }
}
const types = new Set();
for (const path of projectFiles.filter((file) => /(?:^|\/)tsconfig(?:\.[\w-]+)?\.json$/.test(file))) {
  const { config } = ts.readConfigFile(path, ts.sys.readFile);
  for (const name of config?.compilerOptions?.types ?? []) types.add(name);
}
for (const name of Object.keys(pkg.dependencies)) {
  assert.ok(runtimeImports.has(name), `runtime dependency has no library source import: ${name}`);
}
const unused = [];
for (const name of Object.keys(pkg.devDependencies)) {
  if (imports.has(name)) continue;
  if (name.startsWith("@types/")) {
    const type = name.slice("@types/".length);
    const importedName = type.includes("__") ? "@" + type.replace("__", "/") : type;
    if (types.has(type) || imports.has(importedName)) continue;
  }

  const { bin } = json(join("node_modules", name, "package.json"));
  const binaries = typeof bin === "string" ? [name.split("/").at(-1)] : Object.keys(bin ?? {});
  if (binaries.some((binary) => scriptWords.includes(binary))) continue;
  unused.push(name);
}
assert.deepEqual(unused, [], "declared dependencies without a source import, configured type or tool entry point");
const workflow = parse(readFileSync(".github/workflows/ci.yml", "utf8"));
const image = workflow.jobs["browser-conformance"].container.image;
const playwright = json("node_modules/playwright/package.json").version;
assert.ok(image.startsWith(`mcr.microsoft.com/playwright:v${playwright}-noble@sha256:`),
  "the Playwright image must match the frozen Playwright version");
readBudgets();
console.log("Package metadata, source targets and dependency declarations agree");
