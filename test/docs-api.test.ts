import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { inflateSync } from "node:zlib";

const REPO = fileURLToPath(new URL("..", import.meta.url));

test("TypeDoc discovers exports, rejects undocumented API and stamps the package version", () => {
  const scratch = mkdtempSync(join(tmpdir(), "bap-api-docs-"));
  try {
    for (const name of ["src", "package.json", "typedoc.json", "tsconfig.json", "tsconfig.build.json", "tools", "docs", "README.md", "usage-rules.md", "CONTRIBUTING.md", "IPR.md", "SECURITY.md", "CHANGELOG.md", "LICENSE", "NOTICE"]) {
      cpSync(join(REPO, name), join(scratch, name), { recursive: true });
    }
    symlinkSync(join(REPO, "node_modules"), join(scratch, "node_modules"), process.platform === "win32" ? "junction" : "dir");
    const manifest = JSON.parse(readFileSync(join(scratch, "package.json"), "utf8")) as {
      version: string; exports: Record<string, unknown>;
    };
    // Add a genuine package subpath to prove entry-point discovery follows the exports map.
    manifest.exports["./documentation-probe"] = {
      types: "./dist/src/documentation-probe.d.ts", default: "./dist/src/documentation-probe.js",
    };
    writeFileSync(join(scratch, "package.json"), JSON.stringify(manifest));
    const probe = join(scratch, "src", "documentation-probe.ts");
    const declaration = "export const documentationCoverageProbe = 1;\n";
    writeFileSync(probe, declaration);
    const run = (): ReturnType<typeof spawnSync> => spawnSync(process.execPath,
      [join(scratch, "tools/build-docs.mjs")],
      { cwd: scratch, encoding: "utf8", timeout: 240_000 });
    const red = run();
    assert.notEqual(red.status, 0, `${String(red.stdout)}\n${String(red.stderr)}`);
    assert.match(String(red.stdout) + String(red.stderr), /documentationCoverageProbe.*does not have any documentation/);
    writeFileSync(probe, "/** A constant used to verify documentation coverage on exported package subpaths. */\n" + declaration);
    const green = run();
    assert.equal(green.status, 0, `${String(green.stdout)}\n${String(green.stderr)}`);
    const index = readFileSync(join(scratch, "build-docs", "api", "index.html"), "utf8");
    assert.ok(index.includes(manifest.version), "API reference must display the package version");
    const output = join(scratch, "build-docs/api");
    const pages = readdirSync(output, { recursive: true }).filter((path): path is string => typeof path === "string" && path.endsWith(".html"));
    // The README is the site's front page, so the added subpath gets its own module page.
    assert.ok(pages.some((path) => /(?:^|\/)documentation-probe\.html$/.test(path)), "API reference must include the added export subpath");
    const page = (name: string, namespace = ""): string => {
      const path = pages.find((path) => new RegExp(`(?:/|\\.)${namespace ? namespace + "\\." : ""}${name}\\.html$`).test(path) && (namespace !== "" || !/\.v[23]\./.test(path) && !/\/v[23]\./.test(path)));
      assert.ok(path, `${namespace}.${name}: generated page missing`);
      return readFileSync(join(output, path), "utf8").replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");
    };
    const grant = page("GrantFacts");
    assert.match(grant, /integer Unix seconds/); assert.match(grant, /32-byte/);
    assert.match(grant, /not_evaluated/); assert.match(grant, /no operational authorization decision/);
    assert.match(page("TrustedIssuer"), /32-byte Ed25519 public key/);
    assert.match(page("TrustedIssuer", "v3"), /65-byte/);
    assert.match(page("ExpectedRequest"), /Host-supplied integer Unix seconds/);
    assert.match(page("InvalidError"), /Construct a diagnostic error/);
    assert.ok(!page("InvalidError").includes("captureStackTrace"), "inherited Node Error internals are hidden");
    const asset = readFileSync(join(output, "assets", "navigation.js"), "utf8");
    const encoded = /^window\.navigationData = "([^"]+)"/.exec(asset);
    assert.ok(encoded?.[1], "TypeDoc emits a compressed navigation tree");
    const navigation = JSON.parse(inflateSync(Buffer.from(encoded[1], "base64")).toString("utf8")) as { text: string; children?: { text: string; path?: string }[] }[];
    for (const group of ["Tutorials", "How-to", "Topics"]) {
      assert.ok(navigation.some((item) => item.text === group), `${group}: TypeDoc project group missing`);
    }
    const tutorial = navigation.find((item) => item.text === "Tutorials")?.children?.find((item) => item.text === "Getting started");
    assert.ok(tutorial?.path && pages.includes(tutorial.path), "the getting-started guide is rendered");
    assert.match(page("MAXIMA"), /compact_bytes[^]*65_?536/);
    // Headings with code keep their GitHub anchors.
    const site = pages.map((path) => readFileSync(join(output, path), "utf8")).join("\n");
    assert.match(site, /<h2\b[^>]*\bid="what-checkenvelope-checks"[^>]*>\s*What <code>checkEnvelope<\/code> checks/);
    assert.ok(site.includes("Download the Jupyter notebook"), "notebooks share the API site");
    // Removing a field or constructor description must fail the same strict site builder.
    for (const [file, pattern] of [
      ["src/facts.ts", /  \/\*\* Issue timestamp[^]*?\*\/\n/],
      ["src/error.ts", /  \/\*\*\n   \* Construct a diagnostic error[^]*?\*\/\n/],
    ] as const) {
      const path = join(scratch, file); const original = readFileSync(path, "utf8");
      const mutated = original.replace(pattern, ""); assert.notEqual(mutated, original);
      writeFileSync(path, mutated);
      const refused = run();
      assert.notEqual(refused.status, 0, String(refused.stdout) + String(refused.stderr));
      assert.match(String(refused.stdout) + String(refused.stderr), /does not have any documentation/);
      writeFileSync(path, original);
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});
