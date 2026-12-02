// Render TypeDoc project documents, public declarations, and the saved notebook walkthroughs.
import assert from "node:assert/strict";
import { spawnSync } from "cross-spawn";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));

function writeDocumentationMetadata(out, { version, channel, authored }) {
  const historicalVersions = [...new Set(Array.from(authored.join("\n")
    .matchAll(/(?<![\w.])v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)(?!\w|\.\d)/g), (match) => match[1]))];
  writeFileSync(join(out, "documentation.json"), JSON.stringify({ version, channel, historicalVersions }, null, 2) + "\n");
}

function notebookTranscript(path, notebook) {
  return notebook.cells.map((cell) => {
    const content = Array.isArray(cell.source) ? cell.source.join("") : cell.source;
    if (cell.cell_type === "markdown") return content;
    const output = (cell.outputs ?? []).map((value) => {
      assert.notEqual(value.output_type, "error", `${path}: saved cell error`);
      if (value.output_type === "stream" && value.name === "stderr") return "";
      const text = value.output_type === "stream" ? value.text : value.data?.["text/plain"];
      assert.ok(text, `${path}: missing safe text output`);
      return Array.isArray(text) ? text.join("") : text;
    }).join("");
    assert.ok(output.trim(), `${path}: missing safe output`);
    const fence = "`".repeat(Math.max(3, ...[...content.matchAll(/`+/g)].map(([ticks]) => ticks.length + 1)));
    return `${fence}ts\n${content}\n${fence}\n\nExpected semantic output (checked by notebook qualification):\n\n${fence}text\n${output.trimEnd()}\n${fence}`;
  }).join("\n\n");
}

export function buildDocumentation({
  source = root, out = join(root, "build-docs/api"), channel = "development", name, sourceLinkTemplate,
} = {}) {
  const pkg = readJson(join(source, "package.json"));
  const options = readJson(join(source, "typedoc.json"));
  const typedoc = join(source, "node_modules/typedoc/bin/typedoc");
  assert.ok(existsSync(typedoc), `${name ?? pkg.name}: the selected source has no TypeDoc in its frozen install`);
  const scratch = mkdtempSync(join(tmpdir(), "bap-documents-"));
  try {
    const documents = options.projectDocuments ?? [];
    const readme = options.readme ?? "README.md";
    const authored = readme === "none" ? documents : [readme, ...documents];
    if (existsSync(join(source, "docs"))) cpSync(join(source, "docs"), join(scratch, "docs"), { recursive: true });
    for (const path of [...new Set([...authored, "LICENSE", "NOTICE", "README.md"])]) {
      mkdirSync(dirname(join(scratch, path)), { recursive: true });
      cpSync(join(source, path), join(scratch, path));
    }
    const notebookDirectory = "docs/notebooks";
    const registry = join(scratch, notebookDirectory, "registry.json");
    const transcripts = [];
    if (existsSync(registry)) {
      const notebooks = readJson(registry);
      assert.equal(notebooks.package, pkg.name);
      assert.equal(notebooks.version, pkg.version);
      for (const item of notebooks.notebooks) {
        const notebook = join(notebookDirectory, item.file);
        const transcript = notebook.replace(/\.ipynb$/, ".md");
        const text = notebookTranscript(notebook, readJson(join(scratch, notebook)));
        const title = JSON.stringify(item.title);
        writeFileSync(join(scratch, transcript),
          `---\ntitle: ${title}\ngroup: Tutorials\n---\n\n${text}\n\n[Download the Jupyter notebook](${item.file})\n`);
        transcripts.push(transcript);
      }
      // Preserve direct downloads in transcripts and route guide links to the rendered walkthroughs.
      for (const path of authored) {
        const file = join(scratch, path);
        writeFileSync(file, readFileSync(file, "utf8").replace(/(\]\([^\s)#]+)\.ipynb(?=[)#])/g, "$1.md"));
      }
    }
    options.tsconfig = join(source, options.tsconfig ?? "tsconfig.build.json");
    options.out = resolve(out);
    options.projectDocuments = [...documents, ...transcripts].map((path) => join(scratch, path));
    options.plugin = (options.plugin ?? []).map((plugin) => plugin.startsWith(".") ? resolve(source, plugin) : plugin);
    options.name = name ?? `${pkg.name} (development; candidate ${pkg.version})`;
    options.readme = readme === "none" ? readme : join(scratch, readme);
    if (sourceLinkTemplate !== undefined) {
      options.disableSources = false;
      options.sourceLinkTemplate = sourceLinkTemplate;
    }
    if (channel === "release") {
      // Older immutable releases can predate strict documentation coverage.
      options.validation = { ...options.validation, notDocumented: false, notExported: false };
    }
    const config = join(scratch, "typedoc.json");
    writeFileSync(config, JSON.stringify(options));
    const result = spawnSync(process.execPath, [typedoc, "--options", config], {
      cwd: source, encoding: "utf8", timeout: 180_000,
    });
    if (result.error) throw result.error;
    assert.equal(result.status, 0, result.stdout + result.stderr);
    console.log(result.stdout.trim());
    writeDocumentationMetadata(out, { version: pkg.version, channel,
      authored: [...authored, ...transcripts].map((path) => readFileSync(join(scratch, path), "utf8")) });
    return out;
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) buildDocumentation();
