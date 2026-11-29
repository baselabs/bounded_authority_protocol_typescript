// The crypto import boundary, read from esbuild's metafile of the real package entry: node:crypto is
// imported only by the built node backend, and the profile modules reach a backend only through the
// "#crypto" package import.
import { test } from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { build, type Metafile } from "esbuild";

const REPO = fileURLToPath(new URL("..", import.meta.url));

async function metafile(): Promise<Metafile> {
  const result = await build({
    entryPoints: [`${REPO}dist/src/index.js`],
    absWorkingDir: REPO,
    bundle: true,
    write: false,
    format: "esm",
    platform: "node",
    metafile: true,
    logLevel: "silent",
  });
  return result.metafile;
}

const NODE_BUILTIN = /^(node:)?(crypto|buffer|fs|path|os|process|util|stream|url|child_process|net|http|https|worker_threads)$/;

test("node:crypto is imported only by dist/src/crypto/node.js (node backend build)", async () => {
  const meta = await metafile();
  const importers = Object.entries(meta.inputs)
    .filter(([, input]) => input.imports.some((i) => i.external && NODE_BUILTIN.test(i.path)))
    .map(([path]) => path)
    .sort();
  assert.deepEqual(importers, ["dist/src/crypto/node.js"]);
  assert.ok("dist/src/crypto/node.js" in meta.inputs, "the node backend is in the node build");
  assert.ok(!("dist/src/crypto/portable.js" in meta.inputs), "the portable backend is not in the node build");
});

test("profile modules reach a backend only through #crypto", async () => {
  const meta = await metafile();
  for (const [path, input] of Object.entries(meta.inputs)) {
    if (path.startsWith("dist/src/crypto/")) continue;
    for (const imp of input.imports) {
      if (/^dist\/src\/crypto\/(node|portable)\.js$/.test(imp.path)) {
        assert.equal(imp.original, "#crypto", `${path} imports ${imp.path} as ${imp.original ?? "?"}`);
      }
    }
  }
});
