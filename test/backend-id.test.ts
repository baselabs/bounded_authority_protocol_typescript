// Every lane asserts which crypto backend it is exercising before it trusts a verdict (design M1).
// The Node source hook defaults to the node:crypto backend. With bap-portable (pnpm test:portable)
// it selects the portable backend. Deno, Bun and browser lanes assert "portable" on their own.
import { test } from "node:test";
import assert from "node:assert/strict";
import { BACKEND_ID } from "../src/index.js";

// The lane's expectation comes from the flag the lane was started with, never from the module under
// test: --conditions=bap-portable (or -C bap-portable) must resolve the portable backend.
const portableFlag = process.execArgv.some((a, i, all) =>
  a === "--conditions=bap-portable" || a === "-C=bap-portable" ||
  ((a === "--conditions" || a === "-C") && all[i + 1] === "bap-portable"));
const EXPECTED = portableFlag ? "portable" : "node";

test(`BACKEND_ID is "${EXPECTED}" in this lane`, () => {
  assert.equal(BACKEND_ID, EXPECTED);
  assert.equal(import.meta.resolve("#crypto"), new URL(`../src/crypto/${EXPECTED}.ts`, import.meta.url).href);
});
