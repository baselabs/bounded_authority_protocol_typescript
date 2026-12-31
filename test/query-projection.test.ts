import assert from "node:assert/strict";
import { test } from "node:test";
import { boundsNew, queryProjection, strUtf8, utf8Str, v2, type Tagged } from "../src/index.js";

const base: queryProjection.NormalizedQuery = {
  resource: "records", field: "list", arguments: [["ratio", ["float", 3]]], filter: ["true"],
  selections: [["name"]], sort: [], page: { limit: 0 },
};

function projection(query: queryProjection.NormalizedQuery) {
  const result = queryProjection.project(query);
  assert.ok(result.ok);
  return result.value;
}

function artifact(query: queryProjection.NormalizedQuery): Uint8Array {
  const encoded = queryProjection.artifact(projection(query));
  assert.ok(encoded.ok);
  return encoded.value;
}

test("query artifact round trip preserves explicit float identity", () => {
  const value = projection(base), bytes = artifact(base);
  const decoded = queryProjection.decode(bytes);
  assert.ok(decoded.ok);
  assert.deepEqual(v2.requestDigest("records.list", decoded.value), v2.requestDigest("records.list", value));
  const argumentsField = decoded.value.v.get("arguments");
  assert.ok(argumentsField?.t === "object");
  assert.deepEqual(argumentsField.v.get("ratio"), { t: "float", v: 3 });
  assert.notDeepEqual(artifact({ ...base, arguments: [["ratio", ["integer", 3]]] }), bytes);
  assert.deepEqual(queryProjection.decode(strUtf8(utf8Str(bytes).replace('["float",3]', '["integer",3.0]'))), { ok: false });
});

test("query projection checks UTF-8 ordering and retains sort precedence and Boolean grouping", () => {
  const left: queryProjection.NormalizedQuery = { ...base, selections: [["😀"], ["\ue000"], ["😀"]],
    sort: [[["a"], "asc"], [["b"], "desc"]], filter: ["and", [["eq", ["x"], ["integer", 3]], ["true"], ["true"]]] };
  const right: queryProjection.NormalizedQuery = { ...left, filter: ["and", [["true"], ["eq", ["x"], ["integer", 3]], ["true"]]],
    selections: [["\ue000"], ["😀"]] };
  assert.deepEqual(artifact(left), artifact(right));
  const selected = projection(left).v.get("selections");
  assert.ok(selected?.t === "array" && selected.v[0]?.t === "array" && selected.v[0].v[0]?.t === "string");
  assert.equal(utf8Str(selected.v[0].v[0].v), "\ue000");
  assert.notDeepEqual(artifact({ ...left, sort: [...left.sort].reverse() }), artifact(left));
  assert.notDeepEqual(artifact({ ...left, filter: ["and", [["eq", ["x"], ["integer", 3]], ["true"]]] }), artifact(left));
});

test("project, artifact, and decode apply distinct bounds and closed runtime input shapes", () => {
  const bounds = boundsNew({ artifact_bytes: 1 });
  const projected = queryProjection.project(base, bounds);
  assert.ok(projected.ok);
  assert.deepEqual(queryProjection.artifact(projected.value, bounds), { ok: false });
  assert.deepEqual(queryProjection.decode(artifact(base), bounds), { ok: false });
  assert.deepEqual(queryProjection.project({ ...base, arguments: [["x", ["integer", 1]], ["x", ["integer", 2]]] }), { ok: false });
  assert.deepEqual(queryProjection.project({ ...base, filter: ["in", ["x"], [["integer", 1], ["null"]]] }), { ok: false });
  assert.deepEqual(queryProjection.project({ ...base, page: { limit: "1" } as unknown as typeof base.page }), { ok: false });
  assert.deepEqual(queryProjection.project({ ...base, arguments: [["n", ["float", Infinity]]] }), { ok: false });
  assert.deepEqual(queryProjection.artifact({ t: "array", v: null } as unknown as Tagged), { ok: false });
  assert.deepEqual(queryProjection.decode(null as unknown as Uint8Array), { ok: false });
});
