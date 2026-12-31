import assert from "node:assert/strict";
import { test } from "node:test";
import { boundsNew, hostProjection, jsonDecode, strUtf8, type Tagged, v2 } from "../src/index.js";

const group = { optional: false, type: { object: {} } };
const declaration: hostProjection.Declaration = {
  resourceType: "file", action: "view", version: "1",
  members: {
    environment: { optional: false, type: "string" },
    path: { optional: false, type: { object: { id: { optional: false, type: "string" } } } },
    relationships: group, attributes: group, derived: group,
    arguments: { optional: false, type: { object: { note: { optional: true, type: "string" } } } },
  },
};

function members(id: string, args: object = {}): Tagged {
  return jsonDecode(strUtf8(JSON.stringify({ environment: "development", path: { id }, relationships: {},
    attributes: {}, arguments: args, derived: {} })));
}

test("projects optional omission as null and binds path and version into the request", () => {
  const inputs = [
    hostProjection.project(declaration, members("a")),
    hostProjection.project(declaration, members("a", { note: null })),
    hostProjection.project(declaration, members("b")),
    hostProjection.project({ ...declaration, version: "2" }, members("a")),
  ];
  const digests = inputs.map(projection => {
    assert.ok(projection.ok);
    const digest = v2.requestDigest("file.view", projection.value);
    assert.ok(digest.ok);
    return digest.value;
  });
  assert.deepEqual(digests[0], digests[1]);
  assert.notDeepEqual(digests[0], digests[2]);
  assert.notDeepEqual(digests[0], digests[3]);
});

test("refuses malformed declarations, input values and limits", () => {
  assert.deepEqual(hostProjection.validateDeclaration(null as unknown as hostProjection.Declaration), { ok: false });
  assert.deepEqual(hostProjection.project(declaration, null as unknown as Tagged), { ok: false });
  assert.deepEqual(hostProjection.project(declaration, members("a", { extra: 1 })), { ok: false });
  assert.deepEqual(hostProjection.project(declaration, members("a"), boundsNew({ operation_bytes: 4 })), { ok: false });
  assert.deepEqual(hostProjection.ciphertextDigest(Uint8Array.of(1, 2), boundsNew({ artifact_bytes: 1 })), { ok: false });
});
