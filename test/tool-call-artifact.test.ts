import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { test } from "node:test";
import {
  base64urlEncode, boundsNew, detachedArtifact, jsonDecode, publicKeyThumbprintRaw, strUtf8, toolCallArtifact, utf8Str, v2,
  type SigningInput,
} from "../src/index.js";

const format = "io.bounded-authority/mcp-tool-call";
const operation = "record.read";
const invocationId = "123e4567-e89b-42d3-a456-426614174001";
const context: toolCallArtifact.ToolCallContext = {
  artifactFormat: format, operation, requiredCapabilities: [["extension", ""]], transitMetadataKeys: ["example.org/trace"],
};
const refused = { ok: false };
const raw = (key: KeyObject) => Buffer.from(key.export({ format: "jwk" }).x!, "base64url");
const message = (input: SigningInput) => Buffer.concat([input.protectedSegment, strUtf8("."), input.payloadSegment]);

function frame(grant: Uint8Array, proof: Uint8Array, count: string, state = "state", transit = "opaque"): Uint8Array {
  const metadata = {
    "io.bounded-authority/capability-authorization": { grant: utf8Str(grant), proof: utf8Str(proof) },
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": { extension: { "": null } },
    "example.org/trace": transit,
  };
  return strUtf8(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":${JSON.stringify(metadata)},` +
    `"name":"${operation}","arguments":{"count":${count},"_meta":"tool data"},"requestState":${JSON.stringify(state)}}}`);
}

function credentials() {
  const issuer = generateKeyPairSync("ed25519"), holder = generateKeyPairSync("ed25519");
  const holderPublicKey = raw(holder.publicKey);
  const grantInput = v2.grantSigningInput({
    keyId: "issuer-1", issuer: "issuer", grantId: "grant-1", audiences: ["audience"], issuedAt: 8, notBefore: 10, expiresAt: 40,
    holderThumbprint: utf8Str(base64urlEncode(publicKeyThumbprintRaw(holderPublicKey))),
    operations: [{ name: operation, selectors: [{ kind: "gte", path: ["count"], value: { t: "float", v: 3.25 } }] }],
  });
  assert.ok(grantInput.ok);
  const grant = v2.assembleCompact(grantInput.value, sign(null, message(grantInput.value), issuer.privateKey));
  assert.ok(grant.ok);
  const grantCompact = grant.value;
  function proofFor(count: number) {
    const content = { arguments: { _meta: "tool data", count }, name: operation, requestState: "state" };
    const digest = detachedArtifact.artifactDigest(strUtf8(JSON.stringify(content)));
    assert.ok(digest.ok);
    const input = detachedArtifact.proofSigningInput({ holderPublicKey, proofId: "proof-1", issuedAt: 12, invocationId, operation,
      grantCompact, castArguments: jsonDecode(strUtf8(JSON.stringify(content.arguments))), artifactDigest: digest.value,
      artifactFormat: format });
    assert.ok(input.ok);
    const proof = detachedArtifact.assembleCompact(input.value, sign(null, message(input.value), holder.privateKey));
    assert.ok(proof.ok);
    return proof.value;
  }
  return { issuer: raw(issuer.publicKey), grant: grantCompact, proofFor };
}

test("canonical tool preparation feeds a real detached envelope and keeps the signed projections", () => {
  const { issuer, grant, proofFor } = credentials();
  for (const [count, expected] of [[3.5, true], [3, false]] as const) {
    const proof = proofFor(count);
    const prepared = toolCallArtifact.prepare(frame(grant, proof, count === 3 ? "3.0" : "3.5"), context);
    assert.ok(prepared.ok);
    const value = prepared.value;
    assert.equal(value.verification, "not_evaluated");
    assert.equal(value.castArguments.v.get("count")?.t, expected ? "float" : "int");
    assert.deepEqual(value.castArguments.v.get("_meta"), { t: "string", v: strUtf8("tool data") });
    assert.equal(value.dispatchParameters.v.has("_meta"), false);
    assert.throws(() => JSON.stringify(value), { name: "InvalidError" });
    const verify = (prepared: toolCallArtifact.PreparedToolCall) => detachedArtifact.checkEnvelope(prepared.credentials.grant,
      prepared.credentials.proof, {
        trustedIssuer: { keyId: "issuer-1", publicKey: issuer }, issuer: "issuer", audience: "audience",
        invocationId, operation, castArguments: prepared.castArguments, evaluationTime: 12, clockSkew: 0,
        proofMaxAge: 30, nonce: { kind: "not_required" }, artifactDigest: prepared.artifactDigest, artifactFormat: format,
      });
    assert.equal(verify(value).ok, expected);
    const changed = toolCallArtifact.prepare(frame(grant, proof, String(count), "other"), context);
    assert.ok(changed.ok);
    assert.deepEqual(verify(changed.value), refused);
    const transit = toolCallArtifact.prepare(frame(grant, proof, String(count), "state", "changed"), context);
    assert.ok(transit.ok);
    assert.deepEqual(transit.value.artifactDigest, value.artifactDigest);
  }
});

test("tool-call preparation refuses bad runtime values and invalid metadata before projection", () => {
  const { grant, proofFor } = credentials();
  const proof = proofFor(3.5), call = frame(grant, proof, "3.5");
  assert.ok(toolCallArtifact.prepare(call, context).ok);
  assert.deepEqual(toolCallArtifact.prepare(null as unknown as Uint8Array, context), refused);
  assert.deepEqual(toolCallArtifact.prepare(call, null as unknown as toolCallArtifact.ToolCallContext), refused);
  assert.deepEqual(toolCallArtifact.prepare(call, { ...context, requiredCapabilities: [["missing"]] }), refused);
  assert.deepEqual(toolCallArtifact.prepare(call, { ...context, transitMetadataKeys: ["Org.MCP.Extra/trace"] }), refused);
  assert.deepEqual(toolCallArtifact.prepare(frame(grant, proof, "3.5", "state", "\uFDD0"), context), refused);
  assert.deepEqual(toolCallArtifact.prepare(call, context, boundsNew({ operation_bytes: format.length - 1 })), refused);
  assert.deepEqual(toolCallArtifact.prepare(strUtf8(utf8Str(call).replace('"id":1', '"id":1.0')), context), refused);
});
