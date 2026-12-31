import { base64urlDecode, detachedArtifact, jcsEncode, jsonDecode, queryProjection, strUtf8, toolCallArtifact, typedProject, utf8Str, v2,
  type Tagged } from "../../src/index.js";
import { certifyCorpus, corpusDir } from "../certification.js";
import { base64url, hashHex } from "../digest.js";
import { CoreAbort, type Core, type VerdictEntry } from "./types.js";
import { FloatLexeme, readVectorJson } from "./vector_values.js";

const corpus = "cross-surface";
const dir = corpusDir(corpus);
const text = (value: string): Tagged => ({ t: "string", v: strUtf8(value) });
interface Row {
  id: string;
  operation: string;
  canonical_typed: unknown;
  route: { body_json: string };
  tool_call: { raw: string };
  registered_document: { identity: string; argument: string; query: {
    resource: string; field: string; arguments: [string, unknown][]; filter: unknown; selections: string[][];
  } };
}
function object(entries: readonly (readonly [string, Tagged])[]) {
  return { t: "object", v: new Map(entries) } as const;
}
function members(value: Tagged | undefined): ReadonlyMap<string, Tagged> {
  if (value?.t !== "object") throw new CoreAbort(corpus, "expected object");
  return value.v;
}
function describe(value: unknown): queryProjection.SourceValue {
  const tuple = Array.isArray(value) ? value as [string, unknown] : value !== null && typeof value === "object" ?
    [(value as { kind: string }).kind, (value as { value?: unknown }).value] as const : [];
  const [kind, field] = tuple;
  switch (kind) {
    case "object": return ["object", (Array.isArray(field) ? field as [string, unknown][] : Object.entries(field as Record<string, unknown>))
      .map(([key, child]) => [key, describe(child)])];
    case "array": case "list": return ["list", (field as unknown[]).map(describe)];
    case "enumeration": return ["enum", field as string];
    case "string": return [kind, field as string];
    case "integer": return [kind, field as number];
    case "float": return [kind, field instanceof FloatLexeme ? field.value : field as number];
    case "boolean": return [kind, field as boolean];
    case "null": return [kind];
    default: throw new CoreAbort(corpus, "unknown typed descriptor");
  }
}
function tagged(value: queryProjection.SourceValue): Tagged {
  switch (value[0]) {
    case "null": return { t: "null" };
    case "boolean": return { t: "bool", v: value[1] };
    case "integer": return { t: "int", v: value[1] };
    case "float": return { t: "float", v: value[1] };
    case "string": case "enum": return text(value[1]);
    case "list": return { t: "array", v: value[1].map(tagged) };
    case "object": return object(value[1].map(([name, child]) => [name, tagged(child)]));
  }
}
function filter(value: unknown): queryProjection.Filter {
  const [op, path, term] = value as [string, unknown, unknown];
  if (op === "and" || op === "or") return [op, (path as unknown[]).map(filter)];
  if (op === "true" || op === "false") return [op];
  if (op === "not") return [op, filter(path)];
  if (op === "is_null") return [op, path as string[]];
  return [op, path, describe(term)] as queryProjection.Filter;
}

export const core: Core = {
  corpus, dir,
  run(source) {
    const certificate = certifyCorpus(source, dir);
    const profile = JSON.parse(utf8Str(source.read(`${dir}/profile.json`))) as { issuer_public_key: string; query_index_sha256: string };
    const trustedIssuer = { keyId: "root", publicKey: base64urlDecode(strUtf8(profile.issuer_public_key)) };
    const rows = readVectorJson(source.read(`${dir}/cases.json`)) as Row[];
    const byId = new Map(rows.map(row => [row.id, row]));
    const failures: string[] = [];
    if (hashHex(source.read(`${corpusDir("query-projection")}/index.json`)) !== profile.query_index_sha256) failures.push("cross-surface query index differs");
    const verdicts = certificate.cases.map((entry): VerdictEntry => {
      const row = byId.get(entry.id)!;
      const expected = base64url(jcsEncode(typedProject(tagged(describe(row.canonical_typed)))));
      const body = members(jsonDecode(strUtf8(row.route.body_json)));
      const route = object([["document", body.get("document")!], ["selections", body.get("fields")!], ...members(body.get("input"))]);
      const tool = toolCallArtifact.prepare(strUtf8(row.tool_call.raw), { artifactFormat: "io.bounded-authority/mcp-tool-call", operation: row.operation,
        requiredCapabilities: [], transitMetadataKeys: [] });
      const spec = row.registered_document, q = spec.query;
      const projected = queryProjection.project({ resource: q.resource, field: q.field, arguments: q.arguments.map(([name, value]) => [name, describe(value)]),
        filter: filter(q.filter), selections: q.selections, sort: [], page: {} });
      if (!tool.ok || !projected.ok) throw new CoreAbort(corpus, `${entry.id}: prepared tool or registered document refused`);
      const named = members(projected.value.v.get("arguments")).get(spec.argument)!;
      const query = object([[spec.argument, named], ["document", text(spec.identity)], ["selections", projected.value.v.get("selections")!]]);
      let actual = "";
      for (const input of [route, tool.value.castArguments, query]) {
        if (base64url(jcsEncode(typedProject(input))) !== expected) failures.push(`${entry.id}: typed route, tool or query arguments`);
        const digest = v2.requestDigest(row.operation, input);
        if (!digest.ok || base64url(digest.value) !== entry.value) failures.push(`${entry.id}: request digest`);
        if (digest.ok) actual = base64url(digest.value);
      }
      const { credentials, castArguments, artifactDigest, artifactFormat } = tool.value;
      if (!detachedArtifact.checkEnvelope(credentials.grant, credentials.proof, { trustedIssuer, issuer: "issuer", audience: "A",
        invocationId: "123e4567-e89b-42d3-a456-426614174000", operation: row.operation, castArguments, artifactDigest, artifactFormat,
        evaluationTime: 150, clockSkew: 0, proofMaxAge: 60, nonce: { kind: "not_required" } }).ok) failures.push(`${entry.id}: tool artifact envelope`);
      return [entry.id, actual];
    });
    const left = byId.get("float"), right = byId.get("changed-variable");
    const digest = new Map(verdicts);
    if (verdicts.length !== 6 || !left || !right || left.registered_document.identity !== right.registered_document.identity ||
      digest.get(left.id) === digest.get(right.id)) failures.push("cross-surface case count or variable binding");
    return { corpus, summary: [`${corpus}: ${verdicts.length} three-way projections and signed tool envelopes`], failures, verdicts };
  },
};
