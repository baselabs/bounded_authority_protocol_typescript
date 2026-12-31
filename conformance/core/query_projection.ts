import {
  boundsNew, detachedArtifact, jcsEncode, queryProjection, strUtf8, trying, typedProject, v2,
  type Bounds, type Result, type Tagged,
} from "../../src/index.js";
import { canonicalRequestBytes } from "../../src/digest.js";
import { certifyCorpus, corpusDir } from "../certification.js";
import { base64url, jcs } from "../digest.js";
import { CoreAbort, type Core, type VerdictEntry } from "./types.js";
import { FloatLexeme, readVectorJson } from "./vector_values.js";

const corpus = "query-projection";
const dir = corpusDir(corpus);
const hex = (bytes: Uint8Array) => Array.from(bytes, n => n.toString(16).padStart(2, "0")).join("");
const invalid = { verdict: "invalid" } as const;

interface Recipe {
  kind: string;
  path: (string | number)[];
  value: string | number[];
}

interface Case {
  configured_operation: string;
  bounds: Record<string, number>;
  input_json_hex_chunks: string[];
  runtime_recipes: Recipe[];
  surface: "project" | "artifact" | "decode";
  origin: { kind: "engine_capture" | "constructed_table" };
}

function unhex(hex: string): Uint8Array {
  if (!/^(?:[0-9a-fA-F]{2})*$/.test(hex)) throw new CoreAbort(corpus, "invalid case hex");
  return Uint8Array.from(hex.match(/../g) ?? [], part => parseInt(part, 16));
}

function recipeValues(input: Record<string, unknown>, recipes: readonly Recipe[]): void {
  for (const recipe of recipes) {
    let target = input;
    for (const part of recipe.path.slice(0, -1)) {
      const child = target[part];
      if (child === null || typeof child !== "object") throw new CoreAbort(corpus, "invalid recipe path");
      target = child as Record<string, unknown>;
    }
    const key = recipe.path[recipe.path.length - 1];
    if (key === undefined || !Object.hasOwn(target, key)) throw new CoreAbort(corpus, "missing recipe field");
    switch (recipe.kind) {
      case "integer_decimal": target[key] = Number(recipe.value); break;
      case "float_lexeme": {
        const value = recipe.value === "inf" ? Infinity : recipe.value === "-inf" ? -Infinity : Number(recipe.value);
        target[key] = new FloatLexeme(value);
        break;
      }
      case "string_code_points": target[key] = String.fromCodePoint(...recipe.value as number[]); break;
      default: throw new CoreAbort(corpus, "unknown source recipe");
    }
  }
}

function describe(value: unknown): unknown {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return value;
  const field = value as Record<string, unknown>;
  const keys = Object.keys(field).length;
  if (keys === 1 && field.kind === "null") return ["null"];
  if (keys !== 2) return field;
  if (field.kind === "list" && Array.isArray(field.items)) return ["list", field.items.map(describe)];
  if (field.kind === "object" && Array.isArray(field.members)) return ["object", sourceMembers(field.members)];
  if (typeof field.kind !== "string" || !Object.hasOwn(field, "value")) return field;
  if (field.kind === "float") {
    // The fixture's lexeme represents its engine scalar type. Preserve a mismatched host type
    // as malformed input. JavaScript's surrounding Number type has no int/float distinction.
    return ["float", field.value instanceof FloatLexeme ? field.value.value : { wrongType: field.value }];
  }
  return [field.kind === "enumeration" ? "enum" : field.kind, field.value];
}

function sourceMembers(input: unknown): unknown {
  if (!Array.isArray(input)) return input;
  return input.map(entry => Array.isArray(entry) && entry.length === 2 ? [entry[0], describe(entry[1])] : entry);
}

function filter(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(filter);
  return describe(value);
}

function sourceQuery(input: Record<string, unknown>): queryProjection.NormalizedQuery {
  const fields = { ...input };
  if (Object.hasOwn(fields, "arguments")) fields.arguments = sourceMembers(fields.arguments);
  if (Object.hasOwn(fields, "filter")) fields.filter = filter(fields.filter);
  return fields as unknown as queryProjection.NormalizedQuery;
}

function taggedAlgebra(value: unknown): Tagged {
  if (!Array.isArray(value)) throw new CoreAbort(corpus, "invalid runtime algebra metadata");
  const [kind, field] = value as [string, unknown];
  switch (kind) {
    case "null": return { t: "null" };
    case "array": return { t: "array", v: (field as unknown[]).map(taggedAlgebra) };
    case "object": {
      const entries = field as [string, unknown][];
      const members = new Map(entries.map(([key, child]) => [key, taggedAlgebra(child)]));
      if (members.size !== entries.length) throw new CoreAbort(corpus, "duplicate runtime algebra members");
      return { t: "object", v: members };
    }
    case "integer": return { t: "int", v: field as number };
    case "float": return { t: "float", v: field instanceof FloatLexeme ? field.value : field as number };
    case "string": return { t: "string", v: strUtf8(field as string) };
    case "boolean": return { t: "bool", v: field as boolean };
    default: throw new CoreAbort(corpus, "unknown runtime algebra tag");
  }
}

function material(value: Tagged, operation: string, bounds: Bounds, failures: string[], id: string, bytes?: Result<Uint8Array>) {
  const projection = hex(jcsEncode(typedProject(value), bounds));
  const encoded = bytes ?? queryProjection.artifact(value, bounds);
  let artifact: unknown = invalid;
  let artifactBytes: string | undefined;
  if (encoded.ok) {
    const digest = detachedArtifact.artifactDigest(encoded.value, bounds);
    const restored = queryProjection.decode(encoded.value, bounds);
    if (!restored.ok || hex(jcsEncode(typedProject(restored.value), bounds)) !== projection || !digest.ok) {
      throw new CoreAbort(corpus, `${id}: artifact output or readback differs`);
    }
    artifactBytes = base64url(encoded.value);
    artifact = { verdict: "valid", bytes: artifactBytes, digest: base64url(digest.value) };
  }
  const digest = v2.requestDigest(operation, value, bounds);
  const preimage = trying(() => canonicalRequestBytes(operation, value, bounds));
  if (digest.ok !== preimage.ok) failures.push(`${id}: request hash and preimage disagree`);
  const request = digest.ok && preimage.ok ? { verdict: "valid", digest: base64url(digest.value), preimage: hex(preimage.value) } : invalid;
  return { outcome: { verdict: "valid", projection, artifact, request }, projection, artifactBytes };
}

export const core: Core = {
  corpus, dir,
  run(source) {
    const certificate = certifyCorpus(source, dir);
    const failures: string[] = [];
    const executions = new Map<string, { projection: string; artifactBytes: string | undefined }>();
    let valid = 0, refused = 0, runtime = 0, engine = 0;
    const verdicts = certificate.cases.map((entry): VerdictEntry => {
      const row = entry.data as unknown as Case;
      if (row.origin.kind === "engine_capture") engine++;
      const bounds = trying(() => boundsNew(row.bounds));
      if (!bounds.ok) {
        refused++;
        const outcome = { verdict: "construction_refusal" };
        if (jcs(outcome) !== jcs(entry.value)) failures.push(`${entry.id}: unexpected bounds constructor refusal`);
        return [entry.id, outcome];
      }
      const input = readVectorJson(unhex(row.input_json_hex_chunks.join(""))) as Record<string, unknown>;
      recipeValues(input, row.runtime_recipes);
      runtime += row.runtime_recipes.length;
      let actual: unknown = invalid;
      if (row.surface === "project" || row.surface === "decode") {
        const result = row.surface === "project" ? queryProjection.project(sourceQuery(input), bounds.value)
          : queryProjection.decode(unhex(input.raw_hex as string), bounds.value);
        if (result.ok) {
          const m = material(result.value, row.configured_operation, bounds.value, failures, entry.id);
          executions.set(entry.id, m);
          actual = m.outcome;
        }
      } else if (row.surface === "artifact") {
        const value = taggedAlgebra(input.runtime_algebra);
        const result = queryProjection.artifact(value, bounds.value);
        if (result.ok) {
          const m = material(value, row.configured_operation, bounds.value, failures, entry.id, result);
          executions.set(entry.id, m);
          actual = m.outcome;
        }
      } else throw new CoreAbort(corpus, `${entry.id}: unknown API surface`);
      if (actual !== invalid) valid++;
      if (jcs(actual) !== jcs(entry.value)) failures.push(`${entry.id}: projection outcome differs`);
      return [entry.id, actual];
    });
    const relations = readVectorJson(source.read(`${dir}/relations.json`)) as { left: string; right: string; kind: string }[];
    for (const { left, right, kind } of relations) {
      const a = executions.get(left), b = executions.get(right);
      if (!a || !b) { failures.push(`${left}/${right}: relation material missing`); continue; }
      if (kind === "projection_equal") {
        if (a.projection !== b.projection) failures.push(`${left}/${right}: projection equality differs`);
      } else if (kind !== "equal" && kind !== "unequal") throw new CoreAbort(corpus, "unknown relation");
      else if (a.artifactBytes === undefined || b.artifactBytes === undefined ||
        (a.artifactBytes === b.artifactBytes) !== (kind === "equal")) failures.push(`${left}/${right}: artifact equality differs`);
    }
    if (valid !== 69 || refused !== 3 || runtime !== 3 || engine !== 8 || relations.length !== 31) failures.push("query projection inventory differs");
    return { corpus, summary: [`${corpus}: ${verdicts.length} cases, ${refused} bounds constructor refusals, ${relations.length} relations`], failures, verdicts };
  },
};
