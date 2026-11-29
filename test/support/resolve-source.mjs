const source = new URL("../../src/", import.meta.url);
const sourceParents = [source, new URL("../", import.meta.url), new URL("../../conformance/", import.meta.url)];

export function resolve(specifier, context, nextResolve) {
  if (specifier === "#crypto" && sourceParents.some(({ href }) => context.parentURL?.startsWith(href))) {
    const backend = context.conditions.includes("bap-portable") ? "portable" : "node";
    return nextResolve(new URL(`crypto/${backend}.ts`, source).href, context);
  }
  return nextResolve(specifier, context);
}
