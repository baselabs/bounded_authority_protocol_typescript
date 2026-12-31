import { base64urlDecode, evidenceArchive, strUtf8, utf8Str, type HistoricalPublicKey } from "../../src/index.js";
import { certifyCorpus, corpusDir } from "../certification.js";
import { base64url } from "../digest.js";
import { CoreAbort, type Core, type VerdictEntry } from "./types.js";

const corpus = "evidence-archive";
const dir = corpusDir(corpus);
const raw = (value: string) => base64urlDecode(strUtf8(value));
const verdict = (ok: boolean) => ok ? "valid" : "invalid";
const binary = ["digest", "proof", "request", "binding", "key_fingerprint", "commitment", "previous_hash", "last_hash", "chain_hash",
  "current_key_fingerprint", "next_key_fingerprint", "signature", "public_key"];
interface Key { key_id: string; public_key: string; valid_from: number; valid_before: number | null }
interface Expected {
  signer: Key; issuer: string; audience: string; subject: string; schedule: string; time: number | "asserted";
}
interface Capture { expected: Expected; inventory: string; assertion: string; digest: string }
interface Pin { key: Key; major: evidenceArchive.Major; unit: evidenceArchive.Unit; chain: string }
interface Row {
  id: string; operation: "generation" | "next" | "parts" | "records" | "segment" | "witness" | "amendment";
  generation: string; generations: string[]; inventory?: string; expected_changes?: Partial<Expected>; ref: string;
  held: { ref: string; digest: string; length: number }[]; page: string; records?: Record<string, unknown>[];
  chunks: string[]; context: Record<string, unknown>; pins: Pin[]; transitions: Record<string, unknown>[]; start_key: string;
  record: Record<string, unknown>; digest: string; public_key: string; pages: { ref: string; page: string }[];
}
function key(k: Key): HistoricalPublicKey {
  return { keyId: k.key_id, publicKey: raw(k.public_key), validFrom: k.valid_from, validBefore: k.valid_before };
}
function verify(capture: Capture, inventory: string = capture.inventory, changes?: Partial<Expected>) {
  const e = { ...capture.expected, ...changes };
  return evidenceArchive.verifyGeneration(raw(inventory), strUtf8(capture.assertion), { signer: key(e.signer), issuer: e.issuer,
    audience: e.audience, subject: e.subject, schedule: e.schedule, time: e.time === "asserted" ? "asserted" : { kind: "at", now: e.time } });
}
function vectorValue(name: string, value: unknown): unknown {
  if (typeof value === "string" && binary.includes(name)) return raw(value);
  if (typeof value === "string" && name === "compact") return strUtf8(value);
  if (Array.isArray(value)) return value.map(entry => vectorValue("", entry));
  if (value === null || typeof value !== "object") return value;
  return Object.fromEntries(Object.entries(value).map(([field, value]) => [field.replace(/_([a-z])/g, (_, ch: string) => ch.toUpperCase()), vectorValue(field, value)]));
}
function record<K extends evidenceArchive.RecordKind>(kind: K, wire: Record<string, unknown>): evidenceArchive.Record<K> {
  const { ref, ...values } = wire;
  return { kind, ref, values: vectorValue("", values) } as evidenceArchive.Record<K>;
}

export const core: Core = {
  corpus, dir,
  run(source) {
    const certificate = certifyCorpus(source, dir);
    const doc = JSON.parse(utf8Str(source.read(`${dir}/cases.json`))) as { generations: Record<string, Capture> };
    const index = JSON.parse(utf8Str(source.read(`${dir}/index.json`))) as { counts: Record<string, number> };
    const cache = new Map<string, evidenceArchive.GenerationFacts>();
    function facts(name: string): evidenceArchive.GenerationFacts {
      const cached = cache.get(name);
      if (cached) return cached;
      const source = doc.generations[name];
      if (!source) throw new CoreAbort(corpus, `unknown evidence generation ${name}`);
      const verified = verify(source);
      if (!verified.ok) throw new CoreAbort(corpus, `evidence generation control refused: ${name}`);
      cache.set(name, verified.value);
      return verified.value;
    }
    const failures: string[] = [];
    let inventories = 0, pages = 0;
    const verdicts = certificate.cases.map((entry): VerdictEntry => {
      const row = entry.data as unknown as Row;
      let ok = false;
      switch (row.operation) {
        case "generation": {
          const source = doc.generations[row.generation]!;
          const result = verify(source, row.inventory, row.expected_changes);
          ok = result.ok;
          if (result.ok) {
            inventories++;
            const encoded = evidenceArchive.encodeInventory(result.value.inventory);
            const subject = evidenceArchive.lineageSubject(result.value.inventory.subject, result.value.inventory.schedule);
            if (!encoded.ok || base64url(encoded.value) !== (row.inventory ?? source.inventory) || !subject.ok || subject.value !== result.value.assertion.sub ||
              result.value.trust !== "not_evaluated" || result.value.historyFrom !== result.value.assertion.gen ||
              base64url(result.value.assertion.digest) !== source.digest) failures.push(`${entry.id}: inventory producer or generation facts`);
          }
          break;
        }
        case "next": {
          const [initial, ...rest] = row.generations.map(facts);
          let current = initial!;
          ok = true;
          for (const next of rest) {
            const updated = evidenceArchive.verifyNext(current, next);
            if (!updated.ok) {
              ok = false;
              break;
            }
            current = updated.value;
          }
          if (ok && (current.historyFrom !== initial!.assertion.gen || base64url(current.assertion.digest) !== base64url(rest[rest.length - 1]!.assertion.digest))) {
            failures.push(`${entry.id}: generation checkpoint`);
          }
          break;
        }
        case "parts": ok = evidenceArchive.verifyParts(facts(row.generation), row.held.map(part => ({ ...part, digest: raw(part.digest) }))).ok; break;
        case "records": {
          const bytes = raw(row.page);
          const result = evidenceArchive.readRecords(facts(row.generation), row.ref, bytes);
          ok = result.ok;
          if (result.ok) {
            pages++;
            const value = JSON.parse(utf8Str(bytes)) as { kind: evidenceArchive.RecordKind };
            const expected = evidenceArchive.encodeRecords(value.kind, row.records!.map(wire => record(value.kind, wire)));
            const encoded = evidenceArchive.encodeRecords(value.kind, result.value);
            if (!expected.ok || !encoded.ok || base64url(expected.value) !== row.page || base64url(encoded.value) !== row.page) {
              failures.push(`${entry.id}: record values or page producer`);
            }
          }
          break;
        }
        case "segment": {
          const context = record("segment_context", row.context);
          const result = evidenceArchive.verifySegment(facts(row.generation), row.chunks.map(raw), context,
            row.pins.map(pin => ({ ...pin, key: key(pin.key) })), row.transitions.map(transition => record("key_transition", transition)));
          ok = result.ok;
          if (result.ok && (result.value.startKey !== row.start_key || result.value.export.chainId !== context.values.chain.chainId ||
            result.value.trust !== "not_evaluated")) failures.push(`${entry.id}: authenticated segment fields`);
          break;
        }
        case "witness": ok = evidenceArchive.verifyWitness(record("witness", row.record), raw(row.digest), raw(row.public_key)).ok; break;
        case "amendment": {
          const [original, amendment] = row.generations.map(facts);
          const result = evidenceArchive.verifyAmendment(original!, amendment!, row.pages.map(page => ({ ref: page.ref, bytes: raw(page.page) })));
          ok = result.ok;
          if (result.ok && result.value.length !== row.pages.length) failures.push(`${entry.id}: witness record count`);
          break;
        }
      }
      const actual = verdict(ok);
      if (actual !== entry.value) failures.push(`${entry.id}: ${row.operation} verdict`);
      return [entry.id, actual];
    });
    if (verdicts.length !== Object.values(index.counts).reduce((a, b) => a + b, 0) || verdicts.length !== 292 || inventories !== 21 || pages !== 12) {
      failures.push("evidence archive case or producer counts");
    }
    return { corpus, summary: [`${corpus}: ${verdicts.length} cases and ${inventories + pages} producer comparisons`], failures, verdicts };
  },
};
