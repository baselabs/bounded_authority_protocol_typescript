import {
  base64urlDecode, checkChain, checkOfflineChain, countOfflineEntries, encodeConsumptionEntry,
  encodeOfflineAnchoredExport, encodeOfflineConsumptionEntry, strUtf8, utf8Str, verifyAnchoredExport,
  verifyOfflineAnchoredExport, v2, v3, type ConsumptionEntry, type ExpectedAnchor, type ExpectedChain,
  type ExpectedExport, type ExpectedKeyTransition,
} from "../../src/index.js";
import { certifyCorpus, corpusDir } from "../certification.js";
import { base64url, jcs } from "../digest.js";
import type { Core, VerdictEntry } from "./types.js";

const corpus = "offline-chain";
const dir = corpusDir(corpus);
const decode = (text: string) => base64urlDecode(strUtf8(text));

interface ChainVector {
  chain_id: string; first_sequence: number; last_sequence: number;
  row_count: number; previous_hash: string; last_hash: string;
}
interface AnchorVector {
  anchor_id: string; anchored_at: number; chain_id: string; sequence: number;
  key_id: string; chain_hash: string; key_fingerprint: string;
}
interface TransitionVector {
  transition_id: string; chain_id: string; effective_at: number; current_key_id: string;
  current_key_fingerprint: string; next_key_id: string; next_key_fingerprint: string;
}
interface CaseInput {
  chunks: string[];
  version: string;
  keys: { key_id: string; public_key: string; valid_from: number; valid_before: number | "unbounded" }[];
  rows: string[];
  start_anchor: string;
  end_anchor: string;
  transitions: string[];
  expected: { chain: ChainVector; start_anchor: AnchorVector; end_anchor: AnchorVector; transitions: TransitionVector[];
    digest: string; object_version: string };
}

function anchor(value: AnchorVector): ExpectedAnchor {
  return { anchorId: value.anchor_id, anchoredAt: value.anchored_at, chainId: value.chain_id, sequence: value.sequence,
    keyId: value.key_id, chainHash: decode(value.chain_hash), keyFingerprint: decode(value.key_fingerprint) };
}
function transition(value: TransitionVector): ExpectedKeyTransition {
  return { transitionId: value.transition_id, chainId: value.chain_id, effectiveAt: value.effective_at,
    currentKeyId: value.current_key_id, currentKeyFingerprint: decode(value.current_key_fingerprint),
    nextKeyId: value.next_key_id, nextKeyFingerprint: decode(value.next_key_fingerprint) };
}

function encodeRow(bytes: Uint8Array) {
  const row = JSON.parse(utf8Str(bytes)) as { chain_id: string; sequence: number; previous: string; commitment: string; offline?: true };
  const entry: ConsumptionEntry = { chainId: row.chain_id, sequence: row.sequence,
    previousHash: decode(row.previous), commitment: decode(row.commitment) };
  return (row.offline ? encodeOfflineConsumptionEntry : encodeConsumptionEntry)(entry);
}

export const core: Core = {
  corpus, dir,
  run(source) {
    const certificate = certifyCorpus(source, dir);
    const failures: string[] = [];
    let archives = 0;
    let rowsEncoded = 0;
    const verdicts = certificate.cases.map((entry): VerdictEntry => {
      const input = entry.data.input as CaseInput;
      const archived = { chunks: input.chunks.map(decode), version: input.version };
      const keys = { keys: input.keys.map(key => ({ keyId: key.key_id, publicKey: decode(key.public_key),
        validFrom: key.valid_from, validBefore: key.valid_before === "unbounded" ? null : key.valid_before })) };
      const c = input.expected.chain;
      const chain: ExpectedChain = { chainId: c.chain_id, firstSequence: c.first_sequence, lastSequence: c.last_sequence,
        rowCount: c.row_count, previousHash: decode(c.previous_hash), lastHash: decode(c.last_hash) };
      const expected: ExpectedExport = { chain, startAnchor: anchor(input.expected.start_anchor), endAnchor: anchor(input.expected.end_anchor),
        transitions: input.expected.transitions.map(transition), objectVersion: input.expected.object_version, digest: decode(input.expected.digest) };
      const verified = verifyOfflineAnchoredExport(archived, keys, expected);
      const counted = countOfflineEntries(archived, keys);
      const outcome = verified.ok ? { verdict: "valid", offline_count: verified.value.offlineCount } : { verdict: "invalid" };
      if (jcs(outcome) !== jcs(entry.value)) failures.push(`${entry.id}: offline archive verdict or count`);
      if (verified.ok !== counted.ok) failures.push(`${entry.id}: derived boundary verdict`);
      if (verified.ok && counted.ok) {
        const { facts, offlineCount } = verified.value;
        const countedFacts = counted.value.facts;
        if (offlineCount !== counted.value.offlineCount || facts.chainId !== countedFacts.chainId || facts.startAnchorId !== countedFacts.startAnchorId ||
          facts.endAnchorId !== countedFacts.endAnchorId || facts.trust !== "not_evaluated" || facts.authorization !== "not_evaluated" ||
          base64url(facts.lastHash) !== base64url(countedFacts.lastHash) || base64url(facts.digest) !== base64url(countedFacts.digest)) {
          failures.push(`${entry.id}: authenticated facts`);
        }
        if (verifyAnchoredExport(archived, keys, expected).ok !== (offlineCount === 0)) failures.push(`${entry.id}: ordinary archive isolation`);
        const rows = input.rows.map(decode);
        const checked = checkOfflineChain({ ...chain, rows }, chain);
        if (!checked.ok || checked.value.offlineCount !== offlineCount) failures.push(`${entry.id}: bounded offline range`);
        if (checkChain({ ...chain, rows }, chain).ok !== (offlineCount === 0) ||
          v2.checkChain({ ...chain, rows }, chain).ok || v3.checkChain({ ...chain, rows }, chain).ok) failures.push(`${entry.id}: row isolation`);
        const encoded = encodeOfflineAnchoredExport({ ...chain, rows, startAnchor: strUtf8(input.start_anchor),
          endAnchor: strUtf8(input.end_anchor), transitions: input.transitions.map(strUtf8) }, expected);
        const length = archived.chunks.reduce((total, chunk) => total + chunk.length, 0);
        if (!encoded.ok || encoded.value.archive.length !== length || base64url(encoded.value.digest) !== base64url(expected.digest)) {
          failures.push(`${entry.id}: archive encoding`);
        } else {
          let offset = 0;
          for (const chunk of archived.chunks) {
            if (base64url(encoded.value.archive.subarray(offset, offset + chunk.length)) !== base64url(chunk)) failures.push(`${entry.id}: archive bytes`);
            offset += chunk.length;
          }
        }
        archives++;
        for (const bytes of rows) {
          const row = encodeRow(bytes);
          if (!row.ok || base64url(row.value.bytes) !== base64url(bytes)) failures.push(`${entry.id}: canonical row encoding`);
          rowsEncoded++;
        }
      }
      return [entry.id, outcome];
    });
    if (verdicts.length !== 12 || archives !== 3 || rowsEncoded !== 6) failures.push("offline chain case or producer count");
    return { corpus, summary: [`${corpus}: ${verdicts.length} archive cases and ${rowsEncoded} row comparisons`], failures, verdicts };
  },
};
