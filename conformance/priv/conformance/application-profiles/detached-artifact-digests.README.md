# Detached artifact digest vectors

The independent builder produces real Ed25519 grant/proof arrivals and derives their checked
18-field artifact facts. It imports no verifier SDK. The separate saved-data verifier reads all
signatures, contexts, exact major-2 typed request bytes, seven unsigned 64-bit big-endian length
frames, complete preimages, and SHA-256 encodings. Private signing material remains ephemeral.

The corpus index pins every data file. Recovery has 31 signed arrivals, 134 case records, and 26
relations. There are 132 records with two surface obligations and two raw duplicate-JSON cases:
264 native-reference outcomes, 146 valid and 118 invalid. Relations compare both entry points.
Consumers verify each arrival through their actual verifier before constructing the facts input.
Malformed value-contract cases apply their explicit overrides to those verified values; they do
not claim that a verifier returned malformed facts.

All metadata is bounded JSON under the existing compiled maxima. `programmatic_mutations` records
contain `path`, `kind`, and `value`; restore them after metadata decoding, before calling the
public API. Integer decimal, float lexeme, invalid codepoint sequence, and UTF-8 hex-chunk recipes
materialize actual native boundary values. `runtime_argument` supplies each actual nonfinite
float where a runtime supports it. Never reparse a restored invalid value through a bounded JSON
loader and label that loader failure an API refusal.

Forty-nine records contain flattened valid expectations and their material. The remaining 83
use per-surface `verdict` and optional `material`. Valid material carries `request_jcs_hex`,
`preimage_hex`, `fingerprint_hex`, `fingerprint_base64url`, and `fingerprint_raw`. Preserve numeric
runtime identity, including integral floats and negative zero. Relations are explicitly equal
or different; included-member changes, reissued grants, re-signing, typed numbers, key order,
ambiguous concatenations, identifier limits, and excluded coherent times are covered.

Report actual API calls, compiler/type refusals, and constructor refusals separately.
Nonfinite-float recipes can be constructor refusals on a runtime that cannot
construct them; they are not executed API calls. No synthetic 2**64-byte buffer or
unexecuted overflow probe is a passing case; existing public bounds cap recovery
material at 66,872 bytes.

The index is
`e403790a3a98474497b973823a84aab80aee981a233cc4ef0964e87c29e395a3`.

Run `python3 scripts/build_detached_artifact_corpus.py --digests` to generate into a new absent
corpus directory. Generation refuses an existing output; intentional regeneration rotates
public signatures and requires recertifying every index pin. `mix detached_artifact.verify`
checks these saved vectors and `mix detached_artifact.mutations` exercises the guards.

## Ingestion family

The shared index also pins 18 `ingestion-cases-*` files, `ingestion-relations.json`, and
`encoder-controls-1.json`. Its `ingestion` metadata describes 278 records: 108 valid and 170
invalid, including two raw JSON boundary records. There are 276 materializable native API
inputs in languages that can express their shapes, 32 actual verified contexts, 37 output
relations, and 17 independently encoded omitted-field controls. Do not report a compiler or
constructor refusal as an API call.

`scripts/detached_artifact_ingestion_reference.py` independently re-verifies signatures,
checks native recipes and closed predicates, and reconstructs all 17 facts frames, record frames,
retention tags, complete preimages and digest encodings. It imports no SDK implementation.
`conformance/generators/detached-artifact-ingestion-inputs.json` pins the prior Recovery roster.
Maximum concrete preimages are 3,298 inline bytes and 11,978 pointer bytes. No record
needs a 2**64-byte buffer.

Cases identify either `verified_arrival` provenance or a `constructed_value_contract`.
Constructed single-field contrasts isolate encoder behavior where real signing changes several
fields together; they do not claim that malformed or altered facts were returned by verification.
Runtime recipes materialize actual finite integers, text, invalid UTF-8, and native raw bytes
only after bounded metadata decoding. Known answers carry exact field bytes and length prefixes,
nested facts/record bytes, the complete preimage, and raw/hex/base64 digest spelling.

`python3 scripts/build_detached_artifact_corpus.py --ingestion --output NEW_DIRECTORY`
regenerates ingestion material from the saved case inputs and real signed arrivals. It recomputes
all valid frames/preimages/digests and 17 omissions, checks exact published file bytes, preserves
all eight Recovery files, and runs the standalone real-signature verifier on the new output.
It refuses an existing output and removes its own incomplete output on failure. This mode
reuses the saved signed arrivals; it does not mint a fresh arrival family or import SDK code.

## Construction tools

All `scripts/` generation commands and Mix verification aliases on this page are source-checkout
commands. The Hex package ships the saved corpus, not those construction scripts; generation also
requires the checkout's Python cryptography and Node toolchain. An installed consumer reads the
saved vectors or uses its own conformance runner rather than invoking absent source scripts.
