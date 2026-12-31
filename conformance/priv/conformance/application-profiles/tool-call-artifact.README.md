# Canonical MCP tool-call preparation corpus

Format `bap-tool-call-artifact/1`; package-defined artifact format
`io.bounded-authority/mcp-tool-call`, fixed revision `2026-07-28`.
The index pins `cases.json` and `raw-frames.bin`. Every row supplies a contiguous
original-byte offset/length, host context, tightened bounds, and independent verdict.
Accepted rows also carry exact artifact/digest, explicitly tagged argument/dispatch
values, raw credentials, and the independent typed request digest.

There are 745 raw cases: 111 accepted and 634 refused. The binary sidecar reaches
the actual public bounded decoder unchanged; the harness never parses or repairs
malformed frames first. Known positive definition cases make the measured schema
coverage observable. All 29 reachable definitions, open/union distinctions, raw
Unicode/duplicate/number cases, metadata prefixes, capability presence, compact and
request-state bounds, and canonical-readback expansion controls are represented.

`canonical-number-3.0` projects `x` to integer 3, while `canonical-number-3.5`
projects it to float 3.5. A float gte3.25 grant refuses the former and accepts the
latter; real signed native tests exercise that consequence. This corpus certifies
preparation bytes/tags, not signature validity for its constructed compact-shaped
carriers. Preparation always returns verification not_evaluated.

The independent generator imports no native SDK or Elixir verifier. It applies the
pinned primary schema and local binding rules, uses Node number formatting/UTF-16
member ordering for JCS, and independently derives the artifact/typed-request hashes.
Primary schema SHA-256:
`ef70b61f99b6d2e5e3b46863822eab08dff6a45bedc7a08914e0e5b133f40203`.
Index SHA-256:
`962f445cc63b6c5df912817bbba8e2d8d9b59c8e432444836a291d9a0fb17dd5`.

Run `mix tool_call_artifact.verify` for corpus and actual signed local OS-pipe
composition; `mix tool_call_artifact.mutations` proves guard sensitivity.
No live MCP-peer, replay-store, round-history, or operational authority claim follows.

## Rebuild from a source checkout

The committed `conformance/generators/tool-call-artifact-inputs.json` is the curated definition
input table, not a generated output or a snapshot of runtime objects. Maintain its rows explicitly
when changing coverage. The schema and both reference implementations are separate pinned inputs;
the corpus gate checks their exact source hashes.

With Python's `cryptography` package and Node available, choose a new, absent output directory:

```sh
python3 scripts/build_tool_call_artifact_corpus.py \
  --schema conformance/generators/mcp-tool-call-schema.json \
  --inputs conformance/generators/tool-call-artifact-inputs.json \
  --reference scripts/tool_call_artifact_reference.py \
  --arrival-reference scripts/detached_artifact_digest_reference.py \
  --output "$CORPUS_OUTPUT"
```

Compare the complete output before replacing the tracked corpus and updating its certified pins.
The construction scripts are not included in the Hex package. Its saved corpus is self-contained
preparation data; these source-checkout commands are not installed-consumer Mix tasks.
