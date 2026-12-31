# Query-projection corpus

Format: `io.bounded-authority/query-projection`. Index SHA-256: `c1d5798a67ac9e6e7cfb1b57b02fcf1990d83119c46199d7f863fbc744267cec`.

152 cases: 69 valid, 80 invalid, three Bounds-constructor refusals; 31 relations. The closed index names six case partitions and one relation file, each at most 65,536 bytes. Every consumer checks the exact file set, bytes, hashes, and index pin. Metadata hex chunks preserve original scalar lexemes and raw decoder inputs; native constructor/compiler obligations retain their original values and are counted separately from API calls.

`scripts/build_query_projection_corpus.py` is independent of every verifier and SDK. It implements the accepted table and closed inverse, using the separately pinned `scripts/detached_artifact_digest_reference.py` for major-2 typed request material and the real Node ECMAScript JCS substrate. Its explicit `--reference`, `--reference-sha256`, `--input`, `--schema`, `--engine-captures`, and absent `--output` arguments bind its inputs. It never signs, imports a verifier, or obtains expected bytes from an SDK.

144 inputs are constructed table cases. Eight are saved real Absinthe 1.12.0 observations: integral Float versus Integer; schema enumeration with a different internal value; omitted defaults; explicit null; nested input/list/ID coercion; ordinary selections; resolved aliases/fragments/directives; and page defaults. The separate `integration/query_projection_engine/` project has its own exact dependency and real resolved lockfile. Its capture test exports direct engine descriptors when `BAP_QUERY_CAPTURE` is supplied; default tests still execute those observations. Captured artifacts and major-2 request digests were compared byte-for-byte with the independent expected material. Saved provenance does not replace that actual engine execution.

The table, grammar, bounds, native representations, selector paths, and adoption obligations are in `documentation/topics/implementers/query-reprojection.md`, `documentation/topics/implementers/query-projection-requirement-map.md`, and `documentation/how-to/query-projection.md`. Projection can succeed while artifact construction refuses an independent byte or readback bound. Such rows do not fabricate artifact bytes or count an uninvoked decode as a pass.

Rebuild from the checkout root with Python, Node, and the existing independent reference dependencies.
Choose an absent output directory; the command never overwrites the shipped corpus:

```bash
python3 scripts/build_query_projection_corpus.py \
  --reference "$PWD/scripts/detached_artifact_digest_reference.py" \
  --reference-sha256 8579ff9815b7703ab7e9bf501354afeb17a8871b065f259bd73f1c18c5532de8 \
  --input conformance/generators/query-projection-inputs.json \
  --schema conformance/generators/query-projection-schema.json \
  --engine-captures conformance/generators/query-projection-engine-observations.json \
  --output query-projection-corpus-rebuilt
```

The query builder SHA-256 is
`69c4d5ac958c0b7cb8b6dbbba01f7ee3536ce1c13859a4bea46f39b5752f4efb`.
The committed input table includes the twelve empty-identity and null-`in` refusals across
Project, Artifact, and Decode. The eight saved engine observations retain their original
provenance; rebuilding expected material does not rerun or fabricate the engine captures.
