# Session-bounds conformance corpus

The indexed directory contains 287 independently generated cases: 22 canonical-policy,
16 containment, 117 statement, 108 acknowledgment, and 24 session-proof cases. Case IDs,
family counts, exact file inventory, hashes, and the five-public-key census are pinned by
`index.json`; its SHA-256 is
`5edc479f0c7a59d121228857b416409b2aad9a18de9050616250e7e0f8617382`.

`scripts/build_session_bounds_corpus.py` uses an independent encoder and semantic oracle,
real ephemeral Ed25519/P-256 signers, and independent signature verification. Only public
verification material is retained. Signed negative cases change one input before signing;
post-signature tampering starts with an authentic positive case. Over-limit recipes are
bounded metadata, expanded by each runner. Never regenerate fixtures to conceal a verdict
or byte disagreement.

Run `mix session_bounds.verify`. Python, Go, and Rust tests execute the same complete
inventory, checking exact canonical policy bytes, digests, producer segments, assembly,
decode/verify verdicts and facts. The corpus proves explicit bindings, not trust selection,
correct policy derivation, replay reservation, sandbox installation, or execution authority.
See the normative session-bounds specification and host guide shipped in the package.
