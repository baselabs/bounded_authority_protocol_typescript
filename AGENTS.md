# Contributor instructions

## Build and test

Run builds, tests, TypeScript, pnpm scripts, and documentation generation only in the
GitHub qualification environment on `ubuntu-24.04`. Prepare changes with source reads,
Git, and static checks. The landing tool starts CI on `kci/**` and advances the default
branch only after `qualified` succeeds for the candidate. Maintainers handle releases
and deployments. See [Contributing](CONTRIBUTING.md) for the commands.

The covering command is `pnpm quality [BASE_REF]`. It runs `bash scripts/quality_gate.sh`,
the same script CI runs in `gate`, then selects proofs using the merge-base diff (staged,
unstaged, and untracked paths). The base defaults to `origin/main`. Stage new package
and documentation files for the tracked-tree checks. Shared inputs select all proofs.
Use complete Git history, the tools provisioned by `gate`, and the runtime tools required
by the selected proofs. The commit-source site and tarball checks read HEAD, so commit
edits that need those proofs.

Every workflow and composite action reads runtime pins through the shared toolchain reader,
`scripts/toolchain.sh`, carried unchanged and executable. It emits defaults and JSON compatibility
lanes from `.tool-versions`. After each setup, `scripts/toolchain.sh --installed TOOL=VERSION`
refuses a different installed version of Node, Deno, Bun, Python or uv. Pass the same reader output
or matrix lane to setup and refusal, with the same condition. Keep version parsing in the shared reader.

### CI-only qualification checks

| Job or step | Reason |
| --- | --- |
| `gate` checkout, pinned tool provisioning, Node matrix output | Actions supplies full Git history and pinned tools. The output fans out the downstream Node jobs. The gate and covering run the same edit checks. |
| `verify-build`, `verify`, `profiles` | Qualification runs every Node version, backend, test shard, and profile. Shards download the matching same-run compiled verifier. Covering runs the selected proofs with the primary toolchain. |
| `bundle-budget` | The assertion downloads measurements from every Node version produced by `verify-build`. Covering measures and checks the selected candidate directly. |
| `runtimes`, `browser-conformance` | Qualification exercises each pinned Deno and Bun lane and each engine in the pinned Playwright image. Covering runs the selected runtime and browser proofs. |
| `corpus-artifact`, `package`, `site`, `notebooks-local`, `durable-replay` outside their covering slices | Qualification always checks the certified upstream bytes, packed consumer, site from HEAD, real notebook kernels, and real SQLite contention and restart. |
| `supply-chain`, `dependency-currency` | Live registry evidence supplies advisories, signatures, attestations, and currency. The signature check uses the Node compatibility lane's npm. |
| `qualified` | Actions supplies each prerequisite result, including skipped or cancelled jobs, to the final verdict. |
