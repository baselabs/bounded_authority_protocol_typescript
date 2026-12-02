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

The [covering declaration](.github/covering.toml) lists the shared gate and CI-only steps.
