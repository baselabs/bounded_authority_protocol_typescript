# Contributor instructions

## Build and test

Releases, deployments, and publications are done by the infrastructure maintainers.
Changes land on the default branch through the project's landing tool after the `qualified`
CI job passes, and stop there. Requirements live in the infrastructure repository's
CI requirements document.

GitHub qualification runs builds, tests, and documentation generation only for the
`kci/**` branch pattern. Prepare changes using source reads, Git, and static checks.
See [Contributing](CONTRIBUTING.md) for the commands.

The `site` qualification job runs `pnpm site --source=commit` in GitHub CI on ubuntu-24.04
from a frozen install, before any library build. It is required by `qualified`. CI exports HEAD,
builds the API with that export's own frozen TypeDoc, and checks version claims against the
committed package version, without querying this package's registry metadata or release tags.

Pages runs the same ordered pipeline with `pnpm site`: typecheck and build the bench, build and
check the API from the npm-latest release tag, check claims against npm latest, and scan the
browser bundle. Both sources fail closed if their separate frozen install has no TypeDoc.

Every workflow and composite action reads runtime pins through the shared toolchain reader,
`scripts/toolchain.sh`, carried unchanged and executable. It emits defaults and JSON compatibility
lanes from `.tool-versions`. After each setup, `scripts/toolchain.sh --installed TOOL=VERSION`
refuses a different installed version of Node, Deno, Bun, Python or uv. Pass the same reader output
or matrix lane to setup and refusal, with the same condition. Keep version parsing in the shared reader.
