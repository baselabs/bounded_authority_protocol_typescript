# Security policy

## Reporting a vulnerability

Report a vulnerability privately through GitHub: open this repository's **Security** tab and choose
**Report a vulnerability** (or go to
<https://github.com/baselabs/bounded_authority_protocol_typescript/security/advisories/new>).
Private vulnerability reporting is enabled for this repository. Do not open a public issue, pull
request or discussion that contains an exploit, a private key, a credential, production data or
details of an unfixed vulnerability.

A useful report names the affected package version or commit, the protocol property that breaks
(for example "a grant verifies under a key it was not signed with"), a minimal reproduction that
uses generated keys and no production data, and the outcome you expected. We acknowledge, triage
and fix through the private advisory and coordinate disclosure there.

A vulnerability in the protocol itself (the specification, the conformance corpora, or the Elixir
reference) belongs to the protocol repository's own private reporting:
<https://github.com/baselabs/bounded_authority_protocol/security/advisories/new>.

## Supported versions

The latest published release line of `@bounded-authority-protocol/verifier` on npm (the line of
its `latest` tag) is supported, and fixes land only on that line.

Earlier releases fall into two groups, as the protocol's governance (§ Soundness repairs) sets out:

- Releases before 0.6.0 accept Ed25519 signatures that the strict rule S1 rejects. Anyone can
  produce such a signature without the signing key, so they are deprecated on npm with a pointer
  to the advisory
  [GHSA-prrq-qm8j-7j67](https://github.com/baselabs/bounded_authority_protocol_typescript/security/advisories/GHSA-prrq-qm8j-7j67).
- Releases before 2.0.0 predate the selector float-zero repair (the protocol's
  erratum 6) and return the pre-repair verdict for a float-tagged zero in a signed selector.
  Every affected value sits inside issuer-signed bytes, so the repair has no advisory: the
  [errata registry](https://github.com/baselabs/bounded_authority_protocol/blob/main/docs/errata.md)
  entry is the disclosure, and those releases stay installable and are not deprecated. See
  [Upgrading from 1.x](docs/guides/upgrading.md).

Upgrade to the latest release.

## What the package does and does not do

The package verifies bytes against the trusted keys, time and context you pass and returns redacted,
non-authorizing facts. It does not choose which keys to trust, hold private keys, reserve replay,
check live revocation or authorize an action; those belong to the service that uses it. A report
that a verified result was acted on without those host checks is about the host, not this package.

Releases from 0.2.1 on carry npm trusted-publishing provenance. The owner dispatches
`publish.yml` from the default branch in environment `publish` to build, inspect and stage the
archive with provenance; approval on npmjs.com completes publication before infra tags it.
Verify npm registry provenance for the installed package with `npm audit signatures`.
Download `package.tgz` and `SHA256SUMS` from the corresponding
[GitHub release](https://github.com/baselabs/bounded_authority_protocol_typescript/releases),
tagged `baselabs_bounded_authority_protocol_verifier-v<version>`. Releases through 2.1.0 use `v<version>`.
Run `sha256sum --check SHA256SUMS` in the download directory.
Infra creates that release only after comparing its archive with the npm registry bytes.
