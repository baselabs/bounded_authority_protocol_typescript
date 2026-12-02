---
title: "Verify an npm release"
group: How-to
---

# Verify an npm release

Use these steps to check the provenance and archive checksum of a verifier release that you
install or review.

1. Run `npm audit signatures` in the project that installs the verifier.
2. Download `package.tgz` and `SHA256SUMS` from the matching
   [GitHub release](https://github.com/baselabs/bounded_authority_protocol_typescript/releases).
   Use the package version from your lockfile to locate the release. The
   [changelog](../../CHANGELOG.md) records the release tag naming change.
3. Run `sha256sum --check SHA256SUMS` from the download directory.

Use the [released reference](https://baselabs.github.io/bounded_authority_protocol_typescript/api/)
for the version served by npm's `latest` tag. Its `release.json` records the release tag and commit.
