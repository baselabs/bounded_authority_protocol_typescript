---
title: Security policy
group: Project
---

# Security policy

This policy explains how users and researchers report vulnerabilities in the TypeScript verifier
and how to find the supported release line.

## Reporting a vulnerability

Report a vulnerability privately through GitHub: open this repository's **Security** tab and choose
**Report a vulnerability** (or go to
<https://github.com/baselabs/bounded_authority_protocol_typescript/security/advisories/new>).
Private vulnerability reporting is enabled for this repository. Do not open a public issue, pull
request or discussion that contains an exploit, a private key, a credential, production data or
details of an unfixed vulnerability.

Name the affected version or commit, the property that breaks, and the expected outcome.
Include a minimal reproduction with generated keys and synthetic data. We acknowledge, triage
and fix through the private advisory and coordinate disclosure there.

A vulnerability in the protocol itself (the specification, the conformance corpora, or the Elixir
reference) belongs to the protocol repository's own private reporting:
<https://github.com/baselabs/bounded_authority_protocol/security/advisories/new>.

## Supported releases

See [Compatibility](docs/topics/compatibility.md#supported-verifier-releases) for supported
versions and published advisories. See [Integration security](docs/topics/integration-security.md)
for the boundary between verification and the host's authorization policy.
