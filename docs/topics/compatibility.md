---
title: Compatibility
group: Topics
---

# Compatibility

Use this page to choose a verifier release, runtime, and crypto backend for your integration.
The package ships ESM and TypeScript declarations. The public API is available from
`@bounded-authority-protocol/verifier`. The package also exposes `./package.json` for metadata.

## Runtime support

| Runtime or tool | Supported range or qualification lane | Floor | Reason |
|---|---|---|---|
| Node.js | `>=22`; qualification uses 22.23.1 and 24.22.3 from the [toolchain pins](https://github.com/baselabs/bounded_authority_protocol_typescript/blob/main/.tool-versions). | 22 | The package's Node engine contract starts here. The default backend uses `node:crypto`. |
| Node.js running the examples directly | Use a qualified Node line; alternatively run the examples through a TypeScript runner such as `tsx`. | 22.18 for direct `.ts` execution | Node enables type stripping by default from this point on the Node 22 line. |
| Deno | 2.5.6 in the toolchain pins. | 2.5.6 is the oldest verified here. | Qualification checks npm ESM imports and the portable backend. The cross-runtime sample uses WebCrypto Ed25519. |
| Bun | 1.3.14 in the toolchain pins. | 1.3.14 is the oldest verified here. | Qualification checks ESM conditional imports and the portable backend. The cross-runtime sample uses WebCrypto Ed25519. |
| Browsers | The Chromium, Firefox, and WebKit builds shipped by the locked Playwright 1.66.1 release. | ES2022-capable environment. The pinned browser builds are the oldest verified here. | Bundle for the browser and use an ESM module. The verifier uses synchronous portable cryptography. The sample also needs a secure context and WebCrypto Ed25519. |
| Workers and browser bundlers | Toolchains that resolve package `imports` and support the portable backend. | ES2022-capable environment. | The portable backend uses no Node APIs. |

See [Verify a grant across runtimes](../how-to/verify-across-runtimes.md) for Deno, Bun,
and browser commands. Treat in-page verification as display output. The service that owns
the trusted keys verifies the original artifacts before it makes an authorization decision.

## Protocol coverage

This package verifies contract-majors 1, 2 and 3, the local-loopback profile, role attestations,
holder custody attestations, content assertions and action approvals.

It does not verify the profiles added in protocol release 2.1.0, such as signed files and tool calls,
delegation, offline grants, budgets, agent sessions and evidence archives. Use the Elixir library
for them. The [protocol changelog](https://github.com/baselabs/bounded_authority_protocol/blob/main/CHANGELOG.md)
lists each one with its guide.

## Cryptography backends

| Condition (in resolution order) | Backend | Typical use |
|---|---|---|
| `bap-portable` | `"portable"` | Force the portable implementation. |
| `deno`, `bun`, `workerd`, `worker` | `"portable"` | Deno, Bun, and compatible worker builds. |
| `node` | `"node"` | Node.js, Electron and server bundlers that include the Node condition. |
| `default` | `"portable"` | Browser bundles that omit the Node condition. |

Read `BACKEND_ID` to identify the chosen implementation. Both backends return the same
protocol verdicts. The verifier uses a synchronous API. Browser verification requires no
`eval`, so it works with a policy such as `script-src 'self'`.

The portable backend uses the following MIT-licensed runtime dependencies. The package
pins these versions exactly.

| Dependency | Range and floor | Purpose |
|---|---|---|
| `@noble/curves` | `2.4.0` | P-256 verification. |
| `@noble/ed25519` | `3.2.0` | Ed25519 point arithmetic. |
| `@noble/hashes` | `2.4.0` | SHA-256 and SHA-512. |

## Supported verifier releases

Only the release line selected by npm's `latest` tag receives fixes. Package versions follow
SemVer. Select [wire contract-majors](contract-majors.md) through the package's API.

| Release or compatibility floor | Reason |
|---|---|
| Before `0.6.0` | Deprecated on npm. Upgrade for strict Ed25519 acceptance. See [GHSA-prrq-qm8j-7j67](https://github.com/baselabs/bounded_authority_protocol_typescript/security/advisories/GHSA-prrq-qm8j-7j67). |
| Before `2.0.0` | These releases retain the old selector float-zero verdict for issuer-signed inputs. See erratum 6 in the [protocol errata](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/topics/project/errata.md). The verifier publishes the correction through the normal release channel. |

See [Upgrade the verifier](../how-to/upgrading.md) for migration steps and
[Security](../../SECURITY.md) to report a vulnerability.
