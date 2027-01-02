---
title: Changelog
group: Project
---

# Changelog

This log records changes to `@bounded-authority-protocol/verifier` for developers comparing
releases. See the [upgrade guide](docs/how-to/upgrading.md) for migration steps. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [3.3.0] - 2027-01-02

Existing integrations need no code change unless they lower `anchor_bytes`. See
[From 3.2 to 3.3](docs/how-to/upgrading.md#from-32-to-33).

### Added

- Verify [P-256 issuer and holder role attestations](docs/topics/role-attestations.md) through
  `roleAttestationEs256`.
- Run the shared nested selector cases for all three wire majors.

### Fixed

- Apply the inclusive `anchor_bytes` limit to Ed25519 role attestations during signing-input
  production, assembly, decoding, and verification.

## [3.2.0] - 2027-01-01

Existing integrations need no code change. See [From 3.1 to 3.2](docs/how-to/upgrading.md#from-31-to-32).

### Added

- A passkey approval can cover conditions your service enforces outside the grant. `approvalDocumentV2`
  puts the digest of your stored terms in the approval document, and refuses the answer and the grant
  signing input when that digest differs. `approvalDocument` keeps its bytes, functions, types and
  verdicts. See [Approve a grant with host terms](docs/how-to/approve-with-host-terms.md).

### Changed

- `deniedPublicKeyFingerprints` includes the public fixture keys of approval document revision 2.

## [3.1.0] - 2026-12-31

### Added

- Verify exact [files and messages](docs/how-to/verify-a-detached-artifact.md), including
  [MCP tool calls](docs/how-to/prepare-a-tool-call.md), [query artifacts](docs/how-to/project-a-query.md),
  and signed consumption records. Bind recovery and retention records to the verified bytes.
- Verify narrowed [delegations](docs/how-to/verify-a-delegation.md) with fresh signed withdrawals.
  Enforce signed [offline limits](docs/how-to/verify-an-offline-grant.md) and check
  [recorded offline use](docs/how-to/verify-an-offline-chain.md).
- Check spending against a signed [budget assertion](docs/how-to/verify-a-budget-assertion.md) or
  [budget window](docs/how-to/verify-a-budget-window.md).
- Check [session bounds](docs/how-to/verify-session-bounds.md),
  [host enforcement acknowledgments](docs/how-to/verify-an-enforcement-acknowledgment.md)
  and [ACP permission answers](docs/how-to/verify-a-permission-answer.md).
- Verify [passkey approvals](docs/how-to/verify-a-passkey-approval.md), the application's
  [signed effect](docs/how-to/verify-an-effect-statement.md), and
  [archived evidence](docs/how-to/verify-an-evidence-archive.md).
- Verify a [signed HTTP response](docs/how-to/verify-a-signed-response.md), check the
  [holder before casting](docs/how-to/verify-a-holder.md) in every contract major, and
  [bind typed host actions](docs/how-to/project-host-action.md).
- [Match selector lists, normalize ES256 signatures and check fixture keys](docs/how-to/verify-primitives.md).
- Practice artifact, offline, budget and archive workflows in the [notebooks](docs/tutorials/notebooks.md).

### Fixed

- Accept a matching `one_of` value even when another listed value is deeply nested.
- Clarify the time unit for anchor times and key windows in the archives notebook.

### Changed

- Update the public conformance snapshot and list the [verified profiles](docs/topics/compatibility.md#protocol-coverage).
- Tighten bounds on [response bodies](docs/how-to/verify-a-signed-response.md) and
  [detached artifacts and retained locations](docs/how-to/verify-a-detached-artifact.md).

## [3.0.1] - 2026-12-28

This release corrects and reorganizes the documentation. The API, wire formats and verdicts are
unchanged.

### Fixed

- Correct the documented unit of `anchoredAt`, `effectiveAt` and the key windows that cover them.
  The signer chooses seconds or microseconds; the docs said seconds. Verification is unchanged.

### Changed

- Organize the TypeDoc guides into tutorials, how-to guides, and topics, with API reference
  generated from the public declarations.

## [3.0.0] - 2026-12-01

Both content assertion profiles authenticate each compact before checking its lineage. Replace
`verifySuccessor(predecessorFacts, successorFacts, bounds)` with
`verifySuccessor(predecessorCompact, predecessorExpected, successorCompact, successorExpected)`.
Pass each side's trusted public key and evaluation time in its context, using the historical
acceptance time for the predecessor. Success returns the verified `predecessor` and `successor`
facts. An invalid artifact or lineage link returns `{ ok: false }`.

The signed succession corpus covers both artifact verifications and the lineage verdict. Mapped
legacy cases retain their published verdict identities. This release adopts the protocol 2.0.0
conformance corpus.

Release packaging:

- Report a stage awaiting owner approval as job output `publication=staged` with its
  SHA-512 instead of failing the publish run; `published-notebooks` runs only when npm serves the
  inspected bytes.
- Pack the committed `package.json` byte for byte.
- Use `baselabs_bounded_authority_protocol_verifier-v<version>` for new releases.
  Releases through 2.1.0 keep their existing tags.

## [2.1.0] - 2026-11-28

2.1.0 is a minor release. It adds ES256 content assertions, action approval, and holder custody
attestations, qualifies StringOrURI handling against erratum 7, and adopts the protocol 1.5.0
conformance corpus. Existing public APIs and wire contract-majors remain compatible.

- Check the published Elixir verdict projections and SDK-owned case counts for ES256 content
  assertions, holder custody attestations, and action approval against the protocol 1.5.0
  verdict manifest during corpus certification.

- Add the holder custody attestation profile with explicit Ed25519 signing inputs, compact
  assembly, bounded decode, and signature and window verification.

- Qualify IPv6-only bracketed hosts in StringOrURI identifiers with the 24-case erratum 7 corpus
  and the IPvFuture rejection cases in the released ES256 content assertion and action approval
  corpora.

- Implement ES256 content assertions and action approval verification for explicitly selected
  Ed25519 and ES256 suites. Qualify the new profiles against the published protocol 1.5.0
  corpus indexes and preserve the existing verdict pins.

- Update @types/node to 26.6.11, the newest release within its declared range.

- Refuse to publish a package whose changelog is not stamped for its version.

- Keep release assets for 7 days, the period anything reads them after their run.

- Update typescript-eslint to 8.74.0, the newest release within its declared range.

- Use the shared toolchain reader for every workflow and composite action, preserving exact
  runtime pins and Node compatibility lanes. Refuse different installed Node, Deno, Bun, Python
  and uv versions after setup through the reader, using the same version output and condition.

- Limit new-ref identifier checks to commits outside the pushing remote's tracking refs.
  Keep full-history checks for unconfigured remotes and remotes without tracking refs.

- Add generic local identifier hooks for staged content, commit messages and outgoing Git
  objects, with ignored owner policy and synthetic real-Git guard tests in CI.

## [2.0.1] - 2026-11-18

2.0.1 is a patch release: API and behavior are unchanged; it ships the integrator guides,
notebooks and packaged docs, and adopts the protocol 1.1.0 conformance corpus.

- Fail CI steps when any command or pipeline fails, including tool-version and repository checks,
  so integrators can rely on qualification failures being reported.
- Resume held npm publication only when the served SHA-512 and archive bytes match; refuse
  deprecated, changed or pending staged versions. Preserve inspected archives and checksums
  as `release-assets` for infra's GitHub release and document registry provenance verification.
- Check the released API reference in Pages, after infra tags the release, instead of in publication.
- Refuse nondefault corpus-adoption dispatches and give the unmeasured job a 90-minute limit.

- Use one strict tool-version reader for workflow installation and runtime checks, including
  the primary and compatibility Node lanes. Gate post-upload checks with the upload condition.
- Resolve the signer's verifier dependency to this checkout so qualification uses the candidate;
  reject registry resolutions of this package in the lockfile. npm's `overrides` states the same
  link, so registry signature audits never look up the unpublished candidate version. The audit
  runs on the Node compatibility lane, now 24.22.3 (npm 11.19.1): npm applies overrides through
  pnpm's linked packages from 11.18; Node 22's npm 10 does not.

- Qualify only the packed candidate; run exact-version npm notebook, sample and registry checks
  after upload in a separate keyless publication job.
- Standardize notebook execution on `scripts/check_notebooks.py`, a versioned notebook registry,
  inspected candidate or registry archives, real Deno kernels and saved Jupyter golden outputs.
- Split notebook journeys into explained, asserted steps with computed semantic results.
- Format every notebook cell with the pinned `deno fmt`; qualification refuses unformatted cells.
- Pin Python 3.15.2, uv 0.13.9, nbclient 0.11.0, nbformat 5.11.1 and jupyter-client 8.10.0;
  generate locks with pinned uv and install the notebook toolchain through one composite action.
- Read both exact Node lanes from the valid multi-version asdf line and compare tool version fields.

### Changed

- Run every browser conformance lane in the digest-pinned official Playwright 1.65.1 Noble image with preinstalled browsers and OS packages; refuse a different installed Playwright version before testing.
- Audit locked dependencies in CI.

- CI runs only on pushes to `kci/**`: the trigger has no `paths-ignore`, because a
  landing candidate whose files were all filtered gets no run and cannot land. The
  `test/ci-paths.test.ts` guard for that filter is removed with it.
- Bind certification to the complete `priv/conformance/` subtree of Hex
  `bounded_authority_protocol` named in SOURCE at `conformance/priv/conformance/`, with release identity,
  outer checksum, complete-tree SHA-256 and nine index pins in `conformance/SOURCE`. Transactional vendoring verifies
  both Hex checksums, refuses retirement, and supports immutable candidate commits for amendment verification.
- Every corpus checks indexed bytes, file sets, counts, applicability and unique, complete
  execution. Shared verdict digests now use index-ordered JCS `[[id, value], ...]` and unpadded
  base64url SHA-256, deriving expected values from certified outcomes and checking a published
  digest file when present. Remove the separate census inputs and the former digest pins.
- CI compares the complete snapshot with the named artifact. Qualification and `publish.yml` refuse
  candidates; publication requires the newest eligible stable non-retired Hex version without
  build metadata. Weekly adoption branches maintain an issue for infra to qualify and land.
  Offline lanes prove self-consistency; Hex outages or pinned-version retirement fail artifact CI closed. The npm `files`
  allowlist includes runtime files and public documentation sources. The corpus adoption guide documents the complete workflow.

- Pin checksum-verified Gitleaks 8.30.1 for full-history and developer scans. Scope vendored
  fixture exceptions to rules and anchored paths; retain commit-scoped historical exceptions.
- Adoption pins the eligibility checksum, ignores prereleases and build metadata, and reports
  SOURCE ahead of eligibility explicitly. Archive readers ignore irrelevant entries and reject
  links and special files inside the selected corpus subtree.

- Development dependencies use signer 2.0.0, ESLint 10.15.0, Playwright 1.65.1 and
  typescript-eslint 8.73.0. The site and documentation samples use the signer release that
  depends on verifier 2.x. Runtime dependency versions are unchanged.

### Fixed

- Reconcile Pages with npm latest after staged-release approval and validate every built-site
  version claim. Network documentation checks run in their own keyless post-upload lane.
- The HTTP guide gives replay stores their own authoritative expiry clock so caller clocks
  cannot evict live entries, and explains how hosts can cap accepted grant lifetimes.
- Spec citations are checked against real normative headings, including wrapped comments.
- Pages builds `/api/` from the release tag matching npm latest and records its commit.
  The bench identifies its bundled verifier as development source.
- Permit only esbuild dependency install scripts so clean installs prepare the native binary.
- HTTP integration replay reservations last through grant expiry plus allowed clock skew.
  A fresh proof for an already accepted invocation cannot execute again after the earlier
  proof ages out. The regression runs the guide's actual store with real signatures.

### Documentation

- Document public fields and constructors with executed task examples. Publish an ordered,
  versioned learning path, Deno Jupyter notebooks, host security and operations guidance,
  request-adapter recipes and durable SQLite replay integration. Ship documentation sources.
- Check samples against published declarations, generated API field contracts, notebook
  execution and documentation currency in qualification. Clarify browser trust and refusals.

- Correct HTTP method, row-sequence, archive-transition, JSON numeric-bound and EC hash-helper
  comments against the code. Release tooling uses portable package commands and remote tag refs.

- Every public declaration has TSDoc, including field units, byte widths and public spec links.
  TypeDoc 0.28.20 builds the package-versioned API reference from the package exports map.
  CI treats documentation warnings as errors; Pages includes the reference under `/api/`.
- OAuth positioning describes delegated authorization and how BAP binds authority to the
  method, URI, operation and JCS typed projection of `cast_arguments`. Verification facts
  remain separate from authorization policy.
- Public documentation and source comments are self-contained, use published normative
  references and follow US English prose conventions. Hygiene checks cover these surfaces.

## [2.0.0] - 2026-11-10

**Adopter summary.** 2.0.0 is the protocol's erratum 6, the selector float-zero
soundness repair, and nothing else: no export, type, error shape or other verdict changes, and no
wire contract-major changes. It is a major because 1.0.0 promised one for any verdict change.

- **Resource servers:** a grant whose `equals` value or `one_of` member holds a float-tagged zero
  (`0.0`, `-0.0`, `1e-400`) now rejects. No conforming producer writes one, and grants a
  conforming producer already issued, including 1.0.0's, verify as before.
- **Issuers:** `grantSigningInput` now refuses a selector value holding a float-tagged integral
  number (`10.0`, `{ t: "float", v: 3 }`). Use an integer, or a float with a fractional part.
- **To upgrade:** check your selector values, then move to `^2.0.0`; no code changes otherwise.
  [Upgrading from 1.x](docs/how-to/upgrading.md#from-1x) has a runnable check. 1.x stays installable and
  is not deprecated: the repair is signer-bound, so the protocol's errata entry is its
  disclosure and there is no advisory.
- **From 2.x on,** a soundness repair made under the protocol's governance is a minor release;
  any other verdict change is a major. Package majors are not contract-majors.

Selector float-zero soundness repair (erratum 6 of the protocol's errata registry). This changes
verdicts: grants that decoded before now reject, and producer inputs that were accepted before
now refuse.

### Added

- The vendored certified selector-float-zero corpus snapshot
  (`conformance/priv/conformance/selector-float-zero`, profile `bap-selector-float-zero/1`, revision 1,
  161 cases comprising 78 grant decode, 48 grant signing input and 35 envelope cases across contract-majors 1, 2
  and 3; index SHA-256 `97fd7a99cdbf3acc0a78f5ba1c6556e23a63e0ad66f533e31fd69f82dc5f3003` pinned
  at load, byte-identical to the protocol repository's `priv/conformance/selector-float-zero`)
  plus `conformance/run_selector_float_zero.ts` (`pnpm conformance:selector-float-zero`) and the
  runtime-neutral core: 161/161 verdict agreement (98 rejected, 63 accepted, every accepted
  signing input byte-equal to the certified segments). Typed values travel as JSON text and are
  decoded with the package's own tag-preserving `jsonDecode`. Wired into CI, the release lane,
  the portable lane, and the Deno/Bun and browser lanes. Before the repair, 92 of the 161 cases disagreed. Every existing corpus
  and digest is unchanged.

### Changed

- **Breaking (verdicts):** grant decode, for contract-majors 1, 2 and 3, rejects with the closed
  error an `equals` value or `one_of` member that holds a float-tagged number equal to zero at
  any depth, of either sign and in any spelling (`0.0`, `-0.0`, `0e0`, `-0E0`, `-0e-5`, `0.000`,
  `1e-400`, ...), keyed on the decoded value (`REQ1/REQ2/REQ3-SELECTOR-float-zero`). JCS writes
  such a value as the integer text `0`, so the tag the issuer meant could not survive signing.
  `decodeGrant`, `verifyGrant`, `checkEnvelope` and the public `parseSelector` of each major
  reject it. `lte`/`gte` bounds and the inert members of `all` are unchanged, range comparison
  keeps `-0.0` equal to `0.0`, and integer `0`/`-0` and non-zero integral floats such as `10.0`
  still decode.
- **Breaking:** `grantSigningInput` of each major refuses a float-tagged integral number in an
  `equals` value, `one_of` member, or `lte`/`gte` bound at any depth (`0.0`, `10.0`, `-3.0`, `{ t: "float", v: 3 }`;
  `REQ1/REQ2/REQ3-SIGNING-integral-float-selector`). Use an integer, or a float with a fractional
  part.
- One shared walker in `src/selector.ts` (`floatZeroFree`, `integralFloatFree`) serves every
  major's decode and producer; `test/selector-float-zero.test.ts` is the rule matrix, with a
  defect-injection red proof for each of the six gate sites.

### Added

- `tools/readback.mjs` (`pnpm readback <version> --sha256 <hex>`), the post-publish read-back: the
  registry version and `latest` tag, the registry tarball against `dist.integrity` and the SHA-256
  the release run verified, the SLSA provenance's subject, repository, workflow, tag, commit and
  GitHub-hosted builder, `npm audit signatures` in a fresh consumer, and fresh consumers running
  the README Quickstart on Node.js and the runtimes guide's module on Node.js, Deno, Bun and
  Chromium. `test/readback.ts` (`pnpm test:readback`, in CI's package job) holds it to the
  published 1.0.0 and proves it refuses a wrong hash, commit or `latest`.

### Changed

- The release workflow's publish job, the only job that holds the publish token, installs with
  `--ignore-scripts`, and its header names the read-back command.

### Documentation

- The API reference (`grantSigningInput`, `decodeGrant`, `SelectorInput`, `parseSelector`) and
  the Verify requests guide state the new selector rules, marked "new in 2.0.0",
  and the guide carries a runnable example of both the decode and the producer rule; the README
  lists the corpus.
- README: the versioning section states why the next release is 2.0.0 and the rule from 2.x on
  (a governance soundness repair is a minor; package majors are not contract-majors); it links
  the verifier bench site; the signer pairing names signer 1.0.0 and its `^1.0.0` range; the
  dead decision-record links are replaced with the protocol's governance and errata registry.
- New guides, each sample run by the test suite: [Protect an HTTP endpoint](docs/how-to/http-server.md)
  (a Node.js server with envelope middleware and a replay-store sketch), [Deno, Bun and
  browsers](docs/how-to/verify-across-runtimes.md) (one module run on Node.js, on Deno and Bun from the packed
  tarball, and bundled in Chromium, Firefox and WebKit under a strict CSP), and
  [Upgrading from 1.x](docs/how-to/upgrading.md#from-1x).
- SECURITY.md: the supported line is the npm `latest` line, and the two groups of earlier
  releases (deprecated with an advisory before 0.6.0; installable, without an advisory, before
  2.0.0) are stated.
- The "new in 0.x" notes left in the README, the guides and the reference are removed; this
  changelog keeps them under each release. The API reference no longer names 0.7.0 as its
  version, the contract-majors guide no longer says a high-S signature assembles (assembly has
  refused it since 0.8.0), and the Handle errors example passes `evaluationTime` in seconds instead
  than `Date.now()` milliseconds.

## [1.0.0] - 2026-10-29

The stability release: from here, SemVer requires a major version for a breaking change to the public
API or verdicts. The `^1.0.0` range carries every later minor and patch.
No verification verdict changes; the source is 0.8.0's.

### Changed

- **Breaking:** deep imports are closed. The `"exports"` map no longer carries the `"./*"`
  passthrough, so any path under `dist/` (for example
  `@bounded-authority-protocol/verifier/dist/src/v3.js`) now refuses on every runtime, as the crypto backends already did.
  Node reports `ERR_PACKAGE_PATH_NOT_EXPORTED`; Deno and Bun report the module as not found.
  The public API is the package root (plus `./package.json`); import `v2`, `v3`,
  `roleAttestation` and `contentAssertion` from it. In 0.8.0 a fully specified `.js` deep path
  still resolved through the passthrough the 0.7.0 changelog reserved the right to close. The
  tarball check now asserts every deep spelling refuses, and its consumer uses the root only.

### Documentation

- README: the versioning section states the 1.0 contract, and the install pins move to 1.0.0.

## [0.8.0] - 2026-10-29

No verification verdict changes. Before 1.0 the minor position is the breaking boundary: this release
changes the behavior of several public functions and of facts values (marked **Breaking** below).

### Added

- The P-256 key helpers in the `v3` namespace, with the root's Ed25519 names and shapes:
  `v3.jwkFromPublicKey(raw65)` (the public EC JWK object, type `v3.EcPublic`), `v3.thumbprintPreimage`,
  `v3.thumbprintRaw` and `v3.publicKeyThumbprintRaw`. Like the Elixir `V3.EcJwk` functions, each
  throws `InvalidError` for a key or JWK whose point is not an acceptable P-256 key (65 bytes, the
  `0x04` prefix, coordinates below p, on the curve).
- The vendored certified producer-canonicality corpus snapshot
  (`conformance/priv/conformance/producer-canonicality`, revision 1, 75 cases comprising 44 Ed25519 assembly, 4
  Ed25519 export encoding, 24 ES256 assembly, 3 ES256 export encoding; index SHA-256
  `99ee6fbbf32758b03d4630647f721d8d4e349f0628d860493d667fe6e762c601` pinned at load, byte-synced
  from the BAP 0.9.0 Hex package, whose registry checksum the rotation verified) plus
  `conformance/run_producer_canonicality.ts` and the runtime-neutral core: 75/75 verdict
  agreement (60 refused, 15 accepted with the compact bytes emitted unchanged), wired into CI,
  the release lane, the portable lane, and the Deno/Bun and browser lanes. Every
  existing corpus and digest is unchanged.

### Changed

- **Breaking:** compact assembly and anchored-export encoding frame signatures without verifying them. They now refuse, with the closed error, signatures that no
  conforming signer emits, emitting every accepted signature's bytes unchanged (erratum 3 of the
  protocol's errata registry, BAP 0.9.0; `REQ1/REQ2-SIGNING-ed25519-producer-canonical` and
  `REQ3-SIGNING-producer-canonical`). One Ed25519 gate owns the clauses for every Ed25519
  assembler (contract-majors 1 and 2, the local-loopback, role-attestation and content-assertion
  profiles): `S` below the group order, `R` canonical and not of small order. The ES256 gate
  (`v3` assembly and all three majors' export encoding) refuses `r || s` outside `0 < r < n`,
  `0 < s ≤ ⌊n/2⌋`, including the high-S twin of a valid signature, which verifies under raw
  ECDSA. In 0.7.0 these surfaces accepted any 64-byte signature. Every BAP verifier already
  rejected such signatures, so no verification verdict changes; a signer must normalize to low-S
  itself before assembly (the companion signer already does). The gate sites each have a
  defect-injection red proof (recorded in `test/producer-canonicality.test.ts`).

- **Breaking:** facts values follow the profile's redaction rule ("fixed redacted rendering and no
  generic encoder, string, or enumeration protocol", `REQ1-VERIFY-facts-redacted`; the
  content-assertion profile's "Inspection MUST redact values") as the Elixir reference implements it,
  uniformly for every facts type: `GrantFacts`, `EnvelopeFacts`, `ChainFacts`, `AnchorFacts`,
  `KeyTransitionFacts` and `AnchoredExportFacts` of each major, `AttestationFacts` and
  `ContentAssertionFacts`.
  - Fields are unchanged ordinary properties: they read, spread, `structuredClone` and compare
    (`deepStrictEqual`) by content as before. The value is frozen (shallowly).
  - Node, Deno and Bun inspection (`console.log`, `util.inspect`) renders the fixed text
    `#BoundedAuthorityProtocol.<Module><redacted>`, the Elixir reference's Inspect text (for example
    `#BoundedAuthorityProtocol.V1.GrantFacts<redacted>`; content-assertion facts printed
    `ContentAssertionFacts<redacted>` in 0.7.0). Browser developer tools may still show the fields.
  - `JSON.stringify(facts)`, `String(facts)`, template literals and other primitive conversions now
    throw `InvalidError` naming the rule, as Elixir's JSON encoding and `to_string` fail for facts.

  **Migration:** `JSON.stringify(facts)` and `String(facts)` (and a template literal or `+` with a
  facts value) now throw. To log, store or send facts, copy their fields into a plain object
  (`{ ...facts }` or `const { grantId, invocationId } = facts`) and serialize that; Uint8Array fields
  need your own encoding, as before. `contentAssertion.verifySuccessor` accepts such a reconstructed
  plain object. `DecodedContentAssertion` is not a facts value: only its inspection is redacted. No
  conformance verdict changes.
- **Breaking:** `v3.jwkEncodePublic` and `v3.thumbprint` refuse, with `InvalidError`, a key or JWK
  whose point is not an acceptable P-256 key (65 bytes, the `0x04` prefix, both coordinates below p,
  on the curve), as the Elixir `V3.EcJwk.encode_public` and `thumbprint` do. In 0.7.0
  `v3.jwkEncodePublic` checked only the 65-byte width and `v3.thumbprint` hashed the members as
  given. No conformance verdict changes.
- **Breaking:** `utf8Str` throws the package's `InvalidError` on invalid UTF-8, like every other
  decoder; 0.7.0 let the platform `TypeError` of its fatal `TextDecoder` through. Through it,
  `uriNormalize` and `localLoopbackHttpUriNormalize` now return the closed `{ ok: false }` for an
  input that is not valid UTF-8, where 0.7.0 threw that `TypeError` past the `Result`. No conformance
  verdict changes.
- **Breaking:** `thumbprintPreimage`, `thumbprint` and `thumbprintRaw` (Ed25519, package root) and
  their `v3` forms refuse, with `InvalidError`, a JWK object with any member outside the RFC 7638
  required set of its key type (`crv`, `kty`, `x`; for P-256 also `y`): a private `d`, an `alg`, a
  `use` or anything else. This matches the Elixir `V1.Jwk` and `V3.EcJwk`, which decode exactly that
  member set. 0.7.0 hashed the required members and ignored the rest. No conformance verdict
  changes.

### Fixed

- The thumbprint helpers that take a JWK object (`thumbprintPreimage`, `thumbprint`, `thumbprintRaw`,
  root and `v3`) read each member exactly once, validate those values and hash the preimage
  re-encoded from the validated raw key, as the Elixir reference does. A JWK object whose getter or
  `Proxy` answered differently on a later read could get a key other than the validated one hashed
  (for example the identity key). A `Proxy` whose `ownKeys` or `get` trap throws is now the closed
  `InvalidError`.
- `verifyStrict`, `es256VerifyStrict`, `acceptablePublicKey` and `torsionFree` return `false` for an
  exotic input whose typed-array getters throw (a `Proxy` around a `Uint8Array`, an object created
  from `Uint8Array.prototype`), as documented; 0.7.0 threw a `TypeError` for it.
- The published `package.json` no longer carries the development condition `bap-source` in its
  `"#crypto"` import map. In 0.7.0 its targets were `./src/crypto/*.ts`, which the package does not
  ship, so any consumer build or tool that set `bap-source` (for example through a dependency's own
  development setup) failed with a missing module. `tools/pack.mjs` (`pnpm pack:release`) builds the
  tarball from a staging copy whose `package.json` has no development condition, never writing the
  working tree; the tarball check and the release workflow both use it, and the release publishes
  the file it packed (`npm stage publish <file>`) only if its SHA-256 equals the one the verify job
  checked. The tarball check fails if any `exports` or `imports` target in the packed manifest is
  not a packed file.

### Documentation

- README rewritten for a first read: what the package is and is not, a quickstart that issues and
  verifies a grant, and links to new task guides (verify requests,
  contract-majors 2 and 3, rotate keys, consumption chains and archives, role attestations, content
  assertions, handle errors, test your integration) and a complete API reference in
  the handwritten API reference.
- Every `ts` sample in the README and in `docs/` is now typechecked against the source and run on
  both backends by `pnpm test` (`test/docs-samples.test.ts`), which also fails if the reference
  misses a public export or if its bounds table drifts from `MAXIMA`.
- CI's push skip list is narrowed to the paths no check reads (`CHANGELOG.md`,
  `.github/ISSUE_TEMPLATE/**`): README.md and `docs/` changes now run CI (their samples are
  executed), and so do `LICENSE` and `NOTICE` (they ship in the tarball the package job installs).
  `test/ci-paths.test.ts` parses the workflow (any quoting or indent), applies GitHub's `paths` and
  `paths-ignore` semantics with `!` negations, and fails if any trigger would skip a tracked file
  that a check reads.
- TSDoc on every exported function, so editors show its contract on hover.
- Earlier release entries are reworded for readers outside the project; every factual statement is
  kept.
- New APIs and behavior of this release are marked "new in 0.8.0" in the README and
  `docs/` (the release flips the "(unreleased)" markers in one find-and-replace), and their samples are fenced `ts since=0.8.0`. The
  samples test also runs every sample without that marker against the published package from npm
  (the latest release), in a fresh consumer with Node's type stripping, so the docs cannot claim
  published behavior that is not published.
- The README quickstart names its file, the setup commands (including `npm pkg set type=module`) and
  the run command, and says a `.ts` file runs directly on Node 22.18 or later (or through `tsx`).
  `engines.node` stays `>=22`; `test/engines.test.ts` pins it and checks every CI Node pin satisfies
  it.
- `SECURITY.md`: report vulnerabilities through GitHub private vulnerability reporting (the
  Security tab, "Report a vulnerability"), with the supported versions.
- Corrections: the README API table showed `requestDigest` and `assembleCompact` returning bare
  bytes (both return `Result<Uint8Array>`); the README said the signer produces majors 1 and 3
  (signer 0.5.0 signs majors 1, 2 and 3); the v2 example passed an untagged selector bound;
  `NOTICE` named the retired `@bounded-authority/verifier` package; the bench page said the
  package has zero runtime dependencies (it has three since 0.7.0) and that the verifier never sees
  keys (it takes public keys).

### Maintenance

- Test fixtures that framed signatures the producer now refuses sign for real: the struct test's
  all-zero assembler input uses gate-passing bytes, the strict-Ed25519 forgery tests frame their
  (deliberately non-canonical) forgeries by direct concatenation, preserving the verifier-rejection claims.
  The encode-parity fixtures keep their key pairs and sign each anchor and
  transition. The permissiveness helper splits into Ed25519 and ES256 forms, as the reference's
  two compact-JWS modules do.
- Dev dependencies at latest in range (the currency gate): `@types/node` 26.6.6, `eslint` 10.13.0,
  `typescript-eslint` 8.72.1, `playwright` 1.64.1 (whose browser build the lanes install).
- The bench's demo is now a deploy agent creating a deployment to staging under a grant whose
  selector allows `environment = staging` (it was a payment transfer), and the browser lane clicks
  through it: mint, verify, and each tamper (deploy to production, another operation, after expiry,
  another holder key, another issuer key) refused.
- The bench's demo issuance moves to `@bounded-authority-protocol/signer` 0.5.0 (the dependency
  currency gate had failed since its release). Signer 0.5.0 is browser-safe, so the bench's
  `node:crypto` adapter and `Buffer` injection (`web/shim/`) and the `buffer` dev dependency are
  removed, with the adapter's legs of `test/strict-ed25519-portable.test.ts`. The bench bundle is
  now built by `web/build.mjs`, which sets only the `bap-portable` condition and resolves
  `#crypto` to the source backend for this repository's `src/` alone: a global `bap-source`
  condition would send the signer's published verifier to unshipped source files.
- For the same reason, the docs sample that imports the signer runs in a child process against the
  built package without `bap-source`, so `pnpm test` and `pnpm test:portable` now build first.

## [0.7.0] - 2026-10-13

Browser-safe builds. The package now loads and runs in browsers, Deno, Bun and workers, with no
`node:crypto`, no `Buffer` and no other Node API outside the Node backend, and with verdicts
identical to Node. The public API keeps its shape (synchronous, `Result<T>`); everything below is
additive except the internal types noted under deep imports. No verdict changes.

### Added

- A portable crypto backend (pure JavaScript over `@noble/ed25519`, `@noble/curves` and
  `@noble/hashes`) beside the `node:crypto` one, selected by the package's `"imports"` conditions
  `bap-source`, `bap-portable`, `deno`, `bun`, `workerd`, `worker`, `node`, `types`, `default`:
  Node.js keeps `node:crypto` by default; browsers, bundlers targeting them, Deno, Bun and builds with
  the `workerd` or `worker` condition get the portable backend; Node.js gets it too under
  `--conditions=bap-portable`. A build that sets `node` and none of the earlier conditions (webpack's
  Electron targets, esbuild `--platform=node`, Rollup with `exportConditions: ["node"]`, Vite SSR)
  gets the node backend. `bap-source` is a development condition for this repository's tests; its
  targets are in `src/`, which is not shipped, so consumers must not set it. The portable Ed25519 check is the
  explicit cofactorless equation behind the unchanged rule S1 gate (noble's own verify is cofactored in
  both of its modes and is not used); portable P-256 passes `lowS: false`, so the profile's low-S gate
  stays the only one; neither backend uses WebCrypto.
- `BACKEND_ID` (`"node"` or `"portable"`, type `BackendId`): which backend this build resolved.
- `es256VerifyStrict(message, signature, publicKey)`: the synchronous, never-throwing ES256 sibling of
  `verifyStrict` (uncompressed on-curve P-256 key, `0 < r < n`, `0 < s <= (n - 1) / 2`, then the
  backend). An SDK helper mirroring `REQ3-SIGNING-*`; the Elixir reference has no public counterpart.
- An `"exports"` map (`"."`, `"./package.json"`, and a `"./*"` passthrough) and `"sideEffects": false`.
- Scripts: `test:portable` and `conformance:portable` (the unit, mutation and conformance gates under
  the portable backend), `conformance:local-loopback-http`, `typecheck:browser`, `guard:browser`,
  `size`, `test:tarball`, `test:runtimes` (Deno, Bun) and `test:browser` (Playwright).

### Changed

- Three runtime dependencies, pinned exactly and MIT-licensed, loaded only by the portable backend:
  `@noble/ed25519` 3.2.0, `@noble/curves` 2.4.0 (which depends on `@noble/hashes`) and
  `@noble/hashes` 2.4.0. The package previously had none. `tools/license-check.mjs` and `NOTICE` list
  them.
- Node.js verdicts are unchanged. Both backends reproduce every certified outcome on Node
  22.23.1 and 24.19.0, Deno 2.5.6 and Bun 1.3.14, and Chromium. CI also runs Firefox and WebKit.
- **API behavior change.** `sha256` (exported from the package root and the `v2` and `v3`
  namespaces) now throws `InvalidError`, the package's closed error, for any part that is not a
  `Uint8Array` (a subclass such as Node's `Buffer` still is one), identically on both backends. 0.6.0
  coerced strings, number arrays, `ArrayBuffer`s and other typed arrays through `Buffer.from` and hashed
  a `DataView` as empty input. The internal `sha256Concat` applies the same rule and also requires an
  array.
- The node backend's P-256 key import now requires exactly 65 bytes with the `0x04` prefix itself, as
  the portable backend does; a hybrid (`0x06`/`0x07`) or other prefix was previously imported as the
  same point. Every profile already refused such keys before reaching the backend, so no verdict
  changes.
- The Pages bench builds this repository's source on the portable backend. Its `node:crypto` adapter
  remains only for the published signer it imports for demo issuance, and delegates to the portable
  backend.

### Deep imports

The new `"exports"` map changes which deep imports resolve. Fully specified paths with the `.js`
extension, such as `@bounded-authority-protocol/verifier/dist/src/v3.js`, keep resolving through the
`"./*"` passthrough. Extensionless deep paths, such as `.../dist/src/v3`, which bundlers and
TypeScript's `node10` resolution used to complete, no longer resolve. The crypto backends
(`dist/src/crypto/*`) are not exported at all, so the ungated backends cannot be deep-imported; they
are reachable only through the package's own `"#crypto"` import. Deep imports remain unsupported API
and may be closed in a future 0.x minor; import from the package root. In this release the internal `importPublicKey`, `ed25519Verify`,
`importEcPublicKey` and `es256Verify` (reachable only by deep import) take and return an opaque
`BackendPublicKey` instead of a `node:crypto` `KeyObject`, so no published declaration references
`node:crypto` or any DOM type.

### Maintenance

- The conformance runners are split into runtime-neutral cores (`conformance/core/`) with thin
  loaders, so the same verdict logic runs on Node, Deno, Bun and in browsers; every runner holds its
  verdict digest to the pin.
- Guards, each with a red-proof against the real configuration: a browser typecheck
  (`tsconfig.browser.json`); lint rules banning every Node built-in module and Node global (also
  through `globalThis`), dynamic `import()`, `eval`, implied eval and the `Function` constructor in
  `src/`, and allowing `@noble` only in the portable backend through verification and hash entry
  points; a scope-aware unresolved-globals scan of the browser bundle; a packed-tarball consumer
  typecheck with `skipLibCheck: false` under each resolution, library and condition set; and a
  bundle-size budget at the first measurement plus 10%.
- CI (Linux only) adds the portable-backend gates, Deno and Bun lanes, Playwright Chromium, Firefox
  and WebKit lanes under a strict CSP, the tarball check, and `npm audit signatures`; the release gate
  runs the same lanes. Linux WebKit is evidence for this pure-JavaScript verifier only, not for Safari.
- The 0.6.0 playground-shim test is retargeted to the portable backend with its coverage kept.
- The bench's demo-issuance dev dependency moves to `@bounded-authority-protocol/signer` 0.4.0.

## [0.6.0] - 2026-10-13

Strict Ed25519 verification: reject small-order and non-canonical keys and points. Security
advisory: [GHSA-prrq-qm8j-7j67](https://github.com/baselabs/bounded_authority_protocol_typescript/security/advisories/GHSA-prrq-qm8j-7j67). Before 1.0 the
minor position is the breaking boundary, so this release also carries the API and behavior changes
below.

### Added

- `verifyStrict`, `acceptablePublicKey` and `torsionFree` (exported from the package root), the
  TypeScript spelling of rule S1. `verifyStrict` is total (wrong widths and non-byte input return
  `false`, it never throws). `acceptablePublicKey` is the key-entry check: canonical, not one of the
  eight small-order encodings, and on the curve. `torsionFree` additionally requires `[L]A = O` in pure
  BigInt arithmetic (no new dependency); a host calls it at key enrollment, at trust install, and
  before any deny-list or revocation comparison, never on the verify path.
- The `conformance:strict-ed25519` command over the vendored, additive strict-Ed25519 corpus (2410
  cases in 14 families; index SHA-256
  `732117dfe1881b553998126a9524a95bfb1171257e388d5430a0a099f2287cb9`), run in local, CI and release
  verification. The existing v1, v2, v3, loopback, role-attestation and content-assertion corpora and
  their pins are unchanged.
- A Node 24.19.0 CI leg beside Node 22.23.1; verdicts are identical on both.

### Changed (verdicts in shipped profiles)

- Every Ed25519 verification applies rule S1 before the backend: the key and the signature point must
  be canonical encodings, neither may be a small-order encoding, and `S < L`; the backend then
  computes the cofactorless equation. Only inputs that no conforming signer emits change from accept
  to reject, and no existing corpus verdict changes.
- A key that fails `acceptablePublicKey` is refused with the closed error wherever it enters: trusted
  issuer, historical and archive keys, proof-header JWKs, the role-attestation subject key (also at
  decode), and every producer input.
- **API behavior change.** The JWK functions are now fallible for such a key: `jwkFromPublicKey`,
  `jwkEncodePublic`, `thumbprintPreimage`, `thumbprint`, `thumbprintRaw` and `publicKeyThumbprintRaw`
  throw `InvalidError`, and `jwkDecodePublic` returns the closed error. The raw hash-only
  `thumbprintDigestUnchecked` (internal, not exported from the package) serves censuses and generators;
  the v1 and v2 conformance censuses use it.
- The browser playground shim verifies with an explicit cofactorless check behind the same gate instead
  of the default noble verify (which is cofactored).

### Fixed

- JCS string encoding: the UTF-8 validator masked the lead byte too narrowly, so it rejected valid
  text in U+0400 to U+047F, U+8000 to U+87FF and U+100000 to U+10FFFF (a false reject of the request
  digest and signing inputs the reference accepts) and admitted some invalid sequences (surrogates,
  values above U+10FFFF) that then threw a native error past the closed-Result contract. Every Unicode
  scalar value is now admitted byte for byte and every invalid sequence is a closed rejection.
- JCS string encoding no longer drops a leading U+FEFF from a string value or member name.

### Maintenance

- Test fixtures that used all-zero or repeated-byte placeholders as public keys now use generated keys,
  each with a positive control proving the key reaches and passes key acceptance.

## [0.5.0] - 2026-09-27

The content-assertion release. Before 1.0 the minor position is the breaking boundary, so this
release is also the package-major step for the identifier-admission tightening below.

### Added

- The explicitly selected `contentAssertion` namespace for the standalone
  `bap-content-assertion/1` profile: bounded exact-content hashing, external-signature
  production and assembly, structural decode, explicit-context verification, and pairwise
  successor comparison. Facts retain the non-authorizing posture.
- The tightenable `content_bytes` ceiling (65,536 maximum), real-Ed25519 behavior tests,
  in-memory source-mutation checks, and the `conformance:content-assertion` command over the
  vendored revision-1 corpus (131 assertion, 9 digest, 14 successor cases; index SHA-256
  `14b7436ccf7cc91fece52a1578c3760df6720a93494d147ee5ab523e2ce21876`) in local, CI, and
  release verification. Matches protocol package 0.7.0.

### Changed (verdicts in shipped profiles)

- Tighten shared StringOrURI admission in the v1, v2, v3, and role-attestation profiles:
  reject repeated fragment delimiters, raw brackets in userinfo or outside authority, and
  malformed bracketed IPv6 hosts such as `http://[abc]/x`. Compressed IPv6 and valid final
  IPv4 groups remain accepted; escaped userinfo brackets remain accepted. Identifier
  validation preserves the original bytes; target-URI normalization keeps its existing
  reference behavior.

### Fixed

- Reject unknown structural bounds keys before formatting errors, so malformed inputs keep
  the closed result.

### Maintenance

- CI runs on Linux only; macOS and Windows jobs are removed. Developer portability is
  unchanged.
- Dev dependencies moved to latest: `@types/node` 26.6.3 and
  `@bounded-authority-protocol/signer` 0.2.1. TypeScript stays on 6.0.3: a 7.0.2 probe failed
  typecheck (the compiler API the mutation tests use is absent) and lint (typescript-eslint
  8.70.1 peers `typescript <6.1.0`).

## [0.4.1] - 2026-09-23

### Fixed

- **Producer/consumer bounds agreement on emitted bytes** (the class the protocol repository's
  repair patch 0.6.1 fixed): `attestationSigningInput`
  now applies caller-resolved limits to emitted bytes: encoded and decoded
  `segment_bytes`, `json_bytes`, `jcs_bytes` over the emitted payload JSON, and the
  projected `compact_bytes` (segments, separators and the 86-character signature encoding).
  The producer therefore cannot mint bytes its decoder rejects under the caller's bounds. Each gate is
  injection-proven red-capable against its named leg. The emitted-number-lexeme class is
  closed one layer down: any exponent-form integer is far past the shared JCS encoder's
  2^53−1 magnitude bound (probe: `jcsEncode` throws `jcs: integer bound`); a producer-side
  lexeme gate is structurally unreachable in this surface and is documented in the test
  rather than shipped as dead coverage. No verdict changes on legal input (all four
  certified corpora agree at unchanged counts).


## [0.4.0] - 2026-09-23

The role-attestation release (the first release bearing the
`bap-role-attestation/1` profile). The additive `roleAttestation` namespace
leaves verdicts unchanged on existing input (all four certified corpora agree at unchanged
counts); malformed caller context now fails closed instead of crashing past `Result` or being
silently coerced, across the v1/v2/v3 façades.
### Fixed

- **Malformed caller context now fails closed on every contract-major surface** (first closed
  for the role-attestation profile when it landed). `bounds.ts`'s `coerceBounds` and the leaf
  `resolve` return the single closed error for malformed `Bounds` objects, including non-objects, missing
  maximum tables and `overrides` values that are missing, `null`, bare arrays or strings, instead of throwing a native `TypeError` past the
  `Result` contract, and `untrustedKeyLocator` in v1/v2/v3 now COERCES its caller bounds
  (it resolved them ahead of any coercion, so this last remaining path honored a forged widening override). Pinning note: a hand-rolled
  non-`Map` `ReadonlyMap` implementation now rejects. No documented producer emitted that undocumented shape. The producers gain the field-level
  shape gates they lacked: `grantSigningInput` in v1/v2/v3 (previously a `null`/numeric
  `keyId` became a wire `kid` `"null"`/`"123"`, and a `null` operation name became
  `"name":"null"`; nine other malformed field shapes threw native `TypeError`s) and
  `boundaryAnchorSigningInput` in v1/v2/v3 (the same coercion class on `keyId`). The
  selector producer leaves harden the caller-shaped selector items in all three majors: a
  non-array `path` previously iterated as CHARACTERS when handed a string and was silently
  minted into the signed grant (`path: "abc"` became `["a","b","c"]`, rewriting its scope), numeric
  path members coerced to strings, and null selector/value/`values` items threw native
  `TypeError`s. No verdict changes on legal input: all four certified corpora, the census
  legs, and the pre-existing suites are unchanged; the new context-fail-closed suite carries the
  8+1 malformed-bounds shapes × 14 surfaces, the legal-bounds
  controls, and the grant/anchor/selector junk-field matrices across v1/v2/v3.

### Added

- **The `bap-role-attestation/1` sibling profile**, specified by the public
  [role-attestation profile](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-role-attestation-v1.md), exported as the `roleAttestation`
  namespace and re-derived from the normative sources alone (the public role-attestation specification
  and its certified corpus): a standalone, grant-unbound compact
  JWS under contract-major-1 mechanics (Ed25519/EdDSA, `BAP1-Ed25519-SHA256`) in which an
  attestor key binds a subject key to a role (`issuer`/`holder`) for a window contained in the
  attestor key's validity. The four surfaces are `attestationSigningInput` (external signature only;
  the SDK holds no private key), `assembleAttestationCompact` (revalidates header, payload
  member rules, segment bounds, and signature width before returning bytes),
  `decodeAttestation` (bounded decode, no trust evaluation), and `verifyAttestation` (the
  citation surface): closed header `{alg, kid, typ: "ba+role-attestation"}` and payload
  `{v, jti, key_id, public_key, role, nbf, exp}` sets, JCS canonical byte-equality on both
  segments, kid==attestor binding plus Ed25519 signature, subject binding by key-id equality
  and raw public-key byte-equality, self-attestation rejected on either leg (thumbprint or key
  id), window containment with `exp == valid_before` accepting, and the half-open
  `now ∈ [nbf, exp)`. The attestor context (`HistoricalPublicKey`) window endpoints and `now`
  must be integers within 2^53−1, matching `verifyHistoricalAnchor`.
  The sibling Python and Go implementations gained these checks the same day. `AttestationFacts` carry the
  anchor posture (`verification: "signature_and_window"`, `trust: "not_evaluated"`, RFC 7638
  fingerprints, and NO authorization marker). Parsed by no contract-major: attestation bytes
  reject at the v1/v2/v3 surfaces and a live v1 grant rejects at attestation decode.
- The vendored certified role-attestation corpus snapshot
  (`conformance/priv/conformance/attestation-profiles/role-attestation/v1`, revision 1, 40 cases, index SHA-256
  `be5275c69539a0f31734242ff00a484c2f855f39181c55689d8b0f671195d62a` pinned at load; the exact
  two-file set, profile identity, revision, and case counts verified before the per-file
  digests are trusted) plus `conformance/run_role_attestation.ts`: 40/40 decode + verify
  agreement, producer/assembly byte symmetry against the certified valid compact, and
  cross-profile rejection in both directions. Wired into CI and the release lane's
  verification gate (`pnpm conformance:role-attestation`).
- Permissiveness mutation-gate battery for the profile's named closures (14 defect-injection
  entries; twelve proven red-capable within the battery's run with exactly one targeted test each,
  two settled by direct defect injection): attestor window-endpoint magnitude, non-integer `now` (a
  fractional now inside the window would otherwise verify), self-attestation ×2 (each leg
  discriminated on the wire, behind no other gate), containment ×2, the half-open now window,
  kid binding, subject raw-byte binding, role closed set, canonical payload bytes, the
  signature gate, the protected-header canonical gate, and the `nbf`/`exp` integer tags. The two
  injected cases: the `v`
  integer-tag distinction is byte-level redundant (JCS re-encodes `1.0` to `1`, so the
  canonical gate already rejects float lexemes for `v`; relaxing the tag check changed zero
  verdicts), while float `nbf`/`exp` endpoints are canonical (`1000.5` re-encodes
  byte-identically) and carry their own red-capable closure. Two closures (header canonical,
  window integer tags) and a double-encoded test header were added or corrected before release,
  each with its red proof and the full battery re-run.
- `SigningInputKind` gains `role_attestation` (the `assembleSegments` kind list; assembly for
  every existing kind is byte-unchanged), making role-attestation assembly dispatch explicit.

## [0.3.0] - 2026-09-22

### Added

- **Wire contract-major 3 uses the `BAP3-ES256-SHA256` suite** ([major-3 suite specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-v3.md#suite-rules)),
  exported as the `v3` namespace and re-derived from the normative sources alone
  (`spec/bap-v3.md` + the incorporated v1/v2 sections + the certified corpus): ECDSA over NIST
  P-256 with SHA-256 (`alg: "ES256"`), `v: 3` payloads, the `BAP3-REQUEST\0` / `BAP3-CHAIN\0` /
  `BAP3-ARCHIVE\0EXPORT\0` domain separators, and the v2 selector algebra (all five kinds)
  incorporated unchanged. Suite specifics: raw public keys are 65-byte uncompressed SEC1
  points (`0x04||x||y`) with pure-arithmetic coordinate-range and on-curve validation before
  any backend; the proof JWK is exactly `{crv:"P-256", kty:"EC", x, y}` with the RFC 7638
  thumbprint over that member set; signatures are the RFC 7518 §3.4 raw `r||s` form (64 bytes)
  with `0 < r < n`, `0 < s ≤ (n−1)/2`. Low-S is a protocol requirement; the SDK enforces it because Node's backend accepts the high-S counterpart. The mutation test proves the profile gate rejects it.
  Every v1 and v2 artifact rejects under `v3` with the single closed error, and vice versa.
- New modules `src/es256.ts` (the P-256 arithmetic + `node:crypto` ECDSA layer, with its own
  census tracking for the runner's verify-import leg) and `src/ec_jwk.ts` (the EC JWK
  encode/decode/thumbprint layer); `src/v3.ts` mirrors the v2 façade module exactly.
- The vendored v3 corpus snapshot (`conformance/priv/conformance/v3/corpus`, 292 certified vectors, index
  SHA-256 pinned at load),
  byte-synced from the monorepo; `conformance/run_v3.ts` recomputes every verdict (292/292
  agree) and runs the census legs (discovery ⊆ declared;
  verify-import ⊇ expected-verify keys).
- Corpus-repair rotation (in the same release): the certified v3 corpus was repaired upstream because the
  signing-input case files had carried v2-shaped 32-byte Ed25519 public keys, so their
  valid-class cases were mislabeled verdict invalid; inputs were re-keyed to v3 EC shapes and
  expected re-derived. The vendored snapshot was re-synced byte-for-byte (`rsync -a --delete`),
  the certified index pin rotated to the re-certified digest
  (`a5c8075e7534345c3bb6611d0b40292904bcfa3af0702e07ae014fa66926433c`, base64url
  `pcgHXnU0NFw7tmEdC0ApKQS8-jrwcC4HrgFPpmkmQzw`), with 11 indexed keys
  (discovery stays a strict 8-of-11 subset). 292/292 agreement re-proven; the v1/v2
  corpora and pins are unchanged.
- Permissiveness mutation-gate battery for the ES256 closure classes (7 defect-injection
  entries, each red-proven at authoring): low-S acceptance, r/s integer range (an
  encoding-level ordering check; OpenSSL itself rejects zero/≥n, so verdict checks alone pass
  without these gates), EC JWK member set, coordinate width (via an on-curve x=256 falsifier
  whose short spelling passes every arithmetic gate), coordinate range + on-curve (via the
  x=p/√b pair, which satisfies the curve equation so only the `< p` gate rejects it), and the
  cross-major `v` gate (same-header v-swap falsifiers; v1/v2 bytes also reject at the `alg`
  gate). The census verify-import leg closes over the ES256 boundary.
- CI: a third conformance lane (`pnpm conformance:v3`) on every OS of the tri-platform matrix;
  `.gitattributes` extends the byte-exact eol exemption to `conformance/priv/conformance/v3/corpus/**`. The
  release lane now runs the same three-corpus verification gate before staging (it had been
  left at v1+v2 when the corpus landed) and enforces tag/manifest version match, as the signer's
  release lane does.
- **The verifier bench** is this package's public GitHub Pages site, with the real verify path
  running in the visitor's browser. A static bundle built from this repository's verifier
  source plus the published signer package (demo issuance only; no backend, deploy-only
  permissions): check an envelope, decode grants and proofs, and read the cryptographic facts,
  with keys minted in the browser that never leave it. The page's npm badge tracks the
  released version.
- README: the contract-major 3 updates include the majors table row (the `BAP3-ES256-SHA256` suite
  summary), the `v3` namespace walkthrough, the 292-vector corpus count, and the
  versioning statement now reading "majors 1, 2, and 3".

## [0.2.2] - 2026-09-17

This release aligns toolchain and documentation with the protocol repository's
2026-09-17 state (BAP 0.4.1, cross-platform builds and dependency currency), without library-code changes.

- BAP 0.4.1 (published 2026-09-17; no wire-format or public-API change): the vendored
  v1, v2, and local-loopback conformance snapshots were compared byte-for-byte against
  the monorepo's `priv/conformance` at `main`. The snapshots matched, so no corpus rotation was required.
- Tri-platform CI: the verify battery now runs on ubuntu-24.04,
  macos-latest and windows-latest. All three lanes passed.
  A `.gitattributes` eol policy keeps the byte-exact corpora conversion-free on any clone.
- Dependency-currency gate (latest-first):
  `tools/check-currency.mjs` classifies `pnpm outdated` data with the canonical
  `semver` range resolver. In-range resolvable drift fails and cannot be pinned;
  deliberate pins cover only out-of-range latests and carry inline reasons
  (typescript stays on 6.x pending the 7.x native-compiler review), and an
  unverifiable currency state fails closed. Dev dependencies refreshed to latest:
  tsx 4.23.13, @types/node 26.6.1, eslint 10.10.0, typescript-eslint 8.70.0,
  semver 7.8.5 (the gate's resolver).
- Node toolchain pinned in lockstep: `.tool-versions` (asdf, 22.23.1)
  and CI's `node-version` agree; `engines.node >= 22` stays the consumer-facing floor.
  The release lane pins its Node exactly (24.19.0, matching the signer's lane) and
  SHA-pins `pnpm/action-setup` like every other action.
- README: "Pairing with the signer" explains the three-role production flow (issuer signs,
  holder proves, resource verifies through this package), the key-custody and
  cross-validation properties, and related-package cross-links.

## [0.2.1] - 2026-09-14

- The first provenance-bound release of this package: identical library content to 0.2.0
  (which was published from a local checkout during the rename and carries no registry
  attestation), published through this repository's release workflow under npm trusted
  publishing. The workflow stages with a signed provenance statement and a human approves
  under 2FA.

## [0.2.0] - 2026-09-14

### Added

- Per-language mutation-gate entries for v2 assembly revalidation (the reference's
  `validate_assembled_compact`): a well-formed signing input whose payload violates the
  profile must not assemble. Checks cover the closed member set (grant/anchor/transition), the
  canonical-payload binding (the segment must equal the JCS encoding, anchor/transition), and
  the anchor genesis binding (sequence 0 carries the all-zero chain hash). Each leg is
  red-capable: mechanically removing the named check fails its test.

### Changed

- Rename `@bounded-authority/verifier` to `@bounded-authority-protocol/verifier`.
  before the second publication (the scope now matches the protocol repository naming). The
  `@bounded-authority/verifier` 0.1.0 release stays on the registry permanently and is
  deprecated with a pointer to this package.
- README rewritten as the package landing page (wire contract-majors section, tagged-algebra
  quickstart for `v2.checkEnvelope`, consumer-oriented conformance and versioning sections).
- `dist/` now ships only the compiled library (`src/`); conformance runners and tests are no
  longer emitted into the published tarball.

## [0.1.0] - 2026-09-14

- First npm publication. Wire contract-majors 1 (283 certified conformance vectors) and 2
  (268 vectors, `lte`/`gte` range selectors) in one package; zero runtime dependencies;
  published from this package's own repository (this first publish ran from a local checkout;
  every later release publishes from the release workflow via npm trusted publishing with
  provenance).

