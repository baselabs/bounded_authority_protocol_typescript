---
title: "Cheatsheet"
group: Topics
---

# Cheatsheet

Use this page to choose a verifier entry point for a request, artifact, or diagnostic task.

| Task | Entry point | Remember |
|---|---|---|
| Verify a request | `checkEnvelope` | trusted inputs and actual request; reserve replay before execution |
| Check a holder before casting arguments | `verifyHolder`, `checkRequest`, `classifyRequest` | bind the final invocation with the admission |
| Local development | `checkLocalLoopbackHttpEnvelope` | literal loopback HTTP, major 1, required server nonce |
| Verify a grant | `verifyGrant` | no per-call proof or policy decision |
| Display an artifact | `decodeGrant`, `decodeProof`, `untrustedKeyLocator` | parsing is not trust |
| Select wire major | root / `v2` / `v3` | major 3 uses 65-byte P-256 keys and low-S signatures |
| Parse arguments | `jsonDecode(strUtf8(text))` | duplicates refuse; integer and float tags differ |
| Tighten limits | `boundsNew` | positive ceilings; fixed widths remain fixed |
| Verify archive | `verifyAnchoredExport` | explicit keys, bounds, boundaries, digest and object version |
| Verify a key role | `roleAttestation.verifyAttestation` / `roleAttestationEs256.verifyAttestation` | choose Ed25519 or P-256 explicitly |
| Verify content | `contentAssertion.verifyAssertion` | exact bytes, schema and attestor policy are host-owned |
| Verify lineage | `contentAssertion.verifySuccessor` | provide both signed compacts and their expected contexts |
| Verify an approval | `actionApproval.verifyEddsa` / `actionApproval.verifyEs256` | take the request revision and eligible roles from your own operation |
| Verify holder custody | `holderCustodyAttestation.verifyAttestation` | host decides which attestors and custody classes to accept |
| Verify file bytes or typed query artifacts | `detachedArtifact.checkEnvelope` | supply the exact digest, format and invocation arguments |
| Prepare an MCP call or resolved query | `toolCallArtifact.prepare`, `queryProjection.project` | verify the resulting digest against the holder proof |
| Verify a signed HTTP response | `signedResponse.verifyResponse` | pin the expected request, responder, status and body |
| Verify a selected permission option | `permissionAnswer.checkEnvelope` | pin the pending session, request and option set |
| Verify a passkey answer | `approvalDocument.verifyAnswer` | use the host's credential and ceremony context |
| Verify a passkey answer that covers host terms | `approvalDocumentV2.verifyAnswer` | pass the digest of the terms your service stores |
| Verify an effect statement | `effectStatement.verify` | bind its operation to the assertion digest in the approval document |
| Verify sandbox and session bindings | `sessionBounds.checkSessionProof`, `sessionBounds.checkEnforcementAcknowledgment` | enforce containment, replay and sandbox policy at the host |
| Verify offline or delegated use | `offlineGrant.checkEnvelope`, `delegation.checkEnvelope` | reserve every signed counter scope under its audience |
| Check budget capacity | `budgetAssertion.headroom`, `budgetWindow.allotmentHeadroom` | verify the corresponding signed bytes and reserve spend at the host |
| Read an evidence archive | `evidenceArchive.verifyGeneration`, `readRecords`, `verifySegment` | pin the expected signer and retain the verified generation checkpoint |
| Verify offline chain rows | `checkOfflineChain`, `verifyOfflineAnchoredExport` | count authenticated markers in explicit major-1 offline routes |
| Handle refusal | `if (!result.ok)` | no reason or partial value; refuse admission |
| Log safely | explicit approved fields | no credentials or facts spreading |

Times are integer Unix seconds, except that the signer chooses seconds or microseconds for anchor
and transition times and the archive key windows that cover them. Digests are 32 bytes. Ed25519 keys
are 32 bytes. Both grant suites use 64-byte signatures. Passkeys use strict DER ES256 or RS256. Skew is 0 to 60 seconds; proof age is 1 to 300
seconds. The
[reference](https://baselabs.github.io/bounded_authority_protocol_typescript/api/) lists every limit and the generated reference documents every field.
