---
title: "Glossary"
group: Topics
---

# Glossary

This glossary defines the wire and verification terms used by the guides and API reference.

| Term | Meaning |
|---|---|
| Grant | issuer-signed constraints naming a holder key, audience, operations and validity window |
| Proof | holder signature binding one grant to a method, target, invocation and argument digest |
| Envelope | the grant and its per-call proof supplied as raw bytes |
| Trusted issuer | a public key and identity enrolled independently by the host |
| Facts | redacted value-bearing verification results; never execution credentials |
| Invocation | a logical call identified by a lowercase RFC 4122 UUID and reserved with issuer and grant |
| Nonce | server-selected challenge value; lifecycle and freshness are host-owned |
| Contract major | explicitly selected complete wire profile, independent of npm SemVer |
| Tagged JSON | JSON values retaining integer/float tags and UTF-8 string bytes |
| Consumption chain | contiguous domain-separated row hashes with explicit expected boundaries |
| Anchor | signed chain boundary under a historical public key |
| Key transition | authenticated archive-key handover with overlapping validity windows |
| Anchored export | framed archive verified against pinned digest, object version and boundaries |
| Attestation | separate profile binding a subject key to a role under a trusted attestor |
| Content assertion | signed exact-content/profile digest and lineage claims |
| Successor | one consecutive lineage step between independently verified assertion facts |
| Replay store | host-owned durable, atomic reservation of issuer/grant/invocation through grant validity |
| Holder admission | authenticated grant and holder binding carried until the host checks the typed request |
| Detached artifact | exact file, tool-call, or query bytes bound by a holder proof digest and format |
| Delegation link | holder-signed child grant that narrows one exact parent grant |
| Withdrawal list | fresh issuer-authenticated list of withdrawn grant digests |
| Offline path | ordered signed counter scopes from the root grant through the offline leaf |
| Budget assertion | issuer-signed ceiling and spent total for one grant and audience |
| Budget window | signed allotment for one durable draw state, lineage and time window |
| Approval document | exact proposed grant payload and associated effect declarations bound to a passkey challenge |
| Evidence generation | content assertion and inventory committing to exact record pages and parts |
| Checkpoint | last accepted generation facts retained by the recipient for continuity |
