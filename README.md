# Bounded Authority Protocol™ TypeScript verifier

[![CI](https://github.com/baselabs/bounded_authority_protocol_typescript/actions/workflows/ci.yml/badge.svg)](https://github.com/baselabs/bounded_authority_protocol_typescript/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@bounded-authority-protocol/verifier)](https://www.npmjs.com/package/@bounded-authority-protocol/verifier)
[![Docs](https://img.shields.io/badge/docs-TypeDoc-blue)](https://baselabs.github.io/bounded_authority_protocol_typescript/api/)
![REUSE status](https://api.reuse.software/badge/github.com/baselabs/bounded_authority_protocol_typescript)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/baselabs/bounded_authority_protocol_typescript/blob/main/LICENSE)

The Bounded Authority Protocol (BAP) TypeScript verifier helps developers check what an agent
can prove about one call. The receiving service checks a signed grant and a holder's signed
request against its own trusted keys, time, and request context. The same package verifies
consumption chains, archives, and attestations without accessing a network, clock, or private key.
It also supports signed files and tool calls, delegated and offline grants, passkey approvals, and
evidence inventories.

## Why use the verifier with the agents you already run

Keep your existing agents, tools, and transport. Add verification where your service receives
a signed grant and request proof.

| Concern | Existing controls | With the verifier |
|---|---|---|
| Scope of an agent call | Prompts guide the agent. Access scopes can gate endpoint access. | `checkEnvelope` checks the issuer's constraints on the exact operation, arguments, audience, and time. |
| Copied credentials | A bearer credential is usable by whoever has it. | A grant requires a proof signed by the holder's key for the exact call. The service prevents replay. |
| Audit evidence | An independent reviewer needs evidence from the service. | The reviewer verifies supplied chains, signed anchors, or archives offline with trusted inputs. |

A grant lets an agent add notes to one project. The agent sends a valid proof for a different
project. The receiving service passes the actual arguments to `checkEnvelope`. The project
selector fails and the verifier returns `{ ok: false }`.

If a service already has equivalent request binding and independent evidence, the package
mainly adds interoperability with BAP producers. Verified facts feed the service's decision.
The service owns trust, replay protection, revocation, and authorization.

## Install

```sh
npm install @bounded-authority-protocol/verifier
```

## Verify one grant

Save this module as `quickstart.ts` and run `node quickstart.ts` in an ESM project. It uses
throwaway keys to produce a grant and checks it from the receiver's side.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import {
  assembleCompact,
  grantSigningInput,
  jwkFromPublicKey,
  thumbprint,
  verifyGrant,
} from "@bounded-authority-protocol/verifier";

// A raw Ed25519 public key is 32 bytes.
const rawPublicKey = (key: KeyObject): Uint8Array =>
  Buffer.from(key.export({ format: "jwk" }).x!, "base64url");

const issuer = generateKeyPairSync("ed25519");
const holder = generateKeyPairSync("ed25519");

// 1. The issuer builds the grant's signing input, signs it, and assembles the compact JWS.
const input = grantSigningInput({
  keyId: "issuer-2026-10",
  issuer: "https://issuer.example",
  grantId: "grant-0001",
  audiences: ["https://api.example"],
  issuedAt: 1_760_000_000,
  notBefore: 1_760_000_000,
  expiresAt: 1_760_003_600,
  // The grant is bound to the holder's key by its RFC 7638 thumbprint.
  holderThumbprint: thumbprint(jwkFromPublicKey(rawPublicKey(holder.publicKey))),
  operations: [{ name: "documents.read", selectors: ["all"] }],
});
assert.ok(input.ok);
const message = Buffer.concat([input.value.protectedSegment, Buffer.from("."), input.value.payloadSegment]);
const grant = assembleCompact(input.value, sign(null, message, issuer.privateKey));
assert.ok(grant.ok);

// 2. The resource server verifies it against the issuer key it trusts and its own context.
const result = verifyGrant(
  grant.value,
  { keyId: "issuer-2026-10", publicKey: rawPublicKey(issuer.publicKey) },
  {
    issuer: "https://issuer.example",
    audience: "https://api.example",
    evaluationTime: 1_760_000_100, // you supply the time: the package reads no clock
    clockSkew: 60,
  },
);
assert.ok(result.ok);
assert.equal(result.value.grantId, "grant-0001");
assert.equal(result.value.authorization, "not_evaluated");

// The same grant two hours later: expired, so the closed rejection.
const late = verifyGrant(
  grant.value,
  { keyId: "issuer-2026-10", publicKey: rawPublicKey(issuer.publicKey) },
  { issuer: "https://issuer.example", audience: "https://api.example", evaluationTime: 1_760_007_200, clockSkew: 60 },
);
assert.deepEqual(late, { ok: false });
```

## Documentation

- Tutorials. [Verify your first request](docs/tutorials/getting-started.md) or
  [run an interactive notebook](docs/tutorials/notebooks.md).
- Topics. [Wire contract-majors](docs/topics/contract-majors.md),
  [integration security](docs/topics/integration-security.md), and [glossary](docs/topics/glossary.md).
- How-to. [Protect an HTTP endpoint](docs/how-to/http-server.md),
  [rotate keys](docs/how-to/rotate-keys.md), or [upgrade](docs/how-to/upgrading.md).
- Reference. [TypeScript API](https://baselabs.github.io/bounded_authority_protocol_typescript/api/)
  and [usage rules](usage-rules.md).

See [Compatibility](docs/topics/compatibility.md) for protocol coverage, supported runtimes and dependency requirements.

## License

Apache-2.0, maintained by BaseLabs Holdings LLC. See [LICENSE](LICENSE), [NOTICE](NOTICE),
and [IPR.md](IPR.md) for contributions and use of the name.
