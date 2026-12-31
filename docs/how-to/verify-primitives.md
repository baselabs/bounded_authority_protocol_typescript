---
title: "Check canonical bytes and limits"
group: How-to
---

# Check canonical bytes and limits

Use these examples to check request digests, input limits, selector matching and key enrollment.
The [generated API](https://baselabs.github.io/bounded_authority_protocol_typescript/api/)
documents the primitives and the `MAXIMA` constants.

## Match a request digest

Use `jsonDecode` to retain JSON numeric tags and `typedProject` to build the value that the
digest covers. A digest covers the operation name and the typed arguments in canonical order.

```ts
import assert from "node:assert/strict";
import {
  REQUEST_PREFIX, jcsEncode, jsonDecode, requestDigest, semanticIdentity, sha256, strUtf8, typedProject, utf8Str,
} from "@bounded-authority-protocol/verifier";

const args = jsonDecode(strUtf8('{"zone":"b2","count":3}'));

// JCS sorts members and drops whitespace.
assert.equal(utf8Str(jcsEncode(args)), '{"count":3,"zone":"b2"}');
// The typed projection keeps the JSON type of every value.
assert.equal(utf8Str(jcsEncode(typedProject(args))), '["object",{"count":["integer",3],"zone":["string","b2"]}]');

// requestDigest is SHA-256 over the prefix and the JCS of [operation, typed(arguments)].
const digest = requestDigest("inventory.count", args);
assert.ok(digest.ok);
const manual = sha256(REQUEST_PREFIX, jcsEncode({ t: "array", v: [{ t: "string", v: strUtf8("inventory.count") }, typedProject(args)] }));
assert.deepEqual(digest.value, manual);

// Member order does not change identity; the int/float tag does.
const reordered = jsonDecode(strUtf8('{"count":3,"zone":"b2"}'));
assert.deepEqual(semanticIdentity(reordered), semanticIdentity(args));
assert.notDeepEqual(semanticIdentity(jsonDecode(strUtf8("3"))), semanticIdentity(jsonDecode(strUtf8("3.0"))));
```

## Encode bytes for transport

Use canonical base64url for binary values and SHA-256 for digests.

```ts
import assert from "node:assert/strict";
import { base64urlDecode, base64urlEncode, sha256, strUtf8, utf8Str } from "@bounded-authority-protocol/verifier";

assert.equal(Buffer.from(sha256(strUtf8("ab"), strUtf8("c"))).toString("hex"),
  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"); // SHA-256("abc")
assert.equal(utf8Str(base64urlEncode(new Uint8Array([0xfb, 0xff]))), "-_8");
assert.deepEqual([...base64urlDecode(strUtf8("-_8"))], [0xfb, 0xff]);
assert.throws(() => base64urlDecode(strUtf8("-_9")), { name: "InvalidError" }); // non-zero trailing bits
```

## Tighten a limit

Use `boundsNew` to lower a positive ceiling. Keep the suite's key, signature, and digest widths
at their specified values. The verifier checks the supplied bounds at each public boundary.

```ts
import assert from "node:assert/strict";
import { MAXIMA, boundsNew, jsonDecode, strUtf8 } from "@bounded-authority-protocol/verifier";

assert.equal(MAXIMA.compact_bytes, 65_536);
const strict = boundsNew({ depth: 4, string_bytes: 64 });
assert.equal(jsonDecode(strUtf8('{"a":{"b":1}}'), strict).t, "object");
assert.throws(() => jsonDecode(strUtf8(`{"a":"${"x".repeat(65)}"}`), strict), { name: "InvalidError" });
assert.throws(() => boundsNew({ compact_bytes: 70_000 }), { name: "InvalidError" }); // widening
assert.throws(() => boundsNew({ signature_bytes: 32 }), { name: "InvalidError" }); // fixed width
assert.throws(() => boundsNew({ compact_byte: 10 }), { name: "InvalidError" }); // unknown name
```

## Check a full selector list

Use the selector parser and `matchAll` from the request's contract major. The list is a
conjunction. Evaluate it against the same typed arguments passed to the request verifier.

```ts
import assert from "node:assert/strict";
import { jsonDecode, strUtf8, v2 } from "@bounded-authority-protocol/verifier";

const selectors = [
  v2.parseSelector(jsonDecode(strUtf8('{"kind":"equals","path":["scope"],"value":"reports"}'))),
  v2.parseSelector(jsonDecode(strUtf8('{"kind":"lte","path":["limit"],"value":10}'))),
];
assert.ok(v2.matchAll(selectors, jsonDecode(strUtf8('{"scope":"reports","limit":5}'))).ok);
assert.deepEqual(v2.matchAll(selectors, jsonDecode(strUtf8('{"scope":"reports","limit":5.0}'))), { ok: false });
```

## Prepare a provider signature for major 3

If the caller's signer returns DER ECDSA, convert it with `v3.derToRaw`, then call
`v3.normalizeLowS` before assembling the compact. Use `v3.canonicalSignature` to check the raw
major-3 representation and `v3.acceptablePublicKey` to check an uncompressed P-256 point.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { es256VerifyStrict, strUtf8, v3 } from "@bounded-authority-protocol/verifier";

const keys = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const jwk = keys.publicKey.export({ format: "jwk" });
const point = Buffer.concat([Uint8Array.of(4), Buffer.from(jwk.x!, "base64url"), Buffer.from(jwk.y!, "base64url")]);
assert.equal(v3.acceptablePublicKey(point), true);
const message = strUtf8("example signing input");
const raw = v3.derToRaw(sign("sha256", message, keys.privateKey));
assert.ok(raw.ok);
const normalized = v3.normalizeLowS(raw.value);
assert.ok(normalized.ok);
assert.equal(v3.canonicalSignature(normalized.value), true);
assert.equal(es256VerifyStrict(message, normalized.value, point), true);
```

## Refuse a published fixture key at enrollment

Compare the RFC 7638 base64url thumbprint to `deniedPublicKeyFingerprint`. A match identifies a
public conformance fixture. `deniedPublicKeyFingerprints` returns the complete sorted list for
preloading into a host's enrollment policy. The host independently establishes trust for every
key it enrolls.

```ts
import assert from "node:assert/strict";
import { deniedPublicKeyFingerprint, deniedPublicKeyFingerprints } from "@bounded-authority-protocol/verifier";

const fixture = deniedPublicKeyFingerprints()[0];
assert.equal(deniedPublicKeyFingerprint(fixture), true);
assert.equal(deniedPublicKeyFingerprint("unknown"), false);
```
