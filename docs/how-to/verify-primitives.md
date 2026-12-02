---
title: "Check canonical bytes and limits"
group: How-to
---

# Check canonical bytes and limits

Use these examples when debugging request digests or input limits in a verifier integration.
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
