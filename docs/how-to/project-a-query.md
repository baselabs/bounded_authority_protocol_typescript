---
title: Project a schema-resolved query
group: How-to
---

# Project a schema-resolved query

Use `queryProjection.project` when the host needs to bind the resolved fields, arguments, filter,
sort and page of a client query. Supply the query after engine coercion and schema defaults and
before policy restrictions. Each numeric descriptor declares its intended tag. A JavaScript
number inside `['float', value]` is a binary64 float, including an integral value.

```ts
import assert from "node:assert/strict";
import { detachedArtifact, queryProjection, v2 } from "@bounded-authority-protocol/verifier";

const projected = queryProjection.project({
  resource: "records", field: "list", arguments: [["minimum", ["float", 3]]],
  filter: ["true"], selections: [["name"], ["createdAt"]],
  sort: [[["createdAt"], "desc"]], page: { limit: 10 },
});
assert.ok(projected.ok);
const artifact = queryProjection.artifact(projected.value);
assert.ok(artifact.ok);
const decoded = queryProjection.decode(artifact.value);
assert.ok(decoded.ok);
assert.deepEqual(v2.requestDigest("records.list", decoded.value), v2.requestDigest("records.list", projected.value));
assert.ok(detachedArtifact.artifactDigest(artifact.value).ok);
```

Use artifact format `io.bounded-authority/query-projection` in the detached proof. When receiving a
query artifact, decode its exact bytes for `castArguments` and verify the detached grant and proof.
Project the query the engine is about to execute and require exact artifact byte equality before
applying the host's policy restrictions. A change that widens the query requires new verification.

Use the [query re-projection contract](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/topics/implementers/query-reprojection.md)
for the complete algebra, bounds, and supported engine inputs.
