#!/usr/bin/env bash
set -euo pipefail

source_checks=(
  test/corpus-artifact.test.mjs
  test/corpus-workflows.test.mjs
  test/docs-currency.test.ts
  test/docs-hygiene.test.ts
  test/docs-workflows.test.ts
  test/engines.test.ts
  test/notebook-workflows.test.ts
  test/shell-workflows.test.ts
  test/toolchain-workflows.test.ts
)
if [[ $# == 1 && $1 == gate ]]; then
  pnpm test:files "${source_checks[@]}"
  exit
fi

if (( $# != 2 )) || [[ ! $2 =~ ^[1-9][0-9]*/[1-9][0-9]*$ ]]; then
  printf 'usage: pnpm test:shard <node|portable> INDEX/TOTAL\n' >&2
  exit 2
fi
case "$1" in
  node) runner=test:files ;;
  portable) runner=test:files:portable ;;
  *) printf 'unknown test backend: %s\n' "$1" >&2; exit 2 ;;
esac

declare -A gate_paths=()
for path in "${source_checks[@]}"; do gate_paths[$path]=1; done
files=()
for path in test/*.test.ts test/*.test.mjs test/permissiveness.ts; do
  if [[ ! ${gate_paths[$path]:-} ]]; then files+=("$path"); fi
done
pnpm "$runner" "--test-shard=$2" "${files[@]}"
