#!/usr/bin/env bash
set -euo pipefail

if (( $# > 1 )); then
  printf 'usage: pnpm quality [BASE_REF]\n' >&2
  exit 2
fi

cd "$(git rev-parse --show-toplevel)"
export NODE_OPTIONS="--test-reporter=tap"
python3 scripts/covering_parity.py gate

base=$(git merge-base HEAD "${1:-origin/main}")
changes=$(mktemp)
trap 'rm -f -- "$changes"' EXIT
git diff --name-only --no-renames -z "$base" -- > "$changes"
git ls-files --others --exclude-standard -z >> "$changes"

declare -A proof=()
declare -A focused=()
while IFS= read -r -d '' path; do
  case "$path" in
    .gitleaks.toml|scripts/install_gitleaks.sh|scripts/secret_scan.sh|scripts/*identifier_guard.py)
      ;;
    test/*.test.ts|test/*.test.mjs|test/permissiveness.ts)
      if [[ -f "$path" ]]; then
        focused[$path]=1
      else
        proof[tests]=1
      fi
      if [[ "$path" == test/docs-durable-replay.test.ts ]]; then
        proof[replay]=1
      fi
      ;;
    test/*.network.ts)
      proof[network]=1
      ;;
    test/*.pages.ts|tools/build-site.mjs|tools/build-release-api.mjs|tools/check-site-badge.mjs|web/*)
      proof[site]=1
      proof[browser]=1
      ;;
    test/bundle-size.ts|tools/bundle-size.mjs|tools/bundle-size-budget.json)
      proof[size]=1
      ;;
    test/tarball.ts|test/reader.ts|tools/pack.mjs)
      proof[package]=1
      proof[notebooks]=1
      ;;
    test/runtimes.ts)
      proof[runtimes]=1
      ;;
    test/browser.ts|browser/*)
      proof[browser]=1
      ;;
    docs/notebooks/*|scripts/check_notebooks.py|pyproject.toml|uv.lock)
      proof[docs]=1
      proof[notebooks]=1
      proof[package]=1
      ;;
    *.md|docs/*|typedoc.json|tools/build-docs.mjs|tools/docs-plugin.mjs)
      proof[docs]=1
      proof[package]=1
      proof[replay]=1
      proof[browser]=1
      proof[runtimes]=1
      proof[network]=1
      ;;
    *)
      # Runtime and shared tooling edits can affect every proof.
      for stage in tests profiles network docs site size package notebooks replay runtimes browser; do
        proof[$stage]=1
      done
      ;;
  esac
done < "$changes"

if [[ ${proof[profiles]:-} ]]; then
  pnpm check:corpus:artifact
  pnpm conformance:all
  pnpm conformance:portable
fi
if [[ ${proof[network]:-} ]]; then pnpm test:network; fi
if [[ ${proof[tests]:-} ]]; then
  pnpm build
  pnpm test:shard node 1/1
  pnpm test:shard portable 1/1
elif (( ${#focused[@]} )); then
  pnpm build
  # Select in repository order independently of the order in the Git diff.
  for path in test/*.test.ts test/*.test.mjs test/permissiveness.ts; do
    if [[ ${focused[$path]:-} ]]; then
      pnpm test:files "$path"
      pnpm test:files:portable "$path"
    fi
  done
fi
if [[ ${proof[docs]:-} ]]; then
  pnpm docs:api
  pnpm docs:check
  proof[site]=1
fi
if [[ ${proof[site]:-} ]]; then pnpm site --source=commit; fi
if [[ ${proof[size]:-} ]]; then pnpm size; fi
if [[ ${proof[package]:-} ]]; then pnpm test:tarball; fi
if [[ ${proof[notebooks]:-} ]]; then
  uv sync --frozen
  pnpm notebooks:local
fi
if [[ ${proof[replay]:-} && ! ${proof[tests]:-} && ! ${focused[test/docs-durable-replay.test.ts]:-} ]]; then
  pnpm test:docs-replay
fi
if [[ ${proof[runtimes]:-} ]]; then pnpm test:runtimes; fi
if [[ ${proof[browser]:-} ]]; then
  pnpm test:browser
  pnpm guard:browser
fi
