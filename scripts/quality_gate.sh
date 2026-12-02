#!/usr/bin/env bash
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
export NODE_OPTIONS="--test-reporter=tap"
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT

run() {
  printf '\n$' >&2
  printf ' %q' "$@" >&2
  printf '\n' >&2
  "$@"
}

run scripts/toolchain.sh --self-test
pins=$(scripts/toolchain.sh)
declare -A tool=()
while IFS='=' read -r name version; do
  tool[$name]=$version
done <<< "$pins"
run scripts/toolchain.sh --installed "nodejs=${tool[nodejs]}" "deno=${tool[deno]}" \
  "python=${tool[python]}" "uv=${tool[uv]}"
manager=$(node -p 'require("./package.json").packageManager')
[[ "$manager" =~ ^pnpm@[0-9]+\.[0-9]+\.[0-9]+$ ]]
test "pnpm@$(pnpm --version)" = "$manager"

# Deno's check mode misreports notebooks on a cold cache. Compare formatted copies
# with the working files so an unstaged edit is checked without rewriting it.
for notebook in docs/notebooks/*.ipynb; do
  cp -- "$notebook" "$scratch/"
done
run deno fmt "$scratch"/*.ipynb
for notebook in docs/notebooks/*.ipynb; do
  run cmp "$notebook" "$scratch/${notebook##*/}"
done

run uv lock --check
run pnpm install --frozen-lockfile
run pnpm check:package
run pnpm lint
run pnpm license-check
run pnpm check:corpus --main
run pnpm test:gate

# Verify the same actionlint version used by the protocol qualification.
actionlint_archive="$scratch/actionlint.tar.gz"
run curl -fsSLo "$actionlint_archive" \
  https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz
printf '%s  %s\n' '8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8' "$actionlint_archive" |
  sha256sum -c -
run tar -xzf "$actionlint_archive" -C "$scratch" actionlint
run "$scratch/actionlint"

run scripts/install_gitleaks.sh "$scratch"
export PATH="$scratch:$PATH"
run scripts/install_gitleaks.sh --check
run pnpm secrets
run python3 -u scripts/test_private_identifier_guard.py

run pnpm typecheck
run pnpm typecheck:browser
run pnpm typecheck:web
