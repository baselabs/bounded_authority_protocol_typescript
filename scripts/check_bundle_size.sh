#!/usr/bin/env bash
set -euo pipefail

if (( $# != 1 )); then
  printf 'usage: pnpm size:check MEASUREMENTS.json\n' >&2
  exit 2
fi
BAP_BUNDLE_SIZES="$1" pnpm test:files test/bundle-size.ts
