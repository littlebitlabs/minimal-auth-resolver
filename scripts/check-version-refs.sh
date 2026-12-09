#!/bin/sh
# Release gate: nothing may still point at an older release than VERSION.
# Fails when
#   - the newest released heading in CHANGELOG.md is not VERSION, or
#   - a tracked file pins another version: `RESOLVER_VERSION=X.Y.Z`,
#     `minimal-auth-resolver:X.Y.Z`, `resolver X.Y.Z` (a --version line) or a
#     release tag `vX.Y.Z-YYYY-MM-DD`.
# CHANGELOG.md, PLAN.md, MEMORY.md and *_test.go (fixtures) are skipped.
# Usage: scripts/check-version-refs.sh [ref]
#   ref  a tag or commit to check (publish.sh passes the release tag);
#        default: the working tree. Run it after the bump commit, BEFORE tagging.
# What this cannot see is in CONTRIBUTING.md's release checklist.
set -eu
cd "$(dirname "$0")/.."

ref=${1:-}
if [ -n "$ref" ]; then
  version=$(git show "$ref:VERSION")
  changelog=$(git show "$ref:CHANGELOG.md")
else
  version=$(cat VERSION)
  changelog=$(cat CHANGELOG.md)
fi

fail=0

newest=$(printf '%s\n' "$changelog" | sed -n 's/^## \[\([0-9][^]]*\)\].*/\1/p' | head -n 1)
if [ "$newest" != "$version" ]; then
  echo "CHANGELOG.md: newest released heading is [$newest], VERSION is $version" >&2
  fail=1
fi

# Each match ends at the version (or at the date of a tag), so a match is
# current when it ends in VERSION, preceded by one of the delimiters.
pins='(RESOLVER_VERSION=|minimal-auth-resolver[:@]v?|resolver )[0-9]+\.[0-9]+\.[0-9]+|v[0-9]+\.[0-9]+\.[0-9]+-20[0-9]{2}-[0-9]{2}-[0-9]{2}'
dots=$(printf '%s' "$version" | sed 's/\./\\./g')
stale=$(git grep -nIoE "$pins" $ref -- . ':!CHANGELOG.md' ':!PLAN.md' ':!MEMORY.md' ':!*_test.go' \
  | grep -vE "[=:@ v]${dots}(-20[0-9]{2}-[0-9]{2}-[0-9]{2})?\$" || true)
if [ -n "$stale" ]; then
  echo "pinned to a version other than $version:" >&2
  echo "$stale" >&2
  fail=1
fi

[ "$fail" = 0 ] || { echo "check-version-refs: FAILED (VERSION $version)" >&2; exit 1; }
echo "check-version-refs: ok (everything points at $version)"
