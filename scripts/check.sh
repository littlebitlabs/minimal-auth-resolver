#!/bin/sh
# The checks every change must pass. Run before every commit and merge.
# Usage: scripts/check.sh           (add "docker" to also build the image)
# The Postgres store tests are skipped unless RESOLVER_TEST_DATABASE_URL points
# at a throwaway database (see internal/pgstore/pgstore_test.go).
set -eu
cd "$(dirname "$0")/.."

files=$(gofmt -l .)
if [ -n "$files" ]; then
  echo "not gofmt-clean:" >&2
  echo "$files" >&2
  exit 1
fi
go build ./...
go vet ./...
go test -race -count=1 ./...

if [ "${1:-}" = "docker" ]; then
  docker build -t minimal-auth-resolver:check .
  # the image must stamp the VERSION file into the binary
  docker run --rm minimal-auth-resolver:check --version | grep -F "$(cat VERSION)"
fi
echo "check: ok"
