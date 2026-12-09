#!/bin/sh
# Writes the two secrets the compose needs: a random Postgres password and
# the resolver's database URL built from it. Never overwrites existing ones.
# Usage: ./setup.sh [dir]     (default: ./secrets next to this script)
set -eu

dir=${1:-$(dirname "$0")/secrets}
if [ -e "$dir/pg_password" ] || [ -e "$dir/database_url" ]; then
  echo "setup: $dir already has secrets; delete them first to regenerate" >&2
  exit 1
fi

pw=$(openssl rand -hex 24)
# The directory is owner-only; the files stay readable because the resolver
# image runs as a non-root user that must read its bind-mounted secret.
mkdir -p -m 700 "$dir"
printf '%s\n' "$pw" > "$dir/pg_password"
printf 'postgres://postgres:%s@postgres:5432/postgres?sslmode=disable\n' "$pw" > "$dir/database_url"
echo "setup: wrote $dir/pg_password and $dir/database_url"
