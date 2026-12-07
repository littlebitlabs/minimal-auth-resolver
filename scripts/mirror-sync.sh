#!/bin/sh
# Syncs the public copy: littlebitlabs/minimal-auth-resolver gets the current
# main, scrubbed. The recipe (and why) is fixed:
#   - MEMORY.md, PLAN.md and .claude/ never leave this repo;
#   - the module path is rewritten to github.com/littlebitlabs/… so `go get`
#     works from the public home and the private account name never appears;
#   - the tree must build, vet and test green after the rewrite;
#   - one squashed commit per sync, authored "Littlebit Labs", never a
#     personal name and never a Claude co-author.
# Usage: scripts/mirror-sync.sh [ref]   (default origin/main; fetches first)
# Pushing to the mirror needs write access to littlebitlabs; nothing here
# flips the mirror's visibility.
set -eu
cd "$(dirname "$0")/.."

ref=${1:-origin/main}
private_module=github.com/littlebitlabs/minimal-auth-resolver
public_module=github.com/littlebitlabs/minimal-auth-resolver
mirror_url=https://github.com/littlebitlabs/minimal-auth-resolver.git

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

git fetch origin main --quiet
mkdir "$tmp/tree"
git archive "$ref" | tar -x -C "$tmp/tree"

cd "$tmp/tree"
rm -f MEMORY.md PLAN.md
rm -rf .claude

# Rewrite the module path everywhere it appears.
grep -rl "$private_module" . | while read -r f; do
  sed -i.mirrorbak "s#$private_module#$public_module#g" "$f"
  rm -f "$f.mirrorbak"
done
# Fail closed: no private trace may survive, and the private logs must be gone.
# (bracketed letters keep this line from matching itself)
if grep -rnIE '/Users/g[d]|/Volumes/Stell[a]r|gowth[a]|\bG[D]\b' . >&2; then
  echo "mirror-sync: private trace still present (see above)" >&2
  exit 1
fi
for f in MEMORY.md PLAN.md .claude; do
  [ ! -e "$f" ] || { echo "mirror-sync: $f is still in the export" >&2; exit 1; }
done

# The scrubbed tree must still be a working module.
go build ./...
go vet ./...
go test -count=1 ./...

# Append one sync commit to the mirror's history.
git clone --quiet --depth 1 "$mirror_url" "$tmp/mirror"
find "$tmp/mirror" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
cp -R . "$tmp/mirror/"
cd "$tmp/mirror"
git add -A
if git diff --cached --quiet; then
  echo "mirror-sync: mirror already matches $ref — nothing to push"
  exit 0
fi
GIT_AUTHOR_NAME="Littlebit Labs" GIT_AUTHOR_EMAIL="noreply@littlebitlabs.com" \
GIT_COMMITTER_NAME="Littlebit Labs" GIT_COMMITTER_EMAIL="noreply@littlebitlabs.com" \
git commit --quiet -m "chore(mirror): minimal-auth-resolver $(cat VERSION)"
git push --quiet origin HEAD
echo "mirror-sync: pushed $(cat VERSION) to $mirror_url"
