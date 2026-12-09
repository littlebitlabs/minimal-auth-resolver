#!/bin/sh
# Publish the resolver image of a tagged release to the registry:
#   <registry>/minimal-auth-resolver:X.Y.Z and :latest (linux/amd64 + linux/arm64).
# Usage: scripts/publish.sh [--dry-run] [TAG]
#   TAG        release tag vX.Y.Z-YYYY-MM-DD (default: the tag at HEAD).
#              The image is built from that tag's files, whatever is checked out.
#   --dry-run  build for this machine only, push nothing.
# Credentials, never in the repo: log in once with `docker login`, or export
# REGISTRY_USER and REGISTRY_TOKEN (a token with write:package) for this run.
# REGISTRY_HOST / REGISTRY override the defaults below.
set -eu
cd "$(dirname "$0")/.."

dry=; [ "${1:-}" = "--dry-run" ] && { dry=1; shift; }
tag=${1:-$(git describe --exact-match --match 'v*-*' HEAD 2>/dev/null || true)}
[ -n "$tag" ] || { echo "publish: HEAD is not tagged; pass the release tag" >&2; exit 1; }
version=$(git show "$tag:VERSION")
case "$tag" in "v$version-"*) ;; *) echo "publish: $tag does not match VERSION $version" >&2; exit 1 ;; esac
# Mandatory gate: nothing in the tagged tree may still point at an older release.
scripts/check-version-refs.sh "$tag"

host=${REGISTRY_HOST:-artifacts.littlebitlabs.com}
image=${REGISTRY:-$host/littlebitlabs}/minimal-auth-resolver

if [ -n "$dry" ]; then
  git archive "$tag" | docker build -t "$image:$version" -
  docker run --rm "$image:$version" --version | grep -F "$version"
  echo "publish: dry run ok ($image:$version built from $tag, nothing pushed)"
  exit 0
fi

if [ -n "${REGISTRY_TOKEN:-}" ]; then
  printf %s "$REGISTRY_TOKEN" | docker login "$host" -u "${REGISTRY_USER:?set REGISTRY_USER}" --password-stdin
fi
git archive "$tag" | docker buildx build --platform linux/amd64,linux/arm64 \
  -t "$image:$version" -t "$image:latest" --push -
echo "publish: pushed $image:$version and :latest (from $tag)"
