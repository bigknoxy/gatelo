#!/usr/bin/env bash
# Publish the gatelo release pinned in deploy/gatelo-release.lock to an Azure
# Artifacts universal package feed, so Azure Pipelines can install it.
#
# Usage: scripts/publish-ado-feed.sh --organization URL --project NAME [--feed NAME] [--dry-run]
#
#   --organization  the Azure DevOps organisation URL (https://dev.azure.com/<org>)
#   --project       the project that owns the feed (the feed is project-scoped)
#   --feed          the feed name (default: gatelo)
#   --dry-run       download and verify only; publish nothing
#
# The release assets are downloaded from GitHub and checked against the lock's
# sha256sums before anything is published: the feed only ever holds the bytes
# the lock pins. Needs gh (signed in with read access to the repository) and az
# with the azure-devops extension (signed in with Contribute on the feed).
# GATELO_REPO overrides the GitHub repository (default bigknoxy/gatelo); GATELO_LOCK
# overrides the lock path (tests only).
set -euo pipefail
cd "$(dirname "$0")/.."

usage() { echo "usage: $0 --organization URL --project NAME [--feed NAME] [--dry-run]" >&2; exit 2; }
org='' project='' feed=gatelo dry=false
while [ $# -gt 0 ]; do
  case "$1" in
    --organization) [ $# -ge 2 ] || usage; org=$2; shift 2 ;;
    --project) [ $# -ge 2 ] || usage; project=$2; shift 2 ;;
    --feed) [ $# -ge 2 ] || usage; feed=$2; shift 2 ;;
    --dry-run) dry=true; shift ;;
    *) usage ;;
  esac
done
[ -n "$org" ] && [ -n "$project" ] && [ -n "$feed" ] || usage
[[ "$org" == https://* ]] || { echo "--organization must be an https URL" >&2; exit 2; }

lock=${GATELO_LOCK:-deploy/gatelo-release.lock}
version="$(sed -n 's/^version=//p' "$lock")"
sums="$(sed -n 's/^sha256sums=//p' "$lock")"
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "bad version '$version' in $lock" >&2; exit 2; }
[[ "$sums" =~ ^[0-9a-f]{64}$ ]] || { echo "bad sha256sums '$sums' in $lock" >&2; exit 2; }

dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
gh release download "$version" -R "${GATELO_REPO:-bigknoxy/gatelo}" -D "$dir"

got="$(shasum -a 256 "$dir/SHA256SUMS" | cut -d' ' -f1)"
if [ "$got" != "$sums" ]; then
  echo "SHA256SUMS of $version is $got, but $lock pins $sums: not publishing" >&2
  exit 1
fi
if ! (cd "$dir" && shasum -a 256 -c --quiet SHA256SUMS); then
  echo "an asset of $version does not match its SHA256SUMS: not publishing" >&2
  exit 1
fi
for f in "$dir"/*; do
  name="$(basename "$f")"
  # The cosign bundle signs SHA256SUMS itself, so it cannot be listed in it.
  case "$name" in SHA256SUMS | SHA256SUMS.sigstore.json) continue ;; esac
  if ! awk -v n="$name" '$2 == n || $2 == "*" n { found = 1 } END { exit !found }' "$dir/SHA256SUMS"; then
    echo "$name is not listed in SHA256SUMS of $version: not publishing" >&2
    exit 1
  fi
done
echo "verified $version against $lock"

if [ "$dry" = true ]; then
  echo "dry run: would publish $version to feed '$feed'"
  exit 0
fi
az artifacts universal publish --organization "$org" --project "$project" --scope project \
  --feed "$feed" --name gatelo --version "${version#v}" --path "$dir" \
  --description "gatelo $version"
echo "published gatelo ${version#v} to feed '$feed'"
