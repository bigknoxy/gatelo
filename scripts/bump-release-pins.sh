#!/usr/bin/env bash
# Point every release pin at a new gatelo release.
#
# Usage: scripts/bump-release-pins.sh VERSION SHA256SUMS [DATE]
#
#   VERSION     the release tag, for example v1.2.3
#   SHA256SUMS  the SHA-256 of that release's SHA256SUMS file (64 hex digits)
#   DATE        footer date for docs/architecture.html (YYYY-MM-DD, default: today in UTC)
#
# Rewrites deploy/gatelo-release.lock, the pins in docs/ci-rollout.md that
# scripts/check-release-pins.sh asserts ("version: X.Y.Z", "sha256sums: <hex>",
# "refs/tags/vX.Y.Z") and the docs/architecture.html footer. It touches nothing
# else; run scripts/check-release-pins.sh afterwards.
set -euo pipefail
cd "$(dirname "$0")/.."

[ $# -ge 2 ] && [ $# -le 3 ] || { echo "usage: $0 VERSION SHA256SUMS [DATE]" >&2; exit 2; }
version=$1
sums=$2
date=${3:-$(date -u +%Y-%m-%d)}
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "bad version '$version'" >&2; exit 2; }
[[ "$sums" =~ ^[0-9a-f]{64}$ ]] || { echo "bad sha256sums '$sums'" >&2; exit 2; }
[[ "$date" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || { echo "bad date '$date'" >&2; exit 2; }

# Portable in-place edit (GNU and BSD sed differ on -i).
edit() {
  local file=$1; shift
  local tmp
  tmp="$(mktemp)"
  sed -E "$@" "$file" > "$tmp"
  cat "$tmp" > "$file"
  rm -f "$tmp"
}

semver='[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?'
edit deploy/gatelo-release.lock \
  -e "s/^version=.*/version=${version}/" \
  -e "s/^sha256sums=.*/sha256sums=${sums}/"
edit docs/ci-rollout.md \
  -e "s/(version: )${semver}\$/\1${version#v}/" \
  -e "s/(sha256sums: )[0-9a-f]{64}\$/\1${sums}/" \
  -e "s#(refs/tags/)v${semver}\$#\1${version}#"
edit docs/architecture.html \
  -e "s#<footer>Last updated: [0-9]{4}-[0-9]{2}-[0-9]{2}</footer>#<footer>Last updated: ${date}</footer>#"
