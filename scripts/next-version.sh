#!/usr/bin/env bash
# Print the next release tag (vX.Y.Z) for a merge to main, or nothing when the
# merge should not be released.
#
# Usage: scripts/next-version.sh LATEST_TAG LABELS < MESSAGE
#
#   LATEST_TAG  newest v* tag (git tag -l 'v*' --sort=-v:refname | head -1), or "" for none
#   LABELS      the merged pull request's labels, separated by spaces or commas
#   MESSAGE     the merge commit message, on stdin
#
# Rules, first match wins:
#   0. a "release: skip" line or a release:skip label: print nothing
#   1. a "Release-As: X.Y.Z" line: that version, which must be newer than LATEST_TAG
#   2. a "release: major|minor|patch" line or a release:major|minor|patch label: that bump
#   3. LATEST_TAG is a pre-release (vX.Y.Z-rc.N): vX.Y.Z
#   4. otherwise: bump the patch number
# With no LATEST_TAG the first release is v0.1.0 (unless Release-As says otherwise).
# Exits non-zero when the input is invalid or the computed tag already exists
# (checked with git when run inside a repository).
set -euo pipefail

die() { echo "next-version: $*" >&2; exit 1; }

[ $# -eq 2 ] || die "usage: $0 LATEST_TAG LABELS < MESSAGE"
latest=$1
labels=" $(tr ',' ' ' <<<"$2") "
message="$(cat)"

semver_re='^([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.]+)?$'

# Parse latest into major minor patch pre.
if [ -n "$latest" ]; then
  [[ "${latest#v}" =~ $semver_re ]] && [ "${latest:0:1}" = v ] || die "bad latest tag '$latest'"
  maj=$((10#${BASH_REMATCH[1]})); min=$((10#${BASH_REMATCH[2]})); pat=$((10#${BASH_REMATCH[3]})); pre=${BASH_REMATCH[4]}
fi

# newer A B: true when version A (no v) is greater than B (no v, may be pre-release).
newer() {
  local a=$1 b=$2 a1 a2 a3 ap b1 b2 b3 bp
  [[ "$a" =~ $semver_re ]] || return 1
  a1=$((10#${BASH_REMATCH[1]})); a2=$((10#${BASH_REMATCH[2]})); a3=$((10#${BASH_REMATCH[3]})); ap=${BASH_REMATCH[4]}
  [[ "$b" =~ $semver_re ]] || return 1
  b1=$((10#${BASH_REMATCH[1]})); b2=$((10#${BASH_REMATCH[2]})); b3=$((10#${BASH_REMATCH[3]})); bp=${BASH_REMATCH[4]}
  [ "$a1" -ne "$b1" ] && { [ "$a1" -gt "$b1" ]; return; }
  [ "$a2" -ne "$b2" ] && { [ "$a2" -gt "$b2" ]; return; }
  [ "$a3" -ne "$b3" ] && { [ "$a3" -gt "$b3" ]; return; }
  # Same core: a release beats a pre-release; pre-releases compare as strings.
  [ -z "$ap" ] && [ -n "$bp" ] && return 0
  [ -n "$ap" ] && [ -z "$bp" ] && return 1
  [[ "$ap" > "$bp" ]]
}

line() { grep -iE "^[[:space:]]*$1[[:space:]]*\$" <<<"$message" || true; }

has_label() { [[ "$labels" == *" $1 "* ]]; }

next=""
if [ -n "$(line 'release:[[:space:]]*skip')" ] || has_label release:skip; then
  exit 0
fi

release_as="$(line 'release-as:[[:space:]]*v?[^[:space:]]+' | head -1 | sed -E 's/^[[:space:]]*[Rr][Ee][Ll][Ee][Aa][Ss][Ee]-[Aa][Ss]:[[:space:]]*v?//; s/[[:space:]]*$//')"
bump=""
for kind in major minor patch; do
  if [ -n "$(line "release:[[:space:]]*$kind")" ] || has_label "release:$kind"; then
    [ -z "$bump" ] || die "more than one release bump requested ($bump, $kind)"
    bump=$kind
  fi
done

if [ -n "$release_as" ]; then
  [[ "$release_as" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Release-As '$release_as' is not X.Y.Z"
  if [ -n "$latest" ]; then
    newer "$release_as" "${latest#v}" || die "Release-As $release_as is not newer than $latest"
  fi
  next="v$release_as"
elif [ -z "$latest" ]; then
  next="v0.1.0"
elif [ -n "$bump" ]; then
  case "$bump" in
    major) next="v$((maj + 1)).0.0" ;;
    minor) next="v$maj.$((min + 1)).0" ;;
    patch) next="v$maj.$min.$((pat + 1))" ;;
  esac
elif [ -n "$pre" ]; then
  next="v$maj.$min.$pat"
else
  next="v$maj.$min.$((pat + 1))"
fi

if git rev-parse --git-dir >/dev/null 2>&1 && [ -n "$(git tag -l "$next")" ]; then
  die "tag $next already exists"
fi
echo "$next"
