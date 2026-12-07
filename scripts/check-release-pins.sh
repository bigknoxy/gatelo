#!/usr/bin/env bash
# Fails when the release pin in deploy/gatelo-release.lock is malformed or when
# docs/ci-rollout.md shows a different version or digest than the lock.
set -euo pipefail
cd "$(dirname "$0")/.."
lock=deploy/gatelo-release.lock
version="$(sed -n 's/^version=//p' "$lock")"
sums="$(sed -n 's/^sha256sums=//p' "$lock")"
fail=0
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "$lock: bad version '$version'"; fail=1; }
[[ "$sums" =~ ^[0-9a-f]{64}$ ]] || { echo "$lock: bad sha256sums '$sums'"; fail=1; }
doc=docs/ci-rollout.md
grep -q "version: ${version#v}\$" "$doc" || { echo "$doc: wrapper example does not pin version ${version#v}"; fail=1; }
grep -q "sha256sums: ${sums}\$" "$doc" || { echo "$doc: wrapper example does not pin sha256sums ${sums}"; fail=1; }
grep -q "refs/tags/${version}\$" "$doc" || { echo "$doc: pipeline example does not use refs/tags/${version}"; fail=1; }
exit "$fail"
