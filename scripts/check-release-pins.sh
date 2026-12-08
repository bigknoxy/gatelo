#!/usr/bin/env bash
# Docs-drift check. Fails when:
#   - the release pin in deploy/gatelo-release.lock is malformed;
#   - docs/ci-rollout.md shows a different version or digest than the lock;
#   - README.md, docs/*.md, deploy/ or action.yml mention an X.Y.Z version that
#     is neither the pinned release nor listed in scripts/doc-version-allowlist;
#   - a required README or docs section is missing;
#   - with CHECK_DOC_DATES=1 (set by CI on pull requests), the
#     docs/architecture.html footer date is older than the newest commit that
#     touched the file.
set -euo pipefail
cd "$(dirname "$0")/.."
lock=deploy/gatelo-release.lock
version="$(sed -n 's/^version=//p' "$lock")"
sums="$(sed -n 's/^sha256sums=//p' "$lock")"
fail=0
err() { echo "$*"; fail=1; }

[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || err "$lock: bad version '$version'"
[[ "$sums" =~ ^[0-9a-f]{64}$ ]] || err "$lock: bad sha256sums '$sums'"

doc=docs/ci-rollout.md
grep -q "version: ${version#v}\$" "$doc" || err "$doc: wrapper example does not pin version ${version#v}"
grep -q "sha256sums: ${sums}\$" "$doc" || err "$doc: wrapper example does not pin sha256sums ${sums}"
grep -q "refs/tags/${version}\$" "$doc" || err "$doc: pipeline example does not use refs/tags/${version}"

# (a) Stray versions. docs/research/ and docs/plans/ are history and not checked.
allow="$(sed -e 's/#.*//' -e 's/[[:space:]]//g' scripts/doc-version-allowlist | grep -v '^$' || true)"
allow="$allow"$'\n'"$version"$'\n'"${version#v}"
files=(README.md action.yml docs/*.md)
while IFS= read -r f; do files+=("$f"); done < <(find deploy -type f | sort)
while IFS=: read -r f v; do
  grep -qxF -- "$v" <<<"$allow" || err "$f: version $v is not the pinned release $version and not in scripts/doc-version-allowlist"
# Digest-pinned base images (FROM name:tag@sha256:...) are kept current by
# Dependabot and verified by digest, so their tags are not release versions.
done < <(perl -nE 'next if /^\s*FROM\s+\S+\@sha256:[0-9a-f]{64}/i; say "$ARGV:$1" while /(?<![\d.])(v?\d+\.\d+\.\d+(?:-rc\.\d+)?)(?![\d]|\.\d)/g' "${files[@]}" | sort -u)

# (b) Required sections.
need() { grep -qE -- "$2" "$1" || err "$1: missing $3"; }
need README.md '^## Quick start$' "'## Quick start'"
need README.md '^## Documentation$' "'## Documentation'"
need README.md '^### Releases$' "'### Releases'"
need README.md '^### Verifying a release$' "'### Verifying a release'"
need README.md '^### Security$' "'### Security'"
head -5 README.md | grep -q 'docs/architecture.html' || err "README.md: no link to docs/architecture.html in the first 5 lines"
need docs/architecture.html '<footer>Last updated: [0-9]{4}-[0-9]{2}-[0-9]{2}</footer>' "a '<footer>Last updated: YYYY-MM-DD</footer>'"
need docs/architecture.html '<pre class="mermaid">' "a mermaid diagram"
need docs/ci-rollout.md '^## Cutting a release$' "'## Cutting a release'"
need docs/ci-rollout.md '^## Trust chain$' "'## Trust chain'"

# (c) Footer date, pull requests only: bot commits and merge commits carry
# their own dates, so on main this would fail for reasons unrelated to the change.
if [ "${CHECK_DOC_DATES:-}" = 1 ]; then
  footer="$(sed -nE 's#.*<footer>Last updated: ([0-9]{4}-[0-9]{2}-[0-9]{2})</footer>.*#\1#p' docs/architecture.html)"
  if [ "$(git rev-parse --is-shallow-repository)" = true ]; then
    err "CHECK_DOC_DATES=1 needs full history (checkout with fetch-depth: 0)"
  else
    touched="$(git log -1 --format=%cs -- docs/architecture.html)"
    if [ -n "$touched" ] && [[ "$footer" < "$touched" ]]; then
      err "docs/architecture.html: footer date $footer is older than its last change ($touched)"
    fi
  fi
fi
exit "$fail"
