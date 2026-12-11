#!/usr/bin/env bash
# Prints GitHub step outputs saying which CI jobs a change needs:
#   cross   macOS/Windows tests       go      lint, reproducible build, Go tests
# A web/ change runs the Go jobs too (embedded); only cross-OS tests are skipped.
#   web     web tests and build       docker  container build
# Only pull requests are filtered; every other event (push to main, the
# weekly schedule, manual runs) gets everything. Unknown paths count as code,
# so a new directory is tested until it is classified here.
# Env: EVENT, BASE (pull request base sha), ACTOR (pull request author).
set -euo pipefail
cd "$(dirname "$0")/.."
all() { printf 'cross=true\ngo=true\nweb=true\ndocker=true\n'; }
if [ "${EVENT:-}" != pull_request ] || [ -z "${BASE:-}" ]; then all; exit 0; fi
# The checkout is the merge commit, so this is the pull request's change (plus,
# at worst, commits that landed on the base since: a superset, never less).
files="$(git diff --name-only "$BASE" HEAD)"
printf '%s\n' "$files" | sed 's/^/changed: /' >&2

cross=false go=false web=false docker=false
while IFS= read -r f; do
  [ -n "$f" ] || continue
  case "$f" in
    # Go sources and anything tests read come first, so no later pattern
    # (docs/*, web/*, *.md) can hide them.
    *.go|go.mod|go.sum|*/testdata/*) cross=true; go=true; docker=true ;;
    deploy/azure-pipelines/*) cross=true; go=true; docker=true ;;
    *.md|docs/*|LICENSE|.github/dependabot.yml|.github/ISSUE_TEMPLATE/*) ;;
    # web/ is embedded into the Go binary (web/embed.go), so Go jobs run too.
    web/*) web=true; go=true; docker=true ;;
    deploy/*) docker=true ;;
    .github/workflows/*|action.yml)
      # Workflow edits by a person may change how tests run on each OS; the
      # SHA-only action bumps Dependabot proposes do not.
      if [ "${ACTOR:-}" != "dependabot[bot]" ]; then cross=true; go=true; web=true; docker=true; fi ;;
    *) cross=true; go=true; docker=true ;;
  esac
done <<<"$files"
printf 'cross=%s\ngo=%s\nweb=%s\ndocker=%s\n' "$cross" "$go" "$web" "$docker"
