#!/usr/bin/env bash
# Table-driven tests for scripts/next-version.sh. Runs in a throwaway git
# repository so the "tag already exists" check is exercised too.
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/next-version.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
git init -q .
git -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m init
git tag v0.3.0

fail=0
# Each row: expected output (or ERR) | latest tag | labels | commit message.
# Messages use \n for new lines.
while IFS='|' read -r want latest labels msg; do
  [ -z "$want" ] && continue
  got="$(printf '%b' "$msg" | "$script" "$latest" "$labels" 2>/dev/null)" && rc=0 || rc=$?
  if [ "$want" = ERR ]; then
    [ "$rc" -ne 0 ] || { echo "FAIL: latest=$latest labels=$labels msg=$msg: want error, got '$got'"; fail=1; }
  elif [ "$want" = NONE ]; then
    [ "$rc" -eq 0 ] && [ -z "$got" ] || { echo "FAIL: latest=$latest labels=$labels msg=$msg: want nothing, got '$got' rc=$rc"; fail=1; }
  else
    [ "$rc" -eq 0 ] && [ "$got" = "$want" ] || { echo "FAIL: latest=$latest labels=$labels msg=$msg: want $want, got '$got' rc=$rc"; fail=1; }
  fi
done <<'EOF'
v0.1.0|v0.1.0-rc.1||Fix a bug
v1.2.4|v1.2.3||Fix a bug
v1.3.0|v1.2.3|release:minor|Add a feature
v2.0.0|v1.2.3|release:major|Break things
v1.2.4|v1.2.3|release:patch|Small fix
v1.3.0|v1.2.3||Add a feature\n\nrelease: minor
v2.0.0|v1.2.3||Big change\nRelease: Major
v0.2.0|v0.1.0-rc.1|release:minor|Feature on top of an rc
v1.5.0|v1.2.3||Jump\n\nRelease-As: 1.5.0
v1.5.0|v1.2.3|release:patch|Jump\n\nRelease-As: v1.5.0
v0.1.0|v0.1.0-rc.1||Final\nRelease-As: 0.1.0
ERR|v1.2.3||Backwards\nRelease-As: 1.2.3
ERR|v1.2.3||Backwards\nRelease-As: 1.0.0
ERR|v1.2.3||Bad\nRelease-As: 1.2
ERR|v1.2.3|release:minor,release:major|Two bumps
ERR|garbage||Fix
ERR|v0.2.9|release:minor|Collides with an existing tag
NONE|v1.2.3|release:skip|Docs only
NONE|v1.2.3||Docs only\n\nrelease: skip
v0.1.0|||First release
v1.2.4|v1.2.3|other-label,bug|Labels that are not release labels
v1.2.4|v1.2.3||Mentions release: minor in prose only
EOF

[ "$fail" -eq 0 ] && echo "next-version: all cases passed"
exit "$fail"
