#!/usr/bin/env bash
# Tests for scripts/publish-ado-feed.sh against fake gh and az on PATH.
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/publish-ado-feed.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# A fake release: two assets and their SHA256SUMS.
rel="$tmp/release"
mkdir -p "$rel" "$tmp/bin"
echo linux > "$rel/gatelo_linux_amd64.tar.gz"
echo darwin > "$rel/gatelo_darwin_arm64.tar.gz"
(cd "$rel" && shasum -a 256 gatelo_*.tar.gz > SHA256SUMS)
good="$(shasum -a 256 "$rel/SHA256SUMS" | cut -d' ' -f1)"

cat > "$tmp/bin/gh" <<'GH'
#!/usr/bin/env bash
# gh release download TAG -R REPO -D DIR
echo "gh $*" >> "$CALLS"
dir=
while [ $# -gt 0 ]; do [ "$1" = -D ] && dir="$2"; shift; done
mkdir -p "$dir" && cp "$RELEASE"/* "$dir"/
[ -n "${TAMPER:-}" ] && echo tampered > "$dir/gatelo_linux_amd64.tar.gz"
[ -n "${EXTRA:-}" ] && echo extra > "$dir/unlisted"
[ -n "${SIGNED:-}" ] && echo '{}' > "$dir/SHA256SUMS.sigstore.json"
exit 0
GH
cat > "$tmp/bin/az" <<'AZ'
#!/usr/bin/env bash
echo "az $*" >> "$CALLS"
path=
while [ $# -gt 0 ]; do [ "$1" = --path ] && path="$2"; shift; done
[ -n "$path" ] && ls "$path" >> "$CALLS"
exit 0
AZ
chmod +x "$tmp/bin/gh" "$tmp/bin/az"

fail=0
run() { # name want-rc lock-version lock-sums [env...] -- args
  local name=$1 want=$2 ver=$3 sums=$4; shift 4
  local envs=()
  while [ "$1" != -- ]; do envs+=("$1"); shift; done; shift
  printf 'version=%s\nsha256sums=%s\n' "$ver" "$sums" > "$tmp/lock"
  : > "$tmp/calls"
  local rc=0
  env PATH="$tmp/bin:$PATH" CALLS="$tmp/calls" RELEASE="$rel" GATELO_LOCK="$tmp/lock" ${envs[@]+"${envs[@]}"} \
    "$script" "$@" > "$tmp/out" 2>&1 || rc=$?
  if [ "$rc" -ne "$want" ]; then echo "FAIL $name: rc=$rc want $want"; cat "$tmp/out"; fail=1; fi
}
published() { grep -q '^az artifacts universal publish' "$tmp/calls"; }

run ok 0 v1.2.3 "$good" -- --organization https://dev.azure.com/o --project p
published || { echo "FAIL ok: not published"; cat "$tmp/calls"; fail=1; }
grep -q -- '--version 1.2.3 ' "$tmp/calls" || { echo "FAIL ok: version"; cat "$tmp/calls"; fail=1; }
grep -q -- '--feed gatelo ' "$tmp/calls" || { echo "FAIL ok: feed"; fail=1; }
grep -q -- '--scope project' "$tmp/calls" || { echo "FAIL ok: scope"; fail=1; }
grep -q '^gh release download v1.2.3 ' "$tmp/calls" || { echo "FAIL ok: download"; cat "$tmp/calls"; fail=1; }
grep -qx SHA256SUMS "$tmp/calls" || { echo "FAIL ok: SHA256SUMS not in package"; fail=1; }

run feed 0 v1.2.3 "$good" -- --organization https://dev.azure.com/o --project p --feed other
grep -q -- '--feed other ' "$tmp/calls" || { echo "FAIL feed"; fail=1; }

run dry-run 0 v1.2.3 "$good" -- --organization https://dev.azure.com/o --project p --dry-run
published && { echo "FAIL dry-run: published"; fail=1; }

run wrong-sums 1 v1.2.3 "$(printf '0%.0s' $(seq 64))" -- --organization https://dev.azure.com/o --project p
published && { echo "FAIL wrong-sums: published"; fail=1; }

run tampered 1 v1.2.3 "$good" TAMPER=1 -- --organization https://dev.azure.com/o --project p
published && { echo "FAIL tampered: published"; fail=1; }

run unlisted 1 v1.2.3 "$good" EXTRA=1 -- --organization https://dev.azure.com/o --project p
published && { echo "FAIL unlisted: published"; fail=1; }

run signed 0 v1.2.3 "$good" SIGNED=1 -- --organization https://dev.azure.com/o --project p
grep -qx SHA256SUMS.sigstore.json "$tmp/calls" || { echo "FAIL signed: bundle not in package"; cat "$tmp/calls"; fail=1; }

run no-org 2 v1.2.3 "$good" -- --project p
run no-project 2 v1.2.3 "$good" -- --organization https://dev.azure.com/o
run http-org 2 v1.2.3 "$good" -- --organization http://dev.azure.com/o --project p
run bad-lock 2 1.2.3 "$good" -- --organization https://dev.azure.com/o --project p
run unknown-flag 2 v1.2.3 "$good" -- --organization https://dev.azure.com/o --project p --bogus

[ "$fail" -eq 0 ] && echo "publish-ado-feed: all tests passed"
exit "$fail"
