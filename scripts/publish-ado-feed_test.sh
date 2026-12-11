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
if [ "$1" = devops ]; then
  [ "${LOOKUP_FAIL:-0}" = 1 ] && exit 1
  echo "${EXISTS:-0}"
  exit 0
fi
path=
while [ $# -gt 0 ]; do [ "$1" = --path ] && path="$2"; shift; done
[ -n "$path" ] && ls "$path" >> "$CALLS"
exit 0
AZ
cat > "$tmp/bin/curl" <<'CURL'
#!/usr/bin/env bash
echo "curl $*" >> "$CALLS"
url= out=
while [ $# -gt 0 ]; do
  case "$1" in
    https://*) url=$1 ;;
    -o) out=$2; shift ;;
    -w) shift ;;
    --proto) shift ;;
  esac
  shift
done
name=${url##*/}
if [ "$name" = SHA256SUMS.sigstore.json ]; then
  if [ -n "${SIGNED:-}" ]; then echo '{}' > "$out"; printf 200; else printf 404; fi
else
  cp "$RELEASE/$name" "$out"
  if [ -n "${TAMPER:-}" ] && [ "$name" = gatelo_linux_amd64.tar.gz ]; then echo tampered > "$out"; fi
fi
CURL
chmod +x "$tmp/bin/gh" "$tmp/bin/az" "$tmp/bin/curl"

fail=0
run() { # name want-rc lock-version lock-sums [env...] -- args
  local name=$1 want=$2 ver=$3 sums=$4; shift 4
  local envs=()
  while [ "$1" != -- ]; do envs+=("$1"); shift; done; shift
  printf 'version=%s\nsha256sums=%s\n' "$ver" "$sums" > "$tmp/lock"
  : > "$tmp/calls"
  local rc=0
  env PATH="$tmp/bin:$PATH" CALLS="$tmp/calls" RELEASE="$rel" GATELO_LOCK="$tmp/lock" GH_TOKEN=test ${envs[@]+"${envs[@]}"} \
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

run curl-unset 0 v1.2.3 "$good" GH_TOKEN= -- --organization https://dev.azure.com/o --project p
grep -q '^curl .*SHA256SUMS ' "$tmp/calls" || { echo "FAIL curl-unset: no curl download"; fail=1; }
published || { echo "FAIL curl-unset: not published"; fail=1; }
mv "$tmp/bin/gh" "$tmp/gh-hidden"
# Ensure gh is absent even when the host has it installed.
mkdir -p "$tmp/no-gh"
for tool in bash dirname sed mktemp shasum cut curl cp rm awk basename; do
  if [ "$tool" = curl ]; then ln -s "$tmp/bin/curl" "$tmp/no-gh/curl"; else ln -s "$(command -v "$tool")" "$tmp/no-gh/$tool"; fi
done
ln -s "$tmp/bin/az" "$tmp/no-gh/az"
printf 'version=v1.2.3\nsha256sums=%s\n' "$good" > "$tmp/lock"
: > "$tmp/calls"
if ! env PATH="$tmp/no-gh" CALLS="$tmp/calls" RELEASE="$rel" GATELO_LOCK="$tmp/lock" GH_TOKEN=test \
  "$script" --organization https://dev.azure.com/o --project p > "$tmp/out" 2>&1; then
  echo "FAIL curl-no-gh"; cat "$tmp/out"; fail=1
fi
grep -q '^curl ' "$tmp/calls" || { echo "FAIL curl-no-gh: no curl download"; fail=1; }
mv "$tmp/gh-hidden" "$tmp/bin/gh"
run curl-signed 0 v1.2.3 "$good" GH_TOKEN= SIGNED=1 -- --organization https://dev.azure.com/o --project p
grep -qx SHA256SUMS.sigstore.json "$tmp/calls" || { echo "FAIL curl-signed"; fail=1; }
run curl-tampered 1 v1.2.3 "$good" GH_TOKEN= TAMPER=1 -- --organization https://dev.azure.com/o --project p
published && { echo "FAIL curl-tampered: published"; fail=1; }
run existing 0 v1.2.3 "$good" EXISTS=1 -- --organization https://dev.azure.com/o --project p --skip-existing
published && { echo "FAIL existing: published"; fail=1; }
grep -q 'already published' "$tmp/out" || { echo "FAIL existing: no message"; fail=1; }
run missing 0 v1.2.3 "$good" EXISTS=0 -- --organization https://dev.azure.com/o --project p --skip-existing
published || { echo "FAIL missing: not published"; fail=1; }
run lookup-failed 1 v1.2.3 "$good" LOOKUP_FAIL=1 -- --organization https://dev.azure.com/o --project p --skip-existing
published && { echo "FAIL lookup-failed: published"; fail=1; }

run no-org 2 v1.2.3 "$good" -- --project p
run no-project 2 v1.2.3 "$good" -- --organization https://dev.azure.com/o
run http-org 2 v1.2.3 "$good" -- --organization http://dev.azure.com/o --project p
run bad-lock 2 1.2.3 "$good" -- --organization https://dev.azure.com/o --project p
run unknown-flag 2 v1.2.3 "$good" -- --organization https://dev.azure.com/o --project p --bogus

[ "$fail" -eq 0 ] && echo "publish-ado-feed: all tests passed"
exit "$fail"
