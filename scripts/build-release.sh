#!/usr/bin/env bash
# Build the gatelo CLI release binaries reproducibly.
#
# Usage: scripts/build-release.sh VERSION OUTDIR
#
# Every input to the build comes from the commit being built: the version is the
# tag, the date is the commit date and the module cache is offline-verifiable via
# go.sum. Running this twice on the same clean commit with the same Go toolchain
# produces byte-identical binaries, so anyone can check a published SHA256SUMS
# by rebuilding.
set -euo pipefail

if [ $# -ne 2 ]; then
  echo "usage: $0 VERSION OUTDIR" >&2
  exit 2
fi
version=$1
out=$2

case "$version" in
  v[0-9]*) ;;
  *) echo "version must look like v1.2.3 (got $version)" >&2; exit 2 ;;
esac

if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  echo "refusing to build a release from a modified tree" >&2
  exit 1
fi

commit=$(git rev-parse HEAD)
date=$(TZ=UTC git log -1 --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ)
ldflags="-s -w -buildid= -X gatelo/internal/version.Version=${version} -X gatelo/internal/version.Commit=${commit} -X gatelo/internal/version.Date=${date}"

mkdir -p "$out"
targets="linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64"
for t in $targets; do
  goos=${t%/*}
  goarch=${t#*/}
  name="gatelo-${goos}-${goarch}"
  [ "$goos" = windows ] && name="${name}.exe"
  CGO_ENABLED=0 GOOS=$goos GOARCH=$goarch \
    go build -trimpath -buildvcs=false -ldflags "$ldflags" -o "$out/$name" ./cmd/gatelo
done

(
  cd "$out"
  # sha256sum on Linux, shasum on macOS; both write the same "<hex>  <name>" lines.
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum gatelo-* > SHA256SUMS
  else
    shasum -a 256 gatelo-* > SHA256SUMS
  fi
)
cat "$out/SHA256SUMS"
