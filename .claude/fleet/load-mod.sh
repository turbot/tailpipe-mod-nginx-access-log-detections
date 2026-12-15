#!/bin/sh
# Loads this mod with a released Powerpipe, pinned by version and checksum, and lists its
# benchmarks, detections and dashboards. A mod file that Powerpipe cannot parse, or a reference
# it cannot resolve, makes it exit non-zero.
#
# It never uses a `powerpipe` on PATH: a development build can load a mod that a release refuses.
# It does not catch two blocks with the same name: Powerpipe loads those without an error.
#
# The release is downloaded once per machine into the temp folder and checked against its
# published sha256 before it is used.
set -eu

version=v1.9.3
os=$(uname -s | tr '[:upper:]' '[:lower:]')
case $(uname -m) in
  x86_64 | amd64) arch=amd64 ;;
  arm64 | aarch64) arch=arm64 ;;
  *) echo "load-mod: no Powerpipe release for $(uname -m)" >&2; exit 1 ;;
esac
case "$os.$arch" in
  darwin.amd64) sum=a3ed114751f8eb8878b97ff71ad0c48dafe745658a754512d93a45dce8b36645 ;;
  darwin.arm64) sum=686f90d9a0dac4b8f5d34b12680dda0ec2d03463521b734c05314d3107e3a00e ;;
  linux.amd64) sum=79a4f62f7beb18941a4e3a27901ef1a30d49ae719735734a0c22539b95fae010 ;;
  linux.arm64) sum=5ed931898213a12ece80dcc0466c750743c9d4cd9c14b00a529f041647e5a84e ;;
  *) echo "load-mod: no Powerpipe release for $os.$arch" >&2; exit 1 ;;
esac

cache="${TMPDIR:-/tmp}/powerpipe-release/$version/$os.$arch"
bin="$cache/powerpipe"
if [ ! -x "$bin" ]; then
  mkdir -p "$cache"
  part=$(mktemp -d "$cache/part.XXXXXX")
  curl -fsSL -o "$part/powerpipe.tar.gz" \
    "https://github.com/turbot/powerpipe/releases/download/$version/powerpipe.$os.$arch.tar.gz"
  got=$( (shasum -a 256 "$part/powerpipe.tar.gz" 2>/dev/null || sha256sum "$part/powerpipe.tar.gz") | cut -d' ' -f1)
  if [ "$got" != "$sum" ]; then
    echo "load-mod: powerpipe.$os.$arch.tar.gz has sha256 $got, not $sum" >&2
    rm -rf "$part"
    exit 1
  fi
  tar -xzf "$part/powerpipe.tar.gz" -C "$part"
  mv "$part/powerpipe" "$bin"
  rm -rf "$part"
fi

# A fresh install folder per run, so nothing from the machine's own Powerpipe is read.
home=$(mktemp -d)
trap 'rm -rf "$home"' EXIT
export POWERPIPE_INSTALL_DIR="$home" POWERPIPE_UPDATE_CHECK=false POWERPIPE_TELEMETRY=none

"$bin" --version
for kind in benchmark detection dashboard; do
  echo "== powerpipe $kind list"
  "$bin" "$kind" list
done
