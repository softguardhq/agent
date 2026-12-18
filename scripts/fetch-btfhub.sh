#!/usr/bin/env bash
#
# fetch-btfhub.sh — download BTF blobs for distros/kernels we expect to
# encounter on customer nodes. Mirrors the layout the runtime loader uses:
#
#   $OUT/x86_64/<distro>/<version>/<kernel>.btf
#
# Source: https://github.com/aquasecurity/btfhub-archive
# License: GPL-2.0 (kernel-derived BTF data).
#
# Usage:
#   OUT=/usr/lib/softguard-agent/btfhub ./scripts/fetch-btfhub.sh
#   AGENT_BTFHUB_TARGETS="ubuntu/22.04 amzn/2 rhel/8" ./fetch-btfhub.sh
#
# This script is intentionally cautious: it only downloads kernels listed
# in $TARGETS and stops on the first failure so a flaky run doesn't leave
# a partial bundle in the image.
#
# Set DRY_RUN=1 to print URLs without fetching.

set -euo pipefail

OUT="${OUT:-/usr/lib/softguard-agent/btfhub}"
BTFHUB_BASE="${BTFHUB_BASE:-https://github.com/aquasecurity/btfhub-archive/raw/main}"

# Normalize to the naming convention btfhub-archive uses (and that btf.rs
# expects when it resolves the fallback path on disk).
#   uname -m → btfhub name
#   x86_64   → x86_64   (unchanged)
#   aarch64  → arm64
_raw_arch="${ARCH:-$(uname -m)}"
case "$_raw_arch" in
  aarch64) ARCH="arm64" ;;
  *)       ARCH="$_raw_arch" ;;
esac

# Default target set covers the top customer kernels at the time of writing.
# Operators can override with AGENT_BTFHUB_TARGETS="distro/version distro/version".
DEFAULT_TARGETS=(
  "ubuntu/20.04"
  "ubuntu/22.04"
  "ubuntu/24.04"
  "centos/7"
  "centos/8"
  "rhel/8"
  "rhel/9"
  "amzn/2"
  "amzn/2023"
  "debian/11"
  "debian/12"
  "fedora/38"
  "fedora/39"
  "ol/8"
  "ol/9"
  "opensuse-leap/15.5"
)

if [[ -n "${AGENT_BTFHUB_TARGETS:-}" ]]; then
  read -ra TARGETS <<< "${AGENT_BTFHUB_TARGETS}"
else
  TARGETS=("${DEFAULT_TARGETS[@]}")
fi

mkdir -p "$OUT"
echo "Output: $OUT"
echo "Arch:   $ARCH"
echo "Targets: ${TARGETS[*]}"

dl() {
  local url="$1" dest="$2"
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    echo "DRY: $url -> $dest"
    return 0
  fi
  mkdir -p "$(dirname "$dest")"
  curl --fail --silent --show-error --location --retry 3 --retry-delay 2 \
       --output "$dest" "$url"
  # btfhub-archive uses .tar.xz containers — unpack in place.
  if [[ "$dest" == *.tar.xz ]]; then
    local unpack_dir
    unpack_dir="$(dirname "$dest")"
    tar --extract --file "$dest" --directory "$unpack_dir"
    rm -f "$dest"
  fi
}

# btfhub-archive layout: <distro>/<version>/<arch>/<kernel>.btf.tar.xz
# We download the index for each target and pull each kernel's tarball.
for target in "${TARGETS[@]}"; do
  distro="${target%%/*}"
  version="${target#*/}"
  index_url="${BTFHUB_BASE}/${distro}/${version}/${ARCH}/"
  echo
  echo "Fetching $distro/$version ($ARCH)..."

  # btfhub-archive doesn't expose a listing API for raw downloads, so we
  # rely on curated kernel-list files:
  #   btfhub-targets/<distro>-<version>-<arch>.txt   arch-specific (preferred)
  #   btfhub-targets/<distro>-<version>.txt           arch-agnostic fallback
  #
  # Use the arch-specific file for distros that embed the arch suffix in
  # the kernel string (amzn, rhel, centos, ol). Shared files work fine for
  # distros like Ubuntu / Debian where `uname -r` is the same on all arches.
  script_dir="$(cd "$(dirname "$0")" && pwd)"
  list_arch="${script_dir}/btfhub-targets/${distro}-${version}-${ARCH}.txt"
  list_generic="${script_dir}/btfhub-targets/${distro}-${version}.txt"
  if [[ -f "$list_arch" ]]; then
    list="$list_arch"
  elif [[ -f "$list_generic" ]]; then
    list="$list_generic"
  else
    echo "  (no kernel list at ${distro}-${version}-${ARCH}.txt or ${distro}-${version}.txt — skipping)"
    continue
  fi
  while IFS= read -r kernel; do
    [[ -z "$kernel" ]] && continue
    [[ "$kernel" == \#* ]] && continue
    dest="$OUT/$ARCH/$distro/$version/${kernel}.btf.tar.xz"
    url="${BTFHUB_BASE}/${distro}/${version}/${ARCH}/${kernel}.btf.tar.xz"
    if [[ -f "$OUT/$ARCH/$distro/$version/${kernel}.btf" ]]; then
      echo "  ✓ $kernel (cached)"
      continue
    fi
    echo "  ↓ $kernel"
    dl "$url" "$dest"
  done < "$list"
done

echo
echo "Done. Tree:"
find "$OUT" -type f -name "*.btf" 2>/dev/null | head -20
echo "Total $(find "$OUT" -type f -name '*.btf' 2>/dev/null | wc -l) BTF blobs."
