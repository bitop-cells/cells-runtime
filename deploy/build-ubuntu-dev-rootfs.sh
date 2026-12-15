#!/usr/bin/env bash
# Hardened, reproducible Ubuntu 24.04 Developer MicroVM ext4 rootfs builder (RC88).
#
# Builds a reproducible `ubuntu-dev:24.04` ext4 rootfs image (amd64 or arm64)
# preinstalled with developer and agent essentials, strips machine-specific
# identifiers and SSH host keys, computes its SHA-256 digest, and emits a
# signed-ready SHA-256 manifest JSON compatible with `cp_images` (`UpsertImage`).
set -euo pipefail
umask 077

ARCH="amd64"
OUTPUT_DIR=""
SIZE_MIB="2048"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1735689600}"
UBUNTU_SUITE="noble"
MIRROR_AMD64="https://archive.ubuntu.com/ubuntu"
MIRROR_ARM64="https://ports.ubuntu.com/ubuntu-ports"
REFERENCE_BASE="ghcr.io/bitop-cells/ubuntu-dev:24.04"
DRY_RUN="0"

DEV_PACKAGES=(
  python3
  python3-venv
  curl
  wget
  git
  netcat-openbsd
  jq
  ripgrep
  build-essential
  ca-certificates
  openssh-client
)

usage() {
  cat <<'EOF'
Usage: build-ubuntu-dev-rootfs.sh --output-dir <dir> [options]

Options:
  --arch <amd64|arm64>          Target CPU architecture (default: amd64)
  --output-dir <dir>            Destination directory for .ext4, manifest JSON, and SHA256SUMS
  --size-mib <int>              Rootfs ext4 size in MiB, 512..65536 (default: 2048)
  --source-date-epoch <epoch>   Reproducible timestamp epoch (default: 1735689600)
  --reference <ref>             Catalog image reference without :latest (default: ghcr.io/bitop-cells/ubuntu-dev:24.04)
  --dry-run                     Validate inputs and print planned build configuration without building
  -h, --help                    Show this help message
EOF
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch)
      [[ $# -ge 2 ]] || die "--arch requires a value"
      ARCH="$2"
      shift 2
      ;;
    --output-dir)
      [[ $# -ge 2 ]] || die "--output-dir requires a value"
      OUTPUT_DIR="$2"
      shift 2
      ;;
    --size-mib)
      [[ $# -ge 2 ]] || die "--size-mib requires a value"
      SIZE_MIB="$2"
      shift 2
      ;;
    --source-date-epoch)
      [[ $# -ge 2 ]] || die "--source-date-epoch requires a value"
      SOURCE_DATE_EPOCH="$2"
      shift 2
      ;;
    --reference)
      [[ $# -ge 2 ]] || die "--reference requires a value"
      REFERENCE_BASE="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN="1"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1"
      ;;
  esac
done

case "$ARCH" in
  amd64)
    IMAGE_ID="ubuntu-dev-2404"
    IMAGE_NAME="Ubuntu 24.04 Developer (amd64)"
    MIRROR="$MIRROR_AMD64"
    FS_UUID="c8802404-0000-4000-8000-00000000a064"
    HASH_SEED="c8802404-1111-4000-8000-00000000a064"
    ;;
  arm64)
    IMAGE_ID="ubuntu-dev-2404-arm64"
    IMAGE_NAME="Ubuntu 24.04 Developer (arm64)"
    MIRROR="$MIRROR_ARM64"
    FS_UUID="c8802404-0000-4000-8000-00000000b064"
    HASH_SEED="c8802404-1111-4000-8000-00000000b064"
    ;;
  *)
    die "unsupported architecture '$ARCH' (expected amd64 or arm64)"
    ;;
esac

[[ -n "$OUTPUT_DIR" ]] || die "--output-dir is required"
[[ "$OUTPUT_DIR" != *".."* ]] || die "--output-dir must not contain path traversal ('..')"
[[ "$SIZE_MIB" =~ ^[0-9]+$ ]] || die "--size-mib must be a positive integer"
(( SIZE_MIB >= 512 && SIZE_MIB <= 65536 )) || die "--size-mib must be between 512 and 65536"
[[ "$SOURCE_DATE_EPOCH" =~ ^[0-9]+$ ]] || die "--source-date-epoch must be a unix timestamp"
[[ "$REFERENCE_BASE" != *":latest" && "$REFERENCE_BASE" != *".."* ]] || die "invalid pinned --reference"

export SOURCE_DATE_EPOCH
export TZ=UTC
export LC_ALL=C

ARTIFACT_NAME="${IMAGE_ID}.ext4"
MANIFEST_NAME="${IMAGE_ID}.manifest.json"
SUMS_NAME="${IMAGE_ID}.SHA256SUMS"

if [[ "$DRY_RUN" == "1" ]]; then
  printf 'dry-run: id=%s arch=%s size_mib=%s source_date_epoch=%s output_dir=%s\n' \
    "$IMAGE_ID" "$ARCH" "$SIZE_MIB" "$SOURCE_DATE_EPOCH" "$OUTPUT_DIR"
  printf 'packages: %s\n' "${DEV_PACKAGES[*]}"
  exit 0
fi

[[ "$EUID" -eq 0 ]] || die "building a debootstrap rootfs requires root privileges (or run inside a rootless build namespace)"

for bin in debootstrap chroot mkfs.ext4 sha256sum truncate find touch jq; do
  command -v "$bin" >/dev/null 2>&1 || die "missing required build tool: $bin"
done

mkdir -p -- "$OUTPUT_DIR"
chmod 0750 -- "$OUTPUT_DIR"
RESOLVED_OUT="$(cd -- "$OUTPUT_DIR" && pwd -P)"

WORK_DIR="$(mktemp -d "${RESOLVED_OUT}/.build-${IMAGE_ID}-XXXXXXXX")"
ROOTFS_DIR="${WORK_DIR}/rootfs"
STAGED_IMG="${WORK_DIR}/${ARTIFACT_NAME}"
STAGED_MANIFEST="${WORK_DIR}/${MANIFEST_NAME}"
STAGED_SUMS="${WORK_DIR}/${SUMS_NAME}"

cleanup() {
  if [[ -d "${ROOTFS_DIR}/proc" ]] && mountpoint -q "${ROOTFS_DIR}/proc" 2>/dev/null; then
    umount -lf "${ROOTFS_DIR}/proc" 2>/dev/null || true
  fi
  rm -rf -- "$WORK_DIR"
}
trap cleanup EXIT

mkdir -p -- "$ROOTFS_DIR"

HOST_ARCH="$(dpkg --print-architecture 2>/dev/null || uname -m)"
case "$HOST_ARCH" in
  x86_64) HOST_ARCH="amd64" ;;
  aarch64) HOST_ARCH="arm64" ;;
esac

if [[ "$HOST_ARCH" == "$ARCH" ]]; then
  debootstrap \
    --variant=minbase \
    --arch="$ARCH" \
    --include=ca-certificates,apt-transport-https \
    "$UBUNTU_SUITE" \
    "$ROOTFS_DIR" \
    "$MIRROR"
else
  QEMU_STATIC=""
  if [[ "$ARCH" == "arm64" ]]; then
    QEMU_STATIC="$(command -v qemu-aarch64-static || true)"
  else
    QEMU_STATIC="$(command -v qemu-x86_64-static || true)"
  fi
  [[ -n "$QEMU_STATIC" ]] || die "cross-building for $ARCH from $HOST_ARCH requires qemu-user-static"
  debootstrap \
    --foreign \
    --variant=minbase \
    --arch="$ARCH" \
    --include=ca-certificates,apt-transport-https \
    "$UBUNTU_SUITE" \
    "$ROOTFS_DIR" \
    "$MIRROR"
  install -m 0755 -- "$QEMU_STATIC" "${ROOTFS_DIR}/usr/bin/$(basename -- "$QEMU_STATIC")"
  chroot "$ROOTFS_DIR" /debootstrap/debootstrap --second-stage
fi

cat > "${ROOTFS_DIR}/etc/apt/sources.list" <<EOF
deb ${MIRROR} ${UBUNTU_SUITE} main universe
deb ${MIRROR} ${UBUNTU_SUITE}-updates main universe
deb ${MIRROR} ${UBUNTU_SUITE}-security main universe
EOF

cat > "${ROOTFS_DIR}/usr/sbin/policy-rc.d" <<'EOF'
#!/bin/sh
exit 101
EOF
chmod 0755 -- "${ROOTFS_DIR}/usr/sbin/policy-rc.d"

DEBIAN_FRONTEND=noninteractive chroot "$ROOTFS_DIR" /usr/bin/env -i \
  PATH=/usr/sbin:/usr/bin:/sbin:/bin \
  DEBIAN_FRONTEND=noninteractive \
  TZ=UTC \
  LC_ALL=C \
  /bin/bash -euo pipefail -c "
    apt-get update
    apt-get install -y --no-install-recommends ${DEV_PACKAGES[*]}
    apt-get autoremove -y --purge
    apt-get clean
  "

# Strip build helpers, cross-emulation binaries, caches, logs, and host secrets.
rm -f -- \
  "${ROOTFS_DIR}/usr/sbin/policy-rc.d" \
  "${ROOTFS_DIR}/usr/bin/qemu-aarch64-static" \
  "${ROOTFS_DIR}/usr/bin/qemu-x86_64-static" \
  "${ROOTFS_DIR}/etc/resolv.conf" \
  "${ROOTFS_DIR}/root/.bash_history" \
  "${ROOTFS_DIR}/etc/ssh"/ssh_host_* \
  "${ROOTFS_DIR}/var/lib/dbus/machine-id"
rm -rf -- \
  "${ROOTFS_DIR}/var/lib/apt/lists"/* \
  "${ROOTFS_DIR}/var/cache/apt/archives"/*.deb \
  "${ROOTFS_DIR}/var/cache/apt/archives/partial" \
  "${ROOTFS_DIR}/var/cache/debconf"/*-old \
  "${ROOTFS_DIR}/var/log"/* \
  "${ROOTFS_DIR}/tmp"/* \
  "${ROOTFS_DIR}/var/tmp"/*

# Truncate machine-id to empty (required by systemd/cloud images for per-VM regeneration).
: > "${ROOTFS_DIR}/etc/machine-id"
chmod 0444 -- "${ROOTFS_DIR}/etc/machine-id"

# Record build provenance inside the image (reproducible, zero secrets).
cat > "${ROOTFS_DIR}/etc/cells-image-release" <<EOF
IMAGE_ID=${IMAGE_ID}
IMAGE_ARCH=${ARCH}
UBUNTU_SUITE=${UBUNTU_SUITE}
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}
EOF
chmod 0644 -- "${ROOTFS_DIR}/etc/cells-image-release"

# Normalize mtimes across the entire rootfs tree for deterministic ext4 generation.
find "$ROOTFS_DIR" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" -- {} +

# Build sector-aligned, reproducible ext4 filesystem image.
truncate -s "$(( SIZE_MIB * 1024 * 1024 ))" "$STAGED_IMG"
mkfs.ext4 \
  -q \
  -F \
  -m 0 \
  -L "cells-dev" \
  -U "$FS_UUID" \
  -E "hash_seed=${HASH_SEED},root_owner=0:0" \
  -d "$ROOTFS_DIR" \
  "$STAGED_IMG"
chmod 0600 -- "$STAGED_IMG"

SHA256_HEX="$(sha256sum -- "$STAGED_IMG" | awk '{print $1}')"
DIGEST="sha256:${SHA256_HEX}"
IMAGE_BYTES="$(stat -c '%s' -- "$STAGED_IMG")"
COMPUTED_MIB="$(( (IMAGE_BYTES + 1048575) / 1048576 ))"
if (( COMPUTED_MIB < 1 )); then
  COMPUTED_MIB=1
fi

# Emit signed-ready SHA-256 checksums file.
printf '%s  %s\n' "$SHA256_HEX" "$ARTIFACT_NAME" > "$STAGED_SUMS"
chmod 0600 -- "$STAGED_SUMS"

# Emit cp_images-compatible UpsertImage manifest JSON (strict schema, no unknown fields).
jq -n \
  --arg id "$IMAGE_ID" \
  --arg name "$IMAGE_NAME" \
  --arg arch "$ARCH" \
  --arg reference "${REFERENCE_BASE}-${ARCH}" \
  --arg digest "$DIGEST" \
  --argjson size_mib "$COMPUTED_MIB" \
  --arg description "Ubuntu 24.04 LTS developer microVM rootfs (${ARCH}) with python3, venv, curl, wget, git, netcat, jq, ripgrep, build-essential, and openssh-client." \
  '{
    id: $id,
    name: $name,
    runtime: "microvm",
    kind: "dev",
    arch: $arch,
    reference: $reference,
    digest: $digest,
    size_mib: $size_mib,
    default_vcpu: 2,
    default_memory_mib: 2048,
    default_disk_gib: 20,
    visibility: "global",
    team_id: null,
    enabled: true,
    description: $description
  }' > "$STAGED_MANIFEST"
chmod 0600 -- "$STAGED_MANIFEST"

mv -f -- "$STAGED_IMG" "${RESOLVED_OUT}/${ARTIFACT_NAME}"
mv -f -- "$STAGED_MANIFEST" "${RESOLVED_OUT}/${MANIFEST_NAME}"
mv -f -- "$STAGED_SUMS" "${RESOLVED_OUT}/${SUMS_NAME}"

printf 'built %s (%s, %s bytes)\n' "${RESOLVED_OUT}/${ARTIFACT_NAME}" "$DIGEST" "$IMAGE_BYTES"
printf 'manifest: %s\n' "${RESOLVED_OUT}/${MANIFEST_NAME}"
printf 'checksums: %s\n' "${RESOLVED_OUT}/${SUMS_NAME}"
