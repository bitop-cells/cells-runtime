#!/usr/bin/env bash
# Requires prepared pilot assets. Never modify an existing generation.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
base="$HOME/.local/share/bitop-cells/managed-v1"
pilot="$HOME/.local/share/bitop-cells/pilot-v1/assets"
mkdir -p "$base/snapshots"
[[ $EUID -ne 0 && ! -e "$base/assets" ]]
(cd "$pilot" && sha256sum -c SHA256SUMS)
tmp=$(mktemp -d "$base/.prepare-XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
mkdir -p assets root/{bin,dev,proc,sys,tmp,work}
cp "$pilot"/{firecracker,vmlinux} assets/
cp /usr/bin/busybox root/bin/
install -m 755 "$here/init" root/init
(cd root && find . -print0 | cpio --quiet --null -o --format=newc --owner=0:0 | gzip -1) >assets/initrd.gz
url=https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release
file=ubuntu-base-24.04.5-base-amd64.tar.gz
digest=e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86
for item in SHA256SUMS SHA256SUMS.gpg "$file"; do
    curl -fsSL --proto '=https' --proto-redir '=https' --max-time 120 "$url/$item" -o "$item"
done
gpgv --keyring /usr/share/keyrings/ubuntu-archive-keyring.gpg --status-fd=1 SHA256SUMS.gpg SHA256SUMS | grep -F 'VALIDSIG 843938DF228D22F7B3742BC0D94AA3F0EFE21092 '
grep -Fx "$digest *$file" SHA256SUMS
printf '%s  %s\n' "$digest" "$file" | sha256sum -c -
# Firecracker block devices must be sector aligned. Unpack only in the guest.
mv "$file" assets/ubuntu.gz
truncate -s %512 assets/ubuntu.gz
(cd assets && sha256sum firecracker vmlinux initrd.gz ubuntu.gz > SHA256SUMS)
mv -T assets "$base/assets"
