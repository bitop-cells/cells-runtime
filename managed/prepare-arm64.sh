#!/usr/bin/env bash
# Run as the dedicated worker in a new staging directory on the target.
# Stage arm-kernel.py stdout from the privileged operator as ./vmlinux.
set -euo pipefail
umask 077
[[ $(uname -m) == aarch64 && -c /dev/kvm && $EUID != 0 && ! -e assets ]]
for flag in VIRTIO_MMIO VIRTIO_BLK EXT4_FS SERIAL_8250_CONSOLE BLK_DEV_INITRD DEVTMPFS ARM_GIC_V3; do
    grep -qx "CONFIG_$flag=y" "/boot/config-$(uname -r)"
done
file vmlinux | grep -q 'Linux kernel ARM64 boot executable Image'
file cells-guest | grep -q 'ARM aarch64'
echo '2a6130ff0338901ff9d7fbd73ce046c6b1c6123889dc84a34d678aa53bd0c0c2  fc.tgz' | sha256sum -c -
file=ubuntu-base-24.04.5-base-arm64.tar.gz
digest=a91d5a93010193712d346d761372b7c9db6dfcf093893161c64ca107f05914f2
gpgv --keyring /usr/share/keyrings/ubuntu-archive-keyring.gpg --status-fd=1 SHA256SUMS.gpg SHA256SUMS | grep -F 'VALIDSIG 843938DF228D22F7B3742BC0D94AA3F0EFE21092 '
grep -Fx "$digest *$file" SHA256SUMS
echo "$digest  $file" | sha256sum -c -
bash "$(dirname "$0")/bundle.sh" "$PWD/cells-guest" "$PWD/bundle"
mkdir assets
tar -xOzf fc.tgz release-v1.18.0-aarch64/firecracker-v1.18.0-aarch64 > assets/firecracker
chmod 700 assets/firecracker
cp vmlinux bundle/initrd.gz assets/
cp "$file" assets/ubuntu.gz
truncate -s %512 assets/ubuntu.gz
(cd assets && sha256sum firecracker vmlinux initrd.gz ubuntu.gz > SHA256SUMS)
