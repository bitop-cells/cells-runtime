#!/usr/bin/env bash
# Prepare trusted local boot assets. Does not enroll a host or change user groups.
set -euo pipefail
umask 077
[[ $(uname -m) == x86_64 && -c /dev/kvm && $EUID -ne 0 ]]
here=$(cd "$(dirname "$0")" && pwd)
kernel=$(uname -r)
base="$HOME/.local/share/bitop-cells/pilot-v1"
mkdir -p "$base"
exec 9>"$base/lock"
flock -n 9
[[ ! -e "$base/slot" && ! -e "$base/assets" ]] || { echo 'Refusing to replace existing assets or a Cell.' >&2; exit 1; }
work=$(mktemp -d "$base/.prepare.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir assets
curl -fsSL --max-time 90 -o fc.tgz https://github.com/firecracker-microvm/firecracker/releases/download/v1.18.0/firecracker-v1.18.0-x86_64.tgz
echo '1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd  fc.tgz' | sha256sum -c -
tar -xOzf fc.tgz release-v1.18.0-x86_64/firecracker-v1.18.0-x86_64 > assets/firecracker
chmod 700 assets/firecracker
sudo -n "/usr/src/linux-headers-$kernel/scripts/extract-vmlinux" "/boot/vmlinuz-$kernel" > assets/vmlinux
file /usr/bin/busybox | grep -q 'statically linked'
for flag in VIRTIO_MMIO VIRTIO_BLK EXT4_FS SERIAL_8250_CONSOLE BLK_DEV_INITRD DEVTMPFS; do
    grep -qx "CONFIG_$flag=y" "/boot/config-$kernel"
done
mkdir -p root/{bin,dev,proc,sys,tmp,work}
cp /usr/bin/busybox root/bin/
install -m 755 "$here/init" root/init
(cd root && find . -print0 | cpio --quiet --null -o --format=newc --owner=0:0 | gzip -1) >assets/initrd.gz
(cd assets && sha256sum firecracker vmlinux initrd.gz > SHA256SUMS)
mv -T assets "$base/assets"
echo "Prepared Firecracker 1.18.0 and Linux $kernel in $base/assets"
