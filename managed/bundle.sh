#!/usr/bin/env bash
# Prepare a new immutable guest bundle beside existing assets, never in-place.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
guest=$(realpath "${1:?static guest binary}")
out=${2:?new absolute output directory}
kernel=${3:-$(uname -r)}
[[ $out = /* && ! -e $out && $EUID != 0 ]]
file "$guest" | grep -Eq 'static(-pie|ally) linked'
file /usr/bin/busybox | grep -q 'statically linked'
mkdir -m 700 "$out"
cd "$out"
mkdir -p root/{bin,dev,proc,sys,tmp,work,etc}
cp /usr/bin/busybox root/bin/
# Use only the distribution's Mozilla roots. Never include site or user CAs.
test -z "$(dpkg --verify ca-certificates)"
mkdir -p root/etc/ssl/certs
python3 - <<'PY'
from pathlib import Path
import subprocess
paths = sorted(Path(item) for item in subprocess.check_output(
    ['dpkg-query','-L','ca-certificates'],text=True).splitlines()
    if item.startswith('/usr/share/ca-certificates/mozilla/') and item.endswith('.crt'))
if not paths or any(p.is_symlink() or not p.is_file() for p in paths):
    raise SystemExit("missing package trust roots")
Path("root/etc/ssl/certs/ca-certificates.crt").write_bytes(
    b''.join(p.read_bytes().rstrip()+b'\n' for p in paths))
PY
chmod 755 root/etc root/etc/ssl root/etc/ssl/certs
chmod 644 root/etc/ssl/certs/ca-certificates.crt
install -m 755 "$guest" root/bin/cells-guest
install -m 755 "$here/init" root/init
for mod in vsock vmw_vsock_virtio_transport_common vmw_vsock_virtio_transport; do
  zstd -dc "/lib/modules/$kernel/kernel/net/vmw_vsock/$mod.ko.zst" >"root/bin/$mod.ko"
done
(cd root && find . -print0 | cpio --quiet --null -o --format=newc --owner=0:0 | gzip -1) >initrd.gz
sha256sum initrd.gz
