# cells-runtime

The [managed fleet](https://github.com/bitop-cells/cells-docs/blob/main/FLEET.md)
uses `src/pilot/managed.rs` alongside the original single-slot pilot.
Clone cells-core as a sibling for both. See [agent installation](https://github.com/bitop-cells/cells-agent)
for managed guest preparation, Ubuntu Base and lease supervision.

Managed Cells use a static Rust guest helper over Firecracker vsock. Build it
separately with static CRT, not inside the main agent build. managed/bundle.sh
packages it with static BusyBox, matching Ubuntu guest vsock modules and the
distribution Mozilla roots (not local certificates). Requires ca-certificates,
zstd and Python 3. Verify the signed initrd hash before installation. The
host uses a per-VM Unix socket; only --network packages gets a CONNECT/DNS
broker. For transfer, terminal and image limits see [development](https://github.com/bitop-cells/cells-docs/blob/main/DEVELOPMENT.md).

## Original standalone mode

A standalone Linux x86-64 pilot for Bitop Cells. The Rust library launches a
single **real Firecracker microVM** through a transient systemd service. Use
[cells-ctl](https://github.com/bitop-cells/cells-cli) as the client. This
does not enroll a host, enable a network interface, or use Kubernetes.

## Prerequisites and preparation

Use a trusted, disposable Linux test account on an approved systemd host.
The pilot needs x86-64 KVM, a kvm group, cgroups v2, Rust 1.99 or compatible,
Ubuntu kernel headers matching the running kernel, static BusyBox, file, curl,
gzip, cpio, zstd, tar, flock, mkfs.ext4, and jq for the smoke test. Verify
the scripts and the pinned release before using them. The operator needs
existing noninteractive sudo for kernel extraction and transient systemd
operations. **Do not grant untrusted users or agents sudo or systemd-run access.**

From a parent directory containing sibling checkouts:

```sh
bash cells-runtime/pilot/prepare.sh
(cd cells-cli && cargo build --locked)
cells-cli/target/debug/cells-ctl demo
bash cells-runtime/pilot/smoke.sh "$PWD/cells-cli/target/debug/cells-ctl"
```

The preparation script refuses existing assets. It checks the SHA-256 of
the official Firecracker 1.18.0 archive, extracts a bootable ELF from the
installed kernel and builds a small initramfs. The checksum list in the
owner-only pilot directory catches accidental changes, not malicious edits
by the same user. Boot assets are shared across runs and must be refreshed
separately for security updates. Guest images are not committed.

## Limits and safety

- One slot per account, 1 vCPU, 512 MiB guest RAM, 256 MiB sparse ext4
  scratch disk. The guest root is RAM-backed. **Only /work persists across
  stop/start.** No snapshots, package manager, host mounts in the guest or
  externally reachable network. A guest shell runs as root inside the VM.
- Firecracker runs as the invoking user with transient KVM access, no API
  socket, private networking, restricted device access, a 100% CPU quota
  and a 768 MiB host memory ceiling. No permanent KVM group change.
- The pilot uses a private serial FIFO and a text log. Only run trusted
  tests, not arbitrary third-party workloads. Do not use secrets in commands:
  arguments are visible to the host and output is logged in the slot.
  There is no production jailer, multi-tenant authorization or authenticated
  guest agent yet.
- A 900-second **per-boot safety stop** is not a lease. It may leave the
  filesystem unclean. Use explicit stop or delete. Crash recovery, background
  expiry, automatic orphan collection and controller integration are future work.
- State: `~/.local/share/bitop-cells/pilot-v1`. A lock serializes operations.
  Stop asks the guest to sync and unmount. Delete may forcibly stop a stuck
  guest; it checks that the unit is gone before unlinking the known files.
  On interruption, inspect `cells-ctl list` and retry delete with the exact
  ID. Unknown files prevent a successful deletion. Do not remove the shared
  assets while a slot exists.

See the [compute contract](https://github.com/bitop-cells/cells-docs/blob/main/COMPUTE.md)
for future provider boundaries. The standalone pilot is deliberately separate
from simulated reservations. No container backend or silent fallback.
