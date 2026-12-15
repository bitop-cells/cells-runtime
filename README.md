# cells-runtime

To run your own fleet, [install the controller](https://docs.cells.bitop.dev/docs/operators/installation)
and [register a Linux worker](https://docs.cells.bitop.dev/docs/operators/hosts).
The worker guide includes the static guest build and matching kernel checks.

The [managed fleet](https://github.com/bitop-cells/cells-docs/blob/main/FLEET.md)
uses `src/pilot/managed.rs` alongside the original single-slot pilot.
Clone cells-core as a sibling for both. See [agent installation](https://github.com/bitop-cells/cells-agent)
for managed guest preparation, Ubuntu Base and lease supervision.

Managed Cells use a static Rust guest helper over Firecracker vsock. Build it
separately with static CRT, not inside the main agent build. managed/bundle.sh
packages it with static BusyBox, matching Ubuntu guest vsock modules and the
distribution Mozilla roots (not local certificates). Requires ca-certificates,
zstd and Python 3. Verify the signed initrd hash before installation. The
host uses a per-VM Unix socket. The packages and internet profiles use a
CONNECT/DNS broker. For transfer, terminal and image limits see [development](https://github.com/bitop-cells/cells-docs/blob/main/DEVELOPMENT.md).

## Guest terminals under test

The guest supports one PTY shared by the existing operator interface and
an experimental sequenced agent protocol. An open PTY cannot be taken
over. The worker requires a generation and checks the lease again on
return. The helper accepts requests over the existing guest socket only.

Terminal cleanup uses Linux `TIOCGPTPEER`, `pidfd_open`, `pidfd_send_signal`
and a readable `/proc`. Test these in the intended kernel before replacing
an initrd. The helper opens both descriptors with close-on-exec. After
120 seconds without a valid exchange it closes the shell and signals
verified jobs in its session. A job that creates its own session can
outlive the terminal. Deleting the Cell remains the cleanup boundary.

The managed init script starts the helper in the background. Inside the
Ubuntu chroot, GNU `env` resets SIGINT and SIGQUIT before Bash starts.
Keep `/usr/bin/env` with `--default-signal` support in the guest image.
The [isolated Firecracker test](https://github.com/bitop-cells/cells-web#verify-agent-terminals-in-firecracker)
checks that Ctrl-C interrupts a foreground `sleep` with status 130 and
leaves the original shell usable. The BusyBox-only path is unchanged.

Agent reads retain one chunk of up to 16 KiB. The next byte offset
acknowledges it. An uncertain input write closes the PTY. A lost reply
after a complete input write can be reconciled by reading the applied
sequence. A completed session no longer holds any PTY descriptor. Its
final read is available until idle expiry or a new open. The operator
interface keeps its original open, I/O and close responses.

## One-use application snapshots in the lab

The optional `previews` feature enables a fixed loopback read in the
managed supervisor and the Linux guest helper. Build both sides together
for the [isolated test](https://github.com/bitop-cells/cells-web#verify-member-app-snapshots).
The installed worker profile leaves the feature off.

Only the named running Ubuntu generation with network `none` qualifies.
The supervisor checks the lease and samples the guest boot clock over
vsock before giving the guest up to two seconds for one HTTP `GET /`.
Both vsock exchanges share a four-second deadline. Delays reduce the
guest budget even if the VM has no real-time clock.

The guest accepts ports 1024–65535 except 3128 on IPv4 loopback. It
requires a single 200 OK response with a 4 KiB header limit, an explicit
length, up to 32 KiB of UTF-8 HTML and clean EOF. It discards headers.
The controller sends the document to a separate offline renderer.

## Member shells and files in the lab

The `member` feature is for the
[disposable browser test](https://github.com/bitop-cells/cells-web#verify-browser-access).
Build the guest and managed supervisor together. The worker selects a
specific Ubuntu generation with network `none`. The guest checks its
Ubuntu block device and requires loopback as its only network interface.

The supervisor samples guest boot time and supplies two deadlines over
vsock. A request has up to four seconds including the clock exchange.
Opening a PTY also starts a separate watcher for the original access
deadline. A later frame can shorten it. The watcher owns the unreaped
shell and uses process handles for other jobs in its session. It runs
during listener stalls and cleans up on shutdown. A detached process
can create an independent session. The shell runs as root in the same
guest filesystem the agent uses. Destroy the disposable VM after testing.

File reads start at the data directory behind the guest's `/work` mount.
They require Linux `openat2`, reject links and mount crossings and return
at most the first 32 KiB of a regular file. Directory scans inspect at
most 256 entries and return up to 128 safe names. A truncated listing
can mean that the reader omitted an unsupported entry.

## Approved power changes in the lab

The optional `lifecycle` feature handles a generation-qualified status
probe and one guarded stop, start or deletion under the supervisor lock.
The probe must identify the supported protocol. A worker without that
support cannot accept the member command. The worker verifies the Cell,
name, lease, generation, deadline and power state. Only isolated Ubuntu
24.04 is eligible.

Stop uses the same guest quiescence check as the launcher and refuses a
busy guest. Start checks capacity again and keeps the original expiry
and scratch disk. Delete requires a stopped Cell with an absent unit.
The existing cleanup path must confirm removal of the unit and disk.
Once an operation has begun, a lost or late response cannot undo it.

See the [offline test and its limits](https://github.com/bitop-cells/cells-web#verify-approved-cell-actions).
The feature is disabled in standard builds.

## Resource measurements in the lab

The optional `insights` build accepts a bounded `stats` request for one
managed Cell and generation. The worker checks the local record, scratch
disk and lease under the store lock. It asks systemd for the active unit's
CPU time, memory and task count in one read with a 900 ms budget. A failed
or incomplete read returns no measurement. The operation skips reconciliation
and runs no guest command. Regular lease cleanup continues independently.

The [Firecracker test](https://github.com/bitop-cells/cells-web#verify-cell-activity)
uses Linux process counters in place of the systemd service's cgroup.
These values have different scopes. Use the standard build for installation.

## Trusted compute internet profile

The controller approves the runner. A second, independent worker policy
is required for each internet launch. Use a new Ubuntu disk on AMD64.
The guest uses its existing loopback proxy and resolver over vsock.
No TAP, bridge or inbound address is created. The packages profile keeps
its registry allowlist. It does not inherit this approval.

Install a regular file named `internet.json` in the private managed store.
It must have the store owner's UID, mode 0600 and a single link. Supply
`expires_at` as a Unix second covering the full lease and `blocked` as an
array of 1–128 public IPv4 addresses or canonical CIDR ranges. Include the
public ingress, NAT addresses and infrastructure networks. Review changes
in routing or public address ownership before enabling more launches.
The broker also excludes special addresses and locally connected networks.
It checks all IPv4 answers and connects to a checked address on port 443.
It cannot check the TLS server name, application protocol or payload.
Treat the guest as capable of sending data to public services. Keep
management authentication independent of the source IP.

Each Cell shares five slots between DNS and connections, with eight slots
across the worker. Each tunnel carries at most 4 MiB outbound and 128 MiB
inbound. The socket I/O timeout is 30 seconds. A busy broker refuses work.
Stop or delete the Cell to close its access. For host-wide withdrawal,
remove the policy file. The monitor closes open connections and rejects
new ones. Replacing or touching the file changes its pin, even with the
same content. Drain internet Cells before rotating it. They cannot restart
on a replacement grant. Revoke the runner in the controller separately.
Before rolling back any component, verify all internet Cells are deleted
and remove the controller opt-in. Older workers cannot load these records.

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

## ARM64 managed guests

ARM64 workers support managed BusyBox and Ubuntu 24.04 on 4 KiB page
Linux KVM. The x86 pilot installer does not apply. The ARM worker requires
explicit ARM64 placement on create, run and clone. Only network mode
`none` is accepted. The host GPU stays outside the microVM.

Build `cells-guest` with `RUSTFLAGS="-C target-feature=+crt-static" cargo build --frozen --release --target aarch64-unknown-linux-gnu --bin cells-guest`.
On an Ubuntu host with the matching running kernel and modules, use
`sudo python3 -IB managed/arm-kernel.py > vmlinux`. This extracts the
kernel Image from the installed EFI .linux section. Other formats fail
closed. In an empty staging directory put the kernel, static guest,
the official Firecracker 1.18.0 aarch64 archive as `fc.tgz`, and
`ubuntu-base-24.04.5-base-arm64.tar.gz` with its signed SHA256SUMS
and SHA256SUMS.gpg from Ubuntu. Run `managed/prepare-arm64.sh` by
absolute path as the unprivileged worker. Verify all four output
digests against the signed release before installing as root.
Keep the kernel, modules, helper and initrd paired on upgrades.

The host agent uses a dedicated 48 GiB filesystem and reserves capacity
for metadata and logs. The available scratch space can be smaller than
the nominal pool. Only the fixed launcher can start a VMM. See the
[ARM worker deployment](https://github.com/bitop-cells/cells-agent/tree/main/deploy/arm64).

The ARM64 supervisor reads the active bitopcells.slice limits from cgroup
v2. It accepts the default 2 vCPU and 6 GiB or the dedicated 8 vCPU and
24 GiB profile on bitop-spark. Both require zero swap and the same 48 GiB
store. Cost includes 256 MiB per running guest. Optional hardware readings
in inspect describe online CPUs, Linux usable memory and the primary NVMe
device on Spark. Only the managed pool and current availability determine
placement. Missing hardware telemetry does not change admission.

### Development image lab

The [offline Go recipe](managed/development/README.md) builds an ARM64
Ubuntu scratch disk twice, compares the results and checks them against
an independent digest. It uses a disposable Firecracker test host.
Standard workers keep their existing boot assets and image choices.

### Persistent volume lab

The [isolated Firecracker test](https://github.com/bitop-cells/cells-web#verify-a-persistent-volume)
uses an opt-in `volumes` build and a test-only service that accepts a
third drive. Standard worker services do not support volume launches.
The test host preallocates a separate 64 MiB ext4 disk. Its private
record binds the backing file identity, volume ID, host, runner, linked
member and attachment revision. Even a detached disk occupies space.

Only a stopped ARM64 Ubuntu Cell with a current lease and network
`none` may attach a clean disk. Before boot the supervisor marks it
unclean, checks the configuration and presents `/dev/vdc`. The guest
mounts it at `/volume` with `nodev,nosuid,noexec`. Do not store secrets
or assume those flags isolate processes within the guest.

Release open files and working directories before stopping. If scratch
remains busy after the volume unmounts, the guest accepts only further
halt requests. A clean disk requires both unmount confirmation and
verified VM exit. An interrupted VM leaves the disk quarantined even
after scratch deletion. Do not edit the state file to clear this flag.
The disposable test removes its own disk only after checking the final
state, absence of live guests and empty allocation inventory. There is
no production recovery or migration procedure for this experiment.

### Agent scratch snapshots

The [snapshot lab](https://github.com/bitop-cells/cells-web#verify-agent-snapshots-and-clones)
reserves one slot on a private ARM64 worker. The optional `snapshots`
build accepts a cleanly halted, isolated nano Ubuntu Cell. The supervisor
checks the original disk identity, boot generation, lease and unit
absence. It refuses an attached volume. Clean halt assumes a trusted
guest reporting shutdown over the serial channel.

Saving copies the entire 1 GiB scratch disk, including the writable OS
and potentially deleted data. Keep credentials and sensitive files out
of this lab. A saved image occupies capacity until explicit removal.
The 30-minute deadline closes admission to new clones. Already running
copies have independent five-minute leases.

The supervisor verifies the SHA-256 while making an independent disk.
It stages a teardown marker before publishing the allocation and clears
it only after the first guest reports ready and the unit is running.
Interrupted launches remain subject to reconciliation. If the worker
cannot verify unit absence, leave the disk in place. Unexpected staging
files or an inconsistent slot require operator inspection. Never edit
the slot, remove a rollback marker or attach the image as a volume.
The test covers guest lifecycles within a single disposable host.

### Synthetic check lab

The [isolated test](https://github.com/bitop-cells/cells-web#verify-a-one-use-synthetic-check)
builds a separate ARM64 guest with `secrets` and provisions an empty
RAM-only worker store. The test guest has no serial shell, network
adapter, terminal or file service. An ordinary image cannot answer its
private handshake. The worker accepts only fresh, isolated Ubuntu nano
launches and refuses to start a stopped Cell again.

The supervisor spends the attempt before opening the socket. It makes
a synthetic test value in memory, with a recognizable prefix and 20
random bytes. A fixed verifier reads the value, a hash of the approved
work and a commitment on anonymous standard input. Only its exit status
matters. The exchange has four seconds at most and reserves five seconds
for clock skew. A lost reply leaves the attempt spent.

This test trusts the supervisor, guest kernel, init and verifier. Use
only the disposable fixture. It has no interface for real credentials,
project scripts or user-selected executables.

### Private service diagnostic

The [service probe](examples/service_probe.rs) is a separate Linux AMD64
example. Build it with `cargo build --frozen --release --example service_probe`.
It has no worker startup hook. The operator fixture in cells-docs stages a
single directed pair of disposable private Cells with a 120-second grant.
It binds the guest listeners inside the source TAP namespace. The host
relay accepts one pinned peer and returns only a fixed diagnostic marker
after a fresh check at each end. The operator supplies test project and
task identifiers. This does not create a controller service registry.

## Dedicated AMD64 pool in a disposable lab

The usual managed AMD64 pool is two vCPUs. On a separate, empty worker
the optional `three-cpu` feature supports a three-vCPU pool with the
same 6 GiB memory and 48 GiB scratch ceilings. See the
[worker instructions](https://github.com/bitop-cells/cells-agent#dedicated-three-cpu-worker).
It applies to all managed VMs on that worker. It grants no network
access, runner slots or additional per-VM resources.

Inspection and admission read `cellsproject.slice` under the root of
the cgroup v2 hierarchy. Before starting a managed VM the supervisor
checks the limits again and selects that slice on the transient unit.
The profile requires `cpu.max` of `300000 100000`, at least three
effective CPUs, `memory.max` of `6442450944`, no swap and `pids.max`
of 256. Missing or different limits prevent new placement. Use one
supervisor, a dedicated store and a stable systemd configuration.
Drain and remove all guests before changing either profile.

`./check` covers the limit parser and admission arithmetic. To read
actual kernel limits in a disposable Linux cgroup namespace, give
that namespace the same limits, then run
`cargo test --locked --features three-cpu --lib three_cpu -- --include-ignored`.
The extra test reads the root of its own cgroup namespace. It never
changes the slice or starts a VM.

## Project networking

The project profile requires AMD64 Ubuntu, a fresh disk and the project-capable
guest bundle. Keep the profile disabled during installation. A worker
advertises project capacity only when the supervisor's private managed store
contains a regular, single-link, mode 0600 file named `project.enabled` owned
by the store owner. It contains only the authenticated worker alias with an
optional trailing newline. Install it only after verifying the signed
supervisor, boot image and controller. Its removal or replacement withdraws
active grants. No shared filesystem, TAP device, external resolver or
host TCP port is involved. The guest's extra documentation address on
loopback is for glibc address-family detection.

Only the trusted controller supplies a policy through the existing pinned
worker connection. The worker checks the marker, host, generation, VM socket,
network, running state and expiry of each attachment. It serves a guest's
private DNS questions and directed TCP requests through vsock port 9001.
A permitted destination accepts a host request on vsock port 8002 and
connects to its own loopback service. **A service listening only on localhost
is reachable through an approved rule.** Keep application authentication
enabled. No traffic is inspected for protocol or credentials.

The internal `project-streams` request accepts one to eight distinct grant
keys. It returns only current in-memory grants for this store. A digest
binds the counts to the exact policy and rule order. Each count starts
after the guest acknowledgement and ends when the relay exits. DNS,
pending handshakes and parked links never count. The read skips the
maintenance sweep and never starts a guest command.

RC27 pairs the supervisor and guest helper. Drain project guests before
changing either one. A framed open uses opcode `F` and destination vsock
port 8002. Mixed versions fail before application traffic. After the
acknowledgement each guest sends a two-byte big-endian length followed
by up to 16 KiB of data. Zero marks the end of that direction only.
This lets a server respond after the client finishes sending even when
the [Firecracker bridge](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/devices/virtio/vsock/csm/connection.rs)
cannot convey a one-way socket shutdown. A transport loss before the
marker aborts the stream. The worker counts the frame headers against
the existing byte limits.

One policy covers the group for up to 300 seconds. The worker closes all
paths on withdrawal, a member stop, deletion, generation change, lease
expiry or supervisor exit. A disconnected controller cannot extend a
grant. The monitor tracks the worker approval, VM sockets and local records.
A controller outage alone leaves a same-worker session in place until expiry. After a
worker restart request a new grant after reconciling the previous one.
A stream closes after 45 seconds idle, 32 MiB sent or 128 MiB received.
At most ten streams per source share sixteen worker thread slots with
other relay traffic. DNS and listener discovery have four separate slots.

For a two-worker grant the supervisor binds only its local member and a
private Unix socket in the managed store. The outbound link bridges that
socket to the controller. Each worker checks its own VM attachment and
the one directed rule. Losing a control connection ends the split stream.
The controller can read application bytes. Use application TLS for sensitive
data. A same-worker grant keeps the traffic on that worker.

Run `python3 -B tests/project_app.py` with PostgreSQL 17 on PATH for the
offline web, API and database check. This uses the real worker stream handler
with simulated vsock endpoints. Linux additionally needs unprivileged network
namespaces and iproute2. Before rolling back remove the marker, delete project
Cells and confirm their disks and unit files are gone. An older supervisor
cannot load a project record.
