//! One operator, one local store. All mutations and admission decisions serialize here.
use super::*;
#[cfg(any(target_arch = "aarch64", not(feature = "three-cpu")))]
use cells_core::compute::POOL;
use cells_core::{
    Resources,
    compute::{Launch, label},
};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|x| x.as_secs())
        .map_err(|_| err("clock unavailable"))
}
const GIB: u64 = 1 << 30;
#[cfg(target_arch = "aarch64")]
mod arm_pool;
mod broker;
mod connections;
pub mod egress_sync;
mod gpu;
pub mod image_sync;
#[cfg(feature = "insights")]
mod insights;
#[cfg(feature = "lifecycle")]
mod lifecycle;
mod sdn;
pub use sdn::{
    ScopedDnsHandle, SdnSyncSpec, handle_dns_packet, serve_scoped_dns, serve_scoped_dns_mapped,
};
#[cfg(feature = "secrets")]
mod secrets;
mod storage_dataplane;
mod wg_mesh;
#[cfg(feature = "secrets")]
pub use secrets::provision_secret_check;
#[cfg(feature = "snapshots")]
pub(super) mod snapshots;
#[cfg(feature = "snapshots")]
pub use snapshots::provision_snapshot;
#[cfg(feature = "volumes")]
pub(super) mod volumes;
#[cfg(feature = "volumes")]
pub use volumes::provision_volume;
#[cfg(feature = "insights")]
mod measurement;
#[cfg(any(feature = "previews", feature = "member", feature = "secrets"))]
mod preview_channel;
#[cfg(target_arch = "aarch64")]
use arm_pool::pool;
#[cfg(all(target_arch = "x86_64", not(feature = "three-cpu")))]
fn pool() -> Result<Resources> {
    Ok(POOL)
}
#[cfg(all(target_arch = "x86_64", feature = "three-cpu"))]
fn pool() -> Result<Resources> {
    crate::three_cpu::pool(None)
}
const OWNED: &[&str] = &[
    #[cfg(feature = "secrets")]
    "secret-spent",
    #[cfg(feature = "snapshots")]
    "clean-stop",
    "vsock",
    "vsock_9000",
    "vsock_9001",
    "id",
    "config.json",
    "scratch.ext4",
    "serial.in",
    "serial.out",
    "network.ready",
    "record.json",
];
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    id: String,
    spec: Launch,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    internet_grant: Option<String>,
    expires_at: u64,
    generation: u64,
}

impl Record {
    #[cfg(target_arch = "aarch64")]
    pub(super) fn offline(&self) -> bool {
        self.spec.network == "none"
    }
    pub(super) fn limits(&self) -> Result<(u32, u32, u64, u64, bool)> {
        let r = self.spec.cost();
        let left = self.expires_at.saturating_sub(now()?);
        if left < 3 {
            return Err(err("lease expired or too short to boot"));
        }
        Ok((
            r.vcpu,
            r.memory_mib,
            u64::from(r.scratch_gib) * GIB,
            left,
            self.spec.network == "private",
        ))
    }
    pub(super) fn configure(&self, assets: &Path, config: &mut Value) {
        let r = self.spec.resources;
        config["vsock"] = json!({"guest_cid":3,"uds_path":"vsock"});
        if self.spec.network == "project" {
            let old = config["boot-source"]["boot_args"].as_str().unwrap();
            config["boot-source"]["boot_args"] = json!(format!("{old} cells.project=1"));
        }
        if matches!(self.spec.network.as_str(), "packages" | "internet") {
            let old = config["boot-source"]["boot_args"].as_str().unwrap();
            config["boot-source"]["boot_args"] = json!(format!("{old} cells.packages=1"));
        }
        config["machine-config"] = json!({"vcpu_count":r.vcpu,"mem_size_mib":r.memory_mib});
        if self.spec.image == "ubuntu:24.04" {
            config["drives"].as_array_mut().unwrap().push(json!({"drive_id":"ubuntu","path_on_host":assets.join("ubuntu.gz"),"is_root_device":false,"is_read_only":true}));
        }
        if self.spec.network == "private" {
            config["network-interfaces"] = json!([{"iface_id":"eth0","guest_mac":"02:fc:00:00:00:02","host_dev_name":"celltap"}]);
        }
    }
    pub(super) fn describe(&self, report: &mut Value) {
        let r = self.spec.resources;
        let fields = json!({"id":self.id,"name":self.spec.name,"image":self.spec.image,"generation":self.generation,"vcpu":r.vcpu,"memory_mib":r.memory_mib,"disk_mib":r.scratch_gib*1024,"expires_at":self.expires_at,"network":self.spec.network,"max_run_seconds":self.spec.lease_seconds});
        report
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
    }
}

fn persist(dir: &Path, r: &Record) -> Result<()> {
    let tmp = dir.join("record.tmp");
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(&serde_json::to_vec(r)?)?;
    f.sync_all()?;
    fs::rename(tmp, dir.join("record.json"))?;
    File::open(dir)?.sync_all()
}
fn managed_id(id: &str) -> bool {
    id.strip_prefix("c-").is_some_and(valid)
}
fn load(base: &Path, id: &str) -> Result<Pilot> {
    if !managed_id(id) {
        return Err(err("expected full managed Cell ID"));
    }
    let dir = base.join(id);
    if dir.canonicalize()? != dir {
        return Err(err("unexpected Cell path"));
    }
    let r: Record = serde_json::from_slice(&fs::read(dir.join("record.json"))?)?;
    r.spec.validate().map_err(err)?;
    if r.id != id || fs::read_to_string(dir.join("id"))? != id {
        return Err(err("Cell identity mismatch"));
    }
    Ok(Pilot {
        base: base.into(),
        id: id.into(),
        record: Some(r),
    })
}
fn inventory(base: &Path) -> Result<Vec<Pilot>> {
    let mut items = Vec::new();
    for e in fs::read_dir(base)? {
        let n = e?.file_name();
        let id = n.to_string_lossy();
        if id.starts_with("c-") {
            items.push(load(base, &id)?)
        }
    }
    items.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(items)
}

impl Pilot {
    fn record(&self) -> &Record {
        self.record.as_ref().expect("managed Cell")
    }
    fn deleting(&self) -> bool {
        self.dir().join("deleting").exists()
    }
    fn begin_delete(&self) -> Result<Value> {
        let _ = connections::withdraw(&self.id);
        File::create(self.dir().join("deleting"))?.sync_all()?;
        File::open(self.dir())?.sync_all()?;
        self.delete()
    }
    pub(super) fn finish_delete(&self) -> Result<Value> {
        if !self.deleting() || !self.absent()? || load(&self.base, &self.id)?.id != self.id {
            return Err(err("cannot verify teardown"));
        }
        let dir = self.dir();
        check_files(&dir)?;
        let target = self.base.join(format!("gc-{}", self.id));
        if target.try_exists()? {
            return Err(err("pending cleanup"));
        }
        #[cfg(feature = "volumes")]
        volumes::release(self)?;
        let _ = gpu::release_cell(&self.base, &self.id);
        fs::rename(&dir, &target)?;
        File::open(&self.base)?.sync_all()?;
        cleanup(&target)?;
        File::open(&self.base)?.sync_all()?;
        if dir.try_exists()? || target.try_exists()? || !self.absent()? {
            return Err(err("teardown incomplete"));
        }
        Ok(json!({"id":self.id,"state":"deleted","disk_removed":true,"unit_removed":true}))
    }
    fn newly_created(&self) -> Result<Value> {
        let result = self.observed()?;
        if now()? >= self.record().expires_at {
            self.begin_delete()?;
            return Err(err("lease expired during creation"));
        }
        Ok(result)
    }
    fn observed(&self) -> Result<Value> {
        let mut view = self.status()?;
        self.record().describe(&mut view);
        if self.deleting() {
            view["state"] = json!("deleting")
        }
        Ok(view)
    }
    fn guest(&self, op: &str, rest: &[&str]) -> Result<Value> {
        let peer = std::os::unix::net::UnixStream::connect(self.dir().join("vsock"))?;
        peer.set_read_timeout(Some(Duration::from_secs(5)))?;
        peer.set_write_timeout(Some(Duration::from_secs(5)))?;
        self.exchange_guest(peer, op, rest)
    }

    fn exchange_guest(
        &self,
        mut peer: impl Read + Write,
        op: &str,
        rest: &[&str],
    ) -> Result<Value> {
        peer.write_all(b"CONNECT 8000\n")?;
        let mut ack = vec![];
        for _ in 0..32 {
            let mut c = [0];
            peer.read_exact(&mut c)?;
            if c[0] == b'\n' {
                break;
            }
            ack.push(c[0])
        }
        if !ack.starts_with(b"OK ") {
            return Err(err("guest channel unavailable"));
        }
        let mut args = vec![op];
        args.extend_from_slice(rest);
        let data = serde_json::to_vec(&args)?;
        peer.write_all(&(data.len() as u32).to_be_bytes())?;
        peer.write_all(&data)?;
        let mut size = [0; 4];
        peer.read_exact(&mut size)?;
        let n = u32::from_be_bytes(size) as usize;
        if n > 98304 {
            return Err(err("oversized guest response"));
        }
        let mut bytes = vec![0; n];
        peer.read_exact(&mut bytes)?;
        let mut reply: Value = serde_json::from_slice(&bytes)?;
        if !reply.is_object() || reply.get("error").is_some() {
            return Err(err("guest rejected transfer or terminal action"));
        }
        reply["id"] = json!(self.id);
        Ok(reply)
    }
    #[cfg(any(feature = "previews", feature = "member"))]
    fn timed_guest(&self, op: &str, rest: &[&str], expires: u64) -> Result<Value> {
        let remaining = || {
            let current = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| err("clock unavailable"))?;
            Duration::from_secs(expires)
                .checked_sub(current)
                .filter(|d| !d.is_zero())
                .ok_or_else(|| err("guest access expired"))
        };
        let now = Instant::now();
        let end = now + remaining()?.min(Duration::from_secs(120));
        let until = end.min(now + Duration::from_secs(4));
        let exchange = |command: &str, args: &[&str]| {
            let peer = preview_channel::Channel::connect(&self.dir().join("vsock"), until)?;
            self.exchange_guest(peer, command, args)
        };
        // Charge both exchanges against one monotonic budget. The guest
        // measures from its earlier boot clock sample, including transit.
        let stamp = exchange(&format!("{op}-clock"), &[])?;
        let ms = stamp["uptime_ms"]
            .as_u64()
            .ok_or_else(|| err("guest clock unavailable"))?;
        let deadline = |limit: Instant| {
            let left = remaining()?
                .min(limit.saturating_duration_since(Instant::now()))
                .as_millis() as u64;
            ms.checked_add(left)
                .filter(|_| left > 0)
                .map(|x| x.to_string())
                .ok_or_else(|| err("guest access expired"))
        };
        let reply = match (op, rest) {
            #[cfg(feature = "previews")]
            ("app-preview", [port]) => exchange(
                op,
                &[
                    port,
                    &deadline(until.min(Instant::now() + Duration::from_secs(2)))?,
                ],
            )?,
            #[cfg(feature = "member")]
            ("member", args) => {
                let frame = deadline(until)?;
                let hard = deadline(end)?;
                let mut wire = vec![frame.as_str(), hard.as_str()];
                wire.extend_from_slice(args);
                exchange(op, &wire)?
            }
            _ => return Err(err("invalid guest operation")),
        };
        remaining()?;
        if Instant::now() >= until {
            return Err(err("guest request timed out"));
        }
        Ok(reply)
    }

    fn boot(&mut self) -> Result<Value> {
        self.boot_if(|| Ok(()))
    }
    fn boot_if(&mut self, check: impl Fn() -> Result<()>) -> Result<Value> {
        if self.deleting() {
            return Err(err("not stopped"));
        }
        self.boot_stopped(check)?;
        self.observed()
    }
    // Callers either verified normal admission or own a freshly staged clone
    // with a durable rollback marker, under the same store lock.
    fn boot_stopped(&mut self, check: impl Fn() -> Result<()>) -> Result<()> {
        let dir = self.dir();
        if !self.absent()? {
            return Err(err("not stopped"));
        }
        broker::check_policy(self)?;
        #[cfg(feature = "volumes")]
        volumes::check_boot(self)?;
        check()?;
        #[cfg(feature = "snapshots")]
        snapshots::invalidate(self)?;
        let r = self.record.as_mut().unwrap();
        r.generation += 1;
        #[cfg(not(feature = "volumes"))]
        persist(&dir, r)?;
        for name in ["vsock", "vsock_9000", "vsock_9001"] {
            let sock = dir.join(name);
            if let Ok(meta) = sock.symlink_metadata() {
                if !meta.file_type().is_socket() {
                    return Err(err("unexpected socket file"));
                }
                fs::remove_file(sock)?;
            }
        }
        self.start_if(|| {
            check()?;
            // In a volume-enabled build, preflight the canonical VM
            // configuration, sockets and boot assets before publication.
            #[cfg(feature = "volumes")]
            {
                self.record().limits()?;
                persist(&dir, self.record())?;
                check()?;
            }
            Ok(())
        })?;
        if let Err(e) = broker::ensure(self, true) {
            self.force_stop()?;
            return Err(e);
        }
        Ok(())
    }
}

// Interrupted stages have never booted. GC directories are renamed only after
// verifying unit absence. Never recursively erase unknown entries.
fn check_files(dir: &Path) -> Result<()> {
    if dir.canonicalize()? != dir {
        return Err(err("unsafe path"));
    }
    for e in fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name();
        let n = name.to_string_lossy();
        if (!OWNED.contains(&n.as_ref()) && n != "record.tmp" && n != "deleting")
            || e.file_type()?.is_dir()
        {
            return Err(err("unknown Cell residue; operator inspection required"));
        }
    }
    Ok(())
}
fn cleanup(dir: &Path) -> Result<()> {
    check_files(dir)?;
    for e in fs::read_dir(dir)? {
        fs::remove_file(e?.path())?
    }
    fs::remove_dir(dir)
}
fn sweep(base: &Path) -> Result<()> {
    let mut failed = false;
    for entry in fs::read_dir(base)? {
        let e = entry?;
        let name = e.file_name();
        let n = name.to_string_lossy();
        let result: Result<()> = (|| {
            if let Some(id) = n
                .strip_prefix("gc-")
                .or_else(|| n.strip_prefix("new-"))
                .filter(|s| managed_id(s))
            {
                let cell = Pilot {
                    base: base.into(),
                    id: id.into(),
                    record: None,
                };
                if !cell.absent()? {
                    return Err(err("unexpected unit during recovery"));
                }
                cleanup(&e.path())?;
            } else if n.starts_with("c-") {
                let cell = load(base, &n)?;
                if cell.deleting() || cell.record().expires_at <= now()? {
                    cell.begin_delete()?;
                } else {
                    broker::ensure(&cell, false)?;
                }
            }
            Ok(())
        })();
        if result.is_err() {
            failed = true
        }
    }
    if failed {
        return Err(err("one or more allocations need reconciliation"));
    }
    Ok(())
}
fn number(cmd: &mut Command) -> Result<u64> {
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(err("capacity unavailable"));
    }
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .last()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| err("capacity unavailable"))
}
#[cfg(any(test, target_arch = "aarch64"))]
fn scratch_limit(logical: u32, free_bytes: u64, existing_blocks: u64) -> u32 {
    // df excludes the blocks already allocated to a stopped disk. Those
    // blocks stay in place when restarting. Charge only its remaining growth.
    let usable = free_bytes.saturating_add(existing_blocks.saturating_mul(512));
    (usable / GIB).saturating_sub(1).min(logical.into()) as u32
}

#[test]
fn restarting_a_sparse_disk_does_not_charge_written_blocks_twice() {
    assert_eq!(scratch_limit(48, 26 * GIB, 20 * GIB / 512), 45);
    assert_eq!(scratch_limit(48, 26 * GIB, 0), 25);
    assert_eq!(scratch_limit(12, 26 * GIB, 20 * GIB / 512), 12);
    assert_eq!(scratch_limit(48, GIB / 2, 0), 0);
}

fn capacity(base: &Path, skip: Option<&str>, pool: Resources) -> Result<(Resources, bool)> {
    #[cfg(target_arch = "aarch64")]
    let mut existing_blocks = 0;
    let mut free = pool;
    #[cfg(feature = "volumes")]
    volumes::reserve(base, &mut free)?;
    #[cfg(feature = "snapshots")]
    snapshots::reserve(base, &mut free)?;
    let mut present = true;
    for cell in inventory(base)? {
        let mut cost = cell.record().spec.cost();
        if cell.deleting() {
            present = false
        }
        if cell.absent()? && !cell.deleting() {
            cost.vcpu = 0;
            cost.memory_mib = 0
        }
        if Some(cell.id.as_str()) == skip {
            #[cfg(target_arch = "aarch64")]
            {
                existing_blocks = cell.dir().join("scratch.ext4").symlink_metadata()?.blocks();
            }
            cost.scratch_gib = 0
        }
        free = free.checked_sub(cost).ok_or_else(|| err("over budget"))?;
    }
    for snap in snapshots(base)? {
        free.scratch_gib = free
            .scratch_gib
            .checked_sub(snap.spec.resources.scratch_gib)
            .ok_or_else(|| err("snapshot budget exceeded"))?;
    }
    let mem = fs::read_to_string("/proc/meminfo")?
        .lines()
        .find_map(|l| {
            l.strip_prefix("MemAvailable:")?
                .split_whitespace()
                .next()?
                .parse::<u32>()
                .ok()
        })
        .ok_or_else(|| err("MemAvailable missing"))?
        / 1024;
    let disk = number(
        Command::new("/usr/bin/df")
            .args(["--output=avail", "-B1"])
            .arg(base),
    )?;
    // The ARM store is a dedicated, preallocated 48 GiB filesystem.
    // Keep 1 GiB for metadata and serial logs. The shared x86 volume
    // retains its existing 64 GiB headroom check.
    #[cfg(target_arch = "aarch64")]
    let disk_ready = {
        free.scratch_gib = scratch_limit(free.scratch_gib, disk, existing_blocks);
        base.metadata()?.dev()
            != base
                .parent()
                .ok_or_else(|| err("no parent"))?
                .metadata()?
                .dev()
            && disk >= GIB
    };
    #[cfg(target_arch = "x86_64")]
    let disk_ready = disk >= 64 * GIB;
    #[cfg(target_arch = "aarch64")]
    let headroom = arm_pool::headroom(pool, free);
    #[cfg(target_arch = "x86_64")]
    let headroom = 4096;
    let accepting = present
        && !base.join("drain").try_exists()?
        && Path::new("/dev/kvm").exists()
        && disk_ready
        && mem >= headroom;
    free.memory_mib = free.memory_mib.min(mem.saturating_sub(headroom));
    Ok((free, accepting))
}
fn admit(base: &Path, spec: &Launch, existing: Option<&str>) -> Result<()> {
    spec.validate().map_err(err)?;
    #[cfg(target_arch = "aarch64")]
    if spec.network != "none" {
        return Err(err("this host requires network none"));
    }
    if spec.network == "project" {
        connections::enabled(base)?;
    }
    let (available, accepting) = capacity(base, existing, pool()?)?;
    if !accepting {
        return Err(err("host drained or under pressure"));
    }
    if available.checked_sub(spec.cost()).is_none() {
        return Err(err("insufficient host capacity"));
    }
    Ok(())
}
fn create(base: &Path, spec: Launch, source: Option<&Path>) -> Result<Pilot> {
    if source.is_some() && matches!(spec.network.as_str(), "internet" | "project") {
        return Err(err("network requires a fresh Ubuntu disk"));
    }
    let size = u64::from(spec.resources.scratch_gib) * GIB;
    create_with(
        base,
        spec,
        |disk| {
            if let Some(source) = source {
                copy_disk(source, disk)
            } else {
                File::create_new(disk)?.set_len(size)?;
                checked(
                    Command::new("/usr/sbin/mkfs.ext4")
                        .args(["-q", "-F", "-m", "0"])
                        .arg(disk),
                )
            }
        },
        |_| Ok(()),
    )
}

fn create_with(
    base: &Path,
    spec: Launch,
    initialize: impl FnOnce(&Path) -> Result<()>,
    before_publish: impl FnOnce(&Path) -> Result<()>,
) -> Result<Pilot> {
    admit(base, &spec, None)?;
    if inventory(base)?
        .iter()
        .any(|cell| cell.record().spec.name == spec.name)
    {
        return Err(err("name in use"));
    }
    let id = format!("c-{}", nonce()?);
    let expires_at = now()? + u64::from(spec.lease_seconds);
    let rec = Record {
        internet_grant: broker::grant(base, &spec, expires_at)?,
        id: id.clone(),
        spec,
        expires_at,
        generation: 0,
    };
    let cell = Pilot {
        base: base.into(),
        id,
        record: Some(rec),
    };
    let dir = base.join(format!("new-{}", cell.id));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let result = (|| {
        fs::write(dir.join("id"), &cell.id)?;
        fs::write(dir.join("config.json"), cell.config().to_string())?;
        let disk = dir.join("scratch.ext4");
        initialize(&disk)?;
        #[cfg(feature = "snapshots")]
        if base.join("agent-snapshot").try_exists()? {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&disk, fs::Permissions::from_mode(0o600))?;
        }
        #[cfg(target_arch = "aarch64")]
        reserve_disk(&disk)?;
        File::open(&disk)?.sync_all()?;
        checked(Command::new("/usr/bin/mkfifo").arg(dir.join("serial.in")))?;
        persist(&dir, cell.record())?;
        if now()? >= expires_at {
            return Err(err("lease expired during disk preparation"));
        }
        before_publish(&dir)?;
        fs::rename(&dir, cell.dir())?;
        File::open(base)?.sync_all()
    })();
    if result.is_err() && dir.try_exists()? {
        cleanup(&dir)?
    }
    result?;
    Ok(cell)
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    name: String,
    spec: Launch,
    source: String,
}
fn snapshots(base: &Path) -> Result<Vec<Snapshot>> {
    let mut items = Vec::new();
    for entry in fs::read_dir(base.join("snapshots"))? {
        let e = entry?;
        let dir = e.path();
        if dir.canonicalize()? != dir {
            return Err(err("invalid snapshot path"));
        }
        let s: Snapshot = serde_json::from_slice(&fs::read(dir.join("record.json"))?)?;
        if !label(&s.name) || dir.file_name() != Some(s.name.as_ref()) {
            return Err(err("invalid snapshot"));
        }
        s.spec.validate().map_err(err)?;
        items.push(s)
    }
    Ok(items)
}
// Back every byte before handing the disk to a guest. A later write to
// a previously sparse block must never consume a neighbour's reservation.
#[cfg(target_arch = "aarch64")]
fn reserve_disk(path: &Path) -> Result<()> {
    let bytes = path.symlink_metadata()?.len();
    checked(
        Command::new("/usr/bin/fallocate")
            .arg("--length")
            .arg(bytes.to_string())
            .arg(path),
    )
}

fn copy_disk(src: &Path, dst: &Path) -> Result<()> {
    if !src.symlink_metadata()?.is_file() || dst.try_exists()? {
        return Err(err("invalid disk"));
    }
    checked(
        Command::new("/usr/bin/cp")
            .args(["--reflink=auto", "--sparse=always", "--"])
            .arg(src)
            .arg(dst),
    )?;
    File::open(dst)?.sync_all()
}
fn snapshot(cell: &Pilot, name: &str) -> Result<Value> {
    #[cfg(feature = "volumes")]
    if volumes::attached(cell)? {
        return Err(err("detach the volume before taking a snapshot"));
    }
    if !label(name) || !cell.absent()? || cell.deleting() {
        return Err(err("use a valid snapshot name and stopped Cell"));
    }
    let spec = &cell.record().spec;
    if matches!(spec.network.as_str(), "internet" | "project") {
        return Err(err("network snapshots are not supported"));
    }
    let (available, accepting) = capacity(&cell.base, None, pool()?)?;
    if !accepting || available.scratch_gib < spec.resources.scratch_gib {
        return Err(err("snapshot not admitted"));
    }
    let target = cell.base.join("snapshots").join(name);
    if target.try_exists()? {
        return Err(err("snapshot exists"));
    }
    let tmp = cell.base.join(format!("new-c-{}", nonce()?));
    fs::DirBuilder::new().mode(0o700).create(&tmp)?;
    let result = (|| {
        copy_disk(&cell.dir().join("scratch.ext4"), &tmp.join("scratch.ext4"))?;
        let data = json!({"name":name,"spec":spec,"source":cell.id});
        #[cfg(target_arch = "aarch64")]
        reserve_disk(&tmp.join("scratch.ext4"))?;
        fs::write(tmp.join("record.json"), serde_json::to_vec(&data)?)?;
        File::open(tmp.join("record.json"))?.sync_all()?;
        if now()? >= cell.record().expires_at {
            return Err(err("expired during snapshot"));
        }
        fs::rename(&tmp, target)?;
        Ok(data)
    })();
    if result.is_err() && tmp.try_exists()? {
        cleanup(&tmp)?
    }
    result
}

impl Pilot {
    // A per-unit network namespace is created by systemd. Never modify the
    // host namespace. A TAP and its routes disappear with this unit.
    fn netns(&self) -> Result<String> {
        use std::os::unix::fs::MetadataExt;
        let pid = self
            .property("MainPID")?
            .parse::<u32>()
            .map_err(|_| err("invalid PID"))?;
        if pid < 2 {
            return Err(err("no live unit"));
        }
        let cg = fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
        if !cg.trim_end().ends_with(&format!("/{}", self.unit())) {
            return Err(err("wrong cgroup"));
        }
        let ns = format!("/proc/{pid}/ns/net");
        if fs::metadata(&ns)?.ino() == fs::metadata("/proc/self/ns/net")?.ino() {
            return Err(err("expected private namespace"));
        }
        Ok(format!("--net={ns}"))
    }
    #[cfg(target_arch = "x86_64")]
    pub(super) fn prepare_network(&self, uid: u32) -> Result<()> {
        let ns = self.netns()?;
        for args in [
            &[
                "tuntap",
                "add",
                "dev",
                "celltap",
                "mode",
                "tap",
                "user",
                &uid.to_string(),
            ][..],
            &["address", "add", "192.0.2.1/30", "dev", "celltap"],
            &["link", "set", "dev", "celltap", "up"],
        ] {
            checked(
                Command::new("/usr/bin/sudo")
                    .args(["-n", "/usr/bin/nsenter", &ns, "--", "/usr/sbin/ip"])
                    .args(args),
            )?;
        }
        File::create_new(self.dir().join("network.ready"))?;
        Ok(())
    }
    fn fetch(&self, port: &str) -> Result<Value> {
        if self.record().spec.network != "private" {
            return Err(err("private network required"));
        }
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| err("invalid port"))?;
        let uid = self.dir().metadata()?.uid();
        let gid = self.dir().metadata()?.gid();
        if uid == 0 {
            return Err(err("unexpected root owner"));
        }
        let out = Command::new("/usr/bin/sudo")
            .args([
                "-n",
                "/usr/bin/nsenter",
                &self.netns()?,
                "--",
                "/usr/bin/setpriv",
                &format!("--reuid={uid}"),
                &format!("--regid={gid}"),
                "--clear-groups",
                "--no-new-privs",
                "/usr/bin/curl",
                "-q",
                "--noproxy",
                "*",
                "--max-time",
                "4",
                "--max-filesize",
                "65536",
                "-fsS",
                &format!("http://192.0.2.2:{port}/"),
            ])
            .output()?;
        if !out.status.success() {
            return Err(err("guest HTTP request failed"));
        }
        Ok(json!({"id":self.id,"body":String::from_utf8_lossy(&out.stdout)}))
    }
}

pub fn dispatch(base: &Path, args: &[&str]) -> Result<Value> {
    if base.canonicalize()? != base
        || !base
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(b))
    {
        return Err(err("bad store path"));
    }
    // Refuse an older or unconfigured controller that omitted ARM placement.
    #[cfg(target_arch = "aarch64")]
    let args = match args {
        ["create" | "run" | "clone", ..] => args
            .strip_suffix(&["--arch", "arm64"])
            .ok_or_else(|| err("explicit ARM64 placement required"))?,
        _ => args,
    };
    let guard = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(base.join("lock"))?;
    guard.try_lock().map_err(|_| err("host busy"))?;
    #[cfg(feature = "secrets")]
    if let Some(result) = secrets::gate(base, args)? {
        return Ok(result);
    }
    #[cfg(not(feature = "secrets"))]
    match base.join("secret-check.json").symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        _ => return Err(err("store requires secret check support")),
    }
    #[cfg(not(feature = "snapshots"))]
    match base.join("agent-snapshot").symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        _ => return Err(err("store requires snapshot support")),
    }
    #[cfg(not(feature = "volumes"))]
    match base.join("volume").symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        _ => return Err(err("store requires volume support")),
    }
    if args.first().is_some_and(|verb| verb.starts_with("volume-")) {
        #[cfg(feature = "volumes")]
        return volumes::dispatch(base, args);
        #[cfg(not(feature = "volumes"))]
        return Err(err("volumes not enabled"));
    }
    if let ["project-close", key] = args {
        return connections::close(key);
    }
    if let ["project-streams", keys @ ..] = args {
        return connections::streams(base, keys);
    }
    if let ["wg-status"] = args {
        return wg_mesh::status(base);
    }
    if let ["wg-sync", spec_json] = args {
        return wg_mesh::sync(base, spec_json);
    }
    if let ["vol-create", spec_json] = args {
        return storage_dataplane::vol_create(base, spec_json);
    }
    if let ["vol-delete", spec_json] = args {
        return storage_dataplane::vol_delete(base, spec_json);
    }
    if let ["vol-snapshot", spec_json] = args {
        return storage_dataplane::vol_snapshot(base, spec_json);
    }
    if let ["vol-snapshot-delete", spec_json] = args {
        return storage_dataplane::vol_snapshot_delete(base, spec_json);
    }
    if let ["vol-restore", spec_json] = args {
        return storage_dataplane::vol_restore(base, spec_json);
    }
    if let ["orphan-scan"] = args {
        return storage_dataplane::orphan_scan(base);
    }
    if let ["orphan-reclaim", path] = args {
        return storage_dataplane::orphan_reclaim(base, path);
    }
    if let ["egress-status"] = args {
        return egress_sync::status(base);
    }
    if let ["egress-sync", payload_json] = args {
        return egress_sync::sync(base, payload_json);
    }
    if let ["gpu-inventory"] = args {
        return gpu::inventory(base);
    }
    if let ["gpu-claim", cell_id, device_id, rest @ ..] = args {
        return gpu::claim(base, cell_id, device_id, rest);
    }
    if let ["gpu-release", cell_id, rest @ ..] = args {
        return gpu::release(base, cell_id, rest);
    }
    if let ["gpu-reconcile", active @ ..] = args {
        return gpu::reconcile(base, active);
    }
    if let ["sdn-status"] = args {
        return sdn::status(base);
    }
    if let ["sdn-sync", spec_json] = args {
        return sdn::sync(base, spec_json);
    }
    if let ["image-inventory"] = args {
        return image_sync::inventory(base);
    }
    if let ["image-sync", spec_json] = args {
        return image_sync::sync(base, spec_json);
    }
    if let ["image-prune", id] = args {
        return image_sync::prune(base, id);
    }
    // One generation-bound observation never triggers host-wide cleanup.
    // The supervisor still reconciles leases on its independent cadence.
    #[cfg(feature = "insights")]
    if let ["stats", reference, "bounded-v1"] = args {
        return insights::sample(base, reference);
    }
    // Reject malformed or unsupported versions before sweep can mutate the store.
    #[cfg(feature = "lifecycle")]
    if let ["status" | "start" | "stop" | "delete", _, _, ..] = args {
        return lifecycle::dispatch(base, args);
    }
    let health = sweep(base);
    let healthy = health.is_ok();
    if !matches!(
        args,
        ["list"] | ["delete", _] | ["inspect"] | ["drain"] | ["stop", _]
    ) {
        health?;
    }
    match args {
        #[cfg(feature = "snapshots")]
        ["snapshot-v1", ..] => snapshots::dispatch(base, args),
        ["project-open", key, policy] => connections::open(base, key, policy),
        ["project-split", key, policy] => connections::open_split(base, key, policy),
        ["reconcile"] => Ok(json!({"ok":true})),
        ["drain"] => {
            File::create(base.join("drain"))?;
            Ok(json!({"draining":true}))
        }
        ["resume"] => {
            if base.join("drain").try_exists()? {
                fs::remove_file(base.join("drain"))?
            }
            Ok(json!({"draining":false}))
        }
        ["inspect"] => {
            let pool = pool()?;
            let (available, accepting) = capacity(base, None, pool)?;
            let hostname = fs::read_to_string("/proc/sys/kernel/hostname")?;
            let mut view = json!({
                "hostname":hostname.trim(),"pool":pool,"available":available,
                "accepting":accepting && healthy,"runtime":"firecracker",
                "supports":["microvm"],"draining":base.join("drain").try_exists()?
            });
            if let Ok((host, _)) = connections::enabled(base) {
                view["project_host"] = json!(host);
            }
            view["cells"] = json!(inventory(base)?.len());
            #[cfg(target_arch = "aarch64")]
            if let Some(hardware) = arm_pool::hardware(hostname.trim()) {
                view["hardware"] = hardware;
            }
            Ok(view)
        }
        ["list"] if !healthy => Err(err("cleanup pending; cannot certify full inventory")),
        ["list"] => Ok(json!(
            inventory(base)?
                .iter()
                .map(Pilot::observed)
                .collect::<Result<Vec<_>>>()?
        )),
        ["image", "list"] => Ok(json!(["busybox", "ubuntu:24.04"])),
        ["snapshot", "list"] => Ok(json!(snapshots(base)?)),
        ["snapshot", "delete", name] if label(name) => {
            let dir = base.join("snapshots").join(name);
            check_files(&dir)?;
            let gc = base.join(format!("gc-c-{}", nonce()?));
            fs::rename(dir, &gc)?;
            cleanup(&gc)?;
            Ok(json!({"snapshot":name,"state":"deleted"}))
        }
        ["clone", snap, name, flags @ ..] if label(snap) => {
            let mut s = snapshots(base)?
                .into_iter()
                .find(|s| s.name == *snap)
                .ok_or_else(|| err("no snapshot"))?;
            s.spec.name = name.to_string();
            if !flags.is_empty() || snap.starts_with("img-") {
                let options = Launch::parse(name, flags).map_err(err)?;
                let mut explicit = std::collections::BTreeSet::new();
                for pair in flags.as_chunks::<2>().0 {
                    if !matches!(pair[0], "--cpu" | "--memory" | "--network" | "--ttl") {
                        return Err(err("image disk and base OS are immutable"));
                    }
                    explicit.insert(pair[0]);
                }
                if explicit.contains("--cpu") {
                    s.spec.resources.vcpu = options.resources.vcpu;
                }
                if explicit.contains("--memory") {
                    s.spec.resources.memory_mib = options.resources.memory_mib;
                }
                s.spec.network = options.network;
                s.spec.lease_seconds = options.lease_seconds;
                s.spec.validate().map_err(err)?;
            }
            create(
                base,
                s.spec,
                Some(&base.join("snapshots").join(snap).join("scratch.ext4")),
            )?
            .newly_created()
        }
        [cmd @ ("create" | "run"), name, flags @ ..] => {
            let spec = Launch::parse(name, flags).map_err(err)?;
            let mut cell = create(base, spec, None)?;
            if *cmd == "run" {
                cell.boot().map_err(|e| {
                    io::Error::other(format!("{} boot failed; inspect list: {e}", cell.id))
                })
            } else {
                cell.newly_created()
            }
        }
        [cmd, reference, rest @ ..] if reference.starts_with("c-") => {
            let (id, generation) = reference
                .split_once('@')
                .map_or((*reference, None), |(id, g)| (id, Some(g)));
            let mut cell = load(base, id)?;
            if let Some(token) = generation
                && token.parse::<u64>().ok() != Some(cell.record().generation)
            {
                return Err(err("stale Cell generation"));
            }
            if *cmd == "delete" && rest.is_empty() {
                return cell.begin_delete();
            }
            if cell.deleting() || cell.record().expires_at <= now()? {
                return Err(err("expired or deleting"));
            }
            let result = match (*cmd, rest) {
                ("status", []) => cell.observed(),
                ("stats", []) => cell.stats(),
                ("start", []) => {
                    admit(base, &cell.record().spec, Some(id))?;
                    cell.boot()
                }
                ("stop", []) => {
                    let _ = connections::withdraw(id);
                    let _ = gpu::release_cell(base, id);
                    cell.stop()?;
                    if matches!(cell.record().spec.network.as_str(), "internet" | "packages") {
                        // The VMM has exited. Invalidate the monitor even if
                        // Firecracker left its side of the socket on disk.
                        match fs::remove_file(cell.dir().join("vsock_9000")) {
                            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                            _ => (),
                        }
                    }
                    cell.observed()
                }
                ("exec", [code]) => cell.exec(code),
                (op @ ("put" | "get" | "tty"), rest) if generation.is_some() => {
                    cell.guest(op, rest)
                }
                #[cfg(feature = "previews")]
                ("app-preview", [port, expires])
                    if cell.record().spec.network == "none"
                        && cell.record().spec.image == "ubuntu:24.04"
                        && cell.record().generation > 0
                        && generation
                            .is_some_and(|g| g == cell.record().generation.to_string())
                        && port
                            .parse::<u16>()
                            .is_ok_and(|n| n >= 1024 && n != 3128 && n.to_string() == *port) =>
                {
                    let deadline = expires.parse::<u64>().map_err(|_| err("invalid preview"))?;
                    let current = now()?;
                    if deadline.to_string() != *expires
                        || deadline <= current
                        || deadline > cell.record().expires_at
                        || deadline > current.saturating_add(65)
                    {
                        return Err(err("invalid preview expiry"));
                    }
                    cell.timed_guest("app-preview", &[port], deadline)
                }
                #[cfg(feature = "member")]
                ("member", [expires, args @ ..])
                    if cell.record().spec.network == "none"
                        && cell.record().spec.image == "ubuntu:24.04"
                        && cell.record().generation > 0
                        && generation
                            .is_some_and(|g| g == cell.record().generation.to_string())
                        && matches!(
                            args,
                            ["file" | "entries" | "drop", _]
                                | ["agent-read", _, _]
                                | ["agent-open" | "agent-input", _, _, _]
                                | ["agent-resize", _, _, _, _]
                        ) =>
                {
                    let deadline = expires
                        .parse::<u64>()
                        .map_err(|_| err("invalid member expiry"))?;
                    let current = now()?;
                    if deadline.to_string() != *expires
                        || deadline <= current
                        || deadline > cell.record().expires_at
                        || deadline > current.saturating_add(125)
                    {
                        return Err(err("invalid member expiry"));
                    }
                    cell.timed_guest("member", args, deadline)
                }
                ("fetch", [port]) => cell.fetch(port),
                ("snapshot", [name]) => snapshot(&cell, name),
                _ => Err(err("invalid operation")),
            };
            if now()? >= cell.record().expires_at {
                cell.begin_delete()?;
                return Err(err("lease expired"));
            }
            result
        }
        _ => Err(err("invalid managed operation")),
    }
}
