use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Command,
    thread::sleep,
    time::{Duration, Instant},
};

type Result<T> = io::Result<T>;
fn err(message: &str) -> io::Error {
    io::Error::other(message)
}
fn checked(cmd: &mut Command) -> Result<()> {
    if !cmd.status()?.success() {
        return Err(err("host command failed"));
    }
    Ok(())
}
fn nonce() -> Result<String> {
    let mut bytes = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}
fn valid(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(target_arch = "aarch64")]
mod arm;
pub mod managed;
#[cfg(target_arch = "x86_64")]
const BOOT: &str = "console=ttyS0,115200 reboot=k panic=1 pci=off random.trust_cpu=on i8042.noaux i8042.nomux i8042.nopnp i8042.dumbkbd loglevel=3";
#[cfg(target_arch = "aarch64")]
const BOOT: &str = "console=ttyS0,115200 panic=1 pci=off random.trust_cpu=on loglevel=3";

struct Pilot {
    base: PathBuf,
    id: String,
    record: Option<managed::Record>,
}

impl Pilot {
    fn unit(&self) -> String {
        format!("bitop-cell-{}.service", self.id)
    }
    fn dir(&self) -> PathBuf {
        self.base.join(if self.record.is_some() {
            &self.id
        } else {
            "slot"
        })
    }
    fn assets(&self) -> PathBuf {
        #[cfg(target_arch = "aarch64")]
        return PathBuf::from("/opt/bitop-cells/arm64");
        #[cfg(target_arch = "x86_64")]
        self.base.join("assets")
    }
    fn config(&self) -> Value {
        let assets = self.assets();
        let mut config = json!({
            "boot-source":{
                "kernel_image_path":assets.join("vmlinux"),
                "initrd_path":assets.join("initrd.gz"),
                "boot_args":BOOT
            },
            "drives":[{"drive_id":"work","path_on_host":self.dir().join("scratch.ext4"),"is_root_device":false,"is_read_only":false}],
            "machine-config":{"vcpu_count":1,"mem_size_mib":512}
        });
        if let Some(record) = &self.record {
            record.configure(&assets, &mut config);
        }
        config
    }
    fn create(base: &Path) -> Result<Self> {
        let cell = Self {
            base: base.to_owned(),
            id: nonce()?,
            record: None,
        };
        if cell.dir().try_exists()? {
            return Err(err("slot occupied; use cells-ctl list"));
        }
        let dir = base.join(format!("new-{}", cell.id));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let result = (|| {
            fs::write(dir.join("id"), &cell.id)?;
            fs::write(dir.join("config.json"), cell.config().to_string())?;
            let disk = dir.join("scratch.ext4");
            File::create_new(&disk)?.set_len(256 * 1024 * 1024)?;
            checked(
                Command::new("/usr/sbin/mkfs.ext4")
                    .args(["-q", "-F", "-m", "0"])
                    .arg(disk),
            )?;
            checked(Command::new("/usr/bin/mkfifo").arg(dir.join("serial.in")))?;
            fs::rename(&dir, cell.dir())
        })();
        if result.is_err() {
            fs::remove_dir_all(&dir)?;
        }
        result?;
        Ok(cell)
    }
    fn load(base: &Path) -> Result<Self> {
        let path = base.join("slot");
        if !path.try_exists()? {
            return Err(err("no Cell in this slot"));
        }
        if path.canonicalize()? != path {
            return Err(err("unexpected slot path"));
        }
        let id = fs::read_to_string(path.join("id"))?;
        if !valid(&id) {
            return Err(err("invalid slot ID"));
        }
        Ok(Self {
            base: base.to_owned(),
            id,
            record: None,
        })
    }
    fn property(&self, key: &str) -> Result<String> {
        let result = Command::new("/usr/bin/systemctl")
            .args(["show", "-p", key, "--value", &self.unit()])
            .output()?;
        if !result.status.success() {
            return Err(err("cannot verify systemd state"));
        }
        Ok(String::from_utf8_lossy(&result.stdout).trim().to_owned())
    }
    // A collected transient unit, not merely an inactive process, is required for deletion.
    fn absent(&self) -> Result<bool> {
        Ok(self.property("LoadState")? == "not-found")
    }
    fn status(&self) -> Result<Value> {
        let disk = match fs::metadata(self.dir().join("scratch.ext4")) {
            Ok(disk) => disk,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(json!({"id":self.id,"state":"deleting"}));
            }
            Err(e) => return Err(e),
        };
        let state = if self.absent()? {
            "stopped"
        } else if self.property("ActiveState")? == "active" {
            "running"
        } else {
            "transitioning"
        };
        let mut report = json!({"id":self.id,"state":state,"runtime":"firecracker","vcpu":1,"memory_mib":512,"disk_mib":256,"disk_allocated_bytes":disk.blocks()*512,"network":false,"max_run_seconds":900});
        if let Some(record) = &self.record {
            record.describe(&mut report);
        }
        Ok(report)
    }
    fn stats(&self) -> Result<Value> {
        let mut report = self.status()?;
        if report["state"] == "running" {
            for (field, property) in [
                ("host_memory_bytes", "MemoryCurrent"),
                ("cpu_usage_ns", "CPUUsageNSec"),
                ("host_tasks", "TasksCurrent"),
            ] {
                report[field] = json!(self.property(property)?.parse::<u64>().ok());
            }
        }
        Ok(report)
    }
    fn start(&self) -> Result<()> {
        self.start_if(|| Ok(()))
    }
    fn start_if(&self, check: impl Fn() -> Result<()>) -> Result<()> {
        if !self.absent()? {
            return Err(err("unit already exists"));
        }
        let dir = self.dir();
        let assets = self.assets();
        let uid = Command::new("/usr/bin/id").arg("-u").output()?;
        let uid = String::from_utf8_lossy(&uid.stdout)
            .trim()
            .parse::<u32>()
            .map_err(|_| err("unknown user"))?;
        if uid == 0 || dir.metadata()?.uid() != uid {
            return Err(err("run as the unprivileged slot owner"));
        }
        if !dir
            .join("serial.in")
            .symlink_metadata()?
            .file_type()
            .is_fifo()
        {
            return Err(err("missing serial FIFO"));
        }
        for file in ["config.json", "scratch.ext4"] {
            if !dir.join(file).symlink_metadata()?.is_file() {
                return Err(err("invalid slot file"));
            }
        }
        let expected = self.config().to_string();
        if fs::read_to_string(dir.join("config.json"))? != expected {
            return Err(err("unexpected VM configuration"));
        }
        checked(
            Command::new("/usr/bin/sha256sum")
                .args(["--check", "--status", "SHA256SUMS"])
                .current_dir(&assets),
        )?;
        let log = dir.join("serial.out");
        if log.try_exists()? {
            fs::remove_file(&log)?;
        }
        File::create_new(&log)?;
        check()?;
        #[cfg(target_arch = "aarch64")]
        self.arm_start()?;
        #[cfg(target_arch = "x86_64")]
        self.x86_start(uid, &dir, &assets)?;
        let deadline = Instant::now() + Duration::from_secs(12);
        loop {
            let mut boot = String::new();
            File::open(&log)?
                .take(1024 * 1024)
                .read_to_string(&mut boot)?;
            if boot.lines().any(|s| s == "CELLS_READY") {
                #[cfg(feature = "volumes")]
                if self.record.is_some()
                    && (managed::volumes::attached(self)?
                        != boot.lines().any(|s| s == "CELLS_VOLUME_READY"))
                {
                    self.force_stop()?;
                    return Err(err("volume mount unconfirmed"));
                }
                return Ok(());
            }
            if self.absent()? || Instant::now() >= deadline {
                self.force_stop()?;
                return Err(err("guest did not become ready; inspect slot/serial.out"));
            }
            sleep(Duration::from_millis(80));
        }
    }
    #[cfg(target_arch = "x86_64")]
    fn x86_start(&self, uid: u32, dir: &Path, assets: &Path) -> Result<()> {
        // Only the transient, unprivileged Firecracker process receives KVM access.
        // No user-supplied guest command is ever interpolated into the host shell.
        let mut launch = Command::new("/usr/bin/sudo");
        launch.args([
            "-n",
            "/usr/bin/systemd-run",
            "--quiet",
            "--collect",
            "--service-type=exec",
            "--unit",
            &self.unit(),
        ]);
        #[cfg(feature = "three-cpu")]
        if self.record.is_some() {
            crate::three_cpu::pool(Some(&mut launch))?;
        }
        let (cpu, ram, disk, seconds, private) = match &self.record {
            Some(r) => r.limits()?,
            None => (1, 768, 268435456u64, 900, false),
        };
        for property in [
            &format!("User={uid}"),
            "SupplementaryGroups=kvm",
            "NoNewPrivileges=yes",
            "CapabilityBoundingSet=",
            "DevicePolicy=closed",
            "DeviceAllow=/dev/kvm rw",
            "PrivateNetwork=yes",
            "PrivateTmp=yes",
            "ProtectSystem=strict",
            "ProtectHome=tmpfs",
            &format!("BindReadOnlyPaths={}", assets.display()),
            &format!("BindPaths={}", dir.display()),
            &format!("ReadWritePaths={}", dir.display()),
            &format!("WorkingDirectory={}", dir.display()),
            &format!("RuntimeMaxSec={seconds}"),
            &format!("MemoryMax={ram}M"),
            &format!("CPUQuota={}%", cpu * 100),
            "TasksMax=32",
            "UMask=0077",
            &format!("LimitFSIZE={disk}"),
            "TimeoutStopSec=5",
        ] {
            launch.args(["-p", property]);
        }
        const RUN: &str = "exec 3<>serial.in; exec ../assets/firecracker --no-api --level Error --config-file config.json <&3 >>serial.out 2>&1";
        if private {
            launch.args(["-p", "DeviceAllow=/dev/net/tun rw"]);
            let command = format!(
                "i=0; until test -e /sys/class/net/celltap/flags && test -e network.ready; do i=$((i+1)); test $i -lt 100; sleep 0.1; done; {RUN}"
            );
            if dir.join("network.ready").try_exists()? {
                fs::remove_file(dir.join("network.ready"))?;
            }
            checked(launch.args(["--expand-environment=no", "/bin/sh", "-ec", &command]))?;
            if let Err(error) = self.prepare_network(uid) {
                self.force_stop()?;
                return Err(error);
            }
        } else {
            checked(launch.args(["/bin/sh", "-ec", RUN]))?;
        }
        Ok(())
    }
    fn send(&self, line: &str, check: impl FnOnce() -> Result<()>) -> Result<File> {
        if self.property("ActiveState")? != "active" {
            return Err(err("Cell not running"));
        }
        let mut log = File::open(self.dir().join("serial.out"))?;
        log.seek(SeekFrom::End(0))?;
        let mut input = OpenOptions::new()
            .write(true)
            .custom_flags(0o4000) // Linux O_NONBLOCK
            .open(self.dir().join("serial.in"))?;
        if !input.metadata()?.file_type().is_fifo() {
            return Err(err("expected FIFO"));
        }
        check()?;
        input.write_all(line.as_bytes())?;
        Ok(log)
    }
    fn exec(&self, code: &str) -> Result<Value> {
        self.exec_if(code, || Ok(()))
    }
    fn exec_if(&self, code: &str, check: impl FnOnce() -> Result<()>) -> Result<Value> {
        if code.is_empty() || code.len() > 1024 || code.contains('\0') {
            return Err(err("use 1 to 1024 bytes of shell input"));
        }
        let key = nonce()?;
        let mut log = self.send(&format!("{} {}\n", key, STANDARD.encode(code)), check)?;
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut output = Vec::new();
        let begin = format!("BEGIN:{key}\n");
        let end = format!("\nEND:{key}:");
        loop {
            (&mut log).take(65537).read_to_end(&mut output)?;
            if output.len() > 65536 {
                return Err(err("guest output exceeded 64 KiB"));
            }
            let text = String::from_utf8_lossy(&output);
            if let Some((_, body)) = text.split_once(&begin)
                && let Some((stdout, tail)) = body.split_once(&end)
                && let Some((rc, _)) = tail.split_once('\n')
            {
                let rc = rc
                    .trim()
                    .parse::<u8>()
                    .map_err(|_| err("invalid guest status"))?;
                return Ok(json!({"id":self.id,"output":stdout,"exit_code":rc}));
            }
            if Instant::now() >= deadline {
                return Err(err("guest command timed out; result unknown"));
            }
            sleep(Duration::from_millis(30));
        }
    }
    fn wait_absent(&self) -> Result<bool> {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if self.absent()? {
                return Ok(true);
            }
            sleep(Duration::from_millis(80));
        }
        Ok(false)
    }
    fn stop(&self) -> Result<()> {
        if self.absent()? {
            return Ok(());
        }
        self.halt_if(|| Ok(()))
    }
    fn halt_if(&self, check: impl FnOnce() -> Result<()>) -> Result<()> {
        let log = self.send("halt\n", check)?;
        if !self.wait_absent()? {
            return Err(err("guest did not stop cleanly; disk retained"));
        }
        let mut response = String::new();
        log.take(65536).read_to_string(&mut response)?;
        if !response.lines().any(|s| s == "CELLS_HALTED") {
            return Err(err("unclean exit; disk retained"));
        }
        #[cfg(feature = "volumes")]
        if self.record.is_some() {
            managed::volumes::halted(self, &response)?;
            #[cfg(feature = "snapshots")]
            managed::snapshots::halted(self)?;
        }
        Ok(())
    }
    fn force_stop(&self) -> Result<()> {
        if !self.absent()? {
            #[cfg(target_arch = "aarch64")]
            self.arm_request("stop")?;
            #[cfg(target_arch = "x86_64")]
            checked(Command::new("/usr/bin/sudo").args([
                "-n",
                "/usr/bin/systemctl",
                "stop",
                &self.unit(),
            ]))?;
            if !self.wait_absent()? {
                return Err(err("teardown unverified; refusing to unlink storage"));
            }
        }
        Ok(())
    }
    fn delete(&self) -> Result<Value> {
        if self.stop().is_err() {
            self.force_stop()?;
        }
        if self.record.is_some() {
            return self.finish_delete();
        }
        if !self.absent()? || Self::load(&self.base)?.id != self.id {
            return Err(err("slot identity or unit changed"));
        }
        // Keep the ID until all disposable files are gone. Never touch shared boot assets.
        let dir = self.dir();
        for file in ["scratch.ext4", "serial.in", "serial.out", "config.json"] {
            match fs::remove_file(dir.join(file)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        if fs::read_dir(&dir)?.count() != 1 {
            return Err(err("unexpected slot residue; deletion pending"));
        }
        fs::remove_file(dir.join("id"))?;
        fs::remove_dir(&dir)?;
        if dir.try_exists()? || !self.absent()? {
            return Err(err("teardown unverified"));
        }
        Ok(json!({"id":self.id,"state":"deleted","disk_removed":true,"unit_removed":true}))
    }
    fn demo(&self) -> Result<Value> {
        self.start()?;
        let guest = self.exec(
            "set -e; uname -sr; head -1 /proc/meminfo; df -h /work; echo persisted > proof",
        )?;
        if guest["exit_code"] != 0 {
            return Err(err("guest write failed"));
        }
        self.stop()?;
        self.start()?;
        let proof = self.exec("cat proof")?;
        if proof["exit_code"] != 0 || proof["output"] != "persisted\n" {
            return Err(err("disk persistence check failed"));
        }
        Ok(guest)
    }
}

pub fn run(args: &[&str]) -> Result<Value> {
    let home = env::var_os("HOME").ok_or_else(|| err("HOME required"))?;
    let base = PathBuf::from(home).join(".local/share/bitop-cells/pilot-v1");
    if !base.join("assets").is_dir() {
        return Err(err("prepare pilot assets first"));
    }
    if base.canonicalize()? != base
        || !base
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(b))
    {
        return Err(err("unsupported pilot path"));
    }
    let lock = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(base.join("lock"))?;
    lock.try_lock().map_err(|_| err("pilot busy"))?;
    match args {
        ["demo"] => {
            let cell = Pilot::create(&base)?;
            let guest = cell.demo();
            let cleanup = cell.delete()?;
            Ok(json!({"guest":guest?,"restart_persisted":true,"cleanup":cleanup}))
        }
        ["create"] => Pilot::create(&base)?.status(),
        ["list"] if !base.join("slot").try_exists()? => Ok(json!([])),
        ["list"] => Ok(json!([Pilot::load(&base)?.status()?])),
        [cmd, id, rest @ ..] if valid(id) => {
            let cell = Pilot::load(&base)?;
            if cell.id != *id {
                return Err(err("stale Cell ID"));
            }
            match (*cmd, rest) {
                ("start", []) => cell.start()?,
                ("stop", []) => cell.stop()?,
                ("exec", [code]) => return cell.exec(code),
                ("delete", []) => return cell.delete(),
                ("stats", []) => return cell.stats(),
                ("status", []) => {}
                _ => return Err(err("see cells-ctl --help")),
            }
            cell.status()
        }
        _ => Err(err("see cells-ctl --help; use a complete Cell ID")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_ids() {
        assert!(valid("1234567890abcdef1234567890abcdef"));
        for bad in ["", "../../tmp", "demo", "1234567890abcdef1234567890abcdeZ"] {
            assert!(!valid(bad))
        }
    }
}
