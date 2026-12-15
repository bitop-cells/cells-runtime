//! Private, single-client containerd exec transport. The host owns the container
//! and must verify the image and launch configuration independently.
use super::*;
use std::{
    collections::BTreeSet,
    io::IsTerminal,
    os::unix::fs::{FileTypeExt, MetadataExt},
};

// PID 1 in the task's private PID namespace reaps detached children and
// independently ends the namespace at the original deadline, even while
// the external supervisor is unavailable.
pub(super) fn init() -> Result<()> {
    use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
    use std::time::{SystemTime, UNIX_EPOCH};
    require(std::process::id() == 1 && std::env::args_os().len() == 3)?;
    validate_environment()?;
    let expiry = std::env::args()
        .nth(2)
        .and_then(|s| s.parse::<u64>().ok())
        .and_then(|n| UNIX_EPOCH.checked_add(Duration::from_secs(n)))
        .ok_or_else(invalid)?;
    let remaining = expiry
        .duration_since(SystemTime::now())
        .map_err(|_| invalid())?;
    require(remaining <= Duration::from_secs(3605))?;
    let end = Instant::now() + remaining;
    while Instant::now() < end && SystemTime::now() < expiry {
        match waitpid(None, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) | Err(nix::errno::Errno::ECHILD) => {
                thread::sleep(
                    Duration::from_millis(50).min(end.saturating_duration_since(Instant::now())),
                );
            }
            Ok(_) | Err(nix::errno::Errno::EINTR) => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

pub(super) fn serve() -> std::io::Result<()> {
    require(std::process::id() > 1)?;
    validate_environment()?;
    // Use unbuffered, close-on-exec copies. A pipelined frame must never be
    // hidden in a userspace buffer when waiting for the next request.
    let input = File::from(io::stdin().as_fd().try_clone_to_owned()?);
    let output = File::from(io::stdout().as_fd().try_clone_to_owned()?);
    if input.is_terminal() || output.is_terminal() {
        return Err(invalid());
    }
    set_nonblocking(&input)?;
    set_nonblocking(&output)?;
    let mut session = None;
    send(&output, &json!({"ready":"container-io-v1"}), &mut session)?;

    let refused = json!({"error":"request refused"});
    while let Some(body) = receive(&input, &mut session)? {
        let Ok(fields) = parse(&body) else {
            send(&output, &refused, &mut session)?;
            continue;
        };
        let args: Vec<_> = fields.iter().map(String::as_str).collect();
        match request(&args, &mut session) {
            Ok(value) => {
                let sent = send(&output, &value, &mut session);
                // Only a successfully handled request can acknowledge PTY data.
                terminal::replied(&args, &mut session, sent.is_ok());
                sent?;
            }
            Err(_) => send(&output, &refused, &mut session)?,
        }
    }
    Ok(())
}

// Unlike a one-shot vsock exchange, a PTY expiring during a transfer must
// leave the stream synchronized. Wake on either deadline without renewing it.
struct FrameIo<'a> {
    file: &'a File,
    session: &'a mut Option<Session>,
    end: Option<Instant>,
}

impl FrameIo<'_> {
    fn transfer(
        &mut self,
        events: PollFlags,
        mut op: impl FnMut(&File) -> Result<usize>,
    ) -> Result<usize> {
        loop {
            reap_idle(self.session);
            if self.end.is_some_and(|end| Instant::now() >= end) {
                return Err(timed_out("container frame timed out"));
            }
            match op(self.file) {
                Ok(n) => {
                    self.end
                        .get_or_insert_with(|| Instant::now() + EXCHANGE_TIMEOUT);
                    return Ok(n);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
            let timeout = self
                .end
                .into_iter()
                .chain(self.session.as_ref().map(Session::deadline))
                .min()
                .map(|end| Timespec::try_from(end.saturating_duration_since(Instant::now())))
                .transpose()
                .map_err(|_| invalid())?;
            let mut fds = [PollFd::new(self.file, events)];
            // Read even on POLLHUP to drain a final queued frame before EOF.
            match poll(&mut fds, timeout.as_ref()) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
}

impl Read for FrameIo<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        self.transfer(PollFlags::IN, |mut file| file.read(buf))
    }
}

impl Write for FrameIo<'_> {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        self.transfer(PollFlags::OUT, |mut file| file.write(buf))
    }

    fn flush(&mut self) -> Result<()> {
        self.file.flush()
    }
}

fn send(output: &File, value: &Value, session: &mut Option<Session>) -> Result<()> {
    let mut writer = FrameIo {
        file: output,
        session,
        end: Some(Instant::now() + EXCHANGE_TIMEOUT),
    };
    write_frame(&mut writer, value)?;
    writer.flush()
}

fn frame_size(header: [u8; 4]) -> Result<usize> {
    let size = u32::from_be_bytes(header) as usize;
    if !(1..=MAX_REQUEST_SIZE).contains(&size) {
        return Err(invalid());
    }
    Ok(size)
}

fn receive(input: &File, session: &mut Option<Session>) -> Result<Option<Vec<u8>>> {
    // Between frames only the PTY has a deadline. The first byte starts one
    // budget for the rest of the length and the entire body.
    let mut reader = FrameIo {
        file: input,
        session,
        end: None,
    };
    let mut header = [0; 4];
    let n = reader.read(&mut header)?;
    if n == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut header[n..])?;
    let mut body = vec![0; frame_size(header)?];
    reader.read_exact(&mut body)?;
    Ok(Some(body))
}

fn parse(body: &[u8]) -> Result<Vec<String>> {
    let fields: Vec<String> = serde_json::from_slice(body)?;
    if !(1..=16).contains(&fields.len()) {
        return Err(invalid());
    }
    // Keep the transport closed to any additional guest routes or PTY verbs.
    let expected = match fields[0].as_str() {
        "get" => 3,
        "put" => 6,
        "tty" => match fields.get(1).map(String::as_str) {
            Some("close") => 3,
            Some("io" | "agent-read" | "agent-close") => 4,
            Some("open" | "resize" | "agent-open" | "agent-input") => 5,
            Some("agent-resize") => 6,
            _ => return Err(invalid()),
        },
        _ => return Err(invalid()),
    };
    if fields.len() != expected {
        return Err(invalid());
    }
    Ok(fields)
}

fn require(condition: bool) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(ErrorKind::PermissionDenied.into())
    }
}

fn validate_environment() -> Result<()> {
    for path in [
        "/dev/vdb",
        "/dev/kvm",
        "/dev/vsock",
        "/dev/net/tun",
        "/run/containerd/containerd.sock",
        "/run/cells/containerd.sock",
    ] {
        require(matches!(fs::symlink_metadata(path), Err(e) if e.kind() == ErrorKind::NotFound))?;
    }
    let work = fs::symlink_metadata("/work")?;
    require(
        std::env::current_dir()? == Path::new("/work")
            && work.is_dir()
            && work.mode() & 0o7777 == 0o700
            && work.uid() == 65534
            && work.gid() == 65534,
    )?;
    validate_status(&fs::read_to_string("/proc/self/status")?)?;
    validate_mounts(&fs::read_to_string("/proc/self/mountinfo")?)?;
    validate_devices()?;
    validate_limits()?;
    validate_network()
}

fn validate_status(status: &str) -> Result<()> {
    let field = |key: &str| {
        let mut values = status.lines().filter_map(|line| line.strip_prefix(key));
        let value = values.next().ok_or_else(invalid)?;
        require(values.next().is_none())?;
        Ok::<_, io::Error>(value.trim())
    };
    for key in ["Uid:", "Gid:"] {
        require(field(key)?.split_ascii_whitespace().eq(["65534"; 4]))?;
    }
    require(
        field("Groups:")?
            .split_ascii_whitespace()
            .all(|g| g == "65534"),
    )?;
    for key in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
        require(u64::from_str_radix(field(key)?, 16) == Ok(0))?;
    }
    require(field("NoNewPrivs:")? == "1" && field("Seccomp:")? == "2")
}

fn validate_mounts(info: &str) -> Result<()> {
    let mut targets = BTreeSet::new();
    let mut work = None;
    for line in info.lines() {
        let row: Vec<_> = line.split_ascii_whitespace().collect();
        let &[_, _, dev, base, target, flags, .., "-", kind, _, options] = row.as_slice() else {
            return Err(invalid());
        };
        require(targets.insert(target))?;
        let has = |flag: &str| flags.split(',').any(|f| f == flag);
        let ro = has("ro") && !has("rw");
        match target {
            "/" => require(ro)?,
            "/work" => {
                require(
                    base == "/data"
                        && kind == "ext4"
                        && !has("ro")
                        && ["rw", "nosuid", "nodev", "noexec"].into_iter().all(has)
                        && options.split(',').any(|s| s == "rw"),
                )?;
                work = Some(dev);
            }
            "/sys/fs/cgroup" => require(kind == "cgroup2" && ro)?,
            // Only the OCI pseudo-filesystems and masked kernel paths.
            "/proc" => require(kind == "proc" && base == "/")?,
            "/sys" => require(kind == "sysfs" && base == "/" && ro)?,
            "/dev" | "/dev/shm" => require(kind == "tmpfs" && base == "/")?,
            "/dev/pts" => require(kind == "devpts")?,
            "/dev/mqueue" => require(kind == "mqueue")?,
            p if p.starts_with("/proc/") || p.starts_with("/sys/") => {
                require(
                    (kind == "proc" && ro)
                        || (kind == "tmpfs" && (base == "/null" || (base == "/" && ro))),
                )?;
            }
            _ => return Err(invalid()),
        }
    }
    for path in ["/", "/proc", "/sys", "/sys/fs/cgroup", "/dev", "/dev/pts"] {
        require(targets.contains(path))?;
    }
    let device = work.ok_or_else(invalid)?;
    // A second name for the scratch filesystem would bypass its mount flags.
    let aliases = info
        .lines()
        .filter(|line| line.split_ascii_whitespace().nth(2) == Some(device))
        .count();
    require(aliases == 1)
}

// An OCI runtime can populate device nodes directly in /dev.
// Check Linux device numbers as well as names. Leave ordinary files and
// symlinks (including /dev/ptmx -> pts/ptmx) alone.
fn validate_devices() -> Result<()> {
    for entry in fs::read_dir("/dev")? {
        let entry = entry?;
        let meta = fs::symlink_metadata(entry.path())?;
        if meta.is_file() || meta.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        if meta.is_dir() {
            require(matches!(name.to_str(), Some("pts" | "shm" | "mqueue")))?;
            continue;
        }
        require(meta.file_type().is_char_device())?;
        let (major, minor) = match name.to_str() {
            Some("null") => (1, 3),
            Some("zero") => (1, 5),
            Some("full") => (1, 7),
            Some("random") => (1, 8),
            Some("urandom") => (1, 9),
            Some("tty") => (5, 0),
            Some("ptmx") => (5, 2),
            _ => return Err(invalid()),
        };
        require(meta.rdev() == nix::sys::stat::makedev(major, minor))?;
    }
    Ok(())
}

fn validate_limits() -> Result<()> {
    // The root of the private cgroup v2 namespace must be our own cgroup.
    require(fs::read_to_string("/proc/self/cgroup")?.trim() == "0::/")?;
    let cpu = fs::read_to_string("/sys/fs/cgroup/cpu.max")?;
    let mut fields = cpu.split_ascii_whitespace();
    let quota = fields.next().ok_or_else(invalid)?;
    require(
        quota.parse::<u64>().is_ok_and(|q| q > 0)
            && fields.next() == Some(quota)
            && fields.next().is_none(),
    )?;
    for (name, value) in [
        ("pids.max", "64"),
        ("memory.max", "536870912"),
        ("memory.swap.max", "0"),
    ] {
        require(fs::read_to_string(format!("/sys/fs/cgroup/{name}"))?.trim() == value)?;
    }
    Ok(())
}

fn validate_network() -> Result<()> {
    use nix::net::if_::InterfaceFlags as Flags;
    // Linux can supply dormant tunnel devices even with network=none.
    // Only lo may be up or have an IP address in this network namespace.
    let mut loopback = false;
    for item in nix::ifaddrs::getifaddrs()? {
        let addr = item.address.as_ref();
        let v4 = addr.and_then(|a| a.as_sockaddr_in());
        let v6 = addr.and_then(|a| a.as_sockaddr_in6());
        if item.interface_name == "lo" {
            require(item.flags.contains(Flags::IFF_UP | Flags::IFF_LOOPBACK))?;
            require(
                v4.is_none_or(|a| a.ip().is_loopback()) && v6.is_none_or(|a| a.ip().is_loopback()),
            )?;
            loopback |= v4.is_some();
        } else {
            require(
                !item.flags.intersects(Flags::IFF_UP | Flags::IFF_RUNNING)
                    && v4.is_none()
                    && v6.is_none(),
            )?;
        }
    }
    require(loopback)?;
    let routes = fs::read_to_string("/proc/net/route")?;
    let mut lines = routes.lines();
    require(lines.next().is_some_and(|s| s.starts_with("Iface")) && lines.next().is_none())?;
    match fs::read_to_string("/proc/net/if_inet6") {
        Ok(v6) => require(v6.lines().all(|line| {
            let mut fields = line.split_ascii_whitespace();
            fields.next() == Some("00000000000000000000000000000001") && fields.last() == Some("lo")
        })),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolated_scratch_requires_one_private_ext4_data_mount() {
        let info = "1 0 0:1 / / ro - overlay overlay rw\n\
                    2 1 0:2 / /proc rw - proc proc rw\n\
                    3 1 0:3 / /sys ro - sysfs sysfs ro\n\
                    4 3 0:4 / /sys/fs/cgroup ro - cgroup2 cgroup rw\n\
                    5 1 0:5 / /dev rw - tmpfs tmpfs rw\n\
                    6 5 0:6 / /dev/pts rw - devpts devpts rw\n\
                    7 1 0:7 /data /work rw,nosuid,nodev,noexec - ext4 /dev/loop2 rw\n";
        validate_mounts(info).unwrap();
        for bad in [
            info.replace("/ ro - overlay", "/ rw - overlay"),
            info.replace("noexec", "exec"),
            info.replace("/data /work", "/ /work"),
            info.replace("ext4", "tmpfs"),
            format!("{info}8 7 0:8 / /work/sub rw - tmpfs tmpfs rw"),
            format!("{info}8 1 8:1 /host /run/host ro - ext4 disk rw"),
            format!("{info}8 5 0:7 / /dev/shm rw - tmpfs tmpfs rw"),
        ] {
            assert!(validate_mounts(&bad).is_err());
        }
    }

    #[test]
    fn bounded_big_endian_lengths() {
        assert_eq!(frame_size([0, 0, 0, 1]).unwrap(), 1);
        assert_eq!(frame_size([0, 1, 128, 0]).unwrap(), 98_304);
        for header in [[0; 4], [0, 1, 128, 1], [255; 4]] {
            assert!(frame_size(header).is_err());
        }
    }

    #[test]
    fn only_complete_file_and_terminal_commands() {
        for body in [
            r#"["get","x","0"]"#,
            r#"["put","x","0","0","hash",""]"#,
            r#"["tty","io","key",""]"#,
            r#"["tty","agent-resize","key","1","24","80"]"#,
        ] {
            assert!(parse(body.as_bytes()).is_ok());
        }
        for body in [
            "[]",
            r#"["get","x",0]"#,
            r#"["get","x","0"] []"#,
            r#"["get","x","0","extra"]"#,
            r#"["put","x","0","0","hash"]"#,
            r#"["tty"]"#,
            r#"["tty","open","key","24","80","extra"]"#,
            r#"["tty","agent-input","key","data"]"#,
            r#"["tty","exec","key","cmd"]"#,
            r#"["member","0","1","entries","/"]"#,
            r#"["app-preview","80","1"]"#,
        ] {
            assert!(parse(body.as_bytes()).is_err());
        }
        assert!(parse(&serde_json::to_vec(&["x"; 17]).unwrap()).is_err());
    }
}
