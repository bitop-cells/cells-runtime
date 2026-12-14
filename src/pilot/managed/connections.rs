//! Controller-issued, short-lived project rules. The serialized supervisor is
//! the only writer. No state survives a supervisor restart or creates a route.
use super::*;
use crate::project::Window;
use cells_core::project::network::{Endpoint, Policy};
use std::{
    collections::BTreeMap,
    os::unix::net::{UnixListener, UnixStream},
    sync::{Arc, Mutex, Weak},
    thread,
};

type Pin = (u64, u64, i64, i64);
fn pin(m: &fs::Metadata) -> Pin {
    (m.dev(), m.ino(), m.ctime(), m.ctime_nsec())
}

pub(super) fn enabled(base: &Path) -> Result<(String, Pin)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(base.join("project.enabled"))?;
    let m = file.metadata()?;
    let mut host = String::new();
    if !cfg!(target_arch = "x86_64")
        || !m.is_file()
        || m.nlink() != 1
        || m.mode() & 0o777 != 0o600
        || m.uid() != base.metadata()?.uid()
        || file.take(128).read_to_string(&mut host)? >= 128
    {
        return Err(err("worker project networking unavailable"));
    }
    let host = host.strip_suffix('\n').unwrap_or(&host);
    if !label(host) {
        return Err(err("invalid project host"));
    }
    Ok((host.to_owned(), pin(&m)))
}

fn socket(path: &Path) -> Result<Pin> {
    let m = path.symlink_metadata()?;
    if !m.file_type().is_socket() {
        return Err(err("invalid VM socket"));
    }
    Ok(pin(&m))
}

// Never let a full Firecracker accept queue block expiry or shutdown.
fn connect(path: &Path) -> Result<UnixStream> {
    use nix::sys::socket::{self, AddressFamily, SockFlag, SockType, UnixAddr};
    use std::os::fd::AsRawFd;
    let addr = UnixAddr::new(path)?;
    let fd = socket::socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
        None,
    )?;
    socket::connect(fd.as_raw_fd(), &addr)?;
    let stream = UnixStream::from(fd);
    stream.set_nonblocking(false)?;
    Ok(stream)
}
struct Binding {
    endpoint: Endpoint,
    vm: Pin,
    record: Pin,
    incoming: Pin,
}
struct Session {
    base: PathBuf,
    enable: Pin,
    window: Window,
    bindings: Vec<Binding>,
}
impl Session {
    fn intact(&self) -> bool {
        fs::symlink_metadata(self.base.join("project.enabled"))
            .is_ok_and(|m| pin(&m) == self.enable)
            && self.bindings.iter().all(|b| {
                let dir = self.base.join(&b.endpoint.cell_id);
                matches!(dir.join("deleting").try_exists(), Ok(false))
                    && socket(&dir.join("vsock")).ok() == Some(b.vm)
                    && socket(&dir.join("vsock_9001")).ok() == Some(b.incoming)
                    && dir
                        .join("record.json")
                        .symlink_metadata()
                        .is_ok_and(|m| pin(&m) == b.record)
            })
    }

    fn serve(self: Arc<Self>, sockets: Vec<UnixListener>) {
        while self.window.check(&|_| self.intact()).is_ok() {
            for (index, listener) in sockets.iter().enumerate() {
                match listener.accept() {
                    Ok((peer, _)) => {
                        static CONTROL: std::sync::atomic::AtomicUsize =
                            std::sync::atomic::AtomicUsize::new(0);
                        let Ok(slot) = crate::project::Slot::take(&CONTROL, 4, 1) else {
                            continue;
                        };
                        let session = self.clone();
                        let _ = thread::Builder::new().spawn(move || {
                            let source = &session.bindings[index].endpoint;
                            let _ = session.window.preflight(
                                peer,
                                source,
                                |_| session.intact(),
                                |e| connect(&session.base.join(&e.cell_id).join("vsock")),
                                slot,
                            );
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                    Err(_) => {
                        self.window.revoke();
                        return;
                    }
                }
            }
            thread::sleep(Duration::from_millis(12));
        }
        self.window.revoke();
    }
}

// Weak entries ensure the last live stream has exited before acknowledging
// withdrawal. A failed acknowledgement is never a promise of disconnection.
static ACTIVE: Mutex<BTreeMap<String, Weak<Session>>> = Mutex::new(BTreeMap::new());

fn retire(wait: bool, filter: impl Fn(&str, &Session) -> bool) -> Result<()> {
    let mut sessions = ACTIVE
        .lock()
        .map_err(|_| err("project registry unavailable"))?;
    let start = Instant::now();
    for (key, weak) in sessions.iter() {
        let Some(session) = weak.upgrade() else {
            continue;
        };
        if !filter(key, &session) {
            continue;
        }
        session.window.revoke();
        drop(session);
        while wait && weak.strong_count() != 0 {
            if start.elapsed() >= Duration::from_secs(4) {
                return Err(err("project shutdown pending"));
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
    sessions.retain(|_, weak| weak.strong_count() != 0);
    Ok(())
}

pub(super) fn withdraw(id: &str) -> Result<()> {
    retire(false, |_, s| {
        s.bindings.iter().any(|b| b.endpoint.cell_id == id)
    })
}
pub(super) fn close(key: &str) -> Result<Value> {
    if !valid(key) {
        return Err(err("invalid project key"));
    }
    retire(true, |k, _| k == key)?;
    Ok(json!({"key":key,"active":false}))
}

pub(super) fn open(base: &Path, key: &str, raw: &str) -> Result<Value> {
    install(base, key, raw, |cell| {
        Ok(cell.observed()?["state"] == "running")
    })
}

fn install(
    base: &Path,
    key: &str,
    raw: &str,
    running: impl Fn(&Pilot) -> Result<bool>,
) -> Result<Value> {
    if !valid(key) || raw.len() > 16384 {
        return Err(err("invalid project request"));
    }
    let policy: Policy = serde_json::from_str(raw)?;
    let (host, enable) = enabled(base)?;
    let window = Window::new(policy.clone(), &host)?;
    let mut sessions = ACTIVE
        .lock()
        .map_err(|_| err("project registry unavailable"))?;
    sessions.retain(|_, session| session.strong_count() != 0);
    if sessions.contains_key(key)
        || sessions.values().filter_map(Weak::upgrade).any(|s| {
            s.bindings.iter().any(|b| {
                policy
                    .endpoints
                    .iter()
                    .any(|e| e.cell_id == b.endpoint.cell_id)
            })
        })
    {
        return Err(err("project already active"));
    }
    let mut sockets = Vec::new();
    let mut bindings = Vec::new();
    for endpoint in policy.endpoints {
        let cell = load(base, &endpoint.cell_id)?;
        let r = cell.record();
        if r.generation != endpoint.generation
            || r.expires_at != endpoint.expires_at
            || r.spec.network != "project"
            || !running(&cell)?
        {
            return Err(err("project attachment unavailable"));
        }
        let dir = cell.dir();
        let path = dir.join("vsock_9001");
        if path.try_exists()? {
            socket(&path)?;
            fs::remove_file(&path)?;
        }
        let listener = UnixListener::bind(&path)?;
        listener.set_nonblocking(true)?;
        sockets.push(listener);
        bindings.push(Binding {
            endpoint,
            vm: socket(&dir.join("vsock"))?,
            incoming: socket(&path)?,
            record: pin(&dir.join("record.json").symlink_metadata()?),
        });
    }
    let session = Arc::new(Session {
        base: base.into(),
        enable,
        window,
        bindings,
    });
    session.window.check(&|_| session.intact())?;
    let weak = Arc::downgrade(&session);
    thread::Builder::new().spawn(move || session.serve(sockets))?;
    sessions.insert(key.to_string(), weak);
    Ok(json!({"key":key,"active":true}))
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    struct Store(PathBuf);
    impl Drop for Store {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn project_attachments_and_shutdown() -> Result<()> {
        let store = Store(std::env::temp_dir().join(format!("p-{}", &nonce()?[..12])));
        let base = &store.0;
        fs::DirBuilder::new().mode(0o700).create(base)?;
        let host = base.join("project.enabled");
        assert!(enabled(base).is_err());
        fs::write(&host, "worker\n")?;
        fs::set_permissions(&host, fs::Permissions::from_mode(0o644))?;
        assert!(enabled(base).is_err());
        fs::set_permissions(&host, fs::Permissions::from_mode(0o600))?;
        let key = nonce()?;
        let t = now()?;
        let ids = [format!("c-{:032x}", 1), format!("c-{:032x}", 2)];
        let mut vms = vec![];
        for id in &ids {
            let dir = base.join(id);
            fs::create_dir(&dir)?;
            fs::write(dir.join("id"), id)?;
            let spec = Launch::parse("test", &["--image", "ubuntu", "--network", "project"])
                .map_err(err)?;
            persist(
                &dir,
                &Record {
                    id: id.clone(),
                    spec,
                    internet_grant: None,
                    expires_at: t + 90,
                    generation: 1,
                },
            )?;
            vms.push(UnixListener::bind(dir.join("vsock"))?);
        }
        let mut policy = json!({"owner":"alice","runner":"builder",
            "project":{"name":"shop","revision":1,"members":[{"name":"api","cell_id":ids[0]},{"name":"db","cell_id":ids[1]}]},
            "issued_at":t,"expires_at":t+60,
            "endpoints":ids.iter().map(|id|json!({"cell_id":id,"host":"worker","generation":1,"expires_at":t+90})).collect::<Vec<_>>(),
            "rules":[{"from":"api","to":"db","port":5432}]});
        let raw = policy.to_string();
        assert!(install(base, &key, &raw, |_| Ok(false)).is_err());
        for (k, bad) in [
            ("generation", json!(2)),
            ("host", json!("another")),
            ("expires_at", json!(t + 75)),
        ] {
            let original = policy["endpoints"][1][k].take();
            policy["endpoints"][1][k] = bad;
            assert!(install(base, &key, &policy.to_string(), |_| Ok(true)).is_err());
            policy["endpoints"][1][k] = original;
        }
        let incoming = base.join(&ids[0]).join("vsock_9001");
        for case in ["close", "stop", "marker", "record", "delete", "vm"] {
            let key = nonce()?;
            let ack = install(base, &key, &raw, |_| Ok(true))?;
            assert_eq!(ack, json!({"key":key,"active":true}));
            assert!(install(base, &nonce()?, &raw, |_| Ok(true)).is_err());
            let mut peer = UnixStream::connect(&incoming)?;
            peer.set_read_timeout(Some(Duration::from_secs(3)))?;
            peer.write_all(&[b'O', 127, 64, 0, 2, 0x15, 0x38])?;
            vms[1].set_nonblocking(true)?;
            let start = Instant::now();
            let mut remote = loop {
                match vms[1].accept() {
                    Ok((remote, _)) => break remote,
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            && start.elapsed() < Duration::from_secs(3) =>
                    {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => return Err(e),
                }
            };
            remote.set_read_timeout(Some(Duration::from_secs(3)))?;
            let mut greeting = [0; 13];
            remote.read_exact(&mut greeting)?;
            assert_eq!(&greeting, b"CONNECT 8001\n");
            remote.write_all(b"OK 123\n")?;
            let mut port = [0; 2];
            remote.read_exact(&mut port)?;
            assert_eq!(u16::from_be_bytes(port), 5432);
            remote.write_all(&[1, 42])?;
            peer.read_exact(&mut port)?;
            assert_eq!(port, [1, 42]);
            let dest = base.join(&ids[1]);
            match case {
                "stop" => withdraw(&ids[1])?,
                "close" => assert_eq!(close(&key)?["active"], false),
                "marker" => fs::write(&host, "worker\n")?,
                "record" => {
                    let p = dest.join("record.json");
                    fs::write(&p, fs::read(&p)?)?;
                }
                "delete" => fs::write(dest.join("deleting"), "")?,
                "vm" => fs::remove_file(dest.join("vsock"))?,
                _ => unreachable!(),
            }
            assert_eq!(peer.read(&mut port)?, 0, "{case}");
            assert_eq!(remote.read(&mut port)?, 0, "{case}");
            close(&key)?;
            assert!(UnixStream::connect(&incoming).is_err());
            if case == "delete" {
                fs::remove_file(dest.join("deleting"))?;
            }
        }
        Ok(())
    }
}
