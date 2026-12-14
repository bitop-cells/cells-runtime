//! One process-local broker per running, opted-in VM. The VMM is still in a
//! private network namespace. No routes, iptables or host DNS settings change.
use super::*;
mod policy;
use std::{
    collections::HashSet,
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs},
    os::unix::net::{UnixListener, UnixStream},
    sync::{Arc, Mutex, OnceLock},
    thread,
};
// Include old generations still waiting in getaddrinfo/connect. Eight relays
// occupy at most sixteen threads, leaving room for lifecycle and expiry work.
use std::sync::atomic::{AtomicUsize, Ordering};
static RELAYS: AtomicUsize = AtomicUsize::new(0);
struct Slot(&'static AtomicUsize);
impl Slot {
    fn take(count: &'static AtomicUsize) -> Option<Self> {
        count
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < 8).then_some(n + 1)
            })
            .ok()
            .map(|_| Self(count))
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

type Brokers = Mutex<HashSet<(String, u64)>>;
static ACTIVE: OnceLock<Brokers> = OnceLock::new();
fn allowed(name: &str) -> bool {
    matches!(
        name,
        "archive.ubuntu.com"
            | "security.ubuntu.com"
            | "pypi.org"
            | "files.pythonhosted.org"
            | "registry.npmjs.org"
            | "index.crates.io"
            | "static.crates.io"
    )
}
pub(super) fn grant(base: &Path, spec: &Launch, expires: u64) -> Result<Option<String>> {
    if spec.network != "internet" {
        return Ok(None);
    }
    let (pin, policy) = policy::load(base)?;
    if !cfg!(target_arch = "x86_64") || spec.image != "ubuntu:24.04" || expires > policy.expires_at
    {
        return Err(err("worker internet grant does not cover launch"));
    }
    Ok(Some(pin))
}

pub(super) fn check_policy(cell: &Pilot) -> Result<()> {
    let r = cell.record();
    if grant(&cell.base, &r.spec, r.expires_at)? != r.internet_grant {
        return Err(err("internet grant changed"));
    }
    Ok(())
}

// The monitor shuts down both endpoints, including clones blocked in io::copy.
// Registration and withdrawal share the same lock. DNS resolution never holds it.
struct Connection {
    peer: UnixStream,
    remote: Mutex<Option<TcpStream>>,
}
struct Connections {
    open: Mutex<Option<Vec<std::sync::Weak<Connection>>>>,
}
impl Connections {
    fn new() -> Self {
        Self {
            open: Mutex::new(Some(Vec::new())),
        }
    }
    fn register(&self, peer: &UnixStream) -> Result<Arc<Connection>> {
        let mut guard = self.open.lock().unwrap();
        let list = guard.as_mut().ok_or_else(|| err("withdrawn"))?;
        list.retain(|s| s.strong_count() > 0);
        if list.len() >= 5 {
            return Err(err("broker full"));
        }
        let item = Arc::new(Connection {
            peer: peer.try_clone()?,
            remote: Mutex::new(None),
        });
        list.push(Arc::downgrade(&item));
        Ok(item)
    }
    fn revoke(&self) {
        if let Some(items) = self.open.lock().unwrap().take() {
            for item in items.into_iter().filter_map(|s| s.upgrade()) {
                let _ = item.peer.shutdown(Shutdown::Both);
                if let Some(up) = item.remote.lock().unwrap().as_ref() {
                    let _ = up.shutdown(Shutdown::Both);
                }
            }
        }
    }
}

struct Window {
    base: PathBuf,
    id: String,
    generation: u64,
    expires: u64,
    deadline: Instant,
    vm_inode: u64,
    listener_inode: u64,
    grant: Option<String>,
}
impl Window {
    fn current(&self) -> Result<Option<policy::Policy>> {
        let dir = self.base.join(&self.id);
        if Instant::now() >= self.deadline
            || now()? >= self.expires
            || dir.join("deleting").try_exists()?
            || dir.join("vsock").metadata()?.ino() != self.vm_inode
            || dir.join("vsock_9000").metadata()?.ino() != self.listener_inode
        {
            return Err(err("broker window ended"));
        }
        let Some(pin) = &self.grant else {
            return Ok(None);
        };
        let cell = load(&self.base, &self.id)?;
        let r = cell.record();
        let (active, policy) = policy::load(&self.base)?;
        if r.generation != self.generation
            || r.spec.network != "internet"
            || r.internet_grant.as_ref() != Some(pin)
            || active != *pin
            || r.expires_at != self.expires
            || self.expires > policy.expires_at
        {
            return Err(err("internet grant withdrawn"));
        }
        Ok(Some(policy))
    }
}

fn relay(
    mut peer: UnixStream,
    item: Arc<Connection>,
    window: Arc<Window>,
    connections: Arc<Connections>,
    resolve: impl FnOnce(&str) -> Result<Vec<SocketAddr>>,
    connect: impl FnOnce(SocketAddr) -> Result<TcpStream>,
) -> Result<()> {
    let short = Some(Duration::from_secs(5));
    peer.set_read_timeout(short)?;
    peer.set_write_timeout(short)?;
    let mut bytes = Vec::new();
    let start = Instant::now();
    loop {
        let mut next = [0];
        peer.read_exact(&mut next)?;
        bytes.push(next[0]);
        if bytes.len() > 4096 || start.elapsed() >= Duration::from_secs(5) {
            return Err(err("bad proxy request"));
        }
        if bytes.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let deny = b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n";
    let policy = window.current()?;
    let Some((name, dns)) = policy::request(&bytes, policy.is_some()) else {
        return peer.write_all(deny);
    };
    // The absolute name avoids host search domains. Use only the checked literal.
    let fqdn = format!("{name}.");
    let resolved = resolve(&fqdn).and_then(|a| policy::destination(a.into_iter(), policy.as_ref()));
    let Ok(dest) = resolved else {
        return peer.write_all(deny);
    };
    window.current()?;
    if connections.open.lock().unwrap().is_none() {
        return Err(err("withdrawn"));
    }
    if dns {
        let SocketAddr::V4(dest) = dest else {
            return Err(err("expected IPv4"));
        };
        return peer.write_all(&dest.ip().octets());
    }
    let mut remote = connect(dest)?;
    let timeout = Some(Duration::from_secs(30));
    remote.set_read_timeout(timeout)?;
    remote.set_write_timeout(timeout)?;
    peer.set_read_timeout(timeout)?;
    peer.set_write_timeout(timeout)?;
    window.current()?;
    {
        let guard = connections.open.lock().unwrap();
        if guard.is_none() {
            return Err(err("withdrawn"));
        }
        *item.remote.lock().unwrap() = Some(remote.try_clone()?);
    }
    peer.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    let mut tx = remote.try_clone()?;
    let rx = peer.try_clone()?;
    thread::scope(|s| -> Result<()> {
        thread::Builder::new().spawn_scoped(s, move || {
            let _ = io::copy(&mut rx.take(4 * 1024 * 1024), &mut tx);
            let _ = tx.shutdown(Shutdown::Write);
        })?;
        let _ = io::copy(
            &mut Read::by_ref(&mut remote).take(128 * 1024 * 1024),
            &mut peer,
        );
        let _ = peer.shutdown(Shutdown::Both);
        let _ = remote.shutdown(Shutdown::Both);
        Ok(())
    })
}

pub(super) fn ensure(cell: &Pilot, booting: bool) -> Result<()> {
    let record = cell.record();
    if !matches!(record.spec.network.as_str(), "internet" | "packages") || record.generation == 0 {
        return Ok(());
    }
    let key = (cell.id.clone(), record.generation);
    let active = ACTIVE.get_or_init(Default::default);
    let mut guard = active.lock().unwrap();
    if guard.contains(&key) || cell.absent()? {
        return Ok(());
    }
    // A revoked policy takes down access, never the worker reconciliation loop.
    if let Err(e) = check_policy(cell) {
        return if booting { Err(e) } else { Ok(()) };
    }
    let socket = cell.dir().join("vsock_9000");
    if let Ok(meta) = socket.symlink_metadata() {
        if !meta.file_type().is_socket() {
            return Err(err("invalid broker socket"));
        }
        fs::remove_file(&socket)?;
    }
    let listener = UnixListener::bind(&socket)?;
    listener.set_nonblocking(true)?;
    let window = Arc::new(Window {
        base: cell.base.clone(),
        id: cell.id.clone(),
        generation: record.generation,
        expires: record.expires_at,
        deadline: Instant::now()
            + Duration::from_secs(
                record
                    .expires_at
                    .saturating_sub(now()?)
                    .min(record.spec.lease_seconds.into()),
            ),
        vm_inode: cell.dir().join("vsock").metadata()?.ino(),
        listener_inode: socket.metadata()?.ino(),
        grant: record.internet_grant.clone(),
    });
    window.current()?;
    let cleanup_key = key.clone();
    thread::Builder::new().spawn(move || {
        serve(listener, window, Arc::new(Connections::new()));
        active.lock().unwrap().remove(&cleanup_key);
    })?;
    // Holding the lock until insertion ensures even a short-lived thread removes its key.
    guard.insert(key);
    Ok(())
}

fn serve(listener: UnixListener, window: Arc<Window>, connections: Arc<Connections>) {
    while window.current().is_ok() {
        match listener.accept() {
            Ok((peer, _)) => {
                if let Ok(item) = connections.register(&peer) {
                    let window = window.clone();
                    let connections = connections.clone();
                    let Some(slot) = Slot::take(&RELAYS) else {
                        thread::sleep(Duration::from_millis(10));
                        continue;
                    };
                    let Ok(budget) = crate::project::Slot::shared(2) else {
                        continue;
                    };
                    let _ = thread::Builder::new().spawn(move || {
                        let _budget = budget;
                        let _slot = slot;
                        let _ = relay(
                            peer,
                            item,
                            window,
                            connections,
                            |fqdn| Ok((fqdn, 443).to_socket_addrs()?.collect()),
                            |dest| TcpStream::connect_timeout(&dest, Duration::from_secs(5)),
                        );
                    });
                } else {
                    thread::sleep(Duration::from_millis(10));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(40))
            }
            Err(_) => break,
        }
    }
    connections.revoke();
}

#[cfg(test)]
mod tests;
