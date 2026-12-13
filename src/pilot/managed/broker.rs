//! One process-local broker per running, opted-in VM. The VMM is still in a
//! private network namespace. No routes, iptables or host DNS settings change.
use super::*;
use std::{
    collections::HashSet,
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs},
    os::unix::net::{UnixListener, UnixStream},
    sync::{Arc, Mutex, OnceLock},
    thread,
};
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
fn public(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_loopback()
        && a > 0
        && a < 224
        && !(a == 100 && (64..128).contains(&b))
        && !(a == 192 && (b == 0 || b == 88 && c == 99))
        && !(a == 198 && (b == 18 || b == 19 || b == 51 && c == 100))
        && !(a == 203 && b == 0 && c == 113)
}
fn relay(mut peer: UnixStream) -> Result<()> {
    let short = Some(Duration::from_secs(5));
    peer.set_read_timeout(short)?;
    peer.set_write_timeout(short)?;
    let mut bytes = Vec::new();
    loop {
        let mut next = [0];
        peer.read_exact(&mut next)?;
        bytes.push(next[0]);
        if bytes.len() > 4096 {
            return Err(err("bad proxy request"));
        }
        if bytes.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let line = std::str::from_utf8(&bytes)
        .map_err(|_| err("bad header"))?
        .lines()
        .next()
        .unwrap_or_default();
    let fields: Vec<_> = line.split(' ').collect();
    let (name, dns) = match fields.as_slice() {
        ["CONNECT", address, "HTTP/1.0" | "HTTP/1.1"] => {
            (address.strip_suffix(":443").unwrap_or(""), false)
        }
        ["RESOLVE", host] => (*host, true),
        _ => ("", false),
    };
    if !allowed(name) {
        peer.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")?;
        return Ok(());
    }
    // Resolve once, vet the address, and connect using only the checked literal.
    let dest = (name, 443)
        .to_socket_addrs()?
        .find_map(|a| match a {
            SocketAddr::V4(v) if public(*v.ip()) => Some(v),
            _ => None,
        })
        .ok_or_else(|| err("no public package address"))?;
    if dns {
        return peer.write_all(&dest.ip().octets());
    }
    let mut remote = TcpStream::connect_timeout(&SocketAddr::V4(dest), Duration::from_secs(5))?;
    let timeout = Some(Duration::from_secs(30));
    remote.set_read_timeout(timeout)?;
    remote.set_write_timeout(timeout)?;
    peer.set_read_timeout(timeout)?;
    peer.set_write_timeout(timeout)?;
    peer.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    let mut tx = remote.try_clone()?;
    let rx = peer.try_clone()?;
    thread::scope(|s| {
        s.spawn(move || {
            let _ = io::copy(&mut rx.take(4 * 1024 * 1024), &mut tx);
            let _ = tx.shutdown(Shutdown::Write);
        });
        let _ = io::copy(
            &mut Read::by_ref(&mut remote).take(128 * 1024 * 1024),
            &mut peer,
        );
        let _ = peer.shutdown(Shutdown::Both);
        let _ = remote.shutdown(Shutdown::Both);
    });
    Ok(())
}
pub(super) fn ensure(cell: &Pilot) -> Result<()> {
    let record = cell.record();
    if record.spec.network != "packages" || record.generation == 0 {
        return Ok(());
    }
    let key = (cell.id.clone(), record.generation);
    let active = ACTIVE.get_or_init(Default::default);
    let mut guard = active.lock().unwrap();
    if guard.contains(&key) || cell.absent()? {
        return Ok(());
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
    let expires = record.expires_at;
    let identity = socket.metadata()?.ino();
    let vm = cell.dir().join("vsock");
    let vm_identity = vm.metadata()?.ino();
    guard.insert(key.clone());
    thread::spawn(move || {
        let workers = Arc::new(());
        while now().is_ok_and(|t| t < expires)
            && vm.metadata().is_ok_and(|m| m.ino() == vm_identity)
            && socket.metadata().is_ok_and(|m| m.ino() == identity)
        {
            match listener.accept() {
                Ok((peer, _)) if Arc::strong_count(&workers) <= 5 => {
                    let hold = workers.clone();
                    thread::spawn(move || {
                        let _hold = hold;
                        let _ = relay(peer);
                    });
                }
                Ok(_) => (),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(40))
                }
                Err(_) => break,
            }
        }
        active.lock().unwrap().remove(&key);
    });
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn deny_internal_addresses() {
        for s in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "192.168.100.1",
            "100.64.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.2.1",
            "224.1.1.1",
        ] {
            assert!(!public(s.parse().unwrap()))
        }
        assert!(public("1.1.1.1".parse().unwrap()));
        assert!(!allowed("pypi.org.example"));
        assert!(allowed("pypi.org"));
    }
}
