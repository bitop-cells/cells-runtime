//! Disposable two-Cell proof. Requires independently staged test identities,
//! private working directories and isolated TAP namespaces. Never installed
//! as a worker service. Only a fixed diagnostic marker can be returned.
use cells_core::{
    State, link,
    service::{Attachment, GATEWAY, Grant, Observation, denied_dns},
};
use serde::Deserialize;
use std::{
    env, fs,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream, UdpSocket},
    os::unix::{
        fs::MetadataExt,
        net::{UnixListener, UnixStream},
    },
    path::Path,
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const PORT: u16 = 8080;
const LIMIT: Duration = Duration::from_secs(4);
type Result<T> = io::Result<T>;
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other("probe refused"))
    }
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cell {
    host: String,
    id: String,
    task: String,
    generation: u64,
    expires: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Test {
    src: Cell,
    dst: Cell,
    plan: String,
    issued: u64,
    until: u64,
    pid: u32,
    namespace: u64,
    local_ip: Ipv4Addr,
    peer_ip: Ipv4Addr,
}
impl Test {
    fn observed<'a>(&'a self, c: &'a Cell) -> Observation<'a> {
        Observation {
            attachment: Attachment {
                owner: "probe",
                plan_sha256: &self.plan,
                task: &c.task,
                host: &c.host,
                cell: &c.id,
                generation: c.generation,
            },
            network: "private",
            state: State::Running,
            expires_at: c.expires,
            task_active: true,
        }
    }
    fn grant(&self) -> Grant<'_> {
        Grant {
            source: self.observed(&self.src).attachment,
            destination: self.observed(&self.dst).attachment,
            service: "check",
            port: PORT,
            issued_at: self.issued,
            expires_at: self.until,
        }
    }
    fn action(&self) -> Option<String> {
        self.grant()
            .permitted(&self.observed(&self.src), &self.observed(&self.dst), now())
            .map(|f| f.wire())
    }
    // Each end checks its own assignment. The opposite end must independently
    // match the complete action. No authority comes from an HTTP request.
    fn live(&self, source: bool) -> bool {
        let c = if source { &self.src } else { &self.dst };
        let dir = Path::new("/home/nick/.local/share/bitop-cells/managed-v1").join(&c.id);
        let check = || -> Result<()> {
            require(self.action().is_some() && Path::new("enabled").is_file())?;
            require(fs::read_to_string("/proc/sys/kernel/hostname")?.trim() == c.host)?;
            let process = format!("/proc/{}", self.pid);
            require(
                fs::read_to_string(format!("{process}/cgroup"))?
                    .lines()
                    .any(|line| line.ends_with(&format!("/bitop-cell-{}.service", c.id))),
            )?;
            require(fs::metadata(format!("{process}/ns/net"))?.ino() == self.namespace)?;
            require(!dir.join("deleting").try_exists()? && dir.canonicalize()? == dir)?;
            let record: serde_json::Value =
                serde_json::from_slice(&fs::read(dir.join("record.json"))?)?;
            require(
                record["id"] == c.id
                    && record["generation"] == c.generation
                    && record["expires_at"] == c.expires
                    && record["spec"]["network"] == "private",
            )
        };
        check().is_ok()
    }
    fn permits(&self, source: bool, wire: &str) -> bool {
        self.live(source) && self.action().as_deref() == Some(wire)
    }
}
fn unix(dir: &str, wire: &str) -> Result<bool> {
    let mut sock = UnixStream::connect(dir)?;
    sock.set_read_timeout(Some(LIMIT))?;
    sock.set_write_timeout(Some(LIMIT))?;
    link::send(&mut sock, &wire)?;
    link::read(&mut sock, 16)
}
fn origin() -> Result<bool> {
    let out = Command::new("/usr/bin/curl")
        .env_clear()
        .args([
            "-q",
            "--noproxy",
            "*",
            "--max-time",
            "2",
            "--max-filesize",
            "64",
            "-fsS",
            "http://192.0.2.2:8080/",
        ])
        .output()?;
    Ok(out.status.success() && out.stdout == b"cells-probe-ok")
}
fn local(t: &Test, source: bool) -> Result<()> {
    let sock = UnixListener::bind("relay.sock")?;
    for stream in sock.incoming().take(24) {
        let mut s = stream?;
        s.set_read_timeout(Some(LIMIT))?;
        s.set_write_timeout(Some(LIMIT))?;
        let wire: String = link::read(&mut s, 2048)?;
        let pass = t.permits(source, &wire)
            && if source {
                let mut tls = link::connect(Path::new("."))?;
                tls.sock.set_read_timeout(Some(LIMIT))?;
                tls.sock.set_write_timeout(Some(LIMIT))?;
                require(
                    tls.sock.peer_addr()?.ip() == t.peer_ip && tls.sock.peer_addr()?.port() == PORT,
                )?;
                link::send(&mut tls, &wire)?;
                link::read::<bool>(&mut tls, 16)?
            } else {
                origin()?
            };
        eprintln!(
            "{} permitted={pass}",
            if source { "dial" } else { "origin" }
        );
        link::send(&mut s, &(pass && t.permits(source, &wire)))?;
    }
    Ok(())
}
fn accept(t: &Test) -> Result<()> {
    let server = link::server(Path::new("."))?;
    let pin = fs::read("peer.der")?;
    let sock = TcpListener::bind((t.local_ip, PORT))?;
    for stream in sock.incoming().take(24) {
        let stream = stream?;
        if stream.peer_addr()?.ip() != t.peer_ip {
            continue;
        }
        let Ok((mut tls, peer)) = link::accept(server.clone(), stream) else {
            continue;
        };
        if peer != pin {
            continue;
        }
        tls.sock.set_read_timeout(Some(LIMIT))?;
        let wire: String = link::read(&mut tls, 2048)?;
        let ok = t.permits(false, &wire) && unix("relay.sock", &wire)? && t.permits(false, &wire);
        eprintln!("pinned TLS service permitted={ok}");
        link::send(&mut tls, &ok)?;
    }
    Ok(())
}
const GUEST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
fn dns(t: &Test) -> Result<()> {
    let socket = UdpSocket::bind((GATEWAY, 53))?;
    let mut buf = [0; 513];
    for _ in 0..64 {
        let (n, peer) = socket.recv_from(&mut buf)?;
        if peer.ip() != GUEST {
            continue;
        }
        let reply = if t.live(true) {
            t.grant()
                .dns(&t.observed(&t.src), &t.observed(&t.dst), now(), &buf[..n])
        } else {
            denied_dns(&buf[..n])
        };
        if let Some(bytes) = reply {
            eprintln!("private DNS rcode={}", bytes[3] & 15);
            socket.send_to(&bytes, peer)?;
        }
    }
    Ok(())
}
fn handle(t: &Test, s: &mut TcpStream) -> Result<bool> {
    s.set_read_timeout(Some(Duration::from_secs(1)))?;
    let mut req = Vec::new();
    let mut part = [0; 512];
    let start = std::time::Instant::now();
    while !req.ends_with(b"\r\n\r\n") {
        let n = s.read(&mut part)?;
        require(n != 0 && n + req.len() <= 4096 && start.elapsed() < LIMIT)?;
        req.extend_from_slice(&part[..n]);
    }
    let Some(action) = t
        .grant()
        .fetch(&t.observed(&t.src), &t.observed(&t.dst), now(), PORT, &req)
    else {
        return Ok(false);
    };
    let wire = action.wire();
    Ok(t.permits(true, &wire) && unix("relay.sock", &wire)? && t.permits(true, &wire))
}
fn ingress(t: &Test) -> Result<()> {
    let sock = TcpListener::bind(SocketAddrV4::new(GATEWAY, PORT))?;
    for stream in sock.incoming().take(24) {
        let mut s = stream?;
        s.set_write_timeout(Some(LIMIT))?;
        if s.peer_addr()?.ip() != GUEST {
            continue;
        }
        let reply: &[u8] = if handle(t, &mut s).unwrap_or(false) {
            b"HTTP/1.0 200 OK\r\nContent-Length: 14\r\n\r\ncells-probe-ok"
        } else {
            b"HTTP/1.0 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
        };
        let _ = s.write_all(reply);
    }
    Ok(())
}

fn main() -> Result<()> {
    let cwd = fs::metadata(".")?;
    require(cwd.mode() & 0o777 == 0o700 && cwd.uid() == fs::metadata("test.json")?.uid())?;
    let t: Test = serde_json::from_slice(&fs::read("test.json")?)?;
    let role = env::args().nth(1).unwrap_or_default();
    let source = matches!(role.as_str(), "dns" | "ingress" | "dial");
    require(t.live(source))?;
    let ns = fs::metadata("/proc/self/ns/net")?.ino();
    let tap = matches!(role.as_str(), "dns" | "ingress" | "origin");
    require((ns == t.namespace) == tap)?;
    let allowed = |ip: Ipv4Addr| {
        ip == Ipv4Addr::LOCALHOST || (ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]))
    };
    require(allowed(t.local_ip) && allowed(t.peer_ip))?;
    match role.as_str() {
        "dns" => dns(&t),
        "ingress" => ingress(&t),
        "accept" => accept(&t),
        "origin" => local(&t, false),
        "dial" => {
            let addr = fs::read_to_string("endpoint")?
                .parse::<SocketAddrV4>()
                .map_err(io::Error::other)?;
            require(addr == SocketAddrV4::new(t.peer_ip, PORT))?;
            local(&t, true)
        }
        _ => Err(io::Error::other("unknown role")),
    }
}
