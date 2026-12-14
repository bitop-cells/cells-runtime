//! RC26 isolated application acceptance: a toy HTTP frontend calls a toy API,
//! which queries a real throwaway PostgreSQL 17 with disposable rows. Every DNS
//! answer, TCP open, byte transfer and withdrawal is decided by the runtime's
//! own `cells_runtime::project::Window::handle`; this file holds no policy
//! logic of its own. Run via tests/project_app.py, which owns the database.
//!
//! Fixture only. Each Firecracker vsock is modelled by a private `UnixStream`
//! pair: the guest end of a source attachment and, for a dial, the destination
//! guest's in-VM helper, which answers the `CONNECT 8002` handshake and the
//! port acknowledgement. After that one-byte ack each guest end speaks the
//! shared `Framed` codec, so a graceful half-close is an explicit end-of-stream
//! frame rather than a socket shutdown; the host copies those bytes unchanged.
//! Every endpoint lives on one host. Destination
//! services are real ephemeral loopback listeners and the private PostgreSQL
//! socket. No VM, worker, deployment or credential is involved.
use cells_core::project::{
    Member, Project,
    network::{Endpoint, Policy, Rule},
};
use cells_runtime::project::{Window, framing::Framed};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{self, ErrorKind, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream},
    os::unix::net::UnixStream,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime},
};

const PROJECT: &str = "shop";
const HOST: &str = "worker-a";
const DB_PORT: u16 = 5432;
const TICK: Duration = Duration::from_millis(50);
const LIMIT: Duration = Duration::from_secs(5);
const ROWS: [&str; 3] = ["disposable-alpha", "disposable-beta", "disposable-gamma"];

fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn fqdn(member: &str) -> String {
    format!("{member}.{PROJECT}.cells.internal")
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is set by tests/project_app.py"))
}

fn loopback() -> TcpListener {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    assert!(listener.local_addr().unwrap().ip().is_loopback());
    listener
}

/// The only TCP connect in this file. Nothing may leave loopback.
fn connect(addr: SocketAddr) -> io::Result<TcpStream> {
    assert!(addr.ip().is_loopback(), "refusing non-loopback {addr}");
    TcpStream::connect_timeout(&addr, LIMIT)
}

fn wait(mut done: impl FnMut() -> bool) -> bool {
    let until = Instant::now() + LIMIT;
    loop {
        if done() {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
        thread::sleep(TICK);
    }
}

// ---- byte splicing (fixture plumbing, no decisions) ------------------------------

trait Duplex: Read + Write + Send + Sized + 'static {
    fn dup(&self) -> io::Result<Self>;
    fn close(&mut self, how: Shutdown);
    fn untimed(&self) -> io::Result<()>;
}

macro_rules! duplex {
    ($t:ty) => {
        impl Duplex for $t {
            fn dup(&self) -> io::Result<Self> {
                self.try_clone()
            }
            fn close(&mut self, how: Shutdown) {
                let _ = self.shutdown(how);
            }
            fn untimed(&self) -> io::Result<()> {
                self.set_read_timeout(None)?;
                self.set_write_timeout(None)
            }
        }
    };
}
duplex!(TcpStream);
duplex!(UnixStream);

/// A guest's vsock stream after the one-byte ack. Each direction wraps its own
/// clone of the socket; `copy` only ever reads `rx` or writes `tx` of one
/// value. A half-close is `Framed::finish`; an abort shuts the socket itself.
struct Framing {
    rx: Framed<UnixStream>,
    tx: Framed<UnixStream>,
    raw: UnixStream,
}

impl Framing {
    /// Wraps a socket that has not carried any framed bytes yet.
    fn new(raw: UnixStream) -> io::Result<Self> {
        Ok(Framing {
            rx: Framed::new(raw.try_clone()?),
            tx: Framed::new(raw.try_clone()?),
            raw,
        })
    }

    fn finish(&mut self) -> io::Result<()> {
        self.tx.finish()
    }
}

impl Read for Framing {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.rx.read(buf)
    }
}

impl Write for Framing {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tx.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.tx.flush()
    }
}

impl Duplex for Framing {
    /// Only before any framed I/O, as `splice` does: decoder state is not shared.
    fn dup(&self) -> io::Result<Self> {
        Framing::new(self.raw.try_clone()?)
    }
    fn close(&mut self, how: Shutdown) {
        let _ = match how {
            Shutdown::Write => self.finish(),
            _ => self.raw.shutdown(Shutdown::Both),
        };
    }
    fn untimed(&self) -> io::Result<()> {
        self.raw.untimed()
    }
}

/// One direction. EOF is forwarded as a half-close; an error closes both.
fn copy(mut from: impl Duplex, mut to: impl Duplex) {
    let mut buf = [0; 16384];
    loop {
        match from.read(&mut buf) {
            Ok(0) => return to.close(Shutdown::Write),
            Ok(n) if to.write_all(&buf[..n]).and_then(|()| to.flush()).is_ok() => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            _ => break,
        }
    }
    from.close(Shutdown::Both);
    to.close(Shutdown::Both);
}

fn splice(a: impl Duplex, b: impl Duplex) -> io::Result<()> {
    a.untimed()?;
    b.untimed()?;
    let (a2, b2) = (a.dup()?, b.dup()?);
    thread::spawn(move || copy(a, b));
    thread::spawn(move || copy(b2, a2));
    Ok(())
}

fn accept_loop(
    listener: TcpListener,
    stop: Arc<AtomicBool>,
    mut handle: impl FnMut(TcpStream) + Send + 'static,
) -> JoinHandle<()> {
    listener.set_nonblocking(true).unwrap();
    thread::spawn(move || {
        while !stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((socket, peer)) => {
                    assert!(peer.ip().is_loopback());
                    // BSD sockets inherit O_NONBLOCK from the listener.
                    socket.set_nonblocking(false).unwrap();
                    handle(socket);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => thread::sleep(TICK / 5),
                Err(e) => panic!("accept: {e}"),
            }
        }
    })
}

// ---- host supervisor -------------------------------------------------------------

#[derive(Clone)]
enum Service {
    Tcp(SocketAddr),
    Unix(PathBuf),
}

/// The host side of one worker. It owns the current authorization window,
/// binds each accepted vsock stream to the attachment that produced it, and
/// models each destination guest's vsock listener. Every decision about a
/// request is `Window::handle`'s.
#[derive(Default)]
struct Host {
    policy: Mutex<Option<Policy>>,
    window: Mutex<Option<Arc<Window>>>,
    attached: Mutex<Vec<Endpoint>>,
    services: Mutex<BTreeMap<(String, u16), Service>>,
    /// Destinations `Window::handle` chose to dial, by Cell ID.
    dials: Mutex<BTreeMap<String, usize>>,
    /// Guest opens refused before the stream was acknowledged.
    denials: AtomicUsize,
    /// `Window::handle` calls still running.
    active: AtomicUsize,
    /// Destination handshakes that deviated from the vsock protocol.
    faults: AtomicUsize,
    stop: Arc<AtomicBool>,
}

struct Running<'a>(&'a AtomicUsize);
impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Host {
    /// A new policy is a new authorization: revoke the old window first, so
    /// its open streams are withdrawn even before their next recheck.
    fn install(&self, policy: Option<Policy>) {
        let mut window = self.window.lock().unwrap();
        if let Some(old) = window.take() {
            old.revoke();
        }
        *self.policy.lock().unwrap() = policy.clone();
        *window = policy.map(|p| Arc::new(Window::new(p, HOST).expect("same-host window")));
    }

    fn counts(&self) -> Option<Vec<usize>> {
        let w = self.window.lock().unwrap().clone()?;
        w.stream_counts(|p| self.policy.lock().unwrap().as_ref() == Some(p))
            .ok()
    }

    fn route(&self, cell: &Endpoint, port: u16, service: Service) {
        if let Service::Tcp(addr) = &service {
            assert!(addr.ip().is_loopback());
        }
        let key = (cell.cell_id.clone(), port);
        self.services.lock().unwrap().insert(key, service);
    }

    fn dials(&self, cell: &Endpoint) -> usize {
        *self.dials.lock().unwrap().get(&cell.cell_id).unwrap_or(&0)
    }

    fn denials(&self) -> usize {
        self.denials.load(Ordering::SeqCst)
    }

    fn attach(self: &Arc<Self>, name: &str, source: Endpoint) -> Cell {
        self.attached.lock().unwrap().push(source.clone());
        Cell {
            name: name.into(),
            source,
            host: self.clone(),
        }
    }

    /// The supervisor accepted a vsock connection from `source`'s guest. The
    /// returned stream is the guest's end. Without a window it is refused.
    fn accept(self: &Arc<Self>, source: &Endpoint) -> UnixStream {
        let (peer, guest) = UnixStream::pair().unwrap();
        let Some(window) = self.window.lock().unwrap().clone() else {
            return guest;
        };
        let (host, source) = (self.clone(), source.clone());
        self.active.fetch_add(1, Ordering::SeqCst);
        thread::spawn(move || {
            let _running = Running(&host.active);
            let current = |p: &Policy| {
                host.policy.lock().unwrap().as_ref() == Some(p) && {
                    let attached = host.attached.lock().unwrap();
                    p.endpoints.iter().all(|e| attached.contains(e))
                }
            };
            let _ = window.handle(peer, &source, current, |dest| host.vsock(dest));
        });
        guest
    }

    /// Opens the destination's Firecracker vsock UDS. The other end is that
    /// guest's helper, listening on vsock port 8002.
    fn vsock(self: &Arc<Self>, dest: &Endpoint) -> io::Result<UnixStream> {
        *self
            .dials
            .lock()
            .unwrap()
            .entry(dest.cell_id.clone())
            .or_default() += 1;
        let (uds, helper) = UnixStream::pair()?;
        let (host, cell) = (self.clone(), dest.cell_id.clone());
        thread::spawn(move || {
            if let Err(e) = host.helper(helper, cell)
                && e.kind() == ErrorKind::InvalidData
            {
                host.faults.fetch_add(1, Ordering::SeqCst);
            }
        });
        Ok(uds)
    }

    /// The destination guest's side: Firecracker's `CONNECT 8002` / `OK`
    /// exchange, then the port, then a one-byte accept for a service that is
    /// really listening. Everything after the accept is framed.
    fn helper(&self, mut s: UnixStream, cell: String) -> io::Result<()> {
        s.set_read_timeout(Some(LIMIT))?;
        s.set_write_timeout(Some(LIMIT))?;
        let mut hello = [0; 13];
        s.read_exact(&mut hello)?;
        if &hello != b"CONNECT 8002\n" {
            return Err(ErrorKind::InvalidData.into());
        }
        s.write_all(b"OK 1073741824\n")?;
        let mut port = [0; 2];
        s.read_exact(&mut port)?;
        let port = u16::from_be_bytes(port);
        let service = self.services.lock().unwrap().get(&(cell, port)).cloned();
        let result = match service {
            Some(Service::Tcp(addr)) => connect(addr).and_then(|up| {
                s.write_all(&[1])?;
                splice(Framing::new(s.try_clone()?)?, up)
            }),
            Some(Service::Unix(path)) => UnixStream::connect(path).and_then(|up| {
                s.write_all(&[1])?;
                splice(Framing::new(s.try_clone()?)?, up)
            }),
            None => Err(ErrorKind::ConnectionRefused.into()),
        };
        if result.is_err() {
            let _ = s.write_all(&[0]);
        }
        result
    }

    fn quiesce(&self) -> bool {
        self.stop.store(true, Ordering::SeqCst);
        wait(|| self.active.load(Ordering::SeqCst) == 0)
    }
}

// ---- guests -----------------------------------------------------------------------

#[derive(Debug, PartialEq)]
enum Lookup {
    Answer(Ipv4Addr),
    NxDomain,
    Refused,
}

/// A guest. Its only channel out is its own vsock attachment, which the host
/// binds to `source`; nothing it sends can name another source.
#[derive(Clone)]
struct Cell {
    name: String,
    source: Endpoint,
    host: Arc<Host>,
}

fn dns_query(id: u16, name: &str) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

impl Cell {
    fn open(&self, request: &[u8]) -> io::Result<UnixStream> {
        let mut s = self.host.accept(&self.source);
        s.set_read_timeout(Some(LIMIT))?;
        s.set_write_timeout(Some(LIMIT))?;
        s.write_all(request)?;
        Ok(s)
    }

    fn lookup(&self, name: &str) -> Lookup {
        let q = dns_query(0x2600 | (name.len() as u16 & 0xff), name);
        let mut msg = vec![b'D'];
        msg.extend_from_slice(&(q.len() as u16).to_be_bytes());
        msg.extend_from_slice(&q);
        let mut len = [0; 2];
        let Ok(mut s) = self.open(&msg) else {
            return Lookup::Refused;
        };
        if s.read_exact(&mut len).is_err() {
            return Lookup::Refused;
        }
        let mut r = vec![0; u16::from_be_bytes(len) as usize];
        s.read_exact(&mut r).unwrap();
        assert_eq!(&r[..2], &q[..2]);
        let n = r.len();
        match (r[3] & 0x0f, r[7]) {
            (3, 0) => Lookup::NxDomain,
            (0, 1) => Lookup::Answer(Ipv4Addr::new(r[n - 4], r[n - 3], r[n - 2], r[n - 1])),
            other => panic!("unexpected DNS reply {other:?} for {name}"),
        }
    }

    fn resolve(&self, member: &str) -> Option<Ipv4Addr> {
        match self.lookup(&fqdn(member)) {
            Lookup::Answer(ip) => Some(ip),
            _ => None,
        }
    }

    /// The listener set the window publishes for this source.
    fn routes(&self) -> Option<Vec<SocketAddrV4>> {
        let mut s = self.open(b"L").ok()?;
        let mut count = [0; 2];
        s.read_exact(&mut count).ok()?;
        let mut out = Vec::new();
        for _ in 0..u16::from_be_bytes(count) {
            let mut entry = [0; 6];
            s.read_exact(&mut entry).unwrap();
            let ip = Ipv4Addr::new(entry[0], entry[1], entry[2], entry[3]);
            out.push(SocketAddrV4::new(
                ip,
                u16::from_be_bytes([entry[4], entry[5]]),
            ));
        }
        Some(out)
    }

    /// Opens a framed stream through the window. Err when it was not
    /// acknowledged.
    fn dial(&self, ip: Ipv4Addr, port: u16) -> io::Result<Framing> {
        let mut msg = vec![b'F'];
        msg.extend_from_slice(&ip.octets());
        msg.extend_from_slice(&port.to_be_bytes());
        let admitted = self.open(&msg).and_then(|mut s| {
            let mut ack = [0];
            s.read_exact(&mut ack)?;
            if ack != [1] {
                return Err(ErrorKind::PermissionDenied.into());
            }
            Framing::new(s)
        });
        if admitted.is_err() {
            self.host.denials.fetch_add(1, Ordering::SeqCst);
        }
        admitted
    }

    /// The in-guest helper's local listener, so an unmodified psql can use the
    /// window. It accepts exactly one loopback connection within LIMIT.
    fn shim(&self, ip: Ipv4Addr, port: u16) -> u16 {
        let listener = loopback();
        let local = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let cell = self.clone();
        thread::spawn(move || {
            let until = Instant::now() + LIMIT;
            let socket = loop {
                match listener.accept() {
                    Ok((s, peer)) => {
                        assert!(peer.ip().is_loopback());
                        break s;
                    }
                    Err(_) if Instant::now() < until => thread::sleep(TICK / 5),
                    Err(_) => return,
                }
            };
            socket.set_nonblocking(false).unwrap();
            if let Ok(up) = cell.dial(ip, port) {
                let _ = splice(socket, up);
            }
        });
        local
    }
}

fn refused(cell: &Cell, ip: Ipv4Addr, port: u16) -> bool {
    cell.dial(ip, port).is_err()
}

// ---- psql, launched by the driver -------------------------------------------------

// This crate never launches host programs. tests/project_app.py runs every real
// psql process and answers one JSON line per request on a private Unix socket.
fn launcher() -> UnixStream {
    let s = UnixStream::connect(env("CELLS_PG_LAUNCHER")).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    s.set_write_timeout(Some(LIMIT)).unwrap();
    s
}

fn call(stream: &mut UnixStream, request: Value) -> Value {
    stream.write_all(format!("{request}\n").as_bytes()).unwrap();
    let (mut reply, mut byte) = (Vec::new(), [0]);
    loop {
        stream.read_exact(&mut byte).unwrap();
        if byte[0] == b'\n' {
            break;
        }
        reply.push(byte[0]);
        assert!(reply.len() < 1 << 16);
    }
    serde_json::from_slice(&reply).unwrap()
}

/// One bounded psql invocation from inside `cell` to `ip:port`.
fn psql(cell: &Cell, ip: Ipv4Addr, port: u16, sql: &str) -> Result<String, String> {
    let local = cell.shim(ip, port);
    let app = format!("rc26-{}", cell.name);
    let r = call(
        &mut launcher(),
        json!({"op": "run", "port": local, "app": app, "sql": sql}),
    );
    let text = |k: &str| r[k].as_str().unwrap().to_owned();
    if r["ok"] == true {
        Ok(text("out"))
    } else {
        Err(text("err"))
    }
}

/// An open psql session held by the API cell across policy edits.
struct Session(UnixStream);

impl Session {
    fn open(cell: &Cell, ip: Ipv4Addr) -> Session {
        let local = cell.shim(ip, DB_PORT);
        let mut s = launcher();
        let r = call(
            &mut s,
            json!({"op": "session", "port": local, "app": "rc26-session"}),
        );
        assert_eq!(r["ok"], true);
        Session(s)
    }

    /// The next stdout line, or None once psql has exited or stayed silent.
    fn ask(&mut self, sql: &str) -> Option<String> {
        let r = call(&mut self.0, json!({"op": "ask", "sql": sql}));
        r["line"].as_str().map(str::to_owned)
    }

    /// psql's exit code, or None if it had to be killed.
    fn ended(&mut self) -> Option<i64> {
        call(&mut self.0, json!({"op": "end"}))["status"].as_i64()
    }
}

/// PostgreSQL backends opened by the application role, observed by the driver
/// directly on the private socket rather than through any cell.
fn backends() -> usize {
    let sql = "select count(*) from pg_stat_activity where usename = 'app'";
    let r = call(&mut launcher(), json!({"op": "observe", "sql": sql}));
    assert_eq!(r["ok"], true, "{r}");
    r["out"].as_str().unwrap().trim().parse().unwrap()
}

fn backends_reach(want: usize) -> bool {
    wait(|| backends() == want)
}

// ---- toy application --------------------------------------------------------------

fn read_request(socket: &mut TcpStream) -> Option<String> {
    socket.set_read_timeout(Some(LIMIT)).ok()?;
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        if bytes.len() >= 4096 {
            return None;
        }
        let mut part = [0; 512];
        let n = socket.read(&mut part).ok()?;
        if n == 0 {
            return None;
        }
        bytes.extend_from_slice(&part[..n]);
    }
    String::from_utf8(bytes).ok()
}

fn respond(mut socket: TcpStream, status: u16, body: &str) {
    let reason = if status == 200 { "OK" } else { "Error" };
    let _ = write!(
        socket,
        "HTTP/1.0 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

fn parse_response(raw: &[u8]) -> Option<(u16, String)> {
    let text = std::str::from_utf8(raw).ok()?;
    let (head, body) = text.split_once("\r\n\r\n")?;
    let status = head.strip_prefix("HTTP/1.0 ")?.get(..3)?.parse().ok()?;
    Some((status, body.to_owned()))
}

/// Plain GET through `cell`'s window. None when the stream was refused.
fn get_via(cell: &Cell, ip: Ipv4Addr, port: u16, path: &str) -> Option<(u16, String)> {
    let mut s = cell.dial(ip, port).ok()?;
    write!(
        s,
        "GET {path} HTTP/1.0\r\nHost: api.{PROJECT}.cells.internal\r\n\r\n"
    )
    .ok()?;
    // Half-close the request; the response still has to come back.
    s.finish().ok()?;
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    parse_response(&raw)
}

fn serve_api(cell: Cell, listener: TcpListener) -> JoinHandle<()> {
    let stop = cell.host.stop.clone();
    accept_loop(listener, stop, move |mut socket| {
        let Some(req) = read_request(&mut socket) else {
            return;
        };
        if !req.starts_with("GET /items HTTP/1.") {
            return respond(socket, 404, "not found");
        }
        let Some(db) = cell.resolve("db") else {
            return respond(socket, 503, "db: name not resolved");
        };
        match psql(&cell, db, DB_PORT, "select name from items order by id") {
            Ok(rows) => respond(socket, 200, &rows),
            Err(_) => respond(socket, 503, "db: unavailable"),
        }
    })
}

fn serve_web(cell: Cell, listener: TcpListener, api_port: u16) -> JoinHandle<()> {
    let stop = cell.host.stop.clone();
    accept_loop(listener, stop, move |mut socket| {
        let Some(req) = read_request(&mut socket) else {
            return;
        };
        if !req.starts_with("GET / HTTP/1.") {
            return respond(socket, 404, "not found");
        }
        let Some(api) = cell.resolve("api") else {
            return respond(socket, 502, "api: name not resolved");
        };
        match get_via(&cell, api, api_port, "/items") {
            Some((200, rows)) => {
                let items: String = rows.lines().map(|r| format!("<li>{r}</li>")).collect();
                respond(socket, 200, &format!("<ul>{items}</ul>"))
            }
            Some((status, body)) => respond(socket, 502, &format!("api: {status} {body}")),
            None => respond(socket, 502, "api: unreachable"),
        }
    })
}

/// The browser side of ingress. Not a cell and not subject to project policy.
fn browse(web: SocketAddr) -> (u16, String) {
    let mut s = connect(web).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    s.write_all(b"GET / HTTP/1.0\r\nHost: web\r\n\r\n").unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    parse_response(&raw).expect("frontend always answers")
}

// ---- policy fixture -----------------------------------------------------------------

struct Fixture {
    project: Project,
    web: Endpoint,
    api: Endpoint,
    db: Endpoint,
}

impl Fixture {
    fn new() -> Self {
        let lease = now() + 600;
        let endpoint = |cell_id: &str| Endpoint {
            cell_id: cell_id.into(),
            host: HOST.into(),
            generation: 1,
            expires_at: lease,
        };
        let members = [
            ("web", "c-26000000000000000000000000000001"),
            ("api", "c-26000000000000000000000000000002"),
            ("db", "c-26000000000000000000000000000003"),
        ];
        Fixture {
            project: Project {
                name: PROJECT.into(),
                revision: 1,
                members: members
                    .iter()
                    .map(|(name, cell_id)| Member {
                        name: (*name).into(),
                        cell_id: (*cell_id).into(),
                    })
                    .collect(),
            },
            web: endpoint(members[0].1),
            api: endpoint(members[1].1),
            db: endpoint(members[2].1),
        }
    }

    /// Rules name project members, never Cell IDs or addresses.
    fn rule(from: &str, to: &str, port: u16) -> Rule {
        Rule {
            from: from.into(),
            to: to.into(),
            port,
        }
    }

    fn issue(&self, rules: Vec<Rule>) -> Policy {
        let issued_at = now();
        Policy {
            owner: "rc26-owner".into(),
            runner: "rc26-runner".into(),
            project: self.project.clone(),
            issued_at,
            expires_at: issued_at + 240,
            endpoints: vec![self.web.clone(), self.api.clone(), self.db.clone()],
            rules,
        }
    }
}

#[test]
#[ignore = "tests/project_app.py provisions a throwaway PostgreSQL 17 on a private socket"]
fn isolated_application_acceptance() {
    let socket_dir = PathBuf::from(env("CELLS_PG_SOCKET"));
    let pg_socket = socket_dir.join(format!(".s.PGSQL.{DB_PORT}"));
    assert!(
        pg_socket.exists(),
        "PostgreSQL listens only on {pg_socket:?}"
    );
    let f = Fixture::new();
    let host = Arc::new(Host::default());

    let web_listener = loopback();
    let api_listener = loopback();
    let web_addr = web_listener.local_addr().unwrap();
    let api_port = api_listener.local_addr().unwrap().port();
    assert!(api_port >= 1024 && api_port != 3128 && api_port != DB_PORT);
    host.route(
        &f.api,
        api_port,
        Service::Tcp(api_listener.local_addr().unwrap()),
    );
    host.route(&f.db, DB_PORT, Service::Unix(pg_socket.clone()));
    host.route(&f.web, web_addr.port(), Service::Tcp(web_addr));

    let web = host.attach("web", f.web.clone());
    let api = host.attach("api", f.api.clone());
    let db = host.attach("db", f.db.clone());
    let servers = [
        serve_web(web.clone(), web_listener, api_port),
        serve_api(api.clone(), api_listener),
    ];
    let full = vec![
        Fixture::rule("web", "api", api_port),
        Fixture::rule("api", "db", DB_PORT),
    ];
    assert_eq!(backends(), 0);

    // Deny by default: without a window every request is refused unread.
    assert_eq!(web.lookup(&fqdn("api")), Lookup::Refused);
    assert_eq!(web.routes(), None);
    let (status, body) = browse(web_addr);
    assert_eq!((status, body.as_str()), (502, "api: name not resolved"));
    assert_eq!((host.dials(&f.api), host.dials(&f.db)), (0, 0));

    // 1. Issue the application policy on one host.
    host.install(Some(f.issue(full.clone())));
    assert_eq!(host.counts(), Some(vec![0, 0]));
    let api_ip = web.resolve("api").expect("web may resolve api");
    let db_ip = api.resolve("db").expect("api may resolve db");
    eprintln!("resolved api={api_ip} db={db_ip}");
    assert_eq!(
        web.routes(),
        Some(vec![SocketAddrV4::new(api_ip, api_port)])
    );
    assert_eq!(api.routes(), Some(vec![SocketAddrV4::new(db_ip, DB_PORT)]));
    assert_eq!(db.routes(), Some(vec![]));
    for (cell, hidden) in [
        (&web, "db"),
        (&web, "web"),
        (&api, "web"),
        (&db, "api"),
        (&db, "web"),
    ] {
        assert_eq!(
            cell.lookup(&fqdn(hidden)),
            Lookup::NxDomain,
            "{} must not see {hidden}",
            cell.name
        );
    }
    for name in [
        "nope.shop.cells.internal",
        "api.other.cells.internal",
        "api.svc.cells.internal",
        "api.shop.cells.internal.example",
    ] {
        assert_eq!(web.lookup(name), Lookup::NxDomain, "{name}");
    }
    // A stale attachment generation is a different source: it sees nothing.
    let stale = host.attach(
        "stale-api",
        Endpoint {
            generation: 2,
            ..f.api.clone()
        },
    );
    assert_eq!(stale.lookup(&fqdn("db")), Lookup::NxDomain);
    assert_eq!(stale.routes(), Some(vec![]));
    assert!(refused(&stale, db_ip, DB_PORT), "generation is exact");

    let (status, body) = browse(web_addr);
    let expected: String = ROWS.iter().map(|r| format!("<li>{r}</li>")).collect();
    assert_eq!((status, body), (200, format!("<ul>{expected}</ul>")));
    let (api_dials, db_dials) = (host.dials(&f.api), host.dials(&f.db));
    assert_eq!((api_dials, db_dials), (1, 1));
    assert_eq!(
        psql(&api, db_ip, DB_PORT, "select count(*) from items").as_deref(),
        Ok("3\n")
    );
    let db_dials = db_dials + 1;

    // Web cannot reach the database even when it skips DNS and dials the
    // address: the window never dials the destination at all.
    let denials = host.denials();
    assert!(refused(&web, db_ip, DB_PORT));
    let err = psql(&web, db_ip, DB_PORT, "select 1").unwrap_err();
    eprintln!("web -> db psql refused: {}", err.trim());
    assert!(!err.contains("disposable"));
    // Reverse direction of an allowed rule and unknown addresses are refused.
    assert!(refused(&db, api_ip, api_port));
    assert!(get_via(&db, api_ip, api_port, "/items").is_none());
    assert!(refused(&api, Ipv4Addr::LOCALHOST, web_addr.port()));
    assert!(refused(&web, Ipv4Addr::new(192, 0, 2, 1), api_port));
    assert!(refused(&web, api_ip, DB_PORT), "port is exact");
    assert_eq!(host.denials(), denials + 7);
    assert_eq!(
        (host.dials(&f.api), host.dials(&f.db)),
        (api_dials, db_dials)
    );
    assert_eq!(host.dials(&f.web), 0);

    // An open session through the window, observed by the server.
    let mut session = Session::open(&api, db_ip);
    assert_eq!(
        session
            .ask("select 'rows=' || count(*) from items;")
            .as_deref(),
        Some("rows=3")
    );
    assert!(backends_reach(1));
    assert_eq!(
        host.counts(),
        Some(vec![0, 1]),
        "only the psql session is established"
    );
    let db_dials = db_dials + 1;
    assert_eq!(host.dials(&f.db), db_dials);

    // 2. Exact edit: withdraw only api -> db. The idle session is cut by the
    // window before the client sends anything else; web -> api is unaffected.
    let prior = host.window.lock().unwrap().clone().unwrap();
    host.install(Some(f.issue(vec![full[0].clone()])));
    assert!(prior.stream_counts(|_| true).is_err());
    assert_eq!(host.counts(), Some(vec![0]));
    assert!(backends_reach(0), "open session withdrawn");
    assert_eq!(session.ask("select 'rows=' || count(*) from items;"), None);
    let status = session.ended().expect("psql exits once its server is gone");
    assert_ne!(status, 0);
    assert_eq!(api.lookup(&fqdn("db")), Lookup::NxDomain, "DNS withdrawn");
    assert_eq!(api.routes(), Some(vec![]));
    assert!(web.resolve("api").is_some(), "other rule unchanged");
    let (status, body) = browse(web_addr);
    assert_eq!(
        (status, body.as_str()),
        (502, "api: 503 db: name not resolved")
    );
    assert!(refused(&api, db_ip, DB_PORT), "skipping DNS does not help");
    assert!(psql(&api, db_ip, DB_PORT, "select 1").is_err());
    thread::sleep(Duration::from_millis(300));
    assert_eq!(backends(), 0, "no silent recreation");
    assert_eq!(host.dials(&f.db), db_dials, "no silent recreation");
    assert_eq!(host.dials(&f.api), api_dials + 1);

    // 3. Reissue the full policy and open a fresh session.
    host.install(Some(f.issue(full.clone())));
    let (status, _) = browse(web_addr);
    assert_eq!(status, 200);
    let db_ip = api.resolve("db").expect("reissued rule");
    let mut session = Session::open(&api, db_ip);
    assert_eq!(
        session.ask("select 'second=' || 1;").as_deref(),
        Some("second=1")
    );
    assert!(backends_reach(1));
    assert_eq!(
        host.counts(),
        Some(vec![0, 1]),
        "only the psql session is established"
    );
    let (api_dials, db_dials) = (host.dials(&f.api), host.dials(&f.db));

    // 4. Withdraw the whole policy.
    host.install(None);
    assert_eq!(host.counts(), None);
    assert!(backends_reach(0), "open session withdrawn");
    assert_eq!(session.ask("select 1;"), None);
    assert_ne!(session.ended().expect("psql exits"), 0);
    for (cell, member) in [(&web, "api"), (&api, "db"), (&web, "db"), (&db, "api")] {
        let refused = cell.lookup(&fqdn(member));
        assert_eq!(refused, Lookup::Refused, "{} -> {member}", cell.name);
    }
    let (status, body) = browse(web_addr);
    assert_eq!((status, body.as_str()), (502, "api: name not resolved"));
    assert!(refused(&web, api_ip, api_port));
    assert!(refused(&api, db_ip, DB_PORT));
    assert!(psql(&api, db_ip, DB_PORT, "select 1").is_err());
    thread::sleep(Duration::from_millis(300));
    assert_eq!(backends(), 0, "no silent recreation");
    assert_eq!(
        (host.dials(&f.api), host.dials(&f.db)),
        (api_dials, db_dials)
    );

    assert!(host.quiesce(), "every window stream ended");
    assert_eq!(host.faults.load(Ordering::SeqCst), 0, "vsock handshake");
    for s in servers {
        s.join().unwrap();
    }
    eprintln!("RC26 acceptance passed through cells_runtime::project::Window::handle");
}
