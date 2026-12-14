//! Project-only guest mode. Holds no project policy: the worker on host CID 2
//! decides every name, peer and flow. This side only moves bounded frames
//! between guest loopback and the worker, and fails closed on any doubt.
//!
//! Wire formats (all integers big-endian):
//! - inbound, host -> guest vsock 8002: `u16 port`; reply `1` only after the
//!   guest connected to `127.0.0.1:port`, then length-prefixed frames in both directions.
//! - DNS, guest -> worker vsock 9001: `D u16 len packet`; reply `u16 len packet`.
//! - listeners, guest -> worker vsock 9001: `L`; reply `u16 count` (<= 32) and
//!   `count` items of `[127, 64..=127, x, y, port_hi, port_lo]`.
//! - outbound, guest -> worker vsock 9001: `F` and one 6-byte item; reply `1`,
//!   then length-prefixed frames in both directions.
use cells_core::project::network::{MAX_RULES as MAX_TARGETS, project_port as port_allowed};
use cells_runtime::project::framing::{Framed, MAX_FRAME};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, ErrorKind, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use vsock::{VsockListener, VsockStream};

type Result<T> = io::Result<T>;
type Target = [u8; 6];

const HOST_CID: u32 = 2;
const ANY_CID: u32 = u32::MAX;
const INBOUND_PORT: u32 = 8002;
const WORKER_PORT: u32 = 9001;
const ACK: u8 = 1;

const MAX_INBOUND: usize = 32;
const MAX_OUTBOUND: usize = 32;
const MAX_DNS: usize = 8;
const DNS_MAX: usize = 512;
const DNS_HEADER: usize = 12;
const HANDSHAKE: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_secs(1);
const ACCEPT_TICK: Duration = Duration::from_millis(100);
const STACK: usize = 256 * 1024;
const BUFFER: usize = MAX_FRAME;
const LIMITS: Limits = Limits {
    tick: Duration::from_secs(1),
    idle: Duration::from_secs(120),
    cap: 1 << 30,
};

fn invalid() -> io::Error {
    io::Error::other("invalid project guest frame")
}

/// Relay bounds. `tick` is how often a blocked reader wakes to check
/// cancellation and idleness; `cap` bounds bytes per direction.
#[derive(Clone, Copy)]
struct Limits {
    tick: Duration,
    idle: Duration,
    cap: u64,
}

/// A counting semaphore that never blocks: a full pool refuses work.
#[derive(Clone)]
struct Slots(Arc<AtomicUsize>, usize);
struct Slot(Arc<AtomicUsize>);
impl Slots {
    fn new(max: usize) -> Self {
        Self(Arc::new(AtomicUsize::new(0)), max)
    }
    fn take(&self) -> Option<Slot> {
        self.0
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < self.1).then_some(n + 1)
            })
            .ok()
            .map(|_| Slot(self.0.clone()))
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Spawn without panicking. On failure the closure, and everything it owns
/// (streams, slots), is dropped, which closes those streams.
fn spawn(f: impl FnOnce() + Send + 'static) -> bool {
    thread::Builder::new().stack_size(STACK).spawn(f).is_ok()
}

/// The stream operations a relay needs, over TCP, vsock and (in tests) Unix.
trait Conn: Read + Write + Send + Sized + 'static {
    fn duplicate(&self) -> Result<Self>;
    fn close(&self, how: Shutdown);
    fn finish(&mut self) -> Result<()> {
        self.close(Shutdown::Write);
        Ok(())
    }
    fn timeouts(&self, read: Option<Duration>, write: Option<Duration>) -> Result<()>;
}
macro_rules! conn {
    ($t:ty) => {
        impl Conn for $t {
            fn duplicate(&self) -> Result<Self> {
                self.try_clone()
            }
            fn close(&self, how: Shutdown) {
                let _ = self.shutdown(how);
            }
            fn timeouts(&self, read: Option<Duration>, write: Option<Duration>) -> Result<()> {
                self.set_read_timeout(read)?;
                self.set_write_timeout(write)
            }
        }
    };
}
conn!(TcpStream);
conn!(VsockStream);

// Only duplicate before either direction starts. Each pump then owns
// its decoder or encoder until its TCP half of the channel finishes.
impl<C: Conn> Conn for Framed<C> {
    fn duplicate(&self) -> Result<Self> {
        self.get_ref().duplicate().map(Framed::new)
    }
    fn close(&self, how: Shutdown) {
        self.get_ref().close(how);
    }
    fn finish(&mut self) -> Result<()> {
        Framed::finish(self)
    }
    fn timeouts(&self, read: Option<Duration>, write: Option<Duration>) -> Result<()> {
        self.get_ref().timeouts(read, write)
    }
}

fn target_port(t: &Target) -> u16 {
    u16::from_be_bytes([t[4], t[5]])
}

fn valid_target(t: &Target) -> bool {
    t[0] == 127 && (64..=127).contains(&t[1]) && port_allowed(target_port(t))
}

fn target_addr(t: &Target) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::new(t[0], t[1], t[2], t[3]), target_port(t))
}

/// Parse a listener list body. Any invalid or repeated item rejects all.
fn parse_targets(body: &[u8]) -> Option<BTreeSet<Target>> {
    let (items, rest) = body.as_chunks::<6>();
    if !rest.is_empty() || items.len() > MAX_TARGETS {
        return None;
    }
    let mut set = BTreeSet::new();
    for t in items {
        if !valid_target(t) || !set.insert(*t) {
            return None;
        }
    }
    Some(set)
}

fn read_targets<C: Conn>(mut up: C) -> Result<BTreeSet<Target>> {
    up.timeouts(Some(HANDSHAKE), Some(HANDSHAKE))?;
    up.write_all(b"L")?;
    let mut count = [0; 2];
    up.read_exact(&mut count)?;
    let count = usize::from(u16::from_be_bytes(count));
    if count > MAX_TARGETS {
        return Err(invalid());
    }
    let mut body = vec![0; count * 6];
    up.read_exact(&mut body)?;
    parse_targets(&body).ok_or_else(invalid)
}

/// Accept only a plain query from guest loopback that fits classic UDP DNS.
fn dns_query(packet: &[u8], peer: SocketAddr) -> Option<&[u8]> {
    (peer.ip().is_loopback()
        && (DNS_HEADER..=DNS_MAX).contains(&packet.len())
        && packet[2] & 0x80 == 0)
        .then_some(packet)
}

fn dns_exchange<C: Conn>(mut up: C, query: &[u8]) -> Result<Vec<u8>> {
    if !(DNS_HEADER..=DNS_MAX).contains(&query.len()) {
        return Err(invalid());
    }
    up.timeouts(Some(HANDSHAKE), Some(HANDSHAKE))?;
    let mut frame = Vec::with_capacity(query.len() + 3);
    frame.push(b'D');
    frame.extend_from_slice(&(query.len() as u16).to_be_bytes());
    frame.extend_from_slice(query);
    up.write_all(&frame)?;
    let mut len = [0; 2];
    up.read_exact(&mut len)?;
    let len = usize::from(u16::from_be_bytes(len));
    if !(DNS_HEADER..=DNS_MAX).contains(&len) {
        return Err(invalid());
    }
    let mut response = vec![0; len];
    up.read_exact(&mut response)?;
    if response[..2] != query[..2] || response[2] & 0x80 == 0 {
        return Err(invalid());
    }
    Ok(response)
}

struct Flow {
    cancel: Arc<AtomicBool>,
    start: Instant,
    last: AtomicU64,
}
impl Flow {
    fn now(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
    fn touch(&self) {
        self.last.store(self.now(), Ordering::SeqCst);
    }
    fn idle(&self) -> Duration {
        Duration::from_millis(self.now().saturating_sub(self.last.load(Ordering::SeqCst)))
    }
}

fn abort<A: Conn, B: Conn>(a: &A, b: &B) {
    a.close(Shutdown::Both);
    b.close(Shutdown::Both);
}

/// Copy one direction. EOF half-closes the destination; anything else
/// (error, cap, cancellation, idleness of both directions) aborts both.
fn pump<R: Conn, W: Conn>(mut src: R, mut dst: W, flow: &Flow, lim: Limits) {
    let mut buf = vec![0; BUFFER];
    let mut total = 0u64;
    loop {
        if flow.cancel.load(Ordering::SeqCst) {
            return abort(&src, &dst);
        }
        match src.read(&mut buf) {
            Ok(0) => {
                if dst.finish().is_err() {
                    abort(&src, &dst);
                }
                return;
            }
            Ok(n) => {
                total = total.saturating_add(n as u64);
                if total > lim.cap || dst.write_all(&buf[..n]).is_err() {
                    return abort(&src, &dst);
                }
                flow.touch();
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if flow.idle() >= lim.idle {
                    return abort(&src, &dst);
                }
            }
            Err(_) => return abort(&src, &dst),
        }
    }
}

/// Bidirectional relay on the calling thread plus one helper thread, joined
/// before return so a caller's slot covers both.
fn relay<A: Conn, B: Conn>(a: A, b: B, cancel: &Arc<AtomicBool>, lim: Limits) {
    let set = a
        .timeouts(Some(lim.tick), Some(lim.idle))
        .and_then(|()| b.timeouts(Some(lim.tick), Some(lim.idle)));
    let (a2, b2) = match (set, a.duplicate(), b.duplicate()) {
        (Ok(()), Ok(a2), Ok(b2)) => (a2, b2),
        _ => return abort(&a, &b),
    };
    let flow = Arc::new(Flow {
        cancel: cancel.clone(),
        start: Instant::now(),
        last: AtomicU64::new(0),
    });
    let back = flow.clone();
    match thread::Builder::new()
        .stack_size(STACK)
        .spawn(move || pump(b2, a2, &back, lim))
    {
        Ok(handle) => {
            pump(a, b, &flow, lim);
            let _ = handle.join();
        }
        Err(_) => abort(&a, &b),
    }
}

/// Host -> guest: the worker already authorized this flow. Connect only to
/// guest loopback, acknowledge only after that succeeded.
fn serve_inbound<C: Conn>(mut peer: C, lim: Limits) -> Result<()> {
    peer.timeouts(Some(HANDSHAKE), Some(HANDSHAKE))?;
    let mut port = [0; 2];
    peer.read_exact(&mut port)?;
    let port = u16::from_be_bytes(port);
    if !port_allowed(port) {
        return Err(invalid());
    }
    let local =
        TcpStream::connect_timeout(&SocketAddr::from((Ipv4Addr::LOCALHOST, port)), HANDSHAKE)?;
    peer.write_all(&[ACK])?;
    relay(
        Framed::new(peer),
        local,
        &Arc::new(AtomicBool::new(false)),
        lim,
    );
    Ok(())
}

/// Guest -> worker: ask the worker to open `target`; the worker decides.
fn serve_outbound<C: Conn>(
    client: TcpStream,
    target: Target,
    connect: impl FnOnce() -> Result<C>,
    stop: &Arc<AtomicBool>,
    lim: Limits,
) -> Result<()> {
    client.set_nonblocking(false)?;
    if !client.peer_addr()?.ip().is_loopback() {
        return Err(invalid());
    }
    let mut up = connect()?;
    up.timeouts(Some(HANDSHAKE), Some(HANDSHAKE))?;
    let mut frame = [0; 7];
    frame[0] = b'F';
    frame[1..].copy_from_slice(&target);
    up.write_all(&frame)?;
    let mut ack = [0];
    up.read_exact(&mut ack)?;
    if ack[0] != ACK || stop.load(Ordering::SeqCst) {
        return Err(invalid());
    }
    relay(client, Framed::new(up), stop, lim);
    Ok(())
}

/// Accept on a nonblocking listener until retired. Retirement also cancels
/// every flow opened through it.
fn accept_loop<C, F>(
    listener: TcpListener,
    target: Target,
    stop: Arc<AtomicBool>,
    flows: Slots,
    connect: F,
    lim: Limits,
) where
    C: Conn,
    F: Fn() -> Result<C> + Clone + Send + 'static,
{
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((client, _)) => {
                let Some(slot) = flows.take() else { continue };
                let (stop, connect) = (stop.clone(), connect.clone());
                spawn(move || {
                    let _slot = slot;
                    let _ = serve_outbound(client, target, connect, &stop, lim);
                });
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => thread::sleep(ACCEPT_TICK),
        }
    }
}

/// A bound virtual listener. Dropping it retires the listener and its flows.
struct Bound(Arc<AtomicBool>);
impl Drop for Bound {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn open_listener<C, F>(target: Target, flows: Slots, connect: F, lim: Limits) -> Option<Bound>
where
    C: Conn,
    F: Fn() -> Result<C> + Clone + Send + 'static,
{
    if !valid_target(&target) {
        return None;
    }
    let listener = TcpListener::bind(target_addr(&target)).ok()?;
    listener.set_nonblocking(true).ok()?;
    let stop = Arc::new(AtomicBool::new(false));
    let s = stop.clone();
    spawn(move || accept_loop(listener, target, s, flows, connect, lim)).then_some(Bound(stop))
}

/// Make `bound` match `wanted`: retire what is gone, try to open what is new.
/// A failed open is retried on the next poll.
fn reconcile(
    bound: &mut BTreeMap<Target, Bound>,
    wanted: &BTreeSet<Target>,
    mut open: impl FnMut(Target) -> Option<Bound>,
) {
    bound.retain(|t, _| wanted.contains(t));
    for t in wanted {
        if bound.len() >= MAX_TARGETS {
            break;
        }
        if !bound.contains_key(t)
            && let Some(b) = open(*t)
        {
            bound.insert(*t, b);
        }
    }
}

fn worker() -> Result<VsockStream> {
    VsockStream::connect_with_cid_port(HOST_CID, WORKER_PORT)
}

fn listeners(flows: Slots) {
    let mut bound = BTreeMap::new();
    let mut misses = 0;
    loop {
        match worker().and_then(read_targets) {
            Ok(wanted) => {
                misses = 0;
                reconcile(&mut bound, &wanted, |t| {
                    open_listener(t, flows.clone(), worker, LIMITS)
                })
            }
            Err(e) => {
                misses += 1;
                // Every new connection still needs a fresh worker approval.
                if misses >= 3
                    || matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound)
                {
                    bound.clear();
                    misses = 0;
                }
            }
        }
        thread::sleep(POLL);
    }
}

fn dns(socket: UdpSocket, slots: Slots) {
    let socket = Arc::new(socket);
    let mut buf = [0; DNS_MAX + 1];
    loop {
        let (n, peer) = match socket.recv_from(&mut buf) {
            Ok(r) => r,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => {
                thread::sleep(ACCEPT_TICK);
                continue;
            }
        };
        let Some(query) = dns_query(&buf[..n], peer) else {
            continue;
        };
        let Some(slot) = slots.take() else { continue };
        let (query, socket) = (query.to_vec(), socket.clone());
        spawn(move || {
            let _slot = slot;
            if let Ok(response) = worker().and_then(|up| dns_exchange(up, &query)) {
                let _ = socket.send_to(&response, peer);
            }
        });
    }
}

fn inbound(listener: VsockListener, slots: Slots) -> Result<()> {
    loop {
        let (peer, addr) = match listener.accept() {
            Ok(r) => r,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => {
                thread::sleep(ACCEPT_TICK);
                continue;
            }
        };
        if addr.cid() != HOST_CID {
            continue;
        }
        let Some(slot) = slots.take() else { continue };
        spawn(move || {
            let _slot = slot;
            let _ = serve_inbound(peer, LIMITS);
        });
    }
}

/// Run the project-only helper. Binds before spawning so a bind failure is
/// returned to the main helper before it starts serving files.
pub(super) fn run() -> Result<()> {
    let resolver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 53))?;
    let listener = VsockListener::bind_with_cid_port(ANY_CID, INBOUND_PORT)?;
    let dns_slots = Slots::new(MAX_DNS);
    if !spawn(move || dns(resolver, dns_slots)) {
        return Err(io::Error::other("project guest DNS did not start"));
    }
    let outbound = Slots::new(MAX_OUTBOUND);
    if !spawn(move || listeners(outbound)) {
        return Err(io::Error::other("project guest listeners did not start"));
    }
    if !spawn(move || {
        let _ = inbound(listener, Slots::new(MAX_INBOUND));
    }) {
        return Err(io::Error::other("project guest receiver did not start"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;
    conn!(UnixStream);

    const FAST: Limits = Limits {
        tick: Duration::from_millis(20),
        idle: Duration::from_secs(5),
        cap: 1 << 20,
    };

    fn t(b: u8, c: u8, d: u8, port: u16) -> Target {
        let p = port.to_be_bytes();
        [127, b, c, d, p[0], p[1]]
    }

    // Model Firecracker 1.18 swallowing guest SEND-only shutdowns.
    struct GuestSocket(UnixStream);
    impl Read for GuestSocket {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
            self.0.read(buf)
        }
    }
    impl Write for GuestSocket {
        fn write(&mut self, buf: &[u8]) -> Result<usize> {
            self.0.write(buf)
        }
        fn flush(&mut self) -> Result<()> {
            self.0.flush()
        }
    }
    impl Conn for GuestSocket {
        fn duplicate(&self) -> Result<Self> {
            self.0.try_clone().map(Self)
        }
        fn close(&self, how: Shutdown) {
            if how != Shutdown::Write {
                self.0.close(how);
            }
        }
        fn timeouts(&self, r: Option<Duration>, w: Option<Duration>) -> Result<()> {
            self.0.timeouts(r, w)
        }
    }

    /// Exercise both real guest relays and the worker. Only the Firecracker
    /// transport is replaced with Unix socket pairs. A serial service cannot
    /// answer the next client until it sees the first client's EOF.
    #[test]
    fn sequential_server_first_streams_release_and_withdraw() {
        use cells_core::project::{
            Member, Project,
            network::{Endpoint, Policy, Rule},
        };
        use cells_runtime::project::Window;
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = server.local_addr().unwrap().port();
        let members: Vec<_> = ["api", "db"]
            .into_iter()
            .enumerate()
            .map(|(i, n)| Member {
                name: n.into(),
                cell_id: format!("c-{:032x}", i + 1),
            })
            .collect();
        let endpoints: Vec<_> = members
            .iter()
            .map(|m| Endpoint {
                cell_id: m.cell_id.clone(),
                host: "worker".into(),
                generation: 1,
                expires_at: now + 180,
            })
            .collect();
        let source = endpoints[0].clone();
        let window = Window::new(
            Policy {
                owner: "owner".into(),
                runner: "runner".into(),
                issued_at: now,
                expires_at: now + 120,
                project: Project {
                    name: "store".into(),
                    revision: 1,
                    members,
                },
                rules: vec![Rule {
                    from: "api".into(),
                    to: "db".into(),
                    port,
                }],
                endpoints,
            },
            "worker",
        )
        .unwrap();
        let local = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        for case in ["close", "half-close", "withdraw"] {
            let withdraw = case == "withdraw";
            thread::scope(|scope| {
                let mut app = TcpStream::connect(local.local_addr().unwrap()).unwrap();
                let (client, _) = local.accept().unwrap();
                let (up, peer) = UnixStream::pair().unwrap();
                let (remote, mut down) = UnixStream::pair().unwrap();
                let timeout = Some(Duration::from_secs(3));
                app.set_read_timeout(timeout).unwrap();
                down.set_read_timeout(timeout).unwrap();
                let outgoing = scope.spawn(|| {
                    serve_outbound(
                        client,
                        t(64, 0, 2, port),
                        || Ok(GuestSocket(up)),
                        &Arc::new(AtomicBool::new(false)),
                        FAST,
                    )
                });
                let host = scope.spawn(|| window.handle(peer, &source, |_| true, |_| Ok(remote)));
                let incoming = scope.spawn(move || {
                    let mut connect = [0; 13];
                    down.read_exact(&mut connect).unwrap();
                    assert_eq!(&connect, b"CONNECT 8002\n");
                    down.write_all(b"OK 8002\n").unwrap();
                    serve_inbound(GuestSocket(down), FAST)
                });
                // No blocking accept before the client has proved the data path.
                let server = &server;
                let service = scope.spawn(move || {
                    server.set_nonblocking(true).unwrap();
                    let start = Instant::now();
                    let mut db = loop {
                        match server.accept() {
                            Ok((db, _)) => break db,
                            Err(e)
                                if e.kind() == ErrorKind::WouldBlock
                                    && start.elapsed() < Duration::from_secs(3) =>
                            {
                                thread::sleep(Duration::from_millis(5))
                            }
                            Err(e) => panic!("no destination connection: {e}"),
                        }
                    };
                    db.set_read_timeout(timeout).unwrap();
                    db.write_all(b"ready\n").unwrap();
                    assert_eq!(db.read(&mut [0]).unwrap(), 0, "destination did not see EOF");
                    if case == "half-close" {
                        db.write_all(b"final").unwrap();
                    }
                });
                let mut greeting = [0; 6];
                app.read_exact(&mut greeting).unwrap();
                assert_eq!(&greeting, b"ready\n");
                if case == "half-close" {
                    app.shutdown(Shutdown::Write).unwrap();
                    let mut reply = Vec::new();
                    app.read_to_end(&mut reply).unwrap();
                    assert_eq!(reply, b"final");
                }
                if withdraw {
                    window.revoke();
                    assert_eq!(app.read(&mut [0]).unwrap(), 0);
                }
                drop(app);
                service.join().unwrap();
                assert_eq!(host.join().unwrap().is_err(), withdraw);
                incoming.join().unwrap().unwrap();
                outgoing.join().unwrap().unwrap();
            });
        }
    }

    fn run_relay(
        lim: Limits,
        cancel: Arc<AtomicBool>,
    ) -> (UnixStream, UnixStream, thread::JoinHandle<()>) {
        let (a, a_in) = UnixStream::pair().unwrap();
        let (b, b_in) = UnixStream::pair().unwrap();
        let h = thread::spawn(move || relay(a_in, b_in, &cancel, lim));
        a.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        b.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        (a, b, h)
    }

    fn read_all(s: &mut UnixStream) -> Vec<u8> {
        let mut v = Vec::new();
        let _ = s.read_to_end(&mut v);
        v
    }

    #[test]
    fn slots_bound_and_release() {
        let s = Slots::new(2);
        let a = s.take().unwrap();
        let _b = s.take().unwrap();
        assert!(s.take().is_none());
        drop(a);
        assert!(s.take().is_some());
    }

    #[test]
    fn ports_follow_project_rules() {
        assert!(!port_allowed(0));
        assert!(!port_allowed(1023));
        assert!(port_allowed(1024));
        assert!(!port_allowed(3128));
        assert!(port_allowed(65535));
    }

    #[test]
    fn targets_validate_all_or_nothing() {
        let good = [t(64, 0, 0, 8080), t(127, 255, 255, 1024), t(64, 0, 0, 8081)].concat();
        assert_eq!(parse_targets(&good).unwrap().len(), 3);
        assert_eq!(parse_targets(&[]).unwrap().len(), 0);
        for bad in [
            t(63, 0, 0, 8080),
            t(128, 0, 0, 8080),
            t(64, 0, 0, 3128),
            t(64, 0, 0, 1023),
            [10, 64, 0, 0, 31, 144],
        ] {
            assert!(parse_targets(&[good.clone(), bad.to_vec()].concat()).is_none());
        }
        assert!(parse_targets(&[good.clone(), t(64, 0, 0, 8080).to_vec()].concat()).is_none());
        assert!(parse_targets(&good[..17]).is_none());
        let many: Vec<u8> = (0..33).flat_map(|i| t(64, 0, i, 2000)).collect();
        assert!(parse_targets(&many).is_none());
        assert_eq!(
            target_addr(&t(65, 1, 2, 4000)).to_string(),
            "127.65.1.2:4000"
        );
    }

    #[test]
    fn read_targets_frames_and_bounds() {
        let (mine, mut theirs) = UnixStream::pair().unwrap();
        let h = thread::spawn(move || {
            let mut op = [0];
            theirs.read_exact(&mut op).unwrap();
            assert_eq!(op, *b"L");
            theirs.write_all(&[0, 2]).unwrap();
            theirs
                .write_all(&[t(64, 0, 1, 5000), t(64, 0, 2, 5000)].concat())
                .unwrap();
        });
        assert_eq!(read_targets(mine).unwrap().len(), 2);
        h.join().unwrap();

        let (mine, mut theirs) = UnixStream::pair().unwrap();
        let h = thread::spawn(move || {
            let mut op = [0];
            theirs.read_exact(&mut op).unwrap();
            let _ = theirs.write_all(&[0, 33]);
        });
        assert!(read_targets(mine).is_err());
        h.join().unwrap();

        let (mine, mut theirs) = UnixStream::pair().unwrap();
        let h = thread::spawn(move || {
            let mut op = [0];
            theirs.read_exact(&mut op).unwrap();
            theirs.write_all(&[0, 1, 127, 64]).unwrap();
        });
        assert!(read_targets(mine).is_err(), "short body");
        h.join().unwrap();
    }

    fn query() -> Vec<u8> {
        let mut q = vec![0xab, 0xcd, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1]);
        q
    }

    #[test]
    fn dns_accepts_only_loopback_queries() {
        let lo: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let q = query();
        assert!(dns_query(&q, lo).is_some());
        assert!(dns_query(&q, "10.0.0.1:5353".parse().unwrap()).is_none());
        assert!(dns_query(&q[..11], lo).is_none());
        assert!(dns_query(&[0; 513], lo).is_none());
        assert!(dns_query(&[0; 512], lo).is_some());
        let mut response = q.clone();
        response[2] |= 0x80;
        assert!(dns_query(&response, lo).is_none());
    }

    fn fake_dns(reply: Vec<u8>) -> (UnixStream, thread::JoinHandle<Vec<u8>>) {
        let (mine, mut theirs) = UnixStream::pair().unwrap();
        let h = thread::spawn(move || {
            let mut head = [0; 3];
            theirs.read_exact(&mut head).unwrap();
            let mut body = vec![0; usize::from(u16::from_be_bytes([head[1], head[2]]))];
            theirs.read_exact(&mut body).unwrap();
            let _ = theirs.write_all(&reply);
            [head.to_vec(), body].concat()
        });
        (mine, h)
    }

    #[test]
    fn dns_exchange_frames_and_checks_response() {
        let q = query();
        let mut answer = q.clone();
        answer[2] |= 0x80;
        let framed = [(answer.len() as u16).to_be_bytes().to_vec(), answer.clone()].concat();
        let (up, h) = fake_dns(framed);
        assert_eq!(dns_exchange(up, &q).unwrap(), answer);
        let sent = h.join().unwrap();
        assert_eq!(sent[0], b'D');
        assert_eq!(u16::from_be_bytes([sent[1], sent[2]]) as usize, q.len());
        assert_eq!(&sent[3..], &q[..]);

        let mut wrong_id = answer.clone();
        wrong_id[0] ^= 1;
        let (up, h) = fake_dns([(wrong_id.len() as u16).to_be_bytes().to_vec(), wrong_id].concat());
        assert!(dns_exchange(up, &q).is_err());
        h.join().unwrap();

        let (up, h) = fake_dns(vec![0x02, 0x01]);
        assert!(dns_exchange(up, &q).is_err(), "oversized length");
        h.join().unwrap();

        let (up, h) = fake_dns(vec![0, 0]);
        assert!(dns_exchange(up, &q).is_err(), "empty refusal");
        h.join().unwrap();
    }

    #[test]
    fn relay_is_bidirectional_and_propagates_half_close() {
        let (mut a, mut b, h) = run_relay(FAST, Arc::new(AtomicBool::new(false)));
        a.write_all(b"request").unwrap();
        a.shutdown(Shutdown::Write).unwrap();
        assert_eq!(read_all(&mut b), b"request");
        b.write_all(b"response after half-close").unwrap();
        b.shutdown(Shutdown::Write).unwrap();
        assert_eq!(read_all(&mut a), b"response after half-close");
        h.join().unwrap();
    }

    #[test]
    fn relay_aborts_over_cap() {
        let lim = Limits { cap: 8, ..FAST };
        let (mut a, mut b, h) = run_relay(lim, Arc::new(AtomicBool::new(false)));
        a.write_all(b"0123456789abcdef").unwrap();
        h.join().unwrap();
        assert!(read_all(&mut b).is_empty());
        assert!(read_all(&mut a).is_empty());
    }

    #[test]
    fn relay_aborts_when_idle() {
        let lim = Limits {
            idle: Duration::from_millis(150),
            ..FAST
        };
        let started = Instant::now();
        let (mut a, _b, h) = run_relay(lim, Arc::new(AtomicBool::new(false)));
        h.join().unwrap();
        assert!(started.elapsed() >= Duration::from_millis(150));
        assert!(read_all(&mut a).is_empty());
    }

    #[test]
    fn relay_activity_in_one_direction_keeps_both_alive() {
        let lim = Limits {
            idle: Duration::from_millis(200),
            ..FAST
        };
        let (mut a, mut b, h) = run_relay(lim, Arc::new(AtomicBool::new(false)));
        let mut got = [0; 1];
        for _ in 0..8 {
            b.write_all(b"x").unwrap();
            a.read_exact(&mut got).unwrap();
            thread::sleep(Duration::from_millis(60));
        }
        a.write_all(b"still").unwrap();
        a.shutdown(Shutdown::Write).unwrap();
        b.shutdown(Shutdown::Write).unwrap();
        assert_eq!(read_all(&mut b), b"still");
        h.join().unwrap();
    }

    #[test]
    fn relay_stops_on_cancel() {
        let cancel = Arc::new(AtomicBool::new(false));
        let (mut a, _b, h) = run_relay(FAST, cancel.clone());
        cancel.store(true, Ordering::SeqCst);
        h.join().unwrap();
        assert!(read_all(&mut a).is_empty());
    }

    #[test]
    fn inbound_acks_only_after_local_connect() {
        let local = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = local.local_addr().unwrap().port();
        let echo = thread::spawn(move || {
            let (mut s, _) = local.accept().unwrap();
            let mut v = Vec::new();
            s.read_to_end(&mut v).unwrap();
            s.write_all(&v).unwrap();
        });
        let (mut host, guest) = UnixStream::pair().unwrap();
        host.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let h = thread::spawn(move || serve_inbound(guest, FAST));
        host.write_all(&port.to_be_bytes()).unwrap();
        let mut ack = [0];
        host.read_exact(&mut ack).unwrap();
        assert_eq!(ack, [ACK]);
        let mut host = Framed::new(host);
        host.write_all(b"ping").unwrap();
        host.finish().unwrap();
        let mut reply = vec![];
        host.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, b"ping");
        h.join().unwrap().unwrap();
        echo.join().unwrap();
    }

    #[test]
    fn inbound_refuses_without_ack() {
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let free = closed.local_addr().unwrap().port();
        drop(closed);
        for port in [80, 3128, free] {
            let (mut host, guest) = UnixStream::pair().unwrap();
            host.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let h = thread::spawn(move || serve_inbound(guest, FAST));
            host.write_all(&port.to_be_bytes()).unwrap();
            assert!(h.join().unwrap().is_err());
            assert!(read_all(&mut host).is_empty(), "port {port}");
        }
    }

    #[test]
    fn reconcile_retires_and_bounds() {
        let mut bound = BTreeMap::new();
        let flags: std::cell::RefCell<BTreeMap<Target, Arc<AtomicBool>>> = Default::default();
        let open = |t: Target| {
            let f = Arc::new(AtomicBool::new(false));
            flags.borrow_mut().insert(t, f.clone());
            Some(Bound(f))
        };
        let first: BTreeSet<_> = [t(64, 0, 0, 2000), t(64, 0, 1, 2000)].into();
        reconcile(&mut bound, &first, open);
        assert_eq!(bound.len(), 2);
        let second: BTreeSet<_> = [t(64, 0, 1, 2000)].into();
        reconcile(&mut bound, &second, open);
        assert_eq!(bound.len(), 1);
        assert!(flags.borrow()[&t(64, 0, 0, 2000)].load(Ordering::SeqCst));
        assert!(!flags.borrow()[&t(64, 0, 1, 2000)].load(Ordering::SeqCst));
        bound.clear();
        assert!(flags.borrow()[&t(64, 0, 1, 2000)].load(Ordering::SeqCst));

        let mut fails = 0;
        reconcile(&mut bound, &first, |_| {
            fails += 1;
            None
        });
        assert!(bound.is_empty());
        assert_eq!(fails, 2);

        let many: BTreeSet<_> = (0..40).map(|i| t(64, 0, i, 2000)).collect();
        reconcile(&mut bound, &many, open);
        assert_eq!(bound.len(), MAX_TARGETS);
    }

    /// A fake worker: checks the `F` frame, acknowledges, then echoes.
    fn fake_worker(
        target: Target,
        ack: u8,
    ) -> impl Fn() -> Result<UnixStream> + Clone + Send + 'static {
        move || {
            let (mine, mut theirs) = UnixStream::pair()?;
            thread::spawn(move || {
                let mut frame = [0; 7];
                theirs.read_exact(&mut frame).unwrap();
                assert_eq!(frame[0], b'F');
                assert_eq!(frame[1..], target);
                theirs.write_all(&[ack]).unwrap();
                let mut stream = Framed::new(theirs);
                let mut v = Vec::new();
                if stream.read_to_end(&mut v).is_ok() {
                    let _ = stream.write_all(&v);
                    let _ = stream.finish();
                }
            });
            Ok(mine)
        }
    }

    fn start_accept(ack: u8) -> (SocketAddr, Arc<AtomicBool>, Slots, thread::JoinHandle<()>) {
        let target = t(64, 1, 2, 4000);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let slots = Slots::new(2);
        let (s, f) = (stop.clone(), slots.clone());
        let h = thread::spawn(move || {
            accept_loop(listener, target, s, f, fake_worker(target, ack), FAST)
        });
        (addr, stop, slots, h)
    }

    #[test]
    fn outbound_relays_after_worker_ack_and_retires() {
        let (addr, stop, _slots, h) = start_accept(ACK);
        let mut c = TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(b"hello").unwrap();
        c.shutdown(Shutdown::Write).unwrap();
        let mut v = Vec::new();
        c.read_to_end(&mut v).unwrap();
        assert_eq!(v, b"hello");

        let mut held = TcpStream::connect(addr).unwrap();
        held.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        held.write_all(b"x").unwrap();
        thread::sleep(Duration::from_millis(100));
        stop.store(true, Ordering::SeqCst);
        h.join().unwrap();
        let mut v = Vec::new();
        let _ = held.read_to_end(&mut v);
        assert!(v.is_empty(), "retired listener cancels its flows");
        thread::sleep(Duration::from_millis(200));
        assert!(
            TcpStream::connect(addr).is_err(),
            "retired listener is closed"
        );
    }

    #[test]
    fn outbound_refused_without_ack() {
        let (addr, stop, _slots, h) = start_accept(0);
        let mut c = TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut v = Vec::new();
        let _ = c.read_to_end(&mut v);
        assert!(v.is_empty());
        stop.store(true, Ordering::SeqCst);
        h.join().unwrap();
    }

    #[test]
    fn outbound_drops_when_flow_slots_full() {
        let (addr, stop, slots, h) = start_accept(ACK);
        let _held = (slots.take().unwrap(), slots.take().unwrap());
        let mut c = TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut v = Vec::new();
        let _ = c.read_to_end(&mut v);
        assert!(v.is_empty());
        stop.store(true, Ordering::SeqCst);
        h.join().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn listener_binds_only_virtual_address() {
        let target = t(64, 9, 9, 40123);
        assert!(
            open_listener(
                t(64, 9, 9, 3128),
                Slots::new(1),
                fake_worker(target, ACK),
                FAST
            )
            .is_none()
        );
        let bound = open_listener(target, Slots::new(1), fake_worker(target, ACK), FAST).unwrap();
        let mut c = TcpStream::connect(target_addr(&target)).unwrap();
        c.write_all(b"v").unwrap();
        c.shutdown(Shutdown::Write).unwrap();
        let mut v = Vec::new();
        c.read_to_end(&mut v).unwrap();
        assert_eq!(v, b"v");
        assert!(
            TcpStream::connect(("127.0.0.1", 40123)).is_err(),
            "no wildcard bind"
        );
        drop(bound);
    }
}
