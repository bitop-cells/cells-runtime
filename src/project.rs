//! Same-host project stream protocol. No listeners are created here. The
//! supervisor provides both authenticated vsock attachments and a live
//! authorization check. No guest can supply a Cell ID, path or host address.
use cells_core::project::network::{Endpoint, Policy};
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddrV4},
    os::unix::net::UnixStream,
    sync::{
        Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub mod framing;
pub mod remote;

const HANDSHAKE: Duration = Duration::from_secs(3);
const IDLE: Duration = Duration::from_secs(45);
// A public relay costs two threads, a project stream costs one. Guest
// discovery uses a separate preflight budget even when this is full.
const MAX_STREAMS: usize = 16;
static ACTIVE: AtomicUsize = AtomicUsize::new(0);

// Several integration-style unit tests simulate two workers in one process.
// Serialize those fixtures so simultaneous test runs cannot exhaust the real
// process-wide 16-stream pool. Production limits remain in force in tests.
#[cfg(test)]
pub(crate) static WORKER_PAIR: Mutex<()> = Mutex::new(());

fn denied() -> io::Error {
    io::Error::new(
        ErrorKind::PermissionDenied,
        "project connection unavailable",
    )
}

fn now() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| denied())?
        .as_secs())
}

pub(crate) struct Slot<'a>(&'a AtomicUsize, usize);
impl<'a> Slot<'a> {
    pub(crate) fn shared(cost: usize) -> io::Result<Self> {
        Self::take(&ACTIVE, MAX_STREAMS, cost)
    }
    pub(crate) fn take(count: &'a AtomicUsize, max: usize, cost: usize) -> io::Result<Self> {
        count
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |n| {
                (n + cost <= max).then_some(n + cost)
            })
            .map(|_| Self(count, cost))
            .map_err(|_| denied())
    }
}
impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(self.1, Ordering::Release);
    }
}

pub struct Window {
    policy: Policy,
    deadline: Instant,
    revoked: AtomicBool,
    sources: [AtomicUsize; 8],
    /// Established relays per directed rule, in policy.rules order. One lock
    /// makes every read a point-in-time snapshot. It is never authority.
    streams: Mutex<Vec<usize>>,
}

/// One established relay. Dropping it on any exit releases the count.
struct Established<'a>(&'a Window, usize);
impl Drop for Established<'_> {
    fn drop(&mut self) {
        self.0.counts()[self.1] -= 1;
    }
}

impl Window {
    /// The managed worker path accepts same-host grants only.
    pub fn new(policy: Policy, host: &str) -> io::Result<Self> {
        Self::admit(policy, |p| p.endpoints.iter().all(|e| e.host == host))
    }
    fn admit(policy: Policy, placed: impl FnOnce(&Policy) -> bool) -> io::Result<Self> {
        let start = Instant::now();
        let t = now()?;
        if !policy.valid() || t < policy.issued_at || t >= policy.expires_at || !placed(&policy) {
            return Err(denied());
        }
        Ok(Self {
            deadline: start + Duration::from_secs(policy.expires_at - t),
            streams: Mutex::new(vec![0; policy.rules.len()]),
            policy,
            revoked: AtomicBool::new(false),
            sources: Default::default(),
        })
    }
    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
    }
    pub(crate) fn check(&self, current: &impl Fn(&Policy) -> bool) -> io::Result<u64> {
        if self.revoked.load(Ordering::Acquire) || !current(&self.policy) {
            self.revoke();
            return Err(denied());
        }
        let t = now()?;
        if t < self.policy.issued_at
            || t >= self.policy.expires_at
            || self.revoked.load(Ordering::Acquire)
            || Instant::now() >= self.deadline
        {
            self.revoke();
            return Err(denied());
        }
        Ok(t)
    }
    fn counts(&self) -> MutexGuard<'_, Vec<usize>> {
        self.streams.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Established streams on this worker, one count per directed rule in
    /// policy.rules order. Handshakes, discovery and reserved slots are not
    /// counted. Fails, revoking the window, once the authorization lapses.
    pub fn stream_counts(&self, current: impl Fn(&Policy) -> bool) -> io::Result<Vec<usize>> {
        self.check(&current)?;
        let counts = self.counts().clone();
        self.check(&current)?;
        Ok(counts)
    }
    /// The directed rule that permits this stream. Resolved before the
    /// acknowledgement so that accounting cannot fail an acknowledged stream.
    pub(crate) fn rule(&self, source: &Endpoint, dest: &Endpoint, port: u16) -> io::Result<usize> {
        let p = &self.policy;
        let name = |e: &Endpoint| {
            let member = p.project.members.iter().find(|m| m.cell_id == e.cell_id);
            member.map(|m| m.name.as_str())
        };
        let (from, to) = (name(source), name(dest));
        p.rules
            .iter()
            .position(|r| {
                Some(r.from.as_str()) == from && Some(r.to.as_str()) == to && r.port == port
            })
            .ok_or_else(denied)
    }

    /// Handle one guest request. The caller binds source to the accepted
    /// socket and rechecks both attachments and the complete current policy
    /// in current(). dial() must open the exact destination's Firecracker UDS.
    pub fn handle(
        &self,
        peer: UnixStream,
        source: &Endpoint,
        current: impl Fn(&Policy) -> bool,
        dial: impl FnOnce(&Endpoint) -> io::Result<UnixStream>,
    ) -> io::Result<()> {
        self.preflight(peer, source, current, dial, ())
    }
    pub(crate) fn preflight(
        &self,
        mut peer: UnixStream,
        source: &Endpoint,
        current: impl Fn(&Policy) -> bool,
        dial: impl FnOnce(&Endpoint) -> io::Result<UnixStream>,
        reservation: impl Sized,
    ) -> io::Result<()> {
        let start = Instant::now();
        let Some((dest, port)) = self.request(&mut peer, source, &current, start, |_| true)? else {
            return Ok(());
        };
        let _slots = self.slots(source)?;
        drop(reservation);
        let mut remote = dial(dest)?;
        self.connect(&mut remote, source, dest, port, &current, start)?;
        let rule = self.rule(source, dest, port)?;
        self.check(&current)?;
        peer.write_all(&[1])?;
        self.relay(peer, remote, &current, Transport::Local, rule)
    }

    /// Answer a guest L or D request. For F return the permitted destination
    /// and port, leaving the connection and its acknowledgement to the caller.
    fn request(
        &self,
        peer: &mut UnixStream,
        source: &Endpoint,
        current: &impl Fn(&Policy) -> bool,
        start: Instant,
        reachable: impl Fn(&Endpoint) -> bool,
    ) -> io::Result<Option<(&Endpoint, u16)>> {
        peer.set_write_timeout(Some(HANDSHAKE))?;
        let op = bytes::<1>(peer, start)?[0];
        let p = &self.policy;
        match op {
            b'L' => {
                let mut routes = p.routes(self.check(current)?, source);
                routes.retain(|(_, dest)| reachable(dest));
                let mut out = (routes.len() as u16).to_be_bytes().to_vec();
                for (target, _) in routes {
                    out.extend_from_slice(&target.ip().octets());
                    out.extend_from_slice(&target.port().to_be_bytes());
                }
                peer.write_all(&out)?;
                Ok(None)
            }
            b'D' => {
                let n = u16::from_be_bytes(bytes(peer, start)?) as usize;
                if !(17..=512).contains(&n) {
                    return Err(denied());
                }
                let mut query = vec![0; n];
                read_until(peer, &mut query, start)?;
                let response = p
                    .dns_for_routes(self.check(current)?, source, &query, reachable)
                    .ok_or_else(denied)?;
                peer.write_all(&(response.len() as u16).to_be_bytes())?;
                peer.write_all(&response)?;
                Ok(None)
            }
            b'F' => {
                let ip = Ipv4Addr::from(bytes::<4>(peer, start)?);
                let port = u16::from_be_bytes(bytes(peer, start)?);
                let target = SocketAddrV4::new(ip, port);
                let (_, dest) = p
                    .routes(self.check(current)?, source)
                    .into_iter()
                    .find(|(a, dest)| *a == target && reachable(dest))
                    .ok_or_else(denied)?;
                Ok(Some((dest, port)))
            }
            _ => Err(denied()),
        }
    }

    /// Hold one of the local endpoint's streams and one of the worker's.
    fn slots(&self, local: &Endpoint) -> io::Result<(Slot<'_>, Slot<'static>)> {
        let idx = self
            .policy
            .endpoints
            .iter()
            .position(|e| e == local)
            .ok_or_else(denied)?;
        Ok((Slot::take(&self.sources[idx], 10, 1)?, Slot::shared(1)?))
    }

    /// Open the port inside the destination guest over its Firecracker UDS.
    fn connect(
        &self,
        remote: &mut UnixStream,
        source: &Endpoint,
        dest: &Endpoint,
        port: u16,
        current: &impl Fn(&Policy) -> bool,
        start: Instant,
    ) -> io::Result<()> {
        remote.set_write_timeout(Some(HANDSHAKE))?;
        self.check(current)?;
        remote.write_all(b"CONNECT 8002\n")?;
        let mut ack = Vec::new();
        while ack.len() < 32 {
            let byte = bytes::<1>(remote, start)?[0];
            if byte == b'\n' {
                break;
            }
            ack.push(byte);
        }
        if ack.len() >= 32
            || ack.len() <= 3
            || !ack.starts_with(b"OK ")
            || !ack[3..].iter().all(u8::is_ascii_digit)
        {
            return Err(denied());
        }
        if !self
            .policy
            .permits(self.check(current)?, source, dest, port)
        {
            return Err(denied());
        }
        remote.write_all(&port.to_be_bytes())?;
        if bytes::<1>(remote, start)? != [1] {
            return Err(denied());
        }
        Ok(())
    }

    /// Carry the opaque stream until both directions end. Every pass rechecks
    /// the authorization, so a withdrawal drops whatever is still buffered.
    /// Called only after the acknowledgement: the stream counts from here
    /// until this returns for any reason.
    fn relay(
        &self,
        mut peer: UnixStream,
        mut remote: UnixStream,
        current: &impl Fn(&Policy) -> bool,
        transport: Transport,
        rule: usize,
    ) -> io::Result<()> {
        self.counts()[rule] += 1;
        let _established = Established(self, rule);
        peer.set_nonblocking(true)?;
        remote.set_nonblocking(true)?;
        let mut up = Direction::new(32 << 20);
        let mut down = Direction::new(128 << 20);
        let mut last = Instant::now();
        while !up.closed || !down.closed {
            self.check(current)?;
            let sent = up.pump(&mut peer, &mut remote)?;
            let received = down.pump(&mut remote, &mut peer)?;
            // A TCP FIN travels inside the framed protocol. Either raw
            // socket closing on a split path terminates the whole stream,
            // including the opposite worker's slot, even for idle guests.
            if matches!(transport, Transport::Split) && (up.closed || down.closed) {
                break;
            }
            if sent || received {
                last = Instant::now();
            } else if last.elapsed() >= IDLE {
                return Err(denied());
            } else {
                std::thread::sleep(Duration::from_millis(4));
            }
        }
        Ok(())
    }
}

fn bytes<const N: usize>(stream: &mut UnixStream, start: Instant) -> io::Result<[u8; N]> {
    let mut buf = [0; N];
    read_until(stream, &mut buf, start)?;
    Ok(buf)
}

fn read_until(s: &mut UnixStream, mut buf: &mut [u8], start: Instant) -> io::Result<()> {
    while !buf.is_empty() {
        let left = HANDSHAKE.checked_sub(start.elapsed()).ok_or_else(denied)?;
        s.set_read_timeout(Some(left))?;
        let n = s.read(buf)?;
        if n == 0 {
            return Err(denied());
        }
        buf = &mut buf[n..];
    }
    Ok(())
}

enum Transport {
    Local,
    Split,
}

struct Direction {
    buf: Box<[u8]>,
    pending: std::ops::Range<usize>,
    left: usize,
    closed: bool,
}
impl Direction {
    fn new(left: usize) -> Self {
        Self {
            buf: vec![0; 16384].into_boxed_slice(),
            pending: 0..0,
            left,
            closed: false,
        }
    }
    fn pump(&mut self, source: &mut UnixStream, target: &mut UnixStream) -> io::Result<bool> {
        if self.closed {
            return Ok(false);
        }
        if self.pending.is_empty() {
            match source.read(&mut self.buf) {
                Ok(0) => {
                    self.closed = true;
                    target.shutdown(Shutdown::Write)?;
                    return Ok(false);
                }
                Ok(n) => {
                    self.left = self.left.checked_sub(n).ok_or_else(denied)?;
                    self.pending = 0..n;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                Err(e) => return Err(e),
            }
        }
        match target.write(&self.buf[self.pending.clone()]) {
            Ok(0) => Err(denied()),
            Ok(n) => {
                self.pending.start += n;
                Ok(true)
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(false),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests;
