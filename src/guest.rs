//! Static, in-guest helper. No host paths, credentials, TCP shell or VM authority.
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    termios::{Winsize, tcsetwinsize},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind, Read, Seek, SeekFrom, Write},
    os::{fd::AsFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use vsock::{VsockListener, VsockStream};
type Result<T> = io::Result<T>;
const MAX: u64 = 8 * 1024 * 1024;
const BLOCK: usize = 49152;
const TTY_IDLE: Duration = Duration::from_secs(120);

// BusyBox init starts the helper asynchronously. Ignored SIGINT and SIGQUIT
// survive exec, even for foreground jobs. Use Ubuntu's env inside the chroot
// to restore the defaults before Bash sets up job control.
const UBUNTU_SHELL: [&str; 3] = ["/usr/bin/env", "--default-signal=INT,QUIT", "/bin/bash"];

#[cfg(all(test, target_env = "gnu"))]
#[test]
fn foreground_shell_restores_interrupts_ignored_by_init() {
    use std::os::unix::process::ExitStatusExt;
    // Ignore signals only in the child. The probe signals itself, never
    // the caller's process group. An inherited ignore reaches exit 42.
    let probe = |shell: &[&str]| {
        Command::new("/bin/sh")
            .env_clear()
            .args(["-c", "trap '' INT QUIT; exec \"$@\"", "probe"])
            .args(shell)
            .args(["-c", "kill -INT $$; exit 42"])
            .output()
            .unwrap()
            .status
    };
    assert_eq!(probe(&["/bin/bash"]).code(), Some(42));
    assert_eq!(probe(&UBUNTU_SHELL).signal(), Some(nix::libc::SIGINT));
}

fn invalid() -> io::Error {
    io::Error::other("invalid guest request")
}
fn decode(s: &str) -> Result<Vec<u8>> {
    B64.decode(s)
        .ok()
        .filter(|d| d.len() <= BLOCK)
        .ok_or_else(invalid)
}
fn number(s: &str) -> Result<u64> {
    s.parse().ok().filter(|v| *v <= MAX).ok_or_else(invalid)
}
fn path(name: &str) -> Result<PathBuf> {
    let name = crate::filename::basename(name).ok_or_else(invalid)?;
    Ok(Path::new(if Path::new("/dev/vdb").exists() {
        "/work/data"
    } else {
        "/work"
    })
    .join(name))
}
fn read_file(p: &Path) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(p)?;
    let meta = f.metadata()?;
    if !meta.is_file() || meta.len() > MAX {
        return Err(invalid());
    }
    Ok(f)
}
fn digest(p: &Path) -> Result<String> {
    let mut sha = Sha256::new();
    if io::copy(&mut read_file(p)?.take(MAX + 1), &mut sha)? > MAX {
        return Err(invalid());
    }
    Ok(format!("{:x}", sha.finalize()))
}
fn terminal_size(rows: &str, cols: &str) -> Result<Winsize> {
    Ok(Winsize {
        ws_row: number(rows)?.clamp(2, 200) as u16,
        ws_col: number(cols)?.clamp(10, 400) as u16,
        ws_xpixel: 0,
        ws_ypixel: 0,
    })
}
#[cfg(feature = "previews")]
#[path = "guest/app_preview.rs"]
mod app_preview;
#[cfg(any(feature = "previews", feature = "member", feature = "secrets"))]
#[path = "guest/boot_clock.rs"]
mod boot_clock;
#[cfg(feature = "member")]
#[path = "guest/browse.rs"]
mod browse;
#[cfg(feature = "containers")]
#[path = "guest/container.rs"]
mod container;
#[path = "guest/job_control.rs"]
mod job_control;
#[cfg(feature = "member")]
#[path = "guest/lifetime.rs"]
mod lifetime;
#[cfg(feature = "member")]
#[path = "guest/member.rs"]
mod member;
#[cfg(feature = "secrets")]
#[path = "guest/secret.rs"]
mod secret;
#[path = "guest/terminal.rs"]
mod terminal;

struct Session {
    key: String,
    // None denotes the original operator protocol.
    agent: Option<terminal::Agent>,
    // A lost close or EOF reply needs only the final read state, never a live PTY.
    pty: Option<Pty>,
    pending: Vec<u8>,
    last: Instant,
    #[cfg(feature = "member")]
    member_end: Option<Instant>,
}
struct Pty {
    #[cfg(feature = "member")]
    watch: Option<lifetime::Watch>,
    child: Option<Child>,
    master: File,
}
impl Drop for Pty {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            job_control::finish(child);
        }
    }
}
impl Session {
    fn new(key: &str, master: File) -> Self {
        Self {
            key: key.into(),
            agent: None,
            pty: Some(Pty {
                #[cfg(feature = "member")]
                watch: None,
                child: None,
                master,
            }),
            pending: Vec::new(),
            last: Instant::now(),
            #[cfg(feature = "member")]
            member_end: None,
        }
    }

    fn allocate(key: &str, rows: &str, cols: &str) -> Result<(Self, File)> {
        if key.len() != 32 || !key.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        let size = terminal_size(rows, cols)?;
        // Atomic close-on-exec for BOTH descriptors. A shell forked in
        // parallel must never hold another terminal's slave open.
        use rustix::pty::{self, OpenptFlags};
        let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
        let master = File::from(pty::openpt(flags)?);
        pty::grantpt(&master)?;
        pty::unlockpt(&master)?;
        let slave = File::from(pty::ioctl_tiocgptpeer(&master, flags)?);
        tcsetwinsize(&master, size)?;
        fcntl(&master, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
        Ok((Self::new(key, master), slave))
    }

    fn start(key: &str, rows: &str, cols: &str) -> Result<Self> {
        let (mut session, slave) = Self::allocate(key, rows, cols)?;
        let pty = session.pty.as_mut().ok_or_else(invalid)?;
        job_control::supported()?;
        let mut cmd = Command::new("/bin/setsid");
        cmd.arg("-c")
            .env("TERM", "xterm-256color")
            .env("HOME", "/root")
            .env("PATH", "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin");
        if cfg!(feature = "containers")
            && std::env::args_os().nth(1).as_deref()
                == Some(std::ffi::OsStr::new("container-io-v1"))
        {
            cmd.current_dir("/work")
                .env_clear()
                .env("TERM", "xterm-256color")
                .env("HOME", "/work")
                .env("PATH", "/usr/local/bin:/usr/bin:/bin")
                .args(UBUNTU_SHELL)
                .args(["--noprofile", "--norc", "-i"]);
        } else if Path::new("/dev/vdb").exists() {
            cmd.args(["/bin/chroot", "/work/root"])
                .args(UBUNTU_SHELL)
                .args(["-c", "cd /work && exec /bin/bash -i"]);
        } else {
            cmd.current_dir("/work").args(["/bin/sh", "-i"]);
        }
        let child = cmd
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave))
            .spawn()?;
        pty.child = Some(child);
        session.last = Instant::now();
        Ok(session)
    }

    fn deadline(&self) -> Instant {
        let idle = self.last + TTY_IDLE;
        #[cfg(feature = "member")]
        if let Some(end) = self.member_end {
            return end.min(idle);
        }
        idle
    }
}
fn reap_idle(session: &mut Option<Session>) {
    if session
        .as_ref()
        .is_some_and(|s| Instant::now() >= s.deadline())
    {
        *session = None;
    }
}
fn wait_for_request(listener: &impl AsFd, session: &mut Option<Session>) -> Result<bool> {
    loop {
        // With no PTY we can block indefinitely. A retry always uses the original
        // deadline, including when a signal interrupts the wait.
        let timeout = session
            .as_ref()
            .map(|s| Timespec::try_from(s.deadline().saturating_duration_since(Instant::now())))
            .transpose()
            .map_err(|_| invalid())?;
        let mut fds = [PollFd::new(listener, PollFlags::IN)];
        let result = poll(&mut fds, timeout.as_ref());
        reap_idle(session);
        if matches!(result, Err(rustix::io::Errno::INTR)) && session.is_some() {
            continue;
        }
        return match result {
            Ok(0) | Err(rustix::io::Errno::INTR) => Ok(false),
            // Reject error/hangup flags even if the descriptor also reads ready.
            Ok(_) if fds[0].revents() == PollFlags::IN => Ok(true),
            Ok(_) => Err(io::Error::other("guest listener unavailable")),
            Err(e) => Err(e.into()),
        };
    }
}
fn request(args: &[&str], session: &mut Option<Session>) -> Result<Value> {
    // Reading the request may itself have crossed the deadline.
    reap_idle(session);
    match args {
        ["put", name, offset, total, hash, chunk] => {
            let dest = path(name)?;
            let offset = number(offset)?;
            let size = number(total)?;
            if hash.len() != 64 || !hash.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(invalid());
            }
            let tmp = dest.with_file_name(format!(".cells-upload-{hash}"));
            let bytes = decode(chunk)?;
            if offset + bytes.len() as u64 > size || dest.symlink_metadata().is_ok() {
                return Err(invalid());
            }
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(offset == 0)
                .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
                .mode(0o600)
                .open(&tmp)?;
            if !f.metadata()?.is_file() || f.seek(SeekFrom::End(0))? != offset {
                return Err(invalid());
            }
            f.write_all(&bytes)?;
            let end = f.stream_position()?;
            if end == size {
                f.sync_all()?;
                if digest(&tmp)? != *hash {
                    return Err(invalid());
                }
                fs::hard_link(&tmp, &dest)?;
                fs::remove_file(tmp)?;
            }
            Ok(json!({"offset":end,"complete":end==size}))
        }
        ["get", name, offset] => {
            let p = path(name)?;
            let mut f = read_file(&p)?;
            let offset = number(offset)?;
            let size = f.metadata()?.len();
            if offset > size {
                return Err(invalid());
            }
            f.seek(SeekFrom::Start(offset))?;
            let mut bytes = vec![];
            f.take(BLOCK as u64).read_to_end(&mut bytes)?;
            let hash = if offset == 0 { Some(digest(&p)?) } else { None };
            Ok(json!({"size":size,"data":B64.encode(bytes),"sha256":hash}))
        }
        #[cfg(feature = "previews")]
        ["app-preview-clock"] => boot_clock::sample(),
        #[cfg(feature = "previews")]
        ["app-preview", port, until] => app_preview::read(port, until),
        #[cfg(feature = "member")]
        ["member-clock"] => boot_clock::sample(),
        #[cfg(feature = "member")]
        ["member", remaining @ ..] => member::request(remaining, session),
        #[cfg(feature = "member")]
        ["tty", op, ..]
            if !matches!(*op, "agent-open" | "open")
                && session.as_ref().is_some_and(|s| s.member_end.is_some()) =>
        {
            Err(invalid())
        }
        ["tty", ..] => terminal::request(args, session, Session::start),
        _ => Err(invalid()),
    }
}
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_REQUEST_SIZE: usize = 98304;

fn timed_out(msg: &'static str) -> io::Error {
    io::Error::new(ErrorKind::TimedOut, msg)
}

fn set_nonblocking(fd: &impl AsFd) -> Result<()> {
    let flags = fcntl(fd, FcntlArg::F_GETFL)?;
    fcntl(
        fd,
        FcntlArg::F_SETFL(OFlag::from_bits_retain(flags) | OFlag::O_NONBLOCK),
    )?;
    Ok(())
}

fn wait_ready(
    fd: &impl AsFd,
    events: PollFlags,
    deadline: Instant,
    msg: &'static str,
) -> Result<()> {
    loop {
        let Some(remaining) = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            return Err(timed_out(msg));
        };
        let timeout = Timespec::try_from(remaining).map_err(|_| invalid())?;
        let mut fds = [PollFd::new(fd, events)];
        match poll(&mut fds, Some(&timeout)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => continue,
            Ok(_) => return Ok(()),
            Err(e) => return Err(e.into()),
        }
    }
}

fn read_exact_until(
    peer: &mut (impl Read + AsFd),
    buf: &mut [u8],
    deadline: Instant,
) -> Result<()> {
    let mut read = 0;
    while read < buf.len() {
        if Instant::now() >= deadline {
            return Err(timed_out("guest request timed out"));
        }
        match peer.read(&mut buf[read..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "failed to fill whole buffer",
                ));
            }
            Ok(n) => read += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                wait_ready(&*peer, PollFlags::IN, deadline, "guest request timed out")?;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn read_frame(peer: &mut (impl Read + AsFd), deadline: Instant) -> Result<Vec<u8>> {
    let mut size = [0; 4];
    read_exact_until(peer, &mut size, deadline)?;
    let size = u32::from_be_bytes(size) as usize;
    if size > MAX_REQUEST_SIZE {
        return Err(invalid());
    }
    let mut body = vec![0; size];
    read_exact_until(peer, &mut body, deadline)?;
    Ok(body)
}

struct DeadlineWriter<W> {
    inner: W,
    budget: Duration,
    deadline: Option<Instant>,
}

impl<W> DeadlineWriter<W> {
    fn new(inner: W, budget: Duration) -> Self {
        Self {
            inner,
            budget,
            deadline: None,
        }
    }

    fn deadline(&mut self) -> Instant {
        *self
            .deadline
            .get_or_insert_with(|| Instant::now() + self.budget)
    }
}

impl<W: Write + AsFd> Write for DeadlineWriter<W> {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let deadline = self.deadline();
        loop {
            if Instant::now() >= deadline {
                return Err(timed_out("guest reply timed out"));
            }
            match self.inner.write(buf) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    wait_ready(
                        &self.inner,
                        PollFlags::OUT,
                        deadline,
                        "guest reply timed out",
                    )?;
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn flush(&mut self) -> Result<()> {
        let deadline = self.deadline();
        loop {
            if Instant::now() >= deadline {
                return Err(timed_out("guest reply timed out"));
            }
            match self.inner.flush() {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    wait_ready(
                        &self.inner,
                        PollFlags::OUT,
                        deadline,
                        "guest reply timed out",
                    )?;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

fn exchange_with(
    mut peer: impl Read + Write + AsFd,
    session: &mut Option<Session>,
    read_timeout: Duration,
    write_timeout: Duration,
) -> Result<()> {
    set_nonblocking(&peer)?;
    let now = Instant::now();
    let read_deadline = session.as_ref().map_or(now + read_timeout, |s| {
        (now + read_timeout).min(s.deadline())
    });
    let body = match read_frame(&mut peer, read_deadline) {
        Ok(body) => body,
        Err(e) => {
            reap_idle(session);
            return Err(e);
        }
    };
    let args: Vec<String> = match serde_json::from_slice(&body) {
        Ok(args) => args,
        Err(e) => {
            reap_idle(session);
            return Err(e.into());
        }
    };
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    respond(peer, &args, session, write_timeout, request)
}

fn respond(
    peer: impl Write + AsFd,
    args: &[&str],
    session: &mut Option<Session>,
    write_timeout: Duration,
    handle: impl FnOnce(&[&str], &mut Option<Session>) -> Result<Value>,
) -> Result<()> {
    let mut writer = DeadlineWriter::new(peer, write_timeout);
    #[cfg(feature = "member")]
    let limit = match args {
        ["member", args @ ..] => {
            Some(member::bounds(args).map_or_else(|_| Instant::now(), |v| v.0))
        }
        _ => None,
    };
    let response = handle(args, session);
    // Count response backpressure against the original frame budget even
    // for file-only reads. Include a PTY created by this very request.
    #[cfg(feature = "member")]
    if let Some(end) = limit
        .into_iter()
        .chain(session.as_ref().and_then(|s| s.member_end))
        .min()
    {
        writer.deadline = Some(end.min(Instant::now() + write_timeout));
    }
    let result = deliver(&mut writer, args, session, response);
    reap_idle(session);
    result
}

fn exchange(peer: VsockStream, session: &mut Option<Session>) -> Result<()> {
    exchange_with(peer, session, EXCHANGE_TIMEOUT, EXCHANGE_TIMEOUT)
}

#[cfg(test)]
#[path = "guest/exchange_tests.rs"]
mod exchange_tests;
#[cfg(test)]
fn reply(peer: &mut impl Write, args: &[&str], session: &mut Option<Session>) -> Result<()> {
    let response = request(args, session);
    deliver(peer, args, session, response)
}
fn deliver(
    peer: &mut impl Write,
    args: &[&str],
    session: &mut Option<Session>,
    response: Result<Value>,
) -> Result<()> {
    let Ok(result) = response else {
        return write_frame(peer, &json!({"error":"guest rejected request"}));
    };
    reply_ok(peer, args, session, &result)
}
fn write_frame(peer: &mut impl Write, result: &Value) -> Result<()> {
    let data = serde_json::to_vec(result)?;
    peer.write_all(&(data.len() as u32).to_be_bytes())?;
    peer.write_all(&data)
}
fn reply_ok(
    peer: &mut impl Write,
    args: &[&str],
    session: &mut Option<Session>,
    result: &Value,
) -> Result<()> {
    let sent = write_frame(peer, result);
    terminal::replied(args, session, sent.is_ok());
    sent
}
fn resolve(q: &[u8]) -> Result<Vec<u8>> {
    if q.len() < 17 || q[2] & 0xf8 != 0 || q[4..6] != [0, 1] {
        return Err(invalid());
    }
    let mut pos = 12;
    let mut parts = Vec::new();
    loop {
        let n = usize::from(*q.get(pos).ok_or_else(invalid)?);
        pos += 1;
        if n == 0 {
            break;
        }
        let b = q
            .get(pos..pos + n)
            .filter(|s| s.len() <= 63 && s.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-'))
            .ok_or_else(invalid)?;
        parts.push(std::str::from_utf8(b).map_err(|_| invalid())?);
        pos += n;
    }
    let kind = q.get(pos..pos + 4).ok_or_else(invalid)?;
    let mut resp = q[..pos + 4].to_vec();
    resp[2..4].copy_from_slice(&[0x81, 0x80]);
    resp[6..12].fill(0);
    if kind == [0, 1, 0, 1] {
        let mut up = VsockStream::connect_with_cid_port(2, 9000)?;
        up.set_read_timeout(Some(Duration::from_secs(4)))?;
        write!(
            up,
            "RESOLVE {}\r\n\r\n",
            parts.join(".").to_ascii_lowercase()
        )?;
        let mut addr = [0; 4];
        up.read_exact(&mut addr)?;
        if addr == *b"HTTP" {
            resp[3] = 0x83;
            return Ok(resp);
        }
        resp[7] = 1;
        resp.extend_from_slice(&[192, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
        resp.extend_from_slice(&addr);
    }
    Ok(resp)
}
fn dns() -> Result<()> {
    let socket = std::net::UdpSocket::bind("127.0.0.1:53")?;
    let mut buf = [0; 512];
    loop {
        let (n, peer) = socket.recv_from(&mut buf)?;
        if let Ok(response) = resolve(&buf[..n]) {
            let _ = socket.send_to(&response, peer);
        }
    }
}
fn proxy() -> Result<()> {
    let listen = std::net::TcpListener::bind("127.0.0.1:3128")?;
    let active = std::sync::Arc::new(());
    for client in listen.incoming().flatten() {
        if std::sync::Arc::strong_count(&active) > 8 {
            continue;
        }
        let guard = active.clone();
        thread::spawn(move || -> Result<()> {
            let _guard = guard;
            let mut up = VsockStream::connect_with_cid_port(2, 9000)?;
            let mut down = up.try_clone()?;
            let mut input = client.try_clone()?;
            let mut output = client;
            input.set_read_timeout(Some(Duration::from_secs(60)))?;
            thread::spawn(move || {
                let _ = io::copy(&mut input, &mut up);
                let _ = up.shutdown(std::net::Shutdown::Write);
            });
            io::copy(&mut down, &mut output)?;
            let _ = output.shutdown(std::net::Shutdown::Both);
            Ok(())
        });
    }
    Ok(())
}
#[path = "guest/project.rs"]
mod project;
#[cfg(test)]
#[path = "guest/tty_tests.rs"]
mod tty_tests;

pub fn run() -> Result<()> {
    match std::env::args().nth(1).as_deref() {
        #[cfg(feature = "containers")]
        Some("container-init-v1") => {
            if container::init().is_err() {
                std::process::exit(1);
            }
            return Ok(());
        }
        #[cfg(feature = "containers")]
        Some("container-io-v1") => {
            if std::env::args_os().len() != 2 || container::serve().is_err() {
                std::process::exit(1);
            }
            return Ok(());
        }
        #[cfg(not(feature = "containers"))]
        Some("container-io-v1" | "container-init-v1") => return Err(invalid()),
        #[cfg(feature = "secrets")]
        Some("secret-check-v1") => {
            if secret::serve().is_err() {
                std::process::exit(1);
            }
            return Ok(());
        }
        #[cfg(feature = "secrets")]
        Some("verify-stdin-v1") => {
            if secret::verify().is_err() {
                std::process::exit(1);
            }
            return Ok(());
        }
        #[cfg(not(feature = "secrets"))]
        Some("secret-check-v1" | "verify-stdin-v1") => return Err(invalid()),
        Some("packages") => {
            thread::spawn(proxy);
            thread::spawn(dns);
        }
        Some("project") => {
            project::run()?;
        }
        _ => {}
    }
    let listener = VsockListener::bind_with_cid_port(u32::MAX, 8000)?;
    configure_listener(&listener)?;
    let mut session = None;
    loop {
        let Some((peer, addr)) = accept_once(&listener, &mut session, VsockListener::accept)?
        else {
            continue;
        };
        if addr.cid() == 2 {
            let _ = exchange(peer, &mut session);
        }
    }
}

fn configure_listener(listener: &impl AsFd) -> Result<()> {
    // Readiness can go stale before accept. Never block past a PTY deadline.
    let flags = OFlag::from_bits_retain(fcntl(listener, FcntlArg::F_GETFL)?);
    fcntl(listener, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    Ok(())
}

fn accept_once<L: AsFd, T>(
    listener: &L,
    session: &mut Option<Session>,
    accept: impl FnOnce(&L) -> Result<T>,
) -> Result<Option<T>> {
    if !wait_for_request(listener, session)? {
        return Ok(None);
    }
    // Return to poll on transient errors so the original deadline still applies.
    match accept(listener) {
        Ok(pair) => Ok(Some(pair)),
        Err(e) => match e.kind() {
            ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::ConnectionAborted => {
                Ok(None)
            }
            _ => Err(e),
        },
    }
}

#[cfg(test)]
#[path = "guest/accept_tests.rs"]
mod accept_tests;
