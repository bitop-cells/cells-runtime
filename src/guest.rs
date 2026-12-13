//! Static, in-guest helper. No host paths, credentials, TCP shell or VM authority.
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use nix::{
    fcntl::{FcntlArg, OFlag, fcntl},
    pty::{Winsize, openpty},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use vsock::{VsockListener, VsockStream};
type Result<T> = io::Result<T>;
const MAX: u64 = 8 * 1024 * 1024;
const BLOCK: usize = 49152;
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
    if name.is_empty()
        || name.len() > 128
        || name.starts_with('.')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(invalid());
    }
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
struct Session {
    key: String,
    child: Child,
    master: File,
    last: Instant,
}
impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Session {
    fn start(key: &str, rows: &str, cols: &str) -> Result<Self> {
        if key.len() != 32 || !key.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        let size = Winsize {
            ws_row: number(rows)?.clamp(2, 200) as u16,
            ws_col: number(cols)?.clamp(10, 400) as u16,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let pt = openpty(Some(&size), None)?;
        let master = File::from(pt.master);
        fcntl(&master, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
        fcntl(&master, FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC))?;
        let slave = File::from(pt.slave);
        let mut cmd = Command::new("/bin/setsid");
        cmd.arg("-c")
            .env("TERM", "xterm-256color")
            .env("HOME", "/root")
            .env("PATH", "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin");
        if Path::new("/dev/vdb").exists() {
            cmd.args([
                "/bin/chroot",
                "/work/root",
                "/bin/bash",
                "-c",
                "cd /work && exec /bin/bash -i",
            ]);
        } else {
            cmd.current_dir("/work").args(["/bin/sh", "-i"]);
        }
        let child = cmd
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave))
            .spawn()?;
        Ok(Self {
            key: key.into(),
            child,
            master,
            last: Instant::now(),
        })
    }
}
fn request(args: &[&str], session: &mut Option<Session>) -> Result<Value> {
    if session
        .as_ref()
        .is_some_and(|s| s.last.elapsed() > Duration::from_secs(120))
    {
        *session = None
    }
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
        ["tty", "open", key, rows, cols] if session.is_none() => {
            *session = Some(Session::start(key, rows, cols)?);
            Ok(json!({"open":true}))
        }
        ["tty", "io", key, chunk] => {
            let s = session
                .as_mut()
                .filter(|s| s.key == *key)
                .ok_or_else(invalid)?;
            let bytes = decode(chunk)?;
            if !bytes.is_empty() {
                s.master.write_all(&bytes)?;
            }
            s.last = Instant::now();
            let mut out = [0; 16384];
            let mut done = false;
            let count = loop {
                match s.master.read(&mut out) {
                    Ok(n) => {
                        done = n == 0;
                        break n;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if s.last.elapsed() > Duration::from_millis(65) {
                            break 0;
                        }
                        thread::sleep(Duration::from_millis(8));
                    }
                    Err(e) if e.raw_os_error() == Some(nix::libc::EIO) => {
                        done = true;
                        break 0;
                    }
                    Err(e) => return Err(e),
                }
            };
            if done {
                *session = None
            }
            Ok(json!({"data":B64.encode(&out[..count]),"done":done}))
        }
        ["tty", "close", key] if session.as_ref().is_some_and(|s| s.key == *key) => {
            *session = None;
            Ok(json!({"done":true}))
        }
        _ => Err(invalid()),
    }
}
fn exchange(mut peer: VsockStream, session: &mut Option<Session>) -> Result<()> {
    peer.set_read_timeout(Some(Duration::from_secs(3)))?;
    peer.set_write_timeout(Some(Duration::from_secs(3)))?;
    let mut size = [0; 4];
    peer.read_exact(&mut size)?;
    let size = u32::from_be_bytes(size) as usize;
    if size > 98304 {
        return Err(invalid());
    }
    let mut body = vec![0; size];
    peer.read_exact(&mut body)?;
    let args: Vec<String> = serde_json::from_slice(&body)?;
    let result = request(
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
        session,
    )
    .unwrap_or_else(|_| json!({"error":"guest rejected request"}));
    let data = serde_json::to_vec(&result)?;
    peer.write_all(&(data.len() as u32).to_be_bytes())?;
    peer.write_all(&data)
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
pub fn run() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("packages") {
        thread::spawn(proxy);
        thread::spawn(dns);
    }
    let listener = VsockListener::bind_with_cid_port(u32::MAX, 8000)?;
    let mut session = None;
    loop {
        let (peer, addr) = listener.accept()?;
        if addr.cid() == 2 {
            let _ = exchange(peer, &mut session);
        }
    }
}
