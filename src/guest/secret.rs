//! One connection, one fixed verifier, and no reply on failure after the greeting.
use super::*;
use nix::fcntl::FdFlag;
use std::process::ExitStatus;
use zeroize::{Zeroize, Zeroizing};

const WINDOW_MS: u64 = 4_000;
const TIMEOUT: &str = "guest check timed out";
const PAYLOAD: usize = 96;

pub(super) fn serve() -> io::Result<()> {
    let listener = VsockListener::bind_with_cid_port(u32::MAX, 8001)?;
    let (peer, addr) = listener.accept()?;
    let end = Instant::now() + Duration::from_millis(WINDOW_MS);
    drop(listener); // Even a rejected peer consumes the only connection.
    handle(peer, addr.cid(), end, run_verifier)
}

struct Cutoff {
    end: Instant,
    expires_ms: u64,
}

impl Cutoff {
    // Recheck boot time even after a suspend. Neither clock can extend the request.
    fn limit(&self) -> io::Result<Instant> {
        let now = Instant::now();
        let ms = self.expires_ms.saturating_sub(boot_clock::uptime_ms()?);
        if ms == 0 || now >= self.end {
            return Err(timed_out(TIMEOUT));
        }
        Ok(self.end.min(now + Duration::from_millis(ms)))
    }

    fn send(&self, out: &mut (impl Write + AsFd), mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let end = self.limit()?;
            match out.write(bytes) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(n) => bytes = &bytes[n..],
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    wait_ready(out, PollFlags::OUT, end, TIMEOUT)?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

fn handle(
    mut peer: impl Read + Write + AsFd,
    cid: u32,
    end: Instant,
    check: impl FnOnce(&mut [u8; PAYLOAD], &Cutoff) -> io::Result<()>,
) -> io::Result<()> {
    if cid != 2 {
        return Err(invalid());
    }
    fcntl(&peer, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
    set_nonblocking(&peer)?;

    let sample = boot_clock::uptime_ms()?;
    let mut cutoff = Cutoff {
        end,
        expires_ms: sample.checked_add(WINDOW_MS).ok_or_else(invalid)?,
    };
    let mut header = [0; 16];
    header[..8].copy_from_slice(b"CELLS48!");
    header[8..].copy_from_slice(&sample.to_be_bytes());
    cutoff.send(&mut peer, &header)?;

    read_exact_until(&mut peer, &mut header, end)?;
    let expiry = u64::from_be_bytes(header[8..].try_into().map_err(|_| invalid())?);
    if &header[..8] != b"VERIFY1!" || expiry > cutoff.expires_ms {
        return Err(invalid());
    }
    cutoff.expires_ms = expiry;

    // The supervisor keeps its write half open until it sees the acknowledgement.
    let mut payload = Zeroizing::new([0; PAYLOAD]);
    read_exact_until(&mut peer, &mut payload[..], cutoff.limit()?)?;
    cutoff.limit()?;
    check(&mut payload, &cutoff)?;
    drop(payload);
    cutoff.send(&mut peer, b"CHECKED!")
}

fn run_verifier(payload: &mut [u8; PAYLOAD], cutoff: &Cutoff) -> io::Result<()> {
    let mut child = Command::new("/proc/self/exe")
        .arg("verify-stdin-v1")
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    match feed_and_wait(&mut child, payload, cutoff) {
        Ok(status) if status.success() => Ok(()),
        Ok(_) => Err(invalid()), // try_wait already reaped it
        Err(e) => {
            let _ = child.kill();
            child.wait()?;
            Err(e)
        }
    }
}

// Own the write end so the verifier sees EOF before we wait for it.
fn feed_pipe(
    mut pipe: impl Write + AsFd,
    payload: &mut [u8; PAYLOAD],
    cutoff: &Cutoff,
) -> io::Result<()> {
    set_nonblocking(&pipe)?;
    let sent = cutoff.send(&mut pipe, payload);
    payload.zeroize();
    sent
}

fn feed_and_wait(
    child: &mut Child,
    payload: &mut [u8; PAYLOAD],
    cutoff: &Cutoff,
) -> io::Result<ExitStatus> {
    feed_pipe(child.stdin.take().ok_or_else(invalid)?, payload, cutoff)?;

    loop {
        let end = cutoff.limit()?;
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        thread::sleep(
            end.saturating_duration_since(Instant::now())
                .min(Duration::from_millis(2)),
        );
    }
}

pub(super) fn verify() -> io::Result<()> {
    verify_pipe(io::stdin())
}

fn verify_pipe(pipe: impl AsFd) -> io::Result<()> {
    // Read the descriptor directly so buffered stdin never retains a second copy.
    // The extra byte distinguishes EOF from an oversized payload.
    let mut data = Zeroizing::new([0u8; PAYLOAD + 1]);
    let mut used = 0;
    while used < data.len() {
        match rustix::io::read(&pipe, &mut data[used..]) {
            Ok(0) => break,
            Ok(n) => used += n,
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    if used != PAYLOAD {
        return Err(invalid());
    }

    let commitment = Sha256::new()
        .chain_update(b"cells-synthetic-check-v1\0")
        .chain_update(&data[..32])
        .chain_update(&data[64..PAYLOAD])
        .finalize();
    if commitment[..] != data[32..64] {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::Shutdown, os::unix::net::UnixStream};

    fn payload() -> [u8; PAYLOAD] {
        // Independent SHA-256 vector for a zero context and an all-ff secret.
        let mut bytes = [0; PAYLOAD];
        bytes[32..64].copy_from_slice(&[
            0xd1, 0x1f, 0xb0, 0x6e, 0x46, 0x52, 0xfb, 0xe8, 0x9d, 0xd5, 0xbe, 0x6e, 0xd3, 0xfd,
            0x8c, 0x5d, 0xd2, 0x67, 0xfb, 0x64, 0x41, 0xee, 0x16, 0x39, 0x7a, 0x70, 0x46, 0x85,
            0x7c, 0xa6, 0xa5, 0x59,
        ]);
        bytes[64..].fill(0xff);
        bytes
    }

    fn through_pipe(bytes: &[u8]) -> io::Result<()> {
        let (rx, tx) = nix::unistd::pipe2(OFlag::O_CLOEXEC).unwrap();
        File::from(tx).write_all(bytes).unwrap();
        verify_pipe(rx)
    }

    #[test]
    fn pipe_requires_exact_length_eof_and_commitment() {
        let bytes = payload();
        through_pipe(&bytes).unwrap();
        assert!(through_pipe(&bytes[..95]).is_err());
        let mut extra = bytes.to_vec();
        extra.push(0);
        assert!(through_pipe(&extra).is_err());

        for index in [0, 31, 32, 63, 64, 95] {
            let mut altered = bytes;
            altered[index] ^= 1;
            assert!(through_pipe(&altered).is_err());
        }
    }

    fn frame(expiry: u64) -> [u8; 112] {
        let mut bytes = [0; 112];
        bytes[..8].copy_from_slice(b"VERIFY1!");
        bytes[8..16].copy_from_slice(&expiry.to_be_bytes());
        bytes[16..].copy_from_slice(&payload());
        bytes
    }

    // Exercise the protocol without starting a process or opening a vsock.
    fn exchange(cid: u32, input: &[u8]) -> (io::Result<()>, bool, Vec<u8>) {
        let (server, mut client) = UnixStream::pair().unwrap();
        client.write_all(input).unwrap();
        if input.len() < 112 {
            client.shutdown(Shutdown::Write).unwrap();
        }
        let mut called = false;
        let end = Instant::now() + Duration::from_millis(WINDOW_MS);
        let result = handle(&server, cid, end, |bytes, cutoff| {
            called = true;
            let (rx, tx) = nix::unistd::pipe2(OFlag::O_CLOEXEC | OFlag::O_NONBLOCK).unwrap();
            feed_pipe(File::from(tx), bytes, cutoff)?;
            assert!(bytes.iter().all(|&b| b == 0));
            verify_pipe(rx)
        });
        // Keep unread bytes from a rejected frame from resetting the socket.
        server.shutdown(Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).unwrap();
        (result, called, reply)
    }

    #[test]
    fn host_gets_only_greeting_and_ack_without_socket_eof() {
        let before = boot_clock::uptime_ms().unwrap();
        let expiry = before + WINDOW_MS;
        let (result, called, reply) = exchange(2, &frame(expiry));
        result.unwrap();
        assert!(called);
        assert_eq!(&reply[..8], b"CELLS48!");
        let sample = u64::from_be_bytes(reply[8..16].try_into().unwrap());
        assert!((before..expiry).contains(&sample));
        assert_eq!(&reply[16..], b"CHECKED!");
    }

    #[test]
    fn bad_peer_or_frame_never_reaches_verifier() {
        let (result, called, reply) = exchange(3, &[]);
        assert!(result.is_err() && !called && reply.is_empty());

        let valid = frame(boot_clock::uptime_ms().unwrap() + WINDOW_MS);
        let mut bad_tag = valid;
        bad_tag[0] ^= 1;
        for input in [
            &bad_tag[..],
            &frame(0)[..],
            &frame(u64::MAX)[..],
            &valid[..15],
            &valid[..111],
        ] {
            let (result, called, reply) = exchange(2, input);
            assert!(result.is_err() && !called);
            assert_eq!(reply.len(), 16);
        }
    }

    #[test]
    fn failed_verification_sends_no_ack() {
        let mut bytes = frame(boot_clock::uptime_ms().unwrap() + WINDOW_MS);
        bytes[111] ^= 1;
        let (result, called, reply) = exchange(2, &bytes);
        assert!(result.is_err() && called);
        assert_eq!(reply.len(), 16);
    }

    #[test]
    fn held_open_partial_frame_keeps_the_original_deadline() {
        let (server, mut client) = UnixStream::pair().unwrap();
        let bytes = frame(boot_clock::uptime_ms().unwrap() + WINDOW_MS);
        client.write_all(&bytes[..111]).unwrap();
        let end = Instant::now() + Duration::from_millis(30);
        let err = handle(server, 2, end, |_, _| panic!("incomplete payload")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        assert!(Instant::now() >= end);
        assert!(end.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn either_clock_can_cut_off_the_ack() {
        let (mut out, mut reader) = UnixStream::pair().unwrap();
        let now = Instant::now();
        let ms = boot_clock::uptime_ms().unwrap();
        for cutoff in [
            Cutoff {
                end: now,
                expires_ms: ms + WINDOW_MS,
            },
            Cutoff {
                end: now + Duration::from_millis(WINDOW_MS),
                expires_ms: ms,
            },
        ] {
            let err = cutoff.send(&mut out, b"CHECKED!").unwrap_err();
            assert_eq!(err.kind(), ErrorKind::TimedOut);
        }
        drop(out);
        assert_eq!(reader.read(&mut [0; 1]).unwrap(), 0);
    }
}
