use nix::fcntl::{FcntlArg, OFlag, fcntl};
use rustix::{
    event::{PollFd, PollFlags, poll},
    io::{Errno, read},
};
use std::{
    io::{self, ErrorKind},
    os::fd::{AsFd, BorrowedFd},
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

const LIMIT: usize = 4096;

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| ErrorKind::TimedOut.into())
}

pub(super) fn collect(cmd: &mut Command, deadline: Instant) -> io::Result<Vec<u8>> {
    remaining(deadline)?;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    finish(&mut child, deadline)
}

fn finish(child: &mut Child, deadline: Instant) -> io::Result<Vec<u8>> {
    let (bytes, status) = read_and_wait(child, deadline).inspect_err(|_| {
        let _ = child.kill();
        let _ = child.wait();
    })?;
    remaining(deadline)?;
    if !status.success() {
        return Err(io::Error::other("measurement failed"));
    }
    Ok(bytes)
}

fn read_and_wait(child: &mut Child, deadline: Instant) -> io::Result<(Vec<u8>, ExitStatus)> {
    let pipe = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing measurement pipe"))?;
    let bytes = read_stdout(pipe.as_fd(), deadline)?;
    // EOF can precede exit. Only use blocking wait after killing the child.
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok((bytes, status));
        }
        std::thread::sleep(remaining(deadline)?.min(Duration::from_millis(2)));
    }
}

fn read_stdout(pipe: BorrowedFd<'_>, deadline: Instant) -> io::Result<Vec<u8>> {
    let flags = OFlag::from_bits_retain(fcntl(pipe, FcntlArg::F_GETFL)?);
    fcntl(pipe, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    // Probe one byte past the limit so an exact fit still requires EOF.
    let mut buf = [0; LIMIT + 1];
    let mut len = 0;
    loop {
        let mut fds = [PollFd::new(&pipe, PollFlags::IN)];
        let timeout = remaining(deadline)?
            .try_into()
            .map_err(|_| ErrorKind::InvalidInput)?;
        match poll(&mut fds, Some(&timeout)) {
            Ok(0) => return Err(ErrorKind::TimedOut.into()),
            Ok(_) => (),
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
        // HUP can arrive alongside the last buffered bytes.
        if !(PollFlags::IN | PollFlags::HUP).contains(fds[0].revents()) {
            return Err(io::Error::other("measurement pipe failed"));
        }
        match read(pipe, &mut buf[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(Errno::INTR | Errno::AGAIN) => continue,
            Err(e) => return Err(e.into()),
        }
        if len > LIMIT {
            return Err(ErrorKind::InvalidData.into());
        }
    }
    // The fixed query emits complete printable lines. The caller parses properties.
    let bytes = &buf[..len];
    let body = bytes.strip_suffix(b"\n").ok_or(ErrorKind::InvalidData)?;
    for line in body.split(|&b| b == b'\n') {
        if line.trim_ascii().is_empty() || !line.iter().all(|b| (b' '..=b'~').contains(b)) {
            return Err(ErrorKind::InvalidData.into());
        }
    }
    Ok(bytes.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Write, os::unix::net::UnixStream};

    fn output(bytes: &[u8]) -> io::Result<Vec<u8>> {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        writer.set_nonblocking(true).unwrap();
        writer.write_all(bytes).unwrap();
        drop(writer);
        read_stdout(reader.as_fd(), Instant::now() + Duration::from_secs(1))
    }

    #[test]
    fn drains_through_eof_without_truncating() {
        let mut bytes = b"MemoryCurrent=1\n".repeat(256);
        assert_eq!(bytes.len(), LIMIT);
        assert_eq!(output(&bytes).unwrap(), bytes);
        bytes.insert(0, b'X');
        assert_eq!(output(&bytes).unwrap_err().kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn rejects_malformed_output() {
        for bytes in [
            b"".as_slice(),
            b"A=1",
            b"A=1\n\n",
            b" \n",
            b"A=1\r\n",
            b"A=\0\n",
            b"A=\xff\n",
        ] {
            assert_eq!(output(bytes).unwrap_err().kind(), ErrorKind::InvalidData);
        }
    }

    #[test]
    fn hung_measurement_is_killed_and_reaped_without_signalling_another_job() {
        use nix::{
            errno::Errno,
            sys::wait::{WaitPidFlag, waitpid},
            unistd::Pid,
        };
        let sleeper = || {
            Command::new("/bin/sleep")
                .arg("10")
                .stdout(Stdio::piped())
                .spawn()
                .unwrap()
        };
        let mut sentinel = sleeper();
        let mut measurement = sleeper();
        let pid = Pid::from_raw(measurement.id() as i32);
        let result = finish(&mut measurement, Instant::now() + Duration::from_millis(75));
        let unrelated = sentinel.try_wait().unwrap();
        let _ = sentinel.kill();
        sentinel.wait().unwrap();
        let status = waitpid(pid, Some(WaitPidFlag::WNOHANG));
        assert!(unrelated.is_none());
        assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut);
        assert_eq!(status, Err(Errno::ECHILD));
        assert!(!measurement.wait().unwrap().success());
    }

    #[test]
    fn completed_child_must_exit_successfully_and_before_the_deadline() {
        let mut ok = Command::new("/bin/echo");
        ok.arg("CPUUsageNSec=0");
        assert_eq!(
            collect(&mut ok, Instant::now() + Duration::from_secs(1)).unwrap(),
            b"CPUUsageNSec=0\n"
        );
        let mut missing = Command::new("/nonexistent/cells-measurement-test");
        assert_eq!(
            collect(&mut missing, Instant::now()).unwrap_err().kind(),
            ErrorKind::TimedOut
        );
        assert!(
            collect(
                &mut Command::new("/bin/false"),
                Instant::now() + Duration::from_secs(1)
            )
            .is_err()
        );
    }

    #[test]
    fn open_writer_cannot_extend_the_deadline() {
        let (reader, mut writer) = io::pipe().unwrap();
        writer.write_all(&b"MemoryCurrent=1\n".repeat(256)).unwrap();
        // Bound the test independently if a blocking read is reintroduced.
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_millis(25);
            let _ = tx.send(read_stdout(reader.as_fd(), deadline));
        });
        let result = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        drop(writer);
        worker.join().unwrap();
        assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut);
    }
}
