//! A full vsock backlog fails closed. All frame reads and writes across
//! both connections share a single absolute supervisor deadline.
use super::*;
use nix::sys::socket::{self, AddressFamily, SockFlag, SockType, UnixAddr};
use std::os::{fd::AsRawFd, unix::net::UnixStream};

pub(super) struct Channel {
    stream: UnixStream,
    until: Instant,
}

impl Channel {
    pub(super) fn connect(path: &Path, until: Instant) -> Result<Self> {
        if Instant::now() >= until {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let fd = socket::socket(
            AddressFamily::Unix,
            SockType::Stream,
            SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
            None,
        )?;
        socket::connect(fd.as_raw_fd(), &UnixAddr::new(path)?)?;
        let stream = UnixStream::from(fd);
        stream.set_nonblocking(false)?;
        Ok(Self { stream, until })
    }

    fn left(&self) -> Result<Duration> {
        self.until
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

impl Read for Channel {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        self.stream.set_read_timeout(Some(self.left()?))?;
        self.stream.read(buf)
    }
}
impl Write for Channel {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        self.stream.set_write_timeout(Some(self.left()?))?;
        self.stream.write(buf)
    }
    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;

    #[test]
    fn expired_channels_neither_connect_nor_exchange_buffered_bytes() {
        let until = Instant::now();
        assert_eq!(
            Channel::connect(Path::new(""), until).err().unwrap().kind(),
            ErrorKind::TimedOut
        );
        let (stream, mut peer) = UnixStream::pair().unwrap();
        let mut channel = Channel { stream, until };
        peer.write_all(b"p").unwrap();
        let mut byte = [0];
        assert_eq!(
            channel.read(&mut byte).unwrap_err().kind(),
            ErrorKind::TimedOut
        );
        assert_eq!(channel.write(b"x").unwrap_err().kind(), ErrorKind::TimedOut);
        channel.stream.set_nonblocking(true).unwrap();
        channel.stream.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"p");
        peer.set_nonblocking(true).unwrap();
        assert_eq!(
            peer.read(&mut byte).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
    }

    #[test]
    fn stalled_vsock_consumes_the_remaining_budget() {
        let (stream, _peer) = UnixStream::pair().unwrap();
        let until = Instant::now() + Duration::from_millis(50);
        let mut channel = Channel { stream, until };
        let err = channel.read(&mut [0]).unwrap_err();
        assert!(matches!(
            err.kind(),
            ErrorKind::TimedOut | ErrorKind::WouldBlock
        ));
        // A kernel timeout may be rounded to a scheduler tick.
        std::thread::sleep(until.saturating_duration_since(Instant::now()));
        assert_eq!(channel.write(b"x").unwrap_err().kind(), ErrorKind::TimedOut);
    }
}
