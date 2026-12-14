//! Firecracker 1.18 does not translate a one-way vsock shutdown into
//! a one-way Unix socket shutdown. Carry TCP FIN inside the data stream.
//! Only the two guest helpers encode/decode. The worker counts wire bytes.
use std::io::{self, ErrorKind, Read, Write};

pub const MAX_FRAME: usize = 16 * 1024;

/// Use one reader and one writer per connection. A failed write is terminal.
pub struct Framed<S> {
    stream: S,
    header: [u8; 2],
    filled: usize,
    remaining: usize,
    ended: bool,
    finished: bool,
}

impl<S> Framed<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            header: [0; 2],
            filled: 0,
            remaining: 0,
            ended: false,
            finished: false,
        }
    }

    pub fn get_ref(&self) -> &S {
        &self.stream
    }
}

impl<S: Write> Framed<S> {
    pub fn finish(&mut self) -> io::Result<()> {
        if !self.finished {
            self.finished = true;
            self.stream.write_all(&[0, 0])?;
        }
        self.stream.flush()
    }
}

impl<S: Write> Write for Framed<S> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.finished {
            return Err(ErrorKind::BrokenPipe.into());
        }
        let n = data.len().min(MAX_FRAME);
        if n > 0 {
            self.stream.write_all(&(n as u16).to_be_bytes())?;
            self.stream.write_all(&data[..n])?;
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn receive(s: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    match s.read(buf)? {
        0 => Err(ErrorKind::UnexpectedEof.into()),
        n => Ok(n),
    }
}

impl<S: Read> Read for Framed<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.ended {
            return Ok(0);
        }
        if self.remaining == 0 {
            // A read timeout may split either a header or its payload.
            while self.filled < self.header.len() {
                self.filled += receive(&mut self.stream, &mut self.header[self.filled..])?;
            }
            self.remaining = usize::from(u16::from_be_bytes(self.header));
            self.filled = 0;
            if self.remaining == 0 {
                self.ended = true;
                return Ok(0);
            }
            if self.remaining > MAX_FRAME {
                self.ended = true;
                return Err(ErrorKind::InvalidData.into());
            }
        }
        let avail = buf.len().min(self.remaining);
        let n = receive(&mut self.stream, &mut buf[..avail])?;
        self.remaining -= n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn split_header_and_body_resume_after_would_block() {
        let (mut sender, reader) = UnixStream::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        let mut stream = Framed::new(reader);
        let mut buf = [0; 32];
        for part in [b"\0".as_slice(), b"\x03"] {
            sender.write_all(part).unwrap();
            assert_eq!(
                stream.read(&mut buf).unwrap_err().kind(),
                ErrorKind::WouldBlock
            );
        }
        sender.write_all(b"a").unwrap();
        assert_eq!(stream.read(&mut buf).unwrap(), 1);
        assert_eq!(buf[0], b'a');
        assert_eq!(
            stream.read(&mut buf).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        sender.write_all(b"bc\0\0").unwrap();
        assert_eq!(stream.read(&mut buf).unwrap(), 2);
        assert_eq!(&buf[..2], b"bc");
        assert_eq!(stream.read(&mut buf).unwrap(), 0);
    }

    #[test]
    fn only_an_explicit_fin_is_clean_eof() {
        for bytes in [&b""[..], b"\0", b"\0\x02a", b"\0\x01a"] {
            let mut s = Framed::new(bytes);
            assert_eq!(
                s.read_to_end(&mut vec![]).unwrap_err().kind(),
                ErrorKind::UnexpectedEof
            );
        }
        let mut s = Framed::new(&b"\xff\xff"[..]);
        assert_eq!(s.read(&mut [0]).unwrap_err().kind(), ErrorKind::InvalidData);
        let mut s = Framed::new(&b"\0\0\0\x01x"[..]);
        for _ in 0..2 {
            assert_eq!(s.read(&mut [0]).unwrap(), 0);
        }
    }

    #[test]
    fn binary_payload_spans_frames_and_finish_is_final() {
        let payload: Vec<_> = (0..MAX_FRAME * 3 + 1).map(|n| n as u8).collect();
        let mut encoder = Framed::new(Vec::new());
        assert_eq!(encoder.write(&[]).unwrap(), 0);
        encoder.write_all(&payload).unwrap();
        encoder.finish().unwrap();
        encoder.finish().unwrap();
        assert_eq!(
            encoder.write(b"more").unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
        assert_eq!(encoder.get_ref().len(), payload.len() + 10);
        let mut result = vec![];
        Framed::new(encoder.get_ref().as_slice())
            .read_to_end(&mut result)
            .unwrap();
        assert_eq!(result, payload);
    }
}
