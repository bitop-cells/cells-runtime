//! Fetch one bounded HTML document from an app on guest loopback.
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde_json::{Value, json};
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    time::{Duration, Instant},
};

#[cfg(test)]
const TIMEOUT: Duration = Duration::from_secs(2);
const MAX_HEAD: usize = 4096;
const MAX_BODY: usize = 32768;

fn invalid() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "invalid app preview response")
}

fn timed_out() -> io::Error {
    io::Error::new(ErrorKind::TimedOut, "app preview timed out")
}

fn transport(err: io::Error) -> io::Error {
    match err.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => timed_out(),
        _ => io::Error::other("app preview connection failed"),
    }
}

fn parse_port(text: &str) -> Option<u16> {
    if !(4..=5).contains(&text.len())
        || text.starts_with('0')
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    text.parse().ok().filter(|&p| p >= 1024 && p != 3128)
}

// Each operation makes at most one blocking call with the remaining budget.
trait Stream {
    fn send(&mut self, bytes: &[u8], timeout: Duration) -> io::Result<usize>;
    fn receive(&mut self, bytes: &mut [u8], timeout: Duration) -> io::Result<usize>;
}

impl Stream for TcpStream {
    fn send(&mut self, bytes: &[u8], timeout: Duration) -> io::Result<usize> {
        self.set_write_timeout(Some(timeout))?;
        self.write(bytes)
    }

    fn receive(&mut self, bytes: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.set_read_timeout(Some(timeout))?;
        self.read(bytes)
    }
}

// A Firecracker guest can boot without a real-time clock. A supervisor
// samples this boot's clock before sending the *second* vsock request.
// Time spent forwarding either frame can only shorten the window.
fn uptime_ms() -> io::Result<u64> {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    u64::try_from(t.tv_sec)
        .ok()
        .and_then(|s| s.checked_mul(1000))
        .and_then(|ms| ms.checked_add(t.tv_nsec as u64 / 1_000_000))
        .ok_or_else(invalid)
}

pub(super) fn sample() -> io::Result<Value> {
    Ok(json!({"uptime_ms": uptime_ms()?}))
}

fn budget(until: &str, current: u64) -> io::Result<Duration> {
    let n = until.parse::<u64>().map_err(|_| invalid())?;
    if n.to_string() != until {
        return Err(invalid());
    }
    n.checked_sub(current)
        .filter(|ms| (1..=2000).contains(ms))
        .map(Duration::from_millis)
        .ok_or_else(timed_out)
}

pub(super) fn read(port: &str, until: &str) -> io::Result<Value> {
    let started = Instant::now();
    let deadline = started + budget(until, uptime_ms()?)?;
    read_with(port, deadline, Instant::now, TcpStream::connect_timeout)
}

fn read_with<S: Stream>(
    port: &str,
    deadline: Instant,
    now: impl Fn() -> Instant,
    connect: impl FnOnce(&SocketAddr, Duration) -> io::Result<S>,
) -> io::Result<Value> {
    let port = parse_port(port)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "invalid app preview port"))?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let request = format!("GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");

    let remaining = || {
        deadline
            .checked_duration_since(now())
            .filter(|d| !d.is_zero())
            .ok_or_else(timed_out)
    };

    let mut stream = connect(&addr, remaining()?).map_err(transport)?;
    let mut pending = request.as_bytes();
    while !pending.is_empty() {
        let n = stream.send(pending, remaining()?).map_err(transport)?;
        if n == 0 {
            return Err(io::Error::other("app preview write failed"));
        }
        pending = &pending[n..];
    }
    let result = response(|buf| stream.receive(buf, remaining()?).map_err(transport))?;
    // The final EOF can itself arrive after the deadline.
    remaining()?;
    Ok(result)
}

fn response(mut receive: impl FnMut(&mut [u8]) -> io::Result<usize>) -> io::Result<Value> {
    // Include the status line and empty line in MAX_HEAD. Preserve any body
    // bytes received in the same read, with one extra byte to detect excess.
    let mut buf = vec![0; MAX_HEAD + MAX_BODY + 1];
    let mut used: usize = 0;
    let boundary = loop {
        if used == MAX_HEAD {
            return Err(invalid());
        }
        let scan = used.saturating_sub(3);
        let n = receive(&mut buf[used..MAX_HEAD])?;
        if n == 0 {
            return Err(invalid());
        }
        used += n;
        if let Some(i) = buf[scan..used].windows(4).position(|w| w == b"\r\n\r\n") {
            break scan + i;
        }
    };
    let len = body_length(&buf[..boundary]).ok_or_else(invalid)?;
    let start = boundary + 4;
    let end = start + len;
    while used <= end {
        let n = receive(&mut buf[used..=end])?;
        if n == 0 {
            break;
        }
        used += n;
    }
    if used != end {
        return Err(invalid());
    }
    let body = &buf[start..end];
    if body.contains(&0) || std::str::from_utf8(body).is_err() {
        return Err(invalid());
    }
    Ok(json!({"html": B64.encode(body)}))
}

fn html_type(value: &str) -> bool {
    let Some((media, param)) = value.split_once(';') else {
        return value.eq_ignore_ascii_case("text/html");
    };
    let param = param.trim_ascii_start();
    media.trim_ascii_end().eq_ignore_ascii_case("text/html")
        && (param.eq_ignore_ascii_case("charset=utf-8")
            || param.eq_ignore_ascii_case("charset=\"utf-8\""))
}

fn body_length(head: &[u8]) -> Option<usize> {
    let mut lines = std::str::from_utf8(head).ok()?.split("\r\n");
    if !matches!(lines.next()?, "HTTP/1.0 200 OK" | "HTTP/1.1 200 OK") {
        return None;
    }
    let mut length = None;
    let mut html = false;
    for line in lines {
        let (name, value) = line.split_once(':')?;
        // Validate even ignored fields. This also rejects obs-fold, bare
        // CR/LF, whitespace before the colon, and controls other than HTAB.
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || !value
                .bytes()
                .all(|b| b == b'\t' || (b' '..=b'~').contains(&b))
        {
            return None;
        }
        let value = value.trim_ascii();
        match name.to_ascii_lowercase().as_str() {
            "content-length" => {
                if length.is_some() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                length = Some(value.parse::<usize>().ok()?);
            }
            "content-type" => {
                if html || !html_type(value) {
                    return None;
                }
                html = true;
            }
            "content-encoding"
            | "content-transfer-encoding"
            | "transfer-encoding"
            | "te"
            | "trailer"
            | "upgrade" => return None,
            "connection" if !value.eq_ignore_ascii_case("close") => return None,
            _ => {}
        }
    }
    length.filter(|n| html && (1..=MAX_BODY).contains(n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: 127.0.0.1:12345\r\nConnection: close\r\n\r\n";
    const OK: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 1\r\n\r\nx";

    fn parse(mut input: &[u8]) -> io::Result<Value> {
        response(|buf| input.read(buf))
    }

    fn reject(input: &[u8]) {
        let err = parse(input).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "invalid app preview response");
    }

    fn reject_field(field: &str) {
        let reply = OK.replace("\r\n\r\n", &format!("\r\n{field}\r\n\r\n"));
        reject(reply.as_bytes());
    }

    // One byte and one millisecond per call, including a final tick for EOF.
    struct Fragments<'a> {
        input: &'a mut dyn Read,
        sent: &'a mut Vec<u8>,
        elapsed: &'a Cell<Duration>,
    }

    impl Fragments<'_> {
        fn tick(&self, timeout: Duration) {
            assert_eq!(timeout, TIMEOUT - self.elapsed.get());
            self.elapsed
                .set(self.elapsed.get() + Duration::from_millis(1));
        }
    }

    impl Stream for Fragments<'_> {
        fn send(&mut self, bytes: &[u8], timeout: Duration) -> io::Result<usize> {
            self.tick(timeout);
            self.sent.push(bytes[0]);
            Ok(1)
        }

        fn receive(&mut self, bytes: &mut [u8], timeout: Duration) -> io::Result<usize> {
            self.tick(timeout);
            self.input.read(&mut bytes[..1])
        }
    }

    fn fragmented(mut input: impl Read, connect_time: Duration) -> (io::Result<Value>, Vec<u8>) {
        let start = Instant::now();
        let elapsed = Cell::new(Duration::ZERO);
        let mut sent = Vec::new();
        let stream = Fragments {
            input: &mut input,
            sent: &mut sent,
            elapsed: &elapsed,
        };
        let result = read_with(
            "12345",
            start + TIMEOUT,
            || start + elapsed.get(),
            |addr, timeout| {
                assert_eq!(*addr, SocketAddr::from(([127, 0, 0, 1], 12345)));
                assert_eq!(timeout, TIMEOUT);
                elapsed.set(connect_time);
                Ok(stream)
            },
        );
        (result, sent)
    }

    #[test]
    fn fixed_request_and_fragmented_utf8_response() {
        let reply = "HTTP/1.0 200 OK\r\ncOnTeNt-TyPe:\tTEXT/HTML; Charset=\"UTF-8\" \r\n\
                     CONTENT-LENGTH: 4\r\nConnection: close\r\nX-Info: a:b\r\n\r\n💡";
        let (result, sent) = fragmented(reply.as_bytes(), Duration::from_millis(50));
        assert_eq!(sent, REQUEST);
        assert_eq!(result.unwrap(), json!({"html": "8J+SoQ=="}));
        let reply = OK.replace("text/html", "text/html;charset=utf-8");
        assert_eq!(parse(reply.as_bytes()).unwrap(), json!({"html": "eA=="}));
    }

    #[test]
    fn delayed_vsock_frames_cannot_start_a_new_window() {
        let stamp = sample().unwrap()["uptime_ms"].as_u64().unwrap();
        assert_eq!(
            read("3001", &stamp.to_string()).unwrap_err().kind(),
            ErrorKind::TimedOut
        );
        assert_eq!(budget("3123", 1123).unwrap(), TIMEOUT);
        assert_eq!(budget("3123", 3122).unwrap(), Duration::from_millis(1));
        for n in [
            "3122",
            "3121",
            "5123",
            "+3123",
            "03123",
            "18446744073709551616",
        ] {
            assert!(budget(n, 3122).is_err());
        }
        let t = Instant::now();
        assert_eq!(
            read_with::<TcpStream>("3001", t, || t, |_, _| panic!("late connect"))
                .unwrap_err()
                .kind(),
            ErrorKind::TimedOut
        );
    }

    #[test]
    fn connect_writes_reads_and_eof_share_one_deadline() {
        let last_byte = REQUEST.len() + OK.len();
        for ticks in [
            0,
            1,
            REQUEST.len() + 1,
            last_byte - 1,
            last_byte,
            last_byte + 1,
        ] {
            let connect_time = TIMEOUT - Duration::from_millis(ticks as u64);
            let (result, sent) = fragmented(OK.as_bytes(), connect_time);
            assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut);
            assert_eq!(sent, &REQUEST[..ticks.min(REQUEST.len())]);
        }
    }

    #[test]
    fn ports_are_canonical_and_checked_before_connect() {
        for port in [1024, 3127, 3129, 10000, 65535] {
            assert_eq!(parse_port(&port.to_string()), Some(port));
        }
        for port in [
            "",
            "0",
            "80",
            "1023",
            "3128",
            "65536",
            "01024",
            "000001024",
            "+1024",
            "-1024",
            " 8080",
            "8080 ",
            "8080\n",
            "８０８０",
            "80:80",
            "http://127.0.0.1:8080/",
            "8080/a",
        ] {
            let err =
                read_with::<TcpStream>(port, Instant::now() + TIMEOUT, Instant::now, |_, _| {
                    panic!("connected")
                })
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert_eq!(err.to_string(), "invalid app preview port");
        }
    }

    fn padded(head: usize, body: usize) -> Vec<u8> {
        let mut bytes = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {body}\r\nX-Pad: "
        )
        .into_bytes();
        bytes.resize(head - 4, b'p');
        bytes.extend_from_slice(b"\r\n\r\n");
        bytes.resize(head + body, b'x');
        bytes
    }

    #[test]
    fn inclusive_limits_count_the_whole_head_and_body_bytes() {
        for (head, body) in [(MAX_HEAD - 1, 1), (MAX_HEAD, MAX_BODY)] {
            let bytes = padded(head, body);
            assert_eq!(
                parse(&bytes).unwrap(),
                json!({"html": B64.encode(&bytes[head..])})
            );
        }
        let mut oversized = io::Cursor::new(padded(MAX_HEAD + 1, MAX_BODY));
        assert!(response(|buf| oversized.read(buf)).is_err());
        assert_eq!(oversized.position(), MAX_HEAD as u64);
        reject(&padded(MAX_HEAD, 0));
        reject(&padded(MAX_HEAD, MAX_BODY + 1));
        let mut extra = padded(MAX_HEAD, MAX_BODY);
        extra.extend_from_slice(b"excess");
        let mut excess = io::Cursor::new(extra);
        assert!(response(|buf| excess.read(buf)).is_err());
        assert_eq!(excess.position(), (MAX_HEAD + MAX_BODY + 1) as u64);
    }

    #[test]
    fn requires_exactly_one_success_status_and_unambiguous_framing() {
        for status in [
            "HTTP/1.1 302 Found\r\nLocation: http://example.invalid/",
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK",
            "HTTP/2 200 OK",
            "HTTP/1.1 200",
            "HTTP/1.1 200 OK ",
            "HTTP/1.1 204 No Content",
        ] {
            reject(OK.replace("HTTP/1.1 200 OK", status).as_bytes());
        }
        for field in [
            "content-length: 1",
            "CONTENT-LENGTH: 2",
            "content-type: text/html",
            "Content-Type: text/plain",
            "Content-Encoding: identity",
            "Content-Transfer-Encoding: base64",
            "tRaNsFeR-EnCoDiNg: chunked",
            "TE: trailers",
            "Trailer: Content-Length",
            "Upgrade: websocket",
            "Connection: close, Upgrade",
        ] {
            reject_field(field);
        }
        reject(OK.replace("\r\nContent-Length: 1", "").as_bytes());
        reject(OK.replace("\r\nContent-Type: text/html", "").as_bytes());
        for length in ["", "+1", "-1", "1, 1", "1 1", "1.0", "18446744073709551617"] {
            let reply = OK.replace("Length: 1", &format!("Length: {length}"));
            reject(reply.as_bytes());
        }
        for media in [
            "application/xhtml+xml",
            "text/htmlx",
            "text/html; charset=iso-8859-1",
            "text/html; charset=utf-8; charset=utf-8",
            "text/html; boundary=x",
            "text/html, text/html",
        ] {
            reject(OK.replace("text/html", media).as_bytes());
        }
    }

    #[test]
    fn even_ignored_headers_require_strict_crlf_and_field_syntax() {
        reject(OK.replace("\r\n", "\n").as_bytes());
        reject(OK.replace("Length:", "Length :").as_bytes());
        reject(OK.replace("Type:", "Type\t:").as_bytes());
        for field in [
            " Content-Length: 1",
            "X : value",
            "X: ok\r\n\tfolded",
            "X: ok\nBad: value",
            "X: ok\rBad: value",
            "Bad Name: value",
            "Bad(Name): value",
            ": value",
            "no colon",
            "X: a\0b",
            "X: a\x7fb",
            "X: a\x0bb",
            "X: a\u{a0}b",
        ] {
            reject_field(field);
        }
    }

    #[test]
    fn rejects_truncation_invalid_text_and_both_early_and_late_excess() {
        for end in 0..OK.len() {
            reject(&OK.as_bytes()[..end]);
        }
        for byte in [0, 0xff] {
            let mut bytes = OK.as_bytes().to_vec();
            *bytes.last_mut().unwrap() = byte;
            reject(&bytes);
        }
        reject(format!("{OK}{OK}").as_bytes());
        let (result, _) = fragmented(format!("{OK}!").as_bytes(), Duration::ZERO);
        assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn requires_clean_eof_and_redacts_transport_errors() {
        struct Failure(ErrorKind);
        impl Read for Failure {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(self.0, "detail"))
            }
        }
        for (kind, message) in [
            (ErrorKind::ConnectionReset, "app preview connection failed"),
            (ErrorKind::WouldBlock, "app preview timed out"),
        ] {
            let reply = OK.as_bytes().chain(Failure(kind));
            let (result, _) = fragmented(reply, Duration::ZERO);
            assert_eq!(result.unwrap_err().to_string(), message);
        }
        let err = read_with::<TcpStream>("1024", Instant::now() + TIMEOUT, Instant::now, |_, _| {
            Err(io::Error::other("detail"))
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "app preview connection failed");
    }
}
