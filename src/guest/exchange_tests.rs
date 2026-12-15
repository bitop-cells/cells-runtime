//! Real, disposable Linux descriptors only. Never start a child or open a vsock.
use super::*;
use nix::sys::socket::{setsockopt, sockopt::SndBuf};
use std::{
    os::{fd::OwnedFd, unix::net::UnixStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
};

const KEY: &str = "00000000000000000000000000000001";

fn socket_session() -> (Option<Session>, UnixStream) {
    let (sender, receiver) = UnixStream::pair().unwrap();
    sender.set_nonblocking(true).unwrap();
    receiver.set_nonblocking(true).unwrap();
    let session = Session::new(KEY, File::from(OwnedFd::from(sender)));
    (Some(session), receiver)
}

fn frame_request(args: &[&str]) -> Vec<u8> {
    let body = serde_json::to_vec(args).unwrap();
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    frame
}

fn read_reply_frame(client: &mut UnixStream) -> Value {
    let mut len = [0; 4];
    client.read_exact(&mut len).unwrap();
    let len = u32::from_be_bytes(len) as usize;
    let mut body = vec![0; len];
    client.read_exact(&mut body).unwrap();
    serde_json::from_slice(&body).unwrap()
}

fn assert_eof(client: &mut UnixStream) {
    let mut buf = [0; 1];
    assert_eq!(client.read(&mut buf).unwrap(), 0);
}

// On a timed-out read the sender can race one more byte into the socket.
// Linux resets a stream closed with unread bytes. Neither case delivers a reply.
fn assert_aborted_trickle(client: &mut UnixStream) {
    match client.read(&mut [0; 1]) {
        Ok(0) => {}
        Err(e) if e.kind() == ErrorKind::ConnectionReset => {}
        result => panic!("unexpected trickle reply: {result:?}"),
    }
}

fn prefill_send_buffer(server: &mut UnixStream) -> usize {
    server.set_nonblocking(true).unwrap();
    let large = [b'p'; 16384];
    let medium = [b'p'; 512];
    let one = [b'p'; 1];
    let mut total = 0;
    for chunk in [&large[..], &medium[..], &one[..]] {
        loop {
            match server.write(chunk) {
                Ok(0) => panic!("unexpected zero write while prefilling"),
                Ok(n) => total += n,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => panic!("prefill failed: {e}"),
            }
        }
    }
    assert!(total > 0);
    total
}

type ExchangeResult = (Result<()>, Option<Session>, Duration);

fn spawn_exchange(
    server: UnixStream,
    mut session: Option<Session>,
    read_timeout: Duration,
    write_timeout: Duration,
) -> (mpsc::Receiver<ExchangeResult>, thread::JoinHandle<()>) {
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let start = Instant::now();
        let res = exchange_with(server, &mut session, read_timeout, write_timeout);
        let _ = tx.send((res, session, start.elapsed()));
    });
    (rx, handle)
}

#[test]
fn valid_exchange_preserves_framing_and_updates_session() {
    let (mut session, mut other) = socket_session();
    let old_last = Instant::now() - Duration::from_secs(1);
    session.as_mut().unwrap().last = old_last;
    other.write_all(b"hello").unwrap();

    let (server, mut client) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let input = B64.encode(b"ping");
    client
        .write_all(&frame_request(&["tty", "io", KEY, &input]))
        .unwrap();

    let (rx, worker) = spawn_exchange(
        server,
        session,
        Duration::from_secs(1),
        Duration::from_secs(1),
    );
    let reply = read_reply_frame(&mut client);
    assert_eq!(reply, json!({"data": B64.encode(b"hello"), "done": false}));

    let (res, session, _) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("exchange stalled");
    worker.join().unwrap();
    res.unwrap();
    assert_eof(&mut client);

    let mut delivered = [0; 4];
    other.read_exact(&mut delivered).unwrap();
    assert_eq!(&delivered, b"ping");
    assert!(session.as_ref().unwrap().last > old_last);
}

#[test]
fn read_budget_does_not_reset_on_trickling_length_and_body() {
    let (server, mut client) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let read_budget = Duration::from_millis(90);
    let (rx, worker) = spawn_exchange(server, None, read_budget, Duration::from_secs(1));

    let frame = frame_request(&["tty", "close", KEY]);
    assert!(frame.len() > 20);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_sender = Arc::clone(&stop);
    let sender = thread::spawn(move || {
        for &byte in &frame {
            if stop_sender.load(Ordering::Relaxed) {
                break;
            }
            if client.write_all(&[byte]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        client
    });

    let (res, session, elapsed) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("exchange stalled");
    stop.store(true, Ordering::Relaxed);
    worker.join().unwrap();
    let mut client = sender.join().unwrap();

    assert_eq!(res.unwrap_err().kind(), ErrorKind::TimedOut);
    assert!(elapsed >= read_budget);
    assert!(elapsed < Duration::from_millis(700));
    assert!(session.is_none());
    assert_aborted_trickle(&mut client);
}

#[test]
fn read_budget_is_bounded_by_open_terminal_idle_deadline_under_trickle() {
    let (mut session, _other) = socket_session();
    let idle_deadline = Instant::now() + Duration::from_millis(70);
    session.as_mut().unwrap().last = idle_deadline - TTY_IDLE;

    let (server, mut client) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    // Inject a much longer read budget so only the idle deadline can fire promptly.
    let (rx, worker) = spawn_exchange(
        server,
        session,
        Duration::from_secs(2),
        Duration::from_secs(1),
    );

    let frame = frame_request(&["tty", "close", KEY]);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_sender = Arc::clone(&stop);
    let sender = thread::spawn(move || {
        for &byte in &frame {
            if stop_sender.load(Ordering::Relaxed) {
                break;
            }
            if client.write_all(&[byte]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        client
    });

    let (res, session, elapsed) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("exchange stalled");
    stop.store(true, Ordering::Relaxed);
    worker.join().unwrap();
    let mut client = sender.join().unwrap();

    assert_eq!(res.unwrap_err().kind(), ErrorKind::TimedOut);
    assert!(Instant::now() >= idle_deadline);
    assert!(elapsed < Duration::from_secs(1));
    assert!(session.is_none());
    assert_aborted_trickle(&mut client);
}

#[test]
fn already_expired_session_times_out_immediately_and_reaps_session() {
    let (mut session, _other) = socket_session();
    session.as_mut().unwrap().last = Instant::now() - TTY_IDLE;

    let (server, mut client) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let (rx, worker) = spawn_exchange(
        server,
        session,
        Duration::from_secs(2),
        Duration::from_secs(1),
    );
    let (res, session, elapsed) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("exchange stalled");
    worker.join().unwrap();

    assert_eq!(res.unwrap_err().kind(), ErrorKind::TimedOut);
    assert!(elapsed < Duration::from_millis(500));
    assert!(session.is_none());
    assert_eof(&mut client);
}

#[test]
fn read_timeout_before_idle_deadline_keeps_active_session_and_closes_peer() {
    let (session, _other) = socket_session();
    let original_last = session.as_ref().unwrap().last;

    let (server, mut client) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client.write_all(&[0, 0]).unwrap();

    let read_budget = Duration::from_millis(60);
    let (rx, worker) = spawn_exchange(server, session, read_budget, Duration::from_secs(1));
    let (res, session, elapsed) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("exchange stalled");
    worker.join().unwrap();

    assert_eq!(res.unwrap_err().kind(), ErrorKind::TimedOut);
    assert!(elapsed >= read_budget);
    assert_eq!(session.as_ref().unwrap().last, original_last);
    assert_eof(&mut client);
}

#[test]
fn invalid_length_truncated_body_and_bad_json_fail_promptly() {
    // Oversized length (> 98304) must be rejected without waiting for a body.
    let (server, mut client) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client
        .write_all(&((MAX_REQUEST_SIZE as u32) + 1).to_be_bytes())
        .unwrap();
    let (rx, worker) = spawn_exchange(server, None, Duration::from_secs(2), Duration::from_secs(1));
    let (res, _, elapsed) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("exchange stalled");
    worker.join().unwrap();
    assert_eq!(res.unwrap_err().kind(), ErrorKind::Other);
    assert!(elapsed < Duration::from_millis(500));
    assert_eof(&mut client);

    // Truncated body must fail with UnexpectedEof.
    let (server, mut client) = UnixStream::pair().unwrap();
    client.write_all(&10_u32.to_be_bytes()).unwrap();
    client.write_all(b"abc").unwrap();
    drop(client);
    let mut session = None;
    let err = exchange_with(
        server,
        &mut session,
        Duration::from_secs(1),
        Duration::from_secs(1),
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::UnexpectedEof);

    // Invalid JSON body fails without writing a reply.
    let (server, mut client) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client.write_all(&3_u32.to_be_bytes()).unwrap();
    client.write_all(b"not").unwrap();
    let mut session = None;
    assert!(
        exchange_with(
            server,
            &mut session,
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .is_err()
    );
    assert_eof(&mut client);

    // Zero-length body fails JSON parsing.
    let (server, mut client) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client.write_all(&0_u32.to_be_bytes()).unwrap();
    let mut session = None;
    assert!(
        exchange_with(
            server,
            &mut session,
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .is_err()
    );
    assert_eof(&mut client);
}

#[test]
fn write_budget_times_out_on_stalled_reader_and_closes_session_after_tty_input() {
    let (session, mut other) = socket_session();
    other.write_all(b"y").unwrap();

    let (mut server, mut client) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    setsockopt(&server, SndBuf, &2048).unwrap();
    let prefill = prefill_send_buffer(&mut server);

    let input = B64.encode(b"x");
    client
        .write_all(&frame_request(&["tty", "io", KEY, &input]))
        .unwrap();

    let write_budget = Duration::from_millis(70);
    let (rx, worker) = spawn_exchange(server, session, Duration::from_secs(1), write_budget);
    let (res, session, elapsed) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("exchange stalled");
    worker.join().unwrap();

    assert_eq!(res.unwrap_err().kind(), ErrorKind::TimedOut);
    assert!(elapsed >= write_budget);
    assert!(elapsed < Duration::from_secs(1));
    assert!(session.is_none());

    let mut delivered = [0; 1];
    other.read_exact(&mut delivered).unwrap();
    assert_eq!(&delivered, b"x");

    let mut received = Vec::new();
    client.read_to_end(&mut received).unwrap();
    assert_eq!(received.len(), prefill);
}

#[test]
fn deadline_writer_does_not_reset_write_budget_on_slow_drain_progress() {
    let (mut server, mut client) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    setsockopt(&server, SndBuf, &2048).unwrap();
    let cap = prefill_send_buffer(&mut server);
    let mut discard = vec![0; cap];
    client.read_exact(&mut discard).unwrap();

    let payload_len = (cap * 12).max(131072);
    let payload = vec![b'w'; payload_len];
    let write_budget = Duration::from_millis(120);

    let (tx, rx) = mpsc::channel();
    let writer_thread = thread::spawn(move || {
        let start = Instant::now();
        let mut writer = DeadlineWriter::new(server, write_budget);
        let res = writer
            .write_all(&(payload.len() as u32).to_be_bytes())
            .and_then(|_| writer.write_all(&payload));
        let _ = tx.send((res, start.elapsed()));
    });

    let stop = Arc::new(AtomicBool::new(false));
    let stop_reader = Arc::clone(&stop);
    let reader_thread = thread::spawn(move || {
        let mut received = Vec::new();
        let mut chunk = vec![0; cap];
        while !stop_reader.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(25));
            let mut want = cap;
            while want > 0 {
                match client.read(&mut chunk[..want]) {
                    Ok(0) => return received,
                    Ok(n) => {
                        received.extend_from_slice(&chunk[..n]);
                        want -= n;
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => return received,
                }
            }
        }
        let _ = client.read_to_end(&mut received);
        received
    });

    let (res, elapsed) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("writer stalled");
    stop.store(true, Ordering::Relaxed);
    writer_thread.join().unwrap();
    let received = reader_thread.join().unwrap();

    assert_eq!(res.unwrap_err().kind(), ErrorKind::TimedOut);
    assert!(elapsed >= write_budget);
    assert!(elapsed < Duration::from_secs(1));
    assert!(received.len() > cap + 4);
    assert!(received.len() < payload_len + 4);
}

#[test]
fn exchange_write_budget_does_not_reset_on_slow_draining_reply() {
    let (session, mut other) = socket_session();
    other.write_all(&vec![b'o'; 16384]).unwrap();

    let (mut server, mut client) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    setsockopt(&server, SndBuf, &2048).unwrap();
    let cap = prefill_send_buffer(&mut server);
    let mut discard = vec![0; cap];
    client.read_exact(&mut discard).unwrap();

    let input = B64.encode(b"x");
    client
        .write_all(&frame_request(&["tty", "io", KEY, &input]))
        .unwrap();

    let write_budget = Duration::from_millis(120);
    let (rx, worker) = spawn_exchange(server, session, Duration::from_secs(1), write_budget);

    let step = cap.min(4096);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_reader = Arc::clone(&stop);
    let reader_thread = thread::spawn(move || {
        let mut received = Vec::new();
        let mut chunk = vec![0; step];
        while !stop_reader.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(35));
            let mut want = step;
            while want > 0 {
                match client.read(&mut chunk[..want]) {
                    Ok(0) => return received,
                    Ok(n) => {
                        received.extend_from_slice(&chunk[..n]);
                        want -= n;
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => return received,
                }
            }
        }
        let _ = client.read_to_end(&mut received);
        received
    });

    let (res, session, elapsed) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("exchange stalled");
    stop.store(true, Ordering::Relaxed);
    worker.join().unwrap();
    let received = reader_thread.join().unwrap();

    assert_eq!(res.unwrap_err().kind(), ErrorKind::TimedOut);
    assert!(elapsed >= write_budget);
    assert!(elapsed < Duration::from_secs(1));
    assert!(session.is_none());
    assert!(received.len() > cap);
    assert!(received.len() < 4 + 21800);
}

#[test]
fn write_budget_starts_at_reply_not_before_request_execution() {
    // Empty master triggers the ~65ms tty io read wait inside request().
    // A 40ms write budget must still succeed once the reply begins writing.
    let (session, _other) = socket_session();
    let (server, mut client) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client
        .write_all(&frame_request(&["tty", "io", KEY, ""]))
        .unwrap();

    let (rx, worker) = spawn_exchange(
        server,
        session,
        Duration::from_secs(1),
        Duration::from_millis(40),
    );
    let reply = read_reply_frame(&mut client);
    assert_eq!(reply, json!({"data": "", "done": false}));

    let (res, session, _) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("exchange stalled");
    worker.join().unwrap();
    res.unwrap();
    assert!(session.is_some());
    assert_eof(&mut client);
}

#[cfg(feature = "member")]
#[test]
fn blocked_reply_cannot_hold_a_member_shell_past_its_deadline() {
    let (mut server, mut client) = UnixStream::pair().unwrap();
    prefill_send_buffer(&mut server);
    let (mut session, _other) = socket_session();
    client.write_all(&frame_request(&["member-clock"])).unwrap();
    let start = Instant::now();
    session.as_mut().unwrap().member_end = Some(start + Duration::from_millis(65));
    let result = exchange_with(
        server,
        &mut session,
        Duration::from_secs(2),
        Duration::from_secs(2),
    );
    assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut);
    assert!(start.elapsed() < Duration::from_millis(700));
    assert!(session.is_none());
}

#[cfg(feature = "member")]
#[test]
fn blocked_file_or_open_reply_is_clamped_before_delivery() {
    for op in ["file", "agent-open"] {
        let (mut peer, _reader) = UnixStream::pair().unwrap();
        prefill_send_buffer(&mut peer);
        let start = Instant::now();
        let ms = boot_clock::uptime_ms().unwrap();
        let frame = (ms + 120).to_string();
        let end = (ms + if op == "file" { 2000 } else { 55 }).to_string();
        let mut session = None;
        let result = respond(
            peer,
            &["member", &frame, &end, op],
            &mut session,
            Duration::from_secs(2),
            |_, s| {
                if op == "agent-open" {
                    *s = socket_session().0;
                    s.as_mut().unwrap().member_end = Some(start + Duration::from_millis(55));
                }
                Ok(json!({"ok":true}))
            },
        );
        assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_millis(750));
        reap_idle(&mut session);
        assert!(session.is_none());
    }
}
