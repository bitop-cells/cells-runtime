use super::*;
use cells_core::project::{Member, Project, network::Rule};
use std::{sync::Arc, thread};

fn sample() -> Policy {
    let t = now().unwrap();
    let members: Vec<_> = ["web", "api", "db"]
        .into_iter()
        .enumerate()
        .map(|(idx, name)| Member {
            name: name.into(),
            cell_id: format!("c-{:032x}", idx + 1),
        })
        .collect();
    let endpoints = members
        .iter()
        .map(|m| Endpoint {
            cell_id: m.cell_id.clone(),
            host: "worker".into(),
            generation: 1,
            expires_at: t + 350,
        })
        .collect();
    Policy {
        owner: "owner".into(),
        runner: "runner".into(),
        project: Project {
            name: "store".into(),
            revision: 2,
            members,
        },
        issued_at: t,
        expires_at: t + 240,
        endpoints,
        rules: vec![Rule {
            from: "web".into(),
            to: "api".into(),
            port: 8000,
        }],
    }
}
fn pair() -> (UnixStream, UnixStream) {
    let p = UnixStream::pair().unwrap();
    for s in [&p.0, &p.1] {
        s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(4))).unwrap();
    }
    p
}
fn request(w: &Window, source: &Endpoint, msg: &[u8]) -> io::Result<Vec<u8>> {
    let (peer, mut client) = pair();
    client.write_all(msg)?;
    client.shutdown(Shutdown::Write)?;
    w.handle(peer, source, |_| true, |_| panic!("unexpected connection"))?;
    let mut out = vec![];
    client.read_to_end(&mut out)?;
    Ok(out)
}
const OPEN: &[u8] = &[b'F', 127, 64, 0, 2, 31, 64];
fn dns_query() -> Vec<u8> {
    let q = b"\x01\x23\x01\0\0\x01\0\0\0\0\0\0\x03api\x05store\x05cells\x08internal\0\0\x01\0\x01";
    [&[b'D', 0, q.len() as u8][..], q].concat()
}
fn open_stream(
    w: &Arc<Window>,
    p: &Policy,
    live: &Arc<AtomicBool>,
) -> (UnixStream, UnixStream, thread::JoinHandle<io::Result<()>>) {
    let (peer, mut client) = pair();
    let (remote, mut guest) = pair();
    let worker = w.clone();
    let policy = p.clone();
    let valid = live.clone();
    let handle = thread::spawn(move || {
        worker.handle(
            peer,
            &policy.endpoints[0],
            |cur| cur == &policy && valid.load(Ordering::Acquire),
            |endpoint| {
                assert_eq!(endpoint, &policy.endpoints[1]);
                Ok(remote)
            },
        )
    });
    client.write_all(OPEN).unwrap();
    let mut hello = [0; 13];
    guest.read_exact(&mut hello).unwrap();
    assert_eq!(&hello, b"CONNECT 8002\n");
    guest.write_all(b"OK 26744\n").unwrap();
    let mut port = [0; 2];
    guest.read_exact(&mut port).unwrap();
    assert_eq!(u16::from_be_bytes(port), 8000);
    guest.write_all(&[1]).unwrap();
    let mut ack = [0];
    client.read_exact(&mut ack).unwrap();
    assert_eq!(ack, [1]);
    client.write_all(b"hello").unwrap();
    let mut data = [0; 5];
    guest.read_exact(&mut data).unwrap();
    assert_eq!(&data, b"hello");
    (client, guest, handle)
}
fn assert_denied(w: &Window, source: &Endpoint) {
    let dns = dns_query();
    for msg in [b"L".as_slice(), &dns, OPEN] {
        assert_eq!(
            request(w, source, msg).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
    }
}
#[test]
fn source_controls_visibility_and_access() {
    let p = sample();
    let w = Window::new(p.clone(), "worker").unwrap();
    let src = &p.endpoints[0];
    let db = &p.endpoints[2];
    assert_eq!(
        request(&w, src, b"L").unwrap(),
        [0, 1, 127, 64, 0, 2, 31, 64]
    );
    assert_eq!(request(&w, db, b"L").unwrap(), [0, 0]);
    let q = b"\x01\x23\x01\0\0\x01\0\0\0\0\0\0\x03api\x05store\x05cells\x08internal\0\0\x01\0\x01";
    let msg = [&[b'D', 0, q.len() as u8][..], q].concat();
    let dns = request(&w, src, &msg).unwrap();
    assert!(dns.ends_with(&[127, 64, 0, 2]));
    assert_eq!(request(&w, db, &msg).unwrap()[5], 3);
    for invalid in [
        b"F\x7f\x40\0\x03\x1f\x40".as_slice(),
        b"F\x7f\x40\0\x02\x1f\x41",
        b"D\x02\x01",
        b"D\0\x10",
        b"F",
        b"O\x7f\x40\0\x02\x1f\x40",
        b"X",
    ] {
        assert!(request(&w, src, invalid).is_err());
    }
    assert!(request(&w, db, OPEN).is_err());
    let mut wrong = src.clone();
    wrong.generation += 1;
    assert!(request(&w, &wrong, OPEN).is_err());
    w.revoke();
    assert!(request(&w, src, b"L").is_err());
    assert!(request(&w, src, OPEN).is_err());
    assert!(request(&w, src, &msg).is_err());
}
#[test]
fn different_host_or_expiry_is_closed() {
    let mut p = sample();
    p.endpoints[1].host = "other".into();
    assert!(Window::new(p, "worker").is_err());
    let mut expired = sample();
    let t = now().unwrap();
    expired.issued_at = t - 10;
    expired.expires_at = t;
    assert!(Window::new(expired, "worker").is_err());
    let p = sample();
    let dns = dns_query();
    for msg in [b"L".as_slice(), &dns, OPEN] {
        let mut w = Window::new(p.clone(), "worker").unwrap();
        w.deadline = Instant::now();
        assert_eq!(
            request(&w, &p.endpoints[0], msg).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        assert!(w.revoked.load(Ordering::Acquire));
    }
}
#[test]
fn active_streams_recheck_both_attachments_and_allow_half_close() {
    for end in ["revocation", "guest-exit", "half-close"] {
        let p = sample();
        let w = Arc::new(Window::new(p.clone(), "worker").unwrap());
        let live = Arc::new(AtomicBool::new(true));
        let (peer, mut client) = pair();
        let (remote, mut guest) = pair();
        let worker = w.clone();
        let valid = live.clone();
        let handle = thread::spawn(move || {
            worker.handle(
                peer,
                &p.endpoints[0],
                |policy| policy == &p && valid.load(Ordering::Acquire),
                |endpoint| {
                    assert_eq!(endpoint, &p.endpoints[1]);
                    Ok(remote)
                },
            )
        });
        client.write_all(OPEN).unwrap();
        let mut hello = [0; 13];
        guest.read_exact(&mut hello).unwrap();
        assert_eq!(&hello, b"CONNECT 8002\n");
        guest.write_all(b"OK 26744\n").unwrap();
        let mut port = [0; 2];
        guest.read_exact(&mut port).unwrap();
        assert_eq!(u16::from_be_bytes(port), 8000);
        guest.write_all(&[1]).unwrap();
        let mut ack = [0];
        client.read_exact(&mut ack).unwrap();
        assert_eq!(ack, [1]);
        client.write_all(b"hello").unwrap();
        let mut data = [0; 5];
        guest.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"hello");
        match end {
            "revocation" => w.revoke(),
            "guest-exit" => live.store(false, Ordering::Release),
            _ => {
                client.shutdown(Shutdown::Write).unwrap();
                assert_eq!(guest.read(&mut data).unwrap(), 0);
                guest.write_all(b"world").unwrap();
                guest.shutdown(Shutdown::Write).unwrap();
                client.read_exact(&mut data).unwrap();
                assert_eq!(&data, b"world");
            }
        }
        assert_eq!(client.read(&mut data).unwrap(), 0);
        assert_eq!(guest.read(&mut data).unwrap(), 0);
        assert_eq!(handle.join().unwrap().is_ok(), end == "half-close");
    }
}
#[test]
fn withdrawal_during_dial_prevents_guest_handshake() {
    let p = sample();
    let w = Window::new(p.clone(), "worker").unwrap();
    let (peer, mut client) = pair();
    let (remote, mut guest) = pair();
    client.write_all(OPEN).unwrap();
    assert!(
        w.handle(
            peer,
            &p.endpoints[0],
            |_| true,
            |_| {
                w.revoke();
                Ok(remote)
            }
        )
        .is_err()
    );
    assert_eq!(guest.read(&mut [0]).unwrap(), 0);
}

#[test]
fn a_full_source_pool_cannot_starve_listener_updates_or_dns() {
    let p = sample();
    let w = Window::new(p.clone(), "worker").unwrap();
    let src = &p.endpoints[0];
    let slots: Vec<_> = (0..10)
        .map(|_| Slot::take(&w.sources[0], 10, 1).unwrap())
        .collect();
    assert!(request(&w, src, OPEN).is_err());
    assert_eq!(
        request(&w, src, b"L").unwrap(),
        [0, 1, 127, 64, 0, 2, 31, 64]
    );
    let q = b"\x01\x23\x01\0\0\x01\0\0\0\0\0\0\x03api\x05store\x05cells\x08internal\0\0\x01\0\x01";
    let msg = [&[b'D', 0, q.len() as u8][..], q].concat();
    assert!(request(&w, src, &msg).unwrap().ends_with(&[127, 64, 0, 2]));
    drop(slots);
}

#[test]
fn open_stream_expires_automatically_and_denies_new_requests() {
    let dns = dns_query();
    for mode in ["policy-expiry", "monotonic-deadline"] {
        let mut p = sample();
        let w = match mode {
            "policy-expiry" => {
                let t = now().unwrap();
                p.issued_at = t;
                p.expires_at = t + 2;
                Arc::new(Window::new(p.clone(), "worker").unwrap())
            }
            "monotonic-deadline" => {
                let mut w = Window::new(p.clone(), "worker").unwrap();
                w.deadline = Instant::now() + Duration::from_millis(400);
                Arc::new(w)
            }
            _ => unreachable!(),
        };
        let live = Arc::new(AtomicBool::new(true));
        let src = &p.endpoints[0];
        let (mut client, mut guest, handle) = open_stream(&w, &p, &live);
        assert_eq!(
            request(&w, src, b"L").unwrap(),
            [0, 1, 127, 64, 0, 2, 31, 64]
        );
        assert!(request(&w, src, &dns).unwrap().ends_with(&[127, 64, 0, 2]));
        assert!(!w.revoked.load(Ordering::Acquire));

        let mut data = [0; 5];
        assert_eq!(client.read(&mut data).unwrap(), 0);
        assert_eq!(guest.read(&mut data).unwrap(), 0);
        assert_eq!(
            handle.join().unwrap().unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        assert!(w.revoked.load(Ordering::Acquire));
        assert_denied(&w, src);
    }
}

#[test]
fn withdrawal_with_pending_buffered_data_closes_without_draining() {
    for (direction, trigger) in [
        ("up", "revocation"),
        ("down", "revocation"),
        ("up", "guest-exit"),
    ] {
        let p = sample();
        let w = Arc::new(Window::new(p.clone(), "worker").unwrap());
        let live = Arc::new(AtomicBool::new(true));
        let (mut client, mut guest, handle) = open_stream(&w, &p, &live);
        let (sender, receiver) = match direction {
            "up" => (&mut client, &mut guest),
            "down" => (&mut guest, &mut client),
            _ => unreachable!(),
        };

        sender.set_nonblocking(true).unwrap();
        let chunk = [0x5au8; 4096];
        let mut written = 0usize;
        let mut stalled = None;
        let fill_limit = Instant::now() + Duration::from_secs(2);
        loop {
            assert!(Instant::now() < fill_limit, "socket did not backpressure");
            assert!(written < (24 << 20), "socket buffer unexpectedly large");
            match sender.write(&chunk) {
                Ok(0) => panic!("unexpected zero-byte write"),
                Ok(n) => {
                    written += n;
                    stalled = None;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    let since = *stalled.get_or_insert_with(Instant::now);
                    if since.elapsed() >= Duration::from_millis(40) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(4));
                }
                Err(e) => panic!("unexpected write error while filling buffer: {e}"),
            }
        }
        assert!(written > 0);

        match trigger {
            "revocation" => w.revoke(),
            "guest-exit" => live.store(false, Ordering::Release),
            _ => unreachable!(),
        }

        sender.set_nonblocking(false).unwrap();
        match sender.read(&mut [0]) {
            Ok(0) => {}
            Err(e) if e.kind() == ErrorKind::ConnectionReset => {}
            other => panic!("expected sender close after withdrawal, got {other:?}"),
        }
        assert_eq!(
            handle.join().unwrap().unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );

        let mut received = Vec::new();
        receiver.read_to_end(&mut received).unwrap();
        assert!(!received.is_empty());
        assert!(
            received.len() < written,
            "pending buffered data was flushed after withdrawal: received={} written={}",
            received.len(),
            written
        );
        assert!(received.iter().all(|&b| b == 0x5a));
        assert_denied(&w, &p.endpoints[0]);
    }
}

fn settled(w: &Window, expected: &[usize]) {
    let start = Instant::now();
    while w.stream_counts(|_| true).unwrap() != expected {
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "counts never settled"
        );
        thread::sleep(Duration::from_millis(2));
    }
}
/// Run one stream up to the destination guest's pending port answer.
fn half_open(
    w: &Arc<Window>,
    p: &Policy,
    dest: usize,
    msg: &'static [u8],
) -> (UnixStream, UnixStream, thread::JoinHandle<io::Result<()>>) {
    let (peer, mut client) = pair();
    let (remote, mut guest) = pair();
    let (worker, policy) = (w.clone(), p.clone());
    let handle = thread::spawn(move || {
        worker.handle(
            peer,
            &policy.endpoints[0],
            |cur| cur == &policy,
            |endpoint| {
                assert_eq!(endpoint, &policy.endpoints[dest]);
                Ok(remote)
            },
        )
    });
    client.write_all(msg).unwrap();
    let mut hello = [0; 13];
    guest.read_exact(&mut hello).unwrap();
    guest.write_all(b"OK 26744\n").unwrap();
    guest.read_exact(&mut [0; 2]).unwrap();
    (client, guest, handle)
}
#[test]
fn stream_counts_follow_established_streams_per_rule() {
    let mut p = sample();
    for (from, to, port) in [("web", "db", 9000), ("api", "db", 9000)] {
        p.rules.push(Rule {
            from: from.into(),
            to: to.into(),
            port,
        });
    }
    let w = Arc::new(Window::new(p.clone(), "worker").unwrap());
    let src = &p.endpoints[0];
    assert_eq!(w.stream_counts(|_| true).unwrap(), [0, 0, 0]);
    // Listener queries, DNS and refused requests are never streams.
    request(&w, src, b"L").unwrap();
    request(&w, src, &dns_query()).unwrap();
    assert!(request(&w, src, b"F\x7f\x40\0\x02\x1f\x41").is_err());
    assert_eq!(w.stream_counts(|_| true).unwrap(), [0, 0, 0]);

    // A handshake holds a slot but is not counted until the guest is told.
    const OPEN_DB: &[u8] = &[b'F', 127, 64, 0, 3, 35, 40];
    let (mut client, mut guest, first) = half_open(&w, &p, 2, OPEN_DB);
    assert_eq!(w.sources[0].load(Ordering::Acquire), 1);
    assert_eq!(w.stream_counts(|_| true).unwrap(), [0, 0, 0]);
    guest.write_all(&[1]).unwrap();
    client.read_exact(&mut [0]).unwrap();
    settled(&w, &[0, 1, 0]);

    // The destination guest refusing the port ends a handshake uncounted.
    let (mut refused, mut guest2, early) = half_open(&w, &p, 1, OPEN);
    guest2.write_all(&[0]).unwrap();
    assert!(early.join().unwrap().is_err());
    assert_eq!(refused.read(&mut [0]).unwrap(), 0);
    assert_eq!(w.stream_counts(|_| true).unwrap(), [0, 1, 0]);

    let live = Arc::new(AtomicBool::new(true));
    let (c1, g1, h1) = open_stream(&w, &p, &live);
    let (c2, _g2, h2) = open_stream(&w, &p, &live);
    settled(&w, &[2, 1, 0]);
    // Accounting takes no slot of its own.
    assert_eq!(w.sources[0].load(Ordering::Acquire), 3);

    // EOF and an abrupt close both release exactly their own rule.
    client.shutdown(Shutdown::Write).unwrap();
    guest.shutdown(Shutdown::Write).unwrap();
    first.join().unwrap().unwrap();
    assert_eq!(w.stream_counts(|_| true).unwrap(), [2, 0, 0]);
    drop((c1, g1));
    let _ = h1.join().unwrap();
    assert_eq!(w.stream_counts(|_| true).unwrap(), [1, 0, 0]);

    // A stale caller learns nothing and withdraws the window, which ends
    // the remaining stream and releases its count and slot.
    assert!(w.stream_counts(|_| false).is_err());
    assert!(w.stream_counts(|_| true).is_err());
    assert!(h2.join().unwrap().is_err());
    drop(c2);
    assert_eq!(*w.counts(), [0, 0, 0]);
    assert_eq!(w.sources[0].load(Ordering::Acquire), 0);
}
