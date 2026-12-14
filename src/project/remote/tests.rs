use super::*;
use crate::project::{Slot, now};
use cells_core::project::{Member, Project, network::Rule};
use std::{
    io::{ErrorKind, Read},
    net::Shutdown,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// web and db run on worker a, api on worker b.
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
        .zip(["a", "b", "a"])
        .map(|(m, host)| Endpoint {
            cell_id: m.cell_id.clone(),
            host: host.into(),
            generation: 1,
            expires_at: t + 350,
        })
        .collect();
    let rule = |from: &str, to: &str, port| Rule {
        from: from.into(),
        to: to.into(),
        port,
    };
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
        rules: vec![rule("web", "api", 8000), rule("web", "db", 9000)],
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
const OPEN: &[u8] = &[b'F', 127, 64, 0, 2, 31, 64];
const OPEN_DB: &[u8] = &[b'F', 127, 64, 0, 3, 35, 40];
const API: [u8; 8] = [0, 1, 127, 64, 0, 2, 31, 64];
fn dns_query() -> Vec<u8> {
    let q = b"\x01\x23\x01\0\0\x01\0\0\0\0\0\0\x03api\x05store\x05cells\x08internal\0\0\x01\0\x01";
    [&[b'D', 0, q.len() as u8][..], q].concat()
}
/// One guest request that must never reach the relay.
fn request(w: &RemoteWindow, source: &Endpoint, msg: &[u8]) -> io::Result<Vec<u8>> {
    let (peer, mut client) = pair();
    client.write_all(msg)?;
    client.shutdown(Shutdown::Write)?;
    w.source(peer, source, |_| true, |_, _, _| panic!("unexpected relay"))?;
    let mut out = vec![];
    client.read_to_end(&mut out)?;
    Ok(out)
}
/// One relay connection that must never reach a guest. The relay must not
/// see a success acknowledgement.
fn arrive(w: &RemoteWindow, source: &Endpoint, dest: &Endpoint, port: u16) -> ErrorKind {
    let (peer, mut relay) = pair();
    let kind = w
        .destination(
            peer,
            source,
            dest,
            port,
            |_| true,
            |_| panic!("unexpected guest connection"),
        )
        .unwrap_err()
        .kind();
    assert_eq!(relay.read(&mut [0]).unwrap(), 0);
    kind
}
fn windows(p: &Policy) -> (Arc<RemoteWindow>, Arc<RemoteWindow>) {
    (
        Arc::new(RemoteWindow::new(p.clone(), "a").unwrap()),
        Arc::new(RemoteWindow::new(p.clone(), "b").unwrap()),
    )
}
struct Flow {
    client: UnixStream,
    guest: UnixStream,
    source: thread::JoinHandle<io::Result<()>>,
    destination: thread::JoinHandle<io::Result<()>>,
}
/// Join both workers through a socket pair standing in for the relay.
fn open(a: &Arc<RemoteWindow>, b: &Arc<RemoteWindow>, p: &Policy, live: &Arc<AtomicBool>) -> Flow {
    let (peer, mut client) = pair();
    let (near, far) = pair();
    let (remote, mut guest) = pair();
    let (worker, policy, valid) = (a.clone(), p.clone(), live.clone());
    let source = thread::spawn(move || {
        worker.source(
            peer,
            &policy.endpoints[0],
            |cur| cur == &policy && valid.load(Ordering::Acquire),
            |source, dest, port| {
                assert_eq!(source, &policy.endpoints[0]);
                assert_eq!(dest, &policy.endpoints[1]);
                assert_eq!(port, 8000);
                Ok(near)
            },
        )
    });
    let (worker, policy, valid) = (b.clone(), p.clone(), live.clone());
    let destination = thread::spawn(move || {
        worker.destination(
            far,
            &policy.endpoints[0],
            &policy.endpoints[1],
            8000,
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
    // The source guest hears nothing until the destination guest accepts.
    let mut ack = [0];
    client
        .set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();
    assert!(matches!(
        client.read(&mut ack).unwrap_err().kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut
    ));
    client
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    guest.write_all(&[1]).unwrap();
    client.read_exact(&mut ack).unwrap();
    assert_eq!(ack, [1]);
    client.write_all(b"hello").unwrap();
    let mut data = [0; 5];
    guest.read_exact(&mut data).unwrap();
    assert_eq!(&data, b"hello");
    Flow {
        client,
        guest,
        source,
        destination,
    }
}

#[test]
fn stream_crosses_hosts_after_the_destination_ack_and_half_closes() {
    let _pair = crate::project::WORKER_PAIR.lock().unwrap();
    let p = sample();
    let (a, b) = windows(&p);
    let live = Arc::new(AtomicBool::new(true));
    let Flow {
        mut client,
        mut guest,
        source,
        destination,
    } = open(&a, &b, &p, &live);
    let mut data = [0; 5];
    // Opaque bytes, including a guest framing FIN, pass unchanged.
    client.write_all(&[0, 0]).unwrap();
    guest.read_exact(&mut data[..2]).unwrap();
    assert_eq!(data[..2], [0, 0]);
    guest.write_all(b"world").unwrap();
    guest.write_all(&[0, 0]).unwrap();
    client.read_exact(&mut data).unwrap();
    assert_eq!(&data, b"world");
    client.read_exact(&mut data[..2]).unwrap();
    assert_eq!(data[..2], [0, 0]);
    client.shutdown(Shutdown::Both).unwrap();
    assert_eq!(guest.read(&mut data).unwrap(), 0);
    source.join().unwrap().unwrap();
    destination.join().unwrap().unwrap();
}

#[test]
fn source_serves_only_a_local_guest_and_remote_destinations() {
    let p = sample();
    let (a, b) = windows(&p);
    let (web, api, db) = (&p.endpoints[0], &p.endpoints[1], &p.endpoints[2]);
    // The same-host db route is neither listed nor opened by this window.
    assert_eq!(request(&a, web, b"L").unwrap(), API);
    assert_eq!(request(&a, db, b"L").unwrap(), [0, 0]);
    assert!(
        request(&a, web, &dns_query())
            .unwrap()
            .ends_with(&[127, 64, 0, 2])
    );
    let mut same_host = dns_query();
    same_host.splice(15..19, [2, b'd', b'b']);
    same_host[2] -= 1;
    let reply = request(&a, web, &same_host).unwrap();
    assert_eq!(reply[5] & 15, 3, "same-host route must return NXDOMAIN");
    for invalid in [
        OPEN_DB,
        b"F\x7f\x40\0\x02\x1f\x41",
        b"F\x7f\x40\0\x04\x1f\x40",
        b"F",
        b"X",
    ] {
        assert_eq!(
            request(&a, web, invalid).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
    }
    assert!(request(&a, db, OPEN).is_err());
    // Stale source: a replaced attachment keeps its Cell ID and host.
    let mut stale = web.clone();
    stale.generation += 1;
    // Wrong host: web is not attached to worker b, api is not a source on a.
    for (w, source) in [(&a, &stale), (&b, web), (&a, api)] {
        for msg in [b"L".as_slice(), &dns_query(), OPEN] {
            assert_eq!(
                request(w, source, msg).unwrap_err().kind(),
                ErrorKind::PermissionDenied
            );
        }
    }
    assert!(RemoteWindow::new(p.clone(), "elsewhere").is_err());
    let mut expired = p.clone();
    expired.issued_at -= 10;
    expired.expires_at = expired.issued_at + 10;
    assert!(RemoteWindow::new(expired, "a").is_err());
}

#[test]
fn destination_rejects_stale_source_wrong_host_direction_and_port() {
    let p = sample();
    let (a, b) = windows(&p);
    let (web, api, db) = (&p.endpoints[0], &p.endpoints[1], &p.endpoints[2]);
    let mut stale = web.clone();
    stale.generation += 1;
    let mut moved = api.clone();
    moved.generation += 1;
    let mut forged = web.clone();
    forged.host = "b".into();
    for (w, source, dest, port) in [
        (&b, &stale, api, 8000),  // stale source
        (&b, web, &moved, 8000),  // stale destination
        (&a, web, api, 8000),     // destination attached to another host
        (&b, web, db, 9000),      // likewise, for a rule that exists
        (&a, web, db, 9000),      // same-host flow is not a relay's to carry
        (&b, &forged, api, 8000), // source claiming this host
        (&a, api, web, 8000),     // rule direction reversed
        (&b, db, api, 8000),      // no rule for this source
        (&b, web, api, 8001),     // wrong port
        (&b, web, api, 9000),     // port of a different rule
    ] {
        assert_eq!(arrive(w, source, dest, port), ErrorKind::PermissionDenied);
    }
    let (peer, _relay) = pair();
    assert!(
        b.destination(peer, web, api, 8000, |_| false, |_| panic!("stale policy"))
            .is_err()
    );
    // A failed current() withdraws the window.
    assert_eq!(arrive(&b, web, api, 8000), ErrorKind::PermissionDenied);
}

#[test]
fn revocation_on_either_worker_closes_both_guests() {
    let _pair = crate::project::WORKER_PAIR.lock().unwrap();
    for end in ["source", "destination", "attachment"] {
        let p = sample();
        let (a, b) = windows(&p);
        let live = Arc::new(AtomicBool::new(true));
        let Flow {
            mut client,
            mut guest,
            source,
            destination,
        } = open(&a, &b, &p, &live);
        match end {
            "source" => a.revoke(),
            "destination" => b.revoke(),
            _ => live.store(false, Ordering::Release),
        }
        let mut data = [0; 5];
        assert_eq!(client.read(&mut data).unwrap(), 0);
        assert_eq!(guest.read(&mut data).unwrap(), 0);
        // Keep both guests open. Neither host may retain the stream slot
        // waiting for a guest application to acknowledge withdrawal.
        let started = Instant::now();
        while !source.is_finished() || !destination.is_finished() {
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "stream retained after {end}"
            );
            thread::sleep(Duration::from_millis(4));
        }
        assert_eq!(a.window.sources[0].load(Ordering::Acquire), 0);
        assert_eq!(b.window.sources[1].load(Ordering::Acquire), 0);
        drop((client, guest));
        let (source, destination) = (source.join().unwrap(), destination.join().unwrap());
        if end != "destination" {
            assert_eq!(source.unwrap_err().kind(), ErrorKind::PermissionDenied);
        }
        if end != "source" {
            assert_eq!(destination.unwrap_err().kind(), ErrorKind::PermissionDenied);
        }
        let (revoked, source, dest) = match end {
            "destination" => (&b, &p.endpoints[0], &p.endpoints[1]),
            _ => (&a, &p.endpoints[0], &p.endpoints[1]),
        };
        if end != "source" {
            assert_eq!(arrive(&b, source, dest, 8000), ErrorKind::PermissionDenied);
        }
        if end != "destination" {
            for msg in [b"L".as_slice(), &dns_query(), OPEN] {
                assert_eq!(
                    request(revoked, source, msg).unwrap_err().kind(),
                    ErrorKind::PermissionDenied
                );
            }
        }
    }
}

#[test]
fn withdrawal_or_failure_before_the_ack_never_acknowledges_the_source_guest() {
    let _pair = crate::project::WORKER_PAIR.lock().unwrap();
    let p = sample();
    let (web, api) = (&p.endpoints[0], &p.endpoints[1]);
    // Withdrawn while the destination dials: no guest handshake, no ACK.
    let (_, b) = windows(&p);
    let (peer, mut relay) = pair();
    let (remote, mut guest) = pair();
    let dial = |_: &Endpoint| {
        b.revoke();
        Ok(remote)
    };
    assert!(b.destination(peer, web, api, 8000, |_| true, dial).is_err());
    assert_eq!(guest.read(&mut [0]).unwrap(), 0);
    assert_eq!(relay.read(&mut [0]).unwrap(), 0);

    // The destination guest refuses the port: the relay closes without ACK.
    let (_, b) = windows(&p);
    let (peer, mut relay) = pair();
    let (remote, mut guest) = pair();
    guest.write_all(b"OK 1\n\0").unwrap();
    assert!(
        b.destination(peer, web, api, 8000, |_| true, |_| Ok(remote))
            .is_err()
    );
    assert_eq!(relay.read(&mut [0]).unwrap(), 0);

    // The relay closes, answers wrongly or the source is withdrawn mid-dial.
    for mode in ["closed", "wrong", "withdrawn"] {
        let (a, _) = windows(&p);
        let (peer, mut client) = pair();
        let (near, mut far) = pair();
        client.write_all(OPEN).unwrap();
        match mode {
            "closed" => far.shutdown(Shutdown::Write).unwrap(),
            "wrong" => far.write_all(&[0]).unwrap(),
            _ => far.write_all(&[1]).unwrap(),
        }
        let dial = |_: &Endpoint, _: &Endpoint, _| {
            if mode == "withdrawn" {
                a.revoke();
            }
            Ok(near)
        };
        assert_eq!(
            a.source(peer, web, |_| true, dial).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(client.read(&mut [0]).unwrap(), 0);
    }
}

#[test]
fn expiry_closes_both_paths_and_open_streams() {
    let _pair = crate::project::WORKER_PAIR.lock().unwrap();
    let p = sample();
    let (web, api) = (&p.endpoints[0], &p.endpoints[1]);
    for host in ["a", "b"] {
        let mut w = RemoteWindow::new(p.clone(), host).unwrap();
        w.window.deadline = Instant::now();
        if host == "a" {
            assert!(request(&w, web, OPEN).is_err());
        } else {
            assert_eq!(arrive(&w, web, api, 8000), ErrorKind::PermissionDenied);
        }
        assert!(w.window.revoked.load(Ordering::Acquire));
    }
    for host in ["a", "b"] {
        let mut a = RemoteWindow::new(p.clone(), "a").unwrap();
        let mut b = RemoteWindow::new(p.clone(), "b").unwrap();
        let expiring = if host == "a" { &mut a } else { &mut b };
        expiring.window.deadline = Instant::now() + Duration::from_millis(600);
        let (a, b) = (Arc::new(a), Arc::new(b));
        let live = Arc::new(AtomicBool::new(true));
        let mut flow = open(&a, &b, &p, &live);
        let mut data = [0; 5];
        assert_eq!(flow.client.read(&mut data).unwrap(), 0);
        assert_eq!(flow.guest.read(&mut data).unwrap(), 0);
        drop((flow.client, flow.guest));
        let results = [
            flow.source.join().unwrap(),
            flow.destination.join().unwrap(),
        ];
        let expired = &results[usize::from(host == "b")];
        assert_eq!(
            expired.as_ref().unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
    }
}

#[test]
fn full_stream_pools_refuse_both_paths_without_starving_discovery() {
    let p = sample();
    let (a, b) = windows(&p);
    let (web, api) = (&p.endpoints[0], &p.endpoints[1]);
    let held: Vec<_> = (0..10)
        .map(|_| Slot::take(&a.window.sources[0], 10, 1).unwrap())
        .collect();
    assert!(request(&a, web, OPEN).is_err());
    assert_eq!(request(&a, web, b"L").unwrap(), API);
    assert!(
        request(&a, web, &dns_query())
            .unwrap()
            .ends_with(&[127, 64, 0, 2])
    );
    drop(held);
    let held: Vec<_> = (0..10)
        .map(|_| Slot::take(&b.window.sources[1], 10, 1).unwrap())
        .collect();
    assert_eq!(arrive(&b, web, api, 8000), ErrorKind::PermissionDenied);
    drop(held);
}

#[test]
fn withdrawal_with_backpressured_data_closes_without_draining() {
    let _pair = crate::project::WORKER_PAIR.lock().unwrap();
    for end in ["source", "destination"] {
        let p = sample();
        let (a, b) = windows(&p);
        let live = Arc::new(AtomicBool::new(true));
        let Flow {
            mut client,
            mut guest,
            source,
            destination,
        } = open(&a, &b, &p, &live);
        client.set_nonblocking(true).unwrap();
        let chunk = [0x5au8; 4096];
        let mut written = 0usize;
        let mut stalled = None;
        let limit = Instant::now() + Duration::from_secs(3);
        loop {
            assert!(Instant::now() < limit, "sockets did not backpressure");
            assert!(written < (24 << 20), "socket buffers unexpectedly large");
            match client.write(&chunk) {
                Ok(0) => panic!("unexpected zero-byte write"),
                Ok(n) => {
                    written += n;
                    stalled = None;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    let since = *stalled.get_or_insert_with(Instant::now);
                    if since.elapsed() >= Duration::from_millis(60) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(4));
                }
                Err(e) => panic!("unexpected write error: {e}"),
            }
        }
        if end == "source" {
            a.revoke();
        } else {
            b.revoke();
        }
        client.set_nonblocking(false).unwrap();
        match client.read(&mut [0]) {
            Ok(0) => {}
            Err(e) if e.kind() == ErrorKind::ConnectionReset => {}
            other => panic!("expected close after withdrawal, got {other:?}"),
        }
        let mut received = Vec::new();
        guest.read_to_end(&mut received).unwrap();
        assert!(received.len() < written, "buffered data was drained");
        assert!(received.iter().all(|&b| b == 0x5a));
        drop((client, guest));
        let results = [source.join().unwrap(), destination.join().unwrap()];
        let revoked = &results[usize::from(end == "destination")];
        assert_eq!(
            revoked.as_ref().unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
    }
}

fn settled(w: &RemoteWindow, expected: &[usize]) {
    let start = Instant::now();
    while w.stream_counts(|_| true).unwrap() != expected {
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "counts never settled"
        );
        thread::sleep(Duration::from_millis(2));
    }
}
#[test]
fn each_worker_counts_its_half_of_an_established_stream() {
    let _pair = crate::project::WORKER_PAIR.lock().unwrap();
    let mut p = sample();
    p.rules.reverse();
    let (a, b) = windows(&p);
    let (web, api) = (&p.endpoints[0], &p.endpoints[1]);
    // Discovery and refused requests are never streams.
    assert_eq!(request(&a, web, b"L").unwrap(), API);
    request(&a, web, &dns_query()).unwrap();
    assert!(request(&a, web, OPEN_DB).is_err());
    assert_eq!(arrive(&b, web, api, 8001), ErrorKind::PermissionDenied);
    assert_eq!(a.stream_counts(|_| true).unwrap(), [0, 0]);
    assert_eq!(b.stream_counts(|_| true).unwrap(), [0, 0]);

    // The destination half counts once its guest accepts and the relay is
    // told. The source half counts only once its own guest is told.
    let (peer, mut client) = pair();
    let (near, mut far) = pair();
    let (far_peer, mut relay) = pair();
    let (remote, mut guest) = pair();
    let (worker, policy) = (a.clone(), p.clone());
    let source = thread::spawn(move || {
        let web = &policy.endpoints[0];
        worker.source(peer, web, |cur| cur == &policy, |_, _, _| Ok(near))
    });
    let (worker, policy) = (b.clone(), p.clone());
    let destination = thread::spawn(move || {
        let (web, api) = (&policy.endpoints[0], &policy.endpoints[1]);
        worker.destination(
            far_peer,
            web,
            api,
            8000,
            |cur| cur == &policy,
            |_| Ok(remote),
        )
    });
    client.write_all(OPEN).unwrap();
    guest.read_exact(&mut [0; 13]).unwrap();
    guest.write_all(b"OK 26744\n").unwrap();
    guest.read_exact(&mut [0; 2]).unwrap();
    assert_eq!(b.window.sources[1].load(Ordering::Acquire), 1);
    assert_eq!(b.stream_counts(|_| true).unwrap(), [0, 0]);
    guest.write_all(&[1]).unwrap();
    let mut ack = [0];
    relay.read_exact(&mut ack).unwrap();
    settled(&b, &[0, 1]);
    while a.window.sources[0].load(Ordering::Acquire) == 0 {
        thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(a.stream_counts(|_| true).unwrap(), [0, 0]);
    far.write_all(&ack).unwrap();
    client.read_exact(&mut ack).unwrap();
    settled(&a, &[0, 1]);
    // Accounting takes no slot of its own.
    assert_eq!(a.window.sources[0].load(Ordering::Acquire), 1);
    assert_eq!(b.window.sources[1].load(Ordering::Acquire), 1);

    // The relay dropping releases each half independently.
    drop((far, relay));
    let _ = source.join().unwrap();
    let _ = destination.join().unwrap();
    assert_eq!(a.stream_counts(|_| true).unwrap(), [0, 0]);
    assert_eq!(b.stream_counts(|_| true).unwrap(), [0, 0]);
    assert_eq!(client.read(&mut ack).unwrap(), 0);
    assert_eq!(guest.read(&mut ack).unwrap(), 0);

    // A joined stream is one on each worker. Withdrawing one worker fails
    // its read and ends the stream, which the other worker then reports.
    p.rules.reverse();
    let (a, b) = windows(&p);
    let live = Arc::new(AtomicBool::new(true));
    let flow = open(&a, &b, &p, &live);
    settled(&a, &[1, 0]);
    settled(&b, &[1, 0]);
    assert!(a.stream_counts(|_| false).is_err());
    assert!(a.stream_counts(|_| true).is_err());
    assert!(flow.source.join().unwrap().is_err());
    let _ = flow.destination.join().unwrap();
    assert_eq!(b.stream_counts(|_| true).unwrap(), [0, 0]);
    assert_eq!(*a.window.counts(), [0, 0]);
    assert_eq!(a.window.sources[0].load(Ordering::Acquire), 0);
    assert_eq!(b.window.sources[1].load(Ordering::Acquire), 0);
}
