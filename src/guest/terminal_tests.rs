//! Agent frames over disposable PTYs and socket pairs. No shell or vsock.
use super::super::terminal as protocol;
use super::*;

const OTHER: &str = "abcdefabcdefabcdefabcdefabcdefab";
const OPEN: &[&str] = &["tty", "agent-open", KEY, "24", "80"];
const READ: &[&str] = &["tty", "agent-read", KEY, "0"];
const INPUT: &[&str] = &["tty", "agent-input", KEY, "1", "eA=="];

fn open_descriptors(args: &[&str], session: &mut Option<Session>) -> (Value, File) {
    let mut slave = None;
    let result = protocol::request(args, session, |key, rows, cols| {
        let (s, file) = Session::allocate(key, rows, cols)?;
        slave = Some(file);
        Ok(s)
    })
    .unwrap();
    (result, slave.unwrap())
}

fn reject_open(args: &[&str], session: &mut Option<Session>) {
    assert!(
        protocol::request(args, session, |_, _, _| panic!("unexpected allocation")).is_err(),
        "{args:?}"
    );
}

fn agent_socket() -> (Option<Session>, UnixStream) {
    let (mut session, other) = socket_session();
    session.as_mut().unwrap().agent = Some(protocol::Agent::default());
    (session, other)
}

fn output(sequence: u64, cursor: u64, bytes: &[u8], done: bool) -> Value {
    json!({
        "sequence": sequence, "cursor": cursor, "next_cursor": cursor + bytes.len() as u64,
        "data": B64.encode(bytes), "done": done
    })
}

fn reject(args: &[&str], session: &mut Option<Session>) {
    let last = session.as_ref().unwrap().last;
    assert_eq!(
        response(args, session),
        json!({"error": "guest rejected request"}),
        "{args:?}"
    );
    assert_eq!(session.as_ref().unwrap().last, last);
}

#[test]
fn only_exact_agent_opens_with_canonical_keys_and_sizes_allocate() {
    let mut session = None;
    for args in [
        &["tty", "agent-open", KEY, "24"][..],
        &["tty", "agent-open", KEY, "24", "80", ""],
        &["tty", "agent_open", KEY, "24", "80"],
        &[
            "tty",
            "agent-open",
            "0123456789abcdef0123456789abcdeF",
            "24",
            "80",
        ],
        &[
            "tty",
            "agent-open",
            "0123456789abcdef0123456789abcdeg",
            "24",
            "80",
        ],
        &["tty", "agent-open", &KEY[1..], "24", "80"],
        &["tty", "agent-open", KEY, "1", "80"],
        &["tty", "agent-open", KEY, "201", "80"],
        &["tty", "agent-open", KEY, "24", "9"],
        &["tty", "agent-open", KEY, "24", "401"],
        &["tty", "agent-open", KEY, "+24", "80"],
        &["tty", "agent-open", KEY, "24", "080"],
        &["tty", "agent-open", KEY, "18446744073709551616", "80"],
    ] {
        reject_open(args, &mut session);
        assert!(session.is_none());
    }
    let open = ["tty", "agent-open", OTHER, "2", "10"];
    let (opened, slave) = open_descriptors(&open, &mut session);
    assert_eq!(opened, json!({"sequence": 0}));
    assert_eq!(size(&slave), (2, 10));
    reject_open(OPEN, &mut session);
    reject_open(&["tty", "open", OTHER, "24", "80"], &mut session);
    reject(&["tty", "resize", OTHER, "40", "90"], &mut session);
    assert_eq!(size(&slave), (2, 10));
    assert_eq!(
        response(&["tty", "agent-close", OTHER, "1"], &mut session),
        json!({"sequence": 1})
    );
    assert_eq!(
        response(&["tty", "agent-read", OTHER, "0"], &mut session),
        output(1, 0, b"", true)
    );

    // Reusing the key in the other protocol must not admit an old agent frame.
    let (_, operator) = open_descriptors(&["tty", "open", OTHER, "24", "80"], &mut session);
    reject(
        &["tty", "agent-resize", OTHER, "1", "40", "90"],
        &mut session,
    );
    assert_eq!(size(&operator), (24, 80));
}

#[test]
fn malformed_frames_never_write_consume_sequence_or_renew_activity() {
    let (mut session, mut peer) = agent_socket();
    session.as_mut().unwrap().last = Instant::now() - Duration::from_secs(2);
    for args in [
        &["tty", "agent-read", KEY][..],
        &["tty", "agent-read", KEY, "0", ""],
        &["tty", "agent-read", KEY, "1"],
        &["tty", "agent-input", KEY, "1"],
        &["tty", "agent-input", KEY, "1", "eA==", ""],
        &["tty", "agent-resize", KEY, "1", "24"],
        &["tty", "agent-resize", KEY, "1", "24", "80", ""],
        &["tty", "agent-close", KEY],
        &["tty", "agent-close", KEY, "1", ""],
        &["tty", "agent-io", KEY, "1", "eA=="],
        &["tty", "agent-close", KEY, "0"],
        &["tty", "agent-close", KEY, "2"],
        &["tty", "agent-input", KEY, "2", "eA=="],
        &["tty", "agent-input", KEY, "9007199254740992", "eA=="],
    ] {
        reject(args, &mut session);
    }
    for bad in [
        "", "00", "01", "-0", "+0", "+1", " 1", "1 ", "1.0", "1e0", "١",
    ] {
        reject(&["tty", "agent-read", KEY, bad], &mut session);
        reject(&["tty", "agent-input", KEY, bad, "eA=="], &mut session);
    }
    for bad in [
        "", "!", "eA", "eA=", "eA===", "eA==\n", "eB==", "_w==", "-w==",
    ] {
        reject(&["tty", "agent-input", KEY, "1", bad], &mut session);
    }
    for n in [4097, 4098, 4099] {
        let oversized = B64.encode(vec![0; n]);
        reject(&["tty", "agent-input", KEY, "1", &oversized], &mut session);
    }
    assert_eq!(
        peer.read(&mut [0]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    let bytes = vec![0xff; 4096];
    assert_eq!(
        response(
            &["tty", "agent-input", KEY, "1", &B64.encode(&bytes)],
            &mut session
        ),
        json!({"sequence": 1})
    );
    let mut received = vec![0; bytes.len()];
    peer.read_exact(&mut received).unwrap();
    assert_eq!(received, bytes);
}

#[test]
fn protocol_and_key_must_both_match_even_with_pending_output() {
    let (mut operator, mut peer) = socket_session();
    peer.write_all(b"operator").unwrap();
    short_reply(POLL_OUTPUT, &mut operator, 2);
    reject_open(OPEN, &mut operator);
    for args in [
        READ,
        INPUT,
        &["tty", "agent-resize", KEY, "1", "40", "90"],
        &["tty", "agent-close", KEY, "1"],
    ] {
        reject(args, &mut operator);
    }
    expect_output(&mut operator, b"operator", false);
    assert_eq!(
        peer.read(&mut [0]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );

    let (mut session, mut peer) = agent_socket();
    peer.write_all(b"agent").unwrap();
    assert_eq!(response(READ, &mut session), output(0, 0, b"agent", false));
    for args in [
        POLL_OUTPUT,
        &["tty", "io", KEY, "eA=="],
        &["tty", "resize", KEY, "40", "90"],
        &["tty", "close", KEY],
        &["tty", "agent-read", OTHER, "5"],
        &["tty", "agent-input", OTHER, "1", "eA=="],
        &["tty", "agent-resize", OTHER, "1", "40", "90"],
        &["tty", "agent-close", OTHER, "1"],
    ] {
        reject(args, &mut session);
        short_reply(args, &mut session, 5);
    }
    assert_eq!(
        peer.read(&mut [0]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert_eq!(response(READ, &mut session), output(0, 0, b"agent", false));
}

#[test]
fn a_lost_input_reply_advances_once_and_replay_reports_the_latest_sequence() {
    let (mut session, mut peer) = agent_socket();
    let old = Instant::now() - Duration::from_secs(1);
    session.as_mut().unwrap().last = old;
    assert_eq!(response(READ, &mut session), output(0, 0, b"", false));
    assert!(session.as_ref().unwrap().last > old);
    peer.write_all(b"first").unwrap();
    assert_eq!(response(READ, &mut session), output(0, 0, b"first", false));
    peer.write_all(b"second").unwrap();
    short_reply(INPUT, &mut session, 5);
    reject(INPUT, &mut session);
    reject(&["tty", "agent-input", KEY, "1", "eQ=="], &mut session);
    reject(&["tty", "agent-close", KEY, "3"], &mut session);
    assert_eq!(response(READ, &mut session), output(1, 0, b"first", false));
    assert_eq!(
        response(&["tty", "agent-input", KEY, "2", "eQ=="], &mut session),
        json!({"sequence": 2})
    );
    let mut bytes = [0; 2];
    peer.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"xy");
    assert_eq!(
        peer.read(&mut [0]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert_eq!(response(READ, &mut session), output(2, 0, b"first", false));
    assert_eq!(
        response(&["tty", "agent-read", KEY, "5"], &mut session),
        output(2, 5, b"second", false)
    );
}

#[test]
fn only_the_exact_next_byte_offset_releases_a_chunk_even_after_complete_replies() {
    let (mut session, mut peer) = agent_socket();
    setsockopt(&peer, SndBuf, &(32 * 1024)).unwrap();
    let first = vec![0xa5; 16384];
    peer.write_all(&first).unwrap();
    peer.write_all(b"tail").unwrap();
    drop(peer);
    for limit in [0, 2, 5, 1024] {
        short_reply(READ, &mut session, limit);
        assert_eq!(session.as_ref().unwrap().pending, first);
    }
    assert_eq!(response(READ, &mut session), output(0, 0, &first, false));
    for bad in [
        "1",
        "16383",
        "16385",
        "016384",
        "+16384",
        "18446744073709551616",
    ] {
        reject(&["tty", "agent-read", KEY, bad], &mut session);
    }
    assert_eq!(response(READ, &mut session), output(0, 0, &first, false));
    let tail = ["tty", "agent-read", KEY, "16384"];
    short_reply(&tail, &mut session, 5);
    reject(READ, &mut session);
    for _ in 0..2 {
        assert_eq!(
            response(&tail, &mut session),
            output(0, 16384, b"tail", false)
        );
    }
    let eof = ["tty", "agent-read", KEY, "16388"];
    short_reply(&eof, &mut session, 2);
    assert!(session.as_ref().unwrap().pty.is_none());
    reject(INPUT, &mut session);
    reject(&tail, &mut session);
    assert_eq!(response(&eof, &mut session), output(0, 16388, b"", true));
    let closed_at = session.as_ref().unwrap().last;
    assert_eq!(response(&eof, &mut session), output(0, 16388, b"", true));
    assert_eq!(session.as_ref().unwrap().last, closed_at);
    session.as_mut().unwrap().last = Instant::now() - TTY_IDLE;
    assert!(request(&eof, &mut session).is_err());
    assert!(session.is_none());
}

#[test]
fn lost_open_resize_and_close_replies_are_recoverable_without_reapplying_them() {
    let mut session = None;
    let (opened, mut slave) = open_descriptors(OPEN, &mut session);
    assert_eq!(opened, json!({"sequence": 0}));
    let mut header = [0u8; 2];
    let err = reply_ok(&mut header.as_mut_slice(), OPEN, &mut session, &opened).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::WriteZero);
    reject_open(OPEN, &mut session);
    slave.write_all(b"abc").unwrap();
    assert_eq!(response(READ, &mut session), output(0, 0, b"abc", false));
    for (seq, rows, cols) in [
        ("1", "1", "80"),
        ("1", "201", "80"),
        ("1", "24", "9"),
        ("1", "24", "401"),
        ("1", "024", "80"),
        ("1", "24", "+80"),
        ("01", "40", "90"),
        ("2", "40", "90"),
    ] {
        reject(&["tty", "agent-resize", KEY, seq, rows, cols], &mut session);
        assert_eq!(size(&slave), (24, 80));
    }
    let resize = ["tty", "agent-resize", KEY, "1", "200", "400"];
    short_reply(&resize, &mut session, 5);
    assert_eq!(size(&slave), (200, 400));
    reject(&["tty", "agent-resize", KEY, "1", "24", "80"], &mut session);
    reject(INPUT, &mut session);
    assert_eq!(size(&slave), (200, 400));
    assert_eq!(response(READ, &mut session), output(1, 0, b"abc", false));
    assert_eq!(
        response(&["tty", "agent-resize", KEY, "2", "2", "10"], &mut session),
        json!({"sequence": 2})
    );
    assert_eq!(size(&slave), (2, 10));
    let close = ["tty", "agent-close", KEY, "3"];
    short_reply(&close, &mut session, 2);
    assert!(session.as_ref().unwrap().pty.is_none());
    reject(&close, &mut session);
    reject(&["tty", "agent-input", KEY, "4", "eQ=="], &mut session);
    assert_eq!(response(READ, &mut session), output(3, 0, b"abc", false));
    assert_eq!(
        response(&["tty", "agent-read", KEY, "3"], &mut session),
        output(3, 3, b"", true)
    );
    assert_eq!(
        response(&["tty", "agent-read", KEY, "3"], &mut session),
        output(3, 3, b"", true)
    );
}

#[test]
fn failed_resize_does_not_consume_the_next_sequence() {
    let (mut session, _peer) = agent_socket();
    reject(
        &["tty", "agent-resize", KEY, "1", "36", "119"],
        &mut session,
    );
    assert_eq!(response(INPUT, &mut session), json!({"sequence": 1}));
}

#[test]
fn backpressure_after_a_prefix_drops_the_agent_and_prevents_retry() {
    let (mut session, mut peer) = agent_socket();
    let mut fd = master(session.as_ref().unwrap());
    // Linux splits the write across socket buffers. Leave space for just
    // the first fragment of a maximum-size agent input.
    setsockopt(fd, SndBuf, &2048).unwrap();
    let prefill = [b'p'; 1536];
    fd.write_all(&prefill).unwrap();
    let input = B64.encode([b'x'; 4096]);
    let args = ["tty", "agent-input", KEY, "1", &input];
    let err = request(&args, &mut session).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::WouldBlock);
    assert!(session.is_none());
    assert!(request(&args, &mut session).is_err());
    let mut delivered = Vec::new();
    peer.read_to_end(&mut delivered).unwrap();
    let prefix = delivered.strip_prefix(&prefill[..]).unwrap();
    assert!((1..4096).contains(&prefix.len()));
    assert!(prefix.iter().all(|b| *b == b'x'));
}

#[test]
fn a_pty_hangup_drains_before_eio_and_a_lost_eof_cannot_block_the_next_open() {
    let mut session = None;
    let (_, mut slave) = open_descriptors(OPEN, &mut session);
    slave.write_all(b"a").unwrap();
    assert_eq!(response(READ, &mut session), output(0, 0, b"a", false));
    slave.write_all(b"b").unwrap();
    let mut fds = [PollFd::new(
        master(session.as_ref().unwrap()),
        PollFlags::IN,
    )];
    let timeout = Timespec::try_from(Duration::from_secs(2)).unwrap();
    assert_eq!(poll(&mut fds, Some(&timeout)).unwrap(), 1);
    assert!(fds[0].revents().contains(PollFlags::IN));
    drop(slave);
    assert_eq!(response(READ, &mut session), output(0, 0, b"a", false));
    assert_eq!(
        response(&["tty", "agent-read", KEY, "1"], &mut session),
        output(0, 1, b"b", false)
    );
    short_reply(&["tty", "agent-read", KEY, "2"], &mut session, 5);
    assert!(session.as_ref().unwrap().pty.is_none());
    let new = ["tty", "agent-open", OTHER, "24", "80"];
    let (opened, _slave) = open_descriptors(&new, &mut session);
    assert_eq!(opened, json!({"sequence": 0}));
    reject(&["tty", "agent-read", KEY, "2"], &mut session);
    reject(INPUT, &mut session);
    reject(&["tty", "agent-close", KEY, "1"], &mut session);
    assert_eq!(
        response(&["tty", "agent-read", OTHER, "0"], &mut session),
        output(0, 0, b"", false)
    );
}

#[test]
fn idle_expiry_discards_pending_agent_output_and_allows_an_operator() {
    let (mut session, mut peer) = agent_socket();
    peer.write_all(b"stale").unwrap();
    short_reply(READ, &mut session, 2);
    session.as_mut().unwrap().last = Instant::now() - TTY_IDLE;
    assert!(request(READ, &mut session).is_err());
    assert!(session.is_none());
    assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    let key = "ABCDEFABCDEFABCDEFABCDEFABCDEFAB";
    let (reply, slave) = open_descriptors(&["tty", "open", key, "0", "401"], &mut session);
    assert_eq!(reply, json!({"open": true}));
    assert_eq!(size(&slave), (2, 400));
    reject(READ, &mut session);
}

#[test]
fn non_string_json_arguments_cannot_reach_a_terminal() {
    let (mut session, mut peer) = agent_socket();
    let last = session.as_ref().unwrap().last;
    for args in [
        json!(["tty", "agent-input", KEY, 1, "eA=="]),
        json!(["tty", "agent-read", KEY, 0]),
        json!(["tty", "agent-close", KEY, null]),
        json!({"op": "agent-read", "key": KEY, "cursor": "0"}),
    ] {
        let (server, mut client) = UnixStream::pair().unwrap();
        let body = serde_json::to_vec(&args).unwrap();
        client
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        client.write_all(&body).unwrap();
        let budget = Duration::from_secs(1);
        assert!(exchange_with(server, &mut session, budget, budget).is_err());
        assert_eq!(session.as_ref().unwrap().last, last);
        assert_eq!(client.read(&mut [0]).unwrap(), 0);
    }
    assert_eq!(
        peer.read(&mut [0]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
}

#[test]
fn timed_out_input_reply_can_be_recovered_by_an_empty_framed_read() {
    let (mut session, mut peer) = agent_socket();
    let budget = Duration::from_secs(1);
    let (server, mut client) = UnixStream::pair().unwrap();
    write_frame(&mut client, &json!(INPUT)).unwrap();
    let err = exchange_with(server, &mut session, budget, Duration::ZERO).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TimedOut);
    assert_eq!(client.read(&mut [0]).unwrap(), 0);
    reject(INPUT, &mut session);
    let mut delivered = [0; 2];
    assert_eq!(peer.read(&mut delivered).unwrap(), 1);
    assert_eq!(delivered[0], b'x');

    let (server, mut client) = UnixStream::pair().unwrap();
    write_frame(&mut client, &json!(READ)).unwrap();
    exchange_with(server, &mut session, budget, budget).unwrap();
    let body = read_frame(&mut client, Instant::now() + budget).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        output(1, 0, b"", false)
    );
    peer.write_all(b"later").unwrap();
    assert_eq!(response(READ, &mut session), output(1, 0, b"later", false));
    let next = ["tty", "agent-read", KEY, "5"];
    assert_eq!(response(&next, &mut session), output(1, 5, b"", false));
    reject(READ, &mut session);
    peer.write_all(b"z").unwrap();
    assert_eq!(response(&next, &mut session), output(1, 5, b"z", false));
    drop(peer);
    assert_eq!(
        response(&["tty", "agent-read", KEY, "6"], &mut session),
        output(1, 6, b"", true)
    );
    assert_eq!(
        response(&["tty", "agent-read", KEY, "6"], &mut session),
        output(1, 6, b"", true)
    );
}
