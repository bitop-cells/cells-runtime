//! Real, disposable Linux descriptors only. Never start a child or open a vsock.
use super::*;
use nix::sys::socket::{setsockopt, sockopt::SndBuf};
use rustix::termios::tcgetwinsize;
use std::{
    os::{fd::OwnedFd, unix::net::UnixStream},
    sync::mpsc,
};

const KEY: &str = "00000000000000000000000000000001";
const POLL_OUTPUT: &[&str] = &["tty", "io", KEY, ""];

fn terminal() -> (Option<Session>, File) {
    let (s, slave) = Session::allocate(KEY, "24", "80").unwrap();
    (Some(s), slave)
}

fn master(s: &Session) -> &File {
    &s.pty.as_ref().unwrap().master
}

fn size(slave: &File) -> (u16, u16) {
    let size = tcgetwinsize(slave).unwrap();
    (size.ws_row, size.ws_col)
}

#[test]
fn resize_updates_the_slave_and_renews_activity_only_on_success() {
    let (mut session, slave) = terminal();
    assert_eq!(size(&slave), (24, 80));
    let last = Instant::now() - Duration::from_secs(1);
    session.as_mut().unwrap().last = last;
    for args in [
        ["tty", "resize", "wrong", "36", "119"],
        ["tty", "resize", KEY, "bad", "119"],
        ["tty", "resize", KEY, "36", "8388609"],
    ] {
        assert!(request(&args, &mut session).is_err());
        assert_eq!(session.as_ref().unwrap().last, last);
        assert_eq!(size(&slave), (24, 80));
    }
    for (rows, cols, expected) in [
        ("36", "119", (36, 119)),
        ("0", "1", (2, 10)),
        ("201", "401", (200, 400)),
    ] {
        let reply = request(&["tty", "resize", KEY, rows, cols], &mut session).unwrap();
        assert_eq!(reply, json!({"resized":true}));
        assert_eq!(size(&slave), expected);
        assert!(session.as_ref().unwrap().last > last);
    }
    assert!(request(&["tty", "close", "wrong"], &mut session).is_err());
    assert_eq!(
        request(&["tty", "close", KEY], &mut session).unwrap(),
        json!({"done":true})
    );
    assert!(session.is_none());
    assert!(request(&["tty", "resize", KEY, "24", "80"], &mut session).is_err());
}

// Keep the writer open and quiet for the timeout case. If the deadline is
// lost, the test fails promptly and dropping the writer also wakes poll.
fn wait_once(mut session: Option<Session>, readable: bool) -> (bool, Option<Session>) {
    let (reader, mut writer) = UnixStream::pair().unwrap();
    writer.set_nonblocking(true).unwrap();
    if readable {
        writer.write_all(b"x").unwrap();
    }
    let (tx, rx) = mpsc::channel();
    let worker = thread::spawn(move || {
        let result = wait_for_request(&reader, &mut session);
        let _ = tx.send((result, session));
    });
    let (ready, session) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("poll stalled");
    worker.join().unwrap();
    (ready.unwrap(), session)
}

#[test]
fn quiet_listener_reaps_at_the_monotonic_deadline_without_a_request() {
    let (mut session, _slave) = terminal();
    let deadline = Instant::now() + Duration::from_millis(40);
    session.as_mut().unwrap().last = deadline - Duration::from_secs(120);
    let (ready, session) = wait_once(session, false);
    assert!(!ready);
    assert!(Instant::now() >= deadline);
    assert!(session.is_none());
}

#[test]
fn listener_readiness_neither_renews_nor_resurrects_a_session() {
    let (session, _slave) = terminal();
    let last = session.as_ref().unwrap().last;
    let (ready, mut session) = wait_once(session, true);
    assert!(ready);
    assert_eq!(session.as_ref().unwrap().last, last);
    session.as_mut().unwrap().last = Instant::now() - TTY_IDLE;
    let (ready, session) = wait_once(session, true);
    assert!(ready);
    assert!(session.is_none());
    assert!(wait_once(None, true).0);
}

#[test]
fn request_cannot_resize_a_session_that_expired_after_accept() {
    let (mut session, _slave) = terminal();
    session.as_mut().unwrap().last = Instant::now() - TTY_IDLE;
    assert!(request(&["tty", "resize", KEY, "36", "119"], &mut session).is_err());
    assert!(session.is_none());
}

fn socket_session() -> (Option<Session>, UnixStream) {
    let (sender, receiver) = UnixStream::pair().unwrap();
    sender.set_nonblocking(true).unwrap();
    receiver.set_nonblocking(true).unwrap();
    let session = Session::new(KEY, File::from(OwnedFd::from(sender)));
    (Some(session), receiver)
}

#[test]
fn failed_ioctl_does_not_renew_activity() {
    let (mut session, _receiver) = socket_session();
    let last = Instant::now() - Duration::from_secs(1);
    session.as_mut().unwrap().last = last;
    assert!(request(&["tty", "resize", KEY, "36", "119"], &mut session).is_err());
    assert_eq!(session.as_ref().unwrap().last, last);
}

fn response(args: &[&str], session: &mut Option<Session>) -> Value {
    let mut frame = Vec::new();
    reply(&mut frame, args, session).unwrap();
    let (length, body) = frame.split_at(4);
    assert_eq!(length, (body.len() as u32).to_be_bytes());
    serde_json::from_slice(body).unwrap()
}

fn short_reply(args: &[&str], session: &mut Option<Session>, limit: usize) {
    let mut buf = vec![0; limit];
    let mut peer = buf.as_mut_slice();
    let err = reply(&mut peer, args, session).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::WriteZero);
    assert!(peer.is_empty());
}

fn expect_output(session: &mut Option<Session>, data: &[u8], done: bool) {
    assert_eq!(
        response(POLL_OUTPUT, session),
        json!({"data": B64.encode(data), "done": done})
    );
    assert_eq!(session.is_none(), done);
}

#[test]
fn successful_io_keeps_the_existing_frame_and_refreshes_activity() {
    let (mut session, mut other) = socket_session();
    let last = Instant::now() - Duration::from_secs(1);
    session.as_mut().unwrap().last = last;
    other.write_all(b"output").unwrap();
    let input = B64.encode(b"input");
    assert_eq!(
        response(&["tty", "io", KEY, &input], &mut session),
        json!({"data": B64.encode(b"output"), "done": false})
    );
    let mut bytes = [0; 5];
    other.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"input");
    assert!(session.as_ref().unwrap().last > last);
}

#[test]
fn a_partial_nonblocking_input_write_closes_the_session() {
    // Use a tiny socket buffer as a deterministic stand-in for PTY backpressure.
    let (mut session, mut receiver) = socket_session();
    setsockopt(master(session.as_ref().unwrap()), SndBuf, &4096).unwrap();
    let input = B64.encode(vec![b'x'; BLOCK]);
    let err = request(&["tty", "io", KEY, &input], &mut session).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::WouldBlock);
    assert!(session.is_none());
    let mut prefix = Vec::new();
    receiver.read_to_end(&mut prefix).unwrap();
    assert!((1..BLOCK).contains(&prefix.len()));
}

#[test]
fn failed_reply_closes_only_after_accepting_input() {
    let (mut session, _slave) = terminal();
    for args in [["tty", "io", "wrong", "eA=="], ["tty", "io", KEY, "!"]] {
        short_reply(&args, &mut session, 5);
        assert!(session.is_some());
    }
    // The length and only one byte of the successful response fit.
    short_reply(&["tty", "io", KEY, "eA=="], &mut session, 5);
    assert!(session.is_none());
}

#[test]
fn short_headers_and_bodies_replay_one_chunk_at_a_time_until_eof() {
    let (mut session, mut other) = socket_session();
    setsockopt(&other, SndBuf, &(32 * 1024)).unwrap();
    let first = vec![0xa5; 16 * 1024];
    other.write_all(&first).unwrap();
    other.write_all(b"tail").unwrap();
    drop(other);

    // Both chunks are readable. Repeated failures must never drain the tail.
    for limit in [2, 5, 0, 1, 1024] {
        short_reply(POLL_OUTPUT, &mut session, limit);
        let pending = &session.as_ref().unwrap().pending;
        assert_eq!(pending, &first);
        assert_eq!(pending.capacity(), 16 * 1024);
    }
    let last = session.as_ref().unwrap().last;
    for args in [
        &["tty", "io", "00000000000000000000000000000002", ""][..],
        &["tty", "io", "wrong", "eA=="],
        &["tty", "io", KEY, "!"],
        &["tty", "io", KEY],
        &["tty", "close", "wrong"],
    ] {
        assert_eq!(
            response(args, &mut session),
            json!({"error":"guest rejected request"})
        );
        short_reply(args, &mut session, 5);
        assert_eq!(session.as_ref().unwrap().last, last);
    }
    expect_output(&mut session, &first, false);
    assert!(session.as_ref().unwrap().pending.is_empty());
    short_reply(POLL_OUTPUT, &mut session, 5);
    short_reply(POLL_OUTPUT, &mut session, 2);
    expect_output(&mut session, b"tail", false);
    expect_output(&mut session, b"", true);
}

#[test]
fn pending_output_still_accepts_input_and_closes_on_a_lost_ack() {
    let (mut session, mut other) = socket_session();
    let input = ["tty", "io", KEY, "eA=="];
    other.write_all(b"first").unwrap();
    short_reply(POLL_OUTPUT, &mut session, 2);
    assert_eq!(
        response(&input, &mut session),
        json!({"data": B64.encode(b"first"), "done": false})
    );
    other.write_all(b"second").unwrap();
    short_reply(POLL_OUTPUT, &mut session, 5);
    assert_eq!(session.as_ref().unwrap().pending.as_slice(), b"second");
    short_reply(&input, &mut session, 2);
    assert!(session.is_none());
    let mut bytes = [0; 2];
    other.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"xx");
    assert_eq!(other.read(&mut bytes).unwrap(), 0);
}

#[test]
fn lost_open_reply_closes_the_new_pty_but_a_rejected_open_does_not() {
    let args = ["tty", "open", KEY, "24", "80"];
    let opened = json!({"open":true});
    for limit in [2, 5] {
        let (mut session, _slave) = terminal();
        let rejected = ["tty", "open", "invalid", "24", "80"];
        short_reply(&rejected, &mut session, limit);
        assert!(session.is_some());

        // Exercise delivery after allocation without ever starting a child.
        let mut buf = vec![0; limit];
        let err = reply_ok(&mut buf.as_mut_slice(), &args, &mut session, &opened).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WriteZero);
        assert!(session.is_none());
    }
}

#[test]
fn a_closed_pty_delivers_pending_then_queued_output_before_linux_eio() {
    let (mut session, mut slave) = terminal();
    fcntl(&slave, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).unwrap();
    // Stage distinct reads without assuming a particular PTY queue size.
    let mut queue = |s: &Session, byte| {
        slave.write_all(&[byte]).unwrap();
        let mut fds = [PollFd::new(master(s), PollFlags::IN)];
        let timeout = Timespec::try_from(Duration::from_secs(2)).unwrap();
        assert_eq!(poll(&mut fds, Some(&timeout)).unwrap(), 1);
        assert!(fds[0].revents().contains(PollFlags::IN));
    };
    queue(session.as_ref().unwrap(), b'a');
    short_reply(POLL_OUTPUT, &mut session, 2);
    assert_eq!(
        response(&["tty", "resize", KEY, "36", "119"], &mut session),
        json!({"resized":true})
    );
    queue(session.as_ref().unwrap(), b'b');
    drop(slave);
    for byte in *b"ab" {
        short_reply(POLL_OUTPUT, &mut session, 5);
        expect_output(&mut session, &[byte], false);
    }
    let err = master(session.as_ref().unwrap())
        .read(&mut [0])
        .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(nix::libc::EIO));
    expect_output(&mut session, b"", true);
}

#[test]
fn terminal_descriptors_are_not_inherited_by_unrelated_executables() {
    let (session, slave) = terminal();
    let tty = session.unwrap();
    for fd in [master(&tty), &slave] {
        let flags = fcntl(fd, FcntlArg::F_GETFD).unwrap();
        assert_ne!(flags & nix::libc::FD_CLOEXEC, 0);
    }
}

#[path = "terminal_tests.rs"]
mod agent;
