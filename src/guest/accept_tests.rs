use super::*;
use std::{
    os::unix::net::{UnixListener, UnixStream},
    sync::mpsc,
};

fn nonblocking(fd: &impl AsFd) -> bool {
    let flags = fcntl(fd, FcntlArg::F_GETFL).unwrap();
    OFlag::from_bits_retain(flags).contains(OFlag::O_NONBLOCK)
}

fn queued_listener() -> (UnixListener, UnixStream) {
    // Linux autobinds an empty path to a unique abstract socket.
    let listener = UnixListener::bind("").unwrap();
    configure_listener(&listener).unwrap();
    assert!(nonblocking(&listener));
    let client = UnixStream::connect_addr(&listener.local_addr().unwrap()).unwrap();
    (listener, client)
}

#[test]
fn stale_readiness_returns_to_poll_without_renewing_the_idle_deadline() {
    let (listener, _client) = queued_listener();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    let worker = thread::spawn(move || {
        let (mut tty, _slave) =
            Session::allocate("00000000000000000000000000000001", "24", "80").unwrap();
        let deadline = Instant::now() + Duration::from_millis(40);
        let last = deadline - TTY_IDLE;
        tty.last = last;
        let mut session = Some(tty);
        let mut drained = false;
        while let Some(tty) = &session {
            assert_eq!(tty.last, last);
            let peer = accept_once(&listener, &mut session, |listener| {
                // Consume the only connection after poll has reported readiness.
                assert!(!drained);
                drop(listener.accept()?);
                drained = true;
                let attempt = listener.accept();
                assert_eq!(attempt.as_ref().unwrap_err().kind(), ErrorKind::WouldBlock);
                attempt
            })
            .unwrap();
            assert!(peer.is_none());
        }
        assert!(drained);
        assert!(Instant::now() >= deadline);
        let _ = tx.send(());
    });
    if let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(Duration::from_secs(2)) {
        // Wake a stuck poll or accept before failing the test.
        let _ = UnixStream::connect_addr(&addr);
        panic!("stale readiness stalled idle reaping");
    }
    worker.join().unwrap();
}

#[test]
fn transient_accept_errors_retry_and_other_errors_propagate() {
    let (listener, _client) = queued_listener();
    let mut session = None;
    // Leave the connection queued so each injected error follows real readiness.
    let mut fail =
        |kind: ErrorKind| accept_once::<_, ()>(&listener, &mut session, |_| Err(kind.into()));
    assert!(fail(ErrorKind::Interrupted).unwrap().is_none());
    assert!(fail(ErrorKind::ConnectionAborted).unwrap().is_none());
    let err = fail(ErrorKind::PermissionDenied).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);

    let (peer, _) = accept_once(&listener, &mut session, UnixListener::accept)
        .unwrap()
        .unwrap();
    assert!(!nonblocking(&peer));
}
