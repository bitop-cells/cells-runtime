//! A member shell has a hard deadline even while the guest listener is busy
//! with disk I/O. The watcher is the sole owner of the unreaped child.
use super::*;
use nix::sys::{
    signal::{SigSet, SigmaskHow, Signal},
    signalfd::{SfdFlags, SignalFd},
};
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use std::{
    net::Shutdown,
    os::unix::net::UnixStream,
    sync::{Arc, Mutex},
};

struct Leader(Child);
impl Drop for Leader {
    fn drop(&mut self) {
        job_control::finish(&mut self.0);
    }
}

struct Mask(SigSet);
impl Drop for Mask {
    fn drop(&mut self) {
        let _ = self.0.thread_set_mask();
    }
}

pub(super) struct Watch {
    wake: UnixStream,
    deadline: Arc<Mutex<Instant>>,
    worker: Option<thread::JoinHandle<()>>,
    // Unblock init's pending TERM only after the child and its jobs are gone.
    _mask: Mask,
}

impl Watch {
    pub(super) fn start(child: Child, end: Instant) -> Result<Self> {
        // Every error path, including a failed thread spawn, drops the leader.
        let leader = Leader(child);
        let pid = pidfd_open(Pid::from_child(&leader.0), PidfdFlags::empty())?;
        let (wake, mut events) = UnixStream::pair()?;
        wake.set_nonblocking(true)?;
        events.set_nonblocking(true)?;
        let deadline = Arc::new(Mutex::new(end));
        let target = deadline.clone();

        // This is the single-threaded isolated Ubuntu helper, *after* shell
        // spawn. The shell retains its original mask. Both helper threads
        // defer init's normal shutdown signal during job cleanup.
        let mut term = SigSet::empty();
        term.add(Signal::SIGTERM);
        let signal = SignalFd::with_flags(&term, SfdFlags::SFD_CLOEXEC | SfdFlags::SFD_NONBLOCK)?;
        let mask = Mask(term.thread_swap_mask(SigmaskHow::SIG_BLOCK)?);
        let prior = mask.0;
        let worker = thread::Builder::new()
            .name("member-pty".into())
            .spawn(move || {
                let _restore = Mask(prior);
                let _leader = leader;
                while let Ok(end) = target.lock().map(|t| *t) {
                    let Some(left) = end.checked_duration_since(Instant::now()) else {
                        break;
                    };
                    let Ok(timeout) = Timespec::try_from(left) else {
                        break;
                    };
                    let mut fds = [
                        PollFd::new(&pid, PollFlags::IN),
                        PollFd::new(&signal, PollFlags::IN),
                        PollFd::new(&events, PollFlags::IN),
                    ];
                    // A pending TERM is left pending for the default disposition.
                    // HUP, child exit, errors and deadline all trigger cleanup.
                    match poll(&mut fds, Some(&timeout)) {
                        Err(rustix::io::Errno::INTR) => continue,
                        Ok(1) if fds[2].revents() == PollFlags::IN => {}
                        _ => break,
                    }
                    if !matches!(events.read(&mut [0; 256]), Ok(1..)) {
                        break;
                    }
                }
            })?;
        Ok(Self {
            wake,
            deadline,
            worker: Some(worker),
            _mask: mask,
        })
    }

    pub(super) fn shorten(&mut self, end: Instant) {
        let Ok(mut deadline) = self.deadline.lock() else {
            return;
        };
        if end < *deadline {
            *deadline = end;
            // An already full buffer has a wake pending. The mutex holds
            // the latest deadline, so old notifications never extend it.
            if let Err(e) = self.wake.write_all(&[1])
                && e.kind() != ErrorKind::WouldBlock
            {
                let _ = self.wake.shutdown(Shutdown::Both);
            }
        }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        let _ = self.wake.shutdown(Shutdown::Both);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::process::getpid;

    #[test]
    fn independent_cleanup_when_listener_is_stalled() {
        for shorten in [false, true] {
            let child = Command::new("/bin/sleep").arg("10").spawn().unwrap();
            let pid = Pid::from_child(&child);
            assert_ne!(pid, getpid());
            let fd = pidfd_open(pid, PidfdFlags::empty()).unwrap();
            let now = Instant::now();
            let end = now + Duration::from_millis(80);
            let mut guard = Watch::start(
                child,
                if shorten {
                    now + Duration::from_secs(5)
                } else {
                    end
                },
            )
            .unwrap();
            guard.shorten(end);
            guard.shorten(now + Duration::from_secs(5));
            // The listening thread is blocked and never reaps the session.
            let mut fds = [PollFd::new(&fd, PollFlags::IN)];
            assert_eq!(
                poll(
                    &mut fds,
                    Some(&Timespec::try_from(Duration::from_secs(2)).unwrap())
                )
                .unwrap(),
                1
            );
            assert!(Instant::now() >= end);
            drop(guard);
        }
    }

    #[test]
    fn close_waits_for_cleanup_and_restores_the_callers_signal_mask() {
        let before = SigSet::thread_get_mask().unwrap();
        let child = Command::new("/bin/sleep").arg("10").spawn().unwrap();
        let fd = pidfd_open(Pid::from_child(&child), PidfdFlags::empty()).unwrap();
        let now = Instant::now();
        drop(Watch::start(child, now + Duration::from_secs(8)).unwrap());
        assert!(now.elapsed() < Duration::from_secs(2));
        assert_eq!(
            before.contains(Signal::SIGTERM),
            SigSet::thread_get_mask().unwrap().contains(Signal::SIGTERM)
        );
        let mut fds = [PollFd::new(&fd, PollFlags::IN)];
        assert_eq!(
            poll(&mut fds, Some(&Timespec::try_from(Duration::ZERO).unwrap())).unwrap(),
            1
        );
    }
}
