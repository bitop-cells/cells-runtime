//! Linux PTY job control in the guest. The shell starts a new session with
//! setsid. Its foreground and background job groups share the session ID.
//! A separate setsid creates an independent session outside this boundary.
use rustix::process::{
    Pid, PidfdFlags, Signal, WaitId, WaitIdOptions, getsid, pidfd_open, pidfd_send_signal, waitid,
};
use std::{fs, process::Child};

/// Wait without reaping so the kernel cannot reuse the leader ID during cleanup.
pub(super) fn exited(child: &Child) -> bool {
    let opts = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
    matches!(
        waitid(WaitId::Pid(Pid::from_child(child)), opts),
        Ok(Some(_))
    )
}

/// Called only with the session's own unreaped direct child. Do not use
/// killpg here. Interactive jobs can have separate process groups.
pub(super) fn finish(child: &mut Child) {
    let leader = Pid::from_child(child);
    let _ = child.kill();
    // A rejected or not-yet-executed setsid has no session of its own.
    // Never enumerate on behalf of the guest helper's parent session.
    if getsid(Some(leader)) == Ok(leader) {
        // A second pass catches children created as their parents were stopped.
        for _ in 0..2 {
            let Ok(entries) = fs::read_dir("/proc") else {
                break;
            };
            let mut found = false;
            for entry in entries.flatten() {
                let Some(pid) = entry
                    .file_name()
                    .to_str()
                    .and_then(|v| v.parse::<i32>().ok())
                    .filter(|id| *id > 1)
                    .and_then(Pid::from_raw)
                else {
                    continue;
                };
                if pid == leader || getsid(Some(pid)) != Ok(leader) {
                    continue;
                }
                // A task can disappear between /proc enumeration and open.
                // Check membership again with its stable handle in hand.
                if let Ok(fd) = pidfd_open(pid, PidfdFlags::empty())
                    && getsid(Some(pid)) == Ok(leader)
                    && pidfd_send_signal(fd, Signal::KILL).is_ok()
                {
                    found = true;
                }
            }
            if !found {
                break;
            }
        }
    }
    let _ = child.wait();
}

/// Refuse to start a shell where background tasks cannot be identified
/// and addressed without sending signals to reusable numeric process IDs.
pub(super) fn supported() -> std::io::Result<()> {
    let me = rustix::process::getpid();
    let _my_handle = pidfd_open(me, PidfdFlags::empty())?;
    fs::read_dir("/proc")?;
    Ok(())
}
