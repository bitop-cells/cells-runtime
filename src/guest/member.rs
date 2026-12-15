//! A browser login has its own channel and cannot prolong a shell by polling.
//! The supervisor sends deadlines expressed in this boot's milliseconds.
use super::*;
use std::os::unix::fs::FileTypeExt;

fn checked_limit(s: &str, current: u64, cap: u64) -> Result<Duration> {
    let n = s.parse::<u64>().map_err(|_| invalid())?;
    if n.to_string() != s {
        return Err(invalid());
    }
    n.checked_sub(current)
        .filter(|ms| (1..=cap).contains(ms))
        .map(Duration::from_millis)
        .ok_or_else(|| timed_out("member window ended"))
}

// The init script also uses "isolated" for the legacy private TAP.
fn only_loopback(
    mut interfaces: impl Iterator<Item = io::Result<std::ffi::OsString>>,
) -> io::Result<bool> {
    Ok(
        interfaces.next().transpose()?.as_deref() == Some(std::ffi::OsStr::new("lo"))
            && interfaces.next().is_none(),
    )
}

pub(super) fn request(args: &[&str], session: &mut Option<Session>) -> Result<Value> {
    if std::env::args_os().nth(1).as_deref() != Some(std::ffi::OsStr::new("isolated"))
        || !fs::symlink_metadata("/dev/vdb")?
            .file_type()
            .is_block_device()
        || !only_loopback(
            fs::read_dir("/sys/class/net")?.map(|e| e.map(|entry| entry.file_name())),
        )?
    {
        return Err(invalid());
    }
    execute(args, session, Session::start)
}

pub(super) fn bounds(args: &[&str]) -> Result<(Instant, Instant)> {
    let [sent_until, hard_end, ..] = args else {
        return Err(invalid());
    };
    let tick = Instant::now();
    let now = boot_clock::uptime_ms()?;
    let end = tick + checked_limit(hard_end, now, 120_000)?;
    Ok((end.min(tick + checked_limit(sent_until, now, 4000)?), end))
}

fn execute(
    args: &[&str],
    session: &mut Option<Session>,
    start: impl FnOnce(&str, &str, &str) -> Result<Session>,
) -> Result<Value> {
    let [_, _, op, rest @ ..] = args else {
        return Err(invalid());
    };
    let (mut until, end) = bounds(args)?;
    reap_idle(session);
    if Instant::now() >= until {
        return Err(timed_out("member request expired"));
    }
    let value = match (*op, rest) {
        ("entries", [path]) => browse::list(path)?,
        ("file", [path]) => browse::read(path)?,
        ("drop", [key]) => {
            if let Some(active) = session {
                if active.key != *key || active.member_end.is_none() {
                    return Err(invalid());
                }
                *session = None;
            }
            json!({"closed":true})
        }
        ("agent-open", [key, rows, cols]) => {
            // Only a new open can establish the hard deadline. Reconnects
            // use agent-read. A lost reply never causes another shell.
            let v = terminal::request(&["tty", op, key, rows, cols], session, start)?;
            let s = session.as_mut().ok_or_else(invalid)?;
            s.member_end = Some(end);
            let pty = s.pty.as_mut().ok_or_else(invalid)?;
            if let Some(child) = pty.child.take() {
                match lifetime::Watch::start(child, end) {
                    Ok(watch) => pty.watch = Some(watch),
                    Err(e) => {
                        *session = None;
                        return Err(e);
                    }
                }
            }
            v
        }
        ("agent-read" | "agent-input" | "agent-resize", [key, tail @ ..]) => {
            let s = session
                .as_mut()
                .filter(|s| s.key == *key && s.member_end.is_some())
                .ok_or_else(invalid)?;
            s.member_end = s.member_end.map(|d| d.min(end));
            until = until.min(s.deadline());
            if let Some(watch) = s.pty.as_mut().and_then(|p| p.watch.as_mut()) {
                watch.shorten(end);
            }
            if Instant::now() >= until {
                reap_idle(session);
                return Err(timed_out("member session ended"));
            }
            let mut command = vec!["tty", *op, *key];
            command.extend_from_slice(tail);
            terminal::request(&command, session, start)?
        }
        _ => return Err(invalid()),
    };
    reap_idle(session);
    if Instant::now() >= until {
        return Err(timed_out("member reply expired"));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    const KEY: &str = "112233445566778899aabbccddeeff00";

    fn command(args: &[&str], session: &mut Option<Session>) -> Result<Value> {
        let now = boot_clock::uptime_ms()?;
        let until = (now + 2000).to_string();
        let end = (now + 20_000).to_string();
        let mut wire = vec![until.as_str(), end.as_str()];
        wire.extend_from_slice(args);
        execute(&wire, session, |_, _, _| panic!("unexpected member open"))
    }

    #[test]
    fn neither_legacy_frames_nor_member_frames_can_borrow_a_channel() {
        let (s, _slave) = Session::allocate(KEY, "24", "80").unwrap();
        let mut session = Some(s);
        for args in [
            &["drop", KEY][..],
            &["agent-read", KEY, "0"],
            &["agent-input", KEY, "1", "eA=="],
            &["agent-resize", KEY, "1", "30", "80"],
            &["close", KEY],
            &["io", KEY, ""],
        ] {
            assert!(command(args, &mut session).is_err());
            assert!(session.as_ref().unwrap().pty.is_some());
        }
        let s = session.as_mut().unwrap();
        s.agent = Some(terminal::Agent::default());
        s.member_end = Some(Instant::now() + Duration::from_secs(1));
        assert!(super::super::request(&["tty", "agent-read", KEY, "0"], &mut session).is_err());
        assert!(command(&["drop", "ffffffffffffffffffffffffffffffff"], &mut session).is_err());
        assert_eq!(
            command(&["drop", KEY], &mut session).unwrap(),
            json!({"closed":true})
        );
        assert!(session.is_none());
    }

    #[test]
    fn input_and_polls_cannot_renew_a_member_session() {
        let now = boot_clock::uptime_ms().unwrap();
        let until = (now + 2000).to_string();
        let mut session = None;
        let mut slave = None;
        let open = ["agent-open", KEY, "24", "80"];
        let mut wire = vec![until.as_str(), until.as_str()];
        wire.extend_from_slice(&open);
        execute(&wire, &mut session, |key, rows, cols| {
            let (s, f) = Session::allocate(key, rows, cols)?;
            slave = Some(f);
            Ok(s)
        })
        .unwrap();
        let end = session.as_ref().unwrap().deadline();
        assert!(command(&open, &mut session).is_err());
        let send = ["agent-input", KEY, "1", "eA=="];
        assert!(command(&send, &mut session).is_ok());
        assert!(command(&send, &mut session).is_err());
        assert!(command(&["agent-read", KEY, "0"], &mut session).is_ok());
        assert_eq!(end, session.as_ref().unwrap().deadline());
        session.as_mut().unwrap().member_end = Some(Instant::now());
        assert!(command(&["agent-read", KEY, "0"], &mut session).is_err());
        assert!(session.is_none());
        drop(slave);
    }

    #[test]
    fn reject_private_taps_and_ambiguous_interface_information() {
        let check = |names: &[&str]| only_loopback(names.iter().map(|s| Ok((*s).into()))).unwrap();
        assert!(check(&["lo"]));
        for names in [&[][..], &["eth0"], &["lo", "eth0"], &["ens0", "lo"]] {
            assert!(!check(names));
        }
    }

    #[test]
    fn quiet_read_cannot_outlast_the_original_session_deadline() {
        let (mut s, _slave) = Session::allocate(KEY, "24", "80").unwrap();
        s.agent = Some(terminal::Agent::default());
        s.member_end = Some(Instant::now() + Duration::from_millis(30));
        let mut session = Some(s);
        assert!(command(&["agent-read", KEY, "0"], &mut session).is_err());
        assert!(session.is_none());
    }

    #[test]
    fn both_clock_limits_are_required_before_allocation() {
        let now = boot_clock::uptime_ms().unwrap();
        let valid = (now + 1000).to_string();
        let expired = now.to_string();
        let long = (now + 200_000).to_string();
        for (frame, end) in [
            (&expired, &valid),
            (&valid, &expired),
            (&long, &valid),
            (&valid, &long),
        ] {
            assert!(
                execute(
                    &[frame, end, "agent-open", KEY, "24", "80"],
                    &mut None,
                    |_, _, _| panic!("late open")
                )
                .is_err()
            );
        }
        assert!(checked_limit("001", 0, 120_000).is_err());
        assert_eq!(
            checked_limit("120001", 1, 120_000).unwrap(),
            Duration::from_secs(120)
        );
    }
}
