//! One PTY, with separate operator and sequenced agent protocols.
use super::*;

const MAX_SEQUENCE: u64 = (1 << 53) - 1;
const MAX_INPUT: usize = 4096;
const CHUNK: usize = 16 * 1024;

#[derive(Default)]
pub(super) struct Agent {
    sequence: u64,
    // Byte offset of the first byte in Session::pending, or the next poll.
    cursor: u64,
}

fn decimal(text: &str) -> Result<u64> {
    if (text.len() > 1 && text.starts_with('0')) || !text.bytes().all(|c| c.is_ascii_digit()) {
        return Err(invalid());
    }
    text.parse().map_err(|_| invalid())
}

fn agent_size(rows: &str, cols: &str) -> Result<Winsize> {
    if !(2..=200).contains(&decimal(rows)?) || !(10..=400).contains(&decimal(cols)?) {
        return Err(invalid());
    }
    terminal_size(rows, cols)
}

fn agent_input(text: &str) -> Result<Vec<u8>> {
    if text.is_empty() || text.len() > MAX_INPUT.div_ceil(3) * 4 {
        return Err(invalid());
    }
    let bytes = decode(text)?;
    if !(1..=MAX_INPUT).contains(&bytes.len()) || B64.encode(&bytes) != text {
        return Err(invalid());
    }
    Ok(bytes)
}

impl Agent {
    fn next(&self, text: &str) -> Result<u64> {
        let n = decimal(text)?;
        if n > MAX_SEQUENCE || n != self.sequence + 1 {
            return Err(invalid());
        }
        Ok(n)
    }

    fn acknowledge(&mut self, text: &str, pending: &mut Vec<u8>) -> Result<()> {
        let cursor = decimal(text)?;
        if cursor != self.cursor {
            if self.cursor.checked_add(pending.len() as u64) != Some(cursor) {
                return Err(invalid());
            }
            self.cursor = cursor;
            pending.clear();
        }
        Ok(())
    }
}

// Tests inject descriptor allocation here so even successful opens need no shell.
pub(super) fn request(
    args: &[&str],
    session: &mut Option<Session>,
    start: impl FnOnce(&str, &str, &str) -> Result<Session>,
) -> Result<Value> {
    if let ["tty", op @ ("open" | "agent-open"), key, rows, cols] = args {
        if session.as_ref().is_some_and(|s| s.pty.is_some()) {
            return Err(invalid());
        }
        let agent = *op == "agent-open";
        if agent {
            if key.len() != 32 || !key.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
                return Err(invalid());
            }
            agent_size(rows, cols)?;
        }
        let mut opened = start(key, rows, cols)?;
        opened.agent = agent.then(Agent::default);
        *session = Some(opened);
        return Ok(if agent {
            json!({"sequence": 0})
        } else {
            json!({"open": true})
        });
    }

    let ["tty", _, key, ..] = args else {
        return Err(invalid());
    };
    let s = session
        .as_mut()
        .filter(|s| s.key == *key)
        .ok_or_else(invalid)?;
    match (&mut s.agent, args) {
        (None, ["tty", "io", _, chunk]) => {
            write_input(session, &decode(chunk)?)?;
            read_output(session)
        }
        (None, ["tty", "resize", _, rows, cols]) => {
            let pty = s.pty.as_ref().ok_or_else(invalid)?;
            tcsetwinsize(&pty.master, terminal_size(rows, cols)?)?;
            s.last = Instant::now();
            Ok(json!({"resized": true}))
        }
        (None, ["tty", "close", _]) => {
            *session = None;
            Ok(json!({"done": true}))
        }
        (Some(agent), ["tty", "agent-read", _, cursor]) => {
            agent.acknowledge(cursor, &mut s.pending)?;
            read_output(session)
        }
        (Some(agent), ["tty", "agent-input", _, sequence, chunk]) if s.pty.is_some() => {
            let n = agent.next(sequence)?;
            let bytes = agent_input(chunk)?;
            // Commit before replying. A failed write discards the entire session.
            agent.sequence = n;
            write_input(session, &bytes)?;
            Ok(json!({"sequence": n}))
        }
        (Some(agent), ["tty", "agent-resize", _, sequence, rows, cols]) => {
            let pty = s.pty.as_ref().ok_or_else(invalid)?;
            let n = agent.next(sequence)?;
            tcsetwinsize(&pty.master, agent_size(rows, cols)?)?;
            agent.sequence = n;
            s.last = Instant::now();
            Ok(json!({"sequence": n}))
        }
        (Some(agent), ["tty", "agent-close", _, sequence]) if s.pty.is_some() => {
            let n = agent.next(sequence)?;
            s.pty = None;
            agent.sequence = n;
            s.last = Instant::now();
            Ok(json!({"sequence": n}))
        }
        _ => Err(invalid()),
    }
}

impl Pty {
    fn finish_exited(&mut self) {
        // The leader can exit before its background jobs close the slave.
        // Retain the master to drain queued output after cleaning up the jobs.
        if self.child.as_ref().is_some_and(job_control::exited)
            && let Some(mut child) = self.child.take()
        {
            job_control::finish(&mut child);
        }
    }

    fn read_chunk(&mut self, pending: &mut Vec<u8>, until: Instant) -> Result<bool> {
        pending.resize(CHUNK, 0);
        loop {
            match self.master.read(pending) {
                Ok(n) => {
                    pending.truncate(n);
                    return Ok(n == 0);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    if Instant::now() >= until {
                        pending.clear();
                        return Ok(false);
                    }
                    thread::sleep(
                        Duration::from_millis(8)
                            .min(until.saturating_duration_since(Instant::now())),
                    );
                }
                Err(e) if e.raw_os_error() == Some(nix::libc::EIO) => {
                    pending.clear();
                    return Ok(true);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

fn write_input(session: &mut Option<Session>, bytes: &[u8]) -> Result<()> {
    let s = session.as_mut().ok_or_else(invalid)?;
    let pty = s.pty.as_mut().ok_or_else(invalid)?;
    pty.finish_exited();
    // A nonblocking write_all may have delivered a prefix. Never retry it.
    if let Err(e) = pty.master.write_all(bytes) {
        *session = None;
        return Err(e);
    }
    s.last = Instant::now();
    Ok(())
}

fn read_output(session: &mut Option<Session>) -> Result<Value> {
    let s = session.as_mut().ok_or_else(invalid)?;
    let limit = s.deadline();
    if let Some(pty) = &mut s.pty {
        s.last = Instant::now();
        if s.agent.is_some() {
            pty.finish_exited();
        }
        if s.pending.is_empty() {
            match pty.read_chunk(
                &mut s.pending,
                limit.min(s.last + Duration::from_millis(65)),
            ) {
                Ok(true) => s.pty = None,
                Ok(false) => {}
                Err(e) => {
                    *session = None;
                    return Err(e);
                }
            }
        }
    }
    let done = s.pty.is_none() && s.pending.is_empty();
    let data = B64.encode(&s.pending);
    if let Some(agent) = &s.agent {
        let cursor = agent.cursor;
        let next_cursor = cursor
            .checked_add(s.pending.len() as u64)
            .ok_or_else(invalid)?;
        return Ok(json!({
            "sequence": agent.sequence, "cursor": cursor, "next_cursor": next_cursor,
            "data": data, "done": done
        }));
    }
    if done {
        *session = None;
    }
    Ok(json!({"data": data, "done": done}))
}

pub(super) fn replied(args: &[&str], session: &mut Option<Session>, sent: bool) {
    let Some(s) = session else { return };
    match (args, sent) {
        // Operator output is acknowledged by delivery of the whole frame.
        (["tty", "io", _, _], true) => s.pending.clear(),
        (["tty", "io", _, chunk], false) if !chunk.is_empty() => *session = None,
        (["tty", "open", _, _, _], false) => *session = None,
        // Success on this hop says nothing about the connection to the caller.
        // A completed PTY owns no descriptors. Keep its final cursor and
        // sequence until the original idle deadline or the next open.
        _ => {}
    }
}

#[test]
fn sequence_stops_at_the_last_exact_integer_and_cursors_are_byte_offsets() {
    let mut agent = Agent {
        sequence: MAX_SEQUENCE - 1,
        cursor: MAX + 1,
    };
    agent.sequence = agent.next("9007199254740991").unwrap();
    assert!(agent.next("9007199254740992").is_err());
    let mut pending = vec![0, 1, 2];
    let next = (agent.cursor + pending.len() as u64).to_string();
    agent.acknowledge(&next, &mut pending).unwrap();
    assert!(pending.is_empty());
    assert_eq!(agent.cursor, MAX + 4);
}
