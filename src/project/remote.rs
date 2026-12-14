//! Cross-host halves of a project stream. Nothing here listens, connects to a
//! network or names a relay. Each worker holds its own window and trusts only
//! its local attachment. The controller's authenticated relay joins the halves.
use super::{HANDSHAKE, Window, bytes, denied};
use cells_core::project::network::{Endpoint, Policy};
use std::{
    io::{self, Write},
    os::unix::net::UnixStream,
    time::Instant,
};

pub struct RemoteWindow {
    window: Window,
    host: String,
}

impl RemoteWindow {
    /// Called once per authorization on each worker that holds a member.
    pub fn new(policy: Policy, host: &str) -> io::Result<Self> {
        let window = Window::admit(policy, |p| p.endpoints.iter().any(|e| e.host == host))?;
        Ok(Self {
            window,
            host: host.into(),
        })
    }
    pub fn revoke(&self) {
        self.window.revoke();
    }
    /// Whether the authorization still stands. A failure revokes it.
    pub fn check(&self, current: impl Fn(&Policy) -> bool) -> io::Result<()> {
        self.window.check(&current).map(drop)
    }
    /// Established streams on this worker per directed rule, as
    /// Window::stream_counts. Each worker counts its own half of a split
    /// stream, so both report the same stream once it is acknowledged.
    pub fn stream_counts(&self, current: impl Fn(&Policy) -> bool) -> io::Result<Vec<usize>> {
        self.window.stream_counts(current)
    }
    fn local(&self, endpoint: &Endpoint) -> bool {
        endpoint.host == self.host && self.window.policy.endpoints.contains(endpoint)
    }

    /// Handle one guest request on the source worker. The caller binds source
    /// to the accepted socket and rechecks its attachment and the complete
    /// current policy in current(). Only destinations on another host are
    /// listed or opened. dial() must return a socket to an authenticated
    /// relay for exactly that source, destination and port. The guest is
    /// acknowledged only after the destination worker reports success.
    pub fn source(
        &self,
        mut peer: UnixStream,
        source: &Endpoint,
        current: impl Fn(&Policy) -> bool,
        dial: impl FnOnce(&Endpoint, &Endpoint, u16) -> io::Result<UnixStream>,
    ) -> io::Result<()> {
        let w = &self.window;
        let start = Instant::now();
        if !self.local(source) {
            return Err(denied());
        }
        let away = |dest: &Endpoint| dest.host != self.host;
        let Some((dest, port)) = w.request(&mut peer, source, &current, start, away)? else {
            return Ok(());
        };
        let _slots = w.slots(source)?;
        let mut relay = dial(source, dest, port)?;
        if !w.policy.permits(w.check(&current)?, source, dest, port) {
            return Err(denied());
        }
        if bytes::<1>(&mut relay, start)? != [1] {
            return Err(denied());
        }
        let rule = w.rule(source, dest, port)?;
        w.check(&current)?;
        peer.write_all(&[1])?;
        w.relay(peer, relay, &current, super::Transport::Split, rule)
    }

    /// Handle one relay connection on the destination worker. The controller
    /// supplies source, dest and port. They are authority only if this policy
    /// permits them and dest is attached here. current() rechecks that
    /// attachment and the complete current policy. dial() must open the exact
    /// destination's Firecracker UDS.
    pub fn destination(
        &self,
        mut peer: UnixStream,
        source: &Endpoint,
        dest: &Endpoint,
        port: u16,
        current: impl Fn(&Policy) -> bool,
        dial: impl FnOnce(&Endpoint) -> io::Result<UnixStream>,
    ) -> io::Result<()> {
        let w = &self.window;
        let start = Instant::now();
        peer.set_write_timeout(Some(HANDSHAKE))?;
        if !self.local(dest)
            || source.host == self.host
            || !w.policy.permits(w.check(&current)?, source, dest, port)
        {
            return Err(denied());
        }
        let _slots = w.slots(dest)?;
        let mut guest = dial(dest)?;
        w.connect(&mut guest, source, dest, port, &current, start)?;
        let rule = w.rule(source, dest, port)?;
        w.check(&current)?;
        peer.write_all(&[1])?;
        w.relay(peer, guest, &current, super::Transport::Split, rule)
    }
}

#[cfg(test)]
mod tests;
