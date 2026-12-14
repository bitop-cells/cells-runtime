//! Supervised two-host trial: one directed rule between two Cells on two
//! workers. This worker binds only its own Cell and a private socket for the
//! local link process, which carries the opaque stream to the other worker.
//! Nothing here opens a network connection, holds a credential or survives a
//! supervisor restart.
use super::*;
use crate::project::remote::RemoteWindow;
use std::{collections::VecDeque, os::unix::fs::PermissionsExt};

const HANDSHAKE: Duration = Duration::from_secs(3);
// Preconnected source streams, link streams yet to name a role and
// destination threads. Anything beyond these is dropped, never queued.
const PARKED: usize = 4;
const UNNAMED: usize = 4;
const ARRIVALS: usize = 12;
static ARRIVING: AtomicUsize = AtomicUsize::new(0);

pub(super) struct Trial {
    window: RemoteWindow,
    source: Endpoint,
    dest: Endpoint,
    port: u16,
    /// The local Cell is the rule's source. Otherwise it is the destination.
    sends: bool,
    /// Link streams that wrote S and wait for the byte that starts a flow.
    parked: Mutex<VecDeque<UnixStream>>,
}

/// A parked link stream must stay open and silent.
fn quiet(stream: &mut UnixStream) -> bool {
    matches!(stream.read(&mut [0]), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
}

fn unlink(path: &Path, pin: Pin) {
    if socket(path).ok() == Some(pin) {
        let _ = fs::remove_file(path);
    }
}

impl Trial {
    pub(super) fn revoke(&self) {
        self.window.revoke();
    }

    pub(super) fn stream_counts(&self, current: impl Fn(&Policy) -> bool) -> Result<Vec<usize>> {
        self.window.stream_counts(current)
    }

    fn parked(&self) -> std::sync::MutexGuard<'_, VecDeque<UnixStream>> {
        self.parked.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Start one flow on a waiting link stream. The next byte the link
    /// returns is the destination worker's acknowledgement.
    fn trigger(&self) -> Result<UnixStream> {
        loop {
            let next = self.parked().pop_front();
            let mut relay = next.ok_or_else(|| err("project link busy"))?;
            if !quiet(&mut relay) {
                continue;
            }
            relay.set_nonblocking(false)?;
            relay.set_write_timeout(Some(HANDSHAKE))?;
            relay.write_all(&[1])?;
            return Ok(relay);
        }
    }
}

/// Answer one local guest. Only a permitted F toward the sole destination
/// reaches the link. The discovery slot is released before the stream runs.
fn guest(session: &Arc<Session>, peer: UnixStream) {
    let Ok(slot) = Slot::take(&CONTROL, 4, 1) else {
        return;
    };
    let session = session.clone();
    let _ = thread::Builder::new().spawn(move || {
        let Grant::Split(trial) = &session.grant else {
            return;
        };
        let dial = move |_: &Endpoint, dest: &Endpoint, port: u16| {
            drop(slot);
            if *dest != trial.dest || port != trial.port {
                return Err(err("project connection unavailable"));
            }
            trial.trigger()
        };
        let local = &session.bindings[0].endpoint;
        let _ = trial.window.source(peer, local, |_| session.intact(), dial);
    });
}

/// Join one link stream that wrote D to a fresh connection into the local
/// destination guest.
fn arrive(session: &Arc<Session>, peer: UnixStream) {
    let Ok(slot) = Slot::take(&ARRIVING, ARRIVALS, 1) else {
        return;
    };
    if peer.set_nonblocking(false).is_err() {
        return;
    }
    let session = session.clone();
    let _ = thread::Builder::new().spawn(move || {
        let _slot = slot;
        let Grant::Split(trial) = &session.grant else {
            return;
        };
        let _ = trial.window.destination(
            peer,
            &trial.source,
            &trial.dest,
            trial.port,
            |_| session.intact(),
            |e| connect(&session.base.join(&e.cell_id).join("vsock")),
        );
    });
}

fn serve(session: Arc<Session>, guests: UnixListener, link: UnixListener) {
    let (Grant::Split(trial), Some((path, pin))) = (&session.grant, &session.link) else {
        return;
    };
    let mut unnamed: Vec<(UnixStream, Instant)> = Vec::new();
    'live: while trial.window.check(|_| session.intact()).is_ok() {
        match link.accept() {
            Ok((peer, _)) => {
                if unnamed.len() < UNNAMED && peer.set_nonblocking(true).is_ok() {
                    unnamed.push((peer, Instant::now()));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
            Err(_) => break 'live,
        }
        for (mut peer, since) in std::mem::take(&mut unnamed) {
            let mut role = [0];
            match peer.read(&mut role) {
                Ok(1) => match (role[0], trial.sends) {
                    (b'S', true) => {
                        let mut parked = trial.parked();
                        if parked.len() < PARKED {
                            parked.push_back(peer);
                        }
                    }
                    (b'D', false) => arrive(&session, peer),
                    _ => (),
                },
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && since.elapsed() < HANDSHAKE => {
                    unnamed.push((peer, since))
                }
                _ => (),
            }
        }
        // Forget streams the link abandoned so none is triggered late.
        trial.parked().retain_mut(quiet);
        match guests.accept() {
            Ok((peer, _)) => guest(&session, peer),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
            Err(_) => break 'live,
        }
        thread::sleep(Duration::from_millis(12));
    }
    trial.revoke();
    unlink(path, *pin);
    trial.parked().clear();
}

pub(super) fn install(
    base: &Path,
    key: &str,
    raw: &str,
    running: impl Fn(&Pilot) -> Result<bool>,
) -> Result<Value> {
    if !valid(key) || raw.len() > 16384 {
        return Err(err("invalid project request"));
    }
    let policy: Policy = serde_json::from_str(raw)?;
    let (host, enable) = enabled(base)?;
    let window = RemoteWindow::new(policy.clone(), &host)?;
    let digest = policy_digest(&policy)?;
    let unsupported = || err("unsupported project placement");
    let ([a, b], [rule]) = (policy.endpoints.as_slice(), policy.rules.as_slice()) else {
        return Err(unsupported());
    };
    let name = |e: &Endpoint| {
        let mut members = policy.project.members.iter();
        members.find(|m| m.cell_id == e.cell_id).map(|m| &m.name)
    };
    let (source, dest) = if name(a) == Some(&rule.from) && name(b) == Some(&rule.to) {
        (a, b)
    } else if name(b) == Some(&rule.from) && name(a) == Some(&rule.to) {
        (b, a)
    } else {
        return Err(unsupported());
    };
    let sends = source.host == host;
    if policy.project.members.len() != 2
        || source.host == dest.host
        || (!sends && dest.host != host)
    {
        return Err(unsupported());
    }
    let local = if sends { source } else { dest };
    // sun_path holds 108 bytes including the terminator.
    let path = base.join(format!("r-{key}"));
    if path.as_os_str().len() >= 108 {
        return Err(err("project link path too long"));
    }
    let mut sessions = ACTIVE
        .lock()
        .map_err(|_| err("project registry unavailable"))?;
    claim(&mut sessions, key, [local].into_iter())?;
    let (guests, binding) = attach(base, local.clone(), &running)?;
    // No session holds this key, so a socket here is residue of a dead one.
    if path.symlink_metadata().is_ok() {
        socket(&path)?;
        fs::remove_file(&path)?;
    }
    let link = UnixListener::bind(&path)?;
    let started = (|| -> Result<Weak<Session>> {
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        link.set_nonblocking(true)?;
        let session = Arc::new(Session {
            base: base.into(),
            enable,
            digest,
            grant: Grant::Split(Trial {
                window,
                source: source.clone(),
                dest: dest.clone(),
                port: rule.port,
                sends,
                parked: Mutex::new(VecDeque::new()),
            }),
            bindings: vec![binding],
            // Pinned after the mode change, which moves the socket's ctime.
            link: Some((path.clone(), socket(&path)?)),
        });
        let Grant::Split(trial) = &session.grant else {
            return Err(err("project registry unavailable"));
        };
        trial.window.check(|_| session.intact())?;
        let weak = Arc::downgrade(&session);
        thread::Builder::new().spawn(move || serve(session, guests, link))?;
        Ok(weak)
    })();
    let weak = match started {
        Ok(weak) => weak,
        Err(e) => {
            // Nothing served yet and the registry is still locked.
            let _ = fs::remove_file(&path);
            return Err(e);
        }
    };
    sessions.insert(key.to_string(), weak);
    Ok(json!({"key":key,"active":true}))
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests;
