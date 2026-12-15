//! Disposable ARM64 worker for one fixed workload. The trusted launcher
//! prepares an empty store and an initrd containing only the verifier
//! service. The controller transports authorization metadata only.
use super::*;
use cells_core::secret::{Approval, Policy, VERSION, key};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const POLICY: &str = "secret-check.json";
const SPENT: &str = "secret-spent";
const WINDOW: Duration = Duration::from_secs(4);

fn refuse() -> io::Error {
    err("synthetic check unavailable")
}

/// Local bootstrap only. A configured store never serves general workloads.
pub fn provision_secret_check(base: &Path, policy: Policy) -> Result<()> {
    let raw = serde_json::to_vec(&policy)?;
    if !cfg!(target_arch = "aarch64")
        || base.canonicalize()? != base
        || Policy::parse(&raw).as_ref() != Some(&policy)
    {
        return Err(refuse());
    }
    let lock = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(base.join("lock"))?;
    lock.try_lock().map_err(|_| refuse())?;
    for entry in fs::read_dir(base)? {
        let entry = entry?;
        if entry.file_name() == "lock" {
            continue;
        }
        if entry.file_name() != "snapshots"
            || !entry.file_type()?.is_dir()
            || fs::read_dir(entry.path())?.next().is_some()
        {
            return Err(refuse());
        }
    }
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(base.join(POLICY))?;
    file.write_all(&raw)?;
    file.sync_all()?;
    File::open(base)?.sync_all()
}

fn profile(spec: &Launch) -> bool {
    spec.name.strip_prefix("sandbox-").is_some_and(|s| {
        s.len() == 12
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }) && spec.lease_seconds == 300
        && spec.image == "ubuntu:24.04"
        && spec.network == "none"
        && spec.resources
            == Resources {
                vcpu: 1,
                memory_mib: 512,
                scratch_gib: 1,
            }
}

fn ordinary(args: &[&str]) -> bool {
    match args {
        ["run", name, flags @ ..] => Launch::parse(name, flags).is_ok_and(|s| profile(&s)),
        ["list" | "inspect" | "reconcile" | "drain" | "resume"] => true,
        ["status" | "stop" | "delete", reference] => {
            managed_id(reference.strip_suffix("@1").unwrap_or(reference))
        }
        _ => false,
    }
}

// Called before any alternate or versioned dispatcher, under the store lock.
pub(super) fn gate(base: &Path, args: &[&str]) -> Result<Option<Value>> {
    let path = base.join(POLICY);
    let meta = match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if args.first().is_some_and(|s| s.starts_with("secret-")) {
                return Err(refuse());
            }
            return Ok(None);
        }
        other => other?,
    };
    if !cfg!(target_arch = "aarch64")
        || !meta.is_file()
        || meta.nlink() != 1
        || meta.len() > 512
        || meta.mode() & 0o7777 != 0o600
        || meta.uid() != base.metadata()?.uid()
    {
        return Err(refuse());
    }
    let policy = Policy::parse(&fs::read(path)?).ok_or_else(refuse)?;
    if ordinary(args) {
        return Ok(None);
    }
    let [
        VERSION,
        mode @ ("ready" | "verify"),
        approved,
        grant,
        launch,
        request,
    ] = args
    else {
        return Err(refuse());
    };
    let a = Approval::parse(grant.as_bytes()).ok_or_else(refuse)?;
    if Policy::parse(approved.as_bytes()).as_ref() != Some(&policy)
        || !a.matches(&policy)
        || !a.active(now()?)
        || !key(launch)
        || !key(request)
        || launch == request
        || a.approval_id == *launch
        || (*mode == "ready") != (a.approval_id == *request)
    {
        return Err(refuse());
    }
    let cell = load(base, &a.cell_id)?;
    let record = cell.record();
    if !profile(&record.spec)
        || record.spec.name != format!("sandbox-{}", &launch[..12])
        || record.generation != a.generation
        || record.expires_at != a.expires_at
        || record.internet_grant.is_some()
        || cell.deleting()
        || cell.status()?["state"] != "running"
        || cell.dir().join(SPENT).try_exists()?
    {
        return Err(refuse());
    }
    let outcome = if *mode == "ready" {
        "ready"
    } else {
        let context = Sha256::digest(serde_json::to_vec(&(
            VERSION, &policy, &a, launch, request,
        ))?);
        // Spending precedes even the vsock handshake. Failure or a dropped
        // acknowledgement never opens another channel into this guest.
        let dir = cell.dir();
        let marker = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join(SPENT))?;
        marker.sync_all()?;
        File::open(&dir)?.sync_all()?;
        let start = Instant::now();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| refuse())?;
        // The lab permits up to five seconds of host clock skew. End
        // delivery early even when the supervisor lags the controller.
        let cutoff = a.valid_until.checked_sub(5).ok_or_else(refuse)?;
        let left = Duration::from_secs(cutoff)
            .checked_sub(now)
            .ok_or_else(refuse)?;
        let end = start + WINDOW.min(left);
        let peer = preview_channel::Channel::connect(&dir.join("vsock"), end)?;
        exchange(peer, end, cutoff, &context.into())?;
        if cell.status()?["state"] != "running" || Instant::now() >= end {
            return Err(refuse());
        }
        "verified"
    };
    if !a.active(now()?) {
        return Err(refuse());
    }
    Ok(Some(
        json!({"protocol":VERSION,"policy":policy,"approval":a,
        "launch":launch,"request_id":request,"outcome":outcome}),
    ))
}

fn exchange(
    mut peer: impl Read + Write,
    end: Instant,
    valid_until: u64,
    context: &[u8; 32],
) -> Result<()> {
    // No generic JSON channel, terminal, argv or environment carries the bytes.
    if Instant::now() >= end || now()? >= valid_until {
        return Err(refuse());
    }
    peer.write_all(b"CONNECT 8001\n")?;
    let mut line = [0u8; 16];
    let mut len = 0;
    loop {
        if len == line.len() {
            return Err(refuse());
        }
        peer.read_exact(&mut line[len..len + 1])?;
        if line[len] == b'\n' {
            break;
        }
        len += 1;
    }
    let port = line[..len].strip_prefix(b"OK ").ok_or_else(refuse)?;
    if port.is_empty() || !port.iter().all(u8::is_ascii_digit) {
        return Err(refuse());
    }
    let mut hello = [0; 16];
    peer.read_exact(&mut hello)?;
    if &hello[..8] != b"CELLS48!" {
        return Err(refuse());
    }
    // The guest sampled its clock before we received the greeting. Add
    // only the time still left *now* so a delayed greeting shortens the
    // guest deadline. Never round a fractional millisecond up.
    let guest_ms = u64::from_be_bytes(hello[8..].try_into().unwrap());
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| refuse())?;
    let budget = end
        .saturating_duration_since(Instant::now())
        .min(Duration::from_secs(valid_until).saturating_sub(wall))
        .min(WINDOW)
        .as_millis() as u64;
    if budget == 0 {
        return Err(refuse());
    }
    let deadline = guest_ms.checked_add(budget).ok_or_else(refuse)?;
    if Instant::now() >= end || now()? >= valid_until {
        return Err(refuse());
    }
    let mut frame = Zeroizing::new([0u8; 112]);
    frame[..8].copy_from_slice(b"VERIFY1!");
    frame[8..16].copy_from_slice(&deadline.to_be_bytes());
    frame[16..48].copy_from_slice(context);
    // This is always a synthetic test pattern. The known prefix lets the
    // isolated fixture check for copies without learning the random suffix.
    frame[80..92].copy_from_slice(b"V48.ephem://");
    File::open("/dev/urandom")?.read_exact(&mut frame[92..])?;
    let commitment = Sha256::new()
        .chain_update(b"cells-synthetic-check-v1\0")
        .chain_update(context)
        .chain_update(&frame[80..])
        .finalize();
    frame[48..80].copy_from_slice(&commitment);
    if Instant::now() >= end || now()? >= valid_until {
        return Err(refuse());
    }
    peer.write_all(&frame[..])?;
    drop(frame);
    let mut ack = [0; 8];
    peer.read_exact(&mut ack)?;
    if ack != *b"CHECKED!"
        || peer.read(&mut [0])? != 0
        || now()? >= valid_until
        || Instant::now() >= end
    {
        return Err(refuse());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
