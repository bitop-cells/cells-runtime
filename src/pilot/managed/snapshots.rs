//! A private, versioned scratch copy. The ordinary operator snapshot namespace
//! and the separate retained data drive are never inputs to this protocol.
use super::*;
use cells_core::snapshot::{Image, MIB, Policy, RETENTION, Save, Select, Slot, VERSION, key};
use store::Store;

mod disk;
mod store;

const DIR: &str = "agent-snapshot";
const STOP: &str = "clean-stop";
const PROFILE: &[&str] = &[
    "--class",
    "nano",
    "--image",
    "ubuntu:24.04",
    "--ttl",
    "300",
    "--network",
    "none",
];

fn refused() -> io::Error {
    err("invalid or unavailable scratch snapshot")
}

pub fn provision_snapshot(base: &Path, policy: Policy) -> Result<Slot> {
    if !cfg!(target_arch = "aarch64") || base.canonicalize()? != base {
        return Err(refused());
    }
    let guard = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(base.join("lock"))?;
    guard.try_lock().map_err(|_| err("host busy"))?;
    if !inventory(base)?.is_empty() || !super::snapshots(base)?.is_empty() {
        return Err(refused());
    }
    Store::provision(base, policy)
}

pub(super) fn reserve(base: &Path, free: &mut Resources) -> Result<()> {
    match base.join(DIR).symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
        Ok(_) if !cfg!(target_arch = "aarch64") => return Err(refused()),
        Ok(_) => (),
    }
    if Store::load(base)?.slot.source.is_some() {
        free.scratch_gib = free.scratch_gib.checked_sub(1).ok_or_else(refused)?;
    }
    Ok(())
}

fn stamp(cell: &Pilot) -> Result<Vec<u8>> {
    let r = cell.record();
    let m = cell.dir().join("scratch.ext4").symlink_metadata()?;
    Ok(serde_json::to_vec(&(
        &r.id,
        &r.spec.name,
        r.generation,
        r.expires_at,
        m.dev(),
        m.ino(),
    ))?)
}

/// The supervisor observed CELLS_HALTED and confirmed unit absence. A crash,
/// stopped generation zero, or repeated stop of a dead guest cannot create this.
pub(in crate::pilot) fn halted(cell: &Pilot) -> Result<()> {
    if cell.base.join(DIR).try_exists()? && !cell.deleting() {
        store::write(&cell.dir().join(STOP), &stamp(cell)?)?;
        File::open(cell.dir())?.sync_all()?;
    }
    Ok(())
}

pub(super) fn invalidate(cell: &Pilot) -> Result<()> {
    match fs::remove_file(cell.dir().join(STOP)) {
        Ok(()) => File::open(cell.dir())?.sync_all(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn number(s: &str) -> Result<u64> {
    s.parse::<u64>()
        .ok()
        .filter(|n| n.to_string() == s)
        .ok_or_else(refused)
}

fn eligible(r: &Record, c: &Save, name: &str, at: u64) -> bool {
    c.valid()
        && r.id == c.cell_id
        && r.generation == c.generation
        && r.expires_at == c.expires_at
        && r.expires_at > at
        && r.spec.name == name
        && r.spec.image == "ubuntu:24.04"
        && r.spec.network == "none"
        && r.spec.resources
            == (Resources {
                vcpu: 1,
                memory_mib: 512,
                scratch_gib: 1,
            })
}

fn save(base: &Path, state: &mut Store, change: Save, name: &str, request: &str) -> Result<()> {
    if !change.valid() || change.revision != state.slot.revision || state.slot.source.is_some() {
        return Err(refused());
    }
    let cell = load(base, &change.cell_id)?;
    if !eligible(cell.record(), &change, name, now()?)
        || cell.deleting()
        || !cell.absent()?
        || volumes::attached(&cell)?
        || store::private(&cell.dir().join(STOP))? != stamp(&cell)?
    {
        return Err(refused());
    }
    let (available, accepting) = capacity(base, None, pool()?)?;
    if !accepting || available.scratch_gib < 1 || now()? >= change.expires_at {
        return Err(refused());
    }
    state.save(&cell, request)?;
    if !state.slot.confirms_save(&change, request) {
        return Err(refused());
    }
    Ok(())
}

fn usable(image: &Image, hash: &str, at: u64) -> Result<()> {
    if !(image.created_at..image.expires_at).contains(&at) || image.sha256 != hash {
        return Err(refused());
    }
    Ok(())
}

// A crash at any point from rename through guest readiness must leave only
// a teardown candidate. Standard starts refuse this marker and sweep removes
// the disk only after verifying the unit is gone.
fn stage_clone(dir: &Path, check: impl FnOnce() -> Result<()>) -> Result<()> {
    store::write(&dir.join("deleting"), b"pending clone\n")?;
    File::open(dir)?.sync_all()?;
    check()
}

fn first_boot(copy: &mut Pilot, check: impl Fn() -> Result<()>) -> Result<Value> {
    let dir = copy.dir();
    let marker = dir.join("deleting");
    if copy.record().generation != 0 || store::private(&marker)? != b"pending clone\n" {
        return Err(refused());
    }
    check()?;
    copy.boot_stopped(check)?;
    let report = copy.status()?;
    if report["state"] != "running" || now()? >= copy.record().expires_at {
        return Err(refused());
    }
    fs::remove_file(marker)?;
    File::open(dir)?.sync_all()?;
    Ok(report)
}

fn launch(base: &Path, state: &Store, hash: &str, request: &str) -> Result<Value> {
    let image = state.slot.source.as_ref().ok_or_else(refused)?;
    let check = || usable(image, hash, now()?);
    check()?;
    let name = format!("sandbox-{}", &request[..12]);
    let spec = Launch::parse(&name, PROFILE).map_err(err)?;
    let mut copy = create_with(
        base,
        spec,
        |path| disk::copy(&Store::path(base), path, Some(hash)).map(|_| ()),
        |dir| stage_clone(dir, check),
    )?;
    let outcome = match first_boot(&mut copy, check) {
        Ok(report) => report,
        Err(error) => {
            copy.begin_delete()?;
            return Err(error);
        }
    };
    Ok(
        json!({"protocol":VERSION, "policy":state.policy, "snapshot":state.slot,
        "request_id":request,"cell":outcome}),
    )
}

pub(super) fn dispatch(base: &Path, args: &[&str]) -> Result<Value> {
    let [VERSION, verb, runner, owner, host, id, tail @ ..] = args else {
        return Err(refused());
    };
    if !cfg!(target_arch = "aarch64") {
        return Err(refused());
    }
    let mut state = Store::load(base)?;
    let p = &state.policy;
    if *runner != p.runner || *owner != p.owner || *host != p.host || *id != p.snapshot_id {
        return Err(refused());
    }
    if let ("status", []) = (*verb, tail) {
        return Ok(json!({"protocol":VERSION,"policy":p,"snapshot":state.slot}));
    }
    let [revision, request, rest @ ..] = tail else {
        return Err(refused());
    };
    let revision = number(revision)?;
    if revision != state.slot.revision
        || !key(request)
        || state.slot.last_request_id.as_deref() == Some(*request)
    {
        return Err(refused());
    }
    let selection = Select {
        snapshot_id: (*id).into(),
        revision,
    };
    match (*verb, rest) {
        ("save", [reference, name, expires]) => {
            let (cid, generation) = reference.split_once('@').ok_or_else(refused)?;
            let c = Save {
                snapshot_id: selection.snapshot_id,
                revision,
                cell_id: cid.into(),
                generation: number(generation)?,
                expires_at: number(expires)?,
            };
            save(base, &mut state, c, name, request)?;
        }
        ("launch", [hash, "--arch", "arm64"]) if selection.valid() => {
            return launch(base, &state, hash, request);
        }
        ("delete", []) if selection.valid() => {
            state.remove(base, request)?;
            if !state.slot.confirms_delete(&selection, request) {
                return Err(refused());
            }
        }
        _ => return Err(refused()),
    }
    Ok(json!({"protocol":VERSION,"policy":state.policy,"snapshot":state.slot}))
}

#[cfg(test)]
mod tests;
