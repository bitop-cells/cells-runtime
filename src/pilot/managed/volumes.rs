//! One preallocated data disk in an explicitly configured, private ARM64 lab.
//! All calls, including boot, halt and reclamation, run under the store lock.
use super::*;
use cells_core::volume::{Action, Change, MAX, MIB, Policy, VERSION, Volume, key};
use store::Slot;

mod store;

fn refused() -> io::Error {
    err("invalid or unavailable reserved volume")
}

/// Local provisioning only. The operator has already created an empty, fully
/// reserved ext4 disk. No remote command creates, formats or erases a volume.
pub fn provision_volume(base: &Path, policy: Policy) -> Result<Volume> {
    if !cfg!(target_arch = "aarch64") || base.canonicalize()? != base {
        return Err(refused());
    }
    let guard = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(base.join("lock"))?;
    guard.try_lock().map_err(|_| err("host busy"))?;
    if !inventory(base)?.is_empty() || !snapshots(base)?.is_empty() {
        return Err(refused());
    }
    Ok(Slot::provision(base, policy)?.volume)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    name: String,
    expires_at: u64,
    generation: u64,
}

impl Binding {
    // The Cell record can be one generation ahead after an interrupted
    // preflight. The supervisor durably marks the matching generation dirty
    // before contacting the launcher. This exception is for clean disks only.
    fn stopped(&self, r: &Record) -> bool {
        self.matches(r) && (r.generation == self.generation || r.generation == self.generation + 1)
    }
    fn valid(&self) -> bool {
        label(&self.name)
            && (1..=MAX).contains(&self.expires_at)
            && (1..=MAX).contains(&self.generation)
    }
    fn matches(&self, r: &Record) -> bool {
        self.name == r.spec.name
            && self.expires_at == r.expires_at
            && r.spec.image == "ubuntu:24.04"
            && r.spec.network == "none"
    }
}

fn optional(base: &Path) -> Result<Option<Slot>> {
    match base.join("volume").symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
        Ok(_) if cfg!(target_arch = "aarch64") => Slot::load(base).map(Some),
        Ok(_) => Err(refused()),
    }
}

fn for_cell(cell: &Pilot) -> Result<Option<Slot>> {
    let Some(slot) = optional(&cell.base)? else {
        return Ok(None);
    };
    if slot.volume.attached_to.as_ref() != Some(&cell.id) {
        return Ok(None);
    }
    if !slot
        .binding
        .as_ref()
        .is_some_and(|b| b.matches(cell.record()))
    {
        return Err(refused());
    }
    Ok(Some(slot))
}

pub(in crate::pilot) fn attached(cell: &Pilot) -> Result<bool> {
    Ok(for_cell(cell)?.is_some())
}

pub(super) fn reserve(base: &Path, free: &mut Resources) -> Result<()> {
    if optional(base)?.is_some() {
        // Logical capacity is in whole GiB. Physical headroom already counts
        // the allocated blocks in df, whether attached or detached.
        free.scratch_gib = free
            .scratch_gib
            .checked_sub(MIB.div_ceil(1024) as u32)
            .ok_or_else(refused)?;
    }
    Ok(())
}

fn number(s: &str) -> Result<u64> {
    s.parse::<u64>()
        .ok()
        .filter(|n| n.to_string() == s)
        .ok_or_else(refused)
}

fn request(policy: &Policy, args: &[&str]) -> Result<Option<(Action, Change, String, String)>> {
    let [VERSION, verb, runner, owner, host, id, tail @ ..] = args else {
        return Err(refused());
    };
    if *runner != policy.runner
        || *owner != policy.owner
        || *host != policy.host
        || *id != policy.volume_id
    {
        return Err(refused());
    }
    if *verb == "status" && tail.is_empty() {
        return Ok(None);
    }
    let action = Action::parse(verb).ok_or_else(refused)?;
    let [revision, reference, name, expires, request] = tail else {
        return Err(refused());
    };
    let (cid, generation) = reference.split_once('@').ok_or_else(refused)?;
    let change = Change {
        volume_id: policy.volume_id.clone(),
        revision: number(revision)?,
        cell_id: cid.into(),
        generation: number(generation)?,
        expires_at: number(expires)?,
    };
    if !change.valid() || !label(name) || !key(request) {
        return Err(refused());
    }
    Ok(Some((
        action,
        change,
        name.to_string(),
        request.to_string(),
    )))
}

fn eligible(r: &Record, c: &Change, name: &str, now: u64) -> bool {
    r.id == c.cell_id
        && r.spec.name == name
        && r.spec.image == "ubuntu:24.04"
        && r.spec.network == "none"
        && r.generation == c.generation
        && r.expires_at == c.expires_at
        && r.expires_at > now
}

pub(super) fn dispatch(base: &Path, args: &[&str]) -> Result<Value> {
    let mut slot = optional(base)?.ok_or_else(refused)?;
    if let Some((action, c, name, request)) = request(&slot.policy, args)? {
        if !slot.volume.permits(action, &c)
            || slot.volume.last_request_id.as_ref() == Some(&request)
        {
            return Err(refused());
        }
        let cell = load(base, &c.cell_id)?;
        if cell.deleting() || !cell.absent()? || !eligible(cell.record(), &c, &name, now()?) {
            return Err(refused());
        }
        match action {
            Action::Attach => {
                slot.binding = Some(Binding {
                    name,
                    expires_at: c.expires_at,
                    generation: c.generation,
                });
                slot.volume.attached_to = Some(c.cell_id.clone());
            }
            Action::Detach => {
                if !slot
                    .binding
                    .as_ref()
                    .is_some_and(|b| b.stopped(cell.record()))
                {
                    return Err(refused());
                }
                store::clear_config(base)?;
                slot.binding = None;
                slot.volume.attached_to = None;
            }
        }
        slot.volume.last_request_id = Some(request.clone());
        slot.volume.revision += 1;
        if !slot.volume.confirms(action, &c, &request) || now()? >= c.expires_at {
            return Err(refused());
        }
        slot.save(base)?;
    }
    Ok(json!({"protocol":VERSION,"policy":slot.policy,"volume":slot.volume}))
}

pub(super) fn check_boot(cell: &Pilot) -> Result<()> {
    if let Some(mut slot) = for_cell(cell)? {
        let r = cell.record();
        let binding = slot.binding.as_mut().ok_or_else(refused)?;
        if !slot.volume.clean
            || slot.volume.revision > MAX - 4
            || r.expires_at <= now()?
            || r.generation >= MAX
            || !binding.stopped(r)
        {
            return Err(refused());
        }
        if binding.generation != r.generation {
            binding.generation = r.generation;
            slot.volume.revision += 1;
            slot.save(&cell.base)?;
        }
    }
    Ok(())
}

#[cfg(any(target_arch = "aarch64", test))]
fn boot_config(cell: &Pilot) -> Result<Value> {
    let mut config = cell.config();
    if cell.record().spec.network != "none"
        || cell.record().spec.image != "ubuntu:24.04"
        || config.get("network-interfaces").is_some()
    {
        return Err(refused());
    }
    let drives = config["drives"]
        .as_array_mut()
        .filter(|ds| ds.len() == 2)
        .ok_or_else(refused)?;
    drives.push(
        json!({"drive_id":"volume","path_on_host":cell.base.join("volume/disk.ext4"),
                       "is_root_device":false,"is_read_only":false}),
    );
    config["boot-source"]["boot_args"] = json!(format!("{BOOT} cells.volume=1"));
    Ok(config)
}

#[cfg(target_arch = "aarch64")]
pub(in crate::pilot) fn before_boot(cell: &Pilot) -> Result<bool> {
    let Some(mut slot) = for_cell(cell)? else {
        return Ok(false);
    };
    let binding = slot.binding.as_mut().ok_or_else(refused)?;
    if !slot.volume.clean
        || binding.generation + 1 != cell.record().generation
        || binding.expires_at <= now()?
    {
        return Err(refused());
    }
    // The base VM configuration has already been verified. Regenerate this
    // derived configuration for each launch. Never trust a leftover copy.
    store::write_config(&cell.base, &serde_json::to_vec(&boot_config(cell)?)?)?;
    binding.generation += 1;
    slot.volume.clean = false;
    slot.volume.revision += 1;
    slot.save(&cell.base)?;
    Ok(true)
}

pub(in crate::pilot) fn halted(cell: &Pilot, log: &str) -> Result<()> {
    if let Some(mut slot) = for_cell(cell)? {
        if slot.volume.clean
            || !slot
                .binding
                .as_ref()
                .is_some_and(|b| b.generation == cell.record().generation)
            || !log.lines().any(|line| line == "CELLS_VOLUME_UNMOUNTED")
        {
            return Err(err("volume unmount unconfirmed"));
        }
        slot.volume.clean = true;
        slot.volume.revision += 1;
        slot.save(&cell.base)?;
    }
    Ok(())
}

// Called only after the deletion marker and VM absence are verified. A
// forced exit releases the association but preserves the quarantine.
pub(super) fn release(cell: &Pilot) -> Result<()> {
    if let Some(mut slot) = for_cell(cell)? {
        store::clear_config(&cell.base)?;
        slot.volume.attached_to = None;
        slot.binding = None;
        slot.volume.revision += 1;
        slot.save(&cell.base)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
