//! The caller holds base/lock across each mutation. Only the operator supplies the disk.
use cells_core::volume::{MIB, Policy, VERSION, Volume};
use rustix::{
    fs::{AtFlags, Dir, Mode, OFlags, RenameFlags, open, openat, renameat_with, unlinkat},
    process::geteuid,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs::{File, Metadata, Permissions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};

const DISK: &str = "disk.ext4";
const STATE: &str = "state.json";
const BOOT: &str = "boot.json";
const TMP: &str = ".pending";
const STATE_LIMIT: usize = 4096;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn check_file(meta: &Metadata) -> io::Result<()> {
    if !meta.is_file()
        || meta.uid() != geteuid().as_raw()
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
    {
        return Err(invalid("unsafe volume file"));
    }
    Ok(())
}

fn inspect(base: &Path, provisioning: bool) -> io::Result<(File, Metadata)> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let root = File::from(open(base, flags, Mode::empty())?);
    let dir = File::from(openat(&root, "volume", flags, Mode::empty())?);
    let meta = dir.metadata()?;
    let uid = geteuid().as_raw();
    if uid == 0 || meta.uid() != uid || meta.mode() & 0o7777 != 0o700 {
        return Err(invalid("unsafe volume directory"));
    }

    let mut disk = None;
    for entry in Dir::read_from(&dir)? {
        let entry = entry?;
        let name = match entry.file_name().to_str() {
            Ok("." | "..") => continue,
            Ok(DISK) => DISK,
            Ok(name @ (STATE | BOOT)) if !provisioning => name,
            _ => return Err(invalid("unexpected volume residue")),
        };
        // O_PATH inspects even a FIFO or device without opening it for I/O.
        let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let meta = File::from(openat(&dir, name, flags, Mode::empty())?).metadata()?;
        check_file(&meta)?;
        if name == DISK {
            disk = Some(meta);
        }
    }
    let disk = disk.ok_or_else(|| invalid("missing volume disk"))?;
    let size = MIB * 1024 * 1024;
    if disk.dev() != root.metadata()?.dev() || disk.len() != size || disk.blocks() < size / 512 {
        return Err(invalid("invalid volume disk reservation"));
    }
    Ok((dir, disk))
}

fn publish(dir: &File, name: &str, bytes: &[u8], rename: RenameFlags) -> io::Result<()> {
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut file = File::from(openat(dir, TMP, flags, Mode::RUSR | Mode::WUSR)?);
    let result = (|| -> io::Result<()> {
        file.set_permissions(Permissions::from_mode(0o600))?;
        check_file(&file.metadata()?)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        renameat_with(dir, TMP, dir, name, rename)?;
        Ok(())
    })();
    if let Err(error) = result {
        // Only remove the temporary file we created. Crash residue fails inspection.
        let _ = unlinkat(dir, TMP, AtFlags::empty());
        return Err(error);
    }
    dir.sync_all()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Slot {
    pub policy: Policy,
    pub volume: Volume,
    pub binding: Option<super::Binding>,
    version: String,
    dev: u64,
    ino: u64,
    // Compare the exact state we read, even if another writer reused its revision.
    #[serde(skip)]
    prior: Vec<u8>,
}

impl Slot {
    pub(super) fn provision(base: &Path, policy: Policy) -> io::Result<Self> {
        let (dir, disk) = inspect(base, true)?;
        let mut slot = Self {
            volume: Volume {
                volume_id: policy.volume_id.clone(),
                size_mib: MIB,
                revision: 1,
                attached_to: None,
                clean: true,
                last_request_id: None,
            },
            policy,
            binding: None,
            version: VERSION.into(),
            dev: disk.dev(),
            ino: disk.ino(),
            prior: Vec::new(),
        };
        slot.commit(&dir, RenameFlags::NOREPLACE)?;
        Ok(slot)
    }

    fn validate(&self) -> io::Result<()> {
        if self.version != VERSION
            || Policy::parse(&serde_json::to_vec(&self.policy)?).is_none()
            || self.volume.volume_id != self.policy.volume_id
            || !self.volume.valid()
            || self.binding.is_some() != self.volume.attached_to.is_some()
            || self
                .binding
                .as_ref()
                .is_some_and(|binding| !binding.valid())
        {
            return Err(invalid("invalid volume state or policy"));
        }
        Ok(())
    }

    fn decode(bytes: Vec<u8>, dev: u64, ino: u64) -> io::Result<Self> {
        if bytes.len() > STATE_LIMIT {
            return Err(invalid("oversized volume state"));
        }
        // Typed decoding rejects duplicate keys. Round-trip equality also rejects
        // positional arrays and omitted nullable fields at every level.
        let mut slot: Self = serde_json::from_slice(&bytes)?;
        if serde_json::to_value(&slot)? != serde_json::from_slice::<Value>(&bytes)? {
            return Err(invalid("unexpected volume state fields"));
        }
        slot.validate()?;
        if (slot.dev, slot.ino) != (dev, ino) {
            return Err(invalid("volume disk identity changed"));
        }
        slot.prior = bytes;
        Ok(slot)
    }

    fn current(base: &Path) -> io::Result<(File, Self)> {
        let (dir, disk) = inspect(base, false)?;
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = File::from(openat(&dir, STATE, flags, Mode::empty())?);
        check_file(&file.metadata()?)?;
        let mut bytes = Vec::new();
        file.take(STATE_LIMIT as u64 + 1).read_to_end(&mut bytes)?;
        Ok((dir, Self::decode(bytes, disk.dev(), disk.ino())?))
    }

    pub(super) fn load(base: &Path) -> io::Result<Self> {
        Self::current(base).map(|(_, slot)| slot)
    }

    fn commit(&mut self, dir: &File, rename: RenameFlags) -> io::Result<()> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() > STATE_LIMIT {
            return Err(invalid("oversized volume state"));
        }
        publish(dir, STATE, &bytes, rename)?;
        self.prior = bytes;
        Ok(())
    }

    fn matches_prior(&self, current: &Self) -> bool {
        self.prior == current.prior
            && self.policy == current.policy
            && self.volume.revision == current.volume.revision + 1
    }

    pub(super) fn save(&mut self, base: &Path) -> io::Result<()> {
        let (dir, current) = Self::current(base)?;
        if !self.matches_prior(&current) {
            return Err(invalid("stale or inconsistent volume update"));
        }
        self.commit(&dir, RenameFlags::empty())
    }
}

/// The caller validates the boot configuration. Its contents are derived on every boot.
#[cfg(any(target_arch = "aarch64", test))]
pub(super) fn write_config(base: &Path, bytes: &[u8]) -> io::Result<()> {
    let (dir, _) = Slot::current(base)?;
    publish(&dir, BOOT, bytes, RenameFlags::empty())
}

/// Only a derived configuration ever gets unlinked by the supervisor.
pub(super) fn clear_config(base: &Path) -> io::Result<()> {
    let (dir, _) = Slot::current(base)?;
    match unlinkat(&dir, BOOT, AtFlags::empty()) {
        Ok(()) => dir.sync_all(),
        Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn state() -> Value {
        let id = "v-0123456789abcdef0123456789abcdef";
        json!({
            "version": VERSION, "dev": 7, "ino": 11, "binding": null,
            "policy": {
                "version": 1, "volume_id": id, "runner": "runner", "owner": "alice", "host": "host"
            },
            "volume": {
                "volume_id": id, "size_mib": MIB, "revision": 1,
                "attached_to": null, "clean": true, "last_request_id": null
            }
        })
    }

    fn decode(value: Value) -> io::Result<Slot> {
        Slot::decode(serde_json::to_vec(&value)?, 7, 11)
    }

    #[test]
    fn requires_exact_objects_including_nullable_fields() {
        let mut missing = state();
        missing["volume"]
            .as_object_mut()
            .unwrap()
            .remove("attached_to");
        assert!(decode(missing).is_err());
        let mut array = state();
        array["policy"] = json!([1, array["volume"]["volume_id"], "runner", "alice", "host"]);
        assert!(decode(array).is_err());
        let duplicate = state().to_string().replacen('{', r#"{"ino":11,"#, 1);
        assert!(Slot::decode(duplicate.into_bytes(), 7, 11).is_err());
    }

    #[test]
    fn enforces_state_size_version_and_revision_bounds() {
        let mut oversized = serde_json::to_vec(&state()).unwrap();
        oversized.resize(STATE_LIMIT + 1, b' ');
        assert!(Slot::decode(oversized, 7, 11).is_err());
        let mut version = state();
        version["version"] = json!("unknown");
        assert!(decode(version).is_err());
        let mut limit = state();
        limit["volume"]["last_request_id"] = json!("a".repeat(32));
        limit["volume"]["revision"] = json!(cells_core::volume::MAX);
        assert!(decode(limit.clone()).is_ok());
        limit["volume"]["revision"] = json!(cells_core::volume::MAX + 1);
        assert!(decode(limit).is_err());
    }

    #[test]
    fn checks_disk_binding_policy_and_volume_identity() {
        let slot = decode(state()).unwrap();
        assert!(Slot::decode(slot.prior.clone(), 8, 11).is_err());
        assert!(Slot::decode(slot.prior, 7, 12).is_err());
        let mut policy = state();
        policy["policy"]["runner"] = json!("alice");
        assert!(decode(policy).is_err());
        let mut identity = state();
        identity["volume"]["volume_id"] = json!(format!("v-{}", "b".repeat(32)));
        assert!(decode(identity).is_err());
    }

    #[test]
    fn requires_unchanged_state_and_policy_and_one_revision_step() {
        let current = decode(state()).unwrap();
        let mut update = decode(state()).unwrap();
        assert!(!update.matches_prior(&current));
        update.volume.revision = 2;
        update.volume.last_request_id = Some("a".repeat(32));
        assert!(update.matches_prior(&current));
        let newer = decode(serde_json::to_value(&update).unwrap()).unwrap();
        update.volume.revision = 3;
        assert!(!update.matches_prior(&current));
        assert!(!update.matches_prior(&newer));
        update.volume.revision = 2;
        update.policy.host = "other".into();
        assert!(!update.matches_prior(&current));
    }
}
