//! One operator-owned slot under the supervisor lock. Never infer an empty
//! slot from a missing payload. Unexpected files require operator inspection.
use super::*;
use rustix::{
    fs::{Mode, OFlags, open},
    process::geteuid,
};

const DATA: &str = "data.ext4";
const RECORD: &str = "state.json";
const NEXT: &str = ".next";
const LIMIT: u64 = 4096;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Store {
    pub policy: Policy,
    pub slot: Slot,
    disk: Option<(u64, u64)>,
    removing: Option<String>,
}

pub(super) fn private(path: &Path) -> Result<Vec<u8>> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = File::from(open(path, flags, Mode::empty())?);
    let m = file.metadata()?;
    if !m.is_file()
        || m.uid() != geteuid().as_raw()
        || m.mode() & 0o7777 != 0o600
        || m.nlink() != 1
        || m.len() > LIMIT
    {
        return Err(refused());
    }
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != m.len() {
        return Err(refused());
    }
    Ok(bytes)
}

pub(super) fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

impl Store {
    pub(super) fn provision(base: &Path, policy: Policy) -> Result<Slot> {
        if !policy.valid() || geteuid().as_raw() == 0 {
            return Err(refused());
        }
        let root = base.join(DIR);
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        let state = Self {
            slot: Slot {
                snapshot_id: policy.snapshot_id.clone(),
                revision: 1,
                source: None,
                last_request_id: None,
            },
            policy,
            disk: None,
            removing: None,
        };
        state.persist(&root, || Ok(()))?;
        File::open(base)?.sync_all()?;
        Ok(state.slot)
    }

    fn valid(&self) -> bool {
        self.policy.valid()
            && self.slot.valid()
            && self.policy.snapshot_id == self.slot.snapshot_id
            && self.disk.is_some() == self.slot.source.is_some()
            && self.removing.as_ref().is_none_or(|r| {
                self.disk.is_some() && key(r) && Some(r) != self.slot.last_request_id.as_ref()
            })
    }

    fn persist(&self, root: &Path, check: impl FnOnce() -> Result<()>) -> Result<()> {
        if !self.valid() {
            return Err(refused());
        }
        let tmp = root.join(NEXT);
        write(&tmp, &serde_json::to_vec(self)?)?;
        if let Err(e) = check() {
            fs::remove_file(tmp)?;
            return Err(e);
        }
        fs::rename(tmp, root.join(RECORD))?;
        File::open(root)?.sync_all()
    }

    pub(super) fn load(base: &Path) -> Result<Self> {
        let root = base.join(DIR);
        let m = root.symlink_metadata()?;
        if !m.is_dir()
            || m.uid() != geteuid().as_raw()
            || m.uid() == 0
            || m.mode() & 0o7777 != 0o700
            || m.dev() != base.metadata()?.dev()
        {
            return Err(refused());
        }
        let mut disk = None;
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            match entry.file_name().to_str() {
                Some(RECORD) => (),
                Some(DATA) => disk = Some(disk::inspect(&entry.path())?),
                _ => return Err(refused()),
            }
        }
        let bytes = private(&root.join(RECORD))?;
        let mut state: Self = serde_json::from_slice(&bytes)?;
        if !state.valid()
            || serde_json::to_vec(&state)? != bytes
            || (disk != state.disk && !(disk.is_none() && state.removing.is_some()))
        {
            return Err(refused());
        }
        // An interrupted removal is recoverable only after its intent is durable.
        // A replacement inode can never satisfy this check.
        if state.removing.is_some() {
            state.finish_remove(&root, disk.is_some())?;
        }
        Ok(state)
    }

    pub(super) fn path(base: &Path) -> PathBuf {
        base.join(DIR).join(DATA)
    }

    pub(super) fn save(&mut self, cell: &Pilot, request: &str) -> Result<()> {
        let base = &cell.base;
        let root = base.join(DIR);
        let path = Self::path(base);
        let hash = disk::copy(&cell.dir().join("scratch.ext4"), &path, None)?;
        let identity = disk::inspect(&path)?;
        File::open(&root)?.sync_all()?;
        let record = cell.record();
        let created_at = now()?;
        self.slot.source = Some(Image {
            cell_id: cell.id.clone(),
            generation: record.generation,
            sha256: hash,
            size_mib: MIB,
            created_at,
            expires_at: created_at.checked_add(RETENTION).ok_or_else(refused)?,
        });
        self.slot.revision += 1;
        self.slot.last_request_id = Some(request.into());
        self.disk = Some(identity);
        let mut late = false;
        let result = self.persist(&root, || {
            if !cell.absent()? || now()? >= record.expires_at {
                late = true;
                return Err(refused());
            }
            Ok(())
        });
        if late && disk::inspect(&path)? == identity {
            fs::remove_file(&path)?;
            File::open(root)?.sync_all()?;
        }
        result
    }

    pub(super) fn remove(&mut self, base: &Path, request: &str) -> Result<()> {
        let root = base.join(DIR);
        self.removing = Some(request.into());
        self.persist(&root, || Ok(()))?;
        self.finish_remove(&root, true)
    }

    fn finish_remove(&mut self, root: &Path, present: bool) -> Result<()> {
        let path = root.join(DATA);
        if present {
            if Some(disk::inspect(&path)?) != self.disk {
                return Err(refused());
            }
            fs::remove_file(&path)?;
        }
        File::open(root)?.sync_all()?;
        if !matches!(path.symlink_metadata(), Err(e) if e.kind() == io::ErrorKind::NotFound) {
            return Err(refused());
        }
        self.disk = None;
        self.slot.source = None;
        self.slot.revision += 1;
        self.slot.last_request_id = self.removing.take();
        self.persist(root, || Ok(()))
    }
}
