//! Host-side live persistent volume, RWX/ROX shared directory, SHA-256 verified
//! snapshot/restore, and orphan disk scan/reclaim dataplane (RC82).
//!
//! All paths are strictly confined beneath `$BASE` (or `/var/lib/cells` and
//! `/srv/cells` for orphan reclamation) with zero path traversal, zero symlink
//! escapes, atomic staging, and zero `unsafe` code.

use nix::unistd::{Whence, lseek};
use rustix::process::{getegid, geteuid};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, chown},
    path::{Component, Path, PathBuf},
    process::Command,
};

const GIB: u64 = 1 << 30;
const MIB: u64 = 1 << 20;
const MIN_SIZE_GIB: u64 = 1;
const MAX_SIZE_GIB: u64 = 16_384;
const MAX_SPEC_BYTES: usize = 16_384;
const MAX_ORPHAN_PATH_LEN: usize = 512;
const MAX_ORPHAN_RESULTS: usize = 256;
const MAX_ARCHIVE_ENTRIES: usize = 65_536;
const MAX_REL_PATH_LEN: usize = 512;
const CHUNK_SIZE: usize = 64 * 1024;
const SNAP_MAGIC: &[u8; 11] = b"CELLSSNAP1\n";
const EXTENT_EOF: u64 = u64::MAX;

fn err(msg: &str) -> io::Error {
    io::Error::other(msg)
}

fn default_access_mode() -> String {
    "rwo".to_owned()
}

fn hex_len(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

pub(super) fn valid_slug(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value.as_bytes()[0].is_ascii_lowercase()
        && !value.ends_with('-')
        && !value.ends_with('_')
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

pub(super) fn valid_volume_id(value: &str) -> bool {
    value
        .strip_prefix("vol-")
        .is_some_and(|rest| hex_len(rest, 16, 32))
        || valid_slug(value)
}

pub(super) fn valid_access_mode(mode: &str) -> bool {
    matches!(mode, "rwo" | "rwx" | "rox")
}

pub(super) fn valid_sha256(value: &str) -> bool {
    hex_len(value, 64, 64)
}

fn valid_s3_bucket(bucket: &str) -> bool {
    (3..=63).contains(&bucket.len())
        && !bucket.contains("..")
        && bucket
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bucket
            .as_bytes()
            .last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
}

fn valid_s3_key(key: &str) -> bool {
    (1..=512).contains(&key.len())
        && !key.starts_with('/')
        && !key.contains("..")
        && !key.contains("//")
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
}

fn valid_s3_endpoint(ep: &str) -> bool {
    (9..=256).contains(&ep.len())
        && (ep.starts_with("https://") || ep.starts_with("http://"))
        && ep.bytes().all(|b| b > 0x20 && b < 0x7f)
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct S3UploadTarget {
    pub bucket: String,
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

impl S3UploadTarget {
    fn valid(&self) -> bool {
        valid_s3_bucket(&self.bucket)
            && valid_s3_key(&self.key)
            && self.endpoint.as_deref().is_none_or(valid_s3_endpoint)
            && self.region.as_deref().is_none_or(valid_slug)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct VolCreateSpec {
    volume_id: String,
    pool_id: String,
    size_gib: u64,
    #[serde(default = "default_access_mode")]
    access_mode: String,
    #[serde(default)]
    uid: Option<u32>,
    #[serde(default)]
    gid: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct VolDeleteSpec {
    volume_id: String,
    #[serde(default)]
    access_mode: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct VolSnapshotSpec {
    snapshot_id: String,
    volume_id: String,
    #[serde(default)]
    s3_target: Option<S3UploadTarget>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct VolSnapshotDeleteSpec {
    snapshot_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct VolRestoreSpec {
    snapshot_id: String,
    target_volume_id: String,
    #[serde(default)]
    expected_sha256: Option<String>,
    #[serde(default)]
    pool_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct VolumeManifest {
    volume_id: String,
    pool_id: String,
    size_gib: u64,
    access_mode: String,
    path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attached_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    state: Option<String>,
}

impl VolumeManifest {
    fn valid(&self) -> bool {
        valid_volume_id(&self.volume_id)
            && valid_slug(&self.pool_id)
            && (MIN_SIZE_GIB..=MAX_SIZE_GIB).contains(&self.size_gib)
            && valid_access_mode(&self.access_mode)
            && !self.path.is_empty()
            && self.uid.is_none_or(|u| u > 0)
            && self.gid.is_none_or(|g| g > 0)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SnapshotManifest {
    snapshot_id: String,
    volume_id: String,
    pool_id: String,
    access_mode: String,
    size_gib: u64,
    size_bytes: u64,
    sha256: String,
    path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    s3_target: Option<S3UploadTarget>,
}

impl SnapshotManifest {
    fn valid(&self) -> bool {
        valid_slug(&self.snapshot_id)
            && valid_volume_id(&self.volume_id)
            && valid_slug(&self.pool_id)
            && valid_access_mode(&self.access_mode)
            && (MIN_SIZE_GIB..=MAX_SIZE_GIB).contains(&self.size_gib)
            && self.size_bytes > 0
            && valid_sha256(&self.sha256)
            && !self.path.is_empty()
            && self.s3_target.as_ref().is_none_or(S3UploadTarget::valid)
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct OrphanEntry {
    path: String,
    size_mib: u64,
    reason: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn sha256_file(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn parse_spec<T: serde::de::DeserializeOwned>(raw: &str) -> io::Result<T> {
    if raw.is_empty() || raw.len() > MAX_SPEC_BYTES {
        return Err(err("invalid storage dataplane specification size"));
    }
    if raw.as_bytes().iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(err("storage dataplane specification must be a JSON object"));
    }
    serde_json::from_str(raw).map_err(|_| err("invalid storage dataplane specification"))
}

fn verify_base(base: &Path) -> io::Result<PathBuf> {
    let meta = base.symlink_metadata()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(err("unsafe base directory"));
    }
    let canon = base.canonicalize()?;
    if canon != base {
        return Err(err("non-canonical base directory"));
    }
    Ok(canon)
}

fn ensure_subdir(base: &Path, sub: &str, mode: u32) -> io::Result<PathBuf> {
    let base = verify_base(base)?;
    let dir = base.join(sub);
    match dir.symlink_metadata() {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(err("unsafe storage subdirectory"));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(mode).create(&dir)?;
            fs::set_permissions(&dir, Permissions::from_mode(mode))?;
        }
        Err(e) => return Err(e),
    }
    if dir.canonicalize()? != dir {
        return Err(err("storage subdirectory symlink escape"));
    }
    Ok(dir)
}

fn check_existing_subdir(base: &Path, sub: &str) -> io::Result<Option<PathBuf>> {
    let base = verify_base(base)?;
    let dir = base.join(sub);
    match dir.symlink_metadata() {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(err("unsafe storage subdirectory"));
            }
            if dir.canonicalize()? != dir {
                return Err(err("storage subdirectory symlink escape"));
            }
            Ok(Some(dir))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn write_atomic_bytes(dir: &Path, final_name: &str, data: &[u8]) -> io::Result<PathBuf> {
    let target = dir.join(final_name);
    let tmp = dir.join(format!(".{final_name}.tmp"));
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    fs::set_permissions(&tmp, Permissions::from_mode(0o600))?;
    fs::rename(&tmp, &target)?;
    File::open(dir)?.sync_all()?;
    Ok(target)
}

fn mkfs_ext4_binary() -> Option<&'static str> {
    ["/usr/sbin/mkfs.ext4", "/sbin/mkfs.ext4"]
        .into_iter()
        .find(|&p| Path::new(p).is_file())
}

fn apply_optional_ownership(path: &Path, uid: Option<u32>, gid: Option<u32>) -> io::Result<()> {
    if uid.is_none() && gid.is_none() {
        return Ok(());
    }
    let eff_uid = geteuid();
    let eff_gid = getegid();
    let can_chown = eff_uid.is_root()
        || (uid.is_none_or(|u| u == eff_uid.as_raw()) && gid.is_none_or(|g| g == eff_gid.as_raw()));
    if can_chown {
        chown(path, uid, gid).map_err(|_| err("failed to apply volume uid/gid"))?;
    }
    Ok(())
}

fn is_path_mounted(target: &Path) -> io::Result<bool> {
    let target_str = target.to_string_lossy();
    let mounts = match fs::read_to_string("/proc/mounts") {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let (Some(source), Some(mountpoint)) = (fields.next(), fields.next()) else {
            continue;
        };
        if source == target_str
            || mountpoint == target_str
            || mountpoint.starts_with(&format!("{target_str}/"))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn volume_referenced_by_cells(base: &Path, volume_path: &Path) -> io::Result<bool> {
    let needle = volume_path.to_string_lossy();
    let mut scan_roots = vec![base.to_path_buf()];
    if let Some(cells_dir) = check_existing_subdir(base, "cells")? {
        scan_roots.push(cells_dir);
    }
    for root in scan_roots {
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if !name_str.starts_with("c-") {
                continue;
            }
            let dir = entry.path();
            if !entry.file_type()?.is_dir() || dir.join("deleting").exists() {
                continue;
            }
            for fname in ["config.json", "record.json"] {
                let p = dir.join(fname);
                if let Ok(content) = fs::read_to_string(&p)
                    && content.contains(needle.as_ref())
                {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn load_volume_manifest(path: &Path) -> io::Result<Option<VolumeManifest>> {
    match path.symlink_metadata() {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(err("unsafe volume manifest"));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    }
    let bytes = fs::read(path)?;
    let manifest: VolumeManifest =
        serde_json::from_slice(&bytes).map_err(|_| err("corrupt volume manifest"))?;
    if !manifest.valid() {
        return Err(err("invalid volume manifest"));
    }
    Ok(Some(manifest))
}

fn load_snapshot_manifest(path: &Path) -> io::Result<Option<SnapshotManifest>> {
    match path.symlink_metadata() {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(err("unsafe snapshot manifest"));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    }
    let bytes = fs::read(path)?;
    let manifest: SnapshotManifest =
        serde_json::from_slice(&bytes).map_err(|_| err("corrupt snapshot manifest"))?;
    if !manifest.valid() {
        return Err(err("invalid snapshot manifest"));
    }
    Ok(Some(manifest))
}

pub(super) fn vol_create(base: &Path, spec_json: &str) -> io::Result<Value> {
    let spec: VolCreateSpec = parse_spec(spec_json)?;
    if !valid_volume_id(&spec.volume_id) {
        return Err(err("invalid volume_id"));
    }
    if !valid_slug(&spec.pool_id) {
        return Err(err("invalid pool_id"));
    }
    if !(MIN_SIZE_GIB..=MAX_SIZE_GIB).contains(&spec.size_gib) {
        return Err(err("size_gib must be between 1 and 16384"));
    }
    if !valid_access_mode(&spec.access_mode) {
        return Err(err("access_mode must be rwo, rwx, or rox"));
    }
    if spec.uid == Some(0) || spec.gid == Some(0) {
        return Err(err("root uid/gid 0 is forbidden"));
    }

    let volumes_dir = ensure_subdir(base, "volumes", 0o700)?;
    let shared_dir = ensure_subdir(base, "shared", 0o750)?;

    let rwo_path = volumes_dir.join(format!("{}.img", spec.volume_id));
    let shared_path = shared_dir.join(&spec.volume_id);
    if rwo_path.symlink_metadata().is_ok() || shared_path.symlink_metadata().is_ok() {
        return Err(err("volume already exists"));
    }

    let (target_path, manifest_dir) = if spec.access_mode == "rwo" {
        let size_bytes = spec
            .size_gib
            .checked_mul(GIB)
            .ok_or_else(|| err("volume size overflow"))?;
        let tmp_img = volumes_dir.join(format!(".{}.img.tmp", spec.volume_id));
        if tmp_img.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&tmp_img);
        }
        let result: io::Result<()> = (|| {
            let f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp_img)?;
            f.set_len(size_bytes)?;
            f.sync_all()?;
            drop(f);
            let mkfs =
                mkfs_ext4_binary().ok_or_else(|| err("mkfs.ext4 is not available on worker"))?;
            let status = Command::new(mkfs)
                .args([
                    "-q",
                    "-F",
                    "-m",
                    "0",
                    "-E",
                    "lazy_itable_init=1,lazy_journal_init=1,nodiscard",
                ])
                .arg(&tmp_img)
                .status()?;
            if !status.success() {
                return Err(err("mkfs.ext4 failed to format volume image"));
            }
            fs::set_permissions(&tmp_img, Permissions::from_mode(0o600))?;
            apply_optional_ownership(&tmp_img, spec.uid, spec.gid)?;
            File::open(&tmp_img)?.sync_all()?;
            fs::rename(&tmp_img, &rwo_path)?;
            File::open(&volumes_dir)?.sync_all()?;
            Ok(())
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(&tmp_img);
            return Err(e);
        }
        (rwo_path, volumes_dir)
    } else {
        let dir_mode = if spec.access_mode == "rwx" {
            0o750
        } else {
            0o700
        };
        let tmp_dir = shared_dir.join(format!(".{}.tmp", spec.volume_id));
        if tmp_dir.symlink_metadata().is_ok() {
            let _ = fs::remove_dir_all(&tmp_dir);
        }
        let result: io::Result<()> = (|| {
            fs::DirBuilder::new().mode(dir_mode).create(&tmp_dir)?;
            fs::set_permissions(&tmp_dir, Permissions::from_mode(dir_mode))?;
            apply_optional_ownership(&tmp_dir, spec.uid, spec.gid)?;
            fs::rename(&tmp_dir, &shared_path)?;
            File::open(&shared_dir)?.sync_all()?;
            Ok(())
        })();
        if let Err(e) = result {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(e);
        }
        (shared_path, shared_dir)
    };

    let path_str = target_path
        .to_str()
        .ok_or_else(|| err("non-utf8 volume path"))?
        .to_owned();
    let manifest = VolumeManifest {
        volume_id: spec.volume_id.clone(),
        pool_id: spec.pool_id,
        size_gib: spec.size_gib,
        access_mode: spec.access_mode.clone(),
        path: path_str.clone(),
        uid: spec.uid,
        gid: spec.gid,
        attached_to: None,
        state: Some("available".to_owned()),
    };
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    let sha256_manifest = sha256_hex(&manifest_bytes);
    write_atomic_bytes(
        &manifest_dir,
        &format!("{}.manifest.json", spec.volume_id),
        &manifest_bytes,
    )?;

    Ok(json!({
        "volume_id": spec.volume_id,
        "path": path_str,
        "size_gib": spec.size_gib,
        "access_mode": spec.access_mode,
        "sha256_manifest": sha256_manifest,
    }))
}

pub(super) fn vol_delete(base: &Path, spec_json: &str) -> io::Result<Value> {
    let spec: VolDeleteSpec = parse_spec(spec_json)?;
    if !valid_volume_id(&spec.volume_id) {
        return Err(err("invalid volume_id"));
    }
    if let Some(mode) = spec.access_mode.as_deref()
        && !valid_access_mode(mode)
    {
        return Err(err("invalid access_mode"));
    }

    let check_rwo = spec.access_mode.as_deref().is_none_or(|m| m == "rwo");
    let check_shared = spec
        .access_mode
        .as_deref()
        .is_none_or(|m| matches!(m, "rwx" | "rox"));

    if check_rwo && let Some(volumes_dir) = check_existing_subdir(base, "volumes")? {
        let img = volumes_dir.join(format!("{}.img", spec.volume_id));
        let manifest_path = volumes_dir.join(format!("{}.manifest.json", spec.volume_id));
        if let Ok(meta) = img.symlink_metadata() {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(err("unsafe volume image entry"));
            }
            if img.canonicalize()? != img || !img.starts_with(&volumes_dir) {
                return Err(err("volume path escape"));
            }
            if let Some(m) = load_volume_manifest(&manifest_path)?
                && m.attached_to.is_some()
            {
                return Err(err("volume is attached"));
            }
            if volume_referenced_by_cells(base, &img)? {
                return Err(err("volume is attached to an active cell"));
            }
            if is_path_mounted(&img)? {
                return Err(err("volume is currently mounted"));
            }
            fs::remove_file(&img)?;
            if manifest_path.symlink_metadata().is_ok() {
                let _ = fs::remove_file(&manifest_path);
            }
            File::open(&volumes_dir)?.sync_all()?;
            return Ok(json!({
                "volume_id": spec.volume_id,
                "removed": true,
            }));
        }
    }

    if check_shared && let Some(shared_dir) = check_existing_subdir(base, "shared")? {
        let dir = shared_dir.join(&spec.volume_id);
        let manifest_path = shared_dir.join(format!("{}.manifest.json", spec.volume_id));
        if let Ok(meta) = dir.symlink_metadata() {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(err("unsafe shared volume entry"));
            }
            if dir.canonicalize()? != dir || !dir.starts_with(&shared_dir) {
                return Err(err("shared volume path escape"));
            }
            if let Some(m) = load_volume_manifest(&manifest_path)?
                && m.attached_to.is_some()
            {
                return Err(err("volume is attached"));
            }
            if volume_referenced_by_cells(base, &dir)? {
                return Err(err("volume is attached to an active cell"));
            }
            if is_path_mounted(&dir)? {
                return Err(err("volume is currently mounted"));
            }
            fs::remove_dir_all(&dir)?;
            if manifest_path.symlink_metadata().is_ok() {
                let _ = fs::remove_file(&manifest_path);
            }
            File::open(&shared_dir)?.sync_all()?;
            return Ok(json!({
                "volume_id": spec.volume_id,
                "removed": true,
            }));
        }
    }

    Err(err("volume not found"))
}

struct HashingWriter<'a, W: Write> {
    inner: &'a mut W,
    hasher: Sha256,
    written: u64,
}

impl<'a, W: Write> HashingWriter<'a, W> {
    fn new(inner: &'a mut W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            written: 0,
        }
    }

    fn write_all_hashed(&mut self, buf: &[u8]) -> io::Result<()> {
        self.inner.write_all(buf)?;
        self.hasher.update(buf);
        self.written = self
            .written
            .checked_add(buf.len() as u64)
            .ok_or_else(|| err("archive size overflow"))?;
        Ok(())
    }

    fn finish(self) -> (String, u64) {
        (format!("{:x}", self.hasher.finalize()), self.written)
    }
}

fn next_data_region(file: &File, offset: u64, file_len: u64) -> Option<(u64, u64)> {
    if offset >= file_len {
        return None;
    }
    let off_i64 = i64::try_from(offset).ok()?;
    match lseek(file, off_i64, Whence::SeekData) {
        Ok(data_start) => {
            let ds = u64::try_from(data_start).ok()?;
            if ds >= file_len {
                return None;
            }
            let hole_start = match lseek(file, data_start, Whence::SeekHole) {
                Ok(h) => u64::try_from(h).ok().unwrap_or(file_len).min(file_len),
                Err(_) => file_len,
            };
            Some((ds, hole_start))
        }
        Err(nix::errno::Errno::ENXIO) => None,
        Err(_) => Some((offset, file_len)),
    }
}

fn archive_sparse_file<W: Write>(src: &Path, out: &mut HashingWriter<'_, W>) -> io::Result<u64> {
    let meta = src.symlink_metadata()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(err("unsafe snapshot source file"));
    }
    let logical_size = meta.len();
    out.write_all_hashed(SNAP_MAGIC)?;
    out.write_all_hashed(b"F")?;
    out.write_all_hashed(&logical_size.to_be_bytes())?;

    let mut input = File::open(src)?;
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut cursor = 0u64;
    while let Some((data_start, hole_start)) = next_data_region(&input, cursor, logical_size) {
        // Align down to CHUNK_SIZE boundary for deterministic chunking regardless of fs block size.
        let mut pos = data_start - (data_start % CHUNK_SIZE as u64);
        let end = hole_start.min(logical_size);
        input.seek(SeekFrom::Start(pos))?;
        while pos < end {
            let want = ((end - pos).min(CHUNK_SIZE as u64)) as usize;
            let mut filled = 0;
            while filled < want {
                let n = input.read(&mut buf[filled..want])?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            if filled == 0 {
                break;
            }
            let slice = &buf[..filled];
            if slice.iter().any(|&b| b != 0) {
                out.write_all_hashed(&pos.to_be_bytes())?;
                out.write_all_hashed(&(filled as u32).to_be_bytes())?;
                out.write_all_hashed(slice)?;
            }
            pos += filled as u64;
        }
        cursor = end;
    }

    out.write_all_hashed(&EXTENT_EOF.to_be_bytes())?;
    out.write_all_hashed(&0u32.to_be_bytes())?;
    Ok(logical_size)
}

fn collect_dir_entries(
    root: &Path,
    rel: &Path,
    out: &mut Vec<(String, bool, u32)>,
) -> io::Result<()> {
    let dir = if rel.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    };
    let mut names = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name
            .to_str()
            .ok_or_else(|| err("non-utf8 entry in shared volume"))?
            .to_owned();
        names.push(name_str);
    }
    names.sort();

    for name in names {
        if out.len() >= MAX_ARCHIVE_ENTRIES {
            return Err(err("shared volume exceeds maximum snapshot entry count"));
        }
        let child_rel = if rel.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel.join(&name)
        };
        let child_full = root.join(&child_rel);
        let meta = child_full.symlink_metadata()?;
        if meta.file_type().is_symlink() {
            return Err(err("symlinks are forbidden inside shared volume snapshots"));
        }
        let rel_str = child_rel
            .to_str()
            .ok_or_else(|| err("non-utf8 relative path"))?
            .to_owned();
        if rel_str.len() > MAX_REL_PATH_LEN {
            return Err(err("relative path exceeds snapshot limit"));
        }
        let mode = meta.mode() & 0o777;
        if meta.is_dir() {
            out.push((rel_str, true, mode));
            collect_dir_entries(root, &child_rel, out)?;
        } else if meta.is_file() {
            out.push((rel_str, false, mode));
        } else {
            return Err(err(
                "special files are forbidden in shared volume snapshots",
            ));
        }
    }
    Ok(())
}

fn archive_shared_dir<W: Write>(root: &Path, out: &mut HashingWriter<'_, W>) -> io::Result<()> {
    let meta = root.symlink_metadata()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(err("unsafe snapshot source directory"));
    }
    let mut entries = Vec::new();
    collect_dir_entries(root, Path::new(""), &mut entries)?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    out.write_all_hashed(SNAP_MAGIC)?;
    out.write_all_hashed(b"D")?;
    let mut buf = vec![0u8; CHUNK_SIZE];
    for (rel_path, is_dir, mode) in entries {
        let path_bytes = rel_path.as_bytes();
        out.write_all_hashed(&[if is_dir { b'd' } else { b'f' }])?;
        out.write_all_hashed(&(path_bytes.len() as u32).to_be_bytes())?;
        out.write_all_hashed(path_bytes)?;
        out.write_all_hashed(&mode.to_be_bytes())?;
        if !is_dir {
            let full = root.join(&rel_path);
            let fmeta = full.symlink_metadata()?;
            if fmeta.file_type().is_symlink() || !fmeta.is_file() {
                return Err(err("file changed during snapshot"));
            }
            let flen = fmeta.len();
            out.write_all_hashed(&flen.to_be_bytes())?;
            let mut f = File::open(&full)?;
            let mut remaining = flen;
            while remaining > 0 {
                let want = remaining.min(CHUNK_SIZE as u64) as usize;
                f.read_exact(&mut buf[..want])?;
                out.write_all_hashed(&buf[..want])?;
                remaining -= want as u64;
            }
        }
    }
    out.write_all_hashed(b"E")?;
    Ok(())
}

pub(super) fn vol_snapshot(base: &Path, spec_json: &str) -> io::Result<Value> {
    let spec: VolSnapshotSpec = parse_spec(spec_json)?;
    if !valid_slug(&spec.snapshot_id) {
        return Err(err("invalid snapshot_id"));
    }
    if !valid_volume_id(&spec.volume_id) {
        return Err(err("invalid volume_id"));
    }
    if let Some(target) = &spec.s3_target
        && !target.valid()
    {
        return Err(err("invalid s3_target metadata"));
    }

    let snaps_dir = ensure_subdir(base, "snapshots", 0o700)?;
    let snap_path = snaps_dir.join(format!("{}.snap", spec.snapshot_id));
    let manifest_path = snaps_dir.join(format!("{}.snap.json", spec.snapshot_id));
    if snap_path.symlink_metadata().is_ok() || manifest_path.symlink_metadata().is_ok() {
        return Err(err("snapshot already exists"));
    }

    let (src_path, is_rwo, vol_manifest) = if let Some(volumes_dir) =
        check_existing_subdir(base, "volumes")?
        && volumes_dir
            .join(format!("{}.img", spec.volume_id))
            .symlink_metadata()
            .is_ok()
    {
        let img = volumes_dir.join(format!("{}.img", spec.volume_id));
        let m =
            load_volume_manifest(&volumes_dir.join(format!("{}.manifest.json", spec.volume_id)))?;
        (img, true, m)
    } else if let Some(shared_dir) = check_existing_subdir(base, "shared")?
        && shared_dir.join(&spec.volume_id).symlink_metadata().is_ok()
    {
        let dir = shared_dir.join(&spec.volume_id);
        let m =
            load_volume_manifest(&shared_dir.join(format!("{}.manifest.json", spec.volume_id)))?;
        (dir, false, m)
    } else {
        return Err(err("source volume not found"));
    };

    let tmp_snap = snaps_dir.join(format!(".{}.snap.tmp", spec.snapshot_id));
    if tmp_snap.symlink_metadata().is_ok() {
        let _ = fs::remove_file(&tmp_snap);
    }

    let archive_result: io::Result<(String, u64, u64)> = (|| {
        let mut out_file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_snap)?;
        let mut writer = HashingWriter::new(&mut out_file);
        let logical_size = if is_rwo {
            archive_sparse_file(&src_path, &mut writer)?
        } else {
            archive_shared_dir(&src_path, &mut writer)?;
            vol_manifest
                .as_ref()
                .map(|m| m.size_gib.saturating_mul(GIB))
                .unwrap_or(GIB)
        };
        let (digest, size_bytes) = writer.finish();
        out_file.sync_all()?;
        drop(out_file);
        fs::set_permissions(&tmp_snap, Permissions::from_mode(0o600))?;
        fs::rename(&tmp_snap, &snap_path)?;
        File::open(&snaps_dir)?.sync_all()?;
        Ok((digest, size_bytes, logical_size))
    })();

    let (sha256, size_bytes, logical_size) = match archive_result {
        Ok(res) => res,
        Err(e) => {
            let _ = fs::remove_file(&tmp_snap);
            return Err(e);
        }
    };

    let size_gib = vol_manifest
        .as_ref()
        .map(|m| m.size_gib)
        .unwrap_or_else(|| logical_size.div_ceil(GIB).clamp(MIN_SIZE_GIB, MAX_SIZE_GIB));
    let pool_id = vol_manifest
        .as_ref()
        .map(|m| m.pool_id.clone())
        .unwrap_or_else(|| "default".to_owned());
    let access_mode = vol_manifest
        .as_ref()
        .map(|m| m.access_mode.clone())
        .unwrap_or_else(|| if is_rwo { "rwo" } else { "rwx" }.to_owned());
    let snap_path_str = snap_path
        .to_str()
        .ok_or_else(|| err("non-utf8 snapshot path"))?
        .to_owned();

    let manifest = SnapshotManifest {
        snapshot_id: spec.snapshot_id.clone(),
        volume_id: spec.volume_id.clone(),
        pool_id,
        access_mode,
        size_gib,
        size_bytes,
        sha256: sha256.clone(),
        path: snap_path_str.clone(),
        s3_target: spec.s3_target.clone(),
    };
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    write_atomic_bytes(
        &snaps_dir,
        &format!("{}.snap.json", spec.snapshot_id),
        &manifest_bytes,
    )?;

    let mut receipt = json!({
        "snapshot_id": spec.snapshot_id,
        "volume_id": spec.volume_id,
        "size_bytes": size_bytes,
        "sha256": sha256,
        "path": snap_path_str,
    });
    if let Some(target) = spec.s3_target {
        receipt["s3_target"] = json!(target);
    }
    Ok(receipt)
}

pub(super) fn vol_snapshot_delete(base: &Path, spec_json: &str) -> io::Result<Value> {
    let spec: VolSnapshotDeleteSpec = parse_spec(spec_json)?;
    if !valid_slug(&spec.snapshot_id) {
        return Err(err("invalid snapshot_id"));
    }
    let Some(snaps_dir) = check_existing_subdir(base, "snapshots")? else {
        return Err(err("snapshot not found"));
    };
    let snap_path = snaps_dir.join(format!("{}.snap", spec.snapshot_id));
    let manifest_path = snaps_dir.join(format!("{}.snap.json", spec.snapshot_id));
    let meta = snap_path
        .symlink_metadata()
        .map_err(|_| err("snapshot not found"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(err("unsafe snapshot file"));
    }
    if snap_path.canonicalize()? != snap_path || !snap_path.starts_with(&snaps_dir) {
        return Err(err("snapshot path escape"));
    }
    fs::remove_file(&snap_path)?;
    if let Ok(mmeta) = manifest_path.symlink_metadata()
        && !mmeta.file_type().is_symlink()
        && mmeta.is_file()
    {
        let _ = fs::remove_file(&manifest_path);
    }
    File::open(&snaps_dir)?.sync_all()?;
    Ok(json!({
        "snapshot_id": spec.snapshot_id,
        "removed": true,
    }))
}

fn valid_archive_rel_path(rel: &str) -> bool {
    if rel.is_empty()
        || rel.len() > MAX_REL_PATH_LEN
        || rel.starts_with('/')
        || rel.ends_with('/')
        || rel.contains('\\')
        || rel.contains('\0')
        || rel.contains("//")
    {
        return false;
    }
    let p = Path::new(rel);
    let mut count = 0usize;
    for comp in p.components() {
        match comp {
            Component::Normal(s) => {
                if s.is_empty() {
                    return false;
                }
                count += 1;
            }
            _ => return false,
        }
    }
    count > 0
}

fn read_u64_be(r: &mut impl Read) -> io::Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_be_bytes(b))
}

fn read_u32_be(r: &mut impl Read) -> io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_be_bytes(b))
}

fn restore_sparse_file(input: &mut File, dst: &Path, expected_size_gib: u64) -> io::Result<u64> {
    let logical_size = read_u64_be(input)?;
    let max_bytes = MAX_SIZE_GIB
        .checked_mul(GIB)
        .ok_or_else(|| err("size overflow"))?;
    if logical_size == 0 || logical_size > max_bytes {
        return Err(err("invalid snapshot logical volume size"));
    }
    let expected_bytes = expected_size_gib.saturating_mul(GIB);
    if expected_bytes > 0 && logical_size != expected_bytes {
        return Err(err("snapshot logical size does not match manifest"));
    }

    let mut out = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(dst)?;
    out.set_len(logical_size)?;
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let offset = read_u64_be(input)?;
        let len = read_u32_be(input)?;
        if offset == EXTENT_EOF && len == 0 {
            break;
        }
        if len as usize > CHUNK_SIZE {
            return Err(err("corrupt snapshot extent length"));
        }
        let end = offset
            .checked_add(u64::from(len))
            .ok_or_else(|| err("snapshot extent overflow"))?;
        if end > logical_size {
            return Err(err("snapshot extent out of bounds"));
        }
        input.read_exact(&mut buf[..len as usize])?;
        out.seek(SeekFrom::Start(offset))?;
        out.write_all(&buf[..len as usize])?;
    }
    out.sync_all()?;
    drop(out);
    fs::set_permissions(dst, Permissions::from_mode(0o600))?;
    Ok(logical_size)
}

fn restore_shared_dir(input: &mut File, dst_dir: &Path, dir_mode: u32) -> io::Result<()> {
    fs::DirBuilder::new().mode(dir_mode).create(dst_dir)?;
    fs::set_permissions(dst_dir, Permissions::from_mode(dir_mode))?;
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut entries_restored = 0usize;
    loop {
        let mut kind = [0u8; 1];
        input.read_exact(&mut kind)?;
        match kind[0] {
            b'E' => break,
            b'd' | b'f' => {
                entries_restored += 1;
                if entries_restored > MAX_ARCHIVE_ENTRIES {
                    return Err(err("snapshot exceeds maximum entry count"));
                }
                let path_len = read_u32_be(input)? as usize;
                if path_len == 0 || path_len > MAX_REL_PATH_LEN {
                    return Err(err("invalid archive entry path length"));
                }
                let mut path_bytes = vec![0u8; path_len];
                input.read_exact(&mut path_bytes)?;
                let rel = std::str::from_utf8(&path_bytes)
                    .map_err(|_| err("invalid utf-8 archive entry path"))?;
                if !valid_archive_rel_path(rel) {
                    return Err(err("archive entry path traversal refused"));
                }
                let mode = read_u32_be(input)? & 0o777;
                let target = dst_dir.join(rel);
                // Ensure every parent prefix is confined and not a symlink.
                let mut cur = dst_dir.to_path_buf();
                if let Some(parent) = Path::new(rel).parent() {
                    for comp in parent.components() {
                        cur.push(comp);
                        if let Ok(meta) = cur.symlink_metadata()
                            && (meta.file_type().is_symlink() || !meta.is_dir())
                        {
                            return Err(err("archive parent symlink escape refused"));
                        }
                    }
                }
                if kind[0] == b'd' {
                    fs::DirBuilder::new().mode(mode).create(&target)?;
                    fs::set_permissions(&target, Permissions::from_mode(mode))?;
                } else {
                    let flen = read_u64_be(input)?;
                    let mut f = OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .mode(mode)
                        .open(&target)?;
                    let mut remaining = flen;
                    while remaining > 0 {
                        let want = remaining.min(CHUNK_SIZE as u64) as usize;
                        input.read_exact(&mut buf[..want])?;
                        f.write_all(&buf[..want])?;
                        remaining -= want as u64;
                    }
                    f.sync_all()?;
                    drop(f);
                    fs::set_permissions(&target, Permissions::from_mode(mode))?;
                }
            }
            _ => return Err(err("corrupt snapshot directory archive tag")),
        }
    }
    Ok(())
}

pub(super) fn vol_restore(base: &Path, spec_json: &str) -> io::Result<Value> {
    let spec: VolRestoreSpec = parse_spec(spec_json)?;
    if !valid_slug(&spec.snapshot_id) {
        return Err(err("invalid snapshot_id"));
    }
    if !valid_volume_id(&spec.target_volume_id) {
        return Err(err("invalid target_volume_id"));
    }
    if let Some(exp) = spec.expected_sha256.as_deref()
        && !valid_sha256(exp)
    {
        return Err(err("invalid expected_sha256"));
    }
    if let Some(pool) = spec.pool_id.as_deref()
        && !valid_slug(pool)
    {
        return Err(err("invalid pool_id"));
    }

    let snaps_dir = check_existing_subdir(base, "snapshots")?
        .ok_or_else(|| err("snapshot directory not found"))?;
    let snap_path = snaps_dir.join(format!("{}.snap", spec.snapshot_id));
    let manifest_path = snaps_dir.join(format!("{}.snap.json", spec.snapshot_id));

    let snap_meta = snap_path
        .symlink_metadata()
        .map_err(|_| err("snapshot archive not found"))?;
    if snap_meta.file_type().is_symlink() || !snap_meta.is_file() {
        return Err(err("unsafe snapshot archive"));
    }
    if snap_path.canonicalize()? != snap_path || !snap_path.starts_with(&snaps_dir) {
        return Err(err("snapshot archive path escape"));
    }

    let manifest = load_snapshot_manifest(&manifest_path)?
        .ok_or_else(|| err("snapshot manifest not found"))?;
    if manifest.snapshot_id != spec.snapshot_id {
        return Err(err("snapshot manifest identity mismatch"));
    }
    if let Some(exp) = spec.expected_sha256.as_deref()
        && exp != manifest.sha256
    {
        return Err(err("snapshot sha256 does not match expected digest"));
    }

    // Always verify the full archive SHA-256 BEFORE touching any target path.
    let actual_sha256 = sha256_file(&snap_path)?;
    if actual_sha256 != manifest.sha256 {
        return Err(err("snapshot sha256 verification failed: tampered archive"));
    }
    if let Some(exp) = spec.expected_sha256.as_deref()
        && actual_sha256 != exp
    {
        return Err(err("snapshot sha256 verification failed"));
    }

    let volumes_dir = ensure_subdir(base, "volumes", 0o700)?;
    let shared_dir = ensure_subdir(base, "shared", 0o750)?;
    let rwo_target = volumes_dir.join(format!("{}.img", spec.target_volume_id));
    let shared_target = shared_dir.join(&spec.target_volume_id);
    if rwo_target.symlink_metadata().is_ok() || shared_target.symlink_metadata().is_ok() {
        return Err(err("target volume already exists"));
    }

    let mut input = File::open(&snap_path)?;
    let mut magic = [0u8; 11];
    input.read_exact(&mut magic)?;
    if &magic != SNAP_MAGIC {
        return Err(err("invalid snapshot archive magic"));
    }
    let mut kind = [0u8; 1];
    input.read_exact(&mut kind)?;

    let (target_path, manifest_dir, access_mode) = match kind[0] {
        b'F' => {
            if manifest.access_mode != "rwo" {
                return Err(err("snapshot kind/access_mode mismatch"));
            }
            let tmp_img = volumes_dir.join(format!(".{}.img.tmp", spec.target_volume_id));
            if tmp_img.symlink_metadata().is_ok() {
                let _ = fs::remove_file(&tmp_img);
            }
            let res = restore_sparse_file(&mut input, &tmp_img, manifest.size_gib).and_then(|_| {
                fs::rename(&tmp_img, &rwo_target)?;
                File::open(&volumes_dir)?.sync_all()
            });
            if let Err(e) = res {
                let _ = fs::remove_file(&tmp_img);
                return Err(e);
            }
            (rwo_target, volumes_dir, "rwo".to_owned())
        }
        b'D' => {
            if !matches!(manifest.access_mode.as_str(), "rwx" | "rox") {
                return Err(err("snapshot kind/access_mode mismatch"));
            }
            let dir_mode = if manifest.access_mode == "rwx" {
                0o750
            } else {
                0o700
            };
            let tmp_dir = shared_dir.join(format!(".{}.tmp", spec.target_volume_id));
            if tmp_dir.symlink_metadata().is_ok() {
                let _ = fs::remove_dir_all(&tmp_dir);
            }
            let res = restore_shared_dir(&mut input, &tmp_dir, dir_mode).and_then(|_| {
                fs::rename(&tmp_dir, &shared_target)?;
                File::open(&shared_dir)?.sync_all()
            });
            if let Err(e) = res {
                let _ = fs::remove_dir_all(&tmp_dir);
                return Err(e);
            }
            (shared_target, shared_dir, manifest.access_mode.clone())
        }
        _ => return Err(err("unknown snapshot archive kind")),
    };

    let pool_id = spec.pool_id.unwrap_or(manifest.pool_id);
    let path_str = target_path
        .to_str()
        .ok_or_else(|| err("non-utf8 restored volume path"))?
        .to_owned();
    let vol_manifest = VolumeManifest {
        volume_id: spec.target_volume_id.clone(),
        pool_id,
        size_gib: manifest.size_gib,
        access_mode: access_mode.clone(),
        path: path_str.clone(),
        uid: None,
        gid: None,
        attached_to: None,
        state: Some("available".to_owned()),
    };
    let manifest_bytes = serde_json::to_vec(&vol_manifest)?;
    let sha256_manifest = sha256_hex(&manifest_bytes);
    write_atomic_bytes(
        &manifest_dir,
        &format!("{}.manifest.json", spec.target_volume_id),
        &manifest_bytes,
    )?;

    Ok(json!({
        "snapshot_id": spec.snapshot_id,
        "volume_id": spec.target_volume_id,
        "path": path_str,
        "size_gib": manifest.size_gib,
        "access_mode": access_mode,
        "sha256": actual_sha256,
        "sha256_manifest": sha256_manifest,
    }))
}

fn entry_size_bytes(path: &Path) -> u64 {
    let Ok(meta) = path.symlink_metadata() else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        // Prefer actual allocated blocks when non-zero; otherwise logical length.
        let allocated = meta.blocks().saturating_mul(512);
        return if allocated > 0 { allocated } else { meta.len() };
    }
    if meta.is_dir() {
        let mut total = 0u64;
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                total = total.saturating_add(entry_size_bytes(&entry.path()));
            }
        }
        return total;
    }
    0
}

fn bytes_to_mib_at_least_one(bytes: u64) -> u64 {
    bytes.div_ceil(MIB).max(1)
}

fn push_orphan(list: &mut Vec<OrphanEntry>, path: &Path, reason: &str, truncated: &mut bool) {
    if list.len() >= MAX_ORPHAN_RESULTS {
        *truncated = true;
        return;
    }
    let Some(path_str) = path.to_str() else {
        return;
    };
    let size_mib = bytes_to_mib_at_least_one(entry_size_bytes(path));
    list.push(OrphanEntry {
        path: path_str.to_owned(),
        size_mib,
        reason: reason.to_owned(),
    });
}

fn active_cell_dir(dir: &Path) -> bool {
    let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    name.starts_with("c-")
        && !dir.join("deleting").exists()
        && dir.join("record.json").is_file()
        && dir.join("id").is_file()
}

pub(super) fn orphan_scan(base: &Path) -> io::Result<Value> {
    let base = verify_base(base)?;
    let mut orphans = Vec::new();
    let mut truncated = false;

    // 1. Scan $BASE/cells
    if let Some(cells_dir) = check_existing_subdir(&base, "cells")? {
        let mut names = Vec::new();
        for entry in fs::read_dir(&cells_dir)? {
            let entry = entry?;
            names.push(entry.file_name());
        }
        names.sort();
        for name in names {
            let path = cells_dir.join(&name);
            let Ok(meta) = path.symlink_metadata() else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let n = name.to_string_lossy();
            if n.starts_with("gc-") || n.starts_with("new-") || n.ends_with(".tmp") {
                push_orphan(&mut orphans, &path, "incomplete_delete", &mut truncated);
            } else if meta.is_dir() && active_cell_dir(&path) {
                continue;
            } else if meta.is_dir() && path.join("deleting").exists() {
                push_orphan(&mut orphans, &path, "incomplete_delete", &mut truncated);
            } else {
                push_orphan(&mut orphans, &path, "unreferenced", &mut truncated);
            }
        }
    }

    // 2. Scan $BASE/volumes
    if let Some(volumes_dir) = check_existing_subdir(&base, "volumes")? {
        let mut active_imgs = BTreeSet::new();
        let mut quarantined_imgs = BTreeSet::new();
        let mut deleting_imgs = BTreeSet::new();
        let mut names = Vec::new();
        for entry in fs::read_dir(&volumes_dir)? {
            let entry = entry?;
            names.push(entry.file_name());
        }
        names.sort();
        for name in &names {
            let n = name.to_string_lossy();
            if let Some(vol_id) = n.strip_suffix(".manifest.json")
                && valid_volume_id(vol_id)
                && let Ok(Some(m)) = load_volume_manifest(&volumes_dir.join(name))
                && m.volume_id == vol_id
                && m.access_mode == "rwo"
            {
                let img_name = format!("{vol_id}.img");
                match m.state.as_deref() {
                    Some("quarantined") => {
                        quarantined_imgs.insert(img_name);
                    }
                    Some("deleting") => {
                        deleting_imgs.insert(img_name);
                    }
                    _ => {
                        active_imgs.insert(img_name);
                    }
                }
            }
        }
        for name in names {
            let n = name.to_string_lossy();
            let path = volumes_dir.join(&name);
            let Ok(meta) = path.symlink_metadata() else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if n.ends_with(".tmp") || n.starts_with("gc-") || n.starts_with("new-") {
                push_orphan(&mut orphans, &path, "incomplete_delete", &mut truncated);
            } else if n.ends_with(".manifest.json") {
                if let Some(vol_id) = n.strip_suffix(".manifest.json")
                    && !volumes_dir.join(format!("{vol_id}.img")).is_file()
                {
                    push_orphan(&mut orphans, &path, "unreferenced", &mut truncated);
                }
            } else if active_imgs.contains(n.as_ref()) {
                continue;
            } else if quarantined_imgs.contains(n.as_ref()) {
                push_orphan(&mut orphans, &path, "quarantined", &mut truncated);
            } else if deleting_imgs.contains(n.as_ref()) {
                push_orphan(&mut orphans, &path, "incomplete_delete", &mut truncated);
            } else {
                push_orphan(&mut orphans, &path, "unreferenced", &mut truncated);
            }
        }
    }

    // 3. Scan $BASE/shared
    if let Some(shared_dir) = check_existing_subdir(&base, "shared")? {
        let mut active_dirs = BTreeSet::new();
        let mut quarantined_dirs = BTreeSet::new();
        let mut deleting_dirs = BTreeSet::new();
        let mut names = Vec::new();
        for entry in fs::read_dir(&shared_dir)? {
            let entry = entry?;
            names.push(entry.file_name());
        }
        names.sort();
        for name in &names {
            let n = name.to_string_lossy();
            if let Some(vol_id) = n.strip_suffix(".manifest.json")
                && valid_volume_id(vol_id)
                && let Ok(Some(m)) = load_volume_manifest(&shared_dir.join(name))
                && m.volume_id == vol_id
                && matches!(m.access_mode.as_str(), "rwx" | "rox")
            {
                match m.state.as_deref() {
                    Some("quarantined") => {
                        quarantined_dirs.insert(vol_id.to_owned());
                    }
                    Some("deleting") => {
                        deleting_dirs.insert(vol_id.to_owned());
                    }
                    _ => {
                        active_dirs.insert(vol_id.to_owned());
                    }
                }
            }
        }
        for name in names {
            let n = name.to_string_lossy();
            let path = shared_dir.join(&name);
            let Ok(meta) = path.symlink_metadata() else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if n.ends_with(".tmp") || n.starts_with("gc-") || n.starts_with("new-") {
                push_orphan(&mut orphans, &path, "incomplete_delete", &mut truncated);
            } else if n.ends_with(".manifest.json") {
                if let Some(vol_id) = n.strip_suffix(".manifest.json")
                    && !shared_dir.join(vol_id).is_dir()
                {
                    push_orphan(&mut orphans, &path, "unreferenced", &mut truncated);
                }
            } else if active_dirs.contains(n.as_ref()) {
                continue;
            } else if quarantined_dirs.contains(n.as_ref()) {
                push_orphan(&mut orphans, &path, "quarantined", &mut truncated);
            } else if deleting_dirs.contains(n.as_ref()) {
                push_orphan(&mut orphans, &path, "incomplete_delete", &mut truncated);
            } else {
                push_orphan(&mut orphans, &path, "unreferenced", &mut truncated);
            }
        }
    }

    // 4. Scan $BASE/snapshots
    if let Some(snaps_dir) = check_existing_subdir(&base, "snapshots")? {
        let mut active_snaps = BTreeSet::new();
        let mut names = Vec::new();
        for entry in fs::read_dir(&snaps_dir)? {
            let entry = entry?;
            names.push(entry.file_name());
        }
        names.sort();
        for name in &names {
            let n = name.to_string_lossy();
            if let Some(snap_id) = n.strip_suffix(".snap.json")
                && valid_slug(snap_id)
                && let Ok(Some(m)) = load_snapshot_manifest(&snaps_dir.join(name))
                && m.snapshot_id == snap_id
            {
                active_snaps.insert(format!("{snap_id}.snap"));
            }
        }
        for name in names {
            let n = name.to_string_lossy();
            let path = snaps_dir.join(&name);
            let Ok(meta) = path.symlink_metadata() else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if n.ends_with(".tmp") || n.starts_with("gc-") || n.starts_with("new-") {
                push_orphan(&mut orphans, &path, "incomplete_delete", &mut truncated);
            } else if n.ends_with(".snap.json") {
                if let Some(snap_id) = n.strip_suffix(".snap.json")
                    && !snaps_dir.join(format!("{snap_id}.snap")).is_file()
                {
                    push_orphan(&mut orphans, &path, "unreferenced", &mut truncated);
                }
            } else if active_snaps.contains(n.as_ref()) {
                continue;
            } else if meta.is_dir() && path.join("record.json").is_file() {
                // Legacy managed Cell snapshot directory with valid record.json.
                continue;
            } else {
                push_orphan(&mut orphans, &path, "unreferenced", &mut truncated);
            }
        }
    }

    orphans.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(json!({
        "orphans": orphans,
        "truncated": truncated,
    }))
}

fn valid_reclaim_path_syntax(raw: &str) -> bool {
    if raw.is_empty()
        || raw.len() > MAX_ORPHAN_PATH_LEN
        || !raw.starts_with('/')
        || raw.ends_with('/')
        || raw.contains("..")
        || raw.contains("//")
        || raw.contains('\0')
    {
        return false;
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b':'))
    {
        return false;
    }
    raw[1..]
        .split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn path_is_referenced(root: &Path, target: &Path) -> io::Result<bool> {
    let Ok(rel) = target.strip_prefix(root) else {
        return Ok(true);
    };
    let parts: Vec<&str> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    // Never allow deleting top-level store entries or reserved directories/files.
    if parts.is_empty() {
        return Ok(true);
    }
    if parts.len() == 1
        && matches!(
            parts[0],
            "cells"
                | "volumes"
                | "shared"
                | "snapshots"
                | "volume"
                | "lock"
                | "drain"
                | "assets"
                | "wg-mesh"
                | "secret-check.json"
                | "agent-snapshot"
        )
    {
        return Ok(true);
    }
    match parts.as_slice() {
        ["volumes", file] => {
            if let Some(vol_id) = file.strip_suffix(".img") {
                let mpath = root.join("volumes").join(format!("{vol_id}.manifest.json"));
                if let Ok(Some(m)) = load_volume_manifest(&mpath)
                    && m.volume_id == vol_id
                    && !matches!(m.state.as_deref(), Some("quarantined" | "deleting"))
                {
                    return Ok(true);
                }
            }
            if let Some(vol_id) = file.strip_suffix(".manifest.json")
                && root.join("volumes").join(format!("{vol_id}.img")).is_file()
            {
                return Ok(true);
            }
        }
        ["shared", entry, ..] => {
            if let Some(vol_id) = entry.strip_suffix(".manifest.json") {
                if root.join("shared").join(vol_id).is_dir() {
                    return Ok(true);
                }
            } else {
                let mpath = root.join("shared").join(format!("{entry}.manifest.json"));
                if let Ok(Some(m)) = load_volume_manifest(&mpath)
                    && m.volume_id == *entry
                    && !matches!(m.state.as_deref(), Some("quarantined" | "deleting"))
                {
                    return Ok(true);
                }
            }
        }
        ["snapshots", entry, ..] => {
            if let Some(snap_id) = entry.strip_suffix(".snap") {
                let mpath = root.join("snapshots").join(format!("{snap_id}.snap.json"));
                if let Ok(Some(m)) = load_snapshot_manifest(&mpath)
                    && m.snapshot_id == snap_id
                {
                    return Ok(true);
                }
            } else if let Some(snap_id) = entry.strip_suffix(".snap.json") {
                if root
                    .join("snapshots")
                    .join(format!("{snap_id}.snap"))
                    .is_file()
                {
                    return Ok(true);
                }
            } else if root
                .join("snapshots")
                .join(entry)
                .join("record.json")
                .is_file()
            {
                return Ok(true);
            }
        }
        ["cells", cell_name, ..] => {
            let cell_dir = root.join("cells").join(cell_name);
            if active_cell_dir(&cell_dir) {
                return Ok(true);
            }
        }
        [cell_name, ..] if cell_name.starts_with("c-") => {
            let cell_dir = root.join(cell_name);
            if active_cell_dir(&cell_dir) {
                return Ok(true);
            }
        }
        _ => {}
    }
    Ok(false)
}

pub(super) fn orphan_reclaim(base: &Path, raw_path: &str) -> io::Result<Value> {
    let base = verify_base(base)?;
    if !valid_reclaim_path_syntax(raw_path) {
        return Err(err("invalid orphan reclaim path"));
    }
    let target = Path::new(raw_path);

    let mut allowed_roots = vec![base.clone()];
    for fixed in ["/var/lib/cells", "/srv/cells"] {
        let p = PathBuf::from(fixed);
        if p != base {
            allowed_roots.push(p);
        }
    }

    let matched_root = allowed_roots
        .into_iter()
        .find(|root| target.starts_with(root) && target != root.as_path())
        .ok_or_else(|| err("orphan reclaim path outside confined storage roots"))?;

    // Verify no symlink components exist anywhere from root down to target.
    let rel = target
        .strip_prefix(&matched_root)
        .map_err(|_| err("orphan reclaim confinement error"))?;
    let mut cur = matched_root.clone();
    let root_meta = matched_root
        .symlink_metadata()
        .map_err(|_| err("storage root unavailable"))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(err("unsafe storage root"));
    }
    let root_canon = matched_root.canonicalize()?;
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                let meta = cur
                    .symlink_metadata()
                    .map_err(|_| err("orphan path not found"))?;
                if meta.file_type().is_symlink() {
                    return Err(err("symlink component refused during orphan reclaim"));
                }
            }
            _ => return Err(err("path traversal refused during orphan reclaim")),
        }
    }

    let parent = target
        .parent()
        .ok_or_else(|| err("invalid orphan parent path"))?;
    let parent_canon = parent.canonicalize()?;
    if !parent_canon.starts_with(&root_canon) {
        return Err(err("orphan parent escapes confined storage root"));
    }

    if path_is_referenced(&root_canon, target)? {
        return Err(err("refusing to reclaim referenced active storage path"));
    }
    if is_path_mounted(target)? {
        return Err(err("refusing to reclaim mounted path"));
    }

    let meta = target.symlink_metadata()?;
    if meta.file_type().is_symlink() {
        return Err(err("refusing to reclaim symlink"));
    }
    if meta.is_file() {
        fs::remove_file(target)?;
    } else if meta.is_dir() {
        fs::remove_dir_all(target)?;
    } else {
        return Err(err("refusing to reclaim special file"));
    }
    let _ = File::open(parent).and_then(|d| d.sync_all());

    Ok(json!({
        "path": raw_path,
        "reclaimed": true,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempBase(PathBuf);

    impl TempBase {
        fn new(label: &str) -> io::Result<Self> {
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("cells-rc82-{label}-{}-{seq}", std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
            let canon = dir.canonicalize()?;
            Ok(Self(canon))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempBase {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn creates_and_deletes_rwo_sparse_volume_and_rwx_rox_directories() -> io::Result<()> {
        let base = TempBase::new("create-delete")?;

        // 1. RWO sparse ext4 volume
        let rwo_spec = json!({
            "volume_id": "vol-0123456789abcdef",
            "pool_id": "pool-nvme",
            "size_gib": 1,
            "access_mode": "rwo",
        })
        .to_string();
        let receipt = vol_create(base.path(), &rwo_spec)?;
        assert_eq!(receipt["volume_id"], "vol-0123456789abcdef");
        assert_eq!(receipt["size_gib"], 1);
        assert_eq!(receipt["access_mode"], "rwo");
        assert!(valid_sha256(receipt["sha256_manifest"].as_str().unwrap()));
        let rwo_path = PathBuf::from(receipt["path"].as_str().unwrap());
        assert_eq!(
            rwo_path,
            base.path().join("volumes/vol-0123456789abcdef.img")
        );
        let rwo_meta = rwo_path.symlink_metadata()?;
        assert!(rwo_meta.is_file());
        assert_eq!(rwo_meta.len(), GIB);
        assert_eq!(rwo_meta.mode() & 0o777, 0o600);

        // Duplicate create fails closed.
        assert!(vol_create(base.path(), &rwo_spec).is_err());

        // 2. RWX shared directory (0750)
        let rwx_spec = json!({
            "volume_id": "shared-team-data",
            "pool_id": "pool-shared",
            "size_gib": 10,
            "access_mode": "rwx",
        })
        .to_string();
        let rwx = vol_create(base.path(), &rwx_spec)?;
        let rwx_path = PathBuf::from(rwx["path"].as_str().unwrap());
        assert_eq!(rwx_path, base.path().join("shared/shared-team-data"));
        assert_eq!(rwx_path.symlink_metadata()?.mode() & 0o777, 0o750);

        // 3. ROX shared directory (0700)
        let rox_spec = json!({
            "volume_id": "readonly-models",
            "pool_id": "pool-shared",
            "size_gib": 5,
            "access_mode": "rox",
        })
        .to_string();
        let rox = vol_create(base.path(), &rox_spec)?;
        let rox_path = PathBuf::from(rox["path"].as_str().unwrap());
        assert_eq!(rox_path.symlink_metadata()?.mode() & 0o777, 0o700);

        // 4. Delete RWO and RWX cleanly.
        let del_rwo = vol_delete(
            base.path(),
            &json!({"volume_id": "vol-0123456789abcdef"}).to_string(),
        )?;
        assert_eq!(del_rwo["removed"], true);
        assert!(!rwo_path.exists());

        let del_rwx = vol_delete(
            base.path(),
            &json!({"volume_id": "shared-team-data", "access_mode": "rwx"}).to_string(),
        )?;
        assert_eq!(del_rwx["removed"], true);
        assert!(!rwx_path.exists());
        Ok(())
    }

    #[test]
    fn refuses_traversal_invalid_inputs_and_symlink_escapes() -> io::Result<()> {
        let base = TempBase::new("traversal")?;
        let outside = TempBase::new("outside")?;
        let secret_file = outside.path().join("secret.txt");
        fs::write(&secret_file, b"do not delete")?;

        // Invalid volume IDs, traversal, out-of-range sizes, invalid modes, root uid/gid.
        for bad_spec in [
            json!({"volume_id": "../escape", "pool_id": "pool-a", "size_gib": 1, "access_mode": "rwo"}),
            json!({"volume_id": "a/b", "pool_id": "pool-a", "size_gib": 1, "access_mode": "rwo"}),
            json!({"volume_id": "vol-ok", "pool_id": "../bad", "size_gib": 1, "access_mode": "rwo"}),
            json!({"volume_id": "vol-ok", "pool_id": "pool-a", "size_gib": 0, "access_mode": "rwo"}),
            json!({"volume_id": "vol-ok", "pool_id": "pool-a", "size_gib": 16385, "access_mode": "rwo"}),
            json!({"volume_id": "vol-ok", "pool_id": "pool-a", "size_gib": 1, "access_mode": "rwm"}),
            json!({"volume_id": "vol-ok", "pool_id": "pool-a", "size_gib": 1, "access_mode": "rwo", "uid": 0}),
            json!({"volume_id": "vol-ok", "pool_id": "pool-a", "size_gib": 1, "access_mode": "rwo", "gid": 0}),
            json!({"volume_id": "vol-ok", "pool_id": "pool-a", "size_gib": 1, "access_mode": "rwo", "extra": true}),
        ] {
            assert!(
                vol_create(base.path(), &bad_spec.to_string()).is_err(),
                "expected refusal for {bad_spec}"
            );
        }

        // Symlink inside volumes/ pointing outside must never be deleted by vol-delete or orphan-reclaim.
        let volumes_dir = ensure_subdir(base.path(), "volumes", 0o700)?;
        let evil_link = volumes_dir.join("evil-vol.img");
        symlink(&secret_file, &evil_link)?;
        assert!(vol_delete(base.path(), &json!({"volume_id": "evil-vol"}).to_string()).is_err());
        assert!(orphan_reclaim(base.path(), evil_link.to_str().unwrap()).is_err());
        assert!(secret_file.exists());

        // Path traversal on orphan-reclaim refused.
        let traversal_path = format!("{}/volumes/../../etc/passwd", base.path().display());
        assert!(orphan_reclaim(base.path(), &traversal_path).is_err());
        assert!(orphan_reclaim(base.path(), "/etc/passwd").is_err());
        assert!(
            orphan_reclaim(
                base.path(),
                outside.path().join("secret.txt").to_str().unwrap()
            )
            .is_err()
        );

        // Refuses deleting top-level reserved directories.
        assert!(orphan_reclaim(base.path(), volumes_dir.to_str().unwrap()).is_err());
        Ok(())
    }

    #[test]
    fn snapshot_and_restore_verify_sha256_and_refuse_tampering() -> io::Result<()> {
        let base = TempBase::new("snap-restore")?;

        // Test 1: RWO volume snapshot & restore + tamper refusal.
        let rwo_spec = json!({
            "volume_id": "vol-source-rwo",
            "pool_id": "pool-fast",
            "size_gib": 1,
            "access_mode": "rwo",
        })
        .to_string();
        let created = vol_create(base.path(), &rwo_spec)?;
        let img_path = PathBuf::from(created["path"].as_str().unwrap());

        // Write a deterministic sentinel pattern near the end of the sparse image.
        {
            let mut f = OpenOptions::new().write(true).open(&img_path)?;
            f.seek(SeekFrom::Start(GIB - 4096))?;
            f.write_all(b"RC82-STORAGE-SENTINEL-PAYLOAD")?;
            f.sync_all()?;
        }

        let snap_spec = json!({
            "snapshot_id": "snap-rwo-1",
            "volume_id": "vol-source-rwo",
            "s3_target": {
                "bucket": "cells-snapshots",
                "key": "prod/snap-rwo-1.snap",
                "endpoint": "https://s3.internal.bitop.dev",
                "region": "us-east",
            }
        })
        .to_string();
        let snap = vol_snapshot(base.path(), &snap_spec)?;
        let digest = snap["sha256"].as_str().unwrap().to_owned();
        assert!(valid_sha256(&digest));
        assert!(snap["size_bytes"].as_u64().unwrap() > 0);
        let snap_path = PathBuf::from(snap["path"].as_str().unwrap());
        assert_eq!(snap_path, base.path().join("snapshots/snap-rwo-1.snap"));

        // Restore with verified digest succeeds and preserves exact sentinel bytes.
        let restored = vol_restore(
            base.path(),
            &json!({
                "snapshot_id": "snap-rwo-1",
                "target_volume_id": "vol-restored-rwo",
                "expected_sha256": digest,
            })
            .to_string(),
        )?;
        assert_eq!(restored["volume_id"], "vol-restored-rwo");
        let restored_path = PathBuf::from(restored["path"].as_str().unwrap());
        assert_eq!(restored_path.symlink_metadata()?.len(), GIB);
        {
            let mut f = File::open(&restored_path)?;
            f.seek(SeekFrom::Start(GIB - 4096))?;
            let mut buf = [0u8; 29];
            f.read_exact(&mut buf)?;
            assert_eq!(&buf, b"RC82-STORAGE-SENTINEL-PAYLOAD");
        }

        // Wrong expected_sha256 refuses restore.
        assert!(
            vol_restore(
                base.path(),
                &json!({
                    "snapshot_id": "snap-rwo-1",
                    "target_volume_id": "vol-wrong-hash",
                    "expected_sha256": "0".repeat(64),
                })
                .to_string(),
            )
            .is_err()
        );
        assert!(!base.path().join("volumes/vol-wrong-hash.img").exists());

        // Tamper one byte in the snapshot archive -> restore MUST refuse!
        {
            let mut bytes = fs::read(&snap_path)?;
            let last = bytes.len() - 1;
            bytes[last] ^= 0xff;
            fs::write(&snap_path, &bytes)?;
        }
        assert!(
            vol_restore(
                base.path(),
                &json!({
                    "snapshot_id": "snap-rwo-1",
                    "target_volume_id": "vol-tampered",
                })
                .to_string(),
            )
            .is_err()
        );
        assert!(!base.path().join("volumes/vol-tampered.img").exists());

        // Test 2: RWX shared directory snapshot & restore preserves tree deterministically.
        let rwx_created = vol_create(
            base.path(),
            &json!({
                "volume_id": "shared-src",
                "pool_id": "pool-shared",
                "size_gib": 2,
                "access_mode": "rwx",
            })
            .to_string(),
        )?;
        let src_dir = PathBuf::from(rwx_created["path"].as_str().unwrap());
        fs::create_dir(src_dir.join("nested"))?;
        fs::write(src_dir.join("nested/hello.txt"), b"shared-rwx-content")?;

        let snap_rwx = vol_snapshot(
            base.path(),
            &json!({
                "snapshot_id": "snap-rwx-1",
                "volume_id": "shared-src",
            })
            .to_string(),
        )?;
        let restored_rwx = vol_restore(
            base.path(),
            &json!({
                "snapshot_id": "snap-rwx-1",
                "target_volume_id": "shared-dst",
                "expected_sha256": snap_rwx["sha256"].as_str().unwrap(),
            })
            .to_string(),
        )?;
        let dst_dir = PathBuf::from(restored_rwx["path"].as_str().unwrap());
        assert_eq!(
            fs::read(dst_dir.join("nested/hello.txt"))?,
            b"shared-rwx-content"
        );
        Ok(())
    }

    #[test]
    fn orphan_scan_and_reclaim_protect_active_and_remove_unreferenced() -> io::Result<()> {
        let base = TempBase::new("orphans")?;

        // Create an active RWX volume (must NOT be flagged as orphan or reclaimed).
        let active = vol_create(
            base.path(),
            &json!({
                "volume_id": "active-vol",
                "pool_id": "pool-a",
                "size_gib": 1,
                "access_mode": "rwx",
            })
            .to_string(),
        )?;
        let active_path = active["path"].as_str().unwrap().to_owned();

        // Create unreferenced files/dirs in volumes/, shared/, snapshots/, cells/.
        let volumes_dir = ensure_subdir(base.path(), "volumes", 0o700)?;
        let shared_dir = ensure_subdir(base.path(), "shared", 0o750)?;
        let snaps_dir = ensure_subdir(base.path(), "snapshots", 0o700)?;
        let cells_dir = ensure_subdir(base.path(), "cells", 0o700)?;

        let stray_img = volumes_dir.join("stray-disk.img");
        fs::write(&stray_img, vec![42u8; 4096])?;
        let partial_tmp = volumes_dir.join(".partial.img.tmp");
        fs::write(&partial_tmp, b"partial")?;
        let stray_shared = shared_dir.join("orphan-share");
        fs::create_dir(&stray_shared)?;
        fs::write(stray_shared.join("junk.bin"), b"junk")?;
        let stray_snap = snaps_dir.join("orphan.snap");
        fs::write(&stray_snap, b"broken-snap")?;
        let gc_cell = cells_dir.join("gc-c-deadbeef");
        fs::create_dir(&gc_cell)?;
        fs::write(gc_cell.join("scratch.ext4"), b"leftover")?;

        // Active cell under cells/ must NOT be flagged.
        let active_cell = cells_dir.join("c-0123456789abcdef0123456789abcdef");
        fs::create_dir(&active_cell)?;
        fs::write(active_cell.join("id"), "c-0123456789abcdef0123456789abcdef")?;
        fs::write(active_cell.join("record.json"), "{}")?;

        let scan = orphan_scan(base.path())?;
        assert_eq!(scan["truncated"], false);
        let found: Vec<(String, String)> = scan["orphans"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| {
                assert!(o["size_mib"].as_u64().unwrap() >= 1);
                (
                    o["path"].as_str().unwrap().to_owned(),
                    o["reason"].as_str().unwrap().to_owned(),
                )
            })
            .collect();

        assert!(found.contains(&(
            stray_img.to_str().unwrap().to_owned(),
            "unreferenced".into()
        )));
        assert!(found.contains(&(
            partial_tmp.to_str().unwrap().to_owned(),
            "incomplete_delete".into()
        )));
        assert!(found.contains(&(
            stray_shared.to_str().unwrap().to_owned(),
            "unreferenced".into()
        )));
        assert!(found.contains(&(
            stray_snap.to_str().unwrap().to_owned(),
            "unreferenced".into()
        )));
        assert!(found.contains(&(
            gc_cell.to_str().unwrap().to_owned(),
            "incomplete_delete".into()
        )));
        // Active entries MUST NOT appear in orphan list.
        assert!(!found.iter().any(|(p, _)| p == &active_path));
        assert!(
            !found
                .iter()
                .any(|(p, _)| p == active_cell.to_str().unwrap())
        );

        // Reclaiming active volume or active cell MUST be refused!
        assert!(orphan_reclaim(base.path(), &active_path).is_err());
        assert!(orphan_reclaim(base.path(), active_cell.to_str().unwrap()).is_err());

        // Reclaiming genuine orphans succeeds and removes them.
        let r1 = orphan_reclaim(base.path(), stray_img.to_str().unwrap())?;
        assert_eq!(r1["reclaimed"], true);
        assert!(!stray_img.exists());

        let r2 = orphan_reclaim(base.path(), stray_shared.to_str().unwrap())?;
        assert_eq!(r2["reclaimed"], true);
        assert!(!stray_shared.exists());

        let r3 = orphan_reclaim(base.path(), gc_cell.to_str().unwrap())?;
        assert_eq!(r3["reclaimed"], true);
        assert!(!gc_cell.exists());

        // Active volume and active cell remain completely untouched.
        assert!(Path::new(&active_path).is_dir());
        assert!(active_cell.is_dir());
        Ok(())
    }

    #[test]
    fn vol_delete_refuses_attached_volume() -> io::Result<()> {
        let base = TempBase::new("attached")?;
        let created = vol_create(
            base.path(),
            &json!({
                "volume_id": "vol-busy",
                "pool_id": "pool-a",
                "size_gib": 1,
                "access_mode": "rwo",
            })
            .to_string(),
        )?;
        let img_path = created["path"].as_str().unwrap();

        // Simulate an active cell referencing this volume in config.json.
        let cell_dir = base.path().join("c-0123456789abcdef0123456789abcdef");
        fs::create_dir(&cell_dir)?;
        fs::write(
            cell_dir.join("config.json"),
            json!({"drives": [{"path_on_host": img_path}]}).to_string(),
        )?;

        assert!(vol_delete(base.path(), &json!({"volume_id": "vol-busy"}).to_string()).is_err());
        assert!(Path::new(img_path).exists());

        // Remove active cell reference -> delete succeeds.
        fs::remove_dir_all(&cell_dir)?;
        let del = vol_delete(base.path(), &json!({"volume_id": "vol-busy"}).to_string())?;
        assert_eq!(del["removed"], true);
        Ok(())
    }

    #[test]
    fn managed_dispatch_routes_all_storage_dataplane_commands() -> io::Result<()> {
        let base = TempBase::new("dispatch")?;
        let created = super::super::dispatch(
            base.path(),
            &[
                "vol-create",
                &json!({
                    "volume_id": "vol-via-dispatch",
                    "pool_id": "pool-main",
                    "size_gib": 1,
                    "access_mode": "rwx",
                })
                .to_string(),
            ],
        )?;
        assert_eq!(created["volume_id"], "vol-via-dispatch");

        let snapped = super::super::dispatch(
            base.path(),
            &[
                "vol-snapshot",
                &json!({
                    "snapshot_id": "snap-dispatch",
                    "volume_id": "vol-via-dispatch",
                })
                .to_string(),
            ],
        )?;
        let sha = snapped["sha256"].as_str().unwrap().to_owned();

        let restored = super::super::dispatch(
            base.path(),
            &[
                "vol-restore",
                &json!({
                    "snapshot_id": "snap-dispatch",
                    "target_volume_id": "vol-restored-dispatch",
                    "expected_sha256": sha,
                })
                .to_string(),
            ],
        )?;
        assert_eq!(restored["volume_id"], "vol-restored-dispatch");

        let scan = super::super::dispatch(base.path(), &["orphan-scan"])?;
        assert_eq!(scan["orphans"].as_array().unwrap().len(), 0);

        let stray = base.path().join("volumes/untracked.img");
        fs::write(&stray, b"stray")?;
        let scan2 = super::super::dispatch(base.path(), &["orphan-scan"])?;
        assert_eq!(scan2["orphans"].as_array().unwrap().len(), 1);

        let reclaimed =
            super::super::dispatch(base.path(), &["orphan-reclaim", stray.to_str().unwrap()])?;
        assert_eq!(reclaimed["reclaimed"], true);

        let del1 = super::super::dispatch(
            base.path(),
            &[
                "vol-delete",
                &json!({"volume_id": "vol-via-dispatch"}).to_string(),
            ],
        )?;
        assert_eq!(del1["removed"], true);
        let del2 = super::super::dispatch(
            base.path(),
            &[
                "vol-delete",
                &json!({"volume_id": "vol-restored-dispatch"}).to_string(),
            ],
        )?;
        assert_eq!(del2["removed"], true);
        let del_snap = super::super::dispatch(
            base.path(),
            &[
                "vol-snapshot-delete",
                &json!({"snapshot_id": "snap-dispatch"}).to_string(),
            ],
        )?;
        assert_eq!(del_snap["removed"], true);
        Ok(())
    }

    #[test]
    fn vol_restore_refuses_archive_internal_path_traversal() -> io::Result<()> {
        let base = TempBase::new("archive-escape")?;
        let snaps_dir = ensure_subdir(base.path(), "snapshots", 0o700)?;
        let snap_path = snaps_dir.join("evil-snap.snap");

        // Build a malicious directory archive with matching SHA-256 whose entry attempts "../escape.txt".
        let mut payload = Vec::new();
        payload.extend_from_slice(SNAP_MAGIC);
        payload.push(b'D');
        payload.push(b'f');
        let bad_rel = b"../escape.txt";
        payload.extend_from_slice(&(bad_rel.len() as u32).to_be_bytes());
        payload.extend_from_slice(bad_rel);
        payload.extend_from_slice(&0o600u32.to_be_bytes());
        payload.extend_from_slice(&4u64.to_be_bytes());
        payload.extend_from_slice(b"pwn!");
        payload.push(b'E');
        fs::write(&snap_path, &payload)?;

        let sha = sha256_hex(&payload);
        let manifest = SnapshotManifest {
            snapshot_id: "evil-snap".into(),
            volume_id: "shared-src".into(),
            pool_id: "pool-a".into(),
            access_mode: "rwx".into(),
            size_gib: 1,
            size_bytes: payload.len() as u64,
            sha256: sha.clone(),
            path: snap_path.to_str().unwrap().into(),
            s3_target: None,
        };
        fs::write(
            snaps_dir.join("evil-snap.snap.json"),
            serde_json::to_vec(&manifest)?,
        )?;

        assert!(
            vol_restore(
                base.path(),
                &json!({
                    "snapshot_id": "evil-snap",
                    "target_volume_id": "target-safe",
                    "expected_sha256": sha,
                })
                .to_string(),
            )
            .is_err()
        );
        assert!(!base.path().join("shared/escape.txt").exists());
        assert!(!base.path().join("shared/target-safe").exists());
        Ok(())
    }
}
