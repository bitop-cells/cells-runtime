//! Worker local image cache synchronization, SHA-256 digest verification,
//! containerd OCI digest verification, inventory, and safe pruning (RC88).
//!
//! All cached artifacts and metadata files live strictly under `$BASE/images/`
//! with `0750` directory permissions and `0600` file permissions. Sync fails
//! closed on any digest mismatch, `:latest` tag, non-HTTPS download URL,
//! symlink escape, or path traversal attempt, and deletes staged temporary
//! files on failure.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt::Write as FmtWrite,
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

const IMAGES_DIR: &str = "images";
const MAX_SPEC_BYTES: usize = 16 * 1024;
const MAX_META_BYTES: usize = 16 * 1024;
const MAX_REFERENCE_LEN: usize = 512;
const MAX_URL_LEN: usize = 1024;
const HASH_CHUNK_BYTES: usize = 64 * 1024;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn err(msg: &str) -> io::Error {
    io::Error::other(msg)
}

fn now_secs() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
        .filter(|&s| s > 0)
        .ok_or_else(|| err("clock unavailable"))
}

/// Validates a catalog image identifier: `^[a-z][a-z0-9_-]{2,63}$`.
pub fn valid_image_id(value: &str) -> bool {
    (3..=64).contains(&value.len())
        && value.starts_with(|c: char| c.is_ascii_lowercase())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

/// Validates a pinned lowercase SHA-256 digest: `^sha256:[a-f0-9]{64}$`.
pub fn valid_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    })
}

/// Validates runtime name (`microvm` or `container`).
pub fn valid_runtime(value: &str) -> bool {
    matches!(value, "microvm" | "container")
}

/// Validates architecture name (`amd64` or `arm64`).
pub fn valid_arch(value: &str) -> bool {
    matches!(value, "amd64" | "arm64")
}

/// Validates a pinned image reference (rejects `:latest`, traversal, whitespace,
/// and control characters).
pub fn valid_reference(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_REFERENCE_LEN {
        return false;
    }
    if !value.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return false;
    }
    if value.contains("..") || value.contains('\\') {
        return false;
    }
    let without_digest = value.split('@').next().unwrap_or(value);
    if without_digest.is_empty() {
        return false;
    }
    !without_digest.to_ascii_lowercase().ends_with(":latest")
}

/// Validates a strict HTTPS download URL (rejects HTTP, file://, credentials,
/// traversal, whitespace, and control characters).
pub fn valid_https_url(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_URL_LEN {
        return false;
    }
    if !value.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return false;
    }
    if value.contains("..") || value.contains('\\') {
        return false;
    }
    let Some(rest) = value.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = bracketed.split_once(']') else {
            return false;
        };
        if ipv6.is_empty() {
            return false;
        }
        if let Some(port) = tail.strip_prefix(':') {
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
        } else if !tail.is_empty() {
            return false;
        }
        ipv6
    } else if let Some((h, port)) = authority.split_once(':') {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        h
    } else {
        authority
    };
    !host.is_empty() && !host.starts_with('.') && !host.ends_with('.')
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ImageSyncSpec {
    pub id: String,
    pub runtime: String,
    pub arch: String,
    pub reference: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CachedImageMeta {
    pub id: String,
    pub runtime: String,
    pub arch: String,
    pub reference: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub verified_at: u64,
    pub status: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerProbeResult {
    Verified { size_bytes: u64 },
    Missing,
}

/// Validates an `ImageSyncSpec`, enforcing strict pinned digests, no `:latest`,
/// no traversal, and strict HTTPS `source_url`.
pub fn validate_spec(spec: &ImageSyncSpec) -> io::Result<()> {
    if !valid_image_id(&spec.id) {
        return Err(err("invalid image id"));
    }
    if !valid_runtime(&spec.runtime) {
        return Err(err("invalid image runtime; expected microvm or container"));
    }
    if !valid_arch(&spec.arch) {
        return Err(err("invalid image arch; expected amd64 or arm64"));
    }
    if !valid_reference(&spec.reference) {
        return Err(err(
            "invalid image reference; pinned reference without :latest or traversal required",
        ));
    }
    if !valid_digest(&spec.sha256) {
        return Err(err("invalid sha256 digest; expected sha256:<64 hex chars>"));
    }
    if spec.runtime == "container"
        && let Some((name_part, digest_part)) = spec.reference.split_once('@')
        && (name_part.is_empty()
            || digest_part.contains('@')
            || !valid_digest(digest_part)
            || digest_part != spec.sha256)
    {
        return Err(err(
            "container reference digest must match pinned sha256 digest",
        ));
    }
    if let Some(url) = spec.source_url.as_deref()
        && !valid_https_url(url)
    {
        return Err(err(
            "invalid source_url; strict https:// URL without traversal required",
        ));
    }
    Ok(())
}

fn validate_cached_meta(
    meta: &CachedImageMeta,
    expected_id: &str,
    expected_runtime: &str,
) -> io::Result<()> {
    if meta.id != expected_id
        || !valid_image_id(&meta.id)
        || meta.runtime != expected_runtime
        || !valid_runtime(&meta.runtime)
        || !valid_arch(&meta.arch)
        || !valid_reference(&meta.reference)
        || !valid_digest(&meta.sha256)
        || meta.verified_at == 0
        || meta.status != "verified"
    {
        return Err(err("corrupt or invalid cached image metadata"));
    }
    if expected_runtime == "microvm" && meta.size_bytes == 0 {
        return Err(err("invalid microvm cached image size"));
    }
    Ok(())
}

fn images_dir(base: &Path, create: bool) -> io::Result<Option<PathBuf>> {
    let canon_base = base.canonicalize()?;
    let dir = base.join(IMAGES_DIR);
    match dir.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if !create {
                return Ok(None);
            }
            fs::DirBuilder::new().mode(0o750).create(&dir)?;
            fs::set_permissions(&dir, Permissions::from_mode(0o750))?;
            File::open(base)?.sync_all()?;
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(err("unsafe images directory"));
            }
        }
        Err(e) => return Err(e),
    }
    if dir.canonicalize()? != canon_base.join(IMAGES_DIR) {
        return Err(err("images directory escaped store root"));
    }
    Ok(Some(dir))
}

fn ensure_confined_regular_or_absent(dir: &Path, path: &Path) -> io::Result<bool> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(err("unsafe symlink or non-file in image cache"));
            }
            let canon_dir = dir.canonicalize()?;
            let canon_path = path.canonicalize()?;
            if canon_path.parent() != Some(canon_dir.as_path()) {
                return Err(err("image path escaped cache directory"));
            }
            Ok(true)
        }
        Err(e) => Err(e),
    }
}

fn hash_file_sha256(path: &Path) -> io::Result<(String, u64)> {
    let meta = path.symlink_metadata()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(err("refusing to hash symlink or non-regular file"));
    }
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; HASH_CHUNK_BYTES];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| err("image artifact size overflow"))?;
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(71);
    hex.push_str("sha256:");
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    Ok((hex, total))
}

fn unique_tmp_path(dir: &Path, tag: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    dir.join(format!(".tmp-{tag}-{}-{nanos}-{seq}", std::process::id()))
}

fn write_atomic_0600(dir: &Path, filename: &str, contents: &[u8]) -> io::Result<()> {
    let target = dir.join(filename);
    let _ = ensure_confined_regular_or_absent(dir, &target)?;
    let tmp = unique_tmp_path(dir, filename);
    let write_res = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(contents)?;
        f.sync_all()?;
        drop(f);
        fs::set_permissions(&tmp, Permissions::from_mode(0o600))?;
        fs::rename(&tmp, &target)?;
        File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

fn download_https_to_file(url: &str, dst: &Path) -> io::Result<()> {
    if !valid_https_url(url) {
        return Err(err("invalid https source_url"));
    }
    let out = Command::new("/usr/bin/curl")
        .args([
            "-q",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--max-time",
            "600",
            "--output",
        ])
        .arg(dst)
        .arg("--")
        .arg(url)
        .output()?;
    if !out.status.success() {
        return Err(err("failed to download image artifact over HTTPS"));
    }
    Ok(())
}

fn parse_human_size(raw: &str) -> u64 {
    let trimmed = raw.trim();
    if let Ok(n) = trimmed.parse::<u64>() {
        return n;
    }
    let split_idx = trimmed
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(trimmed.len());
    let (num_str, unit) = trimmed.split_at(split_idx);
    let Ok(val) = num_str.parse::<f64>() else {
        return 0;
    };
    if !val.is_finite() || val < 0.0 {
        return 0;
    }
    let mult: f64 = match unit.to_ascii_lowercase().as_str() {
        "b" | "" => 1.0,
        "k" | "kb" | "kib" => 1024.0,
        "m" | "mb" | "mib" => 1024.0 * 1024.0,
        "g" | "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        _ => return 0,
    };
    (val * mult) as u64
}

/// Parses `ctr -n cells-v1 images check` stdout looking for a verified entry
/// matching the exact pinned `sha256:<64hex>` digest.
pub fn parse_ctr_images_check(stdout: &str, expected_digest: &str) -> ContainerProbeResult {
    if !valid_digest(expected_digest) {
        return ContainerProbeResult::Missing;
    }
    for line in stdout.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let has_digest = cols.contains(&expected_digest);
        if !has_digest {
            continue;
        }
        // `ctr images check` prints STATUS as `complete (N/N)` or `complete`.
        let complete = cols
            .iter()
            .any(|c| c.eq_ignore_ascii_case("complete") || c.eq_ignore_ascii_case("true"));
        if !complete {
            continue;
        }
        let size_bytes = cols
            .iter()
            .rev()
            .find_map(|tok| {
                let bytes = parse_human_size(tok);
                (bytes > 0).then_some(bytes)
            })
            .unwrap_or(0);
        return ContainerProbeResult::Verified { size_bytes };
    }
    ContainerProbeResult::Missing
}

fn probe_containerd(_reference: &str, expected_digest: &str) -> io::Result<ContainerProbeResult> {
    let ctr_bin = if Path::new("/usr/bin/ctr").exists() {
        "/usr/bin/ctr"
    } else if Path::new("/usr/local/bin/ctr").exists() {
        "/usr/local/bin/ctr"
    } else {
        return Err(err("ctr binary not available on worker"));
    };
    let out = Command::new(ctr_bin)
        .args(["-n", "cells-v1", "images", "check"])
        .output()?;
    if !out.status.success() {
        return Err(err("containerd image check command failed"));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    Ok(parse_ctr_images_check(&stdout, expected_digest))
}

fn parse_spec(spec_json: &str) -> io::Result<ImageSyncSpec> {
    if spec_json.is_empty() || spec_json.len() > MAX_SPEC_BYTES {
        return Err(err("invalid or oversized image-sync payload"));
    }
    let trimmed = spec_json.trim_start();
    if !trimmed.starts_with('{') {
        return Err(err("image-sync payload must be a JSON object"));
    }
    let spec: ImageSyncSpec =
        serde_json::from_str(spec_json).map_err(|_| err("invalid image-sync JSON"))?;
    validate_spec(&spec)?;
    Ok(spec)
}

/// Synchronizes a pinned microVM or container image using injectable download
/// and containerd verification hooks (for deterministic offline unit tests).
pub fn sync_with<F, C>(
    base: &Path,
    spec_json: &str,
    fetch_microvm: F,
    check_container: C,
) -> io::Result<Value>
where
    F: FnOnce(&str, &Path) -> io::Result<()>,
    C: FnOnce(&str, &str) -> io::Result<ContainerProbeResult>,
{
    let spec = parse_spec(spec_json)?;
    let dir = images_dir(base, true)?.ok_or_else(|| err("images cache unavailable"))?;
    let verified_at = now_secs()?;

    match spec.runtime.as_str() {
        "microvm" => {
            let ext4_name = format!("{}.ext4", spec.id);
            let meta_name = format!("{}.meta.json", spec.id);
            let ext4_path = dir.join(&ext4_name);
            let meta_path = dir.join(&meta_name);
            let ext4_exists = ensure_confined_regular_or_absent(&dir, &ext4_path)?;
            let _ = ensure_confined_regular_or_absent(&dir, &meta_path)?;

            let size_bytes = if let Some(url) = spec.source_url.as_deref() {
                let tmp_path = unique_tmp_path(&dir, &ext4_name);
                // Pre-create temp file with 0600 and O_EXCL so symlinks cannot be followed.
                {
                    let f = OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .mode(0o600)
                        .open(&tmp_path)?;
                    drop(f);
                }
                let stage_res = (|| -> io::Result<u64> {
                    fetch_microvm(url, &tmp_path)?;
                    let (actual_digest, bytes) = hash_file_sha256(&tmp_path)?;
                    if bytes == 0 {
                        return Err(err("downloaded image artifact is empty"));
                    }
                    if actual_digest != spec.sha256 {
                        return Err(err("image digest mismatch; staged artifact deleted"));
                    }
                    fs::set_permissions(&tmp_path, Permissions::from_mode(0o600))?;
                    File::open(&tmp_path)?.sync_all()?;
                    fs::rename(&tmp_path, &ext4_path)?;
                    Ok(bytes)
                })();
                match stage_res {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(e);
                    }
                }
            } else {
                if !ext4_exists {
                    return Err(err(
                        "microvm image not cached locally and no https source_url provided",
                    ));
                }
                let (actual_digest, bytes) = hash_file_sha256(&ext4_path)?;
                if bytes == 0 || actual_digest != spec.sha256 {
                    return Err(err("cached microvm image failed sha256 verification"));
                }
                fs::set_permissions(&ext4_path, Permissions::from_mode(0o600))?;
                bytes
            };

            let meta = CachedImageMeta {
                id: spec.id,
                runtime: spec.runtime,
                arch: spec.arch,
                reference: spec.reference,
                sha256: spec.sha256,
                size_bytes,
                verified_at,
                status: "verified".into(),
            };
            let encoded = serde_json::to_vec_pretty(&meta)?;
            write_atomic_0600(&dir, &meta_name, &encoded)?;
            File::open(&dir)?.sync_all()?;

            Ok(json!({
                "synced": true,
                "id": meta.id,
                "runtime": meta.runtime,
                "arch": meta.arch,
                "reference": meta.reference,
                "sha256": meta.sha256,
                "size_bytes": meta.size_bytes,
                "verified_at": meta.verified_at,
                "status": meta.status,
            }))
        }
        "container" => {
            let meta_name = format!("oci-{}.meta.json", spec.id);
            let meta_path = dir.join(&meta_name);
            let _ = ensure_confined_regular_or_absent(&dir, &meta_path)?;

            let size_bytes = match check_container(&spec.reference, &spec.sha256)? {
                ContainerProbeResult::Verified { size_bytes } => size_bytes,
                ContainerProbeResult::Missing => {
                    return Err(err("container image digest not verified in containerd"));
                }
            };

            let meta = CachedImageMeta {
                id: spec.id,
                runtime: spec.runtime,
                arch: spec.arch,
                reference: spec.reference,
                sha256: spec.sha256,
                size_bytes,
                verified_at,
                status: "verified".into(),
            };
            let encoded = serde_json::to_vec_pretty(&meta)?;
            write_atomic_0600(&dir, &meta_name, &encoded)?;
            File::open(&dir)?.sync_all()?;

            Ok(json!({
                "synced": true,
                "id": meta.id,
                "runtime": meta.runtime,
                "arch": meta.arch,
                "reference": meta.reference,
                "sha256": meta.sha256,
                "size_bytes": meta.size_bytes,
                "verified_at": meta.verified_at,
                "status": meta.status,
            }))
        }
        _ => Err(err("invalid image runtime")),
    }
}

/// Production `image-sync <spec_json>` dispatcher.
pub(super) fn sync(base: &Path, spec_json: &str) -> io::Result<Value> {
    sync_with(base, spec_json, download_https_to_file, probe_containerd)
}

/// Production `image-inventory` dispatcher.
/// Returns a deterministically sorted list of verified locally cached images,
/// failing closed on tampered, corrupt, orphaned, or unconfined cache files.
pub(super) fn inventory(base: &Path) -> io::Result<Value> {
    let Some(dir) = images_dir(base, false)? else {
        return Ok(json!({
            "images": [],
            "count": 0,
        }));
    };
    let canon_dir = dir.canonicalize()?;

    let mut vm_metas: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut vm_disks: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut oci_metas: BTreeMap<String, PathBuf> = BTreeMap::new();

    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = path.symlink_metadata()?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(err("unconfined or symlinked entry in image cache"));
        }
        if path.canonicalize()?.parent() != Some(canon_dir.as_path()) {
            return Err(err("image cache entry escaped cache directory"));
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            return Err(err("non-UTF-8 filename in image cache"));
        };

        if let Some(rest) = name_str.strip_prefix("oci-")
            && let Some(id) = rest.strip_suffix(".meta.json")
            && valid_image_id(id)
        {
            oci_metas.insert(id.to_owned(), path);
        } else if let Some(id) = name_str.strip_suffix(".meta.json")
            && valid_image_id(id)
        {
            vm_metas.insert(id.to_owned(), path);
        } else if let Some(id) = name_str.strip_suffix(".ext4")
            && valid_image_id(id)
        {
            vm_disks.insert(id.to_owned(), path);
        } else {
            return Err(err("unexpected or unconfined file in image cache"));
        }
    }

    // Reject orphaned .ext4 files without matching metadata.
    for id in vm_disks.keys() {
        if !vm_metas.contains_key(id) {
            return Err(err("orphaned microvm disk artifact without metadata"));
        }
    }

    let mut items: Vec<CachedImageMeta> = Vec::with_capacity(vm_metas.len() + oci_metas.len());

    for (id, meta_path) in vm_metas {
        let meta_fs = meta_path.symlink_metadata()?;
        if meta_fs.len() as usize > MAX_META_BYTES {
            return Err(err("oversized image metadata file"));
        }
        let bytes = fs::read(&meta_path)?;
        let record: CachedImageMeta =
            serde_json::from_slice(&bytes).map_err(|_| err("corrupt image metadata JSON"))?;
        validate_cached_meta(&record, &id, "microvm")?;

        let Some(ext4_path) = vm_disks.get(&id) else {
            return Err(err("missing microvm disk artifact for cached metadata"));
        };
        let ext4_fs = ext4_path.symlink_metadata()?;
        if (ext4_fs.permissions().mode() & 0o022) != 0 {
            return Err(err("overly permissive microvm image file permissions"));
        }
        let (actual_digest, actual_bytes) = hash_file_sha256(ext4_path)?;
        if actual_bytes != record.size_bytes || actual_digest != record.sha256 {
            return Err(err(
                "tampered or corrupt microvm image artifact detected during inventory",
            ));
        }
        items.push(record);
    }

    for (id, meta_path) in oci_metas {
        let meta_fs = meta_path.symlink_metadata()?;
        if meta_fs.len() as usize > MAX_META_BYTES {
            return Err(err("oversized OCI image metadata file"));
        }
        let bytes = fs::read(&meta_path)?;
        let record: CachedImageMeta =
            serde_json::from_slice(&bytes).map_err(|_| err("corrupt OCI image metadata JSON"))?;
        validate_cached_meta(&record, &id, "container")?;
        items.push(record);
    }

    items.sort_by(|a, b| {
        a.id.cmp(&b.id)
            .then_with(|| a.runtime.cmp(&b.runtime))
            .then_with(|| a.arch.cmp(&b.arch))
    });

    Ok(json!({
        "images": items,
        "count": items.len(),
    }))
}

/// Production `image-prune <id>` dispatcher.
/// Safely deletes cached microVM/OCI artifacts for `id` strictly confined
/// beneath `$BASE/images/`, rejecting traversal and symlinks.
pub(super) fn prune(base: &Path, id: &str) -> io::Result<Value> {
    if !valid_image_id(id) {
        return Err(err("invalid image id"));
    }
    let Some(dir) = images_dir(base, false)? else {
        return Err(err("cached image not found"));
    };
    let canon_dir = dir.canonicalize()?;

    let candidates = [
        format!("{id}.ext4"),
        format!("{id}.meta.json"),
        format!("oci-{id}.meta.json"),
    ];

    let mut to_remove = Vec::new();
    for fname in &candidates {
        let path = dir.join(fname);
        match path.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(err("refusing to prune symlink or non-file"));
                }
                if path.canonicalize()?.parent() != Some(canon_dir.as_path()) {
                    return Err(err("image prune target escaped cache directory"));
                }
                to_remove.push((fname.clone(), path));
            }
            Err(e) => return Err(e),
        }
    }

    if to_remove.is_empty() {
        return Err(err("cached image not found"));
    }

    let mut removed_files = Vec::with_capacity(to_remove.len());
    for (fname, path) in to_remove {
        fs::remove_file(&path)?;
        removed_files.push(fname);
    }
    File::open(&dir)?.sync_all()?;

    Ok(json!({
        "id": id,
        "pruned": true,
        "removed_files": removed_files,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn temp_base(tag: &str) -> PathBuf {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "cells-image-sync-test-{tag}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sha256_of(bytes: &[u8]) -> String {
        let digest = Sha256::digest(bytes);
        let mut out = String::from("sha256:");
        for b in digest {
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    #[test]
    fn validates_specs_and_rejects_latest_http_and_traversal() {
        let good_digest = sha256_of(b"rootfs-bytes");
        let valid = ImageSyncSpec {
            id: "ubuntu-dev-2404".into(),
            runtime: "microvm".into(),
            arch: "amd64".into(),
            reference: "ghcr.io/bitop-cells/ubuntu-dev:24.04".into(),
            sha256: good_digest.clone(),
            source_url: Some("https://releases.cells.example/ubuntu-dev-2404.ext4".into()),
        };
        assert!(validate_spec(&valid).is_ok());

        // Reject :latest tag (case-insensitive and before @digest).
        for bad_ref in [
            "ghcr.io/bitop-cells/ubuntu-dev:latest",
            "ghcr.io/bitop-cells/ubuntu-dev:LATEST",
            &format!("ghcr.io/bitop-cells/ubuntu-dev:latest@{good_digest}"),
            "../etc/passwd",
            "ghcr.io/bitop-cells/../../evil:24.04",
            "ghcr.io/bitop-cells/space img:24.04",
        ] {
            let mut s = valid.clone();
            s.reference = bad_ref.into();
            assert!(validate_spec(&s).is_err(), "expected reject for {bad_ref}");
        }

        // Reject non-HTTPS or unsafe source_url.
        for bad_url in [
            "http://releases.cells.example/ubuntu-dev-2404.ext4",
            "file:///etc/passwd",
            "ftp://releases.cells.example/img.ext4",
            "https://user:pass@releases.cells.example/img.ext4",
            "https://releases.cells.example/../secret.ext4",
            "https://",
        ] {
            let mut s = valid.clone();
            s.source_url = Some(bad_url.into());
            assert!(validate_spec(&s).is_err(), "expected reject for {bad_url}");
        }

        // Reject traversal or invalid image IDs.
        for bad_id in ["../evil", "a/b", "ab", "UPPER", "has space", ".hidden"] {
            let mut s = valid.clone();
            s.id = bad_id.into();
            assert!(validate_spec(&s).is_err(), "expected reject for {bad_id}");
        }

        // Reject unpinned or malformed digests.
        for bad_sha in [
            "latest",
            "sha256:abc",
            &format!("sha256:{}", "A".repeat(64)),
            &"a".repeat(64),
        ] {
            let mut s = valid.clone();
            s.sha256 = bad_sha.into();
            assert!(validate_spec(&s).is_err(), "expected reject for {bad_sha}");
        }

        // Reject container ref with mismatched inline digest.
        let mismatched_container = ImageSyncSpec {
            id: "oci-postgres-17".into(),
            runtime: "container".into(),
            arch: "amd64".into(),
            reference: format!("docker.io/library/postgres:17@sha256:{}", "0".repeat(64)),
            sha256: good_digest,
            source_url: None,
        };
        assert!(validate_spec(&mismatched_container).is_err());
    }

    #[test]
    fn microvm_sync_verifies_sha256_sets_permissions_and_lists_in_inventory() {
        let base = temp_base("microvm-ok");
        let payload = b"EXT4_SUPERBLOCK_TEST_PAYLOAD_UBUNTU_DEV_2404";
        let digest = sha256_of(payload);

        let spec = json!({
            "id": "ubuntu-dev-2404",
            "runtime": "microvm",
            "arch": "amd64",
            "reference": "ghcr.io/bitop-cells/ubuntu-dev:24.04",
            "sha256": digest,
            "source_url": "https://images.cells.example/ubuntu-dev-2404.ext4"
        })
        .to_string();

        let receipt = sync_with(
            &base,
            &spec,
            |_url, dst| fs::write(dst, payload),
            |_r, _d| unreachable!("microvm sync must not invoke container probe"),
        )
        .unwrap();

        assert_eq!(receipt["synced"], true);
        assert_eq!(receipt["id"], "ubuntu-dev-2404");
        assert_eq!(receipt["runtime"], "microvm");
        assert_eq!(receipt["arch"], "amd64");
        assert_eq!(receipt["sha256"], digest);
        assert_eq!(receipt["size_bytes"], payload.len() as u64);
        assert_eq!(receipt["status"], "verified");

        // Verify directory permissions (0750) and file permissions (0600).
        let images = base.join("images");
        assert_eq!(
            images.metadata().unwrap().permissions().mode() & 0o777,
            0o750
        );
        assert_eq!(
            images
                .join("ubuntu-dev-2404.ext4")
                .metadata()
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            images
                .join("ubuntu-dev-2404.meta.json")
                .metadata()
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // Inventory returns verified entry.
        let inv = inventory(&base).unwrap();
        assert_eq!(inv["count"], 1);
        assert_eq!(inv["images"][0]["id"], "ubuntu-dev-2404");
        assert_eq!(inv["images"][0]["sha256"], digest);
        assert_eq!(inv["images"][0]["size_bytes"], payload.len() as u64);

        // Prune removes both .ext4 and .meta.json cleanly.
        let pruned = prune(&base, "ubuntu-dev-2404").unwrap();
        assert_eq!(pruned["pruned"], true);
        assert_eq!(inventory(&base).unwrap()["count"], 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn microvm_sync_fails_closed_on_digest_mismatch_and_deletes_temp_file() {
        let base = temp_base("microvm-mismatch");
        let expected_digest = sha256_of(b"expected-clean-rootfs");

        let spec = json!({
            "id": "ubuntu-minimal-2404",
            "runtime": "microvm",
            "arch": "arm64",
            "reference": "ghcr.io/bitop-cells/ubuntu-minimal:24.04-arm64",
            "sha256": expected_digest,
            "source_url": "https://images.cells.example/ubuntu-minimal-arm64.ext4"
        })
        .to_string();

        let err = sync_with(
            &base,
            &spec,
            |_url, dst| fs::write(dst, b"TAMPERED_MALICIOUS_PAYLOAD"),
            |_r, _d| unreachable!(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("digest mismatch"));

        // Ensure no final artifact, no metadata, and no leftover temp files exist!
        let entries: Vec<_> = fs::read_dir(base.join("images"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            entries.is_empty(),
            "expected zero residue after mismatch, found: {entries:?}"
        );
        assert_eq!(inventory(&base).unwrap()["count"], 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn container_sync_uses_probe_and_fails_closed_when_missing() {
        let base = temp_base("oci-sync");
        let digest = sha256_of(b"oci-postgres-17-manifest");
        let spec = json!({
            "id": "oci-postgres-17",
            "runtime": "container",
            "arch": "amd64",
            "reference": format!("docker.io/library/postgres:17@{digest}"),
            "sha256": digest,
        })
        .to_string();

        // Missing in containerd -> fail closed, no metadata written.
        let err = sync_with(
            &base,
            &spec,
            |_u, _p| unreachable!(),
            |_r, _d| Ok(ContainerProbeResult::Missing),
        )
        .unwrap_err();
        assert!(err.to_string().contains("not verified"));
        assert!(!base.join("images/oci-oci-postgres-17.meta.json").exists());

        // Verified in containerd -> writes oci-<id>.meta.json with 0600.
        let receipt = sync_with(
            &base,
            &spec,
            |_u, _p| unreachable!(),
            |_r, _d| {
                Ok(ContainerProbeResult::Verified {
                    size_bytes: 154_000_000,
                })
            },
        )
        .unwrap();
        assert_eq!(receipt["synced"], true);
        assert_eq!(receipt["runtime"], "container");
        assert_eq!(receipt["size_bytes"], 154_000_000);
        assert_eq!(
            base.join("images/oci-oci-postgres-17.meta.json")
                .metadata()
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let inv = inventory(&base).unwrap();
        assert_eq!(inv["count"], 1);
        assert_eq!(inv["images"][0]["id"], "oci-postgres-17");
        assert_eq!(inv["images"][0]["runtime"], "container");

        let pruned = prune(&base, "oci-postgres-17").unwrap();
        assert_eq!(pruned["pruned"], true);
        assert_eq!(inventory(&base).unwrap()["count"], 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn inventory_rejects_tampered_corrupt_and_unconfined_files() {
        let base = temp_base("tamper");
        let payload = b"CLEAN_MICROVM_IMAGE_BYTES";
        let digest = sha256_of(payload);
        let spec = json!({
            "id": "ubuntu-dev-2404",
            "runtime": "microvm",
            "arch": "amd64",
            "reference": "ghcr.io/bitop-cells/ubuntu-dev:24.04",
            "sha256": digest,
            "source_url": "https://images.cells.example/ubuntu-dev-2404.ext4"
        })
        .to_string();

        sync_with(
            &base,
            &spec,
            |_u, dst| fs::write(dst, payload),
            |_r, _d| unreachable!(),
        )
        .unwrap();
        assert!(inventory(&base).is_ok());

        // Same-length in-place tampering of .ext4 is detected via SHA-256 check.
        let mut tampered = payload.to_vec();
        tampered[0] ^= 0xff;
        fs::write(base.join("images/ubuntu-dev-2404.ext4"), &tampered).unwrap();
        assert!(inventory(&base).is_err());

        // Restore valid disk, then drop an unexpected file into images/.
        fs::write(base.join("images/ubuntu-dev-2404.ext4"), payload).unwrap();
        assert!(inventory(&base).is_ok());
        fs::write(base.join("images/rogue.txt"), b"evil").unwrap();
        assert!(inventory(&base).is_err());
        fs::remove_file(base.join("images/rogue.txt")).unwrap();

        // Symlink inside images/ is rejected by both inventory and prune.
        let outside = base.join("outside.txt");
        fs::write(&outside, b"secret").unwrap();
        symlink(&outside, base.join("images/oci-escape-img.meta.json")).unwrap();
        assert!(inventory(&base).is_err());
        assert!(prune(&base, "escape-img").is_err());
        // Outside target file must remain untouched!
        assert!(outside.exists());

        // Traversal prune IDs rejected immediately.
        assert!(prune(&base, "../outside").is_err());
        assert!(prune(&base, "foo/bar").is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn parses_ctr_images_check_output() {
        let digest = sha256_of(b"caddy-image");
        let sample = format!(
            "REF TYPE DIGEST STATUS SIZE UNPACKABLE\n\
             docker.io/library/caddy:2-alpine application/vnd.oci.image.index.v1+json {digest} complete (4/4) 18.5MiB true\n"
        );
        match parse_ctr_images_check(&sample, &digest) {
            ContainerProbeResult::Verified { size_bytes } => {
                assert!(size_bytes > 18 * 1024 * 1024);
            }
            other => panic!("expected verified, got {other:?}"),
        }

        let incomplete = format!(
            "REF TYPE DIGEST STATUS SIZE UNPACKABLE\n\
             docker.io/library/caddy:2-alpine application/vnd.oci.image.index.v1+json {digest} incomplete (1/4) 4.0MiB false\n"
        );
        assert_eq!(
            parse_ctr_images_check(&incomplete, &digest),
            ContainerProbeResult::Missing
        );
    }

    #[test]
    fn microvm_sync_without_source_url_verifies_existing_or_fails_closed() {
        let base = temp_base("microvm-local-verify");
        let payload = b"LOCAL_PREEXISTING_EXT4_ROOTFS";
        let digest = sha256_of(payload);

        let spec = json!({
            "id": "ubuntu-minimal-2404",
            "runtime": "microvm",
            "arch": "amd64",
            "reference": "ghcr.io/bitop-cells/ubuntu-minimal:24.04",
            "sha256": digest,
        })
        .to_string();

        // Missing local artifact with no source_url -> fail closed.
        assert!(
            sync_with(
                &base,
                &spec,
                |_u, _p| unreachable!(),
                |_r, _d| unreachable!()
            )
            .is_err()
        );

        // Pre-place valid ext4 -> verifies and records metadata.
        fs::write(base.join("images/ubuntu-minimal-2404.ext4"), payload).unwrap();
        let receipt = sync_with(
            &base,
            &spec,
            |_u, _p| unreachable!(),
            |_r, _d| unreachable!(),
        )
        .unwrap();
        assert_eq!(receipt["synced"], true);
        assert_eq!(receipt["sha256"], digest);

        // Wrong expected digest against existing ext4 -> fail closed.
        let wrong_spec = json!({
            "id": "ubuntu-minimal-2404",
            "runtime": "microvm",
            "arch": "amd64",
            "reference": "ghcr.io/bitop-cells/ubuntu-minimal:24.04",
            "sha256": sha256_of(b"different"),
        })
        .to_string();
        assert!(
            sync_with(
                &base,
                &wrong_spec,
                |_u, _p| unreachable!(),
                |_r, _d| unreachable!()
            )
            .is_err()
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn inventory_sorts_deterministically_and_rejects_orphans_and_corrupt_meta() {
        let base = temp_base("sort-and-corrupt");
        let vm_bytes = b"VM_IMAGE_DATA";
        let vm_digest = sha256_of(vm_bytes);
        let oci_digest = sha256_of(b"OCI_REDIS_7");

        let spec_vm = json!({
            "id": "ubuntu-dev-2404",
            "runtime": "microvm",
            "arch": "amd64",
            "reference": "ghcr.io/bitop-cells/ubuntu-dev:24.04",
            "sha256": vm_digest,
            "source_url": "https://images.cells.example/ubuntu-dev-2404.ext4"
        })
        .to_string();
        let spec_oci = json!({
            "id": "oci-redis-7",
            "runtime": "container",
            "arch": "amd64",
            "reference": format!("docker.io/library/redis:7@{oci_digest}"),
            "sha256": oci_digest,
        })
        .to_string();

        sync_with(
            &base,
            &spec_vm,
            |_u, dst| fs::write(dst, vm_bytes),
            |_r, _d| unreachable!(),
        )
        .unwrap();
        sync_with(
            &base,
            &spec_oci,
            |_u, _p| unreachable!(),
            |_r, _d| {
                Ok(ContainerProbeResult::Verified {
                    size_bytes: 42_000_000,
                })
            },
        )
        .unwrap();

        let inv = inventory(&base).unwrap();
        assert_eq!(inv["count"], 2);
        let ids: Vec<&str> = inv["images"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["oci-redis-7", "ubuntu-dev-2404"]);

        // Orphaned .ext4 without .meta.json rejected.
        fs::write(base.join("images/orphan-img.ext4"), b"orphan").unwrap();
        assert!(inventory(&base).is_err());
        fs::remove_file(base.join("images/orphan-img.ext4")).unwrap();

        // Corrupt JSON metadata rejected.
        fs::write(base.join("images/oci-oci-redis-7.meta.json"), b"{bad json").unwrap();
        assert!(inventory(&base).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn managed_dispatch_routes_image_commands() {
        let base = temp_base("dispatch-route");
        let canon = base.canonicalize().unwrap();
        let inv = super::super::dispatch(&canon, &["image-inventory"]).unwrap();
        assert_eq!(inv["count"], 0);
        // Invalid spec (HTTP) fails through dispatch.
        let bad_spec = json!({
            "id": "ubuntu-dev-2404",
            "runtime": "microvm",
            "arch": "amd64",
            "reference": "ghcr.io/bitop-cells/ubuntu-dev:24.04",
            "sha256": sha256_of(b"x"),
            "source_url": "http://insecure.example/img.ext4"
        })
        .to_string();
        assert!(super::super::dispatch(&canon, &["image-sync", &bad_spec]).is_err());
        assert!(super::super::dispatch(&canon, &["image-prune", "../escape"]).is_err());
        let _ = fs::remove_dir_all(&base);
    }
}
