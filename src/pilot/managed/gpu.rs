//! Host-side live GPU / iGPU discovery, 1:1 exclusive device claim ledger,
//! and verified containerd OCI device mount rendering (RC90).
//!
//! All state persists under `$BASE/gpu/claims.json` with `0600` permissions via
//! atomic temp-file write + fsync + rename. Discovery probes (`nvidia-smi` and
//! `/dev/dri/renderD*` + `/sys/class/drm`) are strictly non-fatal on hosts
//! without accelerators.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const NVIDIA_SMI_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PROBE_STDOUT_BYTES: usize = 64 * 1024;
const MAX_SHARED_IGPU_CLAIMS: usize = 4;
const MAX_CLAIMS_FILE_BYTES: usize = 256 * 1024;
const MAX_DEVICE_INDEX: u32 = 127;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum AcceleratorVendor {
    Nvidia,
    Intel,
    Amd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum DeviceKind {
    DiscreteGpu,
    IgpuRender,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HostAccelerator {
    pub vendor: AcceleratorVendor,
    pub kind: DeviceKind,
    pub device_id: String,
    pub model: String,
    pub vram_mib: Option<u32>,
    pub device_paths: Vec<String>,
    pub exclusive: bool,
    pub claimed_by_cell: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci_bus_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unified_memory: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DeviceClaim {
    pub device_id: String,
    pub cell_id: String,
    pub exclusive: bool,
    pub kind: DeviceKind,
    pub device_paths: Vec<String>,
    pub claimed_at: u64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ClaimLedger {
    pub claims: Vec<DeviceClaim>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OciDeviceMount {
    pub path: String,
    #[serde(rename = "type")]
    pub device_type: String,
    pub file_mode: u32,
    pub permissions: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ClaimErrorKind {
    Invalid,
    NotFound,
    Conflict,
    Io,
}

#[derive(Debug)]
pub(super) struct ClaimError {
    pub kind: ClaimErrorKind,
    pub message: String,
}

impl ClaimError {
    fn invalid(msg: impl Into<String>) -> Self {
        Self {
            kind: ClaimErrorKind::Invalid,
            message: msg.into(),
        }
    }

    fn not_found(msg: impl Into<String>) -> Self {
        Self {
            kind: ClaimErrorKind::NotFound,
            message: msg.into(),
        }
    }

    fn conflict(msg: impl Into<String>) -> Self {
        Self {
            kind: ClaimErrorKind::Conflict,
            message: msg.into(),
        }
    }

    fn into_io(self) -> io::Error {
        let kind = match self.kind {
            ClaimErrorKind::Invalid => io::ErrorKind::InvalidInput,
            ClaimErrorKind::NotFound => io::ErrorKind::NotFound,
            ClaimErrorKind::Conflict => io::ErrorKind::AlreadyExists,
            ClaimErrorKind::Io => io::ErrorKind::Other,
        };
        io::Error::new(kind, self.message)
    }
}

impl From<io::Error> for ClaimError {
    fn from(e: io::Error) -> Self {
        Self {
            kind: ClaimErrorKind::Io,
            message: e.to_string(),
        }
    }
}

fn err(msg: &str) -> io::Error {
    io::Error::other(msg)
}

fn now_secs() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| err("clock unavailable"))
}

pub(super) fn valid_cell_id(id: &str) -> bool {
    id.strip_prefix("c-").is_some_and(|hex| {
        hex.len() == 32
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

pub(super) fn valid_device_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 96
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}

/// Strictly confine passthrough device paths to `/dev/nvidia*` (explicit
/// device nodes only) or `/dev/dri/renderD<N>`. Rejects path traversal,
/// relative paths, symlinks, control characters, and arbitrary host devices.
pub(super) fn validate_device_path(path: &str) -> bool {
    if path.is_empty()
        || path.len() > 64
        || path.contains("..")
        || path.contains("//")
        || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return false;
    }
    if matches!(
        path,
        "/dev/nvidiactl" | "/dev/nvidia-uvm" | "/dev/nvidia-uvm-tools" | "/dev/nvidia-modeset"
    ) {
        return true;
    }
    if let Some(num) = path.strip_prefix("/dev/nvidia") {
        if num.is_empty()
            || num.len() > 3
            || !num.bytes().all(|b| b.is_ascii_digit())
            || (num.len() > 1 && num.starts_with('0'))
        {
            return false;
        }
        return num.parse::<u32>().is_ok_and(|n| n <= MAX_DEVICE_INDEX);
    }
    if let Some(num) = path.strip_prefix("/dev/dri/renderD") {
        if !(3..=4).contains(&num.len())
            || !num.bytes().all(|b| b.is_ascii_digit())
            || num.starts_with('0')
        {
            return false;
        }
        return num.parse::<u32>().is_ok_and(|n| (128..=9999).contains(&n));
    }
    false
}

/// Render verified containerd OCI device mount descriptors for a claimed device.
pub(super) fn render_oci_device_mounts(
    device_paths: &[String],
) -> Result<Vec<OciDeviceMount>, ClaimError> {
    if device_paths.is_empty() {
        return Err(ClaimError::invalid("device_paths must not be empty"));
    }
    let mut seen = BTreeSet::new();
    let mut mounts = Vec::with_capacity(device_paths.len());
    for path in device_paths {
        if !validate_device_path(path) {
            return Err(ClaimError::invalid(format!(
                "refused unconfined device path: {path}"
            )));
        }
        if !seen.insert(path.as_str()) {
            return Err(ClaimError::invalid(format!(
                "duplicate device path: {path}"
            )));
        }
        mounts.push(OciDeviceMount {
            path: path.clone(),
            device_type: "c".into(),
            file_mode: 0o660,
            permissions: "rwm".into(),
        });
    }
    Ok(mounts)
}

fn parse_meminfo_total_mib(meminfo: &str) -> Option<u32> {
    let kib = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))?
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?;
    let mib = kib / 1024;
    if mib == 0 {
        return None;
    }
    u32::try_from(mib).ok()
}

fn read_host_meminfo_mib() -> Option<u32> {
    let text = fs::read_to_string("/proc/meminfo").ok()?;
    parse_meminfo_total_mib(&text)
}

fn sanitize_driver_version(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if !(2..=3).contains(&parts.len()) {
        return None;
    }
    if parts
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

fn read_nvidia_driver_version() -> Option<String> {
    let text = fs::read_to_string("/sys/module/nvidia/version").ok()?;
    sanitize_driver_version(&text)
}

fn parse_memory_mib_field(field: &str) -> Option<(Option<u32>, bool)> {
    let trimmed = field.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "[n/a]" | "n/a" | "[not supported]" | "not supported"
    ) {
        return Some((None, true));
    }
    // Strip optional trailing "MiB" if a synthetic caller included units.
    let numeric = lower.strip_suffix("mib").map_or(trimmed, str::trim);
    if let Ok(v) = numeric.parse::<u32>() {
        return (v > 0).then_some((Some(v), false));
    }
    if let Ok(f) = numeric.parse::<f64>()
        && f.is_finite()
        && f >= 1.0
        && f <= f64::from(u32::MAX)
    {
        return Some((Some(f.trunc() as u32), false));
    }
    None
}

fn sanitize_model_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    Some(trimmed.to_owned())
}

fn sanitize_pci_bus_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 32
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b":.-".contains(&b))
    {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Pure-Rust parser for `nvidia-smi --query-gpu=index,uuid,name,memory.total,pci.bus_id --format=csv,noheader,nounits`.
///
/// Supports both discrete VRAM MiB outputs (e.g. L40S, A100, H100) and ARM64
/// NVIDIA GB10 Grace Blackwell / DGX Spark unified-memory output where
/// `memory.total` reports `[N/A]` (falling back to `unified_mem_mib` when known).
pub(super) fn parse_nvidia_smi_csv(
    csv: &str,
    driver_version: Option<&str>,
    unified_mem_mib: Option<u32>,
) -> Vec<HostAccelerator> {
    let driver = driver_version.and_then(sanitize_driver_version);
    let mut seen_ids = BTreeSet::new();
    let mut devices = Vec::new();

    for line in csv.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(',').map(str::trim).collect();
        if cols.len() != 5 {
            continue;
        }
        let Ok(index) = cols[0].parse::<u32>() else {
            continue;
        };
        if index > MAX_DEVICE_INDEX {
            continue;
        }
        let device_id = cols[1];
        if !valid_device_id(device_id) || !seen_ids.insert(device_id.to_owned()) {
            continue;
        }
        let Some(model) = sanitize_model_name(cols[2]) else {
            continue;
        };
        let Some((parsed_vram, is_unified)) = parse_memory_mib_field(cols[3]) else {
            continue;
        };
        let pci_bus_id = sanitize_pci_bus_id(cols[4]);
        let vram_mib = if is_unified {
            unified_mem_mib
        } else {
            parsed_vram
        };
        let device_paths = vec![
            format!("/dev/nvidia{index}"),
            "/dev/nvidiactl".into(),
            "/dev/nvidia-uvm".into(),
        ];
        if !device_paths.iter().all(|p| validate_device_path(p)) {
            continue;
        }
        devices.push(HostAccelerator {
            vendor: AcceleratorVendor::Nvidia,
            kind: DeviceKind::DiscreteGpu,
            device_id: device_id.to_owned(),
            model,
            vram_mib,
            device_paths,
            exclusive: true,
            claimed_by_cell: None,
            pci_bus_id,
            driver_version: driver.clone(),
            unified_memory: Some(is_unified),
        });
    }

    devices.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    devices
}

/// Run `nvidia-smi` with a strict wall-clock timeout and bounded stdout read.
/// Strictly non-fatal if `nvidia-smi` is absent, fails, or times out.
fn run_nvidia_smi_bounded() -> Option<String> {
    let mut child = Command::new("nvidia-smi")
        .args([
            "--query-gpu=index,uuid,name,memory.total,pci.bus_id",
            "--format=csv,noheader,nounits",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let mut stdout = child.stdout.take()?;
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let mut limited = (&mut stdout).take((MAX_PROBE_STDOUT_BYTES + 1) as u64);
        let _ = limited.read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + NVIDIA_SMI_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let bytes = reader.join().ok()?;
    if !status.is_some_and(|s| s.success()) || bytes.len() > MAX_PROBE_STDOUT_BYTES {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn parse_drm_vendor(raw: &str) -> Option<AcceleratorVendor> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "0x8086" => Some(AcceleratorVendor::Intel),
        "0x1002" => Some(AcceleratorVendor::Amd),
        _ => None,
    }
}

fn sanitize_hex_id(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    let hex = lower.strip_prefix("0x")?;
    if !(1..=8).contains(&hex.len()) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!("0x{hex}"))
}

fn parse_amd_vram_mib(sys_device_dir: &Path) -> Option<u32> {
    let raw = fs::read_to_string(sys_device_dir.join("mem_info_vram_total")).ok()?;
    let bytes = raw.trim().parse::<u64>().ok()?;
    let mib = bytes / (1024 * 1024);
    (mib > 0).then(|| u32::try_from(mib).ok()).flatten()
}

/// Injectable DRM iGPU discovery for `/dev/dri/renderD*` + `/sys/class/drm/renderD*/device/{vendor,device}`.
pub(super) fn discover_drm_igpus_in(
    dev_dri_dir: &Path,
    sys_drm_dir: &Path,
) -> Vec<HostAccelerator> {
    let Ok(entries) = fs::read_dir(dev_dri_dir) else {
        return Vec::new();
    };
    let mut node_names = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let dev_path = format!("/dev/dri/{name_str}");
        if name_str.starts_with("renderD") && validate_device_path(&dev_path) {
            node_names.push(name_str.to_owned());
        }
    }
    node_names.sort();

    let mut devices = Vec::new();
    for name in node_names {
        let sys_dev = sys_drm_dir.join(&name).join("device");
        let Ok(vendor_raw) = fs::read_to_string(sys_dev.join("vendor")) else {
            continue;
        };
        let Some(vendor) = parse_drm_vendor(&vendor_raw) else {
            continue;
        };
        let device_hex = fs::read_to_string(sys_dev.join("device"))
            .ok()
            .and_then(|s| sanitize_hex_id(&s));
        let vendor_label = match vendor {
            AcceleratorVendor::Intel => "Intel",
            AcceleratorVendor::Amd => "AMD",
            AcceleratorVendor::Nvidia => continue,
        };
        let model = match device_hex {
            Some(ref hex) => format!("{vendor_label} iGPU ({hex})"),
            None => format!("{vendor_label} iGPU"),
        };
        let vram_mib = if vendor == AcceleratorVendor::Amd {
            parse_amd_vram_mib(&sys_dev)
        } else {
            None
        };
        let device_paths = vec![format!("/dev/dri/{name}")];
        devices.push(HostAccelerator {
            vendor,
            kind: DeviceKind::IgpuRender,
            device_id: name,
            model,
            vram_mib,
            device_paths,
            exclusive: false,
            claimed_by_cell: None,
            pci_bus_id: None,
            driver_version: None,
            unified_memory: Some(true),
        });
    }
    devices
}

/// Discover all supported accelerators on the local host (non-fatal if none exist).
pub(super) fn discover_accelerators() -> Vec<HostAccelerator> {
    let nvidia_csv = run_nvidia_smi_bounded();
    let driver = read_nvidia_driver_version();
    let unified_mem = read_host_meminfo_mib();
    discover_accelerators_with(
        nvidia_csv.as_deref(),
        driver.as_deref(),
        unified_mem,
        Path::new("/dev/dri"),
        Path::new("/sys/class/drm"),
    )
}

/// Injectable discovery pipeline combining NVIDIA CSV and DRM sysfs probes.
pub(super) fn discover_accelerators_with(
    nvidia_csv: Option<&str>,
    driver_version: Option<&str>,
    unified_mem_mib: Option<u32>,
    dev_dri_dir: &Path,
    sys_drm_dir: &Path,
) -> Vec<HostAccelerator> {
    let mut devices = Vec::new();
    if let Some(csv) = nvidia_csv {
        devices.extend(parse_nvidia_smi_csv(csv, driver_version, unified_mem_mib));
    }
    devices.extend(discover_drm_igpus_in(dev_dri_dir, sys_drm_dir));
    devices.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    devices
}

fn gpu_dir(base: &Path) -> PathBuf {
    base.join("gpu")
}

fn claims_path(base: &Path) -> PathBuf {
    gpu_dir(base).join("claims.json")
}

pub(super) fn load_claims(base: &Path) -> io::Result<ClaimLedger> {
    let path = claims_path(base);
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(ClaimLedger::default()),
        Err(e) => return Err(e),
    };
    if bytes.len() > MAX_CLAIMS_FILE_BYTES {
        return Err(err("gpu claims ledger exceeds size limit"));
    }
    let ledger: ClaimLedger =
        serde_json::from_slice(&bytes).map_err(|_| err("corrupt gpu claims ledger"))?;
    for claim in &ledger.claims {
        if !valid_cell_id(&claim.cell_id)
            || !valid_device_id(&claim.device_id)
            || claim.device_paths.is_empty()
            || !claim.device_paths.iter().all(|p| validate_device_path(p))
            || (claim.kind == DeviceKind::DiscreteGpu && !claim.exclusive)
        {
            return Err(err("invalid entry in gpu claims ledger"));
        }
    }
    Ok(ledger)
}

fn save_claims_atomic(base: &Path, ledger: &ClaimLedger) -> io::Result<()> {
    let dir = gpu_dir(base);
    if !dir.try_exists()? {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    let payload = serde_json::to_vec_pretty(ledger).map_err(|_| err("serialize gpu claims"))?;
    let tmp = dir.join("claims.tmp");
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(&payload)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, claims_path(base))?;
    File::open(&dir)?.sync_all()?;
    Ok(())
}

fn overlay_claims(devices: &mut [HostAccelerator], ledger: &ClaimLedger) {
    let mut by_device: BTreeMap<&str, Vec<&DeviceClaim>> = BTreeMap::new();
    for claim in &ledger.claims {
        by_device
            .entry(claim.device_id.as_str())
            .or_default()
            .push(claim);
    }
    for dev in devices.iter_mut() {
        if let Some(claims) = by_device.get(dev.device_id.as_str()) {
            // Deterministic: exclusive claim takes precedence; otherwise lexicographically first cell.
            let chosen = claims
                .iter()
                .find(|c| c.exclusive)
                .or_else(|| claims.iter().min_by(|a, b| a.cell_id.cmp(&b.cell_id)));
            dev.claimed_by_cell = chosen.map(|c| c.cell_id.clone());
        } else {
            dev.claimed_by_cell = None;
        }
    }
}

/// Core claim routine with injectable discovered inventory for pure-Rust testing.
pub(super) fn claim_with_inventory(
    base: &Path,
    cell_id: &str,
    device_id: &str,
    exclusive: bool,
    discovered: &[HostAccelerator],
) -> Result<(DeviceClaim, Vec<OciDeviceMount>), ClaimError> {
    if !valid_cell_id(cell_id) {
        return Err(ClaimError::invalid("invalid cell_id"));
    }
    if !valid_device_id(device_id) {
        return Err(ClaimError::invalid("invalid device_id"));
    }
    let Some(device) = discovered.iter().find(|d| d.device_id == device_id) else {
        return Err(ClaimError::not_found("gpu device not found"));
    };
    if device.kind == DeviceKind::DiscreteGpu && !exclusive {
        return Err(ClaimError::conflict(
            "discrete GPU requires 1:1 exclusive claim",
        ));
    }
    let oci_mounts = render_oci_device_mounts(&device.device_paths)?;

    let mut ledger = load_claims(base)?;
    let existing_for_device: Vec<&DeviceClaim> = ledger
        .claims
        .iter()
        .filter(|c| c.device_id == device_id)
        .collect();

    // Idempotent if the exact same cell already holds a compatible claim.
    if let Some(existing) = existing_for_device.iter().find(|c| c.cell_id == cell_id) {
        if existing.exclusive == exclusive {
            let mounts = render_oci_device_mounts(&existing.device_paths)?;
            return Ok(((*existing).clone(), mounts));
        }
        return Err(ClaimError::conflict(
            "device already claimed by this cell with different exclusivity",
        ));
    }

    if exclusive {
        if !existing_for_device.is_empty() {
            return Err(ClaimError::conflict(
                "conflict: device already claimed by another cell",
            ));
        }
    } else {
        // Shared iGPU claim: refuse if exclusively locked or shared cap reached.
        if existing_for_device.iter().any(|c| c.exclusive) {
            return Err(ClaimError::conflict(
                "conflict: device exclusively claimed by another cell",
            ));
        }
        if existing_for_device.len() >= MAX_SHARED_IGPU_CLAIMS {
            return Err(ClaimError::conflict(
                "conflict: shared iGPU claim limit reached",
            ));
        }
    }

    let claim = DeviceClaim {
        device_id: device.device_id.clone(),
        cell_id: cell_id.to_owned(),
        exclusive,
        kind: device.kind,
        device_paths: device.device_paths.clone(),
        claimed_at: now_secs()?,
    };
    ledger.claims.push(claim.clone());
    ledger.claims.sort_by(|a, b| {
        a.device_id
            .cmp(&b.device_id)
            .then_with(|| a.cell_id.cmp(&b.cell_id))
    });
    save_claims_atomic(base, &ledger)?;
    Ok((claim, oci_mounts))
}

/// Release one or all GPU claims held by `cell_id`.
pub(super) fn release_claims(
    base: &Path,
    cell_id: &str,
    device_id: Option<&str>,
) -> Result<Vec<DeviceClaim>, ClaimError> {
    if !valid_cell_id(cell_id) {
        return Err(ClaimError::invalid("invalid cell_id"));
    }
    if let Some(dev) = device_id
        && !valid_device_id(dev)
    {
        return Err(ClaimError::invalid("invalid device_id"));
    }
    if !claims_path(base).try_exists()? {
        return Ok(Vec::new());
    }
    let mut ledger = load_claims(base)?;
    let mut released = Vec::new();
    let mut retained = Vec::with_capacity(ledger.claims.len());
    for claim in ledger.claims {
        let matches_cell = claim.cell_id == cell_id;
        let matches_dev = device_id.is_none_or(|d| claim.device_id == d);
        if matches_cell && matches_dev {
            released.push(claim);
        } else {
            retained.push(claim);
        }
    }
    if !released.is_empty() {
        ledger.claims = retained;
        save_claims_atomic(base, &ledger)?;
    }
    Ok(released)
}

/// Automatically reclaim stale GPU locks whose `cell_id` is no longer in `active_cell_ids`.
pub(super) fn reconcile_claims(
    base: &Path,
    active_cell_ids: &BTreeSet<String>,
) -> io::Result<Vec<DeviceClaim>> {
    if !claims_path(base).try_exists()? {
        return Ok(Vec::new());
    }
    let mut ledger = load_claims(base)?;
    let mut reclaimed = Vec::new();
    let mut retained = Vec::with_capacity(ledger.claims.len());
    for claim in ledger.claims {
        if active_cell_ids.contains(&claim.cell_id) {
            retained.push(claim);
        } else {
            reclaimed.push(claim);
        }
    }
    if !reclaimed.is_empty() {
        ledger.claims = retained;
        save_claims_atomic(base, &ledger)?;
    }
    Ok(reclaimed)
}

/// Best-effort host-side release helper called when a Cell finishes deletion.
pub(super) fn release_cell(base: &Path, cell_id: &str) -> io::Result<usize> {
    release_claims(base, cell_id, None)
        .map(|v| v.len())
        .map_err(ClaimError::into_io)
}

/// Dispatch handler for `["gpu-inventory"]`.
pub(super) fn inventory(base: &Path) -> io::Result<Value> {
    let mut devices = discover_accelerators();
    let ledger = load_claims(base)?;
    overlay_claims(&mut devices, &ledger);
    Ok(json!({
        "devices": devices,
        "claims": ledger.claims,
    }))
}

/// Dispatch handler for `["gpu-claim", cell_id, device_id, ...rest]`.
pub(super) fn claim(
    base: &Path,
    cell_id: &str,
    device_id: &str,
    rest: &[&str],
) -> io::Result<Value> {
    let exclusive = match rest {
        [] => true,
        ["--exclusive"] | ["--exclusive=true"] => true,
        ["--shared"] | ["--exclusive=false"] => false,
        _ => return Err(err("invalid gpu-claim flags")),
    };
    let discovered = discover_accelerators();
    let (claimed, oci_devices) =
        claim_with_inventory(base, cell_id, device_id, exclusive, &discovered)
            .map_err(ClaimError::into_io)?;
    Ok(json!({
        "claimed": true,
        "claim": claimed,
        "oci_devices": oci_devices,
    }))
}

/// Dispatch handler for `["gpu-release", cell_id, ...rest]`.
pub(super) fn release(base: &Path, cell_id: &str, rest: &[&str]) -> io::Result<Value> {
    let device_id = match rest {
        [] => None,
        [dev] => Some(*dev),
        _ => return Err(err("invalid gpu-release arguments")),
    };
    let released = release_claims(base, cell_id, device_id).map_err(ClaimError::into_io)?;
    Ok(json!({
        "released": released.len(),
        "claims": released,
    }))
}

/// Dispatch handler for `["gpu-reconcile", active_cell_ids...]`.
pub(super) fn reconcile(base: &Path, active: &[&str]) -> io::Result<Value> {
    let mut active_ids = BTreeSet::new();
    for id in active {
        if !valid_cell_id(id) {
            return Err(err("invalid active cell_id"));
        }
        active_ids.insert((*id).to_owned());
    }
    let reclaimed = reconcile_claims(base, &active_ids)?;
    Ok(json!({
        "reclaimed": reclaimed.len(),
        "claims": reclaimed,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("cells-gpu-test-{label}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn cell_id(digit: char) -> String {
        format!("c-{}", std::iter::repeat_n(digit, 32).collect::<String>())
    }

    #[test]
    fn parses_nvidia_discrete_and_dgx_spark_gb10_unified_memory_csv() {
        let discrete_csv = "\
0, GPU-11111111-2222-3333-4444-555555555555, NVIDIA L40S, 46068, 00000000:01:00.0
1, GPU-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee, NVIDIA RTX 6000 Ada Generation, 49140, 00000000:81:00.0
malformed line with too few columns
";
        let devs = parse_nvidia_smi_csv(discrete_csv, Some("570.124.06"), None);
        assert_eq!(devs.len(), 2);
        assert_eq!(devs[0].vendor, AcceleratorVendor::Nvidia);
        assert_eq!(devs[0].kind, DeviceKind::DiscreteGpu);
        assert_eq!(
            devs[0].device_id,
            "GPU-11111111-2222-3333-4444-555555555555"
        );
        assert_eq!(devs[0].model, "NVIDIA L40S");
        assert_eq!(devs[0].vram_mib, Some(46068));
        assert_eq!(devs[0].unified_memory, Some(false));
        assert_eq!(devs[0].driver_version.as_deref(), Some("570.124.06"));
        assert_eq!(devs[0].pci_bus_id.as_deref(), Some("00000000:01:00.0"));
        assert_eq!(
            devs[0].device_paths,
            vec!["/dev/nvidia0", "/dev/nvidiactl", "/dev/nvidia-uvm"]
        );
        assert!(devs[0].exclusive);
        assert_eq!(devs[0].claimed_by_cell, None);
        assert_eq!(
            devs[1].device_paths,
            vec!["/dev/nvidia1", "/dev/nvidiactl", "/dev/nvidia-uvm"]
        );

        // ARM64 NVIDIA GB10 Grace Blackwell (DGX Spark) reports [N/A] unified memory.
        let spark_csv =
            "0, GPU-gb10-spark-0000-0000-000000000001, NVIDIA GB10, [N/A], 0000000F:01:00.0\n";
        let spark_no_meminfo = parse_nvidia_smi_csv(spark_csv, Some("580.65.06"), None);
        assert_eq!(spark_no_meminfo.len(), 1);
        assert_eq!(spark_no_meminfo[0].model, "NVIDIA GB10");
        assert_eq!(spark_no_meminfo[0].vram_mib, None);
        assert_eq!(spark_no_meminfo[0].unified_memory, Some(true));
        assert!(spark_no_meminfo[0].exclusive);

        let meminfo_mib = parse_meminfo_total_mib("MemTotal:       127597620 kB\nMemFree: 100 kB");
        assert_eq!(meminfo_mib, Some(124_607));
        let spark_with_meminfo = parse_nvidia_smi_csv(spark_csv, Some("580.65.06"), meminfo_mib);
        assert_eq!(spark_with_meminfo[0].vram_mib, Some(124_607));
        assert_eq!(spark_with_meminfo[0].unified_memory, Some(true));
    }

    #[test]
    fn discovers_intel_and_amd_drm_igpus_and_handles_missing_dri() {
        let missing = TestDir::new("missing-dri");
        let empty = discover_drm_igpus_in(
            &missing.path().join("no-dri"),
            &missing.path().join("no-sys"),
        );
        assert!(empty.is_empty());

        let root = TestDir::new("drm-igpus");
        let dev_dri = root.path().join("dev_dri");
        let sys_drm = root.path().join("sys_drm");
        fs::create_dir_all(&dev_dri).unwrap();
        fs::create_dir_all(sys_drm.join("renderD128/device")).unwrap();
        fs::create_dir_all(sys_drm.join("renderD129/device")).unwrap();
        fs::create_dir_all(sys_drm.join("renderD130/device")).unwrap();

        // Create fake device node entries + ignored card0.
        fs::write(dev_dri.join("renderD128"), b"").unwrap();
        fs::write(dev_dri.join("renderD129"), b"").unwrap();
        fs::write(dev_dri.join("renderD130"), b"").unwrap();
        fs::write(dev_dri.join("card0"), b"").unwrap();

        // Intel iGPU on renderD128
        fs::write(sys_drm.join("renderD128/device/vendor"), "0x8086\n").unwrap();
        fs::write(sys_drm.join("renderD128/device/device"), "0x46a6\n").unwrap();

        // AMD iGPU on renderD129 with VRAM total
        fs::write(sys_drm.join("renderD129/device/vendor"), "0x1002\n").unwrap();
        fs::write(sys_drm.join("renderD129/device/device"), "0x164e\n").unwrap();
        fs::write(
            sys_drm.join("renderD129/device/mem_info_vram_total"),
            "4294967296\n",
        )
        .unwrap();

        // NVIDIA DRM render node (0x10de) is skipped by iGPU probe (handled via nvidia-smi)
        fs::write(sys_drm.join("renderD130/device/vendor"), "0x10de\n").unwrap();
        fs::write(sys_drm.join("renderD130/device/device"), "0x26b9\n").unwrap();

        let igpus = discover_drm_igpus_in(&dev_dri, &sys_drm);
        assert_eq!(igpus.len(), 2);

        assert_eq!(igpus[0].vendor, AcceleratorVendor::Intel);
        assert_eq!(igpus[0].kind, DeviceKind::IgpuRender);
        assert_eq!(igpus[0].device_id, "renderD128");
        assert_eq!(igpus[0].model, "Intel iGPU (0x46a6)");
        assert_eq!(igpus[0].vram_mib, None);
        assert_eq!(igpus[0].device_paths, vec!["/dev/dri/renderD128"]);
        assert!(!igpus[0].exclusive);

        assert_eq!(igpus[1].vendor, AcceleratorVendor::Amd);
        assert_eq!(igpus[1].kind, DeviceKind::IgpuRender);
        assert_eq!(igpus[1].device_id, "renderD129");
        assert_eq!(igpus[1].model, "AMD iGPU (0x164e)");
        assert_eq!(igpus[1].vram_mib, Some(4096));
        assert_eq!(igpus[1].device_paths, vec!["/dev/dri/renderD129"]);
        assert!(!igpus[1].exclusive);
    }

    #[test]
    fn enforces_exclusive_gpu_claim_idempotency_conflict_and_0600_perms() {
        let base = TestDir::new("exclusive-claim");
        let discovered = parse_nvidia_smi_csv(
            "0, GPU-gb10-spark-0001, NVIDIA GB10, [N/A], 0000000F:01:00.0\n",
            Some("580.65.06"),
            Some(124_607),
        );
        let cell_a = cell_id('a');
        let cell_b = cell_id('b');

        // Shared claim on discrete GPU is refused.
        let shared_err = claim_with_inventory(
            base.path(),
            &cell_a,
            "GPU-gb10-spark-0001",
            false,
            &discovered,
        )
        .unwrap_err();
        assert_eq!(shared_err.kind, ClaimErrorKind::Conflict);

        // First exclusive claim succeeds and renders verified OCI descriptors.
        let (claim1, mounts1) = claim_with_inventory(
            base.path(),
            &cell_a,
            "GPU-gb10-spark-0001",
            true,
            &discovered,
        )
        .unwrap();
        assert_eq!(claim1.cell_id, cell_a);
        assert_eq!(claim1.device_id, "GPU-gb10-spark-0001");
        assert!(claim1.exclusive);
        assert_eq!(mounts1.len(), 3);
        assert_eq!(mounts1[0].path, "/dev/nvidia0");
        assert_eq!(mounts1[1].path, "/dev/nvidiactl");
        assert_eq!(mounts1[2].path, "/dev/nvidia-uvm");

        // Verify ledger file permissions are strictly 0600.
        let mode = fs::metadata(claims_path(base.path()))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        // Re-claiming by the same cell is idempotent.
        let (claim2, _) = claim_with_inventory(
            base.path(),
            &cell_a,
            "GPU-gb10-spark-0001",
            true,
            &discovered,
        )
        .unwrap();
        assert_eq!(claim2, claim1);

        // Claiming by another cell is refused with Conflict (1:1 exclusive lock).
        let conflict = claim_with_inventory(
            base.path(),
            &cell_b,
            "GPU-gb10-spark-0001",
            true,
            &discovered,
        )
        .unwrap_err();
        assert_eq!(conflict.kind, ClaimErrorKind::Conflict);

        // Inventory overlay reflects active claim.
        let mut overlaid = discovered.clone();
        overlay_claims(&mut overlaid, &load_claims(base.path()).unwrap());
        assert_eq!(
            overlaid[0].claimed_by_cell.as_deref(),
            Some(cell_a.as_str())
        );

        // Release frees the GPU so cell_b can claim it.
        let released = release_claims(base.path(), &cell_a, None).unwrap();
        assert_eq!(released.len(), 1);
        let (claim_b, _) = claim_with_inventory(
            base.path(),
            &cell_b,
            "GPU-gb10-spark-0001",
            true,
            &discovered,
        )
        .unwrap();
        assert_eq!(claim_b.cell_id, cell_b);
    }

    #[test]
    fn shared_igpu_claims_respect_bounded_cap_and_reconcile_reclaims_stale_locks() {
        let base = TestDir::new("igpu-shared-reconcile");
        let igpu = vec![HostAccelerator {
            vendor: AcceleratorVendor::Intel,
            kind: DeviceKind::IgpuRender,
            device_id: "renderD128".into(),
            model: "Intel iGPU (0x46a6)".into(),
            vram_mib: None,
            device_paths: vec!["/dev/dri/renderD128".into()],
            exclusive: false,
            claimed_by_cell: None,
            pci_bus_id: None,
            driver_version: None,
            unified_memory: Some(true),
        }];

        let cells = [
            cell_id('1'),
            cell_id('2'),
            cell_id('3'),
            cell_id('4'),
            cell_id('5'),
        ];

        // Up to MAX_SHARED_IGPU_CLAIMS (4) shared claims succeed.
        for c in &cells[..4] {
            let (claim, mounts) =
                claim_with_inventory(base.path(), c, "renderD128", false, &igpu).unwrap();
            assert!(!claim.exclusive);
            assert_eq!(mounts.len(), 1);
            assert_eq!(mounts[0].path, "/dev/dri/renderD128");
        }

        // 5th shared claim is refused with Conflict (bounded cap).
        let cap_err =
            claim_with_inventory(base.path(), &cells[4], "renderD128", false, &igpu).unwrap_err();
        assert_eq!(cap_err.kind, ClaimErrorKind::Conflict);

        // Exclusive claim while shared claims exist is also refused.
        let excl_err =
            claim_with_inventory(base.path(), &cells[4], "renderD128", true, &igpu).unwrap_err();
        assert_eq!(excl_err.kind, ClaimErrorKind::Conflict);

        // Reconcile when cells[0] and cells[2] were deleted/stopped reclaims their stale locks.
        let active: BTreeSet<String> = [cells[1].clone(), cells[3].clone()].into_iter().collect();
        let reclaimed = reconcile_claims(base.path(), &active).unwrap();
        assert_eq!(reclaimed.len(), 2);
        let remaining = load_claims(base.path()).unwrap().claims;
        assert_eq!(remaining.len(), 2);
        assert!(remaining.iter().all(|c| active.contains(&c.cell_id)));

        // Now cell 5 can acquire a shared claim.
        claim_with_inventory(base.path(), &cells[4], "renderD128", false, &igpu).unwrap();
    }

    #[test]
    fn device_path_confinement_rejects_traversal_and_arbitrary_host_devices() {
        for valid in [
            "/dev/nvidia0",
            "/dev/nvidia15",
            "/dev/nvidiactl",
            "/dev/nvidia-uvm",
            "/dev/nvidia-uvm-tools",
            "/dev/nvidia-modeset",
            "/dev/dri/renderD128",
            "/dev/dri/renderD129",
        ] {
            assert!(validate_device_path(valid), "expected valid: {valid}");
        }

        for rejected in [
            "",
            "/dev/sda",
            "/dev/kvm",
            "/dev/mem",
            "/dev/kmem",
            "/etc/passwd",
            "/dev/dri/card0",
            "/dev/dri/renderD0128",
            "/dev/dri/renderD12",
            "/dev/dri/renderD128/../sda",
            "/dev/dri/../nvme0n1",
            "/dev/nvidia0/../mem",
            "/dev/nvidia00",
            "/dev/nvidia999",
            "/dev/nvidia0\n/dev/sda",
            "/dev//nvidia0",
            "dev/nvidia0",
        ] {
            assert!(
                !validate_device_path(rejected),
                "expected rejected: {rejected}"
            );
            let err = render_oci_device_mounts(&[rejected.into()]).unwrap_err();
            assert_eq!(err.kind, ClaimErrorKind::Invalid);
        }

        // Empty and duplicate path lists are also rejected.
        assert_eq!(
            render_oci_device_mounts(&[]).unwrap_err().kind,
            ClaimErrorKind::Invalid
        );
        assert_eq!(
            render_oci_device_mounts(&["/dev/nvidia0".into(), "/dev/nvidia0".into()])
                .unwrap_err()
                .kind,
            ClaimErrorKind::Invalid
        );
    }
}
