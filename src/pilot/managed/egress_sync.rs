//! Host-side dynamic egress policy synchronization, strict fail-closed validation,
//! atomic rule persistence, and VPN gateway Cell routing enforcement (RC85).
//!
//! All policy files under `$BASE/egress/` are written atomically with `0600`
//! permissions. Private/RFC1918, loopback, link-local, and cloud IMDS
//! (`169.254.169.254`) destinations are unconditionally blocked. Optional VPN
//! gateway routing strictly requires `kill_switch: true`.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fmt::Write as FmtWrite,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    net::{IpAddr, Ipv4Addr},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const EGRESS_DIR: &str = "egress";
const POLICIES_FILE: &str = "policies.json";
const MAX_PAYLOAD_BYTES: usize = 256 * 1024;
const MAX_POLICIES: usize = 256;
const MAX_ID_LEN: usize = 64;
const MAX_NAME_LEN: usize = 128;
const MAX_DESC_LEN: usize = 512;
const MAX_DOMAINS: usize = 256;
const MAX_CIDRS: usize = 128;
const MAX_PORTS: usize = 64;
const MAX_ROUTED_CIDRS: usize = 64;

const MANDATORY_BLOCKED_V4_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "169.254.169.254/32",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
];

const MANDATORY_BLOCKED_V6_CIDRS: &[&str] =
    &["::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"];

fn err(msg: &str) -> io::Error {
    io::Error::other(msg)
}

fn default_allowed_ports() -> Vec<u16> {
    vec![443]
}

const fn default_true() -> bool {
    true
}

fn default_vpn_protocol() -> String {
    "wireguard".into()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressMode {
    DenyAll,
    Allowlist,
    ProxyOnly,
}

impl EgressMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DenyAll => "deny_all",
            Self::Allowlist => "allowlist",
            Self::ProxyOnly => "proxy_only",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VpnGatewaySpec {
    pub gateway_cell_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_ip: Option<String>,
    #[serde(default = "default_vpn_protocol")]
    pub protocol: String,
    pub kill_switch: bool,
    #[serde(default)]
    pub routed_cidrs: Vec<String>,
    #[serde(default = "default_true")]
    pub force_dns: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EgressPolicySpec {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub mode: EgressMode,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    #[serde(default = "default_allowed_ports")]
    pub allowed_ports: Vec<u16>,
    #[serde(default = "default_true")]
    pub block_private_cidrs: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_gateway: Option<VpnGatewaySpec>,
    #[serde(default)]
    pub updated_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EgressSyncPayload {
    #[serde(default)]
    pub version: u64,
    #[serde(default)]
    pub synced_at: u64,
    pub policies: Vec<EgressPolicySpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressDecision {
    Allow,
    AllowViaVpnGateway,
    DenyInvalidPolicy,
    DenyInvalidDestination,
    DenyModeDenyAll,
    DenyProxyRequired,
    DenyPrivateAddress,
    DenyPortNotAllowed,
    DenyNotInAllowlist,
    DenyVpnKillSwitchRequired,
}

impl EgressDecision {
    pub fn is_allowed(self) -> bool {
        matches!(self, Self::Allow | Self::AllowViaVpnGateway)
    }
}

fn valid_net_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_ID_LEN
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

fn valid_text(value: &str, max_len: usize) -> bool {
    !value.trim().is_empty()
        && value.len() <= max_len
        && value.bytes().all(|b| b >= 0x20 && b != 0x7f)
}

fn valid_optional_text(value: &str, max_len: usize) -> bool {
    value.len() <= max_len && value.bytes().all(|b| b >= 0x20 && b != 0x7f)
}

fn valid_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn valid_fqdn(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    if !labels.iter().all(|l| valid_dns_label(l)) {
        return false;
    }
    let tld = labels[labels.len() - 1];
    tld.len() >= 2 && tld.bytes().any(|b| b.is_ascii_lowercase())
}

fn is_forbidden_hostname(host_lower: &str) -> bool {
    host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower == "metadata.google.internal"
        || host_lower == "instance-data"
}

pub fn valid_domain_pattern(pattern: &str) -> bool {
    if pattern.is_empty() || pattern.len() > 255 {
        return false;
    }
    let fqdn = if let Some(rest) = pattern.strip_prefix("*.") {
        if rest.contains('*') {
            return false;
        }
        rest
    } else if pattern.contains('*') {
        return false;
    } else {
        pattern
    };
    valid_fqdn(fqdn) && !is_forbidden_hostname(fqdn)
}

pub fn parse_cidr(cidr: &str) -> Option<(IpAddr, u8)> {
    let (ip_str, prefix_str) = cidr.split_once('/')?;
    if prefix_str.contains('/') || ip_str.is_empty() || prefix_str.is_empty() {
        return None;
    }
    let ip: IpAddr = ip_str.parse().ok()?;
    if ip.to_string() != ip_str {
        return None;
    }
    let prefix: u8 = prefix_str.parse().ok()?;
    if prefix.to_string() != prefix_str {
        return None;
    }
    let max_prefix = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    (prefix <= max_prefix).then_some((ip, prefix))
}

fn valid_ip(raw: &str) -> bool {
    raw.parse::<IpAddr>().is_ok_and(|ip| ip.to_string() == raw)
}

fn no_duplicates<T: Ord>(items: &[T]) -> bool {
    let mut seen = BTreeSet::new();
    items.iter().all(|item| seen.insert(item))
}

fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        // Cloud IMDS (169.254.169.254) is already link-local, checked explicitly too.
        || ip == Ipv4Addr::new(169, 254, 169, 254)
        // RFC 6598 CGNAT (100.64.0.0/10)
        || (a == 100 && (b & 0b1100_0000) == 64)
        // IETF protocol assignments (192.0.0.0/24) and benchmark (198.18.0.0/15)
        || (a == 192 && b == 0)
        || (a == 198 && (18..=19).contains(&b))
        // "This network" (0.0.0.0/8) and reserved (240.0.0.0/4)
        || a == 0
        || a >= 240
}

pub fn is_private_or_imds_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_ipv4(mapped);
            }
            let segments = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // ULA fc00::/7
                || (segments[0] & 0xfe00) == 0xfc00
                // Link-local fe80::/10
                || (segments[0] & 0xffc0) == 0xfe80
        }
    }
}

fn ip_in_cidr(ip: IpAddr, network: IpAddr, prefix: u8) -> bool {
    match (ip, network) {
        (IpAddr::V4(ip4), IpAddr::V4(net4)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - u32::from(prefix));
            (u32::from(ip4) & mask) == (u32::from(net4) & mask)
        }
        (IpAddr::V6(ip6), IpAddr::V6(net6)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - u32::from(prefix));
            (u128::from(ip6) & mask) == (u128::from(net6) & mask)
        }
        _ => false,
    }
}

fn cidrs_overlap(a: (IpAddr, u8), b: (IpAddr, u8)) -> bool {
    let min_prefix = a.1.min(b.1);
    ip_in_cidr(a.0, b.0, min_prefix)
}

fn cidr_overlaps_mandatory_blocked(cidr: (IpAddr, u8)) -> bool {
    if is_private_or_imds_ip(cidr.0) {
        return true;
    }
    let blocked_list = match cidr.0 {
        IpAddr::V4(_) => MANDATORY_BLOCKED_V4_CIDRS,
        IpAddr::V6(_) => MANDATORY_BLOCKED_V6_CIDRS,
    };
    blocked_list
        .iter()
        .filter_map(|raw| parse_cidr(raw))
        .any(|blocked| cidrs_overlap(cidr, blocked))
}

fn validate_vpn_gateway(gw: &VpnGatewaySpec) -> io::Result<()> {
    if !gw.kill_switch {
        return Err(err("VPN gateway routing requires kill_switch: true"));
    }
    if !valid_net_id(&gw.gateway_cell_id) {
        return Err(err("invalid VPN gateway_cell_id"));
    }
    if let Some(ip) = gw.gateway_ip.as_deref()
        && !valid_ip(ip)
    {
        return Err(err("invalid VPN gateway_ip"));
    }
    if !matches!(
        gw.protocol.as_str(),
        "wireguard" | "openvpn" | "tailscale" | "socks5"
    ) {
        return Err(err("unsupported VPN gateway protocol"));
    }
    if gw.routed_cidrs.len() > MAX_ROUTED_CIDRS || !no_duplicates(&gw.routed_cidrs) {
        return Err(err("invalid VPN gateway routed_cidrs"));
    }
    for cidr in &gw.routed_cidrs {
        if parse_cidr(cidr).is_none() {
            return Err(err("invalid CIDR in VPN gateway routed_cidrs"));
        }
    }
    Ok(())
}

pub fn validate_policy(policy: &EgressPolicySpec) -> io::Result<()> {
    if !valid_net_id(&policy.id) {
        return Err(err("invalid egress policy id"));
    }
    if !valid_text(&policy.name, MAX_NAME_LEN) {
        return Err(err("invalid egress policy name"));
    }
    if !valid_optional_text(&policy.description, MAX_DESC_LEN) {
        return Err(err("invalid egress policy description"));
    }
    if !policy.block_private_cidrs {
        return Err(err("mandatory block_private_cidrs must be true"));
    }
    if policy.allowed_domains.len() > MAX_DOMAINS || !no_duplicates(&policy.allowed_domains) {
        return Err(err("invalid allowed_domains list"));
    }
    for domain in &policy.allowed_domains {
        if !valid_domain_pattern(domain) {
            return Err(err("invalid domain pattern in allowed_domains"));
        }
    }
    if policy.allowed_cidrs.len() > MAX_CIDRS || !no_duplicates(&policy.allowed_cidrs) {
        return Err(err("invalid allowed_cidrs list"));
    }
    for raw_cidr in &policy.allowed_cidrs {
        let Some(parsed) = parse_cidr(raw_cidr) else {
            return Err(err("invalid CIDR in allowed_cidrs"));
        };
        if cidr_overlaps_mandatory_blocked(parsed) {
            return Err(err(
                "allowed_cidrs must not include private, loopback, or IMDS ranges",
            ));
        }
    }
    if policy.allowed_ports.len() > MAX_PORTS || !no_duplicates(&policy.allowed_ports) {
        return Err(err("invalid allowed_ports list"));
    }
    if policy.allowed_ports.contains(&0) {
        return Err(err("egress ports must be in 1..=65535"));
    }
    if let Some(profile) = policy.proxy_profile.as_deref()
        && !valid_net_id(profile)
    {
        return Err(err("invalid proxy_profile"));
    }
    if let Some(team) = policy.team_id.as_deref()
        && !valid_net_id(team)
    {
        return Err(err("invalid team_id"));
    }
    if let Some(gw) = &policy.vpn_gateway {
        validate_vpn_gateway(gw)?;
    }
    Ok(())
}

fn domain_matches(pattern: &str, host_lower: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix('*') {
        host_lower
            .strip_suffix(suffix)
            .is_some_and(|prefix| !prefix.is_empty())
    } else {
        pattern == host_lower
    }
}

/// Pure, fail-closed egress evaluator enforcing domain/port/private-IP/IMDS
/// blocking and VPN gateway kill-switch routing validation.
pub fn evaluate_egress(policy: &EgressPolicySpec, host: &str, port: u16) -> EgressDecision {
    if let Some(gw) = &policy.vpn_gateway
        && !gw.kill_switch
    {
        return EgressDecision::DenyVpnKillSwitchRequired;
    }
    if validate_policy(policy).is_err() {
        return EgressDecision::DenyInvalidPolicy;
    }
    if port == 0
        || host.is_empty()
        || host.len() > 253
        || host
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'?' | b'#' | b'@'))
    {
        return EgressDecision::DenyInvalidDestination;
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_private_or_imds_ip(ip) {
            return EgressDecision::DenyPrivateAddress;
        }
        match policy.mode {
            EgressMode::DenyAll => return EgressDecision::DenyModeDenyAll,
            EgressMode::ProxyOnly => return EgressDecision::DenyProxyRequired,
            EgressMode::Allowlist => {}
        }
        if !policy.allowed_ports.contains(&port) {
            return EgressDecision::DenyPortNotAllowed;
        }
        let matched = policy
            .allowed_cidrs
            .iter()
            .filter_map(|c| parse_cidr(c))
            .any(|(net, prefix)| ip_in_cidr(ip, net, prefix));
        if !matched {
            return EgressDecision::DenyNotInAllowlist;
        }
        if let Some(gw) = &policy.vpn_gateway {
            if !gw.routed_cidrs.is_empty()
                && !gw
                    .routed_cidrs
                    .iter()
                    .filter_map(|c| parse_cidr(c))
                    .any(|(net, prefix)| ip_in_cidr(ip, net, prefix))
            {
                return EgressDecision::DenyNotInAllowlist;
            }
            return EgressDecision::AllowViaVpnGateway;
        }
        return EgressDecision::Allow;
    }

    let host_lower = host.to_ascii_lowercase();
    if is_forbidden_hostname(&host_lower) {
        return EgressDecision::DenyPrivateAddress;
    }
    if !valid_fqdn(&host_lower) {
        return EgressDecision::DenyInvalidDestination;
    }
    match policy.mode {
        EgressMode::DenyAll => return EgressDecision::DenyModeDenyAll,
        EgressMode::ProxyOnly => return EgressDecision::DenyProxyRequired,
        EgressMode::Allowlist => {}
    }
    if !policy.allowed_ports.contains(&port) {
        return EgressDecision::DenyPortNotAllowed;
    }
    let matched = policy
        .allowed_domains
        .iter()
        .any(|pat| domain_matches(pat, &host_lower));
    if !matched {
        return EgressDecision::DenyNotInAllowlist;
    }
    if policy.vpn_gateway.is_some() {
        EgressDecision::AllowViaVpnGateway
    } else {
        EgressDecision::Allow
    }
}

fn egress_dir(base: &Path) -> io::Result<PathBuf> {
    let dir = base.join(EGRESS_DIR);
    if !dir.try_exists()? {
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
    }
    let meta = dir.symlink_metadata()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(err("unsafe egress directory"));
    }
    Ok(dir)
}

fn write_atomic_0600(dir: &Path, filename: &str, contents: &[u8]) -> io::Result<PathBuf> {
    let target = dir.join(filename);
    if let Ok(meta) = target.symlink_metadata()
        && meta.file_type().is_symlink()
    {
        return Err(err("refusing to overwrite symlink in egress directory"));
    }
    let tmp = dir.join(format!(".{filename}.tmp"));
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(contents)?;
    f.sync_all()?;
    drop(f);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    fs::rename(&tmp, &target)?;
    File::open(dir)?.sync_all()?;
    Ok(target)
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn render_policy_rules(policy: &EgressPolicySpec) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Bitop Cells Worker Egress Enforcement Rules (RC85)");
    let _ = writeln!(out, "policy_id = {}", policy.id);
    let _ = writeln!(out, "mode = {}", policy.mode.as_str());
    let _ = writeln!(out, "block_private_cidrs = true");
    let _ = writeln!(out, "default_action = drop");

    for cidr in MANDATORY_BLOCKED_V4_CIDRS {
        let _ = writeln!(out, "deny_cidr_v4 = {cidr}");
    }
    for cidr in MANDATORY_BLOCKED_V6_CIDRS {
        let _ = writeln!(out, "deny_cidr_v6 = {cidr}");
    }

    if let Some(profile) = &policy.proxy_profile {
        let _ = writeln!(out, "proxy_profile = {profile}");
    }
    if let Some(team) = &policy.team_id {
        let _ = writeln!(out, "team_id = {team}");
    }

    if policy.mode == EgressMode::Allowlist {
        for port in &policy.allowed_ports {
            let _ = writeln!(out, "allow_port = {port}");
        }
        for domain in &policy.allowed_domains {
            let _ = writeln!(out, "allow_domain = {domain}");
        }
        for cidr in &policy.allowed_cidrs {
            let _ = writeln!(out, "allow_cidr = {cidr}");
        }
    }

    if let Some(gw) = &policy.vpn_gateway {
        let _ = writeln!(out, "\n[vpn_gateway]");
        let _ = writeln!(out, "gateway_cell_id = {}", gw.gateway_cell_id);
        let _ = writeln!(out, "protocol = {}", gw.protocol);
        if let Some(ip) = &gw.gateway_ip {
            let _ = writeln!(out, "gateway_ip = {ip}");
        }
        let _ = writeln!(out, "kill_switch = true");
        let _ = writeln!(out, "force_dns = {}", gw.force_dns);
        let _ = writeln!(out, "kill_switch_rule = drop_all_non_tunnel_egress");
        for cidr in &gw.routed_cidrs {
            let _ = writeln!(out, "route_cidr = {cidr}");
        }
    }

    out
}

fn rule_filename(policy_id: &str) -> String {
    format!("policy-{policy_id}.rules")
}

pub(super) fn sync(base: &Path, payload_json: &str) -> io::Result<Value> {
    if payload_json.is_empty() || payload_json.len() > MAX_PAYLOAD_BYTES {
        return Err(err("invalid or oversized egress sync payload"));
    }
    let mut payload: EgressSyncPayload =
        serde_json::from_str(payload_json).map_err(|_| err("invalid egress sync JSON"))?;
    if payload.policies.len() > MAX_POLICIES {
        return Err(err("too many egress policies"));
    }
    let mut seen_ids = BTreeSet::new();
    for policy in &payload.policies {
        validate_policy(policy)?;
        if !seen_ids.insert(policy.id.clone()) {
            return Err(err("duplicate egress policy id"));
        }
    }
    payload.policies.sort_by(|a, b| a.id.cmp(&b.id));
    if payload.synced_at == 0 {
        payload.synced_at = now_secs();
    }

    let dir = egress_dir(base)?;
    let encoded = serde_json::to_vec_pretty(&payload)?;
    let digest = sha256_hex(&encoded);
    write_atomic_0600(&dir, POLICIES_FILE, &encoded)?;

    let mut active_files = BTreeSet::new();
    let mut rule_files = Vec::with_capacity(payload.policies.len());
    for policy in &payload.policies {
        let fname = rule_filename(&policy.id);
        let rendered = render_policy_rules(policy);
        write_atomic_0600(&dir, &fname, rendered.as_bytes())?;
        active_files.insert(fname.clone());
        rule_files.push(fname);
    }

    // Remove stale per-policy rule files no longer in the synced policy set.
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with("policy-")
            && name_str.ends_with(".rules")
            && !active_files.contains(name_str.as_ref())
        {
            let path = entry.path();
            if path.symlink_metadata()?.is_file() {
                fs::remove_file(path)?;
            }
        }
    }
    File::open(&dir)?.sync_all()?;

    let policy_ids: Vec<&str> = payload.policies.iter().map(|p| p.id.as_str()).collect();
    let vpn_gateway_policies = payload
        .policies
        .iter()
        .filter(|p| p.vpn_gateway.is_some())
        .count();

    Ok(json!({
        "synced": true,
        "version": payload.version,
        "synced_at": payload.synced_at,
        "policy_count": payload.policies.len(),
        "policy_ids": policy_ids,
        "vpn_gateway_policies": vpn_gateway_policies,
        "enforcing_private_block": true,
        "sha256": digest,
        "rule_files": rule_files,
    }))
}

pub(super) fn status(base: &Path) -> io::Result<Value> {
    let dir = base.join(EGRESS_DIR);
    let policies_path = dir.join(POLICIES_FILE);
    if !policies_path.try_exists()? {
        return Ok(json!({
            "configured": false,
            "version": 0,
            "synced_at": null,
            "policy_count": 0,
            "policy_ids": [],
            "vpn_gateway_policies": 0,
            "enforcing_private_block": true,
            "sha256": null,
            "rule_files": [],
        }));
    }
    if dir.symlink_metadata()?.file_type().is_symlink() {
        return Err(err("unsafe egress directory"));
    }
    let meta = policies_path.symlink_metadata()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() as usize > MAX_PAYLOAD_BYTES {
        return Err(err("unsafe or oversized egress policies file"));
    }
    let bytes = fs::read(&policies_path)?;
    let payload: EgressSyncPayload =
        serde_json::from_slice(&bytes).map_err(|_| err("corrupted egress policies file"))?;
    for policy in &payload.policies {
        validate_policy(policy)?;
    }
    let digest = sha256_hex(&bytes);
    let mut rule_files = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("policy-") && name.ends_with(".rules") {
            rule_files.push(name);
        }
    }
    rule_files.sort();
    let policy_ids: Vec<&str> = payload.policies.iter().map(|p| p.id.as_str()).collect();
    let vpn_gateway_policies = payload
        .policies
        .iter()
        .filter(|p| p.vpn_gateway.is_some())
        .count();

    Ok(json!({
        "configured": true,
        "version": payload.version,
        "synced_at": payload.synced_at,
        "policy_count": payload.policies.len(),
        "policy_ids": policy_ids,
        "vpn_gateway_policies": vpn_gateway_policies,
        "enforcing_private_block": true,
        "sha256": digest,
        "rule_files": rule_files,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_policy() -> EgressPolicySpec {
        EgressPolicySpec {
            id: "egress-build".into(),
            name: "Build Allowlist".into(),
            description: "Allows GitHub and npm over HTTPS".into(),
            mode: EgressMode::Allowlist,
            allowed_domains: vec!["github.com".into(), "*.npmjs.org".into()],
            allowed_cidrs: vec!["198.51.100.0/24".into(), "2001:db8::/32".into()],
            allowed_ports: vec![443],
            block_private_cidrs: true,
            proxy_profile: None,
            team_id: Some("team-eng".into()),
            vpn_gateway: None,
            updated_at: 1_700_000_000,
        }
    }

    fn temp_base(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "cells-egress-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn validates_policies_and_rejects_unsafe_specs() {
        let ok = sample_policy();
        assert!(validate_policy(&ok).is_ok());

        // Must enforce block_private_cidrs == true.
        let mut no_priv = sample_policy();
        no_priv.block_private_cidrs = false;
        assert!(validate_policy(&no_priv).is_err());

        // Reject port 0.
        let mut zero_port = sample_policy();
        zero_port.allowed_ports = vec![0, 443];
        assert!(validate_policy(&zero_port).is_err());

        // Reject bare wildcard or bad domain syntax.
        for bad_domain in [
            "*",
            "*.com",
            "https://github.com",
            "github.com:443",
            "GITHUB.COM",
            "localhost",
            "sub.localhost",
            "bad domain.com",
        ] {
            let mut bad = sample_policy();
            bad.allowed_domains = vec![bad_domain.into()];
            assert!(
                validate_policy(&bad).is_err(),
                "expected rejection for domain {bad_domain}"
            );
        }

        // Reject private/loopback/IMDS CIDRs in allowed_cidrs.
        for bad_cidr in [
            "169.254.169.254/32",
            "169.254.0.0/16",
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.1.0/24",
            "0.0.0.0/0",
            "::1/128",
            "fc00::/7",
            "fe80::/10",
        ] {
            let mut bad = sample_policy();
            bad.allowed_cidrs = vec![bad_cidr.into()];
            assert!(
                validate_policy(&bad).is_err(),
                "expected rejection for private CIDR {bad_cidr}"
            );
        }

        // Reject VPN gateway without mandatory kill_switch: true.
        let mut bad_vpn = sample_policy();
        bad_vpn.vpn_gateway = Some(VpnGatewaySpec {
            gateway_cell_id: "c-vpn-gw-01".into(),
            gateway_ip: Some("10.90.0.10".into()),
            protocol: "wireguard".into(),
            kill_switch: false,
            routed_cidrs: vec!["0.0.0.0/0".into()],
            force_dns: true,
        });
        assert!(validate_policy(&bad_vpn).is_err());

        // Accept valid VPN gateway with kill_switch: true.
        bad_vpn.vpn_gateway.as_mut().unwrap().kill_switch = true;
        assert!(validate_policy(&bad_vpn).is_ok());
    }

    #[test]
    fn evaluate_egress_enforces_fail_closed_rules_and_vpn_gateway() {
        let p = sample_policy();
        assert_eq!(
            evaluate_egress(&p, "github.com", 443),
            EgressDecision::Allow
        );
        assert_eq!(
            evaluate_egress(&p, "GITHUB.COM", 443),
            EgressDecision::Allow
        );
        assert_eq!(
            evaluate_egress(&p, "registry.npmjs.org", 443),
            EgressDecision::Allow
        );
        assert_eq!(
            evaluate_egress(&p, "198.51.100.42", 443),
            EgressDecision::Allow
        );
        assert_eq!(
            evaluate_egress(&p, "2001:db8::1", 443),
            EgressDecision::Allow
        );

        // Domain & port denials.
        assert_eq!(
            evaluate_egress(&p, "npmjs.org", 443),
            EgressDecision::DenyNotInAllowlist
        );
        assert_eq!(
            evaluate_egress(&p, "evil-github.com", 443),
            EgressDecision::DenyNotInAllowlist
        );
        assert_eq!(
            evaluate_egress(&p, "github.com", 80),
            EgressDecision::DenyPortNotAllowed
        );
        assert_eq!(
            evaluate_egress(&p, "github.com", 0),
            EgressDecision::DenyInvalidDestination
        );

        // Mandatory private / loopback / IMDS blocking.
        for blocked_dest in [
            "169.254.169.254",
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.10",
            "100.64.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:169.254.169.254",
            "::ffff:127.0.0.1",
            "localhost",
            "api.localhost",
            "metadata.google.internal",
        ] {
            assert_eq!(
                evaluate_egress(&p, blocked_dest, 443),
                EgressDecision::DenyPrivateAddress,
                "expected private block for {blocked_dest}"
            );
        }

        // DenyAll & ProxyOnly modes fail closed.
        let mut deny_all = sample_policy();
        deny_all.mode = EgressMode::DenyAll;
        assert_eq!(
            evaluate_egress(&deny_all, "github.com", 443),
            EgressDecision::DenyModeDenyAll
        );

        let mut proxy_only = sample_policy();
        proxy_only.mode = EgressMode::ProxyOnly;
        proxy_only.proxy_profile = Some("corp-proxy".into());
        assert_eq!(
            evaluate_egress(&proxy_only, "github.com", 443),
            EgressDecision::DenyProxyRequired
        );

        // VPN gateway routing with kill_switch validation.
        let mut vpn_policy = sample_policy();
        vpn_policy.vpn_gateway = Some(VpnGatewaySpec {
            gateway_cell_id: "c-vpn-gw-01".into(),
            gateway_ip: Some("10.90.0.10".into()),
            protocol: "wireguard".into(),
            kill_switch: true,
            routed_cidrs: vec!["198.51.100.0/24".into()],
            force_dns: true,
        });
        assert_eq!(
            evaluate_egress(&vpn_policy, "github.com", 443),
            EgressDecision::AllowViaVpnGateway
        );
        assert_eq!(
            evaluate_egress(&vpn_policy, "198.51.100.5", 443),
            EgressDecision::AllowViaVpnGateway
        );
        // IPv6 allowed by allowed_cidrs but not routed by VPN gateway routed_cidrs -> denied.
        assert_eq!(
            evaluate_egress(&vpn_policy, "2001:db8::1", 443),
            EgressDecision::DenyNotInAllowlist
        );
        // IMDS still blocked even with VPN gateway.
        assert_eq!(
            evaluate_egress(&vpn_policy, "169.254.169.254", 443),
            EgressDecision::DenyPrivateAddress
        );
        // Disabling kill_switch fails closed immediately.
        vpn_policy.vpn_gateway.as_mut().unwrap().kill_switch = false;
        assert_eq!(
            evaluate_egress(&vpn_policy, "github.com", 443),
            EgressDecision::DenyVpnKillSwitchRequired
        );
    }

    #[test]
    fn sync_persists_0600_files_renders_rules_and_prunes_stale_entries() {
        let base = temp_base("sync");
        let initial = status(&base).unwrap();
        assert_eq!(initial["configured"], false);
        assert_eq!(initial["policy_count"], 0);

        let mut vpn_pol = sample_policy();
        vpn_pol.id = "egress-vpn".into();
        vpn_pol.vpn_gateway = Some(VpnGatewaySpec {
            gateway_cell_id: "c-vpn-exit".into(),
            gateway_ip: Some("10.90.0.99".into()),
            protocol: "wireguard".into(),
            kill_switch: true,
            routed_cidrs: vec!["0.0.0.0/0".into()],
            force_dns: true,
        });

        let payload = EgressSyncPayload {
            version: 1,
            synced_at: 1_700_000_123,
            policies: vec![vpn_pol, sample_policy()],
        };
        let receipt = sync(&base, &serde_json::to_string(&payload).unwrap()).unwrap();
        assert_eq!(receipt["synced"], true);
        assert_eq!(receipt["policy_count"], 2);
        assert_eq!(receipt["vpn_gateway_policies"], 1);
        assert_eq!(receipt["policy_ids"], json!(["egress-build", "egress-vpn"]));

        // Verify 0600 permissions on policies.json and rendered rule files.
        let policies_path = base.join("egress/policies.json");
        let mode = fs::metadata(&policies_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let vpn_rules_path = base.join("egress/policy-egress-vpn.rules");
        let rule_mode = fs::metadata(&vpn_rules_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(rule_mode, 0o600);
        let vpn_rules = fs::read_to_string(&vpn_rules_path).unwrap();
        assert!(vpn_rules.contains("deny_cidr_v4 = 169.254.169.254/32"));
        assert!(vpn_rules.contains("kill_switch = true"));
        assert!(vpn_rules.contains("kill_switch_rule = drop_all_non_tunnel_egress"));
        assert!(vpn_rules.contains("gateway_cell_id = c-vpn-exit"));

        // Verify status matches synced receipt.
        let st = status(&base).unwrap();
        assert_eq!(st["configured"], true);
        assert_eq!(st["policy_count"], 2);
        assert_eq!(st["sha256"], receipt["sha256"]);

        // Re-sync with only one policy: stale policy-egress-vpn.rules must be removed.
        let pruned = EgressSyncPayload {
            version: 2,
            synced_at: 1_700_000_200,
            policies: vec![sample_policy()],
        };
        let receipt2 = sync(&base, &serde_json::to_string(&pruned).unwrap()).unwrap();
        assert_eq!(receipt2["policy_count"], 1);
        assert!(!vpn_rules_path.exists());
        assert!(base.join("egress/policy-egress-build.rules").exists());

        // Reject invalid sync payload without clobbering existing active policies.
        let bad_json = r#"{"version":3,"policies":[{"id":"bad","name":"Bad","mode":"allowlist","block_private_cidrs":false}]}"#;
        assert!(sync(&base, bad_json).is_err());
        let st_after = status(&base).unwrap();
        assert_eq!(st_after["policy_count"], 1);
        assert_eq!(st_after["version"], 2);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn dispatch_handles_egress_sync_and_status_commands() {
        let base = temp_base("dispatch").canonicalize().unwrap();
        let st0 = super::super::dispatch(&base, &["egress-status"]).unwrap();
        assert_eq!(st0["configured"], false);

        let payload = EgressSyncPayload {
            version: 1,
            synced_at: 1_700_000_555,
            policies: vec![sample_policy()],
        };
        let raw = serde_json::to_string(&payload).unwrap();
        let synced = super::super::dispatch(&base, &["egress-sync", &raw]).unwrap();
        assert_eq!(synced["synced"], true);
        assert_eq!(synced["policy_count"], 1);

        let st1 = super::super::dispatch(&base, &["egress-status"]).unwrap();
        assert_eq!(st1["configured"], true);
        assert_eq!(st1["policy_count"], 1);
        assert_eq!(st1["sha256"], synced["sha256"]);

        let _ = fs::remove_dir_all(&base);
    }
}
