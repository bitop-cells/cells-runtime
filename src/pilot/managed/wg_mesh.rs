//! Host-side WireGuard mesh key management, config staging, and live sync.
//!
//! Private keys are generated and stored exclusively on the worker host (`0600`)
//! and are never transmitted over `cells-link` or returned in API responses.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

const INTERFACE_NAME: &str = "wg-cells";
const DEFAULT_PORT: u16 = 51820;
const MAX_PEERS: usize = 256;
const MAX_PING_PROBES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct WgPeerTelemetry {
    pub public_key: String,
    pub endpoint: Option<String>,
    pub latest_handshake: Option<u64>,
    pub handshake_age_secs: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rtt_ms: Option<u32>,
    #[serde(skip)]
    pub mesh_ip: Option<IpAddr>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WgSyncPeer {
    pub host: String,
    pub public_key: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WgSyncSpec {
    pub mesh_ip: String,
    #[serde(default = "default_port")]
    pub listen_port: u16,
    #[serde(default)]
    pub peers: Vec<WgSyncPeer>,
}

fn default_port() -> u16 {
    DEFAULT_PORT
}

fn err(msg: &str) -> io::Error {
    io::Error::other(msg)
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub(super) fn valid_wg_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.len() != 44 || bytes[43] != b'=' {
        return false;
    }
    for &b in &bytes[..42] {
        if b64_val(b).is_none() {
            return false;
        }
    }
    b64_val(bytes[42]).is_some_and(|v| v & 0b11 == 0)
}

fn valid_host_label(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 64
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn valid_ip(raw: &str) -> bool {
    raw.parse::<IpAddr>().is_ok_and(|ip| ip.to_string() == raw)
}

fn valid_cidr(raw: &str) -> bool {
    let Some((ip_str, prefix_str)) = raw.split_once('/') else {
        return false;
    };
    let Ok(ip) = ip_str.parse::<IpAddr>() else {
        return false;
    };
    if ip.to_string() != ip_str {
        return false;
    }
    let Ok(prefix) = prefix_str.parse::<u8>() else {
        return false;
    };
    if prefix.to_string() != prefix_str {
        return false;
    }
    match ip {
        IpAddr::V4(_) => prefix <= 32,
        IpAddr::V6(_) => prefix <= 128,
    }
}

fn valid_endpoint(ep: &str) -> bool {
    if ep.is_empty() || ep.len() > 260 || ep.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return false;
    }
    let (host, port_str) = if let Some(rest) = ep.strip_prefix('[') {
        let Some((v6, port)) = rest.split_once("]:") else {
            return false;
        };
        if v6.parse::<Ipv6Addr>().is_err() {
            return false;
        }
        (v6, port)
    } else {
        let Some((h, port)) = ep.rsplit_once(':') else {
            return false;
        };
        let is_v4 = h.parse::<Ipv4Addr>().is_ok_and(|ip| ip.to_string() == h);
        let is_dns = !h.is_empty()
            && h.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
        if !is_v4 && !is_dns {
            return false;
        }
        (h, port)
    };
    !host.is_empty()
        && port_str
            .parse::<u16>()
            .ok()
            .is_some_and(|p| p > 0 && p.to_string() == port_str)
}

fn validate_spec(spec: &WgSyncSpec) -> io::Result<()> {
    if !valid_ip(&spec.mesh_ip) {
        return Err(err("invalid WireGuard mesh_ip"));
    }
    if spec.listen_port == 0 {
        return Err(err("invalid WireGuard listen_port"));
    }
    if spec.peers.len() > MAX_PEERS {
        return Err(err("too many WireGuard peers"));
    }
    for peer in &spec.peers {
        if !valid_host_label(&peer.host) {
            return Err(err("invalid WireGuard peer host"));
        }
        if !valid_wg_key(&peer.public_key) {
            return Err(err("invalid WireGuard peer public_key"));
        }
        if let Some(ep) = &peer.endpoint
            && !valid_endpoint(ep)
        {
            return Err(err("invalid WireGuard peer endpoint"));
        }
        if peer.allowed_ips.is_empty() || peer.allowed_ips.iter().any(|c| !valid_cidr(c)) {
            return Err(err("invalid WireGuard peer allowed_ips"));
        }
    }
    Ok(())
}

fn wg_dir(base: &Path) -> io::Result<PathBuf> {
    let dir = base.join("wg-mesh");
    if !dir.try_exists()? {
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
    }
    if dir.symlink_metadata()?.file_type().is_symlink() {
        return Err(err("unsafe wg-mesh directory"));
    }
    Ok(dir)
}

fn write_secret_file(path: &Path, contents: &str) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(contents.as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn wg_binary() -> Option<&'static str> {
    ["/usr/bin/wg", "/usr/sbin/wg", "/bin/wg"]
        .into_iter()
        .find(|&path| Path::new(path).is_file())
}

fn wg_quick_binary() -> Option<&'static str> {
    ["/usr/bin/wg-quick", "/usr/sbin/wg-quick"]
        .into_iter()
        .find(|&path| Path::new(path).is_file())
}

fn ping_binary() -> Option<&'static str> {
    ["/usr/bin/ping", "/bin/ping", "/usr/sbin/ping"]
        .into_iter()
        .find(|&path| Path::new(path).is_file())
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn extract_mesh_ip(allowed_ips: &str) -> Option<IpAddr> {
    if allowed_ips.is_empty() || allowed_ips == "(none)" {
        return None;
    }
    let mut fallback: Option<IpAddr> = None;
    for raw in allowed_ips.split(',') {
        let entry = raw.trim();
        let (ip_str, prefix_opt) = match entry.split_once('/') {
            Some((ip, prefix)) => (ip, Some(prefix)),
            None => (entry, None),
        };
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            continue;
        };
        if ip.is_unspecified() {
            continue;
        }
        let is_host_route = matches!(
            (ip, prefix_opt),
            (IpAddr::V4(_), Some("32")) | (IpAddr::V6(_), Some("128")) | (_, None)
        );
        if is_host_route {
            return Some(ip);
        }
        if fallback.is_none() {
            fallback = Some(ip);
        }
    }
    fallback
}

/// Parses `wg show <iface> dump` output into per-peer telemetry without ever
/// retaining private keys or preshared keys.
pub(super) fn parse_wg_dump(dump: &str, now_secs: u64) -> Vec<WgPeerTelemetry> {
    let mut lines = dump.lines().filter(|l| !l.trim().is_empty());
    // First line is the local interface line: private-key, public-key, listen-port, fwmark.
    if lines.next().is_none() {
        return Vec::new();
    }
    let mut peers = Vec::new();
    for line in lines {
        if peers.len() >= MAX_PEERS {
            break;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 8 {
            continue;
        }
        let public_key = cols[0].trim();
        if !valid_wg_key(public_key) {
            continue;
        }
        // cols[1] is preshared-key: intentionally ignored and never exposed.
        let endpoint_raw = cols[2].trim();
        let endpoint = if endpoint_raw.is_empty() || endpoint_raw == "(none)" {
            None
        } else if valid_endpoint(endpoint_raw) {
            Some(endpoint_raw.to_owned())
        } else {
            None
        };
        let mesh_ip = extract_mesh_ip(cols[3].trim());
        let latest_handshake = cols[4].trim().parse::<u64>().ok().filter(|&ts| ts > 0);
        let handshake_age_secs = latest_handshake.map(|ts| now_secs.saturating_sub(ts));
        let rx_bytes = cols[5].trim().parse::<u64>().unwrap_or(0);
        let tx_bytes = cols[6].trim().parse::<u64>().unwrap_or(0);
        peers.push(WgPeerTelemetry {
            public_key: public_key.to_owned(),
            endpoint,
            latest_handshake,
            handshake_age_secs,
            rx_bytes,
            tx_bytes,
            rtt_ms: None,
            mesh_ip,
        });
    }
    peers
}

/// Parses bounded 1-packet `ping` output into rounded integer milliseconds.
pub(super) fn parse_ping_rtt_ms(stdout: &str) -> Option<u32> {
    for line in stdout.lines() {
        if let Some(idx) = line.find("time=") {
            let rest = &line[idx + 5..];
            let num_str: String = rest
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            if let Ok(val) = num_str.parse::<f64>()
                && val.is_finite()
                && val >= 0.0
                && val <= f64::from(u32::MAX)
            {
                return Some(val.round() as u32);
            }
        }
    }
    for line in stdout.lines() {
        if let Some((_, rhs)) = line.split_once("min/avg/max")
            && let Some((_, stats)) = rhs.split_once('=')
        {
            let mut parts = stats.trim().split('/');
            let _min = parts.next();
            if let Some(avg_raw) = parts.next() {
                let avg_clean = avg_raw.split_whitespace().next().unwrap_or(avg_raw);
                if let Ok(val) = avg_clean.parse::<f64>()
                    && val.is_finite()
                    && val >= 0.0
                    && val <= f64::from(u32::MAX)
                {
                    return Some(val.round() as u32);
                }
            }
        }
    }
    if stdout.contains("time<1") {
        return Some(1);
    }
    None
}

fn measure_ping_rtt_ms(ip: IpAddr) -> Option<u32> {
    let ping = ping_binary()?;
    let target = ip.to_string();
    let out = Command::new(ping)
        .args(["-c", "1", "-W", "1", "--", &target])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_ping_rtt_ms(&String::from_utf8_lossy(&out.stdout))
}

fn derive_pubkey(wg: &str, private_key: &str) -> io::Result<String> {
    let mut child = Command::new(wg)
        .arg("pubkey")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(private_key.trim().as_bytes())?;
        stdin.write_all(b"\n")?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(err("wg pubkey failed"));
    }
    let pubkey = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if !valid_wg_key(&pubkey) {
        return Err(err("derived invalid WireGuard public key"));
    }
    Ok(pubkey)
}

fn ensure_keypair(base: &Path) -> io::Result<(String, String)> {
    let wg = wg_binary().ok_or_else(|| err("wireguard-tools (wg) not installed on worker"))?;
    let dir = wg_dir(base)?;
    let key_path = dir.join("private.key");
    let private_key = if key_path.is_file() {
        fs::read_to_string(&key_path)?.trim().to_owned()
    } else if let Ok(out) = Command::new("/usr/bin/sudo")
        .args(["-n", "/bin/cat", "/etc/wireguard/wg-cells.key"])
        .output()
        && out.status.success()
    {
        let existing = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if valid_wg_key(&existing) {
            write_secret_file(&key_path, &format!("{existing}\n"))?;
            existing
        } else {
            let keygen = Command::new(wg).arg("genkey").output()?;
            if !keygen.status.success() {
                return Err(err("wg genkey failed"));
            }
            let fresh = String::from_utf8_lossy(&keygen.stdout).trim().to_owned();
            write_secret_file(&key_path, &format!("{fresh}\n"))?;
            fresh
        }
    } else {
        let keygen = Command::new(wg).arg("genkey").output()?;
        if !keygen.status.success() {
            return Err(err("wg genkey failed"));
        }
        let fresh = String::from_utf8_lossy(&keygen.stdout).trim().to_owned();
        write_secret_file(&key_path, &format!("{fresh}\n"))?;
        fresh
    };
    if !valid_wg_key(&private_key) {
        return Err(err("invalid host WireGuard private key"));
    }
    let public_key = derive_pubkey(wg, &private_key)?;
    Ok((private_key, public_key))
}

fn detect_primary_ipv4() -> Option<String> {
    let out = Command::new("/usr/sbin/ip")
        .args(["-4", "route", "get", "1.1.1.1"])
        .output()
        .or_else(|_| {
            Command::new("/sbin/ip")
                .args(["-4", "route", "get", "1.1.1.1"])
                .output()
        })
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut iter = text.split_whitespace();
    while let Some(tok) = iter.next() {
        if tok == "src" {
            let ip = iter.next()?;
            if ip.parse::<Ipv4Addr>().is_ok() {
                return Some(ip.to_owned());
            }
        }
    }
    None
}

fn probe_interface_telemetry(
    wg: &str,
    measure_rtt: bool,
) -> (bool, usize, Option<u64>, Vec<WgPeerTelemetry>) {
    let out = Command::new("/usr/bin/sudo")
        .args(["-n", wg, "show", INTERFACE_NAME, "dump"])
        .output()
        .or_else(|_| {
            Command::new(wg)
                .args(["show", INTERFACE_NAME, "dump"])
                .output()
        });
    let Ok(out) = out else {
        return (false, 0, None, Vec::new());
    };
    if !out.status.success() {
        return (false, 0, None, Vec::new());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut peers = parse_wg_dump(&text, now_epoch_secs());
    if measure_rtt {
        for peer in peers.iter_mut().take(MAX_PING_PROBES) {
            if let Some(ip) = peer.mesh_ip {
                peer.rtt_ms = measure_ping_rtt_ms(ip);
            }
        }
    }
    let count = peers.len();
    let latest = peers.iter().filter_map(|p| p.latest_handshake).max();
    (true, count, latest, peers)
}

fn probe_interface(wg: &str) -> (bool, usize, Option<u64>) {
    let (up, count, latest, _) = probe_interface_telemetry(wg, false);
    (up, count, latest)
}

pub(super) fn render_configs(private_key: &str, spec: &WgSyncSpec) -> (String, String) {
    let cidr_suffix = if spec.mesh_ip.contains(':') {
        "/64"
    } else {
        "/24"
    };
    let mut full = format!(
        "[Interface]\nAddress = {}{}\nListenPort = {}\nPrivateKey = {}\n",
        spec.mesh_ip, cidr_suffix, spec.listen_port, private_key
    );
    let mut stripped = format!(
        "[Interface]\nListenPort = {}\nPrivateKey = {}\n",
        spec.listen_port, private_key
    );
    for peer in &spec.peers {
        let mut block = format!(
            "\n# host: {}\n[Peer]\nPublicKey = {}\n",
            peer.host, peer.public_key
        );
        block.push_str(&format!("AllowedIPs = {}\n", peer.allowed_ips.join(", ")));
        if let Some(ep) = &peer.endpoint {
            block.push_str(&format!("Endpoint = {}\n", ep));
        }
        block.push_str("PersistentKeepalive = 25\n");
        full.push_str(&block);
        stripped.push_str(&block);
    }
    (full, stripped)
}

fn try_apply_live(wg: &str, wg_quick: &str, full_path: &Path, stripped_path: &Path) -> bool {
    let install_ok = Command::new("/usr/bin/sudo")
        .args([
            "-n",
            "/usr/bin/install",
            "-d",
            "-m",
            "0700",
            "/etc/wireguard",
        ])
        .status()
        .is_ok_and(|s| s.success());
    if !install_ok {
        return false;
    }
    let copy_ok = Command::new("/usr/bin/sudo")
        .args([
            "-n",
            "/usr/bin/install",
            "-m",
            "0600",
            full_path.to_str().unwrap_or(""),
            "/etc/wireguard/wg-cells.conf",
        ])
        .status()
        .is_ok_and(|s| s.success());
    if !copy_ok {
        return false;
    }
    let (up, _, _) = probe_interface(wg);
    if up {
        Command::new("/usr/bin/sudo")
            .args([
                "-n",
                wg,
                "syncconf",
                INTERFACE_NAME,
                stripped_path.to_str().unwrap_or(""),
            ])
            .status()
            .is_ok_and(|s| s.success())
    } else {
        Command::new("/usr/bin/sudo")
            .args(["-n", wg_quick, "up", INTERFACE_NAME])
            .status()
            .is_ok_and(|s| s.success())
    }
}

pub(super) fn status(base: &Path) -> io::Result<Value> {
    let wg_installed = wg_binary().is_some();
    let detected_ip = detect_primary_ipv4();
    if !wg_installed {
        return Ok(json!({
            "interface": INTERFACE_NAME,
            "wg_installed": false,
            "public_key": null,
            "detected_ip": detected_ip,
            "interface_up": false,
            "peers_configured": 0,
            "latest_handshake": null,
            "peers": [],
        }));
    }
    let (_priv_key, public_key) = ensure_keypair(base)?;
    let (interface_up, peers_configured, latest_handshake, peers) =
        probe_interface_telemetry(wg_binary().unwrap(), true);
    Ok(json!({
        "interface": INTERFACE_NAME,
        "wg_installed": true,
        "public_key": public_key,
        "detected_ip": detected_ip,
        "interface_up": interface_up,
        "peers_configured": peers_configured,
        "latest_handshake": latest_handshake,
        "peers": peers,
    }))
}

pub(super) fn sync(base: &Path, spec_json: &str) -> io::Result<Value> {
    let spec: WgSyncSpec =
        serde_json::from_str(spec_json).map_err(|_| err("invalid WireGuard sync specification"))?;
    validate_spec(&spec)?;
    let (private_key, public_key) = ensure_keypair(base)?;
    let dir = wg_dir(base)?;
    let full_path = dir.join("wg-cells.conf");
    let stripped_path = dir.join("wg-cells.strip.conf");
    let (full_cfg, stripped_cfg) = render_configs(&private_key, &spec);
    write_secret_file(&full_path, &full_cfg)?;
    write_secret_file(&stripped_path, &stripped_cfg)?;

    let applied = match (wg_binary(), wg_quick_binary()) {
        (Some(wg), Some(wg_quick)) => try_apply_live(wg, wg_quick, &full_path, &stripped_path),
        _ => false,
    };
    let (interface_up, peers_configured, latest_handshake) =
        wg_binary().map(probe_interface).unwrap_or((false, 0, None));
    Ok(json!({
        "interface": INTERFACE_NAME,
        "public_key": public_key,
        "mesh_ip": spec.mesh_ip,
        "listen_port": spec.listen_port,
        "peer_count": spec.peers.len(),
        "config_staged": true,
        "applied": applied,
        "interface_up": interface_up,
        "peers_configured": peers_configured,
        "latest_handshake": latest_handshake,
        "detected_ip": detect_primary_ipv4(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_wireguard_keys_and_renders_configs() {
        let valid_key = "M7+3jfXTgdsAmYOa/kLbJdMZUACIAIEWZVd4J1dBqRw=";
        assert!(valid_wg_key(valid_key));
        assert!(!valid_wg_key("short"));
        assert!(!valid_wg_key(
            "M7+3jfXTgdsAmYOa/kLbJdMZUACIAIEWZVd4J1dBqRx="
        ));

        let spec = WgSyncSpec {
            mesh_ip: "10.90.0.1".into(),
            listen_port: 51820,
            peers: vec![WgSyncPeer {
                host: "bitop-coder-02-lan".into(),
                public_key: "IZ+FLHgSaChA/9cXQqF+mfPx0Yx73ZE5Co0H1PEC9Fw=".into(),
                endpoint: Some("10.10.10.18:51820".into()),
                allowed_ips: vec!["10.90.0.2/32".into()],
            }],
        };
        assert!(validate_spec(&spec).is_ok());
        let (full, stripped) = render_configs(valid_key, &spec);
        assert!(full.contains("Address = 10.90.0.1/24"));
        assert!(full.contains("PersistentKeepalive = 25"));
        assert!(!stripped.contains("Address ="));
        assert!(stripped.contains("Endpoint = 10.10.10.18:51820"));
    }

    #[test]
    fn rejects_invalid_sync_specs() {
        let bad_port = WgSyncSpec {
            mesh_ip: "10.90.0.1".into(),
            listen_port: 0,
            peers: vec![],
        };
        assert!(validate_spec(&bad_port).is_err());

        let bad_ep = WgSyncSpec {
            mesh_ip: "10.90.0.1".into(),
            listen_port: 51820,
            peers: vec![WgSyncPeer {
                host: "bitop-coder-02".into(),
                public_key: "IZ+FLHgSaChA/9cXQqF+mfPx0Yx73ZE5Co0H1PEC9Fw=".into(),
                endpoint: Some("10.10.10.18:51820\nPostUp=bad".into()),
                allowed_ips: vec!["10.90.0.2/32".into()],
            }],
        };
        assert!(validate_spec(&bad_ep).is_err());
    }

    #[test]
    fn parses_synthetic_wg_show_dump_and_computes_handshake_age() {
        let now = 1_760_000_120u64;
        let peer1_key = "IZ+FLHgSaChA/9cXQqF+mfPx0Yx73ZE5Co0H1PEC9Fw=";
        let peer2_key = "M7+3jfXTgdsAmYOa/kLbJdMZUACIAIEWZVd4J1dBqRw=";
        let dump = format!(
            "SECRET_PRIVKEY_NEVER_EXPOSED\t{peer2_key}\t51820\toff\n\
             {peer1_key}\tSECRET_PSK\t10.10.10.18:51820\t10.90.0.2/32,10.90.1.0/24\t1760000100\t123456\t654321\t25\n\
             {peer2_key}\t(none)\t(none)\tfd00:90::3/128\t0\t0\t0\toff\n\
             malformed-short-line\n"
        );
        let peers = parse_wg_dump(&dump, now);
        assert_eq!(peers.len(), 2);

        assert_eq!(peers[0].public_key, peer1_key);
        assert_eq!(peers[0].endpoint.as_deref(), Some("10.10.10.18:51820"));
        assert_eq!(peers[0].latest_handshake, Some(1_760_000_100));
        assert_eq!(peers[0].handshake_age_secs, Some(20));
        assert_eq!(peers[0].rx_bytes, 123_456);
        assert_eq!(peers[0].tx_bytes, 654_321);
        assert_eq!(
            peers[0].mesh_ip,
            Some(IpAddr::V4(Ipv4Addr::new(10, 90, 0, 2)))
        );
        assert_eq!(peers[0].rtt_ms, None);

        assert_eq!(peers[1].public_key, peer2_key);
        assert_eq!(peers[1].endpoint, None);
        assert_eq!(peers[1].latest_handshake, None);
        assert_eq!(peers[1].handshake_age_secs, None);
        assert_eq!(peers[1].rx_bytes, 0);
        assert_eq!(peers[1].tx_bytes, 0);
        assert_eq!(
            peers[1].mesh_ip,
            Some("fd00:90::3".parse::<IpAddr>().unwrap())
        );

        let serialized = serde_json::to_string(&peers).unwrap();
        assert!(!serialized.contains("SECRET_PRIVKEY"));
        assert!(!serialized.contains("SECRET_PSK"));
        assert!(!serialized.contains("mesh_ip"));
    }

    #[test]
    fn parses_bounded_ping_rtt_outputs() {
        let iputils = "\
PING 10.90.0.2 (10.90.0.2) 56(84) bytes of data.
64 bytes from 10.90.0.2: icmp_seq=1 ttl=64 time=1.62 ms

--- 10.90.0.2 ping statistics ---
1 packets transmitted, 1 received, 0% packet loss, time 0ms
rtt min/avg/max/mdev = 1.620/1.620/1.620/0.000 ms
";
        assert_eq!(parse_ping_rtt_ms(iputils), Some(2));

        let sub_ms = "64 bytes from 10.90.0.2: icmp_seq=1 ttl=64 time=0.342 ms\n";
        assert_eq!(parse_ping_rtt_ms(sub_ms), Some(0));

        let busybox_summary = "\
--- 10.90.0.2 ping statistics ---
1 packets transmitted, 1 packets received, 0% packet loss
round-trip min/avg/max = 8.210/8.740/9.100 ms
";
        assert_eq!(parse_ping_rtt_ms(busybox_summary), Some(9));

        let less_than_one = "64 bytes from 10.90.0.2: icmp_seq=1 ttl=64 time<1 ms\n";
        assert_eq!(parse_ping_rtt_ms(less_than_one), Some(1));

        let unreachable = "\
PING 10.90.0.99 (10.90.0.99) 56(84) bytes of data.
1 packets transmitted, 0 received, 100% packet loss, time 0ms
";
        assert_eq!(parse_ping_rtt_ms(unreachable), None);
    }
}
