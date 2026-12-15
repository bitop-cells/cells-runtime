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
};

const INTERFACE_NAME: &str = "wg-cells";
const DEFAULT_PORT: u16 = 51820;
const MAX_PEERS: usize = 256;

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
    for path in ["/usr/bin/wg", "/usr/sbin/wg", "/bin/wg"] {
        if Path::new(path).is_file() {
            return Some(path);
        }
    }
    None
}

fn wg_quick_binary() -> Option<&'static str> {
    for path in ["/usr/bin/wg-quick", "/usr/sbin/wg-quick"] {
        if Path::new(path).is_file() {
            return Some(path);
        }
    }
    None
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

fn probe_interface(wg: &str) -> (bool, usize, Option<u64>) {
    let out = Command::new("/usr/bin/sudo")
        .args(["-n", wg, "show", INTERFACE_NAME, "latest-handshakes"])
        .output()
        .or_else(|_| {
            Command::new(wg)
                .args(["show", INTERFACE_NAME, "latest-handshakes"])
                .output()
        });
    let Ok(out) = out else {
        return (false, 0, None);
    };
    if !out.status.success() {
        return (false, 0, None);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut count = 0usize;
    let mut latest: Option<u64> = None;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(_pub), Some(ts_str)) = (parts.next(), parts.next()) else {
            continue;
        };
        count += 1;
        if let Ok(ts) = ts_str.parse::<u64>()
            && ts > 0
        {
            latest = Some(latest.map_or(ts, |cur| cur.max(ts)));
        }
    }
    (true, count, latest)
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
        }));
    }
    let (_priv_key, public_key) = ensure_keypair(base)?;
    let (interface_up, peers_configured, latest_handshake) = probe_interface(wg_binary().unwrap());
    Ok(json!({
        "interface": INTERFACE_NAME,
        "wg_installed": true,
        "public_key": public_key,
        "detected_ip": detected_ip,
        "interface_up": interface_up,
        "peers_configured": peers_configured,
        "latest_handshake": latest_handshake,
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
}
