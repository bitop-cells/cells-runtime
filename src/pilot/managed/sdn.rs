//! Host-side SDN firewall & scoped `*.cells.internal` UDP DNS responder (RC95/RC96).
//!
//! Pure-Rust zero-dependency RFC 1035 wire parser/responder and atomic `0600` state
//! synchronization under `$BASE/sdn/`. Never exposes secrets or forwards queries recursively.

use cells_core::sdn::{
    DEFAULT_DNS_TTL_SECS, DnsResolution, DnsZoneSnapshot, HostSubnet, MAX_DNS_TTL_SECS,
    MAX_JSON_BYTES, MIN_DNS_TTL_SECS, SdnMemberEndpoint, SdnNetwork, build_dns_zone_snapshot,
    render_sdn_nftables, resolve_for_source_ip,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const MAX_DNS_PACKET_BYTES: usize = 512;
const MIN_DNS_QUERY_BYTES: usize = 17;
const DNS_TYPE_A: u16 = 1;
const DNS_CLASS_IN: u16 = 1;
const DNS_TYPE_OPT: u16 = 41;
const DNS_RCODE_NOERROR: u8 = 0;
const DNS_RCODE_NXDOMAIN: u8 = 3;
const DNS_RCODE_REFUSED: u8 = 5;

const fn default_dns_ttl() -> u32 {
    DEFAULT_DNS_TTL_SECS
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

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Sync payload sent by controller or operator to configure a host's SDN firewall and DNS stub.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SdnSyncSpec {
    pub host_subnet: HostSubnet,
    #[serde(default)]
    pub networks: Vec<SdnNetwork>,
    #[serde(default)]
    pub members: Vec<SdnMemberEndpoint>,
    #[serde(default = "default_dns_ttl")]
    pub dns_ttl_secs: u32,
    #[serde(default)]
    pub version: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PersistedSdnState {
    host_subnet: HostSubnet,
    networks: Vec<SdnNetwork>,
    members: Vec<SdnMemberEndpoint>,
    dns_snapshot: DnsZoneSnapshot,
    nftables_sha256: String,
    synced_at: u64,
}

fn strict_parse_sync(spec_json: &str) -> io::Result<SdnSyncSpec> {
    let bytes = spec_json.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_JSON_BYTES {
        return Err(err("invalid SDN sync specification size"));
    }
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(err("invalid SDN sync specification"));
    }
    let parsed: SdnSyncSpec =
        serde_json::from_slice(bytes).map_err(|_| err("invalid SDN sync specification"))?;
    let wire: Value =
        serde_json::from_slice(bytes).map_err(|_| err("invalid SDN sync specification"))?;
    let canonical = serde_json::to_value(&parsed).map_err(|_| err("invalid SDN sync payload"))?;
    let (Some(wire_map), Some(canon_map)) = (wire.as_object(), canonical.as_object()) else {
        return Err(err("invalid SDN sync specification"));
    };
    if !wire_map
        .iter()
        .all(|(k, v)| canon_map.get(k).is_some_and(|cv| cv == v))
    {
        return Err(err("non-canonical SDN sync specification"));
    }
    if !(MIN_DNS_TTL_SECS..=MAX_DNS_TTL_SECS).contains(&parsed.dns_ttl_secs) {
        return Err(err("invalid SDN dns_ttl_secs"));
    }
    Ok(parsed)
}

fn sdn_dir(base: &Path) -> io::Result<PathBuf> {
    let dir = base.join("sdn");
    if !dir.try_exists()? {
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
    }
    if dir.symlink_metadata()?.file_type().is_symlink() {
        return Err(err("unsafe sdn directory"));
    }
    Ok(dir)
}

fn write_atomic_0600(dir: &Path, file_name: &str, contents: &[u8]) -> io::Result<()> {
    let target = dir.join(file_name);
    let tmp = dir.join(format!(".{file_name}.tmp"));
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
    Ok(())
}

/// Pure-Rust zero-dependency RFC 1035 wire parser & scoped responder.
///
/// Validates packet bounds (`17..=512` bytes), header flags, single-question framing,
/// optional EDNS0 OPT record, and resolves `<name>.<project>.cells.internal` strictly
/// against `caller_ip`'s SDN membership in `snapshot`. Malformed or oversized packets
/// return `None` without panicking.
pub fn handle_dns_packet(
    packet: &[u8],
    caller_ip: Ipv4Addr,
    snapshot: &DnsZoneSnapshot,
) -> Option<Vec<u8>> {
    if !(MIN_DNS_QUERY_BYTES..=MAX_DNS_PACKET_BYTES).contains(&packet.len()) {
        return None;
    }
    // Header flags:
    // byte 2: QR(7)=0, Opcode(6..3)=0, AA(2)=0, TC(1)=0, RD(0)=any
    // byte 3: RA(7)=0, Z(6)=0, AD(5)=any, CD(4)=any, RCODE(3..0)=0
    if (packet[2] & !0x01) != 0 || (packet[3] & !0x30) != 0 {
        return None;
    }
    // QDCOUNT == 1, ANCOUNT == 0, NSCOUNT == 0, ARCOUNT <= 1
    if packet[4..11] != [0, 1, 0, 0, 0, 0, 0] || packet[11] > 1 {
        return None;
    }

    let mut offset = 12usize;
    let mut labels: Vec<&[u8]> = Vec::new();
    let mut total_name_len = 0usize;
    loop {
        let len = usize::from(*packet.get(offset)?);
        offset += 1;
        if len == 0 {
            break;
        }
        // Reject compression pointers (>= 0xC0) and extended/oversized labels (> 63).
        if len > 63 {
            return None;
        }
        let label = packet.get(offset..offset + len)?;
        if !label
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'-')
        {
            return None;
        }
        total_name_len = total_name_len.checked_add(len + 1)?;
        if total_name_len > 255 {
            return None;
        }
        labels.push(label);
        offset += len;
    }
    if labels.is_empty() {
        return None;
    }

    let qend = offset.checked_add(4)?;
    let qtail = packet.get(offset..qend)?;
    let qtype = u16::from_be_bytes([qtail[0], qtail[1]]);
    let qclass = u16::from_be_bytes([qtail[2], qtail[3]]);
    if qclass != DNS_CLASS_IN {
        return None;
    }

    // Validate trailing bytes (must be empty unless ARCOUNT == 1 with valid EDNS0 OPT RR).
    let extra = &packet[qend..];
    let has_edns = packet[11] == 1;
    if has_edns {
        if extra.len() < 11 {
            return None;
        }
        let opt_type = u16::from_be_bytes([extra[1], extra[2]]);
        let rdlen = usize::from(u16::from_be_bytes([extra[9], extra[10]]));
        if extra[0] != 0 || opt_type != DNS_TYPE_OPT || extra.len() != 11 + rdlen {
            return None;
        }
    } else if !extra.is_empty() {
        return None;
    }

    let qname_bytes = labels.join(&b'.');
    let qname = std::str::from_utf8(&qname_bytes).ok()?;
    let resolution = resolve_for_source_ip(caller_ip, qname, snapshot);

    let mut out = packet[..qend].to_vec();
    // Preserve ID (bytes 0..2) and RD bit (bit 0 of byte 2); set QR=1, clear RA/AD/CD.
    let rd = packet[2] & 0x01;
    out[2] = 0x80 | rd;
    out[3] = 0;
    // Reset answer/authority/additional counts cleanly.
    out[6..12].fill(0);

    let edns_reserve = if has_edns { 11 } else { 0 };

    match resolution {
        DnsResolution::Refused => {
            out[3] = DNS_RCODE_REFUSED;
        }
        DnsResolution::NxDomain => {
            out[2] |= 0x04; // AA=1 (authoritative)
            out[3] = DNS_RCODE_NXDOMAIN;
        }
        DnsResolution::Resolved { ips, ttl_secs, .. } => {
            out[2] |= 0x04; // AA=1 (authoritative)
            out[3] = DNS_RCODE_NOERROR;
            if qtype == DNS_TYPE_A {
                let mut answer_count: u16 = 0;
                for ip in ips {
                    // Each compressed A RR is 16 bytes: 2 ptr + 2 type + 2 class + 4 ttl + 2 rdlen + 4 ip.
                    if out.len() + 16 + edns_reserve > MAX_DNS_PACKET_BYTES {
                        break;
                    }
                    out.extend_from_slice(&[0xc0, 0x0c]); // Name pointer to QNAME at offset 12
                    out.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
                    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
                    out.extend_from_slice(&ttl_secs.to_be_bytes());
                    out.extend_from_slice(&4u16.to_be_bytes());
                    out.extend_from_slice(&ip.octets());
                    answer_count += 1;
                }
                let [hi, lo] = answer_count.to_be_bytes();
                out[6] = hi;
                out[7] = lo;
            }
        }
    }

    if has_edns && out.len() + 11 <= MAX_DNS_PACKET_BYTES {
        // Minimal EDNS0 OPT pseudo-RR advertising 512-byte UDP payload.
        out.extend_from_slice(&[0, 0, 41, 2, 0, 0, 0, 0, 0, 0, 0]);
        out[11] = 1;
    }

    Some(out)
}

/// Running handle for a host gateway / loopback scoped UDP DNS listener.
pub struct ScopedDnsHandle {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ScopedDnsHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ScopedDnsHandle {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

/// Binds a scoped UDP DNS responder on `bind_addr` (e.g. `10.96.<slot>.1:53` or `127.0.0.1:0`),
/// answering `*.cells.internal` queries strictly by the UDP peer's IPv4 address.
#[allow(dead_code)]
pub fn serve_scoped_dns(
    bind_addr: SocketAddr,
    snapshot: Arc<RwLock<DnsZoneSnapshot>>,
) -> io::Result<ScopedDnsHandle> {
    serve_scoped_dns_mapped(bind_addr, snapshot, |peer| match peer.ip() {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => None,
    })
}

/// Binds a scoped UDP DNS responder using a caller-IP mapping function (used directly by
/// `serve_scoped_dns` with identity mapping in production and for loopback socket tests).
pub fn serve_scoped_dns_mapped<F>(
    bind_addr: SocketAddr,
    snapshot: Arc<RwLock<DnsZoneSnapshot>>,
    map_source: F,
) -> io::Result<ScopedDnsHandle>
where
    F: Fn(SocketAddr) -> Option<Ipv4Addr> + Send + 'static,
{
    let socket = UdpSocket::bind(bind_addr)?;
    socket.set_read_timeout(Some(Duration::from_millis(25)))?;
    let local_addr = socket.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);

    let thread = thread::spawn(move || {
        // Read buffer slightly larger than 512 bytes so oversized packets are detected and dropped.
        let mut buf = [0u8; MAX_DNS_PACKET_BYTES + 64];
        while !stop_flag.load(Ordering::SeqCst) {
            let Ok((len, peer)) = socket.recv_from(&mut buf) else {
                continue;
            };
            if len > MAX_DNS_PACKET_BYTES {
                continue;
            }
            let Some(caller_ip) = map_source(peer) else {
                continue;
            };
            let reply = {
                let Ok(guard) = snapshot.read() else {
                    continue;
                };
                handle_dns_packet(&buf[..len], caller_ip, &guard)
            };
            if let Some(resp) = reply {
                let _ = socket.send_to(&resp, peer);
            }
        }
    });

    Ok(ScopedDnsHandle {
        local_addr,
        stop,
        thread: Some(thread),
    })
}

/// Persists validated SDN firewall + DNS snapshot atomically under `$BASE/sdn/` with `0600`
/// permissions and returns the verified nftables preview and sync summary.
pub(super) fn sync(base: &Path, spec_json: &str) -> io::Result<Value> {
    let spec = strict_parse_sync(spec_json)?;
    let nftables = render_sdn_nftables(&spec.host_subnet, &spec.networks, &spec.members)
        .map_err(|e| err(&e.to_string()))?;
    let dns_snapshot = build_dns_zone_snapshot(
        spec.version,
        spec.dns_ttl_secs,
        &spec.networks,
        &spec.members,
    )
    .map_err(|e| err(&e.to_string()))?;
    let nftables_sha256 = sha256_hex(nftables.as_bytes());
    let synced_at = now_secs()?;

    let dir = sdn_dir(base)?;
    let persisted = PersistedSdnState {
        host_subnet: spec.host_subnet.clone(),
        networks: spec.networks.clone(),
        members: spec.members.clone(),
        dns_snapshot: dns_snapshot.clone(),
        nftables_sha256: nftables_sha256.clone(),
        synced_at,
    };

    let state_bytes = serde_json::to_vec(&persisted)?;
    let dns_bytes = serde_json::to_vec(&dns_snapshot)?;
    write_atomic_0600(&dir, "snapshot.json", &state_bytes)?;
    write_atomic_0600(&dir, "dns-zone.json", &dns_bytes)?;
    write_atomic_0600(&dir, "cells-sdn.nft", nftables.as_bytes())?;

    let mut local_cell_ips: Vec<String> = spec
        .members
        .iter()
        .filter(|m| m.host == spec.host_subnet.host)
        .map(|m| m.cell_ip.clone())
        .collect();
    local_cell_ips.sort();

    Ok(json!({
        "synced": true,
        "host": spec.host_subnet.host,
        "host_cidr": spec.host_subnet.cidr,
        "gateway_ip": spec.host_subnet.gateway_ip,
        "sdn_count": spec.networks.len(),
        "local_cell_ips": local_cell_ips,
        "dns_record_count": dns_snapshot.records.len(),
        "dns_ttl_secs": dns_snapshot.ttl_secs,
        "version": dns_snapshot.version,
        "nftables_sha256": nftables_sha256,
        "nftables_preview": nftables,
        "synced_at": synced_at,
    }))
}

/// Reports synced SDNs, allocated local Cell IPs, active DNS record counts, and nftables sync
/// digest from `$BASE/sdn/snapshot.json` — never exposing secrets.
pub(super) fn status(base: &Path) -> io::Result<Value> {
    let dir = base.join("sdn");
    let snap_path = dir.join("snapshot.json");
    if !snap_path.try_exists()? {
        return Ok(json!({
            "synced": false,
            "host": null,
            "host_cidr": null,
            "gateway_ip": null,
            "sdns": [],
            "local_cell_ips": [],
            "dns_record_count": 0,
            "nftables_sha256": null,
            "synced_at": null,
        }));
    }
    if dir.symlink_metadata()?.file_type().is_symlink()
        || snap_path.symlink_metadata()?.file_type().is_symlink()
    {
        return Err(err("unsafe sdn snapshot path"));
    }
    let persisted: PersistedSdnState =
        serde_json::from_slice(&fs::read(&snap_path)?).map_err(|_| err("corrupt sdn snapshot"))?;

    let mut local_cell_ips: Vec<String> = persisted
        .members
        .iter()
        .filter(|m| m.host == persisted.host_subnet.host)
        .map(|m| m.cell_ip.clone())
        .collect();
    local_cell_ips.sort();

    let mut sdns: Vec<Value> = persisted
        .networks
        .iter()
        .map(|n| {
            let member_count = persisted
                .members
                .iter()
                .filter(|m| m.sdn_id == n.id)
                .count();
            json!({
                "id": n.id,
                "mode": n.mode,
                "dns_zone": n.dns_zone,
                "enabled": n.enabled,
                "member_count": member_count,
            })
        })
        .collect();
    sdns.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));

    Ok(json!({
        "synced": true,
        "host": persisted.host_subnet.host,
        "host_cidr": persisted.host_subnet.cidr,
        "gateway_ip": persisted.host_subnet.gateway_ip,
        "sdns": sdns,
        "local_cell_ips": local_cell_ips,
        "dns_record_count": persisted.dns_snapshot.records.len(),
        "dns_ttl_secs": persisted.dns_snapshot.ttl_secs,
        "version": persisted.dns_snapshot.version,
        "nftables_sha256": persisted.nftables_sha256,
        "synced_at": persisted.synced_at,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cells_core::{
        Isolation,
        sdn::{SdnIsolationMode, SdnRule, allocate_host_subnet},
    };
    use std::collections::{BTreeMap, BTreeSet};

    fn build_query(txid: u16, fqdn: &str, qtype: u16) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&txid.to_be_bytes());
        pkt.extend_from_slice(&[0x01, 0x00]); // RD=1
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        for label in fqdn.trim_end_matches('.').split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        pkt
    }

    fn parse_a_answers(resp: &[u8]) -> (u8, Vec<(Ipv4Addr, u32)>) {
        let rcode = resp[3] & 0x0f;
        let ancount = u16::from_be_bytes([resp[6], resp[7]]);
        // Skip header (12) + QNAME + QTYPE/QCLASS (4)
        let mut off = 12;
        while resp[off] != 0 {
            off += 1 + usize::from(resp[off]);
        }
        off += 5; // null byte + qtype + qclass
        let mut out = Vec::new();
        for _ in 0..ancount {
            assert_eq!(&resp[off..off + 2], &[0xc0, 0x0c]);
            let rtype = u16::from_be_bytes([resp[off + 2], resp[off + 3]]);
            let ttl =
                u32::from_be_bytes([resp[off + 6], resp[off + 7], resp[off + 8], resp[off + 9]]);
            let rdlen = u16::from_be_bytes([resp[off + 10], resp[off + 11]]);
            if rtype == DNS_TYPE_A && rdlen == 4 {
                let ip = Ipv4Addr::new(
                    resp[off + 12],
                    resp[off + 13],
                    resp[off + 14],
                    resp[off + 15],
                );
                out.push((ip, ttl));
            }
            off += 12 + usize::from(rdlen);
        }
        (rcode, out)
    }

    fn cell_id(n: u8) -> String {
        format!("c-{n:032x}")
    }

    fn sample_networks_and_members() -> (HostSubnet, Vec<SdnNetwork>, Vec<SdnMemberEndpoint>) {
        let host_subnet = allocate_host_subnet("coder-01", &BTreeSet::new()).unwrap();
        let sdn_alpha = SdnNetwork {
            id: "sdn-alpha".into(),
            name: "Alpha".into(),
            owner: "alice".into(),
            team: None,
            mode: SdnIsolationMode::ZeroTrustDirected,
            cidr_base: "10.96.1.0/24".into(),
            dns_zone: "alpha.cells.internal".into(),
            egress_policy_id: None,
            vpn_gateway_cell: None,
            rules: vec![SdnRule {
                from_member: "web".into(),
                to_member: "api".into(),
                protocol: "tcp".into(),
                port_start: 8080,
                port_end: 8080,
            }],
            enabled: true,
        };
        let sdn_beta = SdnNetwork {
            id: "sdn-beta".into(),
            name: "Beta".into(),
            owner: "bob".into(),
            team: None,
            mode: SdnIsolationMode::PrivateLan,
            cidr_base: "10.96.2.0/24".into(),
            dns_zone: "beta.cells.internal".into(),
            egress_policy_id: None,
            vpn_gateway_cell: None,
            rules: vec![],
            enabled: true,
        };
        let members = vec![
            SdnMemberEndpoint {
                sdn_id: "sdn-alpha".into(),
                cell_id: cell_id(1),
                member_name: "web".into(),
                host: "coder-01".into(),
                cell_ip: "10.96.1.2".into(),
                isolation: Isolation::Microvm,
                interface_name: None,
            },
            SdnMemberEndpoint {
                sdn_id: "sdn-alpha".into(),
                cell_id: cell_id(2),
                member_name: "api".into(),
                host: "coder-01".into(),
                cell_ip: "10.96.1.3".into(),
                isolation: Isolation::Container,
                interface_name: None,
            },
            SdnMemberEndpoint {
                sdn_id: "sdn-alpha".into(),
                cell_id: cell_id(3),
                member_name: "hidden".into(),
                host: "coder-01".into(),
                cell_ip: "10.96.1.4".into(),
                isolation: Isolation::Microvm,
                interface_name: None,
            },
            SdnMemberEndpoint {
                sdn_id: "sdn-beta".into(),
                cell_id: cell_id(4),
                member_name: "billing".into(),
                host: "coder-01".into(),
                cell_ip: "10.96.1.5".into(),
                isolation: Isolation::Container,
                interface_name: None,
            },
        ];
        (host_subnet, vec![sdn_alpha, sdn_beta], members)
    }

    #[test]
    fn live_loopback_udp_dns_resolves_updates_on_restart_and_isolates_tenants() {
        let (_, networks, mut members) = sample_networks_and_members();
        let initial = build_dns_zone_snapshot(1, 5, &networks, &members).unwrap();
        let shared = Arc::new(RwLock::new(initial));

        // Bind three real loopback client UDP sockets representing:
        // - web (authorized caller in sdn-alpha, 10.96.1.2)
        // - billing (cross-SDN caller in sdn-beta, 10.96.1.5)
        // - outsider (unregistered IP, 10.96.9.99)
        let client_web = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client_beta = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client_outsider = UdpSocket::bind("127.0.0.1:0").unwrap();
        for c in [&client_web, &client_beta, &client_outsider] {
            c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        }

        let mut source_map: BTreeMap<u16, Ipv4Addr> = BTreeMap::new();
        source_map.insert(
            client_web.local_addr().unwrap().port(),
            Ipv4Addr::new(10, 96, 1, 2),
        );
        source_map.insert(
            client_beta.local_addr().unwrap().port(),
            Ipv4Addr::new(10, 96, 1, 5),
        );
        source_map.insert(
            client_outsider.local_addr().unwrap().port(),
            Ipv4Addr::new(10, 96, 9, 99),
        );

        let server = serve_scoped_dns_mapped(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&shared),
            move |peer| source_map.get(&peer.port()).copied(),
        )
        .unwrap();
        let server_addr = server.local_addr();

        let query_udp = |sock: &UdpSocket, txid: u16, fqdn: &str| -> (u8, Vec<(Ipv4Addr, u32)>) {
            let pkt = build_query(txid, fqdn, DNS_TYPE_A);
            sock.send_to(&pkt, server_addr).unwrap();
            let mut buf = [0u8; 512];
            let (n, _) = sock.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[0..2], &txid.to_be_bytes());
            parse_a_answers(&buf[..n])
        };

        // 1. Authorized Cell resolves api.alpha.cells.internal -> 10.96.1.3 with TTL 5s.
        let (rcode, answers) = query_udp(&client_web, 0x1122, "api.alpha.cells.internal");
        assert_eq!(rcode, DNS_RCODE_NOERROR);
        assert_eq!(answers, vec![(Ipv4Addr::new(10, 96, 1, 3), 5)]);

        // 2. Unauthorized peer in ZeroTrustDirected SDN (web -> hidden) returns NXDOMAIN.
        let (rcode, answers) = query_udp(&client_web, 0x1123, "hidden.alpha.cells.internal");
        assert_eq!(rcode, DNS_RCODE_NXDOMAIN);
        assert!(answers.is_empty());

        // 3. Cross-SDN query (sdn-beta -> api.alpha.cells.internal) returns REFUSED.
        let (rcode, answers) = query_udp(&client_beta, 0x2233, "api.alpha.cells.internal");
        assert_eq!(rcode, DNS_RCODE_REFUSED);
        assert!(answers.is_empty());

        // 4. Unregistered outsider receives REFUSED and learns nothing.
        let (rcode, answers) = query_udp(&client_outsider, 0x3344, "api.alpha.cells.internal");
        assert_eq!(rcode, DNS_RCODE_REFUSED);
        assert!(answers.is_empty());

        // 5. Malformed, truncated, and oversized packets fail closed without crashing responder.
        client_web.send_to(b"", server_addr).unwrap();
        client_web.send_to(&[0u8; 8], server_addr).unwrap();
        client_web.send_to(&[0xffu8; 540], server_addr).unwrap();
        // Pointer loop in QNAME must be rejected cleanly.
        let mut ptr_pkt = build_query(0x4455, "api.alpha.cells.internal", DNS_TYPE_A);
        ptr_pkt[12] = 0xc0;
        ptr_pkt[13] = 0x0c;
        assert!(
            handle_dns_packet(
                &ptr_pkt,
                Ipv4Addr::new(10, 96, 1, 2),
                &shared.read().unwrap()
            )
            .is_none()
        );
        client_web.send_to(&ptr_pkt, server_addr).unwrap();

        // 6. Simulate Cell restart / cross-host migration of `api` to coder-02 (10.96.2.17).
        members[1].cell_id = cell_id(42);
        members[1].host = "coder-02".into();
        members[1].cell_ip = "10.96.2.17".into();
        let updated = build_dns_zone_snapshot(2, 5, &networks, &members).unwrap();
        *shared.write().unwrap() = updated;

        // Next UDP DNS query immediately returns the new IP (and proves responder survived garbage).
        let (rcode, answers) = query_udp(&client_web, 0x5566, "api.alpha.cells.internal");
        assert_eq!(rcode, DNS_RCODE_NOERROR);
        assert_eq!(answers, vec![(Ipv4Addr::new(10, 96, 2, 17), 5)]);

        server.shutdown();
    }

    #[test]
    fn sdn_sync_and_status_persist_atomically_with_0600_permissions() {
        let dir = std::env::temp_dir().join(format!(
            "cells-sdn-test-{}-{}",
            std::process::id(),
            now_secs().unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();

        // Unsynced status reports synced=false cleanly.
        let before = status(&dir).unwrap();
        assert_eq!(before["synced"], false);
        assert_eq!(before["dns_record_count"], 0);

        let (host_subnet, networks, members) = sample_networks_and_members();
        let spec = SdnSyncSpec {
            host_subnet,
            networks,
            members,
            dns_ttl_secs: 5,
            version: 7,
        };
        let res = sync(&dir, &serde_json::to_string(&spec).unwrap()).unwrap();
        assert_eq!(res["synced"], true);
        assert_eq!(res["host_cidr"], "10.96.1.0/24");
        assert_eq!(res["gateway_ip"], "10.96.1.1");
        assert_eq!(res["sdn_count"], 2);
        assert_eq!(res["dns_record_count"], 4);
        assert!(
            res["nftables_preview"]
                .as_str()
                .unwrap()
                .contains("policy drop")
        );
        let digest = res["nftables_sha256"].as_str().unwrap().to_owned();
        assert_eq!(digest.len(), 64);

        // Verify 0600 permissions on all persisted SDN files.
        for file in ["snapshot.json", "dns-zone.json", "cells-sdn.nft"] {
            let mode = fs::metadata(dir.join("sdn").join(file))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "file={file}");
        }

        // Status reflects synced SDNs, local IPs, DNS record count, and matching digest.
        let after = status(&dir).unwrap();
        assert_eq!(after["synced"], true);
        assert_eq!(after["dns_record_count"], 4);
        assert_eq!(after["nftables_sha256"], digest);
        assert_eq!(
            after["local_cell_ips"],
            json!(["10.96.1.2", "10.96.1.3", "10.96.1.4", "10.96.1.5"])
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
