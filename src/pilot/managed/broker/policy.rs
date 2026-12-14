//! One worker grant for a bounded pilot. Only the reviewed grant in the
//! supervisor's private store can enable public CONNECT on this host.
use super::*;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    pub(super) expires_at: u64,
    blocked: Vec<Subnet>,
}

#[derive(Deserialize)]
#[serde(try_from = "String")]
struct Subnet {
    network: u32,
    mask: u32,
}
impl TryFrom<String> for Subnet {
    type Error = &'static str;
    fn try_from(s: String) -> std::result::Result<Self, Self::Error> {
        let (ip, prefix) = s.split_once('/').unwrap_or((&s, "32"));
        let ip: Ipv4Addr = ip.parse().map_err(|_| "bad address")?;
        let width: u32 = prefix.parse().map_err(|_| "bad prefix")?;
        if !(1..=32).contains(&width) || width.to_string() != prefix || !public(ip) {
            return Err("invalid infrastructure range");
        }
        let mask = u32::MAX << (32 - width);
        let network = u32::from(ip);
        if network & !mask != 0 {
            return Err("noncanonical network");
        }
        Ok(Self { network, mask })
    }
}
impl Subnet {
    fn contains(&self, addr: Ipv4Addr) -> bool {
        u32::from(addr) & self.mask == self.network
    }
}

// Re-enumerate for each lookup, including after DHCP or route changes.
// Peer addresses on point-to-point interfaces need not share the local mask.
pub(super) fn connected(ip: Ipv4Addr) -> Result<bool> {
    let interfaces =
        nix::ifaddrs::getifaddrs().map_err(|_| err("cannot inspect worker interfaces"))?;
    for iface in interfaces {
        let v4 = |a: &nix::sys::socket::SockaddrStorage| a.as_sockaddr_in().map(|v| v.ip());
        let Some(addr) = iface.address.as_ref().and_then(v4) else {
            continue;
        };
        let mask = u32::from(
            iface
                .netmask
                .as_ref()
                .and_then(v4)
                .ok_or_else(|| err("missing interface mask"))?,
        );
        if (u32::from(ip) ^ u32::from(addr)) & mask == 0
            || iface.destination.as_ref().and_then(v4) == Some(ip)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn load(base: &Path) -> Result<(String, Policy)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(base.join("internet.json"))?;
    let m = file.metadata()?;
    if !m.is_file()
        || m.uid() != base.metadata()?.uid()
        || m.mode() & 0o777 != 0o600
        || m.nlink() != 1
    {
        return Err(err("invalid worker internet policy file"));
    }
    let mut bytes = Vec::new();
    file.take(4097).read_to_end(&mut bytes)?;
    if bytes.len() > 4096 {
        return Err(err("oversized worker internet policy"));
    }
    let policy: Policy = serde_json::from_slice(&bytes)?;
    if policy.expires_at <= now()? || policy.blocked.is_empty() || policy.blocked.len() > 128 {
        return Err(err("invalid or expired worker internet policy"));
    }
    // Replacement with an identical file must not revive existing leases.
    let mut hash = Sha256::new();
    hash.update(m.dev().to_be_bytes());
    hash.update(m.ino().to_be_bytes());
    hash.update(m.ctime().to_be_bytes());
    hash.update(m.ctime_nsec().to_be_bytes());
    hash.update(bytes);
    Ok((format!("{:x}", hash.finalize()), policy))
}

fn public(ip: Ipv4Addr) -> bool {
    // Conservative subset of the IANA IPv4 special-purpose registry.
    let [a, b, c, _] = ip.octets();
    !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_loopback()
        && !ip.is_documentation()
        && a > 0
        && a < 224
        && !(a == 100 && (64..128).contains(&b))
        && !(a == 192 && (b == 0 || (b == 88 && c == 99)))
        && !(a == 198 && (18..=19).contains(&b))
        && ip != Ipv4Addr::new(168, 63, 129, 16)
}

fn hostname(name: &str) -> bool {
    const DENY: &[&str] = &[
        "local",
        "localhost",
        "localdomain",
        "internal",
        "lan",
        "home",
        "corp",
        "arpa",
        "bitop.dev",
        "ts.net",
        "onion",
        "invalid",
        "test",
        "example",
    ];
    let Some((_, last)) = name.rsplit_once('.') else {
        return false;
    };
    name.len() <= 253
        && last.len() >= 2
        && last.bytes().all(|b| b.is_ascii_lowercase())
        && name.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && !DENY.iter().any(|s| {
            name == *s
                || name
                    .strip_suffix(s)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
}

// The vsock peer is guest-controlled even when its bundled helper is honest.
pub(super) fn request(head: &[u8], internet: bool) -> Option<(String, bool)> {
    if head.len() > 4096 || !head.is_ascii() {
        return None;
    }
    let mut lines = std::str::from_utf8(head)
        .ok()?
        .strip_suffix("\r\n\r\n")?
        .split("\r\n");
    let mut parts = lines.next()?.split(' ');
    let (name, dns) = match parts.next()? {
        "CONNECT" => {
            let authority = parts.next()?.strip_suffix(":443")?;
            if !matches!(parts.next()?, "HTTP/1.0" | "HTTP/1.1") {
                return None;
            }
            (authority, false)
        }
        "RESOLVE" => (parts.next()?, true),
        _ => return None,
    };
    if parts.next().is_some() {
        return None;
    }
    let name = name.to_ascii_lowercase();
    if !hostname(&name) || (!internet && !allowed(&name)) {
        return None;
    }
    let mut host = false;
    for h in lines {
        let (key, value) = h.split_once(':')?;
        if dns
            || key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || !value.bytes().all(|b| (32..=126).contains(&b))
        {
            return None;
        }
        match key.to_ascii_lowercase().as_str() {
            "host" => {
                let v = value.trim();
                if host
                    || !v
                        .strip_suffix(":443")
                        .unwrap_or(v)
                        .eq_ignore_ascii_case(&name)
                {
                    return None;
                }
                host = true;
            }
            "content-length" | "transfer-encoding" | "proxy-authorization" => return None,
            _ => (),
        }
    }
    Some((name, dns))
}

// Connect only to the vetted literal. Reject mixed public/private A results,
// even when a usable public address precedes the forbidden one.
pub(super) fn destination(
    answers: impl Iterator<Item = SocketAddr>,
    policy: Option<&Policy>,
) -> Result<SocketAddr> {
    let mut first = None;
    for addr in answers {
        if let SocketAddr::V4(v) = addr {
            if v.port() != 443
                || !public(*v.ip())
                || connected(*v.ip())?
                || policy.is_some_and(|p| p.blocked.iter().any(|subnet| subnet.contains(*v.ip())))
            {
                return Err(err("restricted destination"));
            }
            first.get_or_insert(addr);
        }
    }
    first.ok_or_else(|| err("no public IPv4 address"))
}
