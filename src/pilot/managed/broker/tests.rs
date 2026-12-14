use super::*;
use std::{
    net::TcpListener,
    os::unix::fs::{PermissionsExt, symlink},
};

#[test]
fn only_public_names_and_one_authority() {
    let connect = |s: &str| {
        policy::request(
            format!("CONNECT {s}:443 HTTP/1.1\r\nHost: {s}:443\r\n\r\n").as_bytes(),
            true,
        )
    };
    assert_eq!(connect("GitHub.COM"), Some(("github.com".into(), false)));
    for name in [
        "local",
        "x.lan",
        "x.local",
        "x.Internal",
        "ts.net",
        "x.ts.net",
        "bitop.dev",
        "x.bitop.dev",
        "host.home.arpa",
        "a.onion",
        "x.invalid",
        "localhost",
        "127.0.0.1",
        "0x7f000001",
        "[::1]",
        "10.0.0.1",
        "1.1.1.1",
        "x..com",
        "foo.com.",
        "admin@foo.com",
        "a\n.com",
        "-a.com",
        "a-.com",
        "a.com/",
        "a.com:80",
        "a.com%00",
        "é.com",
    ] {
        assert!(connect(name).is_none(), "{name}");
    }
    assert!(connect(&format!("{}.com", "a".repeat(64))).is_none());
    for head in [
        "GET / HTTP/1.1",
        "CONNECT x.com:80 HTTP/1.1",
        "CONNECT x.com:443 HTTP/2",
        "CONNECT x.com:443 HTTP/1.1\r\nHost: y.com",
        "CONNECT x.com:443 HTTP/1.1\r\nHost: x.com\r\nhost: x.com",
        "CONNECT x.com:443 HTTP/1.1\r\nContent-Length: 0",
        "CONNECT x.com:443 HTTP/1.1\r\nProxy-Authorization: Basic secret",
        "CONNECT x.com:443 HTTP/1.1\r\nTransfer-Encoding: chunked",
        "RESOLVE x.com\r\nName: test",
        "RESOLVE x.com extra",
    ] {
        assert!(
            policy::request(format!("{head}\r\n\r\n").as_bytes(), true).is_none(),
            "{head}"
        );
    }
    assert!(policy::request(b"RESOLVE github.com\r\n\r\n", false).is_none());
    assert!(
        policy::request(b"RESOLVE github.com\r\n\r\n", true)
            .unwrap()
            .1
    );
    assert!(policy::request(b"RESOLVE pypi.org\r\n\r\n", false).is_some());
    assert!(policy::request(b"RESOLVE pypi.org.example.org\r\n\r\n", false).is_none());
}

#[test]
fn mixed_answers_cannot_bypass_the_infrastructure_exclusion() {
    let policy: policy::Policy =
        serde_json::from_value(json!({"expires_at":99,"blocked":["9.9.9.9"]})).unwrap();
    let public: SocketAddr = "1.1.1.1:443".parse().unwrap();
    for ip in [
        "0.0.0.0",
        "10.0.0.1",
        "127.0.0.1",
        "100.64.0.1",
        "100.127.255.255",
        "169.254.169.254",
        "168.63.129.16",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "192.0.0.8",
        "192.0.2.1",
        "192.88.99.1",
        "198.19.0.2",
        "198.51.100.1",
        "203.0.113.7",
        "224.1.1.1",
        "255.255.255.255",
        "9.9.9.9",
    ] {
        let denied = format!("{ip}:443").parse().unwrap();
        for pair in [[public, denied], [denied, public]] {
            assert!(
                policy::destination(pair.into_iter(), Some(&policy)).is_err(),
                "{ip}"
            );
        }
    }
    for addr in ["[::1]:443", "[::ffff:127.0.0.1]:443", "1.1.1.1:80"] {
        assert!(policy::destination([addr.parse().unwrap()].into_iter(), Some(&policy)).is_err());
    }
    assert!(policy::destination(std::iter::empty(), None).is_err());
    assert_eq!(
        policy::destination([public].into_iter(), Some(&policy)).unwrap(),
        public
    );
}

struct Fixture {
    base: PathBuf,
    policy: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let base = std::env::temp_dir().join(nonce().unwrap());
        fs::DirBuilder::new().mode(0o700).create(&base).unwrap();
        Self {
            policy: base.join("internet.json"),
            base,
        }
    }
    fn install(&self, expires: u64) {
        let text = json!({"expires_at":expires,"blocked":["9.9.9.9"]});
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&self.policy)
            .unwrap();
        f.write_all(text.to_string().as_bytes()).unwrap();
    }
    fn window(&self) -> Window {
        let expires = now().unwrap() + 120;
        self.install(expires);
        let id = format!("c-{}", nonce().unwrap());
        let dir = self.base.join(&id);
        fs::create_dir(&dir).unwrap();
        let spec = Launch::parse(
            "dev",
            &["--network", "internet", "--image", "ubuntu", "--ttl", "120"],
        )
        .unwrap();
        let grant = Some(policy::load(&self.base).unwrap().0);
        let record = Record {
            id: id.clone(),
            spec,
            internet_grant: grant.clone(),
            expires_at: expires,
            generation: 1,
        };
        persist(&dir, &record).unwrap();
        fs::write(dir.join("id"), &id).unwrap();
        let inode = |name: &str| {
            File::create(dir.join(name))
                .unwrap()
                .metadata()
                .unwrap()
                .ino()
        };
        Window {
            base: self.base.clone(),
            id,
            generation: 1,
            expires,
            deadline: Instant::now() + Duration::from_secs(120),
            vm_inode: inode("vsock"),
            listener_inode: inode("vsock_9000"),
            grant,
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.base).unwrap();
    }
}

#[test]
fn admission_and_recovery_require_the_original_policy() {
    let f = Fixture::new();
    let spec = Launch::parse("dev", &["--network", "internet", "--image", "ubuntu"]).unwrap();
    let t = now().unwrap() + 120;
    assert!(grant(&f.base, &spec, t).is_err());
    assert_eq!(
        grant(&f.base, &Launch::parse("dev", &[]).unwrap(), t).unwrap(),
        None
    );
    f.install(t);
    #[cfg(target_arch = "x86_64")]
    assert!(grant(&f.base, &spec, t).unwrap().is_some());
    assert!(grant(&f.base, &spec, t + 1).is_err());
    fs::set_permissions(&f.policy, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(policy::load(&f.base).is_err());
    let other = f.base.join("other");
    fs::rename(&f.policy, &other).unwrap();
    fs::set_permissions(&other, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&other, &f.policy).unwrap();
    assert!(policy::load(&f.base).is_err());
    fs::remove_file(&f.policy).unwrap();
    f.install(1);
    assert!(policy::load(&f.base).is_err());
    fs::remove_file(&f.policy).unwrap();
    let w = f.window();
    assert!(w.current().is_ok());
    fs::remove_file(&f.policy).unwrap();
    assert!(w.current().is_err());
    f.install(w.expires);
    assert!(w.current().is_err());
}

#[test]
fn withdrawal_ends_an_open_tunnel_and_denies_late_registration() {
    let f = Fixture::new();
    let window = Arc::new(f.window());
    let connections = Arc::new(Connections::new());
    let (mut guest, peer) = UnixStream::pair().unwrap();
    guest
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut endpoint = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    endpoint
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let (tunnel, _) = listener.accept().unwrap();
    let item = connections.register(&peer).unwrap();
    let pool = connections.clone();
    let w = window.clone();
    let sender = thread::spawn(move || {
        relay(
            peer,
            item,
            w,
            pool,
            |host| {
                assert_eq!(host, "github.com.");
                Ok(vec!["1.1.1.1:443".parse().unwrap()])
            },
            |addr| {
                assert_eq!(addr, "1.1.1.1:443".parse().unwrap());
                Ok(tunnel)
            },
        )
    });
    guest
        .write_all(b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\nhello")
        .unwrap();
    let mut buf = [0; 5];
    endpoint.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"hello");
    let ok = b"HTTP/1.1 200 Connection Established\r\n\r\n";
    let mut head = vec![0; ok.len()];
    guest.read_exact(&mut head).unwrap();
    assert_eq!(head, ok);
    let monitor_socket = UnixListener::bind(f.base.join("monitor")).unwrap();
    monitor_socket.set_nonblocking(true).unwrap();
    let pool = connections.clone();
    let w = window.clone();
    let monitor = thread::spawn(move || serve(monitor_socket, w, pool));
    fs::remove_file(&f.policy).unwrap();
    assert!(window.current().is_err());
    assert_eq!(guest.read(&mut buf).unwrap(), 0);
    assert_eq!(endpoint.read(&mut buf).unwrap(), 0);
    monitor.join().unwrap();
    assert!(connections.register(&guest).is_err());
    sender.join().unwrap().unwrap();
}

#[test]
fn old_generations_hold_capacity_until_their_threads_exit() {
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    let mut slots = (0..8)
        .map(|_| Slot::take(&COUNT).unwrap())
        .collect::<Vec<_>>();
    assert!(Slot::take(&COUNT).is_none());
    slots.pop();
    assert!(Slot::take(&COUNT).is_some());
    let pool = Connections::new();
    let (guest, _peer) = UnixStream::pair().unwrap();
    let mut registered = (0..5)
        .map(|_| pool.register(&guest).unwrap())
        .collect::<Vec<_>>();
    assert!(pool.register(&guest).is_err());
    registered.pop();
    assert!(pool.register(&guest).is_ok());
}

#[test]
fn expiry_generation_delete_and_socket_changes_end_the_window() {
    let f = Fixture::new();
    let mut w = f.window();
    let dir = f.base.join(&w.id);
    w.generation += 1;
    assert!(w.current().is_err());
    w.generation -= 1;
    let deadline = w.deadline;
    w.deadline = Instant::now();
    assert!(w.current().is_err());
    w.deadline = deadline;
    let expires = w.expires;
    w.expires = now().unwrap();
    assert!(w.current().is_err());
    w.expires = expires;
    File::create(dir.join("deleting")).unwrap();
    assert!(w.current().is_err());
    fs::remove_file(dir.join("deleting")).unwrap();
    assert!(w.current().is_ok());
    for name in ["vsock", "vsock_9000"] {
        fs::rename(dir.join(name), dir.join("old")).unwrap();
        File::create(dir.join(name)).unwrap();
        assert!(w.current().is_err());
        fs::rename(dir.join("old"), dir.join(name)).unwrap();
        assert!(w.current().is_ok());
    }
}

#[test]
fn worker_interfaces_and_canonical_infrastructure_ranges() {
    assert!(policy::connected(Ipv4Addr::LOCALHOST).unwrap());
    let parse = |range: &str| {
        serde_json::from_value::<policy::Policy>(json!({"expires_at":99,"blocked":[range]}))
    };
    let p = parse("9.9.8.0/23").unwrap();
    for addr in ["9.9.8.0:443", "9.9.9.255:443"] {
        assert!(policy::destination([addr.parse().unwrap()].into_iter(), Some(&p)).is_err());
    }
    assert!(policy::destination(["9.9.10.0:443".parse().unwrap()].into_iter(), Some(&p)).is_ok());
    for invalid in [
        "9.9.8.1/23",
        "9.9.8.0/0",
        "1.2.3.4/33",
        "1.2.3.4/",
        "1.2.3.4/032",
        "::1",
        "127.0.0.0/8",
    ] {
        assert!(parse(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn withdrawal_during_resolution_never_dials() {
    let f = Fixture::new();
    let window = Arc::new(f.window());
    let pool = Arc::new(Connections::new());
    let (mut guest, peer) = UnixStream::pair().unwrap();
    guest
        .write_all(b"CONNECT github.com:443 HTTP/1.1\r\n\r\n")
        .unwrap();
    let item = pool.register(&peer).unwrap();
    assert!(
        relay(
            peer,
            item,
            window,
            pool,
            |_| {
                fs::remove_file(&f.policy)?;
                Ok(vec!["1.1.1.1:443".parse().unwrap()])
            },
            |_| panic!("withdrawn grant must not connect")
        )
        .is_err()
    );
}
