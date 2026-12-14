use super::*;

struct Store(PathBuf);
impl Drop for Store {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const WAIT: Duration = Duration::from_secs(3);
const OPEN: [u8; 7] = [b'F', 127, 64, 0, 0x22, 0x15, 0x38];

fn up(_: &Pilot) -> Result<bool> {
    Ok(true)
}

/// One worker's store with its marker, one project Cell and that Cell's VM.
fn worker(host: &str, id: &str, t: u64) -> Result<(Store, UnixListener)> {
    let path = std::env::temp_dir().join(format!("s-{}", &nonce()?[..12]));
    fs::DirBuilder::new().mode(0o700).create(&path)?;
    let store = Store(path.canonicalize()?);
    let base = &store.0;
    enable(base, host)?;
    let dir = base.join(id);
    fs::create_dir(&dir)?;
    fs::write(dir.join("id"), id)?;
    let spec =
        Launch::parse("test", &["--image", "ubuntu", "--network", "project"]).map_err(err)?;
    persist(
        &dir,
        &Record {
            id: id.into(),
            spec,
            internet_grant: None,
            expires_at: t + 90,
            generation: 1,
        },
    )?;
    let vm = UnixListener::bind(dir.join("vsock"))?;
    vm.set_nonblocking(true)?;
    Ok((store, vm))
}
fn enable(base: &Path, host: &str) -> Result<()> {
    let marker = base.join("project.enabled");
    fs::write(&marker, format!("{host}\n"))?;
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o600))
}

/// What cells-link does: connect to the private socket and name a role.
fn link(base: &Path, key: &str, role: u8) -> Result<UnixStream> {
    let mut stream = UnixStream::connect(base.join(format!("r-{key}")))?;
    stream.set_read_timeout(Some(WAIT))?;
    stream.write_all(&[role])?;
    Ok(stream)
}
fn closed(stream: &mut UnixStream) -> bool {
    match stream.read(&mut [0]) {
        Ok(0) => true,
        Err(e) => e.kind() == io::ErrorKind::ConnectionReset,
        Ok(_) => false,
    }
}
/// One complete guest exchange that never becomes a stream.
fn ask(guest: &Path, msg: &[u8]) -> Result<Vec<u8>> {
    let mut peer = UnixStream::connect(guest)?;
    peer.set_read_timeout(Some(WAIT))?;
    peer.write_all(msg)?;
    let mut out = vec![];
    peer.read_to_end(&mut out)?;
    Ok(out)
}
/// Ask for the stream until the supervisor has parked the link stream and
/// triggers it. A refused attempt consumes nothing.
fn request(guest: &Path, parked: &mut UnixStream) -> Result<UnixStream> {
    request_open(guest, parked, &OPEN)
}
fn request_open(guest: &Path, parked: &mut UnixStream, open: &[u8]) -> Result<UnixStream> {
    let start = Instant::now();
    loop {
        let mut peer = UnixStream::connect(guest)?;
        peer.set_read_timeout(Some(WAIT))?;
        peer.write_all(open)?;
        parked.set_read_timeout(Some(Duration::from_millis(400)))?;
        let mut go = [0];
        match parked.read(&mut go) {
            Ok(1) => {
                assert_eq!(go, [1]);
                parked.set_read_timeout(Some(WAIT))?;
                return Ok(peer);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) && start.elapsed() < WAIT => {}
            _ => return Err(err("link stream was not triggered")),
        }
    }
}
/// The destination guest's side of the Firecracker handshake.
fn guest_accepts(vm: &UnixListener) -> Result<UnixStream> {
    let start = Instant::now();
    let mut remote = loop {
        match vm.accept() {
            Ok((remote, _)) => break remote,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && start.elapsed() < WAIT => {
                thread::sleep(Duration::from_millis(5))
            }
            Err(e) => return Err(e),
        }
    };
    remote.set_nonblocking(false)?;
    remote.set_read_timeout(Some(WAIT))?;
    let mut greeting = [0; 13];
    remote.read_exact(&mut greeting)?;
    assert_eq!(&greeting, b"CONNECT 8002\n");
    remote.write_all(b"OK 123\n")?;
    let mut port = [0; 2];
    remote.read_exact(&mut port)?;
    assert_eq!(u16::from_be_bytes(port), 5432);
    remote.write_all(&[1])?;
    Ok(remote)
}
/// Carry n bytes the way the link would.
fn carry(from: &mut UnixStream, to: &mut UnixStream, n: usize) -> Result<()> {
    let mut buf = vec![0; n];
    from.read_exact(&mut buf)?;
    to.write_all(&buf)
}

#[test]
fn split_trial_joins_two_workers_through_the_link() -> Result<()> {
    let _pair = crate::project::WORKER_PAIR.lock().unwrap();
    let t = now()?;
    let ids = [format!("c-{:032x}", 0x21), format!("c-{:032x}", 0x22)];
    let (east_store, _idle_vm) = worker("east", &ids[0], t)?;
    let (west_store, vm) = worker("west", &ids[1], t)?;
    let (east, west) = (&east_store.0, &west_store.0);
    let policy = json!({"owner":"alice","runner":"builder",
        "project":{"name":"shop","revision":1,"members":[
            {"name":"api","cell_id":ids[0]},{"name":"db","cell_id":ids[1]}]},
        "issued_at":t,"expires_at":t+60,
        "endpoints":[
            {"cell_id":ids[0],"host":"east","generation":1,"expires_at":t+90},
            {"cell_id":ids[1],"host":"west","generation":1,"expires_at":t+90}],
        "rules":[{"from":"api","to":"db","port":5432}]});
    let raw = policy.to_string();

    // Refused shapes leave no socket behind.
    let key = nonce()?;
    assert!(install(east, &key, &raw, |_| Ok(false)).is_err());
    assert!(install(east, "r", &raw, up).is_err());
    assert!(super::super::install(east, &key, &raw, up).is_err());
    let mut same_host = policy.clone();
    same_host["endpoints"][1]["host"] = json!("east");
    let mut two_rules = policy.clone();
    two_rules["rules"] = json!([{"from":"api","to":"db","port":5432},
        {"from":"db","to":"api","port":5432}]);
    let mut three = policy.clone();
    let extra = format!("c-{:032x}", 0x23);
    three["project"]["members"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":"web","cell_id":extra}));
    three["endpoints"]
        .as_array_mut()
        .unwrap()
        .push(json!({"cell_id":extra,"host":"north","generation":1,"expires_at":t+90}));
    let mut stale = policy.clone();
    stale["endpoints"][0]["generation"] = json!(2);
    for bad in [same_host, two_rules, three, stale] {
        assert!(install(east, &key, &bad.to_string(), up).is_err());
    }
    fs::remove_file(east.join("project.enabled"))?;
    assert!(install(east, &key, &raw, up).is_err());
    enable(east, "north")?;
    assert!(install(east, &key, &raw, up).is_err());
    enable(east, "east")?;
    assert!(!east.join(format!("r-{key}")).exists());

    let (ka, kb) = (nonce()?, nonce()?);
    assert_eq!(
        install(east, &ka, &raw, up)?,
        json!({"key":ka,"active":true})
    );
    assert_eq!(
        install(west, &kb, &raw, up)?,
        json!({"key":kb,"active":true})
    );
    assert!(install(east, &nonce()?, &raw, up).is_err());
    assert!(install(east, &ka, &raw, up).is_err());
    let socket_path = east.join(format!("r-{ka}"));
    let m = socket_path.symlink_metadata()?;
    assert!(m.file_type().is_socket());
    assert_eq!(m.mode() & 0o777, 0o600);

    // Discovery is answered locally. Only the source sees the route, and
    // without a waiting link stream no request is acknowledged.
    let source_guest = east.join(&ids[0]).join("vsock_9001");
    let dest_guest = west.join(&ids[1]).join("vsock_9001");
    assert_eq!(
        ask(&source_guest, b"L")?,
        [0, 1, 127, 64, 0, 0x22, 0x15, 0x38]
    );
    assert_eq!(ask(&dest_guest, b"L")?, [0, 0]);
    assert!(ask(&source_guest, &OPEN)?.is_empty());
    assert!(ask(&dest_guest, &OPEN)?.is_empty());

    // Each worker takes only its own role.
    assert!(closed(&mut link(east, &ka, b'D')?));
    assert!(closed(&mut link(west, &kb, b'S')?));
    assert!(closed(&mut link(east, &ka, b'X')?));

    // A stream the link abandoned is never triggered. The next one is.
    drop(link(east, &ka, b'S')?);
    let mut parked = link(east, &ka, b'S')?;
    let mut peer = request(&source_guest, &mut parked)?;
    let mut arrival = link(west, &kb, b'D')?;
    let mut remote = guest_accepts(&vm)?;
    // The source guest is acknowledged only by the destination worker.
    carry(&mut arrival, &mut parked, 1)?;
    let mut ack = [0];
    peer.read_exact(&mut ack)?;
    assert_eq!(ack, [1]);
    peer.write_all(b"ping")?;
    carry(&mut parked, &mut arrival, 4)?;
    let mut data = [0; 4];
    remote.read_exact(&mut data)?;
    assert_eq!(&data, b"ping");
    remote.write_all(b"pong")?;
    carry(&mut arrival, &mut parked, 4)?;
    peer.read_exact(&mut data)?;
    assert_eq!(&data, b"pong");

    // Closing the source side ends the guest, the live link stream and
    // every stream still waiting, then removes the socket.
    let mut spare = link(east, &ka, b'S')?;
    assert_eq!(close(&ka)?, json!({"key":ka,"active":false}));
    for stream in [&mut peer, &mut parked, &mut spare] {
        assert!(closed(stream));
    }
    assert!(!socket_path.exists());
    // The link closes its other half, which ends the destination guest.
    drop(arrival);
    assert!(closed(&mut remote));

    // Stopping the destination Cell withdraws its side.
    let mut arrival = link(west, &kb, b'D')?;
    let mut remote = guest_accepts(&vm)?;
    arrival.read_exact(&mut ack)?;
    assert_eq!(ack, [1]);
    withdraw(&ids[1])?;
    assert!(closed(&mut remote) && closed(&mut arrival));
    close(&kb)?;
    assert!(!west.join(format!("r-{kb}")).exists());
    assert!(UnixStream::connect(&dest_guest).is_err());

    // A new session starts with nothing parked, and losing the marker
    // closes whatever waits on it.
    let key = nonce()?;
    install(east, &key, &raw, up)?;
    assert!(ask(&source_guest, &OPEN)?.is_empty());
    let mut parked = link(east, &key, b'S')?;
    enable(east, "east")?;
    assert!(closed(&mut parked));
    assert!(!east.join(format!("r-{key}")).exists());
    close(&key)?;
    Ok(())
}

#[test]
fn split_project_streams_reports_live_and_skips_revoked_or_broken() -> Result<()> {
    let _pair = crate::project::WORKER_PAIR.lock().unwrap();
    const OPEN_SPLIT: [u8; 7] = [b'F', 127, 64, 0, 0x42, 0x15, 0x38];
    let t = now()?;
    let ids = [format!("c-{:032x}", 0x41), format!("c-{:032x}", 0x42)];
    let (east_store, _idle_vm) = worker("east", &ids[0], t)?;
    let (west_store, vm) = worker("west", &ids[1], t)?;
    let (east, west) = (&east_store.0, &west_store.0);
    let policy = json!({
        "rules": [{"port": 5432, "to": "db", "from": "api"}],
        "endpoints": [
            {"cell_id": ids[0], "host": "east", "generation": 1, "expires_at": t + 90},
            {"cell_id": ids[1], "host": "west", "generation": 1, "expires_at": t + 90}
        ],
        "expires_at": t + 60,
        "issued_at": t,
        "project": {"name": "shop", "revision": 1, "members": [
            {"name": "api", "cell_id": ids[0]},
            {"name": "db", "cell_id": ids[1]}
        ]},
        "runner": "builder",
        "owner": "alice"
    });
    let raw = serde_json::to_string_pretty(&policy)?;
    let expected_digest = policy_digest(&serde_json::from_str(&raw)?)?;

    let (ka, kb) = (nonce()?, nonce()?);
    install(east, &ka, &raw, up)?;
    install(west, &kb, &raw, up)?;

    // Live split sessions report zero counts and enforce exact base path matching.
    assert_eq!(
        dispatch(east, &["project-streams", &ka])?,
        json!({"streams": [{"key": ka, "digest": expected_digest, "counts": [0]}]})
    );
    assert_eq!(
        dispatch(west, &["project-streams", &kb])?,
        json!({"streams": [{"key": kb, "digest": expected_digest, "counts": [0]}]})
    );
    assert_eq!(
        dispatch(east, &["project-streams", &kb])?,
        json!({"streams": []})
    );
    assert_eq!(
        dispatch(west, &["project-streams", &ka])?,
        json!({"streams": []})
    );
    assert_eq!(
        dispatch(east, &["project-streams", &ka, &kb])?,
        json!({"streams": [{"key": ka, "digest": expected_digest, "counts": [0]}]})
    );

    // A parked link stream is not an established stream.
    let mut parked = link(east, &ka, b'S')?;
    thread::sleep(Duration::from_millis(30));
    assert_eq!(
        dispatch(east, &["project-streams", &ka])?,
        json!({"streams": [{"key": ka, "digest": expected_digest, "counts": [0]}]})
    );

    // Establish one split stream and confirm counts on both workers.
    let source_guest = east.join(&ids[0]).join("vsock_9001");
    let mut peer = request_open(&source_guest, &mut parked, &OPEN_SPLIT)?;
    let mut arrival = link(west, &kb, b'D')?;
    let mut remote = guest_accepts(&vm)?;
    carry(&mut arrival, &mut parked, 1)?;
    let mut ack = [0];
    peer.read_exact(&mut ack)?;
    assert_eq!(ack, [1]);
    peer.write_all(b"ping")?;
    carry(&mut parked, &mut arrival, 4)?;
    let mut data = [0; 4];
    remote.read_exact(&mut data)?;
    assert_eq!(&data, b"ping");

    assert_eq!(
        dispatch(east, &["project-streams", &ka])?,
        json!({"streams": [{"key": ka, "digest": expected_digest, "counts": [1]}]})
    );
    assert_eq!(
        dispatch(west, &["project-streams", &kb])?,
        json!({"streams": [{"key": kb, "digest": expected_digest, "counts": [1]}]})
    );

    // Removing the split link socket breaks metadata integrity immediately.
    fs::remove_file(east.join(format!("r-{ka}")))?;
    assert_eq!(
        dispatch(east, &["project-streams", &ka])?,
        json!({"streams": []})
    );
    close(&ka)?;
    drop(peer);
    drop(parked);

    // Closing the destination stream drops its count back to zero, then withdraw skips it.
    drop(arrival);
    drop(remote);
    let start = Instant::now();
    loop {
        let reply = dispatch(west, &["project-streams", &kb])?;
        if reply == json!({"streams": [{"key": kb, "digest": expected_digest, "counts": [0]}]}) {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "split stream count did not drop: {reply}"
        );
        thread::sleep(Duration::from_millis(10));
    }
    withdraw(&ids[1])?;
    assert_eq!(
        dispatch(west, &["project-streams", &kb])?,
        json!({"streams": []})
    );
    close(&kb)?;

    // Replacing project.enabled invalidates a live split session without cleanup.
    let kc = nonce()?;
    install(west, &kc, &raw, up)?;
    assert_eq!(
        dispatch(west, &["project-streams", &kc])?,
        json!({"streams": [{"key": kc, "digest": expected_digest, "counts": [0]}]})
    );
    let tmp = west.join("project.next");
    fs::write(&tmp, "west\n")?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    fs::rename(&tmp, west.join("project.enabled"))?;
    assert_eq!(
        dispatch(west, &["project-streams", &kc])?,
        json!({"streams": []})
    );
    close(&kc)?;
    Ok(())
}
