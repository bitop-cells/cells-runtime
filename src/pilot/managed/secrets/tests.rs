use super::*;
use std::io::Cursor;

struct Wire {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
    delay: Duration,
}

impl Wire {
    fn new(hello: &[u8], ack: &[u8]) -> Self {
        Self {
            input: Cursor::new([hello, &123u64.to_be_bytes(), ack].concat()),
            output: vec![],
            delay: Duration::ZERO,
        }
    }
}

impl Read for Wire {
    fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        if out.len() == 16 {
            std::thread::sleep(self.delay);
        }
        self.input.read(out)
    }
}

impl Write for Wire {
    fn write(&mut self, data: &[u8]) -> Result<usize> {
        self.output.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

const CONNECT: &[u8] = b"CONNECT 8001\n";
const HELLO: &[u8] = b"OK 1043\nCELLS48!";
const ACK: &[u8] = b"CHECKED!";

#[test]
fn metadata_bound_one_frame_and_fresh_test_bytes() {
    let mut previous = None;
    for context in [[1; 32], [1; 32], [2; 32]] {
        let mut wire = Wire::new(HELLO, ACK);
        exchange(
            &mut wire,
            Instant::now() + WINDOW,
            now().unwrap() + 10,
            &context,
        )
        .unwrap();
        let payload = wire.output.strip_prefix(CONNECT).unwrap();
        assert_eq!(payload.len(), 112);
        assert_eq!(&payload[..8], b"VERIFY1!");
        assert!((124..=4123).contains(&u64::from_be_bytes(payload[8..16].try_into().unwrap())));
        assert_eq!(&payload[16..48], &context);
        let mut hash = Sha256::new();
        hash.update(b"cells-synthetic-check-v1\0");
        hash.update(context);
        hash.update(&payload[80..]);
        assert!(payload[48..80] == hash.finalize()[..]);
        let sample = Sha256::digest(&payload[80..]);
        assert!(previous.replace(sample) != Some(sample));
    }
}

#[test]
fn wrong_service_and_expired_requests_never_get_a_value() {
    let now = now().unwrap();
    for (hello, expiry) in [
        (&b"OK 1\nCELLS47!"[..], now + 10),
        (b"OK \nCELLS48!", now + 10),
        (b"ERROR\nCELLS48!", now + 10),
        (HELLO, now),
    ] {
        let mut wire = Wire::new(hello, ACK);
        assert!(exchange(&mut wire, Instant::now() + WINDOW, expiry, &[0; 32]).is_err());
        assert!(wire.output.is_empty() || wire.output == CONNECT);
    }
    let mut wire = Wire::new(HELLO, ACK);
    assert!(exchange(&mut wire, Instant::now(), now + 30, &[0; 32]).is_err());
    assert!(wire.output.len() <= CONNECT.len());
}

#[test]
fn no_retry_after_lost_or_malformed_result() {
    for ack in [
        &b""[..],
        b"CHECKED",
        b"CHECKED?",
        b"CHECKED!extra",
        b"{\"ok\":true}",
    ] {
        let mut wire = Wire::new(HELLO, ack);
        assert!(
            exchange(
                &mut wire,
                Instant::now() + WINDOW,
                now().unwrap() + 10,
                &[0; 32]
            )
            .is_err()
        );
        assert_eq!(wire.output.len(), CONNECT.len() + 112);
    }
}

#[test]
fn dedicated_store_has_no_general_workload_or_second_boot() {
    let id = "c-0123456789abcdef0123456789abcdef@1";
    for op in [
        "exec",
        "put",
        "get",
        "start",
        "open",
        "terminal",
        "reboot",
        "snapshot",
        "clone",
        "project-open",
        "member-v1",
    ] {
        assert!(!ordinary(&[op, id]));
    }
    for op in ["stop", "delete", "status"] {
        assert!(ordinary(&[op, id]));
        assert!(!ordinary(&[op, id, "extra"]));
        assert!(!ordinary(&[op, &id.replace("@1", "@2")]));
    }
    let mut s = Launch {
        name: "sandbox-0123456789ab".into(),
        resources: Resources {
            vcpu: 1,
            memory_mib: 512,
            scratch_gib: 1,
        },
        lease_seconds: 300,
        image: "ubuntu:24.04".into(),
        network: "none".into(),
    };
    assert!(profile(&s));
    s.network = "internet".into();
    assert!(!profile(&s));
    s.network = "none".into();
    s.resources.memory_mib = 1024;
    assert!(!profile(&s));
}

#[test]
fn late_greeting_shortens_the_guest_cutoff() {
    let mut wire = Wire::new(HELLO, ACK);
    wire.delay = Duration::from_millis(100);
    let end = Instant::now() + Duration::from_millis(900);
    exchange(&mut wire, end, now().unwrap() + 10, &[1; 32]).unwrap();
    let frame = wire.output.strip_prefix(CONNECT).unwrap();
    let expiry = u64::from_be_bytes(frame[8..16].try_into().unwrap());
    assert!(expiry > 123 && expiry <= 123 + 800);
    let mut stale = Wire::new(HELLO, ACK);
    stale.delay = Duration::from_millis(35);
    assert!(
        exchange(
            &mut stale,
            Instant::now() + Duration::from_millis(10),
            now().unwrap() + 10,
            &[1; 32]
        )
        .is_err()
    );
    assert!(stale.output.len() <= CONNECT.len());
}
