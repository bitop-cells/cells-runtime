//! Generation-bound member operations. The caller holds the supervisor lock.
use super::*;

const VERSION: &str = "member-v1";

fn positive(token: &str) -> Result<u64> {
    token
        .parse::<u64>()
        .ok()
        .filter(|&n| n != 0 && n.to_string() == token)
        .ok_or_else(|| err("invalid lifecycle number"))
}

fn wall() -> Result<Duration> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| err("clock unavailable"))
}

struct Deadline {
    issued: Duration,
    unix: u64,
    end: Instant,
}

impl Deadline {
    // Sample the monotonic clock first. Neither slow preflights nor a wall
    // clock adjustment can give this request a fresh budget.
    fn at(unix: u64, lease: u64, start: Instant, issued: Duration) -> Result<Self> {
        let left = Duration::from_secs(unix)
            .checked_sub(issued)
            .filter(|d| !d.is_zero() && *d <= Duration::from_secs(120) && unix <= lease)
            .ok_or_else(|| err("invalid lifecycle deadline"))?;
        Ok(Self {
            issued,
            unix,
            end: start + left,
        })
    }

    fn check_at(&self, current: Duration, instant: Instant) -> Result<()> {
        if current < self.issued || current.as_secs() >= self.unix || instant >= self.end {
            return Err(err("lifecycle deadline expired"));
        }
        Ok(())
    }

    fn check(&self) -> Result<()> {
        self.check_at(wall()?, Instant::now())
    }
}

struct Change<'a> {
    verb: &'a str,
    name: &'a str,
    lease: u64,
    deadline: Deadline,
}

struct Request<'a> {
    id: &'a str,
    generation: u64,
    change: Option<Change<'a>>,
}

impl<'a> Request<'a> {
    fn parse(args: &[&'a str], start: Instant, issued: Duration) -> Result<Self> {
        let invalid = || err("invalid lifecycle request");
        let [verb, reference, VERSION, rest @ ..] = args else {
            return Err(invalid());
        };
        let (id, token) = reference.split_once('@').ok_or_else(invalid)?;
        if !managed_id(id) {
            return Err(invalid());
        }
        let generation = positive(token)?;
        if generation >= (1 << 53) - 1 {
            return Err(invalid());
        }
        let change = match (*verb, rest) {
            ("status", []) => None,
            ("start" | "stop" | "delete", [name, lease, deadline]) if label(name) => {
                let lease = positive(lease)?;
                let deadline = Deadline::at(positive(deadline)?, lease, start, issued)?;
                Some(Change {
                    verb,
                    name,
                    lease,
                    deadline,
                })
            }
            _ => return Err(invalid()),
        };
        Ok(Self {
            id,
            generation,
            change,
        })
    }

    fn check_record(&self, r: &Record, current: u64) -> Result<()> {
        if self.id != r.id
            || self.generation != r.generation
            || r.spec.network != "none"
            || r.spec.image != "ubuntu:24.04"
            || r.expires_at <= current
            || self
                .change
                .as_ref()
                .is_some_and(|c| c.name != r.spec.name || c.lease != r.expires_at)
        {
            return Err(err("stale or unsupported lifecycle target"));
        }
        Ok(())
    }

    fn check_state(&self, state: Option<&str>) -> Result<()> {
        let verb = self.change.as_ref().map(|c| c.verb);
        match (verb, state) {
            (None, Some("running" | "stopped"))
            | (Some("stop"), Some("running"))
            | (Some("start" | "delete"), Some("stopped")) => Ok(()),
            _ => Err(err("unexpected lifecycle state")),
        }
    }
}

fn quiet(reply: &Value) -> Result<()> {
    if reply["exit_code"].as_u64() != Some(0) || reply["output"].as_str() != Some("quiet\n") {
        return Err(err("guest did not quiesce"));
    }
    Ok(())
}

pub(super) fn dispatch(base: &Path, args: &[&str]) -> Result<Value> {
    let request = Request::parse(args, Instant::now(), wall()?)?;
    let mut cell = load(base, request.id)?;
    request.check_record(cell.record(), now()?)?;
    let dir = cell.dir();
    let marker = dir.join("deleting");
    if !matches!(marker.symlink_metadata(), Err(e) if e.kind() == io::ErrorKind::NotFound)
        || !dir.join("scratch.ext4").symlink_metadata()?.is_file()
    {
        return Err(err("lifecycle target unavailable"));
    }
    let mut view = cell.observed()?;
    request.check_state(view["state"].as_str())?;
    let Some(change) = request.change else {
        if now()? >= cell.record().expires_at {
            return Err(err("lease expired during observation"));
        }
        view["lifecycle"] = json!(VERSION);
        return Ok(view);
    };

    let deadline = change.deadline;
    let (reply, expected) = match change.verb {
        "start" => {
            // Preserve the regular start path's fleet reconciliation and
            // capacity gates. Never start on a partially reconciled host.
            deadline.check()?;
            sweep(base)?;
            admit(base, &cell.record().spec, Some(request.id))?;
            deadline.check()?;
            (cell.boot_if(|| deadline.check())?, "running")
        }
        "stop" => {
            let script = cells_core::compute::quiesce_command(cell.record().generation);
            deadline.check()?;
            quiet(&cell.exec_if(&script, || deadline.check())?)?;
            // An exit during quiescence is not a verified clean halt.
            if cell.absent()? {
                return Err(err("unit disappeared during quiescence"));
            }
            deadline.check()?;
            cell.halt_if(|| deadline.check())?;
            (cell.observed()?, "stopped")
        }
        "delete" => {
            // begin_delete may halt or force-stop a unit. Only mark a verified
            // absent unit, then use the usual durable, verified cleanup.
            check_files(&dir)?;
            if base.join(format!("gc-{}", cell.id)).try_exists()? || !cell.absent()? {
                return Err(err("cannot verify stopped Cell for deletion"));
            }
            deadline.check()?;
            File::create_new(marker)?.sync_all()?;
            File::open(dir)?.sync_all()?;
            (cell.finish_delete()?, "deleted")
        }
        _ => return Err(err("invalid lifecycle operation")),
    };
    deadline.check()?;
    if reply["id"] != request.id || reply["state"] != expected {
        return Err(err("lifecycle result unverified"));
    }
    Ok(reply)
}

// Exercise the same request and target checks without a unit or a guest.
#[cfg(test)]
pub(super) fn guard_for_test(args: &[&str], record: &Record, state: &str, unix: u64) -> Result<()> {
    let request = Request::parse(args, Instant::now(), Duration::from_secs(unix))?;
    request.check_record(record, unix)?;
    request.check_state(Some(state))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOOT: &str = "c-0123456789abcdef0123456789abcdef@7";
    const PROBE: [&str; 3] = ["status", BOOT, "member-v1"];
    const START: [&str; 6] = ["start", BOOT, "member-v1", "demo", "1500", "1100"];

    fn record() -> Record {
        Record {
            id: "c-0123456789abcdef0123456789abcdef".into(),
            spec: Launch::parse("demo", &["--image", "ubuntu"]).unwrap(),
            internet_grant: None,
            expires_at: 1500,
            generation: 7,
        }
    }

    #[test]
    fn only_exact_tagged_shapes_and_positive_canonical_numbers() {
        let r = record();
        let reject = |args: &[&str]| {
            assert!(
                guard_for_test(args, &r, "stopped", 1000).is_err(),
                "{args:?}"
            );
        };
        reject(&PROBE[..2]);
        reject(&["status", BOOT, "member-v2"]);
        reject(&["status", &r.id, VERSION]);
        reject(&["status", "demo@7", VERSION]);
        reject(&["status", BOOT, VERSION, "extra"]);
        reject(&START[..5]);
        reject(&["start", BOOT, VERSION, "demo", "1500", "1100", "extra"]);
        for (index, value) in [
            (0, "status"),
            (0, "exec"),
            (2, "member-v2"),
            (3, "other"),
            (4, "1501"),
            (4, "01500"),
            (5, "+1100"),
            (5, "01100"),
        ] {
            let mut args = START;
            args[index] = value;
            reject(&args);
        }
        for token in ["", "0", "07", "+7", "-7", "7@8", "18446744073709551616"] {
            reject(&["status", &format!("{}@{token}", r.id), VERSION]);
        }
    }

    #[test]
    fn probe_and_changes_pin_the_same_live_isolated_boot() {
        let mut r = record();
        let reject = |r: &Record| {
            for args in [&PROBE[..], &START[..]] {
                assert!(guard_for_test(args, r, "stopped", 1000).is_err());
            }
        };
        r.generation += 1;
        reject(&r);
        r.generation = 7;
        r.spec.network = "private".into();
        reject(&r);
        r.spec.network = "none".into();
        r.spec.image = "busybox".into();
        reject(&r);
        r.spec.image = "ubuntu:24.04".into();
        r.expires_at = 1000;
        reject(&r);
    }

    #[test]
    fn start_cannot_use_an_unbooted_or_wrapping_generation() {
        let mut r = record();
        for generation in [0, u64::MAX] {
            r.generation = generation;
            let reference = format!("{}@{generation}", r.id);
            let args = ["start", &reference, VERSION, "demo", "1500", "1100"];
            assert!(guard_for_test(&args, &r, "stopped", 1000).is_err());
        }
    }

    #[test]
    fn only_the_requested_transition_is_allowed() {
        let r = record();
        for state in ["running", "stopped", "transitioning", "deleting", ""] {
            let allowed = |args: &[&str]| guard_for_test(args, &r, state, 1000).is_ok();
            assert_eq!(allowed(&PROBE), matches!(state, "running" | "stopped"));
            for verb in ["start", "stop", "delete"] {
                let mut args = START;
                args[0] = verb;
                let required = if verb == "stop" { "running" } else { "stopped" };
                assert_eq!(allowed(&args), state == required, "{verb} {state}");
            }
        }
    }

    #[test]
    fn neither_clock_nor_preflight_time_can_extend_a_deadline() {
        let start = Instant::now();
        let issued = Duration::from_secs(1000);
        let at = |unix, lease| Deadline::at(unix, lease, start, issued);
        assert!(at(1000, 1200).is_err());
        assert!(at(1121, 1200).is_err());
        assert!(at(1100, 1099).is_err());
        assert!(at(1120, 1120).is_ok());

        let issued = Duration::from_millis(1_000_750);
        let d = Deadline::at(1001, 1500, start, issued).unwrap();
        assert!(
            d.check_at(issued, start + Duration::from_millis(249))
                .is_ok()
        );
        assert!(
            d.check_at(issued, start + Duration::from_millis(250))
                .is_err()
        );
        assert!(d.check_at(Duration::from_secs(1001), start).is_err());
        assert!(d.check_at(Duration::from_secs(999), start).is_err());
    }

    #[test]
    fn quiescence_requires_exact_success() {
        quiet(&json!({"exit_code":0,"output":"quiet\n"})).unwrap();
        for reply in [
            json!({"exit_code":1,"output":"quiet\n"}),
            json!({"exit_code":"0","output":"quiet\n"}),
            json!({"exit_code":0,"output":"quiet"}),
            json!({"exit_code":0,"output":"busy\nquiet\n"}),
            json!({}),
        ] {
            assert!(quiet(&reply).is_err());
        }
    }
}
