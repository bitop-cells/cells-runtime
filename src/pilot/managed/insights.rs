//! Read the current service only. No guest call, reconciliation or retry.
use super::*;
use std::collections::BTreeMap;

const LIMIT: Duration = Duration::from_millis(900);
const PROPERTIES: &str = "--property=LoadState,ActiveState,CPUUsageNSec,MemoryCurrent,TasksCurrent";

fn target(reference: &str) -> Result<(&str, u64)> {
    let invalid = || err("invalid sample target");
    let (id, token) = reference.split_once('@').ok_or_else(invalid)?;
    let generation = token.parse::<u64>().map_err(|_| invalid())?;
    if !managed_id(id) || generation == 0 || generation.to_string() != token {
        return Err(invalid());
    }
    Ok((id, generation))
}

fn parse(bytes: &[u8]) -> Result<[u64; 3]> {
    let invalid = || err("no current measurement");
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    let mut values = BTreeMap::new();
    for line in text.strip_suffix('\n').ok_or_else(invalid)?.split('\n') {
        let (key, value) = line.split_once('=').ok_or_else(invalid)?;
        if values.insert(key, value).is_some() {
            return Err(invalid());
        }
    }
    if values.len() != 5
        || values.get("LoadState") != Some(&"loaded")
        || values.get("ActiveState") != Some(&"active")
    {
        return Err(invalid());
    }
    let read = |key: &str| {
        values
            .get(key)
            .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&n| n != u64::MAX)
            .ok_or_else(invalid)
    };
    Ok([
        read("CPUUsageNSec")?,
        read("MemoryCurrent")?,
        read("TasksCurrent")?,
    ])
}

pub(super) fn sample(base: &Path, reference: &str) -> Result<Value> {
    let deadline = Instant::now() + LIMIT;
    let (id, generation) = target(reference)?;
    // The caller holds the same store lock used by lifecycle operations.
    let cell = load(base, id)?;
    let record = cell.record();
    if record.generation != generation
        || record.expires_at <= now()?
        || cell.dir().join("deleting").try_exists()?
        || !cell
            .dir()
            .join("scratch.ext4")
            .symlink_metadata()?
            .is_file()
    {
        return Err(err("sample target unavailable"));
    }
    let mut command = Command::new("/usr/bin/systemctl");
    command
        .env_clear()
        .args(["show", "--no-pager", PROPERTIES, &cell.unit()]);
    let bytes = measurement::collect(&mut command, deadline)?;
    let [cpu, memory, tasks] = parse(&bytes)?;
    if Instant::now() >= deadline || record.expires_at <= now()? {
        return Err(err("measurement expired"));
    }
    Ok(json!({
        "id":id, "name":record.spec.name, "generation":generation,
        "state":"running", "expires_at":record.expires_at,
        "cpu_usage_ns":cpu, "host_memory_bytes":memory, "host_tasks":tasks,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_boot_references_are_accepted() {
        let cell = "c-0123456789abcdef0123456789abcdef";
        for bad in ["", "0", "-1", "+1", "01", "1@2", "18446744073709551616"] {
            assert!(target(&format!("{cell}@{bad}")).is_err());
        }
        assert!(target(cell).is_err());
        assert!(target("../other@1").is_err());
        assert_eq!(target(&format!("{cell}@41")).unwrap(), (cell, 41));
    }

    #[test]
    fn requires_complete_running_unit_and_exact_counters_in_any_order() {
        let valid = "TasksCurrent=5\nLoadState=loaded\nMemoryCurrent=127\nActiveState=active\nCPUUsageNSec=0\n";
        assert_eq!(parse(valid.as_bytes()).unwrap(), [0, 127, 5]);
        for invalid in [
            valid.replace("loaded", "not-found"),
            valid.replace("=active", "=inactive"),
            valid.replace("=5", "=[not set]"),
            valid.replace("=5", "=+5"),
            valid.replace("=5", "=18446744073709551615"),
            valid.replace("=5", "=18446744073709551616"),
            valid.replace("=5", "="),
            valid.replace("MemoryCurrent", "Other"),
            valid.replace("TasksCurrent=5\n", ""),
            valid.trim_end().to_owned(),
            format!("{valid}TasksCurrent=5\n"),
            format!("{valid}Extra=0\n"),
        ] {
            assert!(parse(invalid.as_bytes()).is_err());
        }
    }
}
