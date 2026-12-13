//! Admission and inspect use the same limits enforced by the active VMM slice.
use super::*;

fn limits(host: &str, cpu: &str, memory: &str, swap: &str) -> Result<Resources> {
    let invalid = || err("unrecognized ARM worker slice");
    let mut fields = cpu.split_whitespace();
    let mut next = || fields.next()?.parse::<u64>().ok().filter(|n| *n > 0);
    let quota = next().ok_or_else(invalid)?;
    let period = next().ok_or_else(invalid)?;
    if fields.next().is_some() || !quota.is_multiple_of(period) || swap.trim() != "0" {
        return Err(invalid());
    }
    let bytes = memory.trim().parse::<u64>().map_err(|_| invalid())?;
    match (quota / period, bytes) {
        (2, n) if n == 6 * GIB => Ok(POOL),
        (8, n) if n == 24 * GIB && host.trim() == "bitop-spark" => Ok(Resources {
            vcpu: 8,
            memory_mib: 24 * 1024,
            ..POOL
        }),
        _ => Err(invalid()),
    }
}

pub(super) fn pool() -> Result<Resources> {
    let slice = Path::new("/sys/fs/cgroup/bitopcells.slice");
    limits(
        &fs::read_to_string("/proc/sys/kernel/hostname")?,
        &fs::read_to_string(slice.join("cpu.max"))?,
        &fs::read_to_string(slice.join("memory.max"))?,
        &fs::read_to_string(slice.join("memory.swap.max"))?,
    )
}

// A VMM can fault in its remaining allowance after admission. Conservatively
// reserve the entire running commitment in addition to a host pressure floor,
// even if part of it is already resident and reflected in MemAvailable.
pub(super) fn headroom(pool: Resources, free: Resources) -> u32 {
    if pool == POOL {
        4096
    } else {
        16 * 1024 + (pool.memory_mib - free.memory_mib)
    }
}

// Descriptive inventory only. Linux reports usable memory and online CPUs.
// The dedicated scratch loop is already accounted for in the pool.
pub(super) fn hardware(host: &str) -> Option<Value> {
    if host != "bitop-spark" {
        return None;
    }
    readings(
        &fs::read_to_string("/proc/cpuinfo").ok()?,
        &fs::read_to_string("/proc/meminfo").ok()?,
        &fs::read_to_string("/sys/block/nvme0n1/size").ok()?,
    )
}

fn readings(cpuinfo: &str, memory: &str, size: &str) -> Option<Value> {
    let cpus = cpuinfo
        .lines()
        .filter(|l| {
            l.split_once(':')
                .is_some_and(|(k, _)| k.trim() == "processor")
        })
        .count();
    let kib = memory
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))?
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?;
    let sectors = size.trim().parse::<u64>().ok()?;
    let bytes = sectors.checked_mul(512)?;
    (cpus > 0 && kib >= 1024 && bytes > 0).then(|| {
        json!({
            "online_cpus":cpus, "memory_mib":kib / 1024, "nvme_bytes":bytes
        })
    })
}

#[test]
fn only_the_signed_spark_profile_expands_admission() {
    let spark = "bitop-spark";
    assert_eq!(
        limits(spark, "200000 100000\n", "6442450944", "0").unwrap(),
        POOL
    );
    let wide = limits(spark, "400000 50000", "25769803776\n", "0\n").unwrap();
    assert_eq!(
        (wide.vcpu, wide.memory_mib, wide.scratch_gib),
        (8, 24576, 48)
    );
    assert_eq!(headroom(POOL, POOL), 4096);
    assert_eq!(headroom(wide, wide), 16384);
    let mut free = wide;
    let cost = Resources {
        vcpu: 2,
        memory_mib: 5376,
        scratch_gib: 1,
    };
    for _ in 0..4 {
        free = free.checked_sub(cost).unwrap();
    }
    assert_eq!(headroom(wide, free), 16384 + 4 * 5376);
    assert!(free.checked_sub(cost).is_none());
    for (host, cpu, mem, swap) in [
        ("other", "800000 100000", "25769803776", "0"),
        (spark, "800000 100000", "6442450944", "0"),
        (spark, "200000 100000", "25769803776", "0"),
        (spark, "800000 100000", "25769803776", "max"),
        (spark, "800000 100000", "max", "0"),
        (spark, "800000 0", "25769803776", "0"),
        (spark, "max 100000", "25769803776", "0"),
        (spark, "800001 100000", "25769803776", "0"),
    ] {
        assert!(limits(host, cpu, mem, swap).is_err());
    }
}

#[test]
fn hardware_is_optional_and_independent_of_pool() {
    let cpu = "processor : 0\nmodel name: test\nprocessor\t: 1";
    let mem = "MemTotal: 127597620 kB\nMemFree: 1234 kB";
    assert_eq!(
        readings(cpu, mem, "8001573552\n").unwrap(),
        json!({
            "online_cpus":2, "memory_mib":124607, "nvme_bytes":4096805658624_u64
        })
    );
    assert!(hardware("other").is_none());
    for (c, m, s) in [
        ("", mem, "32"),
        (cpu, "", "32"),
        (cpu, mem, "0"),
        (cpu, mem, "18446744073709551615"),
    ] {
        assert!(readings(c, m, s).is_none());
    }
}
