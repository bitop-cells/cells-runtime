//! Optional pool for a dedicated AMD64 worker with its own systemd slice.
//! Inspection, allocation and the final VMM launch use the same check.
use cells_core::{Resources, compute::POOL};
use std::{fs, io, path::Path, process::Command};

const SLICE: &str = "cellsproject.slice";

// A CPU quota is an upper bound. The slice must also have enough online
// CPUs in its effective set. Parse the kernel's sorted, disjoint list.
fn enough_cpus(value: &str) -> Option<bool> {
    let mut last = None;
    let mut count = 0_u64;
    for entry in value.trim_end().split(',') {
        let (start, end) = entry.split_once('-').unwrap_or((entry, entry));
        let start = start.parse::<u32>().ok()?;
        let end = end.parse::<u32>().ok()?;
        if end < start || last.is_some_and(|n| start <= n) {
            return None;
        }
        last = Some(end);
        count += u64::from(end - start) + 1;
    }
    Some(count >= 3)
}

fn checked(dir: &Path) -> io::Result<Resources> {
    let read = |name: &str| fs::read_to_string(dir.join(name));
    if read("cpu.max")?.trim_end() != "300000 100000"
        || read("memory.max")?.trim_end() != "6442450944"
        || read("memory.swap.max")?.trim_end() != "0"
        || read("pids.max")?.trim_end() != "256"
        || enough_cpus(&read("cpuset.cpus.effective")?) != Some(true)
    {
        return Err(io::Error::other("invalid three-CPU worker slice"));
    }
    Ok(Resources { vcpu: 3, ..POOL })
}

fn slice(root: &Path, launch: Option<&mut Command>) -> io::Result<Resources> {
    let pool = checked(&root.join(SLICE))?;
    if let Some(command) = launch {
        command.arg(format!("--slice={SLICE}"));
    }
    Ok(pool)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64", feature = "three-cpu"))]
pub(crate) fn pool(launch: Option<&mut Command>) -> io::Result<Resources> {
    slice(Path::new("/sys/fs/cgroup"), launch)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: [(&str, &str); 5] = [
        ("cpu.max", "300000 100000\n"),
        ("memory.max", "6442450944\n"),
        ("memory.swap.max", "0\n"),
        ("pids.max", "256\n"),
        ("cpuset.cpus.effective", "0-1,4\n"),
    ];

    #[test]
    fn kernel_cpu_ranges() {
        for value in ["0-2", "1,3,5", "0-3,5-7\n"] {
            assert_eq!(enough_cpus(value), Some(true));
        }
        for value in ["", "0-1", "1,1,1", "3-1", "2,1-2", "0-3,", "0-2-5", "0-3,a"] {
            assert_ne!(enough_cpus(value), Some(true));
        }
    }

    #[test]
    fn inspect_and_launch_require_the_same_live_slice() -> io::Result<()> {
        let root = std::env::temp_dir().join(format!("cells-pool-test-{}", std::process::id()));
        fs::create_dir(&root)?;
        let dir = root.join(SLICE);
        let mut command = Command::new("systemd-run");
        assert!(slice(&root, Some(&mut command)).is_err());
        fs::create_dir(&dir)?;
        for (name, value) in LIMITS {
            fs::write(dir.join(name), value)?;
        }
        let pool = slice(&root, None)?;
        assert_eq!(pool, Resources { vcpu: 3, ..POOL });
        let nano = cells_core::compute::Launch::parse(
            "sample",
            &[
                "--class",
                "nano",
                "--image",
                "ubuntu",
                "--network",
                "project",
                "--ttl",
                "300",
            ],
        )
        .unwrap()
        .cost();
        let mut free = pool;
        for _ in 0..3 {
            free = free.checked_sub(nano).unwrap();
        }
        assert_eq!(
            (free.vcpu, free.memory_mib, free.scratch_gib),
            (0, 3840, 45)
        );
        assert!(free.checked_sub(nano).is_none());
        // A stopped member still occupies one GiB. Restart only replaces
        // its running CPU and RAM charge.
        let stopped = Resources {
            vcpu: 0,
            memory_mib: 0,
            scratch_gib: nano.scratch_gib,
        };
        let two = pool.checked_sub(nano).unwrap().checked_sub(nano).unwrap();
        let available = two.checked_sub(stopped).unwrap();
        assert_eq!(available.scratch_gib, free.scratch_gib);
        assert_eq!(
            available.checked_sub(Resources {
                scratch_gib: 0,
                ..nano
            }),
            Some(free)
        );
        for ((name, value), wrong) in
            LIMITS
                .into_iter()
                .zip(["200000 100000", "3221225472", "1", "max", "1,4"])
        {
            let path = dir.join(name);
            fs::remove_file(&path)?;
            assert!(slice(&root, None).is_err());
            fs::write(&path, wrong)?;
            assert!(slice(&root, Some(&mut command)).is_err());
            fs::write(&path, value)?;
        }
        assert_eq!(command.get_args().count(), 0);
        assert_eq!(slice(&root, Some(&mut command))?, pool);
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            ["--slice=cellsproject.slice"]
        );
        fs::remove_dir_all(root)
    }

    #[test]
    #[ignore = "requires a disposable cgroup v2 namespace with the documented limits"]
    fn isolated_kernel_limits() {
        assert_eq!(
            checked(Path::new("/sys/fs/cgroup")).unwrap(),
            Resources { vcpu: 3, ..POOL }
        );
    }
}
