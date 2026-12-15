use super::*;

// A Firecracker guest can boot without a real-time clock. A supervisor
// samples this boot's clock before sending a time-limited request.
// Time spent forwarding either frame can only shorten the window.
pub(super) fn uptime_ms() -> io::Result<u64> {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    u64::try_from(t.tv_sec)
        .ok()
        .and_then(|s| s.checked_mul(1000))
        .and_then(|ms| ms.checked_add(t.tv_nsec as u64 / 1_000_000))
        .ok_or_else(invalid)
}

#[cfg(any(feature = "previews", feature = "member"))]
pub(super) fn sample() -> io::Result<Value> {
    Ok(json!({"uptime_ms": uptime_ms()?}))
}
