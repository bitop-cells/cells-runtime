//! Single-user, single-slot KVM pilot. No host daemon or network service.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod pilot;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use pilot::{managed, run};

#[cfg(unix)]
pub mod project;
