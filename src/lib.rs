//! Single-user, single-slot KVM pilot. No host daemon or network service.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod pilot;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use pilot::{managed, run};
