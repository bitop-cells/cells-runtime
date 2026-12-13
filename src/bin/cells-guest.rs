#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
#[path = "../filename.rs"]
mod filename;

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() -> std::io::Result<()> {
    guest::run()
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../guest.rs"]
mod guest;
