//! Dedicated ARM worker. Only the local service can launch a sandboxed VM.
//! No caller paths, unit properties or guest commands cross this socket.
use super::*;
use std::os::unix::net::UnixStream;

impl Pilot {
    pub(super) fn arm_request(&self, operation: &str) -> Result<()> {
        let mut peer = UnixStream::connect("/run/bitop-cells-vm.sock")?;
        peer.set_read_timeout(Some(Duration::from_secs(15)))?;
        peer.set_write_timeout(Some(Duration::from_secs(2)))?;
        writeln!(peer, "{} {operation}", self.id)?;
        let mut reply = [0; 3];
        peer.read_exact(&mut reply)?;
        if &reply != b"ok\n" {
            return Err(err("VM service refused request"));
        }
        Ok(())
    }
    pub(super) fn arm_start(&self) -> Result<()> {
        let record = self
            .record
            .as_ref()
            .ok_or_else(|| err("ARM requires managed mode"))?;
        if !record.offline() {
            return Err(err("this host requires network none"));
        }
        let (cpu, ram, disk, seconds, _) = record.limits()?;
        #[cfg(feature = "volumes")]
        if managed::volumes::before_boot(self)? {
            // Only the isolated test launcher implements this distinct verb.
            // An ordinary launcher must never silently omit a reserved drive.
            return self.arm_request(&format!("start-volume {cpu} {ram} {disk} {seconds}"));
        }
        self.arm_request(&format!("start {cpu} {ram} {disk} {seconds}"))
    }
}
