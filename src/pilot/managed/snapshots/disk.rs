//! The caller holds the store lock and supplies private staging directories.
#![cfg(target_os = "linux")]

use rustix::{
    fs::{FallocateFlags, Mode, OFlags, fallocate, open},
    process::geteuid,
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, Metadata, Permissions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};

const GIB: u64 = 1 << 30;
const BUFFER: usize = 256 * 1024;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn identity(meta: &Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

fn check(meta: &Metadata, size: u64) -> io::Result<(u64, u64)> {
    if !meta.is_file()
        || meta.uid() != geteuid().as_raw()
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
        || meta.len() != size
        || meta.blocks() < size.div_ceil(512)
    {
        return Err(invalid("unsafe or unallocated snapshot disk"));
    }
    Ok(identity(meta))
}

pub(super) fn inspect(path: &Path) -> io::Result<(u64, u64)> {
    check(&path.symlink_metadata()?, GIB)
}

fn unchanged(before: &Metadata, after: Metadata, size: u64) -> io::Result<()> {
    // Reading may update atime. Neither mtime nor ctime should change.
    if check(&after, size)? != identity(before)
        || after.blocks() != before.blocks()
        || after.mtime() != before.mtime()
        || after.mtime_nsec() != before.mtime_nsec()
        || after.ctime() != before.ctime()
        || after.ctime_nsec() != before.ctime_nsec()
    {
        return Err(invalid("snapshot disk changed during copy"));
    }
    Ok(())
}

pub(super) fn copy(src: &Path, dst: &Path, expected: Option<&str>) -> io::Result<String> {
    copy_size(src, dst, expected, GIB)
}

fn copy_size(src: &Path, dst: &Path, expected: Option<&str>, size: u64) -> io::Result<String> {
    // Reject devices and FIFOs before opening anything for I/O.
    let original = src.symlink_metadata()?;
    check(&original, size)?;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let mut input = File::from(open(src, flags, Mode::empty())?);
    unchanged(&original, input.metadata()?, size)?;

    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut output = File::from(open(dst, flags, Mode::RUSR | Mode::WUSR)?);
    let result = (|| {
        output.set_permissions(Permissions::from_mode(0o600))?;
        fallocate(&output, FallocateFlags::empty(), 0, size)?;
        let mut hash = Sha256::new();
        let mut buf = vec![0; BUFFER];
        let mut left = size;
        while left > 0 {
            let n = left.min(BUFFER as u64) as usize;
            input.read_exact(&mut buf[..n])?;
            output.write_all(&buf[..n])?;
            hash.update(&buf[..n]);
            left -= n as u64;
        }
        let digest = format!("{:x}", hash.finalize());
        if expected.is_some_and(|want| want != digest) {
            return Err(invalid("snapshot disk checksum mismatch"));
        }
        let written = output.metadata()?;
        output.sync_all()?;
        unchanged(&written, output.metadata()?, size)?;
        unchanged(&written, dst.symlink_metadata()?, size)?;
        unchanged(&original, input.metadata()?, size)?;
        unchanged(&original, src.symlink_metadata()?, size)?;
        Ok(digest)
    })();
    if result.is_err()
        && let Ok(created) = output.metadata()
        && let Ok(current) = dst.symlink_metadata()
        && identity(&created) == identity(&current)
    {
        let _ = fs::remove_file(dst);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{DirBuilderExt, symlink},
        path::PathBuf,
    };

    struct Temp(PathBuf);

    impl Temp {
        fn new(name: &str) -> io::Result<Self> {
            let name = format!("cells-disk-{}-{name}", std::process::id());
            let path = std::env::temp_dir().join(name);
            fs::DirBuilder::new().mode(0o700).create(&path)?;
            Ok(Self(path))
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn saves_and_verifies_every_byte_including_the_tail() -> io::Result<()> {
        let dir = Temp::new("copy")?;
        let src = dir.0.join("source");
        let dst = dir.0.join("saved");
        let clone = dir.0.join("clone");
        let mut bytes = vec![0; BUFFER + 4096];
        bytes[0] = 1;
        bytes[BUFFER] = 2;
        let size = bytes.len() as u64;
        let hash = format!("{:x}", Sha256::digest(&bytes));
        fs::write(&src, &bytes)?;
        fs::set_permissions(&src, Permissions::from_mode(0o600))?;
        assert!(inspect(&src).is_err());
        assert_eq!(copy_size(&src, &dst, None, size)?, hash);
        let saved = check(&dst.metadata()?, size)?;
        assert_ne!(check(&src.metadata()?, size)?, saved);
        assert_eq!(copy_size(&dst, &clone, Some(&hash), size)?, hash);
        assert_eq!(fs::read(&clone)?, bytes);
        assert_eq!(
            copy_size(&src, &dst, None, size).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(check(&dst.metadata()?, size)?, saved);
        fs::remove_file(&clone)?;
        bytes[BUFFER] ^= 1;
        fs::write(&dst, &bytes)?;
        assert!(copy_size(&dst, &clone, Some(&hash), size).is_err());
        assert!(!clone.try_exists()?);
        Ok(())
    }

    #[test]
    fn rejects_unsafe_disks_and_preserves_existing_entries() -> io::Result<()> {
        let dir = Temp::new("unsafe")?;
        let src = dir.0.join("source");
        let dst = dir.0.join("destination");
        let link = dir.0.join("link");
        let size = 4096;
        let disk = File::create_new(&src)?;
        disk.set_permissions(Permissions::from_mode(0o600))?;
        disk.set_len(size)?;
        assert!(copy_size(&src, &dst, None, size).is_err());
        fs::write(&src, [1; 4096])?;
        assert!(copy_size(&src, &dst, None, size * 2).is_err());
        let before = disk.metadata()?;
        disk.set_modified(std::time::UNIX_EPOCH)?;
        assert!(unchanged(&before, disk.metadata()?, size).is_err());
        disk.set_permissions(Permissions::from_mode(0o644))?;
        assert!(copy_size(&src, &dst, None, size).is_err());
        disk.set_permissions(Permissions::from_mode(0o600))?;
        fs::hard_link(&src, &link)?;
        assert!(copy_size(&src, &dst, None, size).is_err());
        fs::remove_file(&link)?;
        symlink(&src, &link)?;
        assert!(copy_size(&link, &dst, None, size).is_err());
        assert!(copy_size(&src, &link, None, size).is_err());
        assert_eq!(fs::read_link(&link)?, src);
        fs::remove_file(&link)?;
        rustix::fs::mkfifoat(rustix::fs::CWD, &link, Mode::RUSR | Mode::WUSR)?;
        assert!(copy_size(&link, &dst, None, size).is_err());
        assert!(!dst.try_exists()?);
        assert_eq!(fs::read(&src)?, [1; 4096]);
        Ok(())
    }
}
