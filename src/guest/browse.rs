//! Read-only access to the isolated Ubuntu guest's data volume.
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use rustix::fs::{CWD, Dir, Mode, OFlags, ResolveFlags, fstatfs, openat, openat2};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs::{File, Metadata},
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, FileTypeExt, MetadataExt},
    },
    path::Path,
};

const MAX_PATH: usize = 384;
const MAX_DEPTH: usize = 8;
const SCAN: usize = 256;
const SHOW: usize = 128;
const PREFIX: u64 = 32 * 1024;
const MAX_SIZE: u64 = 8 * 1024 * 1024 * 1024;

fn rejected() -> io::Error {
    io::Error::other("guest rejected browse request")
}

fn component(name: &str) -> bool {
    name.len() <= 96
        && name.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn depth(path: &str) -> io::Result<usize> {
    if path.len() > MAX_PATH {
        return Err(rejected());
    }
    let mut count = 0;
    for name in path.split('/') {
        count += 1;
        if count > MAX_DEPTH || !component(name) {
            return Err(rejected());
        }
    }
    Ok(count)
}

// Only fixed guest paths (or the private fixture in tests) cross a mount.
fn pin(path: &Path) -> io::Result<File> {
    Ok(File::from(openat2(
        CWD,
        path,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?))
}

fn beneath(parent: &File, path: &str, flags: OFlags) -> io::Result<File> {
    Ok(File::from(openat2(
        parent,
        path,
        flags | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?))
}

fn root() -> io::Result<File> {
    if std::env::args_os().nth(1).as_deref() != Some(OsStr::new("isolated"))
        || !pin(Path::new("/dev/vdb"))?
            .metadata()?
            .file_type()
            .is_block_device()
    {
        return Err(rejected());
    }
    // /work is the disk mount. Even a bind mount over data must fail.
    beneath(
        &pin(Path::new("/work"))?,
        "data",
        OFlags::PATH | OFlags::DIRECTORY,
    )
}

pub(super) fn list(path: &str) -> io::Result<Value> {
    root()
        .and_then(|dir| list_at(&dir, path))
        .map_err(|_| rejected())
}

pub(super) fn read(path: &str) -> io::Result<Value> {
    root()
        .and_then(|dir| read_at(&dir, path))
        .map_err(|_| rejected())
}

fn regular(meta: &Metadata) -> bool {
    meta.is_file() && meta.nlink() == 1 && meta.len() <= MAX_SIZE
}

fn same_inode(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

// A directory has no file size. The map also sorts and deduplicates bytewise.
type Names = BTreeMap<String, Option<u64>>;

fn scan(dir: &File, level: usize, prefix: usize) -> io::Result<(usize, Names)> {
    let mut stream = Dir::read_from(dir)?.take(SCAN + 2);
    let mut names = BTreeMap::new();
    let mut scanned = 0;
    while scanned < SCAN {
        let Some(entry) = stream.next() else { break };
        let entry = entry?;
        let raw = entry.file_name();
        if matches!(raw.to_bytes(), b"." | b"..") {
            continue;
        }
        scanned += 1;
        let Ok(name) = raw.to_str() else { continue };
        if level == MAX_DEPTH || prefix + name.len() > MAX_PATH || !component(name) {
            continue;
        }
        let Ok(meta) = beneath(dir, name, OFlags::PATH).and_then(|f| f.metadata()) else {
            continue;
        };
        if meta.is_dir() {
            names.insert(name.to_owned(), None);
        } else if regular(&meta) {
            names.insert(name.to_owned(), Some(meta.len()));
        }
    }
    Ok((scanned, names))
}

fn list_at(root: &File, path: &str) -> io::Result<Value> {
    let (path, level, prefix) = if path.is_empty() {
        (".", 0, 0)
    } else {
        (path, depth(path)?, path.len() + 1)
    };
    let dir = beneath(root, path, OFlags::RDONLY | OFlags::DIRECTORY)?;
    let (scanned, names) = scan(&dir, level, prefix)?;
    let current = beneath(root, path, OFlags::PATH | OFlags::DIRECTORY)?;
    if !same_inode(&dir.metadata()?, &current.metadata()?) {
        return Err(rejected());
    }
    let entries: Vec<_> = names
        .into_iter()
        .take(SHOW)
        .map(|(name, size)| {
            let kind = if size.is_some() { "file" } else { "directory" };
            json!({"name":name, "kind":kind, "size":size})
        })
        .collect();
    // Reaching SCAN always implies an omission, since SHOW is smaller.
    Ok(json!({"truncated":scanned > entries.len(), "entries":entries}))
}

// O_PATH never invokes a device's open method. Upgrade only the checked inode
// via the kernel's fd link, never by opening the user-controlled name for I/O.
fn open_regular(target: &File) -> io::Result<(File, Metadata)> {
    let before = target.metadata()?;
    if !regular(&before) {
        return Err(rejected());
    }
    let proc = pin(Path::new("/proc"))?;
    // Linux PROC_SUPER_MAGIC
    if fstatfs(&proc)?.f_type != 0x9fa0 {
        return Err(rejected());
    }
    let path = format!("{}/fd", std::process::id());
    let fds = beneath(&proc, &path, OFlags::PATH | OFlags::DIRECTORY)?;
    let file = File::from(openat(
        fds,
        target.as_raw_fd().to_string(),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY,
        Mode::empty(),
    )?);
    if !unchanged(&before, &file.metadata()?) {
        return Err(rejected());
    }
    Ok((file, before))
}

fn unchanged(before: &Metadata, after: &Metadata) -> bool {
    regular(after)
        && same_inode(before, after)
        && before.len() == after.len()
        && before.mtime() == after.mtime()
        && before.mtime_nsec() == after.mtime_nsec()
        && before.ctime() == after.ctime()
        && before.ctime_nsec() == after.ctime_nsec()
}

fn read_at(root: &File, path: &str) -> io::Result<Value> {
    depth(path)?;
    let target = beneath(root, path, OFlags::PATH)?;
    let (file, before) = open_regular(&target)?;
    let size = before.len();
    let len = size.min(PREFIX) as usize;
    let mut data = vec![0; len];
    let mut check = vec![0; len];
    // Check the bytes too, since two writes can share a timestamp.
    if file.read_at(&mut data, 0)? != len
        || file.read_at(&mut check, 0)? != len
        || data != check
        || !unchanged(&before, &file.metadata()?)
        || !unchanged(&before, &beneath(root, path, OFlags::PATH)?.metadata()?)
    {
        return Err(rejected());
    }
    Ok(json!({"data":B64.encode(data), "size":size, "truncated":size > PREFIX}))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::{
        fs::{self, DirBuilder},
        io::Write,
        os::unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, symlink},
        },
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };

    struct Temp(PathBuf);

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn fixture() -> (Temp, File) {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("cells-browse-{}-{id}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        let temp = Temp(path);
        let root = pin(&temp.0).unwrap();
        (temp, root)
    }

    #[test]
    fn exact_shapes_raw_order_nested_binary_and_empty_files() {
        let (tmp, root) = fixture();
        assert_eq!(
            list_at(&root, "").unwrap(),
            json!({"entries":[], "truncated":false})
        );
        fs::create_dir(tmp.0.join("a-b")).unwrap();
        fs::write(tmp.0.join("a-b/0.bin"), [0xfb, 0xff]).unwrap();
        fs::write(tmp.0.join("_empty"), []).unwrap();
        fs::write(tmp.0.join("Z"), b"abc").unwrap();
        assert_eq!(
            list_at(&root, "").unwrap(),
            json!({"entries":[
                {"name":"Z", "kind":"file", "size":3},
                {"name":"_empty", "kind":"file", "size":0},
                {"name":"a-b", "kind":"directory", "size":null}
            ], "truncated":false})
        );
        assert_eq!(
            list_at(&root, "a-b").unwrap(),
            json!({"entries":[{"name":"0.bin","kind":"file","size":2}], "truncated":false})
        );
        assert_eq!(
            read_at(&root, "a-b/0.bin").unwrap(),
            json!({"data":"+/8=", "size":2, "truncated":false})
        );
        assert_eq!(
            read_at(&root, "_empty").unwrap(),
            json!({"data":"", "size":0, "truncated":false})
        );
        assert!(read_at(&root, "").is_err());
        assert!(read_at(&root, "a-b").is_err());
        assert!(list_at(&root, "Z").is_err());
    }

    #[test]
    fn rejects_aliases_and_malformed_components_before_lookup() {
        let (tmp, root) = fixture();
        fs::create_dir(tmp.0.join("a")).unwrap();
        fs::write(tmp.0.join("a/x"), []).unwrap();
        for path in [
            ".", "..", "/a", "a/", "a//x", "./a", "a/./x", "a/../a/x", "a/..", ".dot", "a/.x",
            "-x", "a\\x", "x y", "a\0b", "x\n", "é", "*", "?", "[x]", "~", "%2e",
        ] {
            assert!(depth(path).is_err());
            assert!(list_at(&root, path).is_err());
            assert!(read_at(&root, path).is_err());
        }
        assert!(depth(&"a".repeat(97)).is_err());
        assert!(depth("a/b/c/d/e/f/g/h/i").is_err());
        assert_eq!(depth("a/b/c/d/e/f/g/h").unwrap(), 8);
    }

    #[test]
    fn paths_and_children_must_fit_the_whole_budget() {
        let (tmp, root) = fixture();
        let parent = ["a".repeat(96), "b".repeat(96), "c".repeat(96)].join("/");
        fs::create_dir_all(tmp.0.join(&parent)).unwrap();
        let name = "d".repeat(93);
        let path = format!("{parent}/{name}");
        fs::write(tmp.0.join(&path), []).unwrap();
        fs::write(tmp.0.join(format!("{path}x")), []).unwrap();
        assert_eq!(path.len(), 384);
        assert!(read_at(&root, &path).is_ok());
        assert!(read_at(&root, &format!("{path}x")).is_err());
        assert_eq!(
            list_at(&root, &parent).unwrap(),
            json!({"entries":[{"name":name, "kind":"file", "size":0}], "truncated":true})
        );
        fs::create_dir_all(tmp.0.join("a/b/c/d/e/f/g/h/i")).unwrap();
        assert_eq!(
            list_at(&root, "a/b/c/d/e/f/g/h").unwrap(),
            json!({"entries":[], "truncated":true})
        );
    }

    #[test]
    fn links_fifo_hidden_and_non_ascii_names_are_omitted() {
        let (tmp, root) = fixture();
        fs::create_dir(tmp.0.join("dir")).unwrap();
        fs::write(tmp.0.join("dir/x"), b"x").unwrap();
        symlink("dir", tmp.0.join("alias")).unwrap();
        symlink("dir/x", tmp.0.join("link")).unwrap();
        fs::write(tmp.0.join("original"), []).unwrap();
        fs::hard_link(tmp.0.join("original"), tmp.0.join("other")).unwrap();
        nix::unistd::mkfifo(&tmp.0.join("pipe"), nix::sys::stat::Mode::S_IRUSR).unwrap();
        fs::write(tmp.0.join(".hidden"), []).unwrap();
        fs::write(tmp.0.join(OsStr::from_bytes(b"bad\xff")), []).unwrap();
        for name in ["link", "alias/x", "original", "other", "pipe", ".hidden"] {
            assert!(read_at(&root, name).is_err());
        }
        assert!(list_at(&root, "alias").is_err());
        assert!(list_at(&root, "pipe").is_err());
        assert_eq!(
            list_at(&root, "").unwrap(),
            json!({"entries":[{"name":"dir", "kind":"directory", "size":null}], "truncated":true})
        );
    }

    #[test]
    fn replacement_cannot_redirect_an_open_and_changes_are_detected() {
        let (tmp, root) = fixture();
        let path = tmp.0.join("item");
        fs::write(&path, b"a").unwrap();
        let target = beneath(&root, "item", OFlags::PATH).unwrap();
        fs::rename(&path, tmp.0.join("moved")).unwrap();
        fs::write(tmp.0.join("different"), b"b").unwrap();
        symlink("different", &path).unwrap();
        let (file, before) = open_regular(&target).unwrap();
        let mut byte = [0];
        assert_eq!(file.read_at(&mut byte, 0).unwrap(), 1);
        assert_eq!(&byte, b"a");
        assert!(read_at(&root, "item").is_err());
        let other = fs::metadata(tmp.0.join("different")).unwrap();
        assert!(!unchanged(&before, &other));
        fs::write(tmp.0.join("moved"), b"changed").unwrap();
        assert!(!unchanged(&before, &file.metadata().unwrap()));
    }

    #[test]
    fn exact_and_over_limit_listings_are_sorted_and_bounded() {
        let (tmp, root) = fixture();
        for i in 1..=257 {
            fs::write(tmp.0.join(format!("x{i:03}")), []).unwrap();
            if matches!(i, 128 | 129 | 257) {
                let reply = list_at(&root, "").unwrap();
                let items = reply["entries"].as_array().unwrap();
                assert_eq!(items.len(), 128);
                assert_eq!(reply["truncated"], i > 128);
                let names: Vec<_> = items.iter().map(|v| v["name"].as_str().unwrap()).collect();
                assert!(names.windows(2).all(|w| w[0] < w[1]));
            }
        }
        // Even when every child must be omitted, they consume the scan budget.
        for (level, expected) in [(0, 256), (8, 0)] {
            let dir = beneath(&root, ".", OFlags::RDONLY | OFlags::DIRECTORY).unwrap();
            let (scanned, names) = scan(&dir, level, 0).unwrap();
            assert_eq!((scanned, names.len()), (256, expected));
        }
    }

    #[test]
    fn bounded_prefix_and_sparse_size_limit() {
        let (tmp, root) = fixture();
        let bytes = vec![0x95; 32768];
        let mut file = File::create(tmp.0.join("large")).unwrap();
        file.write_all(&bytes).unwrap();
        for size in [32768, 32769, 8_u64 << 30] {
            file.set_len(size).unwrap();
            assert_eq!(
                read_at(&root, "large").unwrap(),
                json!({"data":B64.encode(&bytes), "size":size, "truncated":size > 32768})
            );
        }
        file.set_len((8_u64 << 30) + 1).unwrap();
        assert!(read_at(&root, "large").is_err());
        assert_eq!(
            list_at(&root, "").unwrap(),
            json!({"entries":[], "truncated":true})
        );
    }
}
