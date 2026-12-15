use super::*;

const DISK: &str = "v-44444444444444444444444444444444";
const CID: &str = "c-33333333333333333333333333333333";
const NAME: &str = "sandbox-aa11aa11aa11";
const REQUEST: &str = "77777777777777777777777777777777";

fn policy() -> Policy {
    Policy {
        version: 1,
        runner: "build".into(),
        owner: "alice".into(),
        host: "worker".into(),
        volume_id: DISK.into(),
    }
}

fn pilot() -> Pilot {
    let spec = Launch::parse(NAME, &["--class", "nano", "--image", "ubuntu"]).unwrap();
    Pilot {
        base: "/work".into(),
        id: CID.into(),
        record: Some(Record {
            id: CID.into(),
            spec,
            internet_grant: None,
            expires_at: 230,
            generation: 3,
        }),
    }
}

#[test]
fn worker_accepts_only_the_exact_configured_authority_and_revision() {
    let reference = format!("{CID}@3");
    let args = [
        VERSION, "attach", "build", "alice", "worker", DISK, "1", &reference, NAME, "230", REQUEST,
    ];
    let p = policy();
    let mut read = args[..6].to_vec();
    read[1] = "status";
    assert!(request(&p, &read).unwrap().is_none());
    read.push("1");
    assert!(request(&p, &read).is_err());
    let (action, c, name, k) = request(&p, &args).unwrap().unwrap();
    assert_eq!(action, Action::Attach);
    assert_eq!(k, REQUEST);
    assert_eq!(name, NAME);
    assert!(eligible(pilot().record(), &c, NAME, 229));
    assert!(!eligible(pilot().record(), &c, NAME, 230));
    let mut changed = pilot();
    let r = changed.record.as_mut().unwrap();
    r.generation += 1;
    assert!(!eligible(r, &c, NAME, 229));
    r.generation -= 1;
    r.expires_at += 1;
    assert!(!eligible(r, &c, NAME, 229));
    r.expires_at -= 1;
    r.spec.network = "private".into();
    assert!(!eligible(r, &c, NAME, 229));
    r.spec.network = "none".into();
    r.spec.image = "busybox".into();
    assert!(!eligible(r, &c, NAME, 229));
    for (idx, bad) in [
        (0, "volume-v2"),
        (1, "format"),
        (2, "bob"),
        (3, "build"),
        (4, "worker2"),
        (5, CID),
        (6, "01"),
        (6, "0"),
        (7, CID),
        (8, "../dst"),
        (9, "0001"),
        (10, "bad"),
    ] {
        let mut invalid = args;
        invalid[idx] = bad;
        assert!(request(&p, &invalid).is_err(), "{idx}");
    }
    for size in 0..args.len() {
        assert!(request(&p, &args[..size]).is_err())
    }
}

#[test]
fn third_drive_changes_only_the_derived_config_for_offline_ubuntu() {
    let mut cell = pilot();
    let ordinary = cell.config();
    let mut target = boot_config(&cell).unwrap();
    assert_eq!(target["drives"].as_array().unwrap().len(), 3);
    assert_eq!(
        target["drives"].as_array_mut().unwrap().pop().unwrap(),
        json!({"drive_id":"volume","path_on_host":"/work/volume/disk.ext4","is_root_device":false,"is_read_only":false})
    );
    assert_eq!(
        target["boot-source"]["boot_args"],
        format!("{BOOT} cells.volume=1")
    );
    target["boot-source"]["boot_args"] = json!(BOOT);
    assert_eq!(target, ordinary);
    cell.record.as_mut().unwrap().spec.network = "project".into();
    assert!(boot_config(&cell).is_err());
    let record = cell.record.as_mut().unwrap();
    record.spec.network = "none".into();
    record.spec.image = "busybox".into();
    assert!(boot_config(&cell).is_err());
}

#[test]
fn only_an_interrupted_clean_preflight_can_have_one_unpublished_boot() {
    let cell = pilot();
    let r = cell.record();
    let mut bound = Binding {
        name: NAME.into(),
        generation: 3,
        expires_at: r.expires_at,
    };
    assert!(bound.stopped(r));
    bound.generation = 2;
    assert!(bound.stopped(r));
    bound.generation = 1;
    assert!(!bound.stopped(r));
    bound.generation = 4;
    assert!(!bound.stopped(r));
    bound.generation = 2;
    bound.expires_at += 1;
    assert!(!bound.stopped(r));
}

#[test]
fn private_store_refuses_replaced_and_partially_published_files() -> Result<()> {
    use nix::fcntl::{FallocateFlags, fallocate};
    use std::os::unix::fs::{PermissionsExt, symlink};
    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let base = std::env::temp_dir().join(format!("volume-test-{}", nonce()?));
    fs::DirBuilder::new().mode(0o700).create(&base)?;
    let _tmp = Temp(base.clone());
    let dir = base.join("volume");
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let disk = dir.join("disk.ext4");
    let f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&disk)?;
    f.set_len(MIB << 20)?;
    assert!(Slot::provision(&base, policy()).is_err());
    fallocate(&f, FallocateFlags::empty(), 0, (MIB << 20) as i64)?;
    if rustix::process::geteuid().is_root() {
        assert!(Slot::provision(&base, policy()).is_err());
        return Ok(());
    }
    let mut first = Slot::provision(&base, policy())?;
    assert!(Slot::provision(&base, policy()).is_err());
    let mut stale = Slot::load(&base)?;
    for s in [&mut first, &mut stale] {
        s.volume.revision += 1;
        s.volume.last_request_id = Some(REQUEST.into());
        s.volume.attached_to = Some(CID.into());
        s.binding = Some(Binding {
            name: NAME.into(),
            expires_at: 230,
            generation: 3,
        });
    }
    first.save(&base)?;
    assert!(stale.save(&base).is_err());
    assert_eq!(Slot::load(&base)?.volume, first.volume);
    store::write_config(&base, b"{}")?;
    store::clear_config(&base)?;
    assert!(!dir.join("boot.json").try_exists()?);
    store::clear_config(&base)?;
    assert!(Slot::load(&base).is_ok());
    let pending = dir.join(".pending");
    File::create_new(&pending)?;
    assert!(Slot::load(&base).is_err());
    fs::remove_file(pending)?;
    let other = base.join("other");
    fs::hard_link(&disk, &other)?;
    assert!(Slot::load(&base).is_err());
    fs::remove_file(&other)?;
    fs::set_permissions(&disk, fs::Permissions::from_mode(0o644))?;
    assert!(Slot::load(&base).is_err());
    fs::set_permissions(&disk, fs::Permissions::from_mode(0o600))?;
    assert!(Slot::load(&base).is_ok());
    fs::rename(&disk, &other)?;
    symlink(&other, &disk)?;
    assert!(Slot::load(&base).is_err());
    fs::remove_file(&disk)?;
    let replacement = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&disk)?;
    fallocate(&replacement, FallocateFlags::empty(), 0, (MIB << 20) as i64)?;
    assert!(Slot::load(&base).is_err());
    Ok(())
}
