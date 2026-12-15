use super::*;

const CID: &str = "c-33333333333333333333333333333333";
const NAME: &str = "sandbox-aa11aa11aa11";

fn record() -> Record {
    Record {
        id: CID.into(),
        spec: Launch::parse(NAME, PROFILE).unwrap(),
        internet_grant: None,
        expires_at: 900,
        generation: 3,
    }
}

#[test]
fn source_is_one_specific_offline_boot() {
    let c = Save {
        snapshot_id: "s-22222222222222222222222222222222".into(),
        revision: 1,
        cell_id: CID.into(),
        generation: 3,
        expires_at: 900,
    };
    let mut r = record();
    assert!(eligible(&r, &c, NAME, 899));
    assert!(!eligible(&r, &c, NAME, 900));
    assert!(!eligible(&r, &c, "another", 899));
    r.generation -= 1;
    assert!(!eligible(&r, &c, NAME, 899));
    r.generation += 1;
    r.expires_at += 1;
    assert!(!eligible(&r, &c, NAME, 899));
    r.expires_at -= 1;
    r.spec.image = "busybox".into();
    assert!(!eligible(&r, &c, NAME, 899));
    r.spec = record().spec;
    r.spec.network = "private".into();
    assert!(!eligible(&r, &c, NAME, 899));
    r.spec = record().spec;
    r.spec.resources.scratch_gib = 2;
    assert!(!eligible(&r, &c, NAME, 899));
}

#[test]
fn clean_stop_evidence_cannot_survive_a_new_boot() -> Result<()> {
    let base = std::env::temp_dir().join(format!("cells-snapshot-{}", nonce()?));
    fs::DirBuilder::new().mode(0o700).create(&base)?;
    let mut cell = Pilot {
        base: base.clone(),
        id: CID.into(),
        record: Some(record()),
    };
    fs::create_dir(cell.dir())?;
    fs::create_dir(base.join(DIR))?;
    let disk = cell.dir().join("scratch.ext4");
    File::create_new(&disk)?;
    let receipt = cell.dir().join(STOP);
    assert!(store::private(&receipt).is_err());
    halted(&cell)?;
    let original = store::private(&receipt)?;
    assert_eq!(original, stamp(&cell)?);
    fs::rename(&disk, base.join("old"))?;
    File::create_new(&disk)?;
    assert_ne!(original, stamp(&cell)?);
    fs::rename(base.join("old"), &disk)?;
    cell.record.as_mut().unwrap().generation += 1;
    assert_ne!(original, stamp(&cell)?);
    invalidate(&cell)?;
    invalidate(&cell)?;
    assert!(!receipt.try_exists()?);
    fs::remove_dir_all(base)
}

#[test]
fn expired_after_publication_cannot_be_started_as_an_ordinary_cell() -> Result<()> {
    let image = Image {
        cell_id: "c-44444444444444444444444444444444".into(),
        generation: 3,
        sha256: "a".repeat(64),
        size_mib: MIB,
        created_at: 100,
        expires_at: 100 + RETENTION,
    };
    let check = |t| usable(&image, &image.sha256, t);
    assert!(check(99).is_err());
    check(100)?;
    assert!(usable(&image, &"b".repeat(64), 100).is_err());
    let base = std::env::temp_dir().join(format!("cells-pending-{}", nonce()?));
    fs::DirBuilder::new().mode(0o700).create(&base)?;
    let dir = base.join(format!("new-{CID}"));
    fs::create_dir(&dir)?;
    let mut r = record();
    r.generation = 0;
    r.expires_at = now()? + 300;
    fs::write(dir.join("id"), CID)?;
    persist(&dir, &r)?;
    stage_clone(&dir, || check(image.expires_at - 1))?;
    fs::rename(&dir, base.join(CID))?;
    let mut clone = load(&base, CID)?;
    let result = first_boot(&mut clone, || check(image.expires_at));
    assert_eq!(result.unwrap_err().to_string(), refused().to_string());
    // Simulate an interruption before rollback. On reopen this candidate can
    // only be reconciled, even though its independent lease is still current.
    let mut reopened = load(&base, CID)?;
    assert!(reopened.deleting());
    assert_eq!(reopened.record().generation, 0);
    assert!(reopened.record().expires_at > now()?);
    assert_eq!(reopened.boot().unwrap_err().to_string(), "not stopped");
    cleanup(&reopened.dir())?;
    fs::remove_dir(base)
}

#[test]
fn clone_is_nano_and_has_an_independent_lease() {
    let spec = record().spec;
    assert_eq!(spec.lease_seconds, 300);
    assert_eq!(spec.network, "none");
    assert_eq!(spec.image, "ubuntu:24.04");
    assert_eq!(spec.resources.scratch_gib, 1);
    for invalid in ["", " 1", "+1", "01", "1.0", "-1"] {
        assert!(number(invalid).is_err());
    }
}
