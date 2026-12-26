use super::*;
use std::cell::RefCell;

thread_local! {
    pub(super) static DIR: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

/// Runs `test` with the records of this thread in `dir`.
pub(crate) fn with_records<T>(dir: &Path, test: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            DIR.set(None);
        }
    }
    let _reset = Reset;
    DIR.set(Some(dir.to_path_buf()));
    test()
}

/// Records `traits` for `sha` whatever the library is.
pub(crate) fn plant(sha: &str, traits: Traits) {
    remember_in(&records_dir().unwrap(), sha, traits, MAX_RECORDS).unwrap();
}

const MACRO: &[u8] = b"code __rustc_proc_macro_decls_1111__ reads CARGO_MANIFEST_DIR";
const PLAIN: Traits = Traits { proc_macro: false, reads_manifest: false, impure: false };

#[test]
fn a_library_is_known_by_its_digest_once_it_was_scanned() {
    let dir = store::test_dir("macro-traits");
    with_records(&dir.join("cache/macro-scan"), || {
        let sha = hash::hex_of(MACRO);
        assert_eq!(known(&sha), None);
        let traits = Traits::of(MACRO);
        assert_eq!(traits, Traits { proc_macro: true, reads_manifest: true, impure: false });

        // Bytes that are not those of the digest say nothing about it.
        remember(&sha, b"other bytes", PLAIN);
        assert_eq!(known(&sha), None);
        remember(&sha, MACRO, traits);
        assert_eq!(known(&sha), Some(traits));
        assert_eq!(known(&hash::hex_of(b"other bytes")), None);

        for bits in 0..8 {
            let traits = Traits { proc_macro: bits & 1 != 0, reads_manifest: bits & 2 != 0, impure: bits & 4 != 0 };
            plant(&sha, traits);
            // Only a proc-macro is ever judged impure.
            assert_eq!(known(&sha), Some(traits).filter(|t| t.proc_macro || !t.impure));
        }
    });
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn any_other_record_means_scan_again() {
    let dir = store::test_dir("macro-traits-bad");
    let sha = hash::hex_of(MACRO);
    let file = record(&dir, &sha).unwrap();
    fs::write(&file, text(&sha, PLAIN)).unwrap();
    assert_eq!(known_in(&dir, &sha), Some(PLAIN));
    let good = text(&sha, PLAIN);
    let other = text(&hash::hex_of(b"other"), PLAIN);
    for bad in ["", &good[..good.len() - 1], &format!("{good}\n"), &format!("{good}{good}"), &good.replace("\t0\n", "\t2\n"), &other, &"0".repeat(4096)] {
        fs::write(&file, bad).unwrap();
        assert_eq!(known_in(&dir, &sha), None, "{bad:?}");
    }
    fs::write(&file, [0xff; 8]).unwrap();
    assert_eq!(known_in(&dir, &sha), None);
    fs::remove_file(&file).unwrap();
    fs::create_dir(&file).unwrap();
    assert_eq!(known_in(&dir, &sha), None);

    // What a Forge that judged differently recorded, and no digest at all.
    fs::write(dir.join(format!("{sha}-{}", "0".repeat(16))), &good).unwrap();
    assert_eq!(known_in(&dir, &sha), None);
    assert!(record(&dir, "../../elsewhere").is_none() && remember_in(&dir, "", PLAIN, 8).is_ok());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn records_do_not_pile_up() {
    let dir = store::test_dir("macro-traits-many");
    let shas: Vec<String> = (0..9u8).map(|k| hash::hex_of(&[k])).collect();
    for (k, sha) in shas.iter().enumerate() {
        remember_in(&dir, sha, PLAIN, 8).unwrap();
        // The newest records are those with the latest times.
        let age = std::time::Duration::from_secs(1000 - k as u64);
        let file = fs::File::options().write(true).open(record(&dir, sha).unwrap());
        if let Ok(file) = file {
            file.set_modified(std::time::SystemTime::now() - age).unwrap();
        }
    }
    let kept: Vec<bool> = shas.iter().map(|sha| known_in(&dir, sha).is_some()).collect();
    assert_eq!(kept, [false, false, false, false, false, true, true, true, true]);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 4);
    let _ = fs::remove_dir_all(&dir);
}
