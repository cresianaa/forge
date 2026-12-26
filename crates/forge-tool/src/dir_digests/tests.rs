use super::*;
use std::cell::RefCell;

thread_local! {
    pub(super) static DIR: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

fn with_dir<T>(dir: Option<PathBuf>, test: impl FnOnce() -> T) -> T {
    struct Reset(Option<PathBuf>);
    impl Drop for Reset {
        fn drop(&mut self) {
            DIR.set(self.0.take());
        }
    }
    let _reset = Reset(DIR.replace(dir));
    test()
}

/// Runs `test` with the records of this thread in `dir`.
pub(crate) fn with_records<T>(dir: &Path, test: impl FnOnce() -> T) -> T {
    with_dir(Some(dir.to_path_buf()), test)
}

/// Runs `test` as if there was no place for records.
pub(crate) fn without_records<T>(test: impl FnOnce() -> T) -> T {
    with_dir(None, test)
}

#[test]
fn only_the_record_that_was_written_is_an_answer() {
    let dir = store::test_dir("dir-digests");
    let records = dir.join("cache/library-dirs");
    with_records(&records, || {
        let (digest, other) = ("1".repeat(64), "2".repeat(64));
        assert_eq!(known("extlib-a"), None);
        remember("extlib-a", "not a digest");
        assert_eq!(known("extlib-a"), None);
        remember("extlib-a", &digest);
        assert_eq!(known("extlib-a"), Some(digest.clone()));

        // Not one under another name, of other rules, or torn.
        let good = fs::read_to_string(records.join("extlib-a")).unwrap();
        fs::write(records.join("extlib-b"), &good).unwrap();
        assert_eq!(known("extlib-b"), None);
        for bad in [String::new(), good[..good.len() - 2].to_owned(), format!("{good}\n"), good.replace(RULES, "0"), digest.clone()] {
            fs::write(records.join("extlib-a"), bad).unwrap();
            assert_eq!(known("extlib-a"), None);
        }
        remember("extlib-a", &other);
        assert_eq!(known("extlib-a"), Some(other));
    });
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_older_records_make_room() {
    let dir = store::test_dir("dir-digests-room");
    let digest = "1".repeat(64);
    for k in 0..5 {
        remember_in(&dir, &format!("tree-{k}"), &digest, 4).unwrap();
        let written = std::time::SystemTime::now() - std::time::Duration::from_secs(100 - k);
        // (The record of a k that made room for others is gone.)
        if let Ok(file) = fs::File::options().write(true).open(dir.join(format!("tree-{k}"))) {
            file.set_modified(written).unwrap();
        }
    }
    // The fifth was the newest when it was written.
    let left: Vec<_> = (0..5).filter(|k| known_in(&dir, &format!("tree-{k}")).is_some()).collect();
    assert_eq!(left, [3, 4]);
    let _ = fs::remove_dir_all(&dir);
}
