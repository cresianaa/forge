//! What `macro_scan` found in a shared library, remembered by the digest of
//! its bytes.
//!
//! A GNU-linked Windows proc-macro is judged by a walk through its code
//! (`pe_reach.rs`), about 100 ms for each one, and every fresh `target/` asked
//! again about the same bytes. The answers depend on nothing else, so
//! `$FORGE_HOME/cache/macro-scan/` keeps them, one small file for each library.
//! Only what the library is itself: what its dependencies make of it is
//! worked out for each unit.
//!
//! The directory is private to its user, as the other answers in
//! `$FORGE_HOME/cache` that decide what is reused. A store can be shared with
//! other users, so the records are not in it. Anything but the record that this
//! build of Forge would write means that the library is scanned.

use crate::{hash, macro_scan, store};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Raise it when the same bytes are judged in another way by anything that
/// [`judge`] does not cover, such as another version of the disassembler.
const JUDGEMENT: &str = "1";

/// Records above this number make room: the older half goes.
const MAX_RECORDS: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Traits {
    pub proc_macro: bool,
    /// Names `CARGO_MANIFEST_`: it may read files of the package that uses it.
    pub reads_manifest: bool,
    /// Reaches the network or changes files. Only for a proc-macro.
    pub impure: bool,
}

impl Traits {
    pub(crate) fn of(library: &[u8]) -> Traits {
        let proc_macro = macro_scan::is_proc_macro_dylib_bytes(library);
        Traits {
            proc_macro,
            reads_manifest: crate::wrapper::contains(library, b"CARGO_MANIFEST_"),
            impure: proc_macro && macro_scan::dylib_is_impure(library),
        }
    }
}

/// Who judged: a digest of the code that does, so that a change to it leaves
/// every older record behind.
pub(crate) fn judge_id() -> &'static str {
    static ID: OnceLock<String> = OnceLock::new();
    ID.get_or_init(|| {
        let mut h = hash::Hasher::derive_key("forge macro scan judgement v1");
        h.field(JUDGEMENT);
        for code in [include_bytes!("macro_scan.rs").as_slice(), include_bytes!("pe_reach.rs"), include_bytes!("macro_traits.rs")] {
            h.field(code);
        }
        h.hex()[..16].to_owned()
    })
}

fn record(dir: &Path, sha: &str) -> Option<PathBuf> {
    store::valid_blob_id(sha).then(|| dir.join(format!("{sha}-{}", judge_id())))
}

fn text(sha: &str, traits: Traits) -> String {
    format!("{sha}\t{}\t{}\t{}\n", traits.proc_macro as u8, traits.reads_manifest as u8, traits.impure as u8)
}

/// The traits recorded for the library whose bytes hash to `sha`.
pub(crate) fn known(sha: &str) -> Option<Traits> {
    known_in(&records_dir()?, sha)
}

fn known_in(dir: &Path, sha: &str) -> Option<Traits> {
    let mut found = String::new();
    store::open_regular(&record(dir, sha)?).ok()?.take(128).read_to_string(&mut found).ok()?;
    let all = (0..8).map(|k| Traits { proc_macro: k & 1 != 0, reads_manifest: k & 2 != 0, impure: k & 4 != 0 });
    all.into_iter().find(|traits| (traits.proc_macro || !traits.impure) && text(sha, *traits) == found)
}

/// Records the traits of `library`, if its bytes do hash to `sha`.
pub(crate) fn remember(sha: &str, library: &[u8], traits: Traits) {
    if let Some(dir) = records_dir()
        && hash::matches(library, sha)
    {
        // Scanned again next time if this fails.
        let _ = remember_in(&dir, sha, traits, MAX_RECORDS);
    }
}

fn remember_in(dir: &Path, sha: &str, traits: Traits, max: usize) -> io::Result<()> {
    let Some(file) = record(dir, sha) else { return Ok(()) };
    crate::front::write_cache_atomic(&file, &text(sha, traits))?;
    let mut records: Vec<_> = fs::read_dir(dir)?.flatten().collect();
    if records.len() > max {
        records.sort_by_cached_key(|r| std::cmp::Reverse(r.metadata().and_then(|md| md.modified()).ok()));
        for old in &records[max / 2..] {
            let _ = fs::remove_file(old.path());
        }
    }
    Ok(())
}

/// `None` where nothing is recorded: elsewhere than on Windows a scan reads
/// little more than the import table.
#[cfg(not(test))]
fn records_dir() -> Option<PathBuf> {
    cfg!(windows).then(|| store::forge_home().join("cache").join("macro-scan"))
}

/// Tests choose a directory: the user's own is none of their business.
#[cfg(test)]
fn records_dir() -> Option<PathBuf> {
    tests::DIR.with_borrow(Clone::clone)
}

#[cfg(test)]
pub(crate) mod tests;
