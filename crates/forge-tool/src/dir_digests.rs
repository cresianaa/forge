//! The digests of large library directories, from one build to the next.
//!
//! A unit that links has the contents of its `-L native=` directories in its
//! key. The processes of one build tell each other the digests (`memo_dir`), but
//! the next build knew nothing of them: with `winapi` among the dependencies,
//! every build of a program for a GNU Windows target read 50 MB of import
//! libraries again, in 1400 files, before rustc could start.
//!
//! `$FORGE_HOME/cache/library-dirs/` keeps them, one small file for each
//! directory. A digest is filed under a name made of the paths, sizes, times and
//! identities of all the files it was made from, as in `memo_dir`: any change
//! asks for another name. Like the records of `macro_traits.rs` they are private
//! to their user, and not in the store, which can be shared. Anything but a
//! record that this version of Forge would write means that the files are read.

use crate::{front, store};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Raise it when the same files get another digest, or none any more.
const RULES: &str = concat!(env!("CARGO_PKG_VERSION"), "-1");

/// Records above this number make room: the older half goes.
const MAX_RECORDS: usize = 256;

/// Is a directory of this many files and bytes worth a record? A small one is
/// read as fast as its record is.
pub(crate) fn worth_it(files: usize, bytes: u64) -> bool {
    files >= 64 || bytes >= 4 << 20
}

fn is_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

fn text(name: &str, digest: &str) -> String {
    format!("{RULES}\t{name}\t{digest}\n")
}

/// The digest recorded under `name`.
pub(crate) fn known(name: &str) -> Option<String> {
    known_in(&records_dir()?, name)
}

fn known_in(dir: &Path, name: &str) -> Option<String> {
    let mut found = String::new();
    store::open_regular(&dir.join(name)).ok()?.take(512).read_to_string(&mut found).ok()?;
    let digest = found.strip_suffix('\n')?.rsplit('\t').next().filter(|digest| is_digest(digest))?;
    (text(name, digest) == found).then(|| digest.to_owned())
}

/// Records `digest` under `name`. The files are read again if this fails.
pub(crate) fn remember(name: &str, digest: &str) {
    if let Some(dir) = records_dir()
        && is_digest(digest)
    {
        let _ = remember_in(&dir, name, digest, MAX_RECORDS);
    }
}

fn remember_in(dir: &Path, name: &str, digest: &str, max: usize) -> io::Result<()> {
    front::write_cache_atomic(&dir.join(name), &text(name, digest))?;
    let mut records: Vec<_> = fs::read_dir(dir)?.flatten().collect();
    if records.len() > max {
        records.sort_by_cached_key(|r| std::cmp::Reverse(r.metadata().and_then(|md| md.modified()).ok()));
        for old in &records[max / 2..] {
            let _ = fs::remove_file(old.path());
        }
    }
    Ok(())
}

#[cfg(not(test))]
fn records_dir() -> Option<PathBuf> {
    Some(store::forge_home().join("cache").join("library-dirs"))
}

/// Tests choose a directory: the user's own is none of their business.
#[cfg(test)]
fn records_dir() -> Option<PathBuf> {
    tests::DIR.with_borrow(Clone::clone)
}

#[cfg(test)]
pub(crate) mod tests;
