//! Files and paths as the C/C++ object cache compares them, on Unix and on
//! Windows.
//!
//! `fs::Metadata` has no inode on Windows, so [`stat`] asks for the file's
//! [`FileIdentity`] with the same handle. One path also has many spellings
//! there: gcc puts the working directory in the debug information as
//! `C:/work/a` even when every argument says `C:\work\a`. [`Text`] finds a
//! path in any of them, so an object that names a local directory is never
//! taken for one that does not.

use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;

use crate::hash::Hasher;
use crate::store::FileIdentity;

/// Where a compiler reads nothing.
pub(crate) const NULL_DEVICE: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };
/// Between the directories of `CPATH`.
pub(crate) const PATH_LIST_SEPARATOR: char = if cfg!(windows) { ';' } else { ':' };
/// Separators at the end of a directory's name.
pub(crate) const SEPARATORS: &[char] = if cfg!(windows) { &['/', '\\'] } else { &['/'] };

/// A file's metadata, and which file it is.
pub(crate) struct Stat {
    pub md: fs::Metadata,
    /// `None` on a filesystem that has no lasting file ids (FAT).
    pub id: Option<FileIdentity>,
}

impl Stat {
    /// The device and the inode.
    pub(crate) fn inode(&self) -> Option<(u64, u128)> {
        self.id.map(|id| (id.dev, id.ino))
    }
}

/// `path` with links followed.
pub(crate) fn stat(path: &Path) -> io::Result<Stat> {
    #[cfg(unix)]
    return fs::metadata(path).map(|md| Stat { id: FileIdentity::from_metadata(&md), md });
    #[cfg(windows)]
    open(path, 0)
}

/// `path` itself, a link or not.
pub(crate) fn lstat(path: &Path) -> io::Result<Stat> {
    #[cfg(unix)]
    return fs::symlink_metadata(path).map(|md| Stat { id: FileIdentity::from_metadata(&md), md });
    #[cfg(windows)]
    {
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        open(path, FILE_FLAG_OPEN_REPARSE_POINT)
    }
}

/// One handle for both answers: a warm build asks for thousands of headers.
#[cfg(windows)]
fn open(path: &Path, flags: u32) -> io::Result<Stat> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    /// A drive without a disk. MSYS2's gcc looks for headers in the
    /// directory it was built in, which can be on one.
    const ERROR_NOT_READY: i32 = 21;
    let file = fs::File::options()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | flags)
        .open(path)
        .map_err(|e| if e.raw_os_error() == Some(ERROR_NOT_READY) { io::ErrorKind::NotFound.into() } else { e })?;
    Ok(Stat { md: file.metadata()?, id: FileIdentity::from_file(&file) })
}

/// Everything about a file that changes when it is replaced or written.
pub(crate) fn hash_identity(hash: &mut Hasher, id: &FileIdentity) {
    hash.field(id.dev.to_le_bytes());
    #[cfg(unix)]
    hash.field((id.ino as u64).to_le_bytes());
    #[cfg(not(unix))]
    hash.field(id.ino.to_le_bytes());
    hash.field(id.len.to_le_bytes());
    for value in [id.mtime, id.mtime_nsec, id.ctime, id.ctime_nsec] {
        hash.field((value as u64).to_le_bytes());
    }
}

/// Can a placeholder take the place of the directory `text` wherever a
/// compiler writes it? Line markers escape some characters, and dependency
/// files others.
pub(crate) fn replaceable(text: &str) -> bool {
    if cfg!(windows) {
        text.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'$' | b'#' | b'=' | b';'))
    } else {
        !text.contains(['"', '\\'])
    }
}

/// The drive of `cwd` on Windows. There `-I/inc`, `/src/a.c` and MSYS2's
/// built-in `/mingw64/include` name another directory on each drive, and no
/// argument says which.
pub(crate) fn drive(cwd: &Path) -> Option<&std::ffi::OsStr> {
    match cwd.components().next()? {
        std::path::Component::Prefix(prefix) => Some(prefix.as_os_str()),
        _ => None,
    }
}

/// `path` with its links resolved, as a compiler could write it.
pub(crate) fn canonical(path: &Path) -> Option<std::path::PathBuf> {
    let real = path.canonicalize().ok()?;
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        // `\\?\C:\x`. No compiler writes that, nor `\\?\UNC\...`.
        let mut parts = real.components();
        let Some(Component::Prefix(prefix)) = parts.next() else { return None };
        match prefix.kind() {
            Prefix::VerbatimDisk(disk) => Some(Path::new(&format!("{}:", disk as char)).join(parts.as_path())),
            Prefix::Disk(_) => Some(real),
            _ => None,
        }
    }
    #[cfg(not(windows))]
    Some(real)
}

/// Bytes that can hold a path.
pub(crate) struct Text<'a> {
    #[cfg(not(windows))]
    bytes: &'a [u8],
    #[cfg(windows)]
    folded: Vec<u8>,
    #[cfg(windows)]
    _bytes: std::marker::PhantomData<&'a [u8]>,
}

impl<'a> Text<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Text<'a> {
        #[cfg(not(windows))]
        return Text { bytes };
        #[cfg(windows)]
        Text { folded: fold(bytes), _bytes: std::marker::PhantomData }
    }

    /// Is `path` in it? On Windows with either separator, single or doubled
    /// as in a string literal, and in upper or lower case.
    pub(crate) fn names(&self, path: &str) -> bool {
        #[cfg(not(windows))]
        return memchr::memmem::find(self.bytes, path.as_bytes()).is_some();
        #[cfg(windows)]
        memchr::memmem::find(&self.folded, &fold(path.as_bytes())).is_some()
    }
}

#[cfg(windows)]
fn fold(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'/' | b'\\' => {
                if out.last() != Some(&b'\\') {
                    out.push(b'\\');
                }
            }
            _ => out.push(b.to_ascii_lowercase()),
        }
    }
    out
}

/// Is `path` the name of a file, and not of a device (`NUL`, `aux.o`) or of
/// a stream in a file (`a.o:x`)? Windows finds those in every directory.
pub(crate) fn names_a_file(path: &Path) -> bool {
    if !cfg!(windows) {
        return true;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else { return false };
    if name.contains([':', '<', '>', '"', '|', '?', '*']) || name.ends_with(['.', ' ']) {
        return false;
    }
    let stem = name.split('.').next().unwrap_or(name).trim_end().to_ascii_uppercase();
    let port = stem.strip_prefix("COM").or_else(|| stem.strip_prefix("LPT"));
    !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        && !port.is_some_and(|n| n.chars().count() == 1 && !n.starts_with(|c: char| c.is_ascii_alphabetic()))
}

/// Names that are not there. A warm object asks for hundreds, each with the
/// ones a precompiled header would have, and on Windows every question opens
/// a file: there each directory is read once.
#[derive(Default)]
pub(crate) struct Absent {
    #[cfg(windows)]
    dirs: std::cell::RefCell<std::collections::HashMap<std::path::PathBuf, Names>>,
}

#[cfg(windows)]
enum Names {
    /// All of them, in lower case.
    All(std::collections::HashSet<Vec<u8>>),
    /// Not a directory.
    None,
    /// To be asked for one by one.
    Unknown,
}

impl Absent {
    /// Is there nothing at `path`, not even a dangling link?
    pub(crate) fn is_absent(&self, path: &Path) -> bool {
        matches!(self.lstat(path), Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory))
    }

    /// [`lstat`], for a path that is expected not to be there.
    pub(crate) fn lstat(&self, path: &Path) -> io::Result<Stat> {
        #[cfg(windows)]
        if self.known(path) {
            return Err(io::ErrorKind::NotFound.into());
        }
        lstat(path)
    }

    #[cfg(windows)]
    fn known(&self, path: &Path) -> bool {
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else { return false };
        // `~` is in the short name that a file with a long one also has.
        let name = name.as_encoded_bytes();
        if !names_a_file(path) || !name.iter().all(|b| b.is_ascii_graphic() && *b != b'~') {
            return false;
        }
        let mut dirs = self.dirs.borrow_mut();
        if !dirs.contains_key(dir) {
            dirs.insert(dir.to_owned(), Names::of(dir));
        }
        match &dirs[dir] {
            Names::All(names) => !names.contains(&name.to_ascii_lowercase()),
            Names::None => true,
            Names::Unknown => false,
        }
    }
}

#[cfg(windows)]
impl Names {
    fn of(dir: &Path) -> Names {
        const MAX: usize = 8192;
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => return Names::None,
            Err(_) => return Names::Unknown,
        };
        let mut names = std::collections::HashSet::new();
        for entry in entries {
            // The case of other letters is the filesystem's to know.
            let Some(name) = entry.ok().map(|e| e.file_name()).filter(|name| name.as_encoded_bytes().is_ascii()) else {
                return Names::Unknown;
            };
            names.insert(name.as_encoded_bytes().to_ascii_lowercase());
            if names.len() > MAX {
                return Names::Unknown;
            }
        }
        Names::All(names)
    }
}

/// Gives `cmd` the arguments of this process. On Windows a program splits
/// its own command line, and gcc also expands `*` where there are no quotes:
/// the line is passed on as it is, not split and put together again.
pub(crate) fn pass_on(cmd: &mut Command, args: &[std::ffi::OsString]) {
    #[cfg(not(windows))]
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = args;
        cmd.raw_arg(crate::native_windows::raw_arguments());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stat_tells_files_apart() {
        let dir = crate::store::test_dir("native-stat");
        let (a, b) = (dir.join("a"), dir.join("b"));
        fs::write(&a, "x").unwrap();
        fs::write(&b, "x").unwrap();
        assert_eq!(stat(&a).unwrap().inode(), lstat(&a).unwrap().inode());
        assert_ne!(stat(&a).unwrap().inode(), stat(&b).unwrap().inode());
        assert!(stat(&dir).unwrap().md.is_dir() && stat(&dir).unwrap().id.is_some());
        assert_eq!(stat(&dir.join("absent")).err().unwrap().kind(), io::ErrorKind::NotFound);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn what_is_absent_does_not_depend_on_how_it_is_asked() {
        let dir = crate::store::test_dir("native-absent");
        for file in ["Here.h", "a much longer name.h", "file", "sub/deep.h", "other/\u{fc}.h"] {
            fs::create_dir_all(dir.join(file).parent().unwrap()).unwrap();
            fs::write(dir.join(file), "").unwrap();
        }
        let absent = Absent::default();
        for name in [
            "Here.h", "here.h", "HERE.H", "not.h", "Here.h.gch", "a much longer name.h", "AMUCHL~1.H", "file/x.h", "none/x.h", "none/deep/x.h",
            "sub", "sub/../here.h", "sub/deep.h", "sub/x.h", "other/\u{fc}.h", "other/\u{dc}.h", "other/x.h", "sub/..", "here.h.", "nul", "nul.h",
        ] {
            let path = dir.join(name);
            let one = matches!(lstat(&path), Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory));
            assert_eq!(absent.is_absent(&path), one, "{name}");
        }
        assert!(absent.is_absent(&dir.join("not.h")) && !absent.is_absent(&dir.join("Here.h")));
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn a_path_is_found_in_every_spelling() {
        for text in [r"x D:\Work\one\target\a.h", "D:/work/One/target", r#""D:\\Work\\one\\target\\a""#, r"d:\work/one\target"] {
            assert!(Text::new(text.as_bytes()).names(r"D:\Work\one\target"), "{text}");
        }
        assert!(!Text::new(br"D:\Work\two\target").names(r"D:\Work\one\target"));
    }

    #[cfg(windows)]
    #[test]
    fn canonical_paths_are_spelled_as_a_compiler_does() {
        let dir = canonical(&std::env::temp_dir()).unwrap();
        assert!(!dir.to_str().unwrap().starts_with(r"\\"), "{}", dir.display());
        assert!(dir.is_absolute() && dir.is_dir());
        for (text, plain) in [(r"D:\w\one", true), ("D:/w/one", true), (r"D:\my work\one", false), (r"D:\w=1", false), ("D:\\\u{fc}", false)] {
            assert_eq!(replaceable(text), plain, "{text}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn devices_and_streams_are_not_files() {
        for name in ["NUL", "nul", r"D:\x\nul", "aux.o", "COM1", "lpt9.o", "a.o:b", "a.o.", "con .o", "conout$"] {
            assert!(!names_a_file(Path::new(name)), "{name}");
        }
        for name in ["a.o", r"D:\x\null.o", "console.o", "com.o", "comx.o", "com10.o"] {
            assert!(names_a_file(Path::new(name)), "{name}");
        }
    }
}
