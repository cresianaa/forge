//! The C/C++ object cache on Windows: the aliases a build script finds, the
//! DLLs a compiler is made of, and the arguments it is given.
//!
//! Windows has no symbolic links without a privilege and no `exec`. An alias
//! is a hard link of `forge.exe` named `gcc.exe`, `cc.exe`, ..., and what the
//! cache does not know goes to a child process.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::hash::Hasher;
use crate::native_cache::WRAPPER_DIR;
use crate::store::{self, FileIdentity};

/// In each alias directory: the path of the `forge.exe` it is for.
const ORIGIN: &str = "origin";
/// The extension of an alias that was replaced while it ran.
const REPLACED: &str = "old";

/// The first `<name>.exe` of these directories.
pub(crate) fn find(path: &[PathBuf], name: &OsStr) -> Option<PathBuf> {
    let mut file = name.to_os_string();
    if !Path::new(name).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("exe")) {
        file.push(".exe");
    }
    path.iter().map(|dir| dir.join(&file)).find(|file| file.is_file()).and_then(|file| std::path::absolute(file).ok())
}

/// The driver a program name stands for: `gcc` for `GCC.EXE`.
pub(crate) fn driver_name(name: &OsStr) -> Option<OsString> {
    let name = name.to_str()?.to_ascii_lowercase();
    Some(name.strip_suffix(".exe").unwrap_or(&name).into())
}

/// The name this process has as an alias. A caller can put what it likes in
/// `argv[0]`.
pub(crate) fn own_alias() -> Option<OsString> {
    let exe = std::env::current_exe().ok()?;
    let ours = exe.parent()?.parent()?.file_name()? == WRAPPER_DIR;
    ours.then(|| driver_name(exe.file_name()?)).flatten()
}

/// A directory that has every name in `drivers` as an alias of `forge`.
///
/// CMake writes the full path of the compiler into a build tree, so a path
/// that was given out once stays an alias. The directory's name covers the
/// path of `forge` and not the file. A hard link still names the old file
/// after an update, so each one is checked and replaced in its place.
pub(crate) fn alias_dir(root: &Path, forge: &Path, drivers: &[&str]) -> Option<PathBuf> {
    let id = FileIdentity::from_path(forge)?;
    let path = forge.to_str()?;
    let mut hash = Hasher::derive_key("forge store v2 native wrapper dir");
    hash.field(path.to_ascii_lowercase());
    for driver in drivers {
        hash.field(driver);
    }
    let dir = root.join(hash.hex());
    store::create_private_dir_all(&dir).ok()?;
    let origin = dir.join(ORIGIN);
    if !fs::read_to_string(&origin).is_ok_and(|text| is_origin(&text, path)) {
        fs::write(origin, path).ok()?;
    }
    let mut source = forge.to_owned();
    let mut changed = false;
    for driver in drivers {
        let alias = dir.join(format!("{driver}.exe"));
        if !is_alias(&alias, &id) {
            if !replace(&alias, &source, &id) {
                return None;
            }
            changed = true;
        }
        // On another volume than Forge there is one copy, and links to it.
        if !FileIdentity::from_path(&source)?.same_file(&FileIdentity::from_path(&alias)?) {
            source = alias;
        }
    }
    if changed {
        update_others(root, &dir, path, &source, &id);
    }
    remove_replaced(&dir);
    Some(dir)
}

fn is_origin(text: &str, forge: &str) -> bool {
    text.lines().next().is_some_and(|path| path.eq_ignore_ascii_case(forge))
}

/// Is `file` a link or a copy of `forge`? A copy keeps the time of the last
/// write.
fn is_alias(file: &Path, forge: &FileIdentity) -> bool {
    FileIdentity::from_path(file).is_some_and(|now| {
        now.same_file(forge) || (now.len, now.mtime, now.mtime_nsec) == (forge.len, forge.mtime, forge.mtime_nsec)
    })
}

/// Puts `source` in the place of `alias` in one step: who starts it gets the
/// old one or the new one. Another process may be doing the same.
fn replace(alias: &Path, source: &Path, forge: &FileIdentity) -> bool {
    let new = store::temp_sibling(alias);
    // A copy would be written into what a killed process left there, which
    // can be a link.
    let _ = fs::remove_file(&new);
    let made = match fs::hard_link(source, &new) {
        Ok(()) => true,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => false,
        Err(_) => fs::copy(source, &new).is_ok(),
    };
    let placed = made && is_alias(&new, forge) && (fs::rename(&new, alias).is_ok() || {
        // Windows keeps the last name of a program that runs. Give it one more.
        let old = store::temp_sibling(alias).with_extension(REPLACED);
        fs::hard_link(alias, old).is_ok() && fs::rename(&new, alias).is_ok()
    });
    if !placed {
        let _ = fs::remove_file(&new);
    }
    placed || is_alias(alias, forge)
}

/// Replaces the aliases in the other directories of this `forge`, which are
/// for other drivers or by an earlier version, and of any that is no longer
/// there. This also lets go of the executables they were made from.
fn update_others(root: &Path, own: &Path, forge: &str, source: &Path, id: &FileIdentity) {
    for dir in files(root).filter(|dir| dir != own) {
        let Ok(origin) = fs::read_to_string(dir.join(ORIGIN)) else { continue };
        let gone = || origin.lines().next().is_some_and(|path| Path::new(path).try_exists().is_ok_and(|there| !there));
        if is_origin(&origin, forge) || gone() {
            for alias in files(&dir).filter(|file| file.extension() == Some(OsStr::new("exe")) && !is_alias(file, id)) {
                replace(&alias, source, id);
            }
            remove_replaced(&dir);
        }
    }
}

/// One that still runs cannot be removed.
fn remove_replaced(dir: &Path) {
    for file in files(dir).filter(|file| file.extension() == Some(OsStr::new(REPLACED))) {
        let _ = fs::remove_file(file);
    }
}

fn files(dir: &Path) -> impl Iterator<Item = PathBuf> + use<> {
    fs::read_dir(dir).into_iter().flatten().flatten().map(|entry| entry.path())
}

// ---------------------------------------------------------------------------
// What a compiler is made of
// ---------------------------------------------------------------------------

const MAX_DLLS: usize = 64;

/// The DLLs `program` loads, except those of Windows, and their contents:
/// MSYS2's `cc1.exe` takes its arithmetic from `libgmp` and `libmpfr`, and
/// clang all of LLVM from a DLL. The loader looks in the program's directory,
/// in those of Windows and on `PATH`. `None` if the file is not a program
/// this can read.
pub(crate) fn dll_hashes(
    program: &Path,
    file: &mut fs::File,
    cache_dir: &Path,
    started: SystemTime,
) -> Option<Vec<(PathBuf, String)>> {
    let own = program.parent()?;
    let windows = PathBuf::from(std::env::var_os("SystemRoot")?);
    let system = [windows.join("System32"), windows];
    let path: Vec<PathBuf> = std::env::split_paths(&std::env::var_os("PATH")?).collect();
    let mut found = BTreeMap::new();
    let mut seen = HashSet::new();
    let mut queue = VecDeque::from([imported_dlls(file)?]);
    while let Some(names) = queue.pop_front() {
        for name in names {
            if name.starts_with("api-ms-") || name.starts_with("ext-ms-") || !seen.insert(name.clone()) {
                continue;
            }
            let own_dll = Some(own.join(&name)).filter(|dll| dll.is_file());
            if own_dll.is_none() && system.iter().any(|dir| dir.join(&name).is_file()) {
                continue;
            }
            // The program does not start without it, or the DLL is optional.
            let Some(dll) = own_dll.or_else(|| path.iter().map(|dir| dir.join(&name)).find(|dll| dll.is_file())) else {
                continue;
            };
            if found.len() >= MAX_DLLS {
                return None;
            }
            let dll = dll.canonicalize().ok()?;
            let mut file = fs::File::open(&dll).ok()?;
            let sha = crate::native_cache::binary_content_hash_in(&dll, &mut file, cache_dir, started)?;
            queue.push_back(imported_dlls(&mut file)?);
            found.insert(dll, sha);
        }
    }
    Some(found.into_iter().collect())
}

/// The names in the import tables of a PE file, in lower case.
fn imported_dlls(file: &mut fs::File) -> Option<Vec<String>> {
    const IMPORT: usize = 1;
    const DELAY_IMPORT: usize = 13;
    let mut read = |at: u64, len: usize| -> Option<Vec<u8>> {
        let mut bytes = vec![0; len];
        file.seek(SeekFrom::Start(at)).ok()?;
        file.read_exact(&mut bytes).ok()?;
        Some(bytes)
    };
    let u16_at = |b: &[u8], at: usize| Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?));
    let u32_at = |b: &[u8], at: usize| Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?));

    let dos = read(0, 64)?;
    if !dos.starts_with(b"MZ") {
        return None;
    }
    let pe = u64::from(u32_at(&dos, 0x3c)?);
    let coff = read(pe, 24)?;
    if !coff.starts_with(b"PE\0\0") {
        return None;
    }
    let (sections, optional_len) = (usize::from(u16_at(&coff, 6)?), usize::from(u16_at(&coff, 20)?));
    let optional = read(pe + 24, optional_len)?;
    let directories = match u16_at(&optional, 0)? {
        0x10b => 96,
        0x20b => 112,
        _ => return None,
    };
    let table = read(pe + 24 + optional_len as u64, sections * 40)?;
    let offset = |rva: u32| {
        table.as_chunks::<40>().0.iter().find_map(|section| {
            let (start, len, raw) = (u32_at(section, 12)?, u32_at(section, 16)?, u32_at(section, 20)?);
            let inside = rva.checked_sub(start).filter(|at| *at < len)?;
            Some((u64::from(raw) + u64::from(inside), (len - inside) as usize))
        })
    };

    let mut names = Vec::new();
    for (directory, size, name_at) in [(IMPORT, 20, 12), (DELAY_IMPORT, 32, 4)] {
        let Some(rva) = u32_at(&optional, directories + directory * 8).filter(|rva| *rva != 0) else { continue };
        let (mut at, _) = offset(rva)?;
        loop {
            let name = u32_at(&read(at, size)?, name_at)?;
            if name == 0 {
                break;
            }
            let (start, left) = offset(name)?;
            let bytes = read(start, left.min(260))?;
            let name = std::str::from_utf8(&bytes[..memchr::memchr(0, &bytes)?]).ok()?;
            names.push(name.to_ascii_lowercase());
            if names.len() > 1024 {
                return None;
            }
            at += size as u64;
        }
    }
    Some(names)
}

// ---------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCommandLineW() -> *const u16;
}

fn command_line() -> Vec<u16> {
    // SAFETY: the process's own command line, which ends with a zero and is
    // never freed.
    unsafe {
        let line = GetCommandLineW();
        if line.is_null() {
            return Vec::new();
        }
        let len = (0..).take_while(|&at| *line.add(at) != 0).count();
        std::slice::from_raw_parts(line, len).to_vec()
    }
}

/// This process's command line after the program, as the caller wrote it.
pub(crate) fn raw_arguments() -> OsString {
    OsString::from_wide(after_program(&command_line()))
}

fn after_program(line: &[u16]) -> &[u16] {
    let is = |unit: u16, c: char| u32::from(unit) == u32::from(c);
    let blank = |unit: u16| is(unit, ' ') || is(unit, '\t');
    let mut quoted = false;
    let end = line.iter().position(|&unit| {
        quoted ^= is(unit, '"');
        !quoted && blank(unit)
    });
    let rest = &line[end.unwrap_or(line.len())..];
    &rest[rest.iter().take_while(|&&unit| blank(unit)).count()..]
}

const MAX_RESPONSE_FILE: u64 = 1 << 20;

/// The arguments of a compilation, with those of its response files.
pub(crate) struct Arguments {
    pub args: Vec<OsString>,
    files: Vec<(PathBuf, Vec<u8>)>,
}

impl Arguments {
    /// Do the response files still say what was read? The compiler reads
    /// them again.
    pub(crate) fn unchanged(&self) -> bool {
        self.files.iter().all(|(file, bytes)| fs::read(file).is_ok_and(|now| now == *bytes))
    }
}

/// What the compiler makes of `args`. `None` if it could make something else
/// of them than this does. `gnu` tells if it is gcc, which reads backslashes
/// in a response file another way than clang does on Windows.
pub(crate) fn read_arguments(args: &[OsString], gnu: impl Fn() -> Option<bool>) -> Option<Arguments> {
    if !same_for_every_runtime(&command_line()) {
        return None;
    }
    expand(args, gnu)
}

/// The C runtimes do not agree on two quotes inside quotes: `"a""b"`.
fn same_for_every_runtime(line: &[u16]) -> bool {
    let (quote, backslash) = (u16::from(b'"'), u16::from(b'\\'));
    let (mut quoted, mut escaped) = (false, false);
    let mut rest = after_program(line).iter().peekable();
    while let Some(&unit) = rest.next() {
        if unit == quote && !escaped {
            if quoted && rest.peek() == Some(&&quote) {
                return false;
            }
            quoted = !quoted;
        }
        escaped = unit == backslash && !escaped;
    }
    true
}

fn expand(args: &[OsString], gnu: impl Fn() -> Option<bool>) -> Option<Arguments> {
    let mut out = Arguments { args: Vec::with_capacity(args.len()), files: Vec::new() };
    for arg in args {
        let arg = arg.to_str()?;
        // The runtime of a MinGW program replaces them by the files that match.
        if arg.contains(['*', '?']) {
            return None;
        }
        let Some(file) = arg.strip_prefix('@') else {
            out.args.push(arg.into());
            continue;
        };
        let file = std::path::absolute(file).ok()?;
        if fs::metadata(&file).ok()?.len() > MAX_RESPONSE_FILE {
            return None;
        }
        let bytes = fs::read(&file).ok()?;
        let text = std::str::from_utf8(&bytes).ok()?;
        let read = match split(text, false) {
            Some(read) => read,
            // Not worth a question to the compiler: a link.
            None if !args.iter().any(|a| a == "-c") && !text.split_whitespace().any(|a| a == "-c") => return None,
            None if gnu()? => split(text, true)?,
            None => return None,
        };
        // (One that names another is not followed.)
        if read.iter().any(|a| a.starts_with('@')) {
            return None;
        }
        out.args.extend(read.into_iter().map(OsString::from));
        out.files.push((file, bytes));
    }
    Some(out)
}

/// The arguments in a response file, or `None` where the readers of such
/// files differ. Without `gnu`, only text that means the same to clang, which
/// splits it like a Windows command line.
fn split(text: &str, gnu: bool) -> Option<Vec<String>> {
    if !text.bytes().all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\r' | b'\n')) {
        return None;
    }
    let mut out = Vec::new();
    let mut arg: Option<String> = None;
    let mut quote = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            _ if quote.is_none() && c.is_ascii_whitespace() => out.extend(arg.take()),
            '\'' | '\\' if !gnu => return None,
            '\\' => {
                // Newer versions of gcc keep some of them, as a shell does.
                let next = chars.next().filter(|n| match quote {
                    None => !n.is_ascii_whitespace(),
                    Some('"') => matches!(n, '\\' | '"'),
                    Some(_) => false,
                })?;
                arg.get_or_insert_default().push(next);
            }
            '"' if quote != Some('\'') && chars.peek() == Some(&'"') => return None,
            '"' | '\'' if quote == Some(c) => quote = None,
            '"' | '\'' if quote.is_none() => {
                quote = Some(c);
                arg.get_or_insert_default();
            }
            _ => arg.get_or_insert_default().push(c),
        }
    }
    if quote.is_some() {
        return None;
    }
    out.extend(arg);
    Some(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::time::Duration;

    /// Puts another file in the place of `forge`, as an update does.
    fn update(forge: &Path, text: impl AsRef<[u8]>) {
        let new = forge.with_extension("new");
        fs::write(&new, text).unwrap();
        fs::rename(&new, forge).unwrap();
    }

    /// The files in `dir` other than aliases and what says where they are from.
    fn leftovers(dir: &Path) -> Vec<PathBuf> {
        let files = fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().path());
        files.filter(|file| file.extension() != Some(OsStr::new("exe")) && file.file_name() != Some(OsStr::new(ORIGIN))).collect()
    }

    #[test]
    fn aliases_follow_the_executable() {
        let dir = store::test_dir("native-aliases");
        let (root, forge) = (dir.join("native-wrappers"), dir.join("forge.exe"));
        fs::write(&forge, "one").unwrap();
        let first = alias_dir(&root, &forge, &["cc", "gcc"]).unwrap();
        let capital = dir.join("FORGE.exe");
        assert_eq!(alias_dir(&root, &capital, &["cc", "gcc"]).unwrap(), first);
        assert!(FileIdentity::from_path(&first.join("gcc.exe")).unwrap().same_file(&FileIdentity::from_path(&forge).unwrap()));
        let fewer = alias_dir(&root, &forge, &["cc"]).unwrap();
        assert_ne!(fewer, first);

        // An alias that is another file is replaced.
        fs::remove_file(first.join("cc.exe")).unwrap();
        fs::write(first.join("cc.exe"), "something else").unwrap();
        assert_eq!(alias_dir(&root, &forge, &["cc", "gcc"]).unwrap(), first);
        assert_eq!(fs::read(first.join("cc.exe")).unwrap(), b"one");

        // Two more Forges, and a directory as earlier versions made them.
        let (other, gone, earlier) = (dir.join("other.exe"), dir.join("gone.exe"), root.join("earlier"));
        fs::write(&other, "other").unwrap();
        fs::write(&gone, "gone").unwrap();
        let others = alias_dir(&root, &other, &["cc"]).unwrap();
        let orphans = alias_dir(&root, &gone, &["cc"]).unwrap();
        fs::remove_file(&gone).unwrap();
        fs::create_dir(&earlier).unwrap();
        fs::write(earlier.join(ORIGIN), format!("{}\n1:2:3:4:5\n", forge.display())).unwrap();
        fs::write(earlier.join("gcc.exe"), "zero").unwrap();

        // Build trees keep the full path of an alias. After an update it is
        // the new Forge, wherever the old one was.
        update(&forge, "two, longer");
        assert_eq!(alias_dir(&root, &forge, &["cc", "gcc"]).unwrap(), first);
        for alias in [first.join("cc.exe"), first.join("gcc.exe"), fewer.join("cc.exe"), orphans.join("cc.exe"), earlier.join("gcc.exe")] {
            assert_eq!(fs::read(&alias).unwrap(), b"two, longer", "{}", alias.display());
            assert_eq!(leftovers(alias.parent().unwrap()), Vec::<PathBuf>::new());
        }
        assert_eq!(fs::read(others.join("cc.exe")).unwrap(), b"other", "the other Forge is still there");
        fs::remove_dir_all(dir).unwrap();
    }

    /// Windows does not let go of the last name of a program that runs.
    #[test]
    fn an_alias_in_use_is_replaced() {
        let dir = store::test_dir("native-alias-in-use");
        let (root, forge) = (dir.join("native-wrappers"), dir.join("forge.exe"));
        let shell = Path::new(&std::env::var_os("SystemRoot").unwrap()).join(r"System32\cmd.exe");
        fs::write(&forge, fs::read(shell).unwrap()).unwrap();
        let aliases = alias_dir(&root, &forge, &["cc"]).unwrap();
        let mut running = std::process::Command::new(aliases.join("cc.exe"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        update(&forge, "two");
        assert_eq!(alias_dir(&root, &forge, &["cc"]).unwrap(), aliases);
        assert_eq!(fs::read(aliases.join("cc.exe")).unwrap(), b"two");
        assert!(running.try_wait().unwrap().is_none() && leftovers(&aliases).len() == 1);

        drop(running.stdin.take());
        running.wait().unwrap();
        assert_eq!(alias_dir(&root, &forge, &["cc"]).unwrap(), aliases);
        assert_eq!(leftovers(&aliases), Vec::<PathBuf>::new());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn many_can_make_and_replace_aliases_at_once() {
        const VERSIONS: usize = 12;
        let dir = store::test_dir("native-aliases-at-once");
        let (root, forge) = (dir.join("native-wrappers"), dir.join("forge.exe"));
        fs::write(&forge, "version 0").unwrap();
        let drivers = ["cc", "gcc", "g++"];
        let first = std::sync::Barrier::new(6);
        let made = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..6).map(|_| scope.spawn(|| { first.wait(); alias_dir(&root, &forge, &drivers) })).collect();
            threads.into_iter().map(|thread| thread.join().unwrap().unwrap()).collect::<HashSet<_>>()
        });
        assert_eq!(made.len(), 1);
        let aliases = made.into_iter().next().unwrap();

        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            use std::sync::atomic::Ordering::Relaxed;
            for _ in 0..4 {
                scope.spawn(|| while !done.load(Relaxed) {
                    // `None` where Forge was replaced in the middle of it.
                    assert!(alias_dir(&root, &forge, &drivers).is_none_or(|dir| dir == aliases));
                });
            }
            // What a build starts is there at any time, and whole.
            scope.spawn(|| while !done.load(Relaxed) {
                let text = fs::read_to_string(aliases.join("gcc.exe"));
                assert!(text.as_ref().is_ok_and(|text| text.starts_with("version ")), "{text:?}");
            });
            for version in 1..VERSIONS {
                update(&forge, format!("version {version}"));
                std::thread::sleep(Duration::from_millis(20));
            }
            done.store(true, Relaxed);
        });
        assert_eq!(alias_dir(&root, &forge, &drivers).unwrap(), aliases);
        for driver in drivers {
            assert_eq!(fs::read_to_string(aliases.join(format!("{driver}.exe"))).unwrap(), format!("version {}", VERSIONS - 1));
        }
        assert_eq!(leftovers(&aliases), Vec::<PathBuf>::new());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_copy_stands_in_for_a_link() {
        let dir = store::test_dir("native-alias-copy");
        let forge = dir.join("forge.exe");
        fs::write(&forge, "forge").unwrap();
        let id = FileIdentity::from_path(&forge).unwrap();
        let alias = dir.join("cc.exe");
        fs::copy(&forge, &alias).unwrap();
        assert!(is_alias(&alias, &id), "a copy is recognized by its size and time");
        fs::write(&alias, "forged").unwrap();
        assert!(!is_alias(&alias, &id));
        assert!(!replace(&alias, &dir.join("absent"), &id));
        assert_eq!(fs::read(&alias).unwrap(), b"forged", "the old one stays when there is no new one");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn names_of_drivers() {
        for name in ["gcc", "GCC.EXE", "gcc.exe"] {
            assert_eq!(driver_name(OsStr::new(name)).as_deref(), Some(OsStr::new("gcc")));
        }
        assert_eq!(driver_name(OsStr::new("clang++.exe")).as_deref(), Some(OsStr::new("clang++")));
        assert_eq!(own_alias(), None);
    }

    #[test]
    fn a_program_s_dlls_are_part_of_it() {
        let dir = store::test_dir("native-dlls");
        let cache = dir.join("cache");
        let hashes = |program: &Path| {
            dll_hashes(program, &mut fs::File::open(program).unwrap(), &cache, SystemTime::now() + Duration::from_secs(10))
        };
        let (program, dll) = (dir.join("cc1.exe"), dir.join("libforge-test.dll"));
        fs::write(&program, synthetic_pe(&["KERNEL32.dll", "libforge-Test.dll", "api-ms-win-crt-heap-l1-1-0.dll"])).unwrap();
        assert_eq!(hashes(&program).unwrap(), vec![], "not found, so not loaded");
        fs::write(&dll, synthetic_pe(&["libdeep.dll"])).unwrap();
        fs::write(dir.join("libdeep.dll"), synthetic_pe(&[])).unwrap();
        let first = hashes(&program).unwrap();
        assert_eq!(first.iter().map(|(p, _)| p.file_name().unwrap().to_str().unwrap()).collect::<Vec<_>>(), ["libdeep.dll", "libforge-test.dll"]);
        fs::write(dir.join("libdeep.dll"), synthetic_pe(&["kernel32.dll"])).unwrap();
        assert_ne!(hashes(&program).unwrap(), first);
        fs::write(&program, "MZ, but no program").unwrap();
        assert!(hashes(&program).is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    /// A PE file of one section, which is an import table.
    pub(crate) fn synthetic_pe(dlls: &[&str]) -> Vec<u8> {
        const RVA: u32 = 0x1000;
        let mut table = vec![0u8; 20 * (dlls.len() + 1)];
        for (n, dll) in dlls.iter().enumerate() {
            let name = RVA + table.len() as u32;
            table[n * 20 + 12..n * 20 + 16].copy_from_slice(&name.to_le_bytes());
            table.extend_from_slice(dll.as_bytes());
            table.resize(table.len() + 260, 0);
        }
        let mut file = vec![0u8; 0x200];
        file[..2].copy_from_slice(b"MZ");
        file[0x3c] = 0x40;
        file[0x40..0x44].copy_from_slice(b"PE\0\0");
        file[0x46] = 1; // sections
        file[0x54] = 240; // optional header
        file[0x58..0x5a].copy_from_slice(&0x20bu16.to_le_bytes());
        file[0x58 + 112 + 8..0x58 + 112 + 12].copy_from_slice(&RVA.to_le_bytes());
        let section = 0x58 + 240;
        for (at, value) in [(12, RVA), (16, table.len() as u32), (20, 0x200)] {
            file[section + at..section + at + 4].copy_from_slice(&value.to_le_bytes());
        }
        file.extend(table);
        file
    }

    #[test]
    fn the_program_is_cut_from_the_command_line() {
        let rest = |line: &str| String::from_utf16(after_program(&line.encode_utf16().collect::<Vec<_>>())).unwrap();
        assert_eq!(rest(r#""C:\my tools\gcc.exe" -c "a b.c""#), r#"-c "a b.c""#);
        assert_eq!(rest("gcc  -DX=\\\"1\\\""), "-DX=\\\"1\\\"");
        assert_eq!(rest("gcc"), "");
        let agreed = |line: &str| same_for_every_runtime(&line.encode_utf16().collect::<Vec<_>>());
        assert!(agreed(r#""gcc" "-DX=\"a b\"" "" -c"#));
        assert!(!agreed(r#"gcc "-DX=a""b""#));
        assert!(!agreed(r#"gcc "D:\\"" -c"#));
    }

    #[test]
    fn response_files_are_read_as_the_compiler_does() {
        let args = |text: &str, gnu| split(text, gnu);
        let list = |args: &[&str]| Some(args.iter().map(|a| a.to_string()).collect::<Vec<_>>());
        for gnu in [false, true] {
            assert_eq!(args("-ID:/a/b  -isystem\r\n\"D:/my dir\" -DX=\"1 2\"y\n", gnu), list(&["-ID:/a/b", "-isystem", "D:/my dir", "-DX=1 2y"]));
            // Open quotes, a quote in a quote, and another code page.
            for text in ["\"open", "-DX=\"a\"\"b\"", "-I\u{fc}", "a\u{c}b"] {
                assert_eq!(args(text, gnu), None, "{text:?}");
            }
        }
        assert_eq!(args(r#"-ID:\\a\\b '-DX="1"' "-DY=\"2\"" a\ b"#, true), None, "an escaped blank");
        assert_eq!(args(r#"-ID:\\a\\b '-DX="1"' "-DY=\"2\"""#, true), list(&["-ID:\\a\\b", "-DX=\"1\"", "-DY=\"2\""]));
        for text in [r"-ID:\\a", "'a'", r#""\"""#] {
            assert_eq!(args(text, false), None, "{text}");
        }
        for text in [r#""D:\a""#, r"'D:\\a'"] {
            assert_eq!(args(text, true), None, "{text}: versions of gcc differ");
        }
    }

    #[test]
    fn response_files_are_inputs() {
        let dir = store::test_dir("native-response");
        let file = dir.join("args.rsp");
        fs::write(&file, "-O2 -c a.c\n").unwrap();
        let args = |line: &[&str]| line.iter().map(OsString::from).collect::<Vec<_>>();
        let at = format!("@{}", file.display());
        let read = expand(&args(&["-g", &at, "-o", "a.o"]), || None).unwrap();
        assert_eq!(read.args, args(&["-g", "-O2", "-c", "a.c", "-o", "a.o"]));
        assert!(read.unchanged());
        fs::write(&file, "-O3 -c a.c\n").unwrap();
        assert!(!read.unchanged());

        // Backslashes are gcc's to read; for a link it is not asked.
        fs::write(&file, "-c D:\\\\a.c\n").unwrap();
        assert_eq!(expand(&args(&[&at]), || Some(true)).unwrap().args, args(&["-c", "D:\\a.c"]));
        assert!(expand(&args(&[&at]), || Some(false)).is_none());
        fs::write(&file, "D:\\\\a.o -o a.exe\n").unwrap();
        assert!(expand(&args(&[&at]), || unreachable!()).is_none());
        fs::write(&file, "@more.rsp -c\n").unwrap();
        assert!(expand(&args(&[&at]), || None).is_none());
        for line in [&["@absent.rsp", "-c"][..], &["-c", "*.c"]] {
            assert!(expand(&args(line), || None).is_none(), "{line:?}");
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
