//! What the code of a GNU-linked Windows proc-macro can reach.
//!
//! On `x86_64-pc-windows-gnu` std is one object without function sections, so
//! `ld` links all of it into every proc-macro: `DeleteFileW`, `CreateDirectoryW`
//! and the Winsock imports are there whether or not the macro has a use for
//! them, and the import table says nothing about it. Elsewhere the linker
//! drops what nothing refers to; this module does that walk itself. It starts
//! at the exports and at every function that is not std's own, and follows
//! calls, addresses taken in code and pointers in data (vtables, tables of
//! functions).
//!
//! The walk errs towards reaching too much: code of any crate that is not in
//! the sysroot is a root even if nothing calls it, and a pointer anywhere in a
//! referenced data object counts. An image it cannot judge (no symbol table,
//! no std, bytes that are not instructions, a malformed header) gives `None`,
//! and the caller keeps to the import table.

use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind};
use std::collections::{BTreeSet, HashMap, HashSet};

const MACHINE_AMD64: u16 = 0x8664;
const SECTION_CODE: u32 = 0x20;
const RELOC_DIR64: u16 = 10;
/// Larger images are left to the import table.
const MAX_IMAGE_BYTES: usize = 256 << 20;
const MAX_SYMBOLS: usize = 1 << 20;
const MAX_IMPORTS: usize = 1 << 16;
const MAX_RELOCS: usize = 1 << 22;

/// The imports (`dll`, `symbol`) and the defined symbols that code other than
/// std's can reach.
#[derive(Debug, Default)]
pub(crate) struct Reached {
    pub imports: Vec<(String, String)>,
    pub symbols: Vec<String>,
}

fn u16_at(data: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(off..off.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(off..off.checked_add(4)?)?.try_into().ok()?))
}

fn u64_at(data: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(off..off.checked_add(8)?)?.try_into().ok()?))
}

fn str_at(data: &[u8], off: usize) -> Option<&str> {
    let rest = data.get(off..)?;
    std::str::from_utf8(&rest[..memchr::memchr(0, rest)?]).ok()
}

struct Section {
    rva: u32,
    /// Bytes present in the file.
    len: u32,
    raw: usize,
    code: bool,
}

struct Image<'a> {
    data: &'a [u8],
    base: u64,
    entry: u32,
    sections: Vec<Section>,
    /// `(rva, size)` of each data directory.
    dirs: Vec<(u32, u32)>,
    /// `(rva, name, in code)` of each defined symbol.
    symbols: Vec<(u32, &'a str, bool)>,
}

impl<'a> Image<'a> {
    fn parse(data: &'a [u8]) -> Option<Self> {
        let pe = u32_at(data, 0x3c)? as usize;
        if data.len() > MAX_IMAGE_BYTES || data.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
            return None;
        }
        let coff = pe + 4;
        let opt = coff + 20;
        if u16_at(data, coff)? != MACHINE_AMD64 || u16_at(data, opt)? != 0x20b {
            return None;
        }
        let dirs = (0..(u32_at(data, opt + 108)? as usize).min(16))
            .map(|i| Some((u32_at(data, opt + 112 + i * 8)?, u32_at(data, opt + 116 + i * 8)?)))
            .collect::<Option<Vec<_>>>()?;
        let table = opt + u16_at(data, coff + 16)? as usize;
        let mut sections = Vec::new();
        for i in 0..u16_at(data, coff + 2)? as usize {
            let at = table + i * 40;
            let (vsize, raw_size) = (u32_at(data, at + 8)?, u32_at(data, at + 16)?);
            let raw = u32_at(data, at + 20)? as usize;
            let len = if raw == 0 { 0 } else { vsize.min(raw_size) };
            data.get(raw..raw.checked_add(len as usize)?)?;
            sections.push(Section { rva: u32_at(data, at + 12)?, len, raw, code: u32_at(data, at + 36)? & SECTION_CODE != 0 });
        }
        let mut image = Image { data, base: u64_at(data, opt + 24)?, entry: u32_at(data, opt + 16)?, sections, dirs, symbols: Vec::new() };
        image.read_symbols(u32_at(data, coff + 8)? as usize, u32_at(data, coff + 12)? as usize)?;
        Some(image)
    }

    fn read_symbols(&mut self, at: usize, count: usize) -> Option<()> {
        if at == 0 || count == 0 || count > MAX_SYMBOLS {
            return None;
        }
        let strings = at.checked_add(count * 18)?;
        let mut i = 0;
        while i < count {
            let off = at + i * 18;
            let entry = self.data.get(off..off + 18)?;
            i += 1 + entry[17] as usize;
            let section = i16::from_le_bytes([entry[12], entry[13]]);
            // External and static symbols that are in a section.
            if section < 1 || !matches!(entry[16], 2 | 3) {
                continue;
            }
            let Some(section) = self.sections.get(section as usize - 1) else { continue };
            let name = if entry[..4] == [0; 4] {
                str_at(self.data, strings.checked_add(u32_at(entry, 4)? as usize)?)?
            } else {
                let name = &self.data[off..off + 8];
                std::str::from_utf8(&name[..memchr::memchr(0, name).unwrap_or(8)]).ok()?
            };
            self.symbols.push((section.rva.checked_add(u32_at(entry, 8)?)?, name, section.code));
        }
        Some(())
    }

    fn section_of(&self, rva: u32) -> Option<&Section> {
        self.sections.iter().find(|s| rva >= s.rva && rva - s.rva < s.len)
    }

    fn offset(&self, rva: u32) -> Option<usize> {
        self.section_of(rva).map(|s| s.raw + (rva - s.rva) as usize)
    }

    /// Import address table slot -> (dll, symbol).
    fn imports(&self) -> Option<HashMap<u32, (String, String)>> {
        let mut slots = HashMap::new();
        let Some(&(rva, _)) = self.dirs.get(1).filter(|dir| dir.0 != 0) else { return Some(slots) };
        let mut at = self.offset(rva)?;
        loop {
            let (names, dll, first) = (u32_at(self.data, at)?, u32_at(self.data, at + 12)?, u32_at(self.data, at + 16)?);
            if dll == 0 && first == 0 {
                return Some(slots);
            }
            let dll = str_at(self.data, self.offset(dll)?)?;
            let names = self.offset(if names != 0 { names } else { first })?;
            for i in 0.. {
                let entry = u64_at(self.data, names + i * 8)?;
                if entry == 0 {
                    break;
                }
                if slots.len() >= MAX_IMPORTS {
                    return None;
                }
                let symbol = if entry >> 63 != 0 { "" } else { str_at(self.data, self.offset(entry as u32)? + 2)? };
                slots.insert(first.checked_add(i as u32 * 8)?, (dll.to_owned(), symbol.to_owned()));
            }
            at += 20;
        }
    }

    /// What the loader and rustc enter the image by: its entry point and its
    /// exports (the table of a proc-macro's functions is one).
    fn entries(&self) -> Option<Vec<u32>> {
        let mut out = vec![self.entry];
        let &(rva, _) = self.dirs.first().filter(|dir| dir.0 != 0)?;
        let at = self.offset(rva)?;
        let (count, table) = (u32_at(self.data, at + 20)? as usize, self.offset(u32_at(self.data, at + 28)?)?);
        if count > MAX_SYMBOLS {
            return None;
        }
        for i in 0..count {
            out.push(u32_at(self.data, table + i * 4)?);
        }
        Some(out)
    }

    /// `(place, target)` of every absolute pointer in the image, by place.
    fn pointers(&self) -> Option<Vec<(u32, u32)>> {
        let mut out = Vec::new();
        // An image without relocations hides its pointers.
        let &(rva, size) = self.dirs.get(5).filter(|dir| dir.0 != 0)?;
        let mut at = self.offset(rva)?;
        let end = at.checked_add(size as usize)?;
        while at + 8 <= end {
            let (page, block) = (u32_at(self.data, at)?, u32_at(self.data, at + 4)? as usize);
            if block < 8 {
                break;
            }
            for entry in (at + 8..at + block).step_by(2) {
                let entry = u16_at(self.data, entry)?;
                if entry >> 12 != RELOC_DIR64 {
                    continue;
                }
                let place = page.checked_add(u32::from(entry & 0xfff))?;
                let value = u64_at(self.data, self.offset(place)?)?;
                if let Some(target) = value.checked_sub(self.base).and_then(|v| u32::try_from(v).ok()) {
                    out.push((place, target));
                }
                if out.len() > MAX_RELOCS {
                    return None;
                }
            }
            at += block;
        }
        out.sort_unstable();
        Some(out)
    }
}

/// Crates that come linked into std and `proc_macro`. A macro may bring its own
/// copy of one, or be named like one: not being a root only means that
/// something has to lead there from a root or an entry of the image.
const SYSROOT_CRATES: &[&str] = &[
    "std", "core", "alloc", "compiler_builtins", "panic_unwind", "unwind", "proc_macro", "std_detect", "addr2line",
    "adler2", "cfg_if", "gimli", "hashbrown", "libc", "memchr", "miniz_oxide", "object", "rustc_demangle",
    "rustc_literal_escaper",
];

/// Whether a v0-mangled name belongs to the sysroot alone. Every crate a name
/// mentions is in it, the one that instantiated a generic function included,
/// so `std::fs::write::<&str, String>` made for a macro is the macro's.
/// Anything that looks like another crate makes the function a root.
fn is_std_symbol(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("_R") else { return false };
    let bytes = rest.as_bytes();
    let mut crates = 0;
    for (i, _) in rest.match_indices('C') {
        let mut at = i + 1;
        if bytes.get(at) == Some(&b's') {
            let Some(end) = rest[at..].find('_') else { continue };
            if !bytes[at + 1..at + end].iter().all(u8::is_ascii_alphanumeric) {
                continue;
            }
            at += end + 1;
        }
        let digits = bytes[at..].iter().take_while(|b| b.is_ascii_digit()).count();
        let Ok(len) = rest[at..at + digits].parse::<usize>() else { continue };
        let mut start = at + digits;
        if bytes.get(start) == Some(&b'_') {
            start += 1;
        }
        match start.checked_add(len).and_then(|end| rest.get(start..end)) {
            Some(name) if SYSROOT_CRATES.contains(&name) => crates += 1,
            _ => return false,
        }
    }
    crates > 0
}

/// Ranges that start at each of `starts` and end at the next one.
struct Ranges {
    starts: Vec<u32>,
}

impl Ranges {
    fn new(starts: BTreeSet<u32>) -> Self {
        Ranges { starts: starts.into_iter().collect() }
    }

    fn index(&self, rva: u32) -> Option<usize> {
        self.starts.partition_point(|start| *start <= rva).checked_sub(1)
    }

    fn end(&self, index: usize, section: &Section) -> u32 {
        let limit = section.rva + section.len;
        self.starts.get(index + 1).map_or(limit, |next| (*next).min(limit))
    }
}

/// What one instruction refers to.
enum Reference {
    /// Calls, jumps to or takes the address of this place.
    Address(u32),
    /// Reads or writes the memory at this place.
    Memory(u32),
}

/// Gives `visit` every reference of the function `bytes`, which is at `rva`.
/// `None` if they do not decode.
///
/// Data may follow the code: Forge puts a function's jump tables there, and
/// assembly its constants. It starts where the function first refers to
/// something ahead of it in itself.
fn references(bytes: &[u8], rva: u32, visit: &mut dyn FnMut(Reference)) -> Option<()> {
    let start = u64::from(rva);
    let mut end = start + bytes.len() as u64;
    let inside = start..end;
    // The end of the last instruction that nothing runs past, and the last
    // place in the function that a branch goes to.
    let (mut closed, mut last_target) = (None, start);
    let mut indirect_jump = false;
    let mut decoder = Decoder::with_ip(64, bytes, start, DecoderOptions::NONE);
    while decoder.can_decode() && decoder.ip() < end {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            // Constants, if no path leads here.
            let data = !indirect_jump && closed.is_some_and(|closed| last_target < closed);
            return data.then_some(());
        }
        let next = instruction.next_ip();
        match instruction.flow_control() {
            FlowControl::IndirectBranch => (closed, indirect_jump) = (Some(next), true),
            FlowControl::UnconditionalBranch | FlowControl::Return | FlowControl::Exception => closed = Some(next),
            _ => {}
        }
        if instruction.op_count() > 0 && instruction.op0_kind() == OpKind::NearBranch64 {
            let target = instruction.near_branch_target();
            if inside.contains(&target) {
                last_target = last_target.max(target);
            }
            visit(Reference::Address(u32::try_from(target).ok()?));
        }
        if instruction.is_ip_rel_memory_operand() {
            let target = instruction.ip_rel_memory_address();
            if target >= next && target < end {
                end = target;
            }
            if instruction.mnemonic() == Mnemonic::Lea {
                visit(Reference::Address(u32::try_from(target).ok()?));
            } else {
                visit(Reference::Memory(u32::try_from(target).ok()?));
            }
        }
    }
    // Code behind a table would have gone unread.
    (last_target < end || end == inside.end).then_some(())
}

/// See the module documentation.
pub(crate) fn reached(data: &[u8]) -> Option<Reached> {
    let image = Image::parse(data)?;
    let imports = image.imports()?;
    let pointers = image.pointers()?;
    let entries = image.entries()?;

    let mut names: HashMap<u32, Vec<&str>> = HashMap::new();
    let (mut code_starts, mut data_starts) = (BTreeSet::new(), BTreeSet::new());
    for &(rva, name, code) in &image.symbols {
        if code {
            code_starts.insert(rva);
            // `.text` and the like name an object's contribution, not a function.
            if !name.starts_with('.') {
                names.entry(rva).or_default().push(name);
            }
        } else {
            data_starts.insert(rva);
        }
    }
    // Only an image with std in it and a symbol table that names it.
    if !names.values().flatten().any(|name| is_std_symbol(name) && name.contains("3std")) {
        return None;
    }

    let code = Ranges::new(code_starts);
    // The references of each function, by its index in `code`.
    let mut functions: Vec<Vec<Reference>> = Vec::with_capacity(code.starts.len());
    for (index, &start) in code.starts.iter().enumerate() {
        let mut found = Vec::new();
        if let Some(section) = image.section_of(start) {
            let from = section.raw + (start - section.rva) as usize;
            let bytes = &data[from..from + (code.end(index, section) - start) as usize];
            references(bytes, start, &mut |reference| found.push(reference))?;
        }
        functions.push(found);
    }
    // Anonymous constants have no symbol: they start where code or a pointer
    // refers to them.
    let in_data = |rva: &u32| image.section_of(*rva).is_some_and(|section| !section.code);
    data_starts.extend(entries.iter().copied().filter(in_data));
    data_starts.extend(pointers.iter().map(|(_, target)| *target).filter(in_data));
    data_starts.extend(functions.iter().flatten().filter_map(|reference| match reference {
        Reference::Address(target) => Some(*target).filter(in_data),
        Reference::Memory(_) => None,
    }));
    let objects = Ranges::new(data_starts);

    let mut out = Reached::default();
    let mut seen = HashSet::new();
    let mut roots = 0;
    let mut work: Vec<u32> = entries;
    for (&rva, names) in &names {
        // `jmp [slot]`: an import thunk is no one's own code.
        let thunk = image.offset(rva).is_some_and(|off| data.get(off..off + 2) == Some(&[0xff, 0x25]));
        if !thunk && !names.iter().all(|name| is_std_symbol(name)) {
            work.push(rva);
            roots += 1;
        }
    }
    // None is a broken assumption, not a harmless macro.
    if roots == 0 {
        return None;
    }

    while let Some(rva) = work.pop() {
        if let Some(import) = imports.get(&rva) {
            if seen.insert(rva) {
                out.imports.push(import.clone());
            }
            continue;
        }
        let Some(section) = image.section_of(rva) else { continue };
        let ranges = if section.code { &code } else { &objects };
        let Some(index) = ranges.index(rva) else { continue };
        let start = ranges.starts[index].max(section.rva);
        if !seen.insert(start) {
            continue;
        }
        if section.code {
            if let Some(names) = names.get(&start) {
                out.symbols.extend(names.iter().map(|name| (*name).to_owned()));
            }
            work.extend(functions[index].iter().map(|reference| match reference {
                Reference::Address(target) | Reference::Memory(target) => *target,
            }));
            continue;
        }
        let end = ranges.end(index, section);
        let first = pointers.partition_point(|(place, _)| *place < start);
        let mut last = None;
        for &(place, target) in &pointers[first..] {
            // A table of pointers goes on past a reference into its middle.
            if place >= end && last != Some(place.wrapping_sub(8)) {
                break;
            }
            last = Some(place);
            work.push(target);
        }
    }
    out.imports.sort_unstable();
    out.symbols.sort_unstable();
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_stds_only_without_another_crate() {
        assert!(is_std_symbol("_RNvNtCs1a2B_3std2fs11remove_file"));
        // Instantiated by the macro's crate: its own code.
        assert!(!is_std_symbol("_RINvNtCs1a2B_3std2fs5writeRejECs9zZ_8my_macro"));
        assert!(!is_std_symbol("_RNvCs9zZ_8my_macro6expand"));
        assert!(!is_std_symbol("_ZN3std2fs5write17h0123456789abcdefE"));
        assert!(!is_std_symbol("DllMainCRTStartup"));
    }

    #[test]
    fn garbage_is_not_judged() {
        assert!(reached(b"").is_none());
        assert!(reached(&[0x4d; 4096]).is_none());
        let mut crafted = vec![0u8; 1024];
        crafted[0x3c] = 0x40;
        crafted[0x40..0x44].copy_from_slice(b"PE\0\0");
        crafted[0x44..0x46].copy_from_slice(&MACHINE_AMD64.to_le_bytes());
        crafted[0x58..0x5a].copy_from_slice(&0x20bu16.to_le_bytes());
        crafted[0x46..0x48].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(reached(&crafted).is_none());
        crafted[0x4c..0x54].copy_from_slice(&[0xff; 8]);
        assert!(reached(&crafted).is_none());
    }

    fn addresses(bytes: &[u8]) -> Option<Vec<u32>> {
        let mut out = Vec::new();
        references(bytes, 0x1000, &mut |reference| match reference {
            Reference::Address(target) | Reference::Memory(target) => out.push(target),
        })?;
        Some(out)
    }

    #[test]
    fn data_after_the_code_is_not_code() {
        // lea r11, [rip + 3]; jmp rax; int3; then a table whose bytes would
        // read as a call and then as nothing valid.
        let table = [0x4c, 0x8d, 0x1d, 3, 0, 0, 0, 0xff, 0xe0, 0xcc, 0xe8, 0, 0, 0, 0, 0x06];
        assert_eq!(addresses(&table), Some(vec![0x100a]));
        // call +0; je past the table: the code there would go unread.
        let behind = [0x4c, 0x8d, 0x1d, 4, 0, 0, 0, 0x74, 6, 0xff, 0xe0, 0xe8, 0, 0, 0, 0xc3];
        assert_eq!(addresses(&behind), None);
        // ret; then a constant.
        assert_eq!(addresses(&[0xc3, 0x06, 0x06]), Some(Vec::new()));
        // Bytes that do not decode where the code runs.
        assert_eq!(addresses(&[0x90, 0x06, 0x06]), None);
    }

    /// The real thing: std linked whole into a macro that does nothing, one
    /// that reads, and ones that write in ways a plain call does not show.
    #[cfg(all(windows, target_env = "gnu"))]
    #[test]
    fn a_macro_is_judged_by_what_it_reaches() {
        let dir = std::env::temp_dir().join(format!("forge-pe-reach-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let impure = |name: &str, body: &str| {
            let source = dir.join(format!("{name}.rs"));
            std::fs::write(&source, format!("extern crate proc_macro; use proc_macro::TokenStream; {body}")).unwrap();
            let status = std::process::Command::new("rustc")
                .args(["--edition=2024", "--crate-type=proc-macro", "--out-dir"])
                .args([&dir, &source])
                .status()
                .unwrap();
            assert!(status.success(), "{name}");
            let data = std::fs::read(dir.join(format!("{name}.dll"))).unwrap();
            assert!(reached(&data).is_some(), "{name} was not judged");
            crate::macro_scan::impure_symbols(&data)
        };
        let none: Vec<String> = Vec::new();
        assert_eq!(impure("empty", "#[proc_macro] pub fn m(i: TokenStream) -> TokenStream { i }"), none);
        assert_eq!(
            impure("reads", "#[proc_macro] pub fn m(i: TokenStream) -> TokenStream { println!(\"{:?}\", std::fs::read(\"x\")); i }"),
            none
        );
        let writes = "#[proc_macro] pub fn m(i: TokenStream) -> TokenStream { std::fs::write(\"x\", \"y\").ok(); i }";
        assert_ne!(impure("writes", writes), none);
        let table = "type F = fn(&str) -> std::io::Result<()>; fn a(_: &str) -> std::io::Result<()> { Ok(()) } \
            fn b(p: &str) -> std::io::Result<()> { std::fs::remove_file(p) } \
            static T: [(&str, usize, F); 3] = [(\"a\", 1, a), (\"b\", 2, b), (\"c\", 3, a)]; \
            #[proc_macro] pub fn m(i: TokenStream) -> TokenStream { \
            let s = i.to_string(); for (n, _, f) in T.iter() { if *n == s { f(\"x\").ok(); } } i }";
        assert_ne!(impure("table", table), none);
        let object = "trait D { fn go(&self); } struct A; impl D for A { fn go(&self) { std::net::TcpStream::connect(\"127.0.0.1:1\").ok(); } } \
            #[proc_macro] pub fn m(i: TokenStream) -> TokenStream { let v: Vec<Box<dyn D>> = vec![Box::new(A)]; for t in &v { t.go(); } i }";
        // Also when the macro has the name of a crate that is in std.
        assert_ne!(impure("object", object), none);
        assert_ne!(impure("dispatch", object), none);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
