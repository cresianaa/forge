//! A smaller store on Windows volumes that cannot share blocks (NTFS), where
//! every output kept raw is a second full copy.
//!
//! - An output enters the store as `<sha>.zst`, and a hit decodes it straight
//!   into the build directory: no raw copy is written back to the store.
//! - A library's `.rmeta` is also inside its `.rlib`, byte for byte. Its
//!   manifest names that range ([`Part`]) and the store keeps no second copy.
//!
//! `FORGE_STORE_COMPRESS=0` turns both off for what is stored from then on.
//! Where blocks can be shared, and on Unix, nothing changes: a raw blob costs
//! nothing while a build directory shares it.
use super::*;

/// What the first build pays for the smaller file. A higher level saves a few
/// percent more and takes several times as long.
#[cfg(windows)]
const INGEST_ZSTD_LEVEL: i32 = 1;

/// From this size on, a file is compressed by several threads: an executable,
/// which the build then waits for.
#[cfg(windows)]
const LARGE_BLOB: usize = 8 << 20;

/// An output with no file of its own in the store: another output of the
/// same unit holds its bytes. Its digest and length are those of the output
/// itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    /// Which of the manifest's outputs this is about.
    pub rel: String,
    /// The digest of the output that holds the bytes.
    pub of: String,
    pub offset: u64,
}

impl Part {
    /// The output this is, and the one that holds it with room for the whole
    /// range. `None` for a part that cannot be right.
    pub fn outputs<'m>(&self, outputs: &'m [Output]) -> Option<(&'m Output, &'m Output)> {
        let part = outputs.iter().find(|o| o.rel == self.rel)?;
        let whole = outputs.iter().find(|o| o.sha == self.of && o.rel != self.rel)?;
        (self.offset.checked_add(part.size)? <= whole.size).then_some((part, whole))
    }
}

/// Whether a file of `raw` bytes is worth keeping as `zst` compressed ones.
pub(super) fn worth_compressing(raw: u64, zst: u64) -> bool {
    zst != 0 && zst.saturating_add(MIN_COMPRESS_SAVINGS_BYTES) <= raw && zst.saturating_mul(10) <= raw.saturating_mul(9)
}

/// [`create_private_file`] for bytes zstd has compressed already. A file made
/// in a folder with the NTFS compression attribute inherits it: NTFS then
/// compresses every write again, eight times slower, and gains nothing.
pub(super) fn create_compressed_file(path: &Path) -> io::Result<fs::File> {
    #[cfg(windows)]
    {
        let file = fs::File::options().read(true).write(true).create_new(true).open(path)?;
        block_clone::clear_ntfs_compression(&file);
        Ok(file)
    }
    #[cfg(not(windows))]
    create_private_file(path)
}

/// Where the bytes of `rmeta` are in the archive `rlib`: in its `lib.rmeta`
/// member, which wraps them in a small object file. `None` when they are not
/// there, or `rlib` is no archive this can read.
#[cfg(any(windows, test))]
pub(crate) fn find_rmeta(rlib: &mut (impl Read + Seek), rmeta: &[u8]) -> io::Result<Option<u64>> {
    const MAGIC: &[u8; 8] = b"!<arch>\n";
    const HEADER: usize = 60;
    let len = rlib.seek(io::SeekFrom::End(0))?;
    rlib.rewind()?;
    let mut magic = [0; MAGIC.len()];
    if rmeta.is_empty() || len < rmeta.len() as u64 {
        return Ok(None);
    }
    rlib.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Ok(None);
    }
    let mut at = MAGIC.len() as u64;
    while at + HEADER as u64 <= len {
        let mut header = [0; HEADER];
        rlib.seek(io::SeekFrom::Start(at))?;
        rlib.read_exact(&mut header)?;
        let body = at + HEADER as u64;
        let size = std::str::from_utf8(&header[48..58]).ok().and_then(|s| s.trim_end().parse::<u64>().ok());
        let Some(size) = size.filter(|size| *size <= len - body) else { return Ok(None) };
        if header.starts_with(b"lib.rmeta/") {
            let mut member = Vec::new();
            rlib.take(size).read_to_end(&mut member)?;
            let start = &rmeta[..rmeta.len().min(64)];
            return Ok(memchr::memmem::find_iter(&member, start)
                .find(|&found| member[found..].starts_with(rmeta))
                .map(|found| body + found as u64));
        }
        // Members start at even offsets.
        at = body + size + size % 2;
    }
    Ok(None)
}

impl Store {
    /// Whether a hit on the output `path` reads it from `<sha>.zst`, and the
    /// store keeps no raw copy of it: only where that copy would be one more
    /// full file. Includes `.forge-lto` sidecars (the plugin reads `<sha>.zst`
    /// from `v2/blobs` too).
    #[cfg(not(unix))]
    pub(crate) fn keeps_compressed(&self, _path: &Path) -> bool {
        #[cfg(windows)]
        let copies = matches!(*self.store_volume.get_or_init(|| block_clone::path_volume(&self.root)), Some((_, false)));
        #[cfg(not(windows))]
        let copies = false;
        self.compress && copies
    }

    /// Nothing is cloned to or from a store that [`Store::keeps_compressed`],
    /// but [`Store::clone_into`] says when `project` is on a volume that
    /// could share blocks, and the build then says to move the store there.
    #[cfg(windows)]
    fn note_project_volume(&self, project: &Path) {
        if self.clone_into(&self.root, &self.root, project).is_err_and(|e| is_exdev(&e)) {
            self.note_cross_device();
        }
    }

    /// Adds `file` as `<sha>.zst`: from `data`, which was hashed to `sha`, or
    /// from the file, hashing exactly the bytes that are compressed. `false`
    /// when it is to be stored raw: another kind of volume, a file too small
    /// or too large, or one that does not shrink enough.
    #[cfg(windows)]
    pub(super) fn ingest_compressed(&self, file: &Path, sha: &str, data: Option<&[u8]>) -> io::Result<bool> {
        if !self.keeps_compressed(file) {
            return Ok(false);
        }
        self.note_project_volume(file);
        // `share_existing` refused this one: it is damaged. Readers look at
        // the raw file first, so it has to be replaced by a good raw one.
        if fs::symlink_metadata(self.blob_path(sha)).is_ok() {
            return Ok(false);
        }
        let mut from = if data.is_none() { Some(open_nonblocking(file, false)?) } else { None };
        let len = match (&from, data) {
            (Some(from), _) => from.metadata()?.len(),
            (None, data) => data.map_or(0, |d| d.len() as u64),
        };
        if !(MIN_COMPRESS_BLOB_BYTES..=MAX_COMPRESS_BLOB_BYTES).contains(&len) {
            return Ok(false);
        }
        let zst = self.compressed_blob_path(sha);
        if self.has_compressed(&zst, sha, len).is_ok() {
            return Ok(true);
        }
        let mut tmp = TempFileGuard::new(self.tmp_path());
        let to = self.with_store_parent(&tmp.path, || create_compressed_file(&tmp.path))?;
        let (to, zst_len) = match (&mut from, data) {
            (Some(from), _) => compress_and_verify(from, to, sha, len, INGEST_ZSTD_LEVEL, &mut Vec::new())?,
            (None, data) => compress_bytes(data.unwrap_or_default(), to)?,
        };
        drop(to);
        if !worth_compressing(len, zst_len) {
            return Ok(false);
        }
        // Over a damaged file, or one another build has put there since:
        // whoever has that one open reads it to its end.
        match self.with_store_parent(&zst, || publish_compressed(&tmp.path, &zst)) {
            Ok(true) => tmp.disarm(),
            Ok(false) => {}
            Err(e) => self.has_compressed(&zst, sha, len).map_err(|_| e)?,
        }
        Ok(true)
    }

    /// The `.zst` counterpart of [`Store::share_existing`]: whether the
    /// store has `<sha>.zst` for a file of `len` bytes. The content is only
    /// read where that one reads it.
    #[cfg(windows)]
    fn has_compressed(&self, zst: &Path, sha: &str, len: u64) -> io::Result<()> {
        self.check_parent(zst)?;
        if self.verify_reads || self.saw_invalid_data.load(Ordering::Relaxed) {
            verify_compressed_blob(zst, sha, Some(len), &mut Vec::new())?;
        } else if compressed_blob_size(zst, sha)? != len {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "store file truncated or incorrect size"));
        }
        Ok(())
    }

    /// [`Store::stage_output_with_policy`] for an output and the [`Part`] of
    /// it that is another output, both written in one pass over the stored
    /// file. Both digests are right, or neither file is there.
    #[cfg(windows)]
    pub fn stage_with_part(
        &self,
        (whole, whole_dest): (&Output, PathBuf),
        (part, offset, part_dest): (&Output, u64, PathBuf),
        bytes: &mut Vec<u8>,
    ) -> io::Result<(StagedOutput, StagedOutput)> {
        if !valid_blob_id(&whole.sha) || !valid_blob_id(&part.sha) {
            return Err(io::Error::other("bad blob name"));
        }
        let end = offset.checked_add(part.size).filter(|end| *end <= whole.size)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "a part reaches past the output that holds it"))?;
        let blob = self.blob_path(&whole.sha);
        self.check_parent(&blob)?;
        if self.keeps_compressed(&whole_dest) {
            self.note_project_volume(&whole_dest);
        }
        let (mut whole_staged, whole_file) = StagedOutput::create(whole_dest)?;
        let (mut part_staged, part_file) = StagedOutput::create(part_dest)?;
        let mut to = Split { whole: whole_file, part: part_file, range: offset..end, at: 0, hasher: blake3::Hasher::new() };
        self.stream_blob_to_file(&blob, &whole.sha, whole.size, &mut to, bytes)
            .and_then(|()| {
                if to.hasher.finalize().to_hex().as_str() == part.sha {
                    return Ok(());
                }
                Err(io::Error::new(io::ErrorKind::InvalidData, "a part does not match its hash"))
            })
            // Quarantines the file only if that one is damaged.
            .inspect_err(|e| self.on_read_failure(&whole.sha, e))?;
        whole_staged.finish_copy(to.whole, whole.size)?;
        part_staged.finish_copy(to.part, part.size)?;
        Ok((whole_staged, part_staged))
    }

    /// Whether the stored file of `whole` has the bytes of `part` at
    /// `offset`. Reads no further than their end: [`Store::verify`] hashes
    /// the whole file elsewhere.
    pub(super) fn verify_part(&self, whole: &Output, part: &Output, offset: u64) -> io::Result<()> {
        let blob = self.blob_path(&whole.sha);
        self.check_parent(&blob)?;
        let zst = self.compressed_blob_path(&whole.sha);
        let mut from = retry_raw_or_compressed(
            || Ok(Box::new(open_regular(&blob)?) as Box<dyn Read>),
            || {
                let mut decoder = zstd::stream::read::Decoder::new(open_regular(&zst)?)?;
                decoder.window_log_max(MAX_LOCAL_ZSTD_WINDOW_LOG)?;
                Ok(Box::new(decoder) as Box<dyn Read>)
            },
            cfg!(windows),
        )?;
        io::copy(&mut from.by_ref().take(offset), &mut io::sink())?;
        let mut hasher = blake3::Hasher::new();
        io::copy(&mut from.take(part.size), &mut hasher)?;
        if hasher.count() != part.size || hasher.finalize().to_hex().as_str() != part.sha {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "a part does not match its hash"));
        }
        Ok(())
    }
}

/// Gives the finished file `tmp` the name `zst`. Whether `tmp` is gone:
/// Windows refuses to rename a file that a virus scanner or an indexer holds
/// open, but not to link it, as raw files are published.
#[cfg(windows)]
fn publish_compressed(tmp: &Path, zst: &Path) -> io::Result<bool> {
    match fs::rename(tmp, zst) {
        Ok(()) => Ok(true),
        Err(e) => fs::hard_link(tmp, zst).map(|()| false).map_err(|_| e),
    }
}

/// Compresses `data` into `to`. Returns the file and its length.
#[cfg(windows)]
fn compress_bytes(data: &[u8], to: fs::File) -> io::Result<(fs::File, u64)> {
    let mut encoder = zstd::stream::write::Encoder::new(io::BufWriter::with_capacity(1 << 20, to), INGEST_ZSTD_LEVEL)?;
    // [`compressed_blob_size`] reads the length from the frame's header.
    encoder.set_pledged_src_size(Some(data.len() as u64))?;
    if data.len() >= LARGE_BLOB {
        // (The frame does not depend on how many threads there were.)
        encoder.multithread(std::thread::available_parallelism().map_or(1, |n| n.get().min(8) as u32))?;
    }
    encoder.write_all(data)?;
    let to = encoder.finish()?.into_inner().map_err(io::IntoInnerError::into_error)?;
    let len = to.metadata()?.len();
    Ok((to, len))
}

/// Writes a file, and `range` of it to a second one, hashing that range.
#[cfg(windows)]
struct Split {
    whole: fs::File,
    part: fs::File,
    range: std::ops::Range<u64>,
    at: u64,
    hasher: blake3::Hasher,
}

#[cfg(windows)]
impl Write for Split {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.whole.write_all(buf)?;
        let end = self.at + buf.len() as u64;
        let (from, to) = (self.range.start.max(self.at), self.range.end.min(end));
        if from < to {
            let shared = &buf[(from - self.at) as usize..(to - self.at) as usize];
            self.hasher.update(shared);
            self.part.write_all(shared)?;
        }
        self.at = end;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(windows)]
impl StagedOutput {
    /// A new, empty staging file beside `dest`.
    fn create(dest: PathBuf) -> io::Result<(Self, fs::File)> {
        loop {
            let tmp = temp_sibling(&dest);
            if tmp == dest {
                continue;
            }
            match with_parent(&tmp, || fs::File::create_new(&tmp)) {
                Ok(file) => return Ok((Self { tmp, dest, method: Method::Copy, published: false, verified_identity: None }, file)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// Records which file `to` is, once its bytes are verified.
    fn finish_copy(&mut self, to: fs::File, size: u64) -> io::Result<()> {
        touch_file_now(&to)?;
        drop(to);
        self.verified_identity = FileIdentity::from_path(&self.tmp).filter(|id| id.len == size);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
