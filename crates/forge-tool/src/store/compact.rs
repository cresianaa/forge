//! A smaller store on Windows volumes that cannot share blocks (NTFS), where
//! every output kept raw is a second full copy. An output enters the store as
//! `<sha>.zst` there, and a hit decodes it straight into the build directory:
//! no raw copy is written back to the store.
//!
//! `FORGE_STORE_COMPRESS=0` turns this off for what is stored from then on.
//! Where blocks can be shared, and on Unix, nothing changes: a raw blob costs
//! nothing while a build directory shares it.
use super::*;

/// What the first build pays for the smaller file. A higher level saves a few
/// percent more and takes several times as long.
#[cfg(windows)]
const INGEST_ZSTD_LEVEL: i32 = 1;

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

impl Store {
    /// Whether a hit on the output `path` reads it from `<sha>.zst`, and the
    /// store keeps no raw copy of it: only where that copy would be one more
    /// full file. Never for `.forge-lto`, which the plugin reads from
    /// `v2/blobs` itself.
    #[cfg(not(unix))]
    pub(crate) fn keeps_compressed(&self, path: &Path) -> bool {
        #[cfg(windows)]
        let copies = matches!(*self.store_volume.get_or_init(|| block_clone::path_volume(&self.root)), Some((_, false)));
        #[cfg(not(windows))]
        let copies = false;
        self.compress && copies && path.extension().is_none_or(|ext| !ext.eq_ignore_ascii_case("forge-lto"))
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
        match self.with_store_parent(&zst, || fs::rename(&tmp.path, &zst)) {
            Ok(()) => tmp.disarm(),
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
}

/// Compresses `data` into `to`. Returns the file and its length.
#[cfg(windows)]
fn compress_bytes(data: &[u8], to: fs::File) -> io::Result<(fs::File, u64)> {
    let mut encoder = zstd::stream::write::Encoder::new(io::BufWriter::with_capacity(1 << 20, to), INGEST_ZSTD_LEVEL)?;
    // [`compressed_blob_size`] reads the length from the frame's header.
    encoder.set_pledged_src_size(Some(data.len() as u64))?;
    encoder.write_all(data)?;
    let to = encoder.finish()?.into_inner().map_err(io::IntoInnerError::into_error)?;
    let len = to.metadata()?.len();
    Ok((to, len))
}

#[cfg(all(test, windows))]
mod tests;
