//! What no build has used for a while. The time of a manifest is that of the
//! last hit on its unit ([`Store::touch`]), or of the build that stored it.
//!
//! - `store.max_age`: the automatic collection drops older units also in a
//!   store below `store.max_size`.
//! - Whenever it runs, it keeps the last few versions of a final link.
//! - Above a size limit, what no build used for [`UNUSED_AGE`] goes first
//!   ([`eviction_order`]), and `forge store status` says how much that is.
use super::*;
use std::collections::HashSet;

/// How long a unit has to go unused to be dead weight: above a size limit it
/// goes before any newer one, whatever it is.
pub const UNUSED_AGE: Duration = Duration::from_secs(7 * 86400);

/// How many versions of a final link the automatic collection leaves alone,
/// and how long each older one must have gone unused before it is dropped.
const KEPT_VERSIONS: usize = 3;
const OLD_VERSION_AGE: Duration = Duration::from_secs(24 * 3600);

/// `N[h|d|w]` (hours, days, weeks; days without a unit, fractions allowed).
pub fn parse_age(s: &str) -> Option<Duration> {
    let s = s.trim();
    let (num, secs) = match s.chars().last()? {
        'h' => (&s[..s.len() - 1], 3600.0),
        'd' => (&s[..s.len() - 1], 86400.0),
        'w' => (&s[..s.len() - 1], 7.0 * 86400.0),
        _ => (s, 86400.0),
    };
    let n: f64 = num.parse().ok()?;
    if n.is_sign_negative() {
        return None;
    }
    Duration::try_from_secs_f64(n * secs).ok()
}

/// A [`parse_age`] above 0 in whole seconds, as `store.max_age` keeps it.
pub fn parse_max_age(s: &str) -> Option<Duration> {
    let secs = parse_age(s)?.as_secs_f64().round() as u64;
    (secs > 0).then(|| Duration::from_secs(secs))
}

/// A [`parse_max_age`] spelling of `age`, which is in whole seconds.
pub fn format_age(age: Duration) -> String {
    let secs = age.as_secs();
    if secs.is_multiple_of(86400) { format!("{}d", secs / 86400) } else { format!("{}h", secs as f64 / 3600.0) }
}

/// How long before `now` something was used. A time ahead of the clock is now.
fn age(used: SystemTime, now: SystemTime) -> Duration {
    now.duration_since(used).unwrap_or(Duration::ZERO)
}

/// The order in which a store above its size limit loses its entries, lowest
/// first: what was not used for [`UNUSED_AGE`], whatever it is; then final
/// links, which a later build can link again from the libraries still stored;
/// then the rest. Each group least recently used first.
pub(super) fn eviction_order(final_link: bool, used: SystemTime, now: SystemTime) -> (u8, SystemTime) {
    let group = match (age(used, now) >= UNUSED_AGE, final_link) {
        (true, _) => 0,
        (false, true) => 1,
        (false, false) => 2,
    };
    (group, used)
}

/// Whether Cargo put its hash of the package, the profile, the target and
/// the features in a file name: `app-0123456789abcdef.exe`.
pub(crate) fn has_cargo_hash(name: &str) -> bool {
    name.split('.')
        .next()
        .and_then(|stem| stem.rsplit_once('-'))
        .is_some_and(|(_, hash)| hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// What a final link is a version of: its crate, its files, its root source
/// file (rustc names that one first), and (when the output names omit Cargo's
/// hash) Cargo's `-C metadata` identifier.
#[derive(PartialEq, Eq, Hash)]
pub(super) struct FinalArtifact {
    crate_name: String,
    files: Vec<String>,
    root: String,
    artifact_id: Option<String>,
}

impl FinalArtifact {
    /// `None` for a unit that is no final link, and for an unhashed binary
    /// without a recorded `artifact_id` (`app.exe` of an older manifest): the
    /// binaries of a debug and a release build, or of two projects, look the
    /// same then, and one is not an old version of the other.
    pub(super) fn of(m: &Manifest) -> Option<FinalArtifact> {
        if !m.final_link || m.outputs.is_empty() {
            return None;
        }
        let hashed = m.outputs.iter().all(|o| has_cargo_hash(&o.rel));
        if !hashed && m.artifact_id.is_none() {
            return None;
        }
        Some(FinalArtifact {
            crate_name: m.crate_name.clone(),
            files: m.outputs.iter().map(|o| o.rel.clone()).collect(),
            root: m.inputs.first()?.0.clone(),
            artifact_id: if hashed { None } else { m.artifact_id.clone() },
        })
    }
}

/// The old versions of whole-program `.o` files under `v2/lto/<deps>/`
/// (excluding `libraries/` and `wasm/`), by position, lowest first: not among
/// the [`KEPT_VERSIONS`] used last in their dependency generation, and not
/// used for [`OLD_VERSION_AGE`].
pub(super) fn old_lto_objects<'a>(objects: impl Iterator<Item = (&'a Path, SystemTime)>, now: SystemTime) -> Vec<usize> {
    let mut by_deps: HashMap<&'a OsStr, Vec<(SystemTime, usize)>> = HashMap::new();
    for (at, (path, used)) in objects.enumerate() {
        if !path.extension().is_some_and(|ext| ext == "o") {
            continue;
        }
        let Some(parent) = path.parent().and_then(Path::file_name) else { continue };
        let is_deps_key = parent
            .to_str()
            .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        if is_deps_key {
            by_deps.entry(parent).or_default().push((used, at));
        }
    }
    let mut old: Vec<usize> = by_deps
        .into_values()
        .flat_map(|mut items| {
            items.sort_unstable_by(|a, b| b.cmp(a));
            items.into_iter().skip(KEPT_VERSIONS)
        })
        .filter(|(used, _)| age(*used, now) >= OLD_VERSION_AGE)
        .map(|(_, at)| at)
        .collect();
    old.sort_unstable();
    old
}

/// The old versions among `units` (what each is a version of, and when it was
/// last used), by their position, lowest first: not one of the
/// [`KEPT_VERSIONS`] of its artifact used last, and not used for
/// [`OLD_VERSION_AGE`].
pub(super) fn old_versions<'a>(units: impl Iterator<Item = (Option<&'a FinalArtifact>, SystemTime)>, now: SystemTime) -> Vec<usize> {
    let mut versions: HashMap<&FinalArtifact, Vec<(SystemTime, usize)>> = HashMap::new();
    for (at, (artifact, used)) in units.enumerate() {
        if let Some(artifact) = artifact {
            versions.entry(artifact).or_default().push((used, at));
        }
    }
    let mut old: Vec<usize> = versions
        .into_values()
        .flat_map(|mut units| {
            units.sort_unstable_by(|a, b| b.cmp(a));
            units.into_iter().skip(KEPT_VERSIONS)
        })
        .filter(|(used, _)| age(*used, now) >= OLD_VERSION_AGE)
        .map(|(_, at)| at)
        .collect();
    old.sort_unstable();
    old
}

impl Store {
    /// The manifests of [`old_versions`]. Read without the store's lock: a
    /// hit may save one of them until a collection holds it.
    pub(super) fn old_version_manifests(&self, now: SystemTime) -> HashSet<PathBuf> {
        let units: Vec<_> = self.manifest_entries().filter_map(cache_file).collect();
        if !units.iter().any(|(_, _, used)| age(*used, now) >= OLD_VERSION_AGE) {
            return HashSet::new();
        }
        let artifacts: Vec<_> = units
            .iter()
            .map(|(path, _, _)| Manifest::parse(&read_manifest_text(path).ok()?).as_ref().and_then(FinalArtifact::of))
            .collect();
        let old = old_versions(artifacts.iter().map(Option::as_ref).zip(units.iter().map(|(_, _, used)| *used)), now);
        old.into_iter().map(|at| units[at].0.clone()).collect()
    }

    /// Whether there are whole-program `.o` files ready to retire under
    /// `v2/lto/<deps>/`.
    pub(super) fn has_old_lto_objects(&self, now: SystemTime) -> bool {
        let entries: Vec<_> = self.lto_objects().filter_map(cache_file).collect();
        if !entries.iter().any(|(_, _, used)| age(*used, now) >= OLD_VERSION_AGE) {
            return false;
        }
        !old_lto_objects(entries.iter().map(|(p, _, used)| (p.as_path(), *used)), now).is_empty()
    }

    /// Whether an automatic collection finds something to drop in a store
    /// below its size limit: an entry not used for `max_age`, or an old
    /// version of a final link or whole-program LTO object. Looks without the
    /// store's lock, as a unit compiled while a collection holds that is not stored.
    pub(super) fn has_unused(&self, max_age: Duration, now: SystemTime) -> bool {
        let quarantined = root_entries(&self.quarantine_dir()).into_iter().filter_map(|entry| fs::symlink_metadata(entry.path()).ok()?.modified().ok());
        self.manifest_entries()
            .chain(self.lto_objects())
            .filter_map(cache_file)
            .map(|(_, _, used)| used)
            .chain(quarantined)
            .any(|used| age(used, now) >= max_age)
            || !self.old_version_manifests(now).is_empty()
            || self.has_old_lto_objects(now)
    }

    /// How many units no build used for `limit`, and the bytes that go with
    /// them: their manifests, and the files that no other unit names.
    pub fn unused(&self, limit: Duration) -> (u64, u64) {
        let now = SystemTime::now();
        let (old, recent): (Vec<_>, Vec<_>) = self.manifest_entries().filter_map(cache_file).partition(|(_, _, used)| age(*used, now) >= limit);
        if old.is_empty() {
            return (0, 0);
        }
        let blobs = |units: &[(PathBuf, u64, SystemTime)]| -> HashSet<String> {
            units.iter().filter_map(|(path, _, _)| Manifest::parse(&read_manifest_text(path).ok()?)).flat_map(Manifest::into_blob_ids).collect()
        };
        let (dead, live) = (blobs(&old), blobs(&recent));
        let files: u64 = self
            .all_blobs()
            .filter(|entry| {
                entry.file_name().to_str().and_then(parse_blob_entry_name).is_some_and(|blob| dead.contains(blob.sha()) && !live.contains(blob.sha()))
            })
            .filter_map(|entry| entry_size(&entry))
            .sum();
        (old.len() as u64, old.iter().map(|(_, len, _)| len).sum::<u64>() + files)
    }
}
