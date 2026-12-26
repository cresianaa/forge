use super::*;
use crate::store::tests::incompressible_bytes;

#[cfg(windows)]
mod windows {
    use super::*;

    struct Fixture {
        dir: PathBuf,
        store: Store,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn text(len: usize, seed: usize) -> Vec<u8> {
        (0..len).map(|i| ((i / 17 + seed * 31) & 0xff) as u8).collect()
    }

    impl Fixture {
        /// `None` on a volume that shares blocks, where nothing here applies.
        fn new(name: &str) -> Option<Self> {
            let dir = test_dir(name);
            let mut store = Store::open(&dir.join("store")).unwrap();
            store.compress = true;
            store.keeps_compressed(Path::new("x")).then_some(Self { dir, store })
        }

        /// Another process on the same store.
        fn again(&self) -> Store {
            let mut store = Store::new(&self.dir.join("store"));
            store.compress = true;
            store
        }

        fn ingest(&self, name: &str, bytes: &[u8]) -> Output {
            let file = self.dir.join(name);
            fs::write(&file, bytes).unwrap();
            assert_eq!(self.store.ingest_hashed_file(&file, &HashedBytes::new(bytes.to_vec())).unwrap(), Method::Copy);
            Output { rel: name.into(), sha: hash::hex_of(bytes), size: bytes.len() as u64, exec: false }
        }

        fn restore(&self, store: &Store, o: &Output) -> io::Result<Vec<u8>> {
            let dest = self.dir.join("target").join(&o.rel);
            let _ = fs::remove_file(&dest);
            store.stage_output(o, dest.clone(), &mut Vec::new())?.publish()?;
            fs::read(dest)
        }

        /// Whether the store has the raw file of `o`, and the compressed one.
        fn files(&self, o: &Output) -> (bool, bool) {
            (self.store.blob_path(&o.sha).exists(), self.store.compressed_blob_path(&o.sha).exists())
        }

        fn assert_nothing_staged(&self) {
            assert_eq!(fs::read_dir(self.store.root.join("tmp")).unwrap().count(), 0);
            let mut target = fs::read_dir(self.dir.join("target")).into_iter().flatten().flatten();
            assert!(!target.any(|e| e.file_name().to_string_lossy().starts_with(".forge-tmp")));
        }
    }

    #[test]
    fn a_hit_reads_the_compressed_file_and_leaves_no_raw_one() {
        let Some(f) = Fixture::new("compact-round-trip") else { return };
        let bytes = text(300_000, 1);
        let o = f.ingest("a.exe", &bytes);
        assert_eq!(f.files(&o), (false, true));
        let zst_len = fs::metadata(f.store.compressed_blob_path(&o.sha)).unwrap().len();
        assert!(zst_len < 30_000, "{zst_len}");
        // The same way from a file nobody kept in memory.
        let from_file = f.dir.join("b.exe");
        let other = text(300_000, 2);
        fs::write(&from_file, &other).unwrap();
        f.store.ingest_file(&from_file, &hash::hex_of(&other)).unwrap();
        assert_eq!((f.store.blob_size(&hash::hex_of(&other)), f.store.blob_size(&o.sha)), (Some(300_000), Some(300_000)));

        for _ in 0..2 {
            assert_eq!(f.restore(&f.again(), &o).unwrap(), bytes);
            assert_eq!(f.files(&o), (false, true), "the hit wrote a raw copy");
        }
        // Stored again, by a build or as a message: still one file.
        assert_eq!(f.ingest("a.exe", &bytes), o);
        assert_eq!(f.store.ingest_bytes(&bytes).unwrap(), o.sha);
        assert_eq!(f.files(&o), (false, true));
        assert!(f.store.has_blob(&o.sha, Some(o.size)) && f.store.read_blob(&o.sha).unwrap() == bytes);

        let st = f.store.status();
        assert_eq!((st.blobs, st.compressed_blobs), (2, 2));
        assert!(st.blob_bytes < 60_000);
        assert!(f.store.verify(true).problems.is_empty());
        f.assert_nothing_staged();
    }

    #[test]
    fn small_incompressible_and_plugin_files_stay_raw() {
        let Some(f) = Fixture::new("compact-raw") else { return };
        for (name, bytes) in [("small", text(4095, 1)), ("noise", incompressible_bytes(100_000, 1)), ("libx.forge-lto", text(100_000, 2))] {
            let o = f.ingest(name, &bytes);
            assert_eq!(f.files(&o), (true, false), "{name}");
            assert_eq!(f.restore(&f.store, &o).unwrap(), bytes);
        }
        // The plugin looks for the raw file: a hit on a sidecar that `gc`
        // compressed puts it back, and so does storing it again.
        let sidecar = Output { rel: "libx.forge-lto".into(), sha: hash::hex_of(&text(100_000, 2)), size: 100_000, exec: false };
        let compress = || {
            let raw = f.store.blob_path(&sidecar.sha);
            fs::write(f.store.compressed_blob_path(&sidecar.sha), zstd::bulk::compress(&fs::read(&raw).unwrap(), 1).unwrap()).unwrap();
            fs::remove_file(raw).unwrap();
        };
        compress();
        assert_eq!(f.restore(&f.store, &sidecar).unwrap(), text(100_000, 2));
        assert_eq!(f.files(&sidecar), (true, false));
        compress();
        f.ingest("libx.forge-lto", &text(100_000, 2));
        assert_eq!(f.files(&sidecar), (true, false));
        f.assert_nothing_staged();
    }

    #[test]
    fn a_file_that_changed_since_it_was_hashed_is_not_stored() {
        let Some(f) = Fixture::new("compact-changed") else { return };
        let file = f.dir.join("a.exe");
        fs::write(&file, text(50_000, 1)).unwrap();
        let sha = hash::hex_of(&text(50_000, 2));
        assert_eq!(f.store.ingest_file(&file, &sha).unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(!f.store.has_blob(&sha, None));
        f.assert_nothing_staged();
    }

    /// Stores written with `FORGE_STORE_COMPRESS=0`, or by an older Forge.
    #[test]
    fn raw_and_compressed_files_live_side_by_side() {
        let Some(mut f) = Fixture::new("compact-mixed") else { return };
        f.store.compress = false;
        let old = f.ingest("old.dll", &text(100_000, 1));
        assert_eq!(f.files(&old), (true, false));
        f.store.compress = true;
        let new = f.ingest("new.dll", &text(100_000, 2));
        // A good raw file is used as it is.
        f.ingest("old.dll", &text(100_000, 1));
        assert_eq!((f.files(&old), f.files(&new)), ((true, false), (false, true)));
        for (o, seed) in [(&old, 1), (&new, 2)] {
            assert_eq!(f.restore(&f.store, o).unwrap(), text(100_000, seed));
        }
        // A damaged one hides `<sha>.zst` from every reader: replaced.
        fs::write(f.store.blob_path(&old.sha), b"cut").unwrap();
        assert!(f.restore(&f.store, &old).is_err());
        f.ingest("old.dll", &text(100_000, 1));
        assert_eq!(f.restore(&f.again(), &old).unwrap(), text(100_000, 1));

        // The size budget counts what is on disk.
        let stderr = f.store.ingest_replay(b"").unwrap();
        for (k1, o) in [("a", &old), ("b", &new)] {
            let m = Manifest { outputs: vec![o.clone()], stderr: stderr.clone(), ..Manifest::default() };
            f.store.write_manifest(&k1.repeat(64), &"1".repeat(64), &m).unwrap();
        }
        let budget = f.store.status().bytes();
        assert!((100_000..115_000).contains(&budget), "{budget}");
        let r = f.store.gc(&GcOpts { older_than: None, max_bytes: Some(budget), all: false }).unwrap();
        assert_eq!((r.units_removed, r.blobs_removed, r.bytes_left), (0, 0, budget));
        assert!(f.store.verify(true).problems.is_empty());
        // Turned off, a hit brings the raw file back, as before.
        f.store.compress = false;
        assert_eq!(f.restore(&f.store, &new).unwrap(), text(100_000, 2));
        assert_eq!(f.files(&new), (true, false));
    }

    #[test]
    fn a_damaged_compressed_file_is_a_miss_that_the_rebuild_repairs() {
        let Some(f) = Fixture::new("compact-damaged") else { return };
        let bytes = [text(100_000, 1), incompressible_bytes(20_000, 1)].concat();
        let o = f.ingest("a.exe", &bytes);
        let zst = f.store.compressed_blob_path(&o.sha);
        let good = fs::read(&zst).unwrap();
        let mut flipped = good.clone();
        let middle = flipped.len() / 2;
        flipped[middle] ^= 0x10;
        for bad in [flipped, good[..good.len() - 7].to_vec(), Vec::new(), b"no frame".to_vec(), zstd::bulk::compress(b"other", 1).unwrap()] {
            fs::write(&zst, &bad).unwrap();
            assert_eq!(f.store.verify(true).blobs_bad, 1);
            let build = f.again();
            assert_eq!(f.restore(&build, &o).unwrap_err().kind(), io::ErrorKind::InvalidData);
            assert!(!f.dir.join("target/a.exe").exists());
            f.assert_nothing_staged();
            // The build that missed compiles the unit and stores it.
            build.ingest_hashed_file(&f.dir.join("a.exe"), &HashedBytes::new(bytes.clone())).unwrap();
            assert_eq!(f.files(&o), (false, true));
            assert_eq!(f.restore(&f.again(), &o).unwrap(), bytes);
        }
    }

    /// Builds that store the same outputs at once, hits on them, and
    /// collections that take them away in between: a hit has the right bytes
    /// or finds nothing.
    #[test]
    fn concurrent_builds_hits_and_collections_never_mix_up_a_file() {
        let Some(f) = Fixture::new("compact-race") else { return };
        let contents: Vec<Vec<u8>> = (0..3).map(|seed| text(200_000 + seed, seed)).collect();
        let outputs: Vec<Output> = contents.iter().enumerate().map(|(i, bytes)| {
            fs::write(f.dir.join(format!("{i}.exe")), bytes).unwrap();
            Output { rel: format!("{i}.exe"), sha: hash::hex_of(bytes), size: bytes.len() as u64, exec: false }
        }).collect();
        let (stored, restored) = (AtomicU64::new(0), AtomicU64::new(0));
        // Builds hold the lock nearly all the time: they let a collection in.
        let (collecting, stop) = (AtomicBool::new(false), AtomicBool::new(false));
        std::thread::scope(|s| {
            for w in 0..4 {
                let (f, outputs, contents, stored, collecting, stop) = (&f, &outputs, &contents, &stored, &collecting, &stop);
                s.spawn(move || {
                    let store = f.again();
                    for i in (w..).take_while(|_| !stop.load(Ordering::Relaxed)) {
                        let (o, bytes) = (&outputs[i % 3], &contents[i % 3]);
                        let lock = if collecting.load(Ordering::Relaxed) { None } else { store.write_lock().unwrap() };
                        let Some(_lock) = lock else {
                            std::thread::sleep(Duration::from_millis(1));
                            continue;
                        };
                        let file = f.dir.join(&o.rel);
                        if w % 2 == 0 {
                            store.ingest_file(&file, &o.sha).unwrap();
                        } else {
                            store.ingest_hashed_file(&file, &HashedBytes::new(bytes.clone())).unwrap();
                        }
                        // No collection runs while the lock is held.
                        assert!(store.has_blob(&o.sha, Some(o.size)));
                        stored.fetch_add(1, Ordering::Relaxed);
                    }
                });
            }
            for r in 0..3 {
                let (f, outputs, contents, restored, stop) = (&f, &outputs, &contents, &restored, &stop);
                s.spawn(move || {
                    let store = f.again();
                    for i in (r..).take_while(|_| !stop.load(Ordering::Relaxed)) {
                        let o = &outputs[i % 3];
                        let dest = f.dir.join(format!("target-{r}")).join(&o.rel);
                        match store.stage_output(o, dest.clone(), &mut Vec::new()) {
                            Ok(staged) => {
                                staged.publish().unwrap();
                                assert!(fs::read(&dest).unwrap() == contents[i % 3]);
                                restored.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(e) => assert!(is_missing_or_win_delete_pending(&e), "{e}"),
                        }
                    }
                });
            }
            let store = f.again();
            let deadline = Instant::now() + Duration::from_secs(60);
            let mut collections = 0;
            // No manifest names the files: each collection takes them all.
            while collections < 20 || stored.load(Ordering::Relaxed) < 200 || restored.load(Ordering::Relaxed) < 50 {
                if Instant::now() > deadline {
                    stop.store(true, Ordering::Relaxed);
                    panic!("{collections} collections, {stored:?} stored, {restored:?} restored");
                }
                collecting.store(true, Ordering::Relaxed);
                store.gc(&GcOpts { older_than: None, max_bytes: None, all: false }).unwrap();
                collecting.store(false, Ordering::Relaxed);
                collections += 1;
                std::thread::sleep(Duration::from_millis(10));
            }
            stop.store(true, Ordering::Relaxed);
        });
        for (o, bytes) in outputs.iter().zip(&contents) {
            f.store.ingest_hashed_file(&f.dir.join(&o.rel), &HashedBytes::new(bytes.clone())).unwrap();
            assert_eq!(f.files(o), (false, true));
        }
        assert!(f.store.verify(true).problems.is_empty());
        f.assert_nothing_staged();
    }

    /// `compact /c` on the store's folder gives every new file the
    /// attribute; a compressed one must not have it.
    #[test]
    fn compressed_files_do_not_inherit_ntfs_compression() {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_COMPRESSED: u32 = 0x800;
        let Some(f) = Fixture::new("compact-ntfs") else { return };
        let marked = std::process::Command::new("compact").arg("/c").arg(f.store.root.join("tmp")).output().unwrap();
        let attributes = |path: PathBuf| fs::metadata(path).unwrap().file_attributes() & FILE_ATTRIBUTE_COMPRESSED;
        if !marked.status.success() || attributes(f.store.root.join("tmp")) == 0 {
            return;
        }
        let raw = f.ingest("noise", &incompressible_bytes(100_000, 1));
        assert_ne!(attributes(f.store.blob_path(&raw.sha)), 0, "the folder's attribute is inherited");
        let o = f.ingest("a.exe", &text(100_000, 1));
        assert_eq!(attributes(f.store.compressed_blob_path(&o.sha)), 0);
    }

    /// What a file takes up on disk, NTFS compression included.
    fn allocated(path: &Path) -> u64 {
        use std::os::windows::ffi::OsStrExt;
        unsafe extern "system" {
            fn GetCompressedFileSizeW(name: *const u16, high: *mut u32) -> u32;
        }
        let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut high = 0;
        // SAFETY: the name ends with a zero and `high` outlives the call.
        let low = unsafe { GetCompressedFileSizeW(name.as_ptr(), &mut high) };
        (u64::from(high) << 32 | u64::from(low)).next_multiple_of(4096)
    }

    /// The CPU time this process has used, in milliseconds. Unlike the clock
    /// it says little about what else the machine is doing.
    fn cpu_ms() -> u64 {
        use std::ffi::c_void;
        unsafe extern "system" {
            fn GetCurrentProcess() -> *mut c_void;
            fn GetProcessTimes(process: *mut c_void, created: *mut u64, exited: *mut u64, kernel: *mut u64, user: *mut u64) -> i32;
        }
        let mut times = [0u64; 4];
        let [created, exited, kernel, user] = &mut times;
        // SAFETY: four FILETIMEs, each the size of a u64, and the handle of
        // this process, which needs no closing.
        assert_ne!(unsafe { GetProcessTimes(GetCurrentProcess(), created, exited, kernel, user) }, 0);
        (times[2] + times[3]) / 10_000
    }

    /// Stores the units of a real store both ways, compressed and with
    /// `FORGE_STORE_COMPRESS=0`, and times hits on them, eight units at once
    /// and each unit as the wrapper restores it. The two ways alternate.
    /// `FORGE_BENCH_NTFS`: with the NTFS compression attribute on the stores.
    #[test]
    #[ignore = "reads the store in FORGE_BENCH_STORE and writes gigabytes to FORGE_BENCH_DIR"]
    fn measure_hits_on_real_units() {
        let var = |name: &str| PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("{name} is not set")));
        let (source, dir) = (Store::new(&var("FORGE_BENCH_STORE")), var("FORGE_BENCH_DIR"));
        let rounds = std::env::var("FORGE_BENCH_ROUNDS").map_or(5, |n| n.parse().unwrap());
        let mut units: Vec<(PathBuf, Manifest)> = source.all_manifest_entries().unwrap().into_iter()
            .filter_map(|(path, _, _)| Some((path.clone(), Manifest::parse(&read_manifest_text(&path).ok()?)?)))
            .filter(|(_, m)| m.outputs.iter().all(|o| source.blob_path(&o.sha).is_file()))
            .collect();
        let bytes = |m: &Manifest| m.outputs.iter().map(|o| o.size).sum::<u64>();
        units.sort_by_key(|(_, m)| std::cmp::Reverse(bytes(m)));
        let largest: Vec<Manifest> = units.iter().take(20).map(|(_, m)| m.clone()).collect();
        // The names are digests: any order of them is a random one.
        units.sort_by(|a, b| a.0.file_name().cmp(&b.0.file_name()));
        let random: Vec<Manifest> = units.into_iter().take(200).map(|(_, m)| m).collect();
        for (what, units) in [("20 largest", largest), ("200 random", random)] {
            let mut sides = [false, true].map(|compress| {
                let root = dir.join(format!("{}-{compress}", units.len()));
                fs::create_dir(&root).unwrap();
                if std::env::var_os("FORGE_BENCH_NTFS").is_some() {
                    assert!(std::process::Command::new("compact").arg("/c").arg(&root).output().unwrap().status.success());
                }
                let open = |compress| {
                    let mut store = Store::open(&root).unwrap();
                    store.compress = compress;
                    store
                };
                let (store, raw) = (open(compress), open(false));
                assert_eq!(store.keeps_compressed(Path::new("x")), compress);
                let started = Instant::now();
                let units: Vec<Manifest> = units.iter().map(|m| {
                    let file = |o: &Output| source.blob_path(&o.sha);
                    for o in &m.outputs {
                        let to = if o.rel.ends_with(".forge-lto") { &raw } else { &store };
                        to.ingest_file(&file(o), &o.sha).unwrap();
                    }
                    m.clone()
                }).collect();
                let stored = started.elapsed();
                let files: Vec<PathBuf> = store.all_blobs().map(|e| e.path()).collect();
                let size: u64 = files.iter().map(|p| fs::metadata(p).unwrap().len()).sum();
                println!(
                    "{what}, compressed {compress}: {} MB of outputs, {} files, {} MB, {} MB on disk, stored in {} ms",
                    units.iter().map(bytes).sum::<u64>() / 1_000_000, files.len(), size / 1_000_000,
                    files.iter().map(|p| allocated(p)).sum::<u64>() / 1_000_000, stored.as_millis(),
                );
                (store, units, Vec::new())
            });
            for round in 0..rounds * 2 {
                let side = &mut sides[usize::from([false, true, true, false][round % 4])];
                let (store, units, times) = (&side.0, &side.1, &mut side.2);
                let target = dir.join("target");
                let next = AtomicU64::new(0);
                std::thread::sleep(Duration::from_millis(200));
                let (started, cpu) = (Instant::now(), cpu_ms());
                std::thread::scope(|s| {
                    for _ in 0..8 {
                        s.spawn(|| {
                            while let Some(m) = units.get(next.fetch_add(1, Ordering::Relaxed) as usize) {
                                let out = target.join(TMP_COUNTER.fetch_add(1, Ordering::Relaxed).to_string());
                                let stage = |o: &Output| store.stage_output(o, out.join(&o.rel), &mut Vec::new()).unwrap();
                                let staged: Vec<StagedOutput> = if m.outputs.len() >= 2 && bytes(m) >= 256 * 1024 {
                                    std::thread::scope(|s| {
                                        let files: Vec<_> = m.outputs.iter().map(|o| s.spawn(|| stage(o))).collect();
                                        files.into_iter().map(|f| f.join().unwrap()).collect()
                                    })
                                } else {
                                    m.outputs.iter().map(stage).collect()
                                };
                                for file in staged {
                                    file.publish_with_identity().unwrap();
                                }
                            }
                        });
                    }
                });
                times.push((started.elapsed().as_millis() as u64, cpu_ms() - cpu));
                fs::remove_dir_all(&target).unwrap();
            }
            for (compress, (store, _, times)) in [false, true].into_iter().zip(&mut sides) {
                let (mut wall, mut cpu): (Vec<u64>, Vec<u64>) = times.drain(..).unzip();
                wall.sort_unstable();
                cpu.sort_unstable();
                println!("{what}, compressed {compress}: median {} ms of {wall:?}, CPU {} ms of {cpu:?}", wall[wall.len() / 2], cpu[cpu.len() / 2]);
                fs::remove_dir_all(store.root.parent().unwrap()).unwrap();
            }
        }
    }
}
