//! Finds the functions an executable is made of on every thread, ahead of
//! rustc.
//!
//! rustc's collector (`rustc_monomorphize::collector`) walks the graph of
//! monomorphized functions in parallel, but a thread per root: in an
//! executable nearly everything is reached from `main`, so one thread walks
//! it all, for longer than any other phase of the frontend. What takes the
//! time is the query for what each function uses (`items_of_instance`), which
//! rustc keeps. So the same graph is walked here first, from `main`, by all
//! the threads, only to have the queries answered: the collector then makes
//! the walk that counts, over answers that are already there. It finds the
//! same functions in the same order, whatever was or was not seen here.
//!
//! Queries report errors (a `const` assertion that fails for one instance),
//! so nothing is asked here that the collector would not ask: a function is
//! only visited when the collector will visit it, in the mode it will.
//!
//! `FORGE_NO_MONO_AHEAD=1` leaves the walk to the collector.

use std::collections::VecDeque;
use std::hash::{BuildHasher, BuildHasherDefault};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rustc_data_structures::fx::{FxHashSet, FxHasher};
use rustc_data_structures::sync::{DynSend, DynSync, is_dyn_thread_safe, par_for_each_in};
use rustc_hir::def_id::DefId;
use rustc_middle::mono::{CollectionMode, MonoItem};
use rustc_middle::ty::{Instance, TyCtxt};
use rustc_span::{DUMMY_SP, Span};

/// How often the way to a function may go through instances of one generic
/// function. A function that instantiates itself with ever larger types has
/// no last instance: the collector says so, after its own much deeper walk
/// (which also makes the ones left out here for this).
const MAX_NESTED: usize = 8;

/// How many functions a thread visits before it shares what it found.
const VISIT_CHUNK: usize = 64;

/// The way from `main` to a function: the generic functions on it.
struct Way {
    def: DefId,
    from: Option<Arc<Way>>,
}

/// A function to visit, and the first place seen that uses it.
#[derive(Clone)]
struct Visit<'tcx> {
    instance: Instance<'tcx>,
    span: Span,
    from: Option<Arc<Way>>,
}

/// A set of functions that threads add to at once.
struct Seen<'tcx> {
    shards: [Mutex<FxHashSet<Instance<'tcx>>>; 64],
}

impl<'tcx> Seen<'tcx> {
    fn new() -> Self {
        Self { shards: std::array::from_fn(|_| Mutex::default()) }
    }

    fn shard(&self, instance: Instance<'tcx>) -> &Mutex<FxHashSet<Instance<'tcx>>> {
        // (Not the bits the set itself goes by.)
        let hash = BuildHasherDefault::<FxHasher>::default().hash_one(instance);
        &self.shards[(hash >> 40) as usize % self.shards.len()]
    }

    fn insert(&self, instance: Instance<'tcx>) -> bool {
        self.shard(instance).lock().unwrap().insert(instance)
    }

    fn contains(&self, instance: Instance<'tcx>) -> bool {
        self.shard(instance).lock().unwrap().contains(&instance)
    }

    fn len(&self) -> usize {
        self.shards.iter().map(|s| s.lock().unwrap().len()).sum()
    }
}

/// What the collector will ask of `visit` in `mode`: the functions it uses,
/// and those it mentions.
fn items_of<'tcx>(tcx: TyCtxt<'tcx>, visit: &Visit<'tcx>, mode: CollectionMode) -> [Vec<Visit<'tcx>>; 2] {
    let Visit { instance, span, ref from } = *visit;
    let def = instance.def_id();
    if std::iter::successors(from.as_deref(), |w| w.from.as_deref()).filter(|w| w.def == def).count() >= MAX_NESTED {
        return Default::default();
    }
    let errors = tcx.dcx().err_count_on_current_thread();
    let items = tcx.items_of_instance((instance, mode));
    // The collector adds this note to the errors of a query it was the first
    // to make.
    let item = MonoItem::Fn(instance);
    if tcx.dcx().err_count_on_current_thread() > errors && item.is_generic_fn() && item.is_user_defined() {
        tcx.dcx().span_note(span, format!("the above error was encountered while instantiating `fn {instance}`"));
    }
    // (An error here is one the collector reports.)
    let Ok((used, mentioned)) = items else { return Default::default() };
    let way = Arc::new(Way { def, from: from.clone() });
    [used, mentioned].map(|items| {
        let functions = items.iter().filter_map(|item| match item.node {
            MonoItem::Fn(instance) => Some(Visit { instance, span: item.span, from: Some(way.clone()) }),
            _ => None,
        });
        functions.collect()
    })
}

/// Visits everything reached from `visits` on the threads of the frontend.
/// `visit` returns the functions to visit next.
fn walk<'tcx>(mut visits: Vec<Visit<'tcx>>, visit: impl Fn(Visit<'tcx>) -> Vec<Visit<'tcx>> + DynSync + DynSend) {
    while !visits.is_empty() {
        let next = Mutex::new(Vec::new());
        par_for_each_in(&visits[..], |first| {
            let mut queue = VecDeque::from([first.clone()]);
            for _ in 0..VISIT_CHUNK {
                let Some(v) = queue.pop_front() else { return };
                queue.extend(visit(v));
            }
            next.lock().unwrap().extend(queue);
        });
        visits = next.into_inner().unwrap();
    }
}

/// Has the queries of the collector answered for what `main` reaches.
pub(crate) fn run<'tcx>(tcx: TyCtxt<'tcx>) {
    // (Under incremental compilation, the order of the queries is recorded.)
    if !is_dyn_thread_safe() || tcx.dep_graph.is_fully_enabled() || crate::env_flag("FORGE_NO_MONO_AHEAD") {
        return;
    }
    let Some((main, _)) = tcx.entry_fn(()) else { return };
    if !main.is_local() || tcx.generics_of(main).requires_monomorphization(tcx) {
        return;
    }
    let t0 = Instant::now();
    let main = Visit { instance: Instance::mono(tcx, main), span: DUMMY_SP, from: None };
    let used = Seen::new();
    used.insert(main.instance);
    let mentioned = Mutex::new(Vec::new());
    walk(vec![main], |v| {
        let [mut uses, mentions] = items_of(tcx, &v, CollectionMode::UsedItems);
        mentioned.lock().unwrap().extend(mentions);
        uses.retain(|u| used.insert(u.instance));
        uses
    });
    // What is mentioned and not used is only checked. Known now that every
    // used function is.
    let checked = Seen::new();
    let unused = |v: &Visit<'tcx>| !used.contains(v.instance) && checked.insert(v.instance);
    let mut mentioned = mentioned.into_inner().unwrap();
    mentioned.retain(unused);
    walk(mentioned, |v| {
        let [_, mut mentions] = items_of(tcx, &v, CollectionMode::MentionedItems);
        mentions.retain(unused);
        mentions
    });
    if forge_ir::time::enabled() {
        forge_ir::time::print(format_args!("found {} functions used and {} mentioned from main in {:?}", used.len(), checked.len(), t0.elapsed()));
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::process::Command;

    /// `mono_ahead` only has rustc's queries answered early: the object, and what
    /// is reported for a program with an error in one instance of a function, are
    /// those of a build without it.
    #[test]
    fn finding_the_functions_ahead_changes_no_object_and_no_error() {
        let lib_name = format!("{}rustc_codegen_forge{}", std::env::consts::DLL_PREFIX, std::env::consts::DLL_SUFFIX);
        let plugin = std::env::var_os("FORGE_BACKEND").map(PathBuf::from).or_else(|| {
            let exe = std::env::current_exe().ok()?;
            exe.ancestors().take(6).map(|d| d.join(&lib_name)).find(|p| p.is_file())
        });
        let Some(plugin) = plugin.filter(|p| p.is_file()) else {
            eprintln!("skipped: {lib_name} not built yet");
            return;
        };
        let dir = std::env::temp_dir().join(format!("forge-mono-ahead-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let compile = |src: &str, ahead: bool| {
            std::fs::write(dir.join("main.rs"), src).unwrap();
            let object = dir.join("main.o");
            let _ = std::fs::remove_file(&object);
            let mut cmd = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()));
            // (In `dir`: rustc writes the full names of long types to files.)
            cmd.current_dir(&dir).env("RUSTC_BOOTSTRAP", "1").env("FORGE_NO_LLVM_FALLBACK", "1").env("FORGE_TIME", "1").env_remove("FORGE_NO_MONO_AHEAD");
            if !ahead {
                cmd.env("FORGE_NO_MONO_AHEAD", "1");
            }
            let out = cmd
                .arg(format!("-Zcodegen-backend={}", plugin.display()))
                .args(["--edition=2024", "-Copt-level=2", "-Zthreads=4", "-Ccodegen-units=1", "--emit=obj", "-o", "main.o", "main.rs"])
                .output()
                .unwrap();
            let stderr = String::from_utf8(out.stderr).unwrap();
            assert_eq!(stderr.contains("functions used and"), ahead, "{stderr}");
            // (The files with those names are numbered at random.)
            let ours = |l: &&str| !l.starts_with("[forge]") && !l.contains(".long-type-");
            let report: Vec<String> = stderr.lines().filter(ours).map(str::to_string).collect();
            (std::fs::read(&object).ok(), report)
        };
        let same = |src: &str| {
            let (ahead, plain) = (compile(src, true), compile(src, false));
            assert_eq!(ahead.1, plain.1);
            assert!(ahead.0 == plain.0, "the objects differ");
            ahead
        };

        // Reached by a call, a vtable, a function pointer in a constant and in a
        // static, a drop, a closure.
        let (object, report) = same(
            r#"
use std::collections::BTreeMap;
trait Shape { fn area(&self) -> u64; fn twice(&self) -> u64 { 2 * self.area() } }
struct Sq<const N: usize>([u8; N]);
impl<const N: usize> Shape for Sq<N> { fn area(&self) -> u64 { (N * N) as u64 + u64::from(self.0[0]) } }
impl<const N: usize> Drop for Sq<N> { fn drop(&mut self) { println!("drop {N}"); } }
fn id<T: Copy>(t: T) -> T { std::hint::black_box(t) }
const TABLE: [fn(u32) -> u32; 2] = [id::<u32>, |x| x + 1];
static LATER: fn(u8) -> u8 = id::<u8>;
fn main() {
    let shapes: Vec<Box<dyn Shape>> = vec![Box::new(Sq([1; 3])), Box::new(Sq([2; 4]))];
    let mut sums = BTreeMap::new();
    for (k, s) in shapes.iter().enumerate() { *sums.entry(k % 2).or_insert(0) += s.twice(); }
    println!("{sums:?} {} {}", TABLE[1](TABLE[0](4)), LATER(7));
}
"#,
        );
        assert!(object.is_some(), "{report:#?}");

        // One instance's constant fails: rustc notes which.
        let (object, report) = same(
            r#"
struct NonZero<const N: usize>;
impl<const N: usize> NonZero<N> { const OK: () = assert!(N > 0, "zero"); }
#[inline(never)]
fn take<const N: usize>() -> usize { let () = NonZero::<N>::OK; N }
fn main() { println!("{}", take::<1>() + take::<0>()); }
"#,
        );
        assert!(object.is_none());
        let report = report.join("\n");
        assert!(report.contains("zero") && report.contains("while instantiating `fn take::<0>`"), "{report}");

        // No last instance.
        let (object, report) = same(
            r#"
#[inline(never)]
fn grow<T: std::fmt::Debug>(n: u32, t: T) { if n > 0 { grow(n - 1, (t, n)) } else { println!("{t:?}") } }
fn main() { grow(std::env::args().count() as u32, ()); }
"#,
        );
        assert!(object.is_none());
        assert!(report.join("\n").contains("recursion limit while instantiating"), "{report:#?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
