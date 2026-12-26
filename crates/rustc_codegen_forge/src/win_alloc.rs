//! mimalloc in place of the Windows heap, for the whole rustc process.
//!
//! rustc brings an allocator of its own on Linux and macOS, not on Windows:
//! there, every `Box` and `Vec` of rustc and of this plugin is a block of
//! the process heap, whose lock the worker threads of the backend queue at.
//! Half of the processor time of a whole-program step went to that heap,
//! most of it to freeing function bodies.
//!
//! The plugin cannot name another allocator the usual way
//! (`#[global_allocator]`): it is linked to `rustc_driver`, shares its
//! `__rust_alloc`, and hands memory to rustc and takes memory from it. So
//! the change is made where both meet: the three heap functions
//! `rustc_driver` imports are replaced in its import table (of this process,
//! in memory) by the ones below. Blocks made before that, or by anything
//! else on the process heap, stay blocks of that heap: a block is freed and
//! resized by the allocator that made it.
//!
//! What Windows is given to keep and to free later must come from its own
//! heap. rustc hands over no such block: `std` and rustc only lend strings to
//! Windows, and what Windows allocates it is asked to free.
//!
//! For MinGW only: there, mimalloc has no hooks of its own (see
//! [`on_thread_event`]).
//!
//! `FORGE_NO_MIMALLOC=1` leaves the process heap in place. What is compiled
//! does not depend on it.

use std::ffi::{CStr, c_void};
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

use libmimalloc_sys::{mi_free, mi_malloc, mi_realloc, mi_zalloc};

unsafe extern "C" {
    // (`libmimalloc_sys` declares some of these, with its `extended` feature.)
    fn mi_is_in_heap_region(p: *const c_void) -> bool;
    fn mi_thread_done();
    fn _mi_auto_process_init();
    fn _mi_is_main_thread() -> bool;
}

/// Gives back what a thread that ends still holds. mimalloc hooks into the
/// end of threads, and into the start of the process, in a way only MSVC
/// compiles; this and [`install`] do both for MinGW.
///
/// Not for the thread that started mimalloc: its data is not made again. The
/// next thread that mimalloc takes for the first one (it goes by the address of
/// a thread's block of system data, which Windows uses again) goes on with it.
unsafe extern "system" fn on_thread_event(_module: *mut c_void, reason: u32, _reserved: *mut c_void) {
    const DLL_THREAD_DETACH: u32 = 3;
    // SAFETY: the ending thread itself; what it still frees after this is
    // freed as another thread's memory. (Before mimalloc has started, every
    // thread is the first one.)
    unsafe {
        if reason == DLL_THREAD_DETACH && !_mi_is_main_thread() {
            mi_thread_done();
        }
    }
}

/// The loader calls what this section of an image points to.
#[used]
#[unsafe(link_section = ".CRT$XLY")]
static ON_THREAD_EVENT: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) = on_thread_event;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleA(name: *const std::ffi::c_char) -> *mut u8;
    fn GetModuleHandleExW(flags: u32, address: *const c_void, module: *mut *mut u8) -> i32;
    fn GetProcessHeap() -> *mut c_void;
    fn VirtualProtect(address: *mut c_void, size: usize, protect: u32, old: *mut u32) -> i32;
}

type AllocFn = unsafe extern "system" fn(*mut c_void, u32, usize) -> *mut c_void;
type FreeFn = unsafe extern "system" fn(*mut c_void, u32, *mut c_void) -> i32;
type ReallocFn = unsafe extern "system" fn(*mut c_void, u32, *mut c_void, usize) -> *mut c_void;

const HEAP_ZERO_MEMORY: u32 = 8;

/// The process heap, and the heap functions the import table named.
static HEAP: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_ALLOC: AtomicUsize = AtomicUsize::new(0);
static REAL_FREE: AtomicUsize = AtomicUsize::new(0);
static REAL_REALLOC: AtomicUsize = AtomicUsize::new(0);

/// The smallest block asked of mimalloc: it aligns blocks of this size and
/// more to 16 bytes, as the heap does every block (and as `std` relies on).
const MIN_BLOCK: usize = 16;

unsafe extern "system" fn heap_alloc(heap: *mut c_void, flags: u32, size: usize) -> *mut c_void {
    if heap != HEAP.load(Ordering::Relaxed) || flags & !HEAP_ZERO_MEMORY != 0 {
        // SAFETY: the function this one replaces, called as it was.
        return unsafe { std::mem::transmute::<usize, AllocFn>(REAL_ALLOC.load(Ordering::Relaxed))(heap, flags, size) };
    }
    let size = size.max(MIN_BLOCK);
    // SAFETY: mimalloc takes any size, and returns null when it has none.
    unsafe { if flags & HEAP_ZERO_MEMORY != 0 { mi_zalloc(size) } else { mi_malloc(size) } }
}

unsafe extern "system" fn heap_free(heap: *mut c_void, flags: u32, block: *mut c_void) -> i32 {
    // SAFETY: the caller owns `block`; it goes back to the allocator that
    // made it.
    unsafe {
        if mi_is_in_heap_region(block) {
            mi_free(block);
            return 1;
        }
        std::mem::transmute::<usize, FreeFn>(REAL_FREE.load(Ordering::Relaxed))(heap, flags, block)
    }
}

unsafe extern "system" fn heap_realloc(heap: *mut c_void, flags: u32, block: *mut c_void, size: usize) -> *mut c_void {
    // SAFETY: as in `heap_free`.
    unsafe {
        if mi_is_in_heap_region(block) {
            // (`std` passes no flag. In place only, or with the new part
            // zeroed: refused, as the heap may refuse too.)
            return if flags == 0 { mi_realloc(block, size.max(MIN_BLOCK)) } else { std::ptr::null_mut() };
        }
        std::mem::transmute::<usize, ReallocFn>(REAL_REALLOC.load(Ordering::Relaxed))(heap, flags, block, size)
    }
}

/// The DLLs the loaded image at `module` imports from: the name of each, and
/// where the names and the addresses of what it takes from it are.
///
/// # Safety
/// `module` is the base of a loaded 64-bit PE image, which stays loaded.
unsafe fn imports(module: *mut u8) -> Vec<(&'static CStr, usize, usize)> {
    // SAFETY: the loader has mapped the headers and the import directory
    // these offsets lead to, and used them itself.
    unsafe {
        let u32_at = |at: usize| module.add(at).cast::<u32>().read_unaligned() as usize;
        let optional = u32_at(0x3c) + 24;
        // The second data directory of a PE32+ image.
        let mut descriptor = u32_at(optional + 112 + 8);
        let mut out = Vec::new();
        while descriptor != 0 && u32_at(descriptor + 12) != 0 {
            let dll = CStr::from_ptr(module.add(u32_at(descriptor + 12)).cast());
            out.push((dll, u32_at(descriptor), u32_at(descriptor + 16)));
            descriptor += 20;
        }
        out
    }
}

/// Where the loaded image at `module` keeps the address of the function
/// `name` it imports from kernel32: one place per import descriptor.
///
/// # Safety
/// As for [`imports`].
unsafe fn import_slots(module: *mut u8, name: &CStr) -> Vec<*mut usize> {
    let mut slots = Vec::new();
    // SAFETY: as in `imports`.
    unsafe {
        for (dll, names, addresses) in imports(module) {
            if names == 0 || !dll.to_bytes().eq_ignore_ascii_case(b"kernel32.dll") {
                continue;
            }
            for k in 0.. {
                let entry = module.add(names + 8 * k).cast::<u64>().read_unaligned();
                if entry == 0 {
                    break;
                }
                // (The high bit: an import by number.)
                if entry >> 63 == 0 && CStr::from_ptr(module.add(entry as usize + 2).cast()) == name {
                    slots.push(module.add(addresses + 8 * k).cast::<usize>());
                }
            }
        }
    }
    slots
}

/// Import table entries that can be written, until this is dropped.
struct Writable(Vec<(*mut usize, u32)>);

impl Writable {
    /// All of `slots`, or none.
    ///
    /// # Safety
    /// They are entries of a loaded image, which stays loaded.
    unsafe fn new(slots: impl IntoIterator<Item = *mut usize>) -> Option<Self> {
        const PAGE_READWRITE: u32 = 4;
        let mut writable = Self(Vec::new());
        for slot in slots {
            let mut old = 0;
            // SAFETY: the entry is mapped.
            if unsafe { VirtualProtect(slot.cast(), size_of::<usize>(), PAGE_READWRITE, &mut old) } == 0 {
                return None;
            }
            writable.0.push((slot, old));
        }
        Some(writable)
    }
}

impl Drop for Writable {
    fn drop(&mut self) {
        // The last one first: entries share pages, and only the first of a
        // page saw its own protection. (A page this fails for stays
        // writable, which nothing depends on.)
        for &(slot, protection) in self.0.iter().rev() {
            let mut old = 0;
            // SAFETY: as in `new`.
            unsafe { VirtualProtect(slot.cast(), size_of::<usize>(), protection, &mut old) };
        }
    }
}

/// The loaded image of `rustc_driver`, which this plugin imports: the one
/// that has the allocator of both.
fn driver_image() -> Option<*mut u8> {
    // The image an address is in, which is never to be unloaded: rustc keeps
    // calling into it.
    const FROM_ADDRESS_AND_PIN: u32 = 4 | 1;
    let mut plugin = std::ptr::null_mut();
    // SAFETY: any address may be asked about; the image this code is in
    // stays loaded, and so does what it imports.
    unsafe {
        if GetModuleHandleExW(FROM_ADDRESS_AND_PIN, driver_image as *const c_void, &mut plugin) == 0 || plugin.is_null() {
            return None;
        }
        let (driver, ..) = imports(plugin).into_iter().find(|(dll, ..)| dll.to_bytes().starts_with(b"rustc_driver"))?;
        let module = GetModuleHandleA(driver.as_ptr());
        (!module.is_null()).then_some(module)
    }
}

/// Gives this rustc mimalloc, unless `FORGE_NO_MIMALLOC` is set or rustc
/// does not allocate the way this expects (then nothing is changed).
pub(crate) fn install() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        if crate::env_flag("FORGE_NO_MIMALLOC") {
            return;
        }
        let Some(module) = driver_image() else { return };
        // Free and resize first: from then on they take blocks of both
        // allocators, and only the last one makes blocks of the new one.
        let functions = [
            (c"HeapFree", &REAL_FREE, heap_free as FreeFn as usize),
            (c"HeapReAlloc", &REAL_REALLOC, heap_realloc as ReallocFn as usize),
            (c"HeapAlloc", &REAL_ALLOC, heap_alloc as AllocFn as usize),
        ];
        // SAFETY: a loaded image; the replacements do what the functions
        // they replace do, for the blocks of either allocator.
        unsafe {
            let slots = functions.map(|(name, ..)| import_slots(module, name));
            if slots.iter().any(|s| s.is_empty()) {
                return;
            }
            // From here on nothing can fail: a table with only some of the
            // entries changed would be neither this nor that.
            let Some(_writable) = Writable::new(slots.iter().flatten().copied()) else { return };
            // Until this has run, mimalloc takes the C runtime for not
            // started: it then looks its options up in the environment each
            // time it reads one.
            _mi_auto_process_init();
            HEAP.store(GetProcessHeap(), Ordering::Relaxed);
            for ((_, real, _), slots) in functions.iter().zip(&slots) {
                real.store(*slots[0], Ordering::Relaxed);
            }
            for ((_, _, new), slots) in functions.iter().zip(&slots) {
                for &slot in slots {
                    // (Aligned, and read as a whole word by other threads.)
                    AtomicUsize::from_ptr(slot).store(*new, Ordering::Release);
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ours<T>(p: *const T) -> bool {
        // SAFETY: any address may be asked about.
        unsafe { mi_is_in_heap_region(p.cast()) }
    }

    #[test]
    fn blocks_of_both_heaps_live_side_by_side() {
        // (The test harness allocates before this, from other threads too.)
        let mut before: Vec<u32> = (0..1000).collect();
        let dropped = vec![7u8; 100];
        let old = !ours(before.as_ptr());
        // By a thread that ends. mimalloc takes a later one for it, which gets
        // the same place in memory: here one of the first 32 (unless a thread
        // of another test does).
        std::thread::spawn(install).join().unwrap();
        install();
        for _ in 0..8 {
            let barrier = std::sync::Barrier::new(32);
            let work = || {
                barrier.wait();
                let boxes: Vec<Box<u32>> = (0..2000).map(Box::new).collect();
                boxes.iter().map(|b| **b).sum::<u32>()
            };
            std::thread::scope(|scope| {
                let threads = [(); 32].map(|()| scope.spawn(work));
                for thread in threads {
                    assert_eq!(thread.join().unwrap(), 1999 * 1000);
                }
            });
        }
        drop(dropped);
        if old {
            // A block of the old heap grows, and shrinks, in the old heap.
            before.extend(1000..100_000);
            assert!(!ours(before.as_ptr()));
        }
        before.truncate(10);
        before.shrink_to_fit();
        assert_eq!(before, (0..10).collect::<Vec<u32>>());

        let mut after: Vec<u32> = vec![1; 3];
        assert!(ours(after.as_ptr()), "the import table of rustc_driver was not changed");
        after.resize(100_000, 1);
        assert!(ours(after.as_ptr()) && after.iter().all(|&x| x == 1));
        assert!(vec![0u8; 1 << 20].iter().all(|&x| x == 0));
        for size in 1..64 {
            let small = vec![0u8; size].into_boxed_slice();
            assert_eq!(small.as_ptr() as usize % 16, 0, "{size}");
        }

        // What a thread made outlives it, and is freed by another.
        let made: Vec<Vec<Box<usize>>> = (0..8).map(|t| std::thread::spawn(move || (0..5000).map(|k| Box::new(t * k)).collect())).map(|t| t.join().unwrap()).collect();
        assert!(made.iter().enumerate().all(|(t, v)| v.iter().enumerate().all(|(k, b)| **b == t * k)));
        std::thread::spawn(move || drop(made)).join().unwrap();

        // Destructors of a thread's own data run when mimalloc may have let go
        // of the thread already: they still free, and allocate.
        struct Last(Vec<u32>, std::sync::mpsc::Sender<u32>);
        impl Drop for Last {
            fn drop(&mut self) {
                let copy: Vec<u32> = self.0.iter().map(|x| x + 1).collect();
                self.0 = Vec::new();
                let _ = self.1.send(copy.iter().sum());
            }
        }
        thread_local!(static LAST: std::cell::RefCell<Option<Last>> = const { std::cell::RefCell::new(None) });
        let (send, sums) = std::sync::mpsc::channel();
        for _ in 0..32 {
            let send = send.clone();
            std::thread::spawn(move || LAST.with(|l| *l.borrow_mut() = Some(Last(vec![1; 1000], send)))).join().unwrap();
        }
        drop(send);
        assert_eq!(sums.iter().collect::<Vec<_>>(), [2000; 32]);
    }
}
