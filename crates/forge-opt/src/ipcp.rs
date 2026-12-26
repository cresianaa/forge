//! Interprocedural constant propagation: when every call of a local
//! function whose address is never taken passes the same integer constant
//! for a parameter, the body uses that constant instead (the callers still
//! pass it). Calls that forward entry parameters carry their facts through
//! the call graph, including recursive calls. Run between inlining and the
//! late pipeline, which folds what the constant decides. Only for whole programs
//! ([`ModuleDecls::whole_program`](forge_ir::ModuleDecls)), where most
//! functions are local: on synbench's crates alone it changed nothing but
//! code placement (and measured slower).
//!
//! The address of a symbol is such a constant too, in every module: a
//! helper that every caller gives the same vtable (`&dyn Trait` of one
//! type, a closure behind `&mut dyn FnMut`), table of function pointers,
//! or function. The body then loads from the table itself, which
//! `instcombine` folds when the table is read-only, and calls the function
//! directly. The same goes for what a function of this link unit returns
//! on every path (the vtable of a `Box<dyn Trait>` it makes): its callers
//! use the address where they loaded through the result.

use forge_ir::{ArgPurpose, DataKind, FuncId, Function, Inst, InstData, Linkage, MemFlags, Module, ModuleDecls, Symbol, Type, UnaryOp, Value, ValueDef, threads};
use rustc_hash::FxHashMap;
use smallvec::SmallVec;

use crate::util::iconst_of;

/// How many bodies a thread walks at once.
const SCAN_CHUNK: usize = 64;

#[derive(Clone, Copy, PartialEq)]
enum Arg {
    Unseen,
    Const(Type, i64),
    /// `symbol_addr` of the symbol, plus the offset.
    Sym(Symbol, i32),
    Varies,
}

impl Arg {
    fn merge(&mut self, incoming: Arg) -> bool {
        let next = match (*self, incoming) {
            (Self::Unseen, a) | (a, Self::Unseen) => a,
            (a, b) if a == b => a,
            _ => Self::Varies,
        };
        next != std::mem::replace(self, next)
    }
}

/// Returns the number of parameters replaced.
pub fn propagate_constant_args(m: &mut Module) -> usize {
    let mut touched = forge_ir::BitSet::new(m.decls.funcs.len());
    propagate_constant_args_marked(m, &mut touched, true, crate::options().devirt, &mut Vec::new())
}

/// [`propagate_constant_args`], marking the functions it changed and
/// listing the indirect calls it made direct, `(caller, callee)`. Integer
/// constants are propagated with `ints`, symbol addresses with `syms`.
/// (Every use of an address counts as a replaced parameter.)
pub(crate) fn propagate_constant_args_marked(m: &mut Module, touched: &mut forge_ir::BitSet, ints: bool, syms: bool, direct: &mut Vec<(FuncId, FuncId)>) -> usize {
    let nf = m.decls.funcs.len();
    let ptr_ty = m.decls.ptr_ty();
    m.bodies.resize_with(nf, || None);
    let mut cand: Vec<Option<Vec<Arg>>> = threads::map(nf, |i| {
        let d = &m.decls.funcs[i];
        let b = m.bodies[i].as_ref()?;
        let entry = b.entry_block()?;
        (d.linkage == Linkage::Local && b.sig == d.sig && d.sig.variadic_from.is_none() && b.block_params(entry).len() == d.sig.params.len())
            .then(|| d.sig.params.iter().map(|p| {
                // In particular, `byval` receives the address of a copy.
                if p.ty.is_int() && !matches!(p.purpose, ArgPurpose::ByVal { .. }) { Arg::Unseen } else { Arg::Varies }
            }).collect())
    });
    for d in &m.decls.datas {
        for r in &d.relocs {
            if let Symbol::Func(g) = r.target {
                cand[g.index()] = None;
            }
        }
    }
    if let Some(p) = m.decls.personality.or_else(|| m.decls.func_by_name("rust_eh_personality")) {
        cand[p.index()] = None;
    }
    type Param = (usize, usize);
    /// What some bodies tell of the parameters of the module's functions.
    #[derive(Default)]
    struct Found {
        /// Functions with a caller that is not known.
        unknown: Vec<usize>,
        facts: Vec<(Param, Arg)>,
        /// The first is passed as the second.
        forwarded: Vec<(Param, Param)>,
    }
    let scan = |caller: usize, b: &Function, out: &mut Found| {
        let entry = b.entry_block();
        let track_entry = cand[caller].as_ref().is_some_and(|st| !st.is_empty());
        for (_, i) in b.layout_insts() {
            match *b.inst(i) {
                InstData::SymbolAddr { sym: Symbol::Func(g), .. } => out.unknown.push(g.index()),
                InstData::Call { callee, args } => {
                    let Some(st) = &cand[callee.index()] else { continue };
                    let a = b.list(args);
                    if a.len() != st.len() {
                        out.unknown.push(callee.index());
                        continue;
                    }
                    for (k, (&v, state)) in a.iter().zip(st).enumerate() {
                        if *state == Arg::Varies {
                            continue;
                        }
                        let v = strip_nonnull(b, v);
                        let fact = if let Some((ty, bits)) = iconst_of(b, v) {
                            if ints { Arg::Const(ty, bits as i64) } else { Arg::Varies }
                        } else if let Some(&InstData::SymbolAddr { sym, offset }) = b.value_inst_data(v)
                            && b.value_type(v) == ptr_ty
                        {
                            if syms { Arg::Sym(sym, offset) } else { Arg::Varies }
                        } else if track_entry && let ValueDef::Param(block, j) = b.value_def(v) && Some(block) == entry {
                            out.forwarded.push(((caller, j as usize), (callee.index(), k)));
                            continue;
                        } else {
                            Arg::Varies
                        };
                        out.facts.push(((callee.index(), k), fact));
                    }
                }
                ref term if track_entry && term.is_terminator() => {
                    let mut reentered = false;
                    b.for_each_dest(i, |dest| reentered |= Some(dest.block) == entry);
                    if reentered {
                        out.unknown.push(caller);
                    }
                }
                _ => {}
            }
        }
    };
    let found = threads::map_ranges(nf, SCAN_CHUNK, |callers| {
        let mut out = Found::default();
        for caller in callers {
            if let Some(b) = &m.bodies[caller] {
                scan(caller, b, &mut out);
            }
        }
        out
    });
    // The order does not matter: a parameter is what every fact says, or
    // varies.
    let mut forwarded: FxHashMap<Param, SmallVec<[Param; 2]>> = FxHashMap::default();
    for found in found {
        for g in found.unknown {
            if let Some(st) = &mut cand[g] {
                st.fill(Arg::Varies);
            }
        }
        for ((g, k), fact) in found.facts {
            cand[g].as_mut().unwrap()[k].merge(fact);
        }
        for (from, to) in found.forwarded {
            forwarded.entry(from).or_default().push(to);
        }
    }
    // Each fact changes at most twice, from unseen to constant to varying.
    // A recursive family without any originating fact stays unseen.
    let mut work: Vec<Param> = forwarded.keys().copied().filter(|&(f, k)| cand[f].as_ref().unwrap()[k] != Arg::Unseen).collect();
    while let Some(p @ (f, k)) = work.pop() {
        let incoming = cand[f].as_ref().unwrap()[k];
        for &(g, j) in &forwarded[&p] {
            if cand[g].as_mut().unwrap()[j].merge(incoming) && forwarded.contains_key(&(g, j)) {
                work.push((g, j));
            }
        }
    }
    let returned = if syms { returned_symbols(m) } else { Vec::new() };
    let decls = &m.decls;
    let changes = threads::map_mut(&mut m.bodies, |i, body| {
        use_facts(body.as_mut()?, cand[i].as_deref().unwrap_or_default(), &returned, decls)
    });
    let mut replaced = 0;
    for (i, change) in changes.into_iter().enumerate() {
        let Some((n, calls)) = change else { continue };
        replaced += n;
        touched.insert(i);
        direct.extend(calls.into_iter().map(|g| (FuncId::new(i), g)));
    }
    replaced
}

/// Gives `body` what is known of its parameters (`st`) and of the results
/// of the functions it calls. Returns how many parameters and uses that
/// replaced, unless there were none, and the callees of the calls it made
/// direct.
fn use_facts(body: &mut Function, st: &[Arg], returned: &[Returned], decls: &ModuleDecls) -> Option<(usize, Vec<FuncId>)> {
    let ptr_ty = decls.ptr_ty();
    let entry = body.entry_block()?;
    let any_ret = !returned.is_empty() && body.layout_insts().any(|(_, x)| matches!(*body.inst(x), InstData::Call { callee, .. } if returned[callee.index()].iter().any(|r| r.is_some())));
    if !any_ret && !st.iter().any(|a| matches!(a, Arg::Const(..) | Arg::Sym(..))) {
        return None;
    }
    let (mut replaced, mut direct) = (0, Vec::new());
    let params = body.block_params(entry).to_vec();
    body.resolve_all_aliases();
    let insts: Vec<_> = body.layout_insts().map(|(_, i)| i).collect();
    // The values that are the address of a symbol: parameters, and
    // results of calls.
    let mut known: FxHashMap<Value, (Symbol, i32)> = FxHashMap::default();
    if any_ret {
        for &inst in &insts {
            if let InstData::Call { callee, .. } = *body.inst(inst) {
                for (k, r) in returned[callee.index()].iter().enumerate().take(body.num_results(inst)) {
                    if let Some(sym) = *r
                        && body.value_type(body.result(inst, k)) == ptr_ty
                    {
                        known.insert(body.result(inst, k), sym);
                    }
                }
            }
        }
    }
    let mut new_insts = Vec::new();
    for (k, a) in st.iter().enumerate() {
        if let Arg::Sym(sym, offset) = *a {
            if body.value_type(params[k]) == ptr_ty {
                known.insert(params[k], (sym, offset));
            }
            continue;
        }
        let Arg::Const(ty, imm) = *a else { continue };
        let p = params[k];
        if body.value_type(p) != ty {
            continue;
        }
        // Only where the constant decides something (a compare, a
        // branch, a select): elsewhere the argument's register is as
        // good as a constant, and cheaper than materializing it.
        let deciding = insts.iter().any(|&i| match *body.inst(i) {
            InstData::Icmp { args, .. } => args.contains(&p),
            InstData::Select { cond, .. } | InstData::Brif { cond, .. } => cond == p,
            InstData::Switch { arg, .. } => arg == p,
            _ => false,
        });
        if !deciding {
            continue;
        }
        let ci = body.make_inst(InstData::Iconst { ty, imm }, &[ty]);
        let c = body.first_result(ci);
        new_insts.push(ci);
        for &inst in &insts {
            match body.inst_mut(inst) {
                InstData::Icmp { args, .. } => {
                    for a in args.iter_mut().filter(|a| **a == p) {
                        *a = c;
                    }
                }
                InstData::Select { cond, .. } | InstData::Brif { cond, .. } if *cond == p => *cond = c,
                InstData::Switch { arg, .. } if *arg == p => *arg = c,
                _ => {}
            }
        }
        replaced += 1;
    }
    if !new_insts.is_empty() {
        let ib = &mut body.blocks[entry.index()].insts;
        ib.splice(0..0, new_insts);
    }
    if !known.is_empty() {
        replaced += use_symbols(body, decls, &known, &mut direct);
    }
    (replaced != 0).then_some((replaced, direct))
}

/// Per result of a function: the symbol address it always is, if any.
type Returned = SmallVec<[Option<(Symbol, i32)>; 2]>;

/// By function, per result: the symbol address every `return` of the body
/// gives it, directly or as the result of a call that always returns it.
/// Only for the bodies that are the ones called (`local` or `hidden`: no
/// other definition can take their place). Empty when there is none.
fn returned_symbols(m: &Module) -> Vec<Returned> {
    let nf = m.decls.funcs.len();
    let ptr_ty = m.decls.ptr_ty();
    type Results = SmallVec<[Arg; 2]>;
    let start: Vec<Option<Results>> = threads::map(nf, |i| {
        let d = &m.decls.funcs[i];
        let b = m.bodies[i].as_ref()?;
        (matches!(d.linkage, Linkage::Local | Linkage::Hidden) && b.sig == d.sig && d.sig.returns.iter().any(|r| r.ty == ptr_ty))
            .then(|| d.sig.returns.iter().map(|r| if r.ty == ptr_ty { Arg::Unseen } else { Arg::Varies }).collect())
    });
    if start.iter().all(|s| s.is_none()) {
        return Vec::new();
    }
    type Ret = (usize, usize);
    type Own = (Results, Vec<(Ret, Ret)>);
    // What each body returns itself, and the results of calls it returns:
    // the first of each pair is returned as the second.
    let own: Vec<Option<Own>> = threads::map(nf, |i| {
        let mut st = start[i].clone()?;
        let mut forwarded = Vec::new();
        let b = m.bodies[i].as_ref().unwrap();
        for (_, inst) in b.layout_insts() {
            let InstData::Return { args } = *b.inst(inst) else { continue };
            let args = b.list(args);
            if args.len() != st.len() {
                st.fill(Arg::Varies);
                continue;
            }
            for (k, &v) in args.iter().enumerate() {
                if st[k] == Arg::Varies {
                    continue;
                }
                let v = strip_nonnull(b, v);
                let fact = match b.value_def(v) {
                    ValueDef::Result(def, r) => match *b.inst(def) {
                        InstData::SymbolAddr { sym, offset } => Arg::Sym(sym, offset),
                        InstData::Call { callee, .. } if start[callee.index()].as_ref().is_some_and(|s| (r as usize) < s.len()) => {
                            forwarded.push(((callee.index(), r as usize), (i, k)));
                            continue;
                        }
                        _ => Arg::Varies,
                    },
                    _ => Arg::Varies,
                };
                st[k].merge(fact);
            }
        }
        Some((st, forwarded))
    });
    let mut st: Vec<Option<Results>> = Vec::with_capacity(nf);
    let mut forwarded: FxHashMap<Ret, SmallVec<[Ret; 2]>> = FxHashMap::default();
    for own in own {
        let (own, found) = own.unzip();
        st.push(own);
        for (from, to) in found.into_iter().flatten() {
            forwarded.entry(from).or_default().push(to);
        }
    }
    // As for parameters: a recursive family that only returns its own
    // results stays unseen.
    let mut work: Vec<Ret> = forwarded.keys().copied().filter(|&(f, k)| st[f].as_ref().unwrap()[k] != Arg::Unseen).collect();
    while let Some(p @ (f, k)) = work.pop() {
        let incoming = st[f].as_ref().unwrap()[k];
        for &(g, j) in &forwarded[&p] {
            if st[g].as_mut().unwrap()[j].merge(incoming) && forwarded.contains_key(&(g, j)) {
                work.push((g, j));
            }
        }
    }
    let out: Vec<Returned> = st
        .into_iter()
        .map(|s| s.unwrap_or_default().into_iter().map(|a| if let Arg::Sym(sym, offset) = a { Some((sym, offset)) } else { None }).collect())
        .collect();
    if out.iter().all(|r| r.iter().all(|x| x.is_none())) { Vec::new() } else { out }
}

/// The value `v` is, under the `nonnull` markers of references.
fn strip_nonnull(f: &Function, mut v: Value) -> Value {
    // Cross-block references in unreachable code can form a cycle.
    // A remaining marker is conservatively treated as an unknown value.
    for _ in 0..64 {
        let Some(&InstData::Unary { op: UnaryOp::NonNull, arg, .. }) = f.value_inst_data(v) else { break };
        v = arg;
    }
    v
}

/// Gives the uses of the values in `known`, each always the address of a
/// symbol plus an offset, the address itself where that decides something:
/// a load from read-only data defined here, which may fold; an indirect
/// call of a function with the call's signature, which becomes a direct
/// one; a compare. Elsewhere the register that holds the value is as good.
/// The `symbol_addr` goes right before its use. The callees of the calls
/// made direct go to `direct`. Returns the number of uses changed.
fn use_symbols(body: &mut Function, decls: &ModuleDecls, known: &FxHashMap<Value, (Symbol, i32)>, direct: &mut Vec<FuncId>) -> usize {
    let table = |sym: Symbol| match sym {
        Symbol::Data(d) => {
            let d = decls.data(d);
            d.kind == DataKind::ReadOnly && d.linkage.is_definition() && d.linkage != Linkage::Weak
        }
        Symbol::Func(_) => false,
    };
    let fact = |body: &Function, v: Value| known.get(&strip_nonnull(body, v)).copied();
    let mut changed = 0;
    for bi in 0..body.layout.len() {
        let b = body.layout[bi];
        let mut k = 0;
        while k < body.blocks[b.index()].insts.len() {
            let inst = body.blocks[b.index()].insts[k];
            k += 1;
            let addr = |body: &mut Function, k: &mut usize, (sym, offset): (Symbol, i32)| {
                let ty = body.ptr_ty();
                let i: Inst = body.make_inst(InstData::SymbolAddr { sym, offset }, &[ty]);
                body.blocks[b.index()].insts.insert(*k - 1, i);
                *k += 1;
                body.first_result(i)
            };
            match *body.inst(inst) {
                InstData::CallIndirect { sig, callee, args } => {
                    if let Some((Symbol::Func(g), 0)) = fact(body, callee)
                        && decls.func(g).sig == body.sigs[sig.index()]
                    {
                        *body.inst_mut(inst) = InstData::Call { callee: g, args };
                        direct.push(g);
                        changed += 1;
                    }
                }
                InstData::Load { addr: a, flags, .. } if !flags.contains(MemFlags::VOLATILE) => {
                    if let Some(f) = fact(body, a).filter(|f| table(f.0)) {
                        let c = addr(body, &mut k, f);
                        let InstData::Load { addr: a, .. } = body.inst_mut(inst) else { unreachable!() };
                        *a = c;
                        changed += 1;
                    }
                }
                InstData::Icmp { args, .. } => {
                    for (n, a) in args.into_iter().enumerate() {
                        if let Some(f) = fact(body, a) {
                            let c = addr(body, &mut k, f);
                            let InstData::Icmp { args, .. } = body.inst_mut(inst) else { unreachable!() };
                            args[n] = c;
                            changed += 1;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use forge_interp::{Interpreter, Val, check_refines, run_outcome};
    use forge_ir::{parse::parse_module, verify::verify_module};

    const CHAIN: &str = r#"
func @leaf(i8) -> i8 local noinline {
block0(v0: i8):
  brif v0, block1, block2
block1:
  return v0
block2:
  v1 = iconst.i8 7
  return v1
}
func @recur(i8, i64) -> i8 local noinline {
block0(v0: i8, v1: i64):
  brif v1, block1, block2
block1:
  v2 = iconst.i64 1
  v3 = isub v1, v2
  v4 = call @recur(v0, v3)
  return v4
block2:
  v5 = call @leaf(v0)
  return v5
}
func @relay(i8, i64) -> i8 local noinline {
block0(v0: i8, v1: i64):
  v2 = call @recur(v0, v1)
  return v2
}
func @f(i64) -> i8 export {
block0(v0: i64):
  v1 = iconst.i8 -1
  v2 = call @relay(v1, v0)
  v3 = iconst.i8 255
  v4 = call @relay(v3, v0)
  v5 = band v2, v4
  v6 = call @leaf(v1)
  v7 = iadd v5, v6
  return v7
}
"#;

    #[test]
    fn unreachable_nonnull_cycle_is_not_a_constant_argument() {
        let mut m = parse_module("
func @sink(i64) local {
block0(p: i64):
  return
}
func @f() export {
block0:
  return
block1:
  a = nonnull.i64 b
  call @sink(a)
  jump block2
block2:
  b = nonnull.i64 a
  jump block1
}").unwrap();
        verify_module(&m).unwrap();
        assert_eq!(propagate_constant_args(&mut m), 0);
        verify_module(&m).unwrap();
    }

    #[test]
    fn constant_flows_through_wrappers_and_recursion_to_a_decision() {
        let orig = parse_module(CHAIN).unwrap();
        verify_module(&orig).unwrap();
        let mut m = orig.clone();
        assert_eq!(propagate_constant_args(&mut m), 1);
        let leaf = m.decls.func_by_name("leaf").unwrap();
        let cx = crate::PassCtx { decls: &m.decls, level: crate::OptLevel::O2, attrs: None };
        let f = m.bodies[leaf.index()].as_mut().unwrap();
        assert!(crate::run_pass("cfg_simplify", f, &cx));
        let entry = f.entry_block().unwrap();
        let InstData::Return { args } = *f.inst(f.terminator(entry).unwrap()) else { panic!("{f}") };
        assert_eq!(f.list(args), f.block_params(entry));
        verify_module(&m).unwrap();
        let id = m.decls.func_by_name("f").unwrap();
        for n in [0, 1, 5] {
            let args = [Val::u64(n)];
            let before = run_outcome(&orig, id, &args, 500);
            assert_eq!(before.result, Ok(vec![Val::i8(-2)]));
            check_refines(&before, &run_outcome(&m, id, &args, 500)).unwrap();
        }
    }

    #[test]
    fn conflicts_and_address_taking_invalidate_transitive_constants() {
        let symbol = r#"
func @address() -> i64 export {
block0:
  v0 = symbol_addr @relay
  return v0
}
"#;
        let reloc = r#"data @ptr local rodata align 8 = "\00\00\00\00\00\00\00\00" reloc 0 @relay"#;
        for src in [
            CHAIN.replace("iconst.i8 255", "iconst.i8 0"),
            CHAIN.replace("func @relay(i8, i64) -> i8 local", "func @relay(i8, i64) -> i8 export"),
            format!("{CHAIN}{symbol}"),
            format!("{CHAIN}{reloc}\n"),
        ] {
            let mut m = parse_module(&src).unwrap();
            verify_module(&m).unwrap();
            assert_eq!(propagate_constant_args(&mut m), 0, "{src}");
        }
    }

    #[test]
    fn byval_receives_a_copy_address_instead_of_the_literal_pointer() {
        let data = r#"data @word local rodata align 8 = "\2a\00\00\00\00\00\00\00""#;
        let module = parse_module(data).unwrap();
        let word = module.decls.data_by_name("word").unwrap();
        let addr = Interpreter::new(&module).symbol_addr(Symbol::Data(word));
        let src = format!(r#"
{data}
func @byval(i64 byval 8 8) -> i8 local noinline {{
block0(v0: i64):
  v1 = iconst.i64 {addr}
  v2 = icmp eq v0, v1
  return v2
}}
func @f() -> i8 export {{
block0:
  v0 = iconst.i64 {addr}
  v1 = call @byval(v0)
  return v1
}}
"#);
        let mut m = parse_module(&src).unwrap();
        verify_module(&m).unwrap();
        assert_eq!(propagate_constant_args(&mut m), 0);
        let id = m.decls.func_by_name("f").unwrap();
        assert_eq!(run_outcome(&m, id, &[], 100).result, Ok(vec![Val::i8(0)]));
    }
}
