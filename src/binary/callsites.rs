//! Who calls an imported function: arm64 call-site attribution through the
//! debug map.
//!
//! An unstripped build keeps N_OSO/N_FUN stabs naming the object file each
//! function came from (`…/gRPC-Core.build/…/x.o`, `libFoo.a(x.o)`). Calls to an
//! import go through its `__stubs` entry, so every `BL`/`B` into that stub is a
//! call site, and the function containing it names the module (app target,
//! pod, SPM target) that makes the call. That separates "your code calls
//! strcpy" from "a statically linked dependency does".

use std::collections::{BTreeMap, HashMap};

use goblin::mach::load_command::CommandVariant;
use goblin::mach::{Mach, MachO};

const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const S_SYMBOL_STUBS: u32 = 0x8;
const SECTION_TYPE: u32 = 0xff;
const N_STAB: u8 = 0xe0;
const N_FUN: u8 = 0x24;
const N_SO: u8 = 0x64;
const N_OSO: u8 = 0x66;

/// Call-site counts per imported symbol, grouped by calling module.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Callers {
    /// Module containing `_main`: the app target's own code.
    pub app_module: Option<String>,
    /// Import name (`_strcpy`) → calling module → call sites.
    pub by_symbol: HashMap<String, BTreeMap<String, usize>>,
}

/// Callers of `symbols` in an arm64 (or fat with arm64) Mach-O, or `None` when
/// the binary has no debug map to attribute calls with.
pub fn callers(data: &[u8], symbols: &[&str]) -> Option<Callers> {
    with_arm64(data, |m, d| callers_in(m, d, symbols))
}

/// Run `f` on the arm64 slice of a thin or fat Mach-O.
pub(crate) fn with_arm64<T>(data: &[u8], f: impl FnOnce(&MachO, &[u8]) -> Option<T>) -> Option<T> {
    match Mach::parse(data).ok()? {
        Mach::Binary(m) => f(&m, data),
        Mach::Fat(fat) => {
            let arch = fat
                .arches()
                .ok()?
                .into_iter()
                .find(|a| a.cputype == CPU_TYPE_ARM64)?;
            let start = arch.offset as usize;
            let slice = data.get(start..start.checked_add(arch.size as usize)?)?;
            f(&MachO::parse(slice, 0).ok()?, slice)
        }
    }
}

/// `__TEXT,__text`: its address and bytes.
fn text_section<'a>(macho: &MachO<'a>) -> Option<(u64, &'a [u8])> {
    macho
        .segments
        .iter()
        .filter_map(|seg| seg.sections().ok())
        .flatten()
        .find(|(s, _)| s.segname().ok() == Some("__TEXT") && s.name().ok() == Some("__text"))
        .map(|(s, bytes)| (s.addr, bytes))
}

/// Target of a `BL`/`B` (tail call) at `pc`, or `None` for other instructions.
fn branch_target(ins: u32, pc: u64) -> Option<u64> {
    // BL (0x94…) and B (0x14…) with a signed 26-bit word offset.
    if ins & 0x7c00_0000 != 0x1400_0000 {
        return None;
    }
    let offset = (((ins & 0x03ff_ffff) << 6) as i32 >> 6) as i64 * 4;
    Some(pc.wrapping_add(offset as u64))
}

fn callers_in(macho: &MachO, data: &[u8], wanted: &[&str]) -> Option<Callers> {
    if macho.header.cputype != CPU_TYPE_ARM64 || wanted.is_empty() {
        return None;
    }
    let functions = debug_map_functions(macho);
    if functions.is_empty() {
        return None;
    }
    let stubs = stub_targets(macho, data, wanted);
    let mut out = Callers {
        app_module: main_module(macho, &functions),
        ..Default::default()
    };
    let Some((text_addr, bytes)) = text_section(macho) else {
        return Some(out);
    };
    if stubs.is_empty() {
        return Some(out);
    }
    for (i, word) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let pc = text_addr + 4 * i as u64;
        let Some(name) = branch_target(u32::from_le_bytes(*word), pc).and_then(|t| stubs.get(&t))
        else {
            continue;
        };
        let Some(module) = function_at(&functions, pc) else {
            continue;
        };
        *out.by_symbol
            .entry(name.clone())
            .or_default()
            .entry(module.to_string())
            .or_default() += 1;
    }
    Some(out)
}

/// One call to an import, with the argument registers whose value was a
/// constant at the call site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConstCall {
    /// Import name (`_CCCrypt`).
    pub symbol: String,
    /// Address of the `BL`/`B`.
    pub pc: u64,
    /// Value of each requested register (`regs[i]`), when it is a known
    /// immediate; `None` when it was loaded, computed or set elsewhere.
    pub args: Vec<Option<u64>>,
    /// Calling module from the debug map, when the binary has one.
    pub module: Option<String>,
}

/// Calls to the `wanted` imports.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ConstCalls {
    /// Module containing `_main` (needs a debug map).
    pub app_module: Option<String>,
    pub calls: Vec<ConstCall>,
}

/// Every direct call to one of `wanted` in an arm64 Mach-O, with the
/// constant values of the argument registers `regs` (0 = x0/w0). Unlike
/// [`callers`] this needs no debug map; with one, calls carry their module.
/// `None` when the binary is not arm64 or imports none of `wanted`.
pub fn const_args(data: &[u8], wanted: &[&str], regs: &[u8]) -> Option<ConstCalls> {
    with_arm64(data, |m, d| const_args_in(m, d, wanted, regs))
}

fn const_args_in(macho: &MachO, data: &[u8], wanted: &[&str], regs: &[u8]) -> Option<ConstCalls> {
    if macho.header.cputype != CPU_TYPE_ARM64 || wanted.is_empty() {
        return None;
    }
    let stubs = stub_targets(macho, data, wanted);
    if stubs.is_empty() {
        return None;
    }
    let (text_addr, bytes) = text_section(macho)?;
    let functions = debug_map_functions(macho);
    let mut out = ConstCalls {
        app_module: main_module(macho, &functions),
        calls: Vec::new(),
    };
    let words = bytes.as_chunks::<4>().0;
    for (i, word) in words.iter().enumerate() {
        let pc = text_addr + 4 * i as u64;
        let Some(name) = branch_target(u32::from_le_bytes(*word), pc).and_then(|t| stubs.get(&t))
        else {
            continue;
        };
        out.calls.push(ConstCall {
            symbol: name.clone(),
            pc,
            args: regs.iter().map(|&r| const_reg(&words[..i], r)).collect(),
            module: function_at(&functions, pc).map(str::to_string),
        });
    }
    Some(out)
}

/// How far back from a call to look for the instruction that set an
/// argument register. Argument setup sits right before the call.
const MAX_LOOKBACK: usize = 24;

/// The value register `reg` holds after the last of `before`, when the
/// straight-line code just before it set it to an immediate: `MOVZ`, `MOVN`,
/// `ORR wN, wzr, #imm` (the `MOV` aliases), possibly through `MOV wN, wM`.
/// Any branch ends the search (another path may reach the call), and any
/// other write to the register makes the value unknown.
fn const_reg(before: &[[u8; 4]], reg: u8) -> Option<u64> {
    let mut reg = reg as u32;
    for word in before.iter().rev().take(MAX_LOOKBACK) {
        let ins = u32::from_le_bytes(*word);
        if is_branch(ins) {
            return None;
        }
        let sf = ins >> 31 == 1;
        let width_mask = if sf { u64::MAX } else { u32::MAX as u64 };
        // Loads and stores (op0 = x1x0).
        if ins & 0x0a00_0000 == 0x0800_0000 {
            match load_store_effect(ins, reg) {
                Effect::None => continue,
                Effect::Clobbers => return None,
            }
        }
        if ins & 0x1f != reg {
            continue;
        }
        // MOVZ: imm16 << (16 × hw).
        if ins & 0x7f80_0000 == 0x5280_0000 {
            let shift = 16 * ((ins >> 21) & 3);
            return Some((((ins >> 5) & 0xffff) as u64) << shift & width_mask);
        }
        // MOVN: !(imm16 << (16 × hw)).
        if ins & 0x7f80_0000 == 0x1280_0000 {
            let shift = 16 * ((ins >> 21) & 3);
            return Some(!((((ins >> 5) & 0xffff) as u64) << shift) & width_mask);
        }
        // ORR (immediate) from the zero register.
        if ins & 0x7f80_03e0 == 0x3200_03e0 {
            let n = (ins >> 22) & 1;
            return decode_bit_mask(n, (ins >> 16) & 0x3f, (ins >> 10) & 0x3f, sf);
        }
        // ORR (shifted register, no shift) from the zero register: MOV wN, wM.
        if ins & 0x7fe0_ffe0 == 0x2a00_03e0 {
            reg = (ins >> 16) & 0x1f;
            if reg == 31 {
                return Some(0); // MOV wN, wzr
            }
            continue;
        }
        return None;
    }
    None
}

enum Effect {
    /// Leaves `reg` as it was.
    None,
    /// May write `reg`.
    Clobbers,
}

/// What a load/store instruction does to `reg`. Plain stores (single or
/// pair, general registers) only read their data registers; everything else
/// that names `reg` in a register field (loads, exclusives with a status
/// register, base write-back) is treated as a write.
fn load_store_effect(ins: u32, reg: u32) -> Effect {
    let (rt, rn, rt2, rs) = (
        ins & 0x1f,
        (ins >> 5) & 0x1f,
        (ins >> 10) & 0x1f,
        (ins >> 16) & 0x1f,
    );
    let general = ins & (1 << 26) == 0;
    let pair = ins & 0x3a00_0000 == 0x2800_0000;
    let unsigned_imm = ins & 0x3b00_0000 == 0x3900_0000;
    let imm9 = ins & 0x3b20_0000 == 0x3800_0000;
    let reg_offset = ins & 0x3b20_0c00 == 0x3820_0800;
    // Pre/post-index forms write the base register back.
    let writeback = (pair && (ins >> 23) & 1 == 1) || (imm9 && (ins >> 10) & 1 == 1);
    let plain_store = general
        && if pair {
            ins & (1 << 22) == 0
        } else {
            (unsigned_imm || imm9 || reg_offset) && (ins >> 22) & 3 == 0
        };
    if plain_store {
        if writeback && rn == reg {
            return Effect::Clobbers;
        }
        return Effect::None;
    }
    if rt == reg || rn == reg || rt2 == reg || rs == reg {
        Effect::Clobbers
    } else {
        Effect::None
    }
}

/// B, BL, B.cond, CBZ/CBNZ, TBZ/TBNZ, BR/BLR/RET (and their PAC forms).
fn is_branch(ins: u32) -> bool {
    ins & 0x7c00_0000 == 0x1400_0000
        || ins & 0xff00_0010 == 0x5400_0000
        || ins & 0x7e00_0000 == 0x3400_0000
        || ins & 0x7e00_0000 == 0x3600_0000
        || ins & 0xfe00_0000 == 0xd600_0000
}

/// A64 `DecodeBitMasks` for logical immediates (the `wmask`).
fn decode_bit_mask(n: u32, immr: u32, imms: u32, sf: bool) -> Option<u64> {
    let combined = (n << 6) | (!imms & 0x3f);
    if combined == 0 || (!sf && n == 1) {
        return None;
    }
    let len = 31 - combined.leading_zeros();
    if len < 1 {
        return None;
    }
    let size = 1u32 << len;
    let levels = size - 1;
    let (s, r) = (imms & levels, immr & levels);
    if s == levels {
        return None;
    }
    let welem = (1u64 << (s + 1)) - 1;
    let elem = if size == 64 {
        welem.rotate_right(r)
    } else {
        let mask = (1u64 << size) - 1;
        ((welem >> r) | (welem << (size - r))) & mask
    };
    let mut value = 0u64;
    let mut at = 0;
    while at < 64 {
        value |= elem << at;
        at += size;
    }
    Some(if sf { value } else { value & u32::MAX as u64 })
}

/// A function's address range and the module of the object file it came from.
struct Function {
    start: u64,
    end: u64,
    module: String,
}

/// Function ranges from the debug map: each N_OSO names an object file, and
/// the N_FUN pairs that follow give (start address, size) of its functions.
fn debug_map_functions(macho: &MachO) -> Vec<Function> {
    let Some(symbols) = macho.symbols.as_ref() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut module: Option<String> = None;
    let mut start: Option<u64> = None;
    for (name, nlist) in symbols.iter().flatten() {
        if nlist.n_type & N_STAB == 0 {
            continue;
        }
        match nlist.n_type {
            N_OSO => module = module_of_object(name),
            N_SO if name.is_empty() => module = None,
            N_FUN if !name.is_empty() => start = Some(nlist.n_value),
            N_FUN => {
                if let (Some(s), Some(m)) = (start.take(), &module) {
                    out.push(Function {
                        start: s,
                        end: s.saturating_add(nlist.n_value),
                        module: m.clone(),
                    });
                }
            }
            _ => {}
        }
    }
    out.sort_by_key(|f| f.start);
    out
}

fn function_at(functions: &[Function], addr: u64) -> Option<&str> {
    let i = functions
        .partition_point(|f| f.start <= addr)
        .checked_sub(1)?;
    let f = &functions[i];
    (addr < f.end).then_some(f.module.as_str())
}

/// The module defining `_main`, i.e. the app target.
fn main_module(macho: &MachO, functions: &[Function]) -> Option<String> {
    let symbols = macho.symbols.as_ref()?;
    let addr = symbols
        .iter()
        .flatten()
        .find(|(name, n)| *name == "_main" && n.n_type & N_STAB == 0 && n.n_value != 0)?
        .1
        .n_value;
    function_at(functions, addr).map(str::to_string)
}

/// Stub address → import name, for the wanted imports. Stub *i* of a
/// `S_SYMBOL_STUBS` section is `indirect_symbols[reserved1 + i]`, each
/// `reserved2` bytes long.
pub(crate) fn stub_targets(macho: &MachO, data: &[u8], wanted: &[&str]) -> HashMap<u64, String> {
    let mut out = HashMap::new();
    let Some(symbols) = macho.symbols.as_ref() else {
        return out;
    };
    let Some((indirect_off, indirect_count)) =
        macho.load_commands.iter().find_map(|lc| match &lc.command {
            CommandVariant::Dysymtab(d) => Some((d.indirectsymoff as usize, d.nindirectsyms)),
            _ => None,
        })
    else {
        return out;
    };
    let indirect = |i: u32| -> Option<u32> {
        if i >= indirect_count {
            return None;
        }
        let at = indirect_off.checked_add(4 * i as usize)?;
        let b = data.get(at..at + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    for stub in stub_sections(macho, data) {
        // Section size and stub size come from the (untrusted) header; only
        // stubs with an indirect-table entry can name a symbol.
        let entries = indirect_count.saturating_sub(stub.first_indirect) as u64;
        for i in 0..(stub.size / stub.stub_size).min(entries) {
            // INDIRECT_SYMBOL_LOCAL / _ABS have the high bits set.
            let Some(sym) = indirect(stub.first_indirect + i as u32).filter(|s| s >> 30 == 0)
            else {
                continue;
            };
            if let Ok((name, _)) = symbols.get(sym as usize) {
                if wanted.contains(&name) {
                    let addr = stub.addr.wrapping_add(i.wrapping_mul(stub.stub_size));
                    out.insert(addr, name.to_string());
                }
            }
        }
    }
    out
}

struct StubSection {
    addr: u64,
    size: u64,
    first_indirect: u32,
    stub_size: u64,
}

/// `S_SYMBOL_STUBS` sections, read from the raw `section_64` headers: goblin's
/// `Section` drops `reserved1` (first indirect-symbol index) and `reserved2`
/// (stub size).
fn stub_sections(macho: &MachO, data: &[u8]) -> Vec<StubSection> {
    const SEGMENT_64_SIZE: usize = 72;
    const SECTION_64_SIZE: usize = 80;
    let u32_at = |at: usize| -> Option<u32> {
        let b = data.get(at..at + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let u64_at =
        |at: usize| -> Option<u64> { Some(u32_at(at)? as u64 | (u32_at(at + 4)? as u64) << 32) };
    let mut out = Vec::new();
    for lc in &macho.load_commands {
        let CommandVariant::Segment64(seg) = &lc.command else {
            continue;
        };
        for i in 0..seg.nsects as usize {
            let at = lc.offset + SEGMENT_64_SIZE + i * SECTION_64_SIZE;
            let (Some(addr), Some(size), Some(flags), Some(first), Some(stub_size)) = (
                u64_at(at + 32),
                u64_at(at + 40),
                u32_at(at + 64),
                u32_at(at + 68),
                u32_at(at + 72),
            ) else {
                break;
            };
            if flags & SECTION_TYPE == S_SYMBOL_STUBS && stub_size != 0 {
                out.push(StubSection {
                    addr,
                    size,
                    first_indirect: first,
                    stub_size: stub_size as u64,
                });
            }
        }
    }
    out
}

/// Module an object file belongs to, from its debug-map path:
/// - `…/libPods-App-gRPC-Core.a(x.o)` → `gRPC-Core`; `…/libFoo.a(x.o)` → `Foo`
/// - `…/<Target>.build/Objects-normal/arm64/x.o` (Xcode) or
///   `…/<Target>.build/x.o` (SwiftPM) → `<Target>`
/// - `…/Products/Release-iphoneos/FirebaseCore.o` (prelinked SPM target) → `FirebaseCore`
pub fn module_of_object(path: &str) -> Option<String> {
    if let Some(archive) = path.strip_suffix(')').and_then(|p| p.rsplit_once('(')) {
        let file = archive.0.rsplit('/').next()?;
        let lib = file.strip_suffix(".a").unwrap_or(file);
        let lib = lib.strip_prefix("lib").unwrap_or(lib);
        // CocoaPods without frameworks: `Pods-<AppTarget>-<Pod>`.
        let lib = match lib.strip_prefix("Pods-").and_then(|r| r.split_once('-')) {
            Some((_, pod)) => pod,
            None => lib,
        };
        return (!lib.is_empty()).then(|| lib.to_string());
    }
    let mut segments = path.rsplit('/');
    let file = segments.next()?;
    if let Some(target) = segments.find_map(|s| s.strip_suffix(".build")) {
        return Some(target.to_string());
    }
    file.strip_suffix(".o")
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Synthetic binaries shared with `symbols` and `ciphers` tests.
#[cfg(test)]
pub(crate) mod tests_support {
    use super::*;

    /// A function in the debug map: object path, name, first instruction
    /// index and length in instructions.
    pub type DebugFn<'a> = (&'a str, &'a str, u32, u32);

    /// `BL`/`B` (`op` 0x9400_0000 / 0x1400_0000) from `pc` to `target`.
    pub fn branch(op: u32, pc: u32, target: u32) -> u32 {
        op | ((target.wrapping_sub(pc) / 4) & 0x03ff_ffff)
    }

    /// `MOVZ wN, #imm`.
    pub fn movz(rd: u32, imm: u32) -> u32 {
        0x5280_0000 | (imm & 0xffff) << 5 | rd
    }

    pub const NOP: u32 = 0xd503_201f;

    /// arm64 executable whose `__text` is `text(text_off, stub_addr)` and
    /// whose `__stubs` has one 12-byte stub per import (`stub_addr(i)` is
    /// stub *i*'s address). `functions` become N_OSO/N_FUN debug-map stabs;
    /// `_main` is defined at the first instruction. Section addresses equal
    /// file offsets.
    pub fn build_macho(
        text_len: u32,
        text: impl Fn(u32, &dyn Fn(usize) -> u32) -> Vec<u32>,
        imports: &[&str],
        functions: &[DebugFn],
    ) -> Vec<u8> {
        fn name16(s: &str) -> [u8; 16] {
            let mut n = [0u8; 16];
            n[..s.len()].copy_from_slice(s.as_bytes());
            n
        }
        let words = |b: &mut Vec<u8>, ws: &[u32]| ws.iter().for_each(|w| b.extend(w.to_le_bytes()));
        let (seg_len, symtab_len, dysymtab_len) = (72 + 2 * 80, 24u32, 80u32);
        let cmds_len = seg_len + symtab_len + dysymtab_len;
        let text_off = 32 + cmds_len;
        let stubs_off = text_off + 4 * text_len;
        let stubs_len = 12 * imports.len() as u32;
        let sym_off = stubs_off + stubs_len;
        let stub_addr = |i: usize| stubs_off + 12 * i as u32;
        let code = text(text_off, &stub_addr);
        assert_eq!(code.len() as u32, text_len);

        // (name, n_type, n_value)
        let mut syms: Vec<(&str, u8, u64)> = Vec::new();
        for (obj, name, start, len) in functions {
            syms.extend([
                ("/src/", N_SO, 0),
                ("x.c", N_SO, 0),
                (*obj, N_OSO, 0),
                (*name, N_FUN, (text_off + 4 * start) as u64),
                ("", N_FUN, 4 * *len as u64),
                ("", N_SO, 0),
            ]);
        }
        syms.push(("_main", 0x0f, text_off as u64)); // N_SECT | N_EXT
        let first_import = syms.len() as u32;
        syms.extend(imports.iter().map(|name| (*name, 0x01, 0))); // undefined external
        let indirect_off = sym_off + 16 * syms.len() as u32;
        let str_off = indirect_off + 4 * imports.len() as u32;
        let mut strtab = vec![0u8];
        let mut nlists = Vec::new();
        for (name, n_type, value) in &syms {
            let idx = if name.is_empty() {
                0
            } else {
                strtab.len() as u32
            };
            if !name.is_empty() {
                strtab.extend(name.as_bytes());
                strtab.push(0);
            }
            nlists.extend(idx.to_le_bytes());
            nlists.extend([*n_type, 1, 0, 0]);
            nlists.extend(value.to_le_bytes());
        }
        let file_len = str_off + strtab.len() as u32;

        let mut b = Vec::new();
        words(
            &mut b,
            &[
                0xfeed_facf,
                CPU_TYPE_ARM64,
                0,
                2,
                3,
                cmds_len,
                0x0020_0000,
                0,
            ],
        );
        // LC_SEGMENT_64 __TEXT with __text and __stubs.
        words(&mut b, &[0x19, seg_len]);
        b.extend(name16("__TEXT"));
        b.extend(0u64.to_le_bytes());
        b.extend((file_len as u64).to_le_bytes());
        b.extend(0u64.to_le_bytes());
        b.extend((file_len as u64).to_le_bytes());
        words(&mut b, &[5, 5, 2, 0]);
        for (name, off, size, flags, reserved1, reserved2) in [
            ("__text", text_off, 4 * text_len, 0x8000_0400u32, 0u32, 0u32),
            ("__stubs", stubs_off, stubs_len, 0x8000_0408, 0, 12),
        ] {
            b.extend(name16(name));
            b.extend(name16("__TEXT"));
            b.extend((off as u64).to_le_bytes());
            b.extend((size as u64).to_le_bytes());
            words(&mut b, &[off, 2, 0, 0, flags, reserved1, reserved2, 0]);
        }
        words(
            &mut b,
            &[
                0x2,
                symtab_len,
                sym_off,
                syms.len() as u32,
                str_off,
                strtab.len() as u32,
            ],
        );
        let mut dysymtab = [0u32; 20];
        dysymtab[0] = 0xb;
        dysymtab[1] = dysymtab_len;
        dysymtab[14] = indirect_off;
        dysymtab[15] = imports.len() as u32;
        words(&mut b, &dysymtab);
        assert_eq!(b.len() as u32, text_off);
        words(&mut b, &code);
        b.extend(vec![0u8; stubs_len as usize]); // stub bodies are never decoded
        b.extend(nlists);
        let indirect: Vec<u32> = (0..imports.len() as u32)
            .map(|i| first_import + i)
            .collect();
        words(&mut b, &indirect);
        b.extend(strtab);
        b
    }

    /// arm64 executable: `_main` (App.build) calls strcpy; `_dep` (from
    /// libPods-App-Dep.a) calls strcpy and tail-calls rand.
    pub fn macho_with_calls() -> Vec<u8> {
        build_macho(
            8,
            |t, stub| {
                vec![
                    branch(0x9400_0000, t, stub(0)),
                    NOP,
                    NOP,
                    NOP,
                    branch(0x9400_0000, t + 16, stub(0)),
                    branch(0x1400_0000, t + 20, stub(1)),
                    NOP,
                    NOP,
                ]
            },
            &["_strcpy", "_rand"],
            &[
                (
                    "/b/Intermediates.noindex/App.build/Release-iphoneos/App.build/Objects-normal/arm64/main.o",
                    "_main",
                    0,
                    4,
                ),
                ("/b/Build/libPods-App-Dep.a(x.o)", "_dep", 4, 4),
            ],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::tests_support::macho_with_calls;
    use super::*;

    #[test]
    fn module_names_from_object_paths() {
        for (path, module) in [
            (
                "/b/Build/Intermediates.noindex/Pods.build/Release-iphoneos/gRPC-Core.build/Objects-normal/arm64/tcp.o",
                "gRPC-Core",
            ),
            (
                "/b/Intermediates.noindex/App.build/Release-iphoneos/App.build/Objects-normal/arm64/AppDelegate.o",
                "App",
            ),
            ("/b/Build/libPods-BusRider-AHKActionSheet.a(AHKActionSheet.o)", "AHKActionSheet"),
            ("/b/Funkin/libApplicationMain.a(00866ed8_FlxFlicker.o)", "ApplicationMain"),
            ("/b/.build/arm64-apple-ios/release/FrameUp.build/AnyFULayout.o", "FrameUp"),
            ("/b/Build/Products/Release-iphoneos/FirebaseCore.o", "FirebaseCore"),
        ] {
            assert_eq!(module_of_object(path).as_deref(), Some(module), "{path}");
        }
    }

    #[test]
    fn function_lookup_respects_ranges() {
        let f = |start, end, m: &str| Function {
            start,
            end,
            module: m.to_string(),
        };
        let functions = vec![f(0x100, 0x180, "App"), f(0x200, 0x240, "grpc")];
        assert_eq!(function_at(&functions, 0x100), Some("App"));
        assert_eq!(function_at(&functions, 0x17c), Some("App"));
        assert_eq!(function_at(&functions, 0x180), None);
        assert_eq!(function_at(&functions, 0x23c), Some("grpc"));
        assert_eq!(function_at(&functions, 0x50), None);
    }

    #[test]
    fn calls_attributed_to_app_and_dependency() {
        let c = callers(&macho_with_calls(), &["_strcpy", "_rand"]).expect("debug map");
        assert_eq!(c.app_module.as_deref(), Some("App"));
        let strcpy = &c.by_symbol["_strcpy"];
        assert_eq!(strcpy.get("App"), Some(&1));
        assert_eq!(strcpy.get("Dep"), Some(&1));
        assert_eq!(c.by_symbol["_rand"].get("Dep"), Some(&1));
        assert_eq!(c.by_symbol["_rand"].len(), 1);
    }

    #[test]
    fn huge_stub_section_is_bounded_by_indirect_table() {
        // __stubs claims u64::MAX bytes of 1-byte stubs; the scan must stop at
        // the indirect symbol table instead of looping for ~2^64 iterations.
        let mut data = macho_with_calls();
        let stubs_hdr = 32 + 72 + 80;
        data[stubs_hdr + 40..stubs_hdr + 48].copy_from_slice(&u64::MAX.to_le_bytes());
        data[stubs_hdr + 72..stubs_hdr + 76].copy_from_slice(&1u32.to_le_bytes());
        data[stubs_hdr + 68..stubs_hdr + 72].copy_from_slice(&u32::MAX.to_le_bytes());
        let macho = MachO::parse(&data, 0).unwrap();
        assert!(stub_targets(&macho, &data, &["_strcpy"]).is_empty());
    }

    #[test]
    fn non_macho_has_no_callers() {
        assert_eq!(callers(b"not a binary", &["_strcpy"]), None);
    }

    fn regs(ws: &[u32], reg: u8) -> Option<u64> {
        let words: Vec<[u8; 4]> = ws.iter().map(|w| w.to_le_bytes()).collect();
        const_reg(&words, reg)
    }

    #[test]
    fn immediate_forms() {
        use super::tests_support::movz;
        assert_eq!(regs(&[movz(1, 1)], 1), Some(1));
        assert_eq!(regs(&[0x52a0_0021], 1), Some(0x1_0000)); // movz w1, #1, lsl #16
        assert_eq!(regs(&[0x1280_0001], 1), Some(0xffff_ffff)); // movn w1, #0
        assert_eq!(regs(&[0x3200_03e1], 1), Some(1)); // orr w1, wzr, #1
        assert_eq!(regs(&[0x321f_07e1], 1), Some(6)); // orr w1, wzr, #6
        assert_eq!(regs(&[0x3200_f3e1], 1), Some(0x5555_5555)); // orr w1, wzr, #0x55555555
        assert_eq!(regs(&[0xb240_1fe1], 1), Some(0xff)); // orr x1, xzr, #0xff
                                                         // movz w8, #2; mov w1, w8
        assert_eq!(regs(&[movz(8, 2), 0x2a08_03e1], 1), Some(2));
        assert_eq!(regs(&[0x2a1f_03e1], 1), Some(0)); // mov w1, wzr
                                                      // The last write wins; other registers are skipped.
        assert_eq!(regs(&[movz(1, 1), movz(2, 9), movz(1, 5)], 1), Some(5));
    }

    #[test]
    fn unknown_values() {
        use super::tests_support::{movz, NOP};
        assert_eq!(regs(&[NOP], 1), None);
        // Loaded from memory: ldr w1, [x0].
        assert_eq!(regs(&[movz(1, 1), 0xb940_0001], 1), None);
        // ldp x0, x1, [sp] writes x1 as Rt2.
        assert_eq!(regs(&[movz(1, 1), 0xa940_07e0], 1), None);
        // add w1, w1, #1.
        assert_eq!(regs(&[movz(1, 1), 0x1100_0421], 1), None);
        // A branch between the set and the call: another path may set it.
        assert_eq!(regs(&[movz(1, 1), 0x3400_0040], 1), None); // cbz w0
        assert_eq!(regs(&[movz(1, 1), 0x5400_0040], 1), None); // b.eq
        assert_eq!(regs(&[movz(1, 1), 0x9400_0010], 1), None); // bl
                                                               // Too far back.
        let mut far = vec![movz(1, 1)];
        far.extend(std::iter::repeat_n(NOP, MAX_LOOKBACK));
        assert_eq!(regs(&far, 1), None);
    }

    #[test]
    fn stores_do_not_clobber() {
        use super::tests_support::movz;
        // str w1, [sp, #8]; stp x1, x2, [sp]
        assert_eq!(regs(&[movz(1, 4), 0xb900_0be1, 0xa900_0be1], 1), Some(4));
        // str w1, [x1], #4 writes x1 back.
        assert_eq!(regs(&[movz(1, 4), 0xb800_4421], 1), None);
    }

    #[test]
    fn const_args_without_debug_map() {
        use super::tests_support::{branch, build_macho, movz};
        let data = build_macho(
            4,
            |t, stub| {
                vec![
                    movz(1, 1),
                    0xb940_0002,
                    movz(0, 0),
                    branch(0x9400_0000, t + 12, stub(0)),
                ]
            },
            &["_CCCrypt"],
            &[],
        );
        let c = const_args(&data, &["_CCCrypt"], &[1, 2]).expect("arm64 with import");
        assert_eq!(c.app_module, None);
        assert_eq!(c.calls.len(), 1);
        assert_eq!(c.calls[0].symbol, "_CCCrypt");
        assert_eq!(c.calls[0].args, [Some(1), None]);
        assert_eq!(c.calls[0].module, None);
        assert_eq!(const_args(&data, &["_strcpy"], &[1]), None);
    }
}
