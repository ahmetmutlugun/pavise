//! Which module of an arm64 binary uses each capability.
//!
//! Code reaches an Apple API through a pointer slot the dynamic linker fills
//! in (`__got`, `__objc_classrefs`), an import stub, or a method name. Loading
//! an address takes a pair of instructions (`ADRP` + `LDR`/`ADD`), so each
//! function is walked with the pages its registers hold.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use goblin::mach::MachO;

use super::table::{Hit, Table};
use crate::binary::callsites::{stub_targets, with_arm64};
use crate::binary::fixups::{self, cstr};
use crate::binary::linkmap::{self, LinkMap, Owner};
use crate::binary::macho::collect_imports;

/// Capability uses of one binary.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Uses {
    /// Everything the binary references, whoever does it.
    pub all: BTreeSet<Hit>,
    /// Module → what it references. Empty without a link map.
    pub by_module: BTreeMap<String, BTreeSet<Hit>>,
    /// References no module could be found for.
    pub unattributed: BTreeSet<Hit>,
}

/// Every section of the arm64 slice, sorted: tells which link map it is from.
pub fn layout(data: &[u8]) -> Option<Vec<linkmap::Section>> {
    with_arm64(data, |m, _| {
        let mut all: Vec<_> = m
            .segments
            .iter()
            .filter_map(|seg| seg.sections().ok())
            .flatten()
            .filter_map(|(s, _)| {
                let (segment, name) = (s.segname().ok()?, s.name().ok()?);
                Some((segment.to_string(), name.to_string(), s.addr, s.size))
            })
            .collect();
        all.sort();
        Some(all)
    })
}

/// Capability uses in `data`, split by module when its link map is given.
/// `None` when the binary has no arm64 code.
pub fn uses(data: &[u8], table: &Table, map: Option<&LinkMap>) -> Option<Uses> {
    with_arm64(data, |macho, slice| uses_in(macho, slice, table, map))
}

struct Section<'a> {
    segment: String,
    name: String,
    addr: u64,
    data: &'a [u8],
}

fn sections<'a>(macho: &MachO<'a>) -> Vec<Section<'a>> {
    macho
        .segments
        .iter()
        .filter_map(|seg| seg.sections().ok())
        .flatten()
        .filter_map(|(s, data)| {
            Some(Section {
                segment: s.segname().ok()?.to_string(),
                name: s.name().ok()?.to_string(),
                addr: s.addr,
                data,
            })
        })
        .collect()
}

fn read_at<'a>(sections: &[Section<'a>], addr: u64) -> Option<&'a [u8]> {
    sections.iter().find_map(|s| {
        let at = usize::try_from(addr.checked_sub(s.addr)?).ok()?;
        s.data.get(at..).filter(|d| !d.is_empty())
    })
}

/// Sections whose pointers serve the whole binary: who owns a slot there says
/// nothing about who uses it.
const SHARED_SLOTS: [&str; 5] = [
    "__got",
    "__auth_got",
    "__la_symbol_ptr",
    "__objc_classrefs",
    "__objc_superrefs",
];

type Targets = HashMap<u64, Vec<Hit>>;

fn uses_in(macho: &MachO, slice: &[u8], table: &Table, map: Option<&LinkMap>) -> Option<Uses> {
    let secs = sections(macho);
    let named = |name: &'static str| secs.iter().filter(move |s| s.name == name);
    let in_section = |addr: u64, name: &'static str| {
        named(name).any(|s| addr >= s.addr && addr - s.addr < s.data.len() as u64)
    };

    let imports = collect_imports(macho, slice);
    let mut out = Uses {
        all: imports.iter().filter_map(|i| table.import(i)).collect(),
        ..Uses::default()
    };
    let pointers_to_text: Vec<(u64, u64)> = named("__objc_selrefs")
        .chain(named("__cfstring"))
        .map(|s| (s.addr, s.data.len() as u64))
        .collect();
    let fixups = fixups::read(
        macho,
        slice,
        |symbol| table.import(symbol).is_some(),
        |slot| {
            pointers_to_text
                .iter()
                .any(|&(addr, len)| slot >= addr && slot - addr < len)
        },
    )
    .unwrap_or_default();
    // A slot's target: from the fixups, or stored as is in older binaries.
    let pointer = |slot: u64| {
        fixups.rebases.get(&slot).copied().or_else(|| {
            let b = read_at(&secs, slot)?.get(..8)?;
            Some(u64::from_le_bytes(b.try_into().ok()?))
        })
    };

    // Addresses that mean "uses this capability" when code refers to them.
    let mut targets = Targets::new();
    for (&slot, symbol) in &fixups.binds {
        if let Some(hit) = table.import(symbol) {
            targets.entry(slot).or_default().push(hit);
        }
    }
    let functions: Vec<&str> = imports
        .iter()
        .map(String::as_str)
        .filter(|i| table.import(i).is_some())
        .collect();
    for (stub, symbol) in stub_targets(macho, slice, &functions) {
        targets
            .entry(stub)
            .or_default()
            .extend(table.import(&symbol));
    }
    for sec in named("__objc_selrefs") {
        for i in 0..sec.data.len() as u64 / 8 {
            let slot = sec.addr.wrapping_add(8 * i);
            let hit = pointer(slot)
                .and_then(|p| read_at(&secs, p))
                .and_then(|d| cstr(d, 0))
                .and_then(|name| table.selector(name));
            if let Some(hit) = hit {
                out.all.insert(hit.clone());
                targets.entry(slot).or_default().push(hit);
            }
        }
    }
    for sec in named("__cstring") {
        let mut at = 0;
        for text in sec.data.split(|&b| b == 0) {
            let hit = std::str::from_utf8(text)
                .ok()
                .and_then(|t| table.class_string(t));
            if let Some(hit) = hit {
                out.all.insert(hit.clone());
                targets
                    .entry(sec.addr.wrapping_add(at))
                    .or_default()
                    .push(hit);
            }
            at += text.len() as u64 + 1;
        }
    }
    // An `@"…"` literal is a 32-byte record holding a pointer to its text.
    for sec in named("__cfstring") {
        for i in 0..sec.data.len() as u64 / 32 {
            let record = sec.addr.wrapping_add(32 * i);
            if let Some(hits) =
                pointer(record.wrapping_add(16)).and_then(|p| targets.get(&p).cloned())
            {
                targets.entry(record).or_default().extend(hits);
            }
        }
    }

    let Some(map) = map else {
        return Some(out);
    };
    // `_objc_msgSend$name` stubs load the method name, then call.
    for sec in named("__objc_stubs") {
        let mut found = Vec::new();
        walk(sec.addr, sec.data, &HashSet::new(), |pc, to| {
            if let Some(hits) = targets.get(&to) {
                found.push((pc.wrapping_sub(4), hits.clone()));
            }
        });
        for (stub, hits) in found {
            targets.entry(stub).or_default().extend(hits);
        }
    }

    let mut toolchain: BTreeSet<Hit> = BTreeSet::new();
    let mut credit = |out: &mut Uses, owner: Owner, hits: &[Hit]| match owner {
        Owner::Module(m) => out
            .by_module
            .entry(map.modules[m].clone())
            .or_default()
            .extend(hits.iter().cloned()),
        Owner::Toolchain => toolchain.extend(hits.iter().cloned()),
        Owner::Unknown => {}
    };
    // Pointers in data (a superclass, a function table) belong to whoever
    // defined that data.
    for (&slot, symbol) in &fixups.binds {
        if SHARED_SLOTS.iter().any(|name| in_section(slot, name)) {
            continue;
        }
        if let (Some(hit), Some(range)) = (table.import(symbol), map.at(slot)) {
            credit(&mut out, range.owner, &[hit]);
        }
    }
    if let Some(text) = named("__text").find(|s| s.segment == "__TEXT") {
        share_with_callers(text, map, &mut targets);
        let starts = map.functions().iter().map(|r| r.start).collect();
        let mut called = HashSet::new();
        walk(text.addr, text.data, &starts, |pc, to| {
            let (Some(hits), Some(range)) = (targets.get(&to), map.at(pc)) else {
                return;
            };
            if range.start != to {
                called.insert(to);
            }
            if !range.shared {
                credit(&mut out, range.owner, hits);
            }
        });
        // Async code is called through a pointer, so its caller isn't seen. A
        // module holding a specialization does use it: compiling its own code
        // made that copy.
        for f in map.functions().iter().filter(|f| f.specialized) {
            if let Some(hits) = targets.get(&f.start).filter(|_| !called.contains(&f.start)) {
                credit(&mut out, f.owner, hits);
            }
        }
    }
    let known: BTreeSet<&Hit> = out.by_module.values().flatten().chain(&toolchain).collect();
    out.unattributed = out
        .all
        .iter()
        .filter(|h| !known.contains(h))
        .cloned()
        .collect();
    Some(out)
}

/// The linker keeps one copy of some functions for all modules, so what such
/// a function uses counts for its callers: make its start address a target.
/// Shared functions call each other, so follow each use up to every caller.
fn share_with_callers(text: &Section, map: &LinkMap, targets: &mut Targets) {
    let functions = map.functions();
    let starts: HashSet<u64> = functions.iter().map(|r| r.start).collect();
    let shared: HashSet<u64> = functions
        .iter()
        .filter(|r| r.shared)
        .map(|r| r.start)
        .collect();
    // Address → the shared functions that refer to it.
    let mut callers: HashMap<u64, BTreeSet<u64>> = HashMap::new();
    for f in functions.iter().filter(|r| r.shared) {
        let Some(from) = f.start.checked_sub(text.addr).map(|a| a as usize) else {
            continue;
        };
        let len = (f.end - f.start) as usize;
        let Some(code) = text.data.get(from..from.saturating_add(len)) else {
            continue;
        };
        walk(f.start, code, &starts, |_, to| {
            if to != f.start && (targets.contains_key(&to) || shared.contains(&to)) {
                callers.entry(to).or_default().insert(f.start);
            }
        });
    }
    let mut queue: Vec<u64> = callers.keys().copied().collect();
    while let Some(used) = queue.pop() {
        let (Some(hits), Some(by)) = (targets.get(&used).cloned(), callers.get(&used)) else {
            continue;
        };
        for &caller in by {
            let known = targets.entry(caller).or_default();
            let before = known.len();
            for hit in &hits {
                if !known.contains(hit) {
                    known.push(hit.clone());
                }
            }
            if known.len() > before {
                queue.push(caller);
            }
        }
    }
}

fn sign_extend(value: u32, bits: u32) -> i64 {
    ((value << (32 - bits)) as i32 >> (32 - bits)) as i64
}

/// Call `on_ref(pc, target)` for every address the code refers to: branches,
/// `ADRP` pairs, and the shorter `ADR`/`LDR` forms the linker rewrites them
/// to. A register's page is forgotten on any other write, after a call, and at
/// each function start. Without that, a leftover page turns plain arithmetic
/// into a reference to someone else's API.
fn walk(addr: u64, code: &[u8], starts: &HashSet<u64>, mut on_ref: impl FnMut(u64, u64)) {
    let mut page = [None::<u64>; 32];
    for (i, word) in code.as_chunks::<4>().0.iter().enumerate() {
        let pc = addr.wrapping_add(4 * i as u64);
        let ins = u32::from_le_bytes(*word);
        if starts.contains(&pc) {
            page = [None; 32];
        }
        let rd = (ins & 31) as usize;
        let base = page[(ins >> 5 & 31) as usize];
        let imm12 = (ins >> 10 & 0xfff) as u64;
        let adr = sign_extend((ins >> 5 & 0x7_ffff) << 2 | (ins >> 29 & 3), 21);
        if ins & 0x9f00_0000 == 0x9000_0000 {
            // ADRP
            page[rd] = Some((pc & !0xfff).wrapping_add_signed(adr << 12));
        } else if ins & 0xffc0_0000 == 0xf940_0000 {
            // LDR Xt, [Xn, #imm]
            if let Some(b) = base {
                on_ref(pc, b.wrapping_add(imm12 << 3));
            }
            page[rd] = None;
        } else if ins & 0xffc0_0000 == 0x9100_0000 {
            // ADD Xd, Xn, #imm
            if let Some(b) = base {
                on_ref(pc, b.wrapping_add(imm12));
            }
            page[rd] = None;
        } else if ins & 0x9f00_0000 == 0x1000_0000 {
            // ADR
            on_ref(pc, pc.wrapping_add_signed(adr));
            page[rd] = None;
        } else if ins & 0xff00_0000 == 0x5800_0000 {
            // LDR Xt, <literal>
            let off = sign_extend(ins >> 5 & 0x7_ffff, 19) * 4;
            on_ref(pc, pc.wrapping_add_signed(off));
            page[rd] = None;
        } else if ins & 0x7c00_0000 == 0x1400_0000 {
            // B, BL. A call may change x0–x17.
            on_ref(
                pc,
                pc.wrapping_add_signed(sign_extend(ins & 0x3ff_ffff, 26) * 4),
            );
            if ins >> 31 == 1 {
                page[..18].fill(None);
            }
        } else {
            // Any other instruction may write Rd (or a pair's second
            // register). Losing a page only risks missing a reference.
            page[rd] = None;
            if ins & 0x3e00_0000 == 0x2800_0000 {
                page[(ins >> 10 & 31) as usize] = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refs(code: &[u32], starts: &[u64]) -> Vec<(u64, u64)> {
        let bytes: Vec<u8> = code.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut out = Vec::new();
        walk(
            0x1000,
            &bytes,
            &starts.iter().copied().collect(),
            |pc, to| out.push((pc, to)),
        );
        out
    }

    /// `ADRP xD, page` from 0x1000.
    fn adrp(rd: u32, page: u32) -> u32 {
        let d = page.wrapping_sub(0x1000) >> 12;
        0x9000_0000 | (d & 3) << 29 | (d >> 2 & 0x7_ffff) << 5 | rd
    }
    const LDR_X0_X8_16: u32 = 0xf940_0900;
    const ADD_X26_X8_16: u32 = 0x9100_411a;

    #[test]
    fn address_pairs_and_short_forms() {
        assert_eq!(
            refs(&[adrp(8, 0x5000), LDR_X0_X8_16], &[]),
            [(0x1004, 0x5010)]
        );
        assert_eq!(
            refs(&[adrp(8, 0x5000), ADD_X26_X8_16], &[]),
            [(0x1004, 0x5010)]
        );
        assert_eq!(refs(&[0x5800_0040], &[]), [(0x1000, 0x1008)]); // LDR x0, .+8
        assert_eq!(refs(&[0x1000_0040], &[]), [(0x1000, 0x1008)]); // ADR x0, .+8
        assert_eq!(refs(&[0x97ff_ffff], &[]), [(0x1000, 0xffc)]); // BL .-4
    }

    #[test]
    fn stale_pages_are_forgotten() {
        let page = adrp(8, 0x5000);
        // ADD x8, x25, x20 (register form) overwrites the page.
        assert_eq!(refs(&[page, 0x8b14_0328, ADD_X26_X8_16], &[]), []);
        // LDP x9, x8, [sp]
        assert_eq!(refs(&[page, 0xa940_23e9, ADD_X26_X8_16], &[]), []);
        // A call, and a new function.
        assert_eq!(refs(&[page, 0x9400_0000, ADD_X26_X8_16], &[]).len(), 1);
        assert_eq!(refs(&[page, ADD_X26_X8_16], &[0x1004]), []);
    }

    /// App (0–3) calls a shared helper and `getifaddrs`; AdKit (4–5) owns the
    /// kept copy of the helper, which calls `dlsym`; Other (6–7) calls it too.
    fn app_with_shared_helper() -> (Vec<u8>, LinkMap) {
        use crate::binary::callsites::tests_support::{branch, build_macho, NOP};
        const BL: u32 = 0x9400_0000;
        let text_at = std::cell::Cell::new(0);
        let data = build_macho(
            8,
            |t, stub| {
                text_at.set(t);
                vec![
                    branch(BL, t, t + 16),
                    branch(BL, t + 4, stub(1)),
                    NOP,
                    NOP,
                    branch(BL, t + 16, stub(0)),
                    NOP,
                    branch(BL, t + 24, t + 16),
                    NOP,
                ]
            },
            &["_dlsym", "_getifaddrs", "_sysctl"],
            &[],
        );
        let t = text_at.get();
        let map = format!(
            "# Arch: arm64\n# Object files:\n[  0] linker synthesized\n[  1] /b/App.build/main.o\n\
             [  2] /b/AdKit.framework/AdKit(a.o)\n[  3] /b/libOther.a(o.o)\n# Sections:\n\
             {t:#x}\t0x20\t__TEXT\t__text\n{:#x}\t0x24\t__TEXT\t__stubs\n# Symbols:\n{t:#x}\t0x10\t[  1] _main\n\
             {:#x}\t0x8\t[  2] _$sSo8NSStringCMa\n{:#x}\t0x8\t[  3] _other\n",
            t + 32,
            t + 16,
            t + 24
        );
        (data, LinkMap::parse(map.as_bytes()).unwrap())
    }

    #[test]
    fn shared_code_counts_for_its_callers() {
        let table = Table::embedded().unwrap();
        let (data, map) = app_with_shared_helper();
        let u = uses(&data, &table, Some(&map)).unwrap();
        let apis = |m: &str| -> Vec<&str> {
            u.by_module
                .get(m)
                .into_iter()
                .flatten()
                .map(|h| h.api.as_str())
                .collect()
        };
        assert_eq!(apis("App"), ["_getifaddrs", "_dlsym"]);
        assert_eq!(apis("Other"), ["_dlsym"]);
        // AdKit only happens to hold the kept copy.
        assert!(apis("AdKit").is_empty());
        // Imported but never referenced: still reported.
        let left: Vec<&str> = u.unattributed.iter().map(|h| h.api.as_str()).collect();
        assert_eq!(left, ["_sysctl"]);
    }

    /// One-instruction functions, all in AdKit but the app's `_main`: each
    /// calls the next one, and the last calls `dlsym`.
    fn call_chain(names: &[&str], main_calls: bool) -> Uses {
        use crate::binary::callsites::tests_support::{branch, build_macho, NOP};
        let (n, text_at) = (names.len() as u32, std::cell::Cell::new(0));
        let code = |t: u32, stub: &dyn Fn(usize) -> u32| {
            text_at.set(t);
            let mut code: Vec<u32> = (0..n)
                .map(|i| branch(0x1400_0000, t + 4 * i, t + 4 * i + 4))
                .chain([branch(0x1400_0000, t + 4 * n, stub(0))])
                .collect();
            if !main_calls {
                code[0] = NOP;
            }
            code
        };
        let data = build_macho(n + 1, code, &["_dlsym"], &[]);
        let t = text_at.get();
        let mut map = format!(
            "# Object files:\n[  1] /b/App.build/main.o\n[  2] /b/libAdKit.a(a.o)\n\
             # Sections:\n{t:#x}\t{:#x}\t__TEXT\t__text\n# Symbols:\n{t:#x}\t0x4\t[  1] _main\n",
            4 * (n + 1)
        );
        for (i, name) in names.iter().enumerate() {
            map += &format!("{:#x}\t0x4\t[  2] {name}\n", t + 4 * (i as u32 + 1));
        }
        let map = LinkMap::parse(map.as_bytes()).unwrap();
        uses(&data, &Table::embedded().unwrap(), Some(&map)).unwrap()
    }

    #[test]
    fn long_chains_of_shared_code_reach_the_caller() {
        let u = call_chain(&["_$sSo8NSStringCMa"; 40], true);
        assert_eq!(u.by_module.keys().collect::<Vec<_>>(), ["App"]);
    }

    #[test]
    fn specialized_code_counts_for_its_callers_or_else_its_owner() {
        let name = "_$sSa6appendyyxnFSo17CLLocationManagerC_Tg5";
        let modules = |main_calls| {
            let u = call_chain(&[name], main_calls);
            u.by_module.into_keys().collect::<Vec<_>>()
        };
        assert_eq!(modules(true), ["App"]);
        assert_eq!(modules(false), ["AdKit"]); // called through a pointer
    }

    #[test]
    fn without_a_link_map_everything_is_listed_together() {
        let table = Table::embedded().unwrap();
        let (data, map) = app_with_shared_helper();
        assert_eq!(layout(&data).unwrap(), map.sections);
        let u = uses(&data, &table, None).unwrap();
        assert_eq!(u.all.len(), 3);
        assert!(u.by_module.is_empty());
        assert!(uses(b"not a binary", &table, None).is_none());
    }
}
