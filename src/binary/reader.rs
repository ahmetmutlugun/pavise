//! Reading Mach-O files that may be crafted to harm the scanner.
//!
//! goblin trusts counts and indexes in the file: a header claiming four billion
//! symbols is iterated four billion times, and a bind record naming a segment
//! that doesn't exist panics. Everything that parses a Mach-O goes through
//! [`parse`], and symbols and binds are read by [`symbols`] and [`binds`]. Never
//! call `Mach::parse`, `MachO::imports` or iterate `MachO::symbols` elsewhere.
//!
//! The rule for each limit: work and memory stay proportional to the file size.

use anyhow::{bail, ensure, Context, Result};
use goblin::mach::load_command::CommandVariant;
use goblin::mach::MachO;

pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;

const FAT_MAGIC: [u8; 4] = [0xca, 0xfe, 0xba, 0xbe];
const MH_MAGIC: u32 = 0xfeed_face;
const MH_MAGIC_64: u32 = 0xfeed_facf;
/// Universal binaries hold a handful of architectures.
const MAX_ARCHES: usize = 16;

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    let b = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(b.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    let b = b.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(b.try_into().ok()?))
}

/// CPU type and bytes of every architecture in a thin or universal binary.
/// Entries that point outside the file are left out.
pub fn arches(data: &[u8]) -> Result<Vec<(u32, &[u8])>> {
    if !data.starts_with(&FAT_MAGIC) {
        let cpu = u32_at(data, 4).context("Mach-O header is cut off")?;
        return Ok(vec![(cpu, data)]);
    }
    let be = |at: usize| u32_at(data, at).map(u32::swap_bytes);
    let count = be(4).context("Universal header is cut off")? as usize;
    ensure!(
        count <= MAX_ARCHES,
        "Universal binary claims {count} architectures"
    );
    Ok((0..count)
        .filter_map(|i| {
            let at = 8 + 20 * i;
            let start = be(at + 8)? as usize;
            let end = start.checked_add(be(at + 12)? as usize)?;
            Some((be(at)?, data.get(start..end)?))
        })
        .collect())
}

/// The arm64 architecture of a binary.
pub fn arm64(data: &[u8]) -> Option<(MachO<'_>, &[u8])> {
    let slice = arches(data)
        .ok()?
        .into_iter()
        .find(|(cpu, _)| *cpu == CPU_TYPE_ARM64)?
        .1;
    Some((parse(slice).ok()?, slice))
}

/// Parse one architecture (from [`arches`]).
pub fn parse(slice: &[u8]) -> Result<MachO<'_>> {
    check_load_commands(slice)?;
    Ok(MachO::parse(slice, 0)?)
}

/// Reject load commands no linker writes, and that would make the scan do more
/// work than the file's size justifies.
fn check_load_commands(slice: &[u8]) -> Result<()> {
    const CUT_OFF: &str = "Load commands are cut off";
    let is_64 = match u32_at(slice, 0) {
        Some(MH_MAGIC_64) => true,
        Some(MH_MAGIC) => false,
        _ => bail!("Not a little-endian Mach-O"),
    };
    let count = u32_at(slice, 16).context(CUT_OFF)?;
    let mut at = if is_64 { 32 } else { 28 };
    // Sections and segments don't overlap, so together they fit in the file.
    let mut left = slice.len().saturating_mul(4);
    let mut spend = |offset: Option<u32>, size: Option<u64>| -> Result<()> {
        let (offset, size) = (offset.context(CUT_OFF)?, size.context(CUT_OFF)?);
        let inside = usize::try_from(size)
            .ok()
            .and_then(|n| slice.get(offset as usize..)?.get(..n));
        // goblin reads one that lies outside the file as empty.
        left = left
            .checked_sub(inside.map_or(0, <[u8]>::len))
            .context("Sections overlap")?;
        Ok(())
    };
    // goblin adds these up to find the entry point, and overflows.
    let check_text = |cmd: &[u8], address: Option<u64>, offset: Option<u64>| -> Result<()> {
        let sane = address >= offset && address < Some(1 << 63);
        ensure!(
            sane || cmd.get(8..15) != Some(b"__TEXT\0"),
            "Impossible __TEXT address"
        );
        Ok(())
    };
    for _ in 0..count {
        let id = u32_at(slice, at).context(CUT_OFF)?;
        let size = u32_at(slice, at + 4).context(CUT_OFF)? as usize;
        ensure!(size >= 8, "Load command is too small");
        let cmd = slice.get(at..at + size).context(CUT_OFF)?;
        match id & 0x7fff_ffff {
            // LC_SEGMENT_64, LC_SEGMENT
            0x19 => {
                let sections = u32_at(cmd, 64).context(CUT_OFF)? as usize;
                ensure!(72 + 80 * sections <= size, "Section headers are cut off");
                check_text(cmd, u64_at(cmd, 24), u64_at(cmd, 40))?;
                spend(
                    u64_at(cmd, 40)
                        .and_then(|o| u32::try_from(o).ok())
                        .or(Some(u32::MAX)),
                    u64_at(cmd, 48),
                )?;
                for i in 0..sections {
                    let s = 72 + 80 * i;
                    spend(u32_at(cmd, s + 48), u64_at(cmd, s + 40))?;
                }
            }
            0x1 => {
                let sections = u32_at(cmd, 48).context(CUT_OFF)? as usize;
                ensure!(56 + 68 * sections <= size, "Section headers are cut off");
                let (address, offset) = (u32_at(cmd, 24), u32_at(cmd, 32));
                check_text(cmd, address.map(u64::from), offset.map(u64::from))?;
                spend(offset, u32_at(cmd, 36).map(u64::from))?;
                for i in 0..sections {
                    let s = 56 + 68 * i;
                    spend(u32_at(cmd, s + 40), u32_at(cmd, s + 36).map(u64::from))?;
                }
            }
            // LC_LOAD_DYLIB, _ID_, _WEAK_, _REEXPORT_, _LAZY_, _UPWARD_; LC_RPATH
            0xc | 0xd | 0x18 | 0x1f | 0x20 | 0x23 | 0x1c => {
                let name = u32_at(cmd, 8).context(CUT_OFF)? as usize;
                let ends = cmd.get(name..).is_some_and(|n| n.contains(&0));
                ensure!(ends, "Library name is cut off");
            }
            // LC_MAIN
            0x28 => {
                let entry = u64_at(cmd, 8).context(CUT_OFF)?;
                ensure!(
                    entry <= slice.len() as u64,
                    "Entry point is outside the file"
                );
            }
            _ => {}
        }
        at += size;
    }
    Ok(())
}

/// A symbol table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Symbol<'a> {
    pub name: &'a str,
    pub n_type: u8,
    pub value: u64,
}

/// The `LC_SYMTAB` symbol table of a binary.
#[derive(Clone, Copy)]
pub struct Symbols<'a> {
    slice: &'a [u8],
    entries: usize,
    strings: usize,
    count: usize,
    is_64: bool,
}

/// The symbol table of `macho`, parsed from `slice`.
pub fn symbols<'a>(macho: &MachO, slice: &'a [u8]) -> Option<Symbols<'a>> {
    let table = macho
        .load_commands
        .iter()
        .rev()
        .find_map(|lc| match &lc.command {
            CommandVariant::Symtab(t) => Some(*t),
            _ => None,
        })?;
    let entries = table.symoff as usize;
    let size = if macho.is_64 { 16 } else { 12 };
    Some(Symbols {
        slice,
        entries,
        strings: table.stroff as usize,
        // The table can't hold more than fits between its start and the file's end.
        count: (table.nsyms as usize).min(slice.len().saturating_sub(entries) / size),
        is_64: macho.is_64,
    })
}

impl<'a> Symbols<'a> {
    /// Name bytes, type and value of one entry.
    fn entry(&self, index: usize) -> Option<(&'a [u8], u8, u64)> {
        let at = self.entries + index * if self.is_64 { 16 } else { 12 };
        let name = self.strings.checked_add(u32_at(self.slice, at)? as usize)?;
        let name = self.slice.get(name..)?;
        let end = memchr::memchr(0, name).unwrap_or(name.len());
        let value = if self.is_64 {
            u64_at(self.slice, at + 8)?
        } else {
            u32_at(self.slice, at + 8)? as u64
        };
        Some((&name[..end], *self.slice.get(at + 4)?, value))
    }

    /// Every symbol whose name is text. Many entries can point into one long
    /// name, so the names together may be no longer than a few times the file.
    pub fn iter(self) -> impl Iterator<Item = Symbol<'a>> {
        self.indexed().map(|(_, s)| s)
    }

    /// [`iter`](Self::iter) with each symbol's place in the table.
    pub fn indexed(self) -> impl Iterator<Item = (usize, Symbol<'a>)> {
        let mut left = Budget::new("symbol names", self.slice);
        (0..self.count)
            .filter_map(move |i| Some((i, self.entry(i)?)))
            .take_while(move |(_, (name, ..))| left.spend(name.len()))
            .filter_map(|(i, (name, n_type, value))| {
                let name = std::str::from_utf8(name).ok()?;
                Some((
                    i,
                    Symbol {
                        name,
                        n_type,
                        value,
                    },
                ))
            })
    }
}

/// Stops work that a real file never needs.
struct Budget {
    what: &'static str,
    left: usize,
}

impl Budget {
    /// Far above any real app (names are a fraction of a binary), and still
    /// quick to get through.
    const TIMES_FILE: usize = 16;

    fn new(what: &'static str, slice: &[u8]) -> Self {
        Budget {
            what,
            left: slice.len().saturating_mul(Self::TIMES_FILE),
        }
    }

    fn spend(&mut self, bytes: usize) -> bool {
        match self.left.checked_sub(bytes.saturating_add(1)) {
            Some(left) => {
                self.left = left;
                true
            }
            None => {
                tracing::warn!(
                    "Mach-O is malformed: too many {}; the rest was skipped",
                    self.what
                );
                self.left = 0;
                false
            }
        }
    }
}

/// Call `on_bind(symbol, slot address)` for every pointer that dyld fills in,
/// from `LC_DYLD_INFO` (binaries built for iOS 14 and older; newer ones have
/// chained fixups instead). Stops at the first malformed record.
pub fn binds<'a>(macho: &MachO, slice: &'a [u8], mut on_bind: impl FnMut(&'a str, u64)) {
    let info = macho
        .load_commands
        .iter()
        .rev()
        .find_map(|lc| match &lc.command {
            CommandVariant::DyldInfo(i) | CommandVariant::DyldInfoOnly(i) => Some(*i),
            _ => None,
        });
    let Some(info) = info else { return };
    let segments: Vec<(u64, u64)> = macho
        .segments
        .iter()
        .map(|s| (s.vmaddr, s.vmsize))
        .collect();
    let mut left = Budget::new("binds", slice);
    for (offset, size) in [
        (info.bind_off, info.bind_size),
        (info.lazy_bind_off, info.lazy_bind_size),
    ] {
        let start = offset as usize;
        let end = start.saturating_add(size as usize).min(slice.len());
        if let Some(code) = slice.get(start..end) {
            run_binds(code, macho.is_64, &segments, &mut left, &mut on_bind);
        }
    }
}

/// The bind opcodes of `<mach-o/loader.h>`. `None` ends a malformed stream.
fn run_binds<'a>(
    code: &'a [u8],
    is_64: bool,
    segments: &[(u64, u64)],
    left: &mut Budget,
    on_bind: &mut impl FnMut(&'a str, u64),
) -> Option<()> {
    let pointer = if is_64 { 8u64 } else { 4 };
    let mut at = 0;
    let mut name = "";
    let (mut segment, mut offset) = (0usize, 0u64);
    while at < code.len() {
        let (op, imm) = (code[at] & 0xf0, code[at] & 0x0f);
        at += 1;
        // How many pointers this opcode binds, and the distance between them.
        let (count, step) = match op {
            // DONE. Lazy binds have one after every symbol.
            0x00 => {
                (name, segment, offset) = ("", 0, 0);
                continue;
            }
            // SET_DYLIB_ORDINAL_IMM, SET_DYLIB_SPECIAL_IMM, SET_TYPE_IMM
            0x10 | 0x30 | 0x50 => continue,
            // SET_DYLIB_ORDINAL_ULEB, SET_ADDEND_SLEB
            0x20 | 0x60 => {
                uleb(code, &mut at)?;
                continue;
            }
            // SET_SYMBOL_TRAILING_FLAGS_IMM
            0x40 => {
                let len = memchr::memchr(0, &code[at..])?;
                name = std::str::from_utf8(&code[at..at + len]).ok()?;
                at += len + 1;
                continue;
            }
            // SET_SEGMENT_AND_OFFSET_ULEB
            0x70 => {
                segment = imm as usize;
                offset = uleb(code, &mut at)?;
                continue;
            }
            // ADD_ADDR_ULEB; adding a "negative" number wraps around.
            0x80 => {
                offset = offset.wrapping_add(uleb(code, &mut at)?);
                continue;
            }
            // DO_BIND, _ADD_ADDR_ULEB, _ADD_ADDR_IMM_SCALED, _ULEB_TIMES_SKIPPING_ULEB
            0x90 => (1, pointer),
            0xa0 => (1, pointer.wrapping_add(uleb(code, &mut at)?)),
            0xb0 => (1, pointer * (imm as u64 + 1)),
            0xc0 => {
                let count = uleb(code, &mut at)?;
                (count, pointer.wrapping_add(uleb(code, &mut at)?))
            }
            _ => return None,
        };
        let &(address, size) = segments.get(segment)?;
        for _ in 0..count {
            // dyld refuses to bind outside the segment as well.
            if offset >= size || !left.spend(name.len()) {
                return None;
            }
            on_bind(name, address.wrapping_add(offset));
            offset = offset.wrapping_add(step);
        }
    }
    Some(())
}

/// Variable-length number. Also skips a signed one, whose value isn't needed.
fn uleb(code: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    for i in 0..10 {
        let byte = *code.get(*at)?;
        *at += 1;
        value |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 64-bit arm64 Mach-O: `commands`, then `body`. The body starts at the
    /// returned offset.
    fn macho(commands: &[Vec<u32>], body: &[u8]) -> (Vec<u8>, usize) {
        let words: Vec<u32> = commands.concat();
        let header = [
            MH_MAGIC_64,
            CPU_TYPE_ARM64,
            0,
            2,
            commands.len() as u32,
            4 * words.len() as u32,
            0,
            0,
        ];
        let mut b: Vec<u8> = header
            .iter()
            .chain(&words)
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let at = b.len();
        b.extend(body);
        (b, at)
    }

    fn symtab(count: u32, entries: &[(u32, u8, u64)], strings: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        for (name, n_type, value) in entries {
            body.extend(name.to_le_bytes());
            body.extend([*n_type, 0, 0, 0]);
            body.extend(value.to_le_bytes());
        }
        let strings_at = 56 + body.len() as u32;
        body.extend(strings);
        macho(
            &[vec![2, 24, 56, count, strings_at, strings.len() as u32]],
            &body,
        )
        .0
    }

    /// LC_SEGMENT_64 without sections: 0x40 bytes of memory at 0x1000.
    fn segment() -> Vec<u32> {
        vec![
            0x19, 72, 0, 0, 0, 0, 0x1000, 0, 0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]
    }

    fn bound(code: &[u8]) -> Vec<(String, u64)> {
        let at = 32 + 72 + 48;
        let info = vec![
            0x8000_0022,
            48,
            0,
            0,
            at,
            code.len() as u32,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        let (data, start) = macho(&[segment(), info], code);
        assert_eq!(start, at as usize);
        let mut out = Vec::new();
        binds(&parse(&data).unwrap(), &data, |name, addr| {
            out.push((name.to_string(), addr))
        });
        out
    }

    #[test]
    fn reads_symbols() {
        let data = symtab(3, &[(1, 1, 0), (4, 15, 7), (90_000, 1, 0)], b"\0_a\0_bc\0");
        let table = symbols(&parse(&data).unwrap(), &data).unwrap();
        let found: Vec<_> = table
            .indexed()
            .map(|(i, s)| (i, s.name, s.n_type, s.value))
            .collect();
        assert_eq!(found, [(0, "_a", 1, 0), (1, "_bc", 15, 7)]);
    }

    #[test]
    fn a_huge_symbol_count_ends_with_the_file() {
        let data = symtab(u32::MAX, &[(1, 1, 0)], b"\0_a\0");
        let table = symbols(&parse(&data).unwrap(), &data).unwrap();
        assert_eq!(table.count, 1);
        assert_eq!(table.iter().count(), 1);
    }

    #[test]
    fn many_symbols_sharing_a_long_name_run_out_of_budget() {
        for fill in [b'a', 0xff] {
            let mut strings = vec![fill; 10_000];
            strings.push(0);
            let entries: Vec<_> = (0..5_000).map(|i| (i, 1, 0)).collect();
            let data = symtab(5_000, &entries, &strings);
            let mut left = Budget::new("", &data);
            let table = symbols(&parse(&data).unwrap(), &data).unwrap();
            let used: usize = table.iter().map(|s| s.name.len() + 1).sum();
            assert!(used <= left.left && !left.spend(usize::MAX), "{used}");
            assert!(table.iter().count() < 5_000);
        }
    }

    #[test]
    fn reads_binds() {
        // _x at 0x1000; ×2 skipping 8; then _y after moving back by 8.
        let code = [
            &[0x11, 0x40][..],
            b"_x\0",
            &[0x51, 0x70, 0, 0x90, 0xc0, 2, 8],
            &[0x40],
            b"_y\0",
            &[
                0x80, 0xf8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 0xb1, 0xa0, 0, 0,
            ],
        ]
        .concat();
        let at = |n: &str, a| (n.to_string(), a);
        assert_eq!(
            bound(&code),
            [
                at("_x", 0x1000),
                at("_x", 0x1008),
                at("_x", 0x1018),
                at("_y", 0x1020),
                at("_y", 0x1030)
            ]
        );
    }

    #[test]
    fn malformed_binds_stop() {
        let set = [&[0x40][..], b"_x\0"].concat();
        // A segment that doesn't exist (goblin panics on this one).
        assert_eq!(bound(&[&set[..], &[0x75, 0, 0x90]].concat()), []);
        // Four billion binds: only those inside the segment.
        let many = [0x70, 0, 0xc0, 0xff, 0xff, 0xff, 0xff, 0x0f, 0];
        assert_eq!(bound(&[&set[..], &many].concat()).len(), 8);
        // The same with a step that never leaves the segment.
        let stay = [
            0x70, 0, 0xc0, 0xff, 0xff, 0xff, 0xff, 0x0f, 0xf8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 1,
        ];
        assert!(bound(&[&set[..], &stay].concat()).len() < 10_000);
        // Cut off in the middle of a name or a number.
        assert_eq!(bound(b"\x40_x"), []);
        assert_eq!(bound(&[&set[..], &[0x70, 0x80]].concat()), []);
    }

    #[test]
    fn rejects_impossible_load_commands() {
        let fails = |commands: &[Vec<u32>], why: &str| {
            let error = parse(&macho(commands, &[0; 64]).0).unwrap_err().to_string();
            assert!(error.contains(why), "{error}");
        };
        let mut sections = segment();
        sections[16] = u32::MAX; // nsects
        fails(&[sections], "Section headers are cut off");
        fails(&[vec![0xc, 4]], "too small");
        fails(&[vec![0xc, 0x1000]], "cut off");
        // A library name that runs on past its load command.
        fails(&[vec![0xc, 28, 24, 0, 0, 0, 0x4141_4141]], "Library name");
        // Segments that all cover the whole file.
        let mut whole = segment();
        whole[12] = 32 + 10 * 72;
        fails(&vec![whole; 10], "overlap");
        let main = vec![0x8000_0028, 24, 0xffff_ffff, 0xffff_ffff, 0, 0];
        fails(&[main], "Entry point");
        // __TEXT in memory before its place in the file.
        let mut text = segment();
        text[2] = u32::from_le_bytes(*b"__TE");
        text[3] = u32::from_le_bytes(*b"XT\0\0");
        text[10] = 0x2000;
        fails(&[text], "__TEXT");
        assert!(parse(b"\xcf\xfa\xed\xfe").is_err());
    }

    #[test]
    fn universal_binaries() {
        let mut fat = Vec::new();
        let thin = macho(&[], b"").0;
        for w in [
            0xcafe_babeu32,
            3,
            7,
            0,
            68,
            4,
            0,
            CPU_TYPE_ARM64,
            0,
            68,
            32,
            0,
            12,
            0,
            60,
            9_999,
            0,
        ] {
            fat.extend(w.to_be_bytes());
        }
        fat.extend(&thin);
        // The third entry points outside the file.
        let found: Vec<_> = arches(&fat).unwrap().iter().map(|a| a.0).collect();
        assert_eq!(found, [7, CPU_TYPE_ARM64]);
        assert_eq!(arm64(&fat).unwrap().1, thin);
        fat[4..8].fill(0xff);
        assert!(arches(&fat).is_err());
        assert!(arches(b"").is_err());
    }
}
