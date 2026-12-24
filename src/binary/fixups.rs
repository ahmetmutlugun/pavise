//! Pointer slots the dynamic linker fills in: which imported symbol each one is
//! bound to, and where each internal pointer leads.
//!
//! goblin 0.8 reads the older `LC_DYLD_INFO` opcodes but not
//! `LC_DYLD_CHAINED_FIXUPS`, which every app targeting iOS 14+ uses. There the
//! pointers themselves form linked lists inside each page.
//!
//! Everything here comes from an untrusted file: offsets are bounds-checked,
//! and a chain only moves forward within its page, so it always ends.

use std::collections::HashMap;

use goblin::mach::load_command::CommandVariant;
use goblin::mach::MachO;

use super::reader;

/// Pointer formats (`DYLD_CHAINED_PTR_*` in `<mach-o/fixup-chains.h>`).
const PTR_ARM64E: u16 = 1;
const PTR_64: u16 = 2;
const PTR_64_OFFSET: u16 = 6;
const PTR_ARM64E_USERLAND: u16 = 9;
const PTR_ARM64E_USERLAND24: u16 = 12;
/// `page_start` value of a page without fixups.
const PAGE_START_NONE: u16 = 0xffff;

#[derive(Debug, Default)]
pub struct Fixups {
    /// Slot address → imported symbol.
    pub binds: HashMap<u64, String>,
    /// Slot address → address it points to. Only for chained fixups; older
    /// binaries hold the address itself in the slot.
    pub rebases: HashMap<u64, u64>,
}

/// Binds whose symbol passes `want_bind`, and rebases whose slot address
/// passes `want_rebase` (a large app has millions; keep the few you need).
/// `None` when the fixups are missing or malformed.
pub fn read(
    macho: &MachO,
    data: &[u8],
    want_bind: impl Fn(&str) -> bool,
    want_rebase: impl Fn(u64) -> bool,
) -> Option<Fixups> {
    let chained = macho.load_commands.iter().find_map(|lc| match &lc.command {
        CommandVariant::DyldChainedFixups(c) => Some((c.dataoff as usize, c.datasize as usize)),
        _ => None,
    });
    let Some((off, size)) = chained else {
        let mut out = Fixups::default();
        reader::binds(macho, data, |name, slot| {
            if want_bind(name) {
                out.binds.insert(slot, name.to_string());
            }
        });
        return Some(out);
    };
    let blob = data.get(off..off.checked_add(size)?)?;
    let segments: Vec<Segment> = macho
        .segments
        .iter()
        .map(|s| Segment {
            vmaddr: s.vmaddr,
            data: s.data,
        })
        .collect();
    // Rebase targets are relative to the Mach-O header (start of __TEXT).
    let base = macho
        .segments
        .iter()
        .find(|s| s.fileoff == 0 && s.filesize != 0)
        .map_or(0, |s| s.vmaddr);
    chained_fixups(blob, &segments, base, want_bind, want_rebase)
}

struct Segment<'a> {
    vmaddr: u64,
    data: &'a [u8],
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        b.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// NUL-terminated string at `at`.
pub fn cstr(b: &[u8], at: usize) -> Option<&str> {
    let rest = b.get(at..)?;
    std::str::from_utf8(&rest[..memchr::memchr(0, rest)?]).ok()
}

fn chained_fixups(
    blob: &[u8],
    segments: &[Segment],
    base: u64,
    want_bind: impl Fn(&str) -> bool,
    want_rebase: impl Fn(u64) -> bool,
) -> Option<Fixups> {
    let starts = u32_at(blob, 4)? as usize;
    let imports = u32_at(blob, 8)? as usize;
    let symbols = u32_at(blob, 12)? as usize;
    let count = u32_at(blob, 16)? as usize;
    let import_format = u32_at(blob, 20)?;
    if u32_at(blob, 24)? != 0 {
        return None; // compressed symbol names: never emitted by Apple's linker
    }
    let import_size = match import_format {
        1 => 4,
        2 => 8,
        3 => 16,
        _ => return None,
    };
    // `count` is untrusted: the entries must fit in the blob.
    if count > blob.len() / import_size {
        return None;
    }
    let wanted: Vec<Option<&str>> = (0..count)
        .map(|i| {
            let at = imports.checked_add(i * import_size)?;
            let name = match import_format {
                3 => (u64_at(blob, at)? >> 32) as usize,
                _ => (u32_at(blob, at)? >> 9) as usize,
            };
            cstr(blob, symbols.checked_add(name)?).filter(|n| want_bind(n))
        })
        .collect();

    let mut out = Fixups::default();
    let segment_count = u32_at(blob, starts)? as usize;
    for (i, segment) in segments.iter().enumerate().take(segment_count) {
        let info = u32_at(blob, starts.checked_add(4 + 4 * i)?)? as usize;
        if info == 0 {
            continue; // no fixups in this segment
        }
        let at = starts.checked_add(info)?;
        let page_size = u16_at(blob, at + 4)? as usize;
        let format = Format::new(u16_at(blob, at + 6)?)?;
        let pages = u16_at(blob, at + 20)? as usize;
        for page in 0..pages {
            let first = u16_at(blob, at + 22 + 2 * page)?;
            if first == PAGE_START_NONE {
                continue;
            }
            let page_at = page * page_size;
            let mut offset = first as usize;
            while offset < page_size {
                let Some(raw) = u64_at(segment.data, page_at + offset) else {
                    break;
                };
                let slot = segment.vmaddr.wrapping_add((page_at + offset) as u64);
                match format.decode(raw, base) {
                    Pointer::Bind(n) => {
                        if let Some(name) = wanted.get(n).copied().flatten() {
                            out.binds.insert(slot, name.to_string());
                        }
                    }
                    Pointer::Rebase(target) => {
                        if want_rebase(slot) {
                            out.rebases.insert(slot, target);
                        }
                    }
                }
                match format.next(raw) {
                    0 => break,
                    n => offset += n,
                }
            }
        }
    }
    Some(out)
}

enum Pointer {
    /// Index into the import table.
    Bind(usize),
    /// Address inside this image.
    Rebase(u64),
}

#[derive(Clone, Copy)]
struct Format {
    arm64e: bool,
    /// Rebase targets are offsets from the image base, not addresses.
    relative: bool,
    /// Bits of the import index in an arm64e bind.
    ordinal_mask: u64,
}

impl Format {
    fn new(format: u16) -> Option<Self> {
        let (arm64e, relative, ordinal_mask) = match format {
            PTR_64 => (false, false, 0),
            PTR_64_OFFSET => (false, true, 0),
            PTR_ARM64E => (true, false, 0xffff),
            PTR_ARM64E_USERLAND => (true, true, 0xffff),
            PTR_ARM64E_USERLAND24 => (true, true, 0xff_ffff),
            _ => return None,
        };
        Some(Format {
            arm64e,
            relative,
            ordinal_mask,
        })
    }

    fn decode(self, raw: u64, base: u64) -> Pointer {
        if !self.arm64e {
            if raw >> 63 == 1 {
                return Pointer::Bind((raw & 0xff_ffff) as usize);
            }
            let target = raw & 0xf_ffff_ffff;
            return Pointer::Rebase(if self.relative {
                base.wrapping_add(target)
            } else {
                target
            });
        }
        let auth = raw >> 63 == 1;
        if raw >> 62 & 1 == 1 {
            return Pointer::Bind((raw & self.ordinal_mask) as usize);
        }
        // Signed pointers always hold a 32-bit offset from the image base.
        if auth {
            return Pointer::Rebase(base.wrapping_add(raw & 0xffff_ffff));
        }
        let target = raw & 0x7ff_ffff_ffff;
        Pointer::Rebase(if self.relative {
            base.wrapping_add(target)
        } else {
            target
        })
    }

    /// Bytes to the next pointer in the chain; 0 ends it.
    fn next(self, raw: u64) -> usize {
        if self.arm64e {
            (raw >> 51 & 0x7ff) as usize * 8
        } else {
            (raw >> 51 & 0xfff) as usize * 4
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixup blob for one segment with one page, importing `names`.
    fn blob(format: u16, page_start: u16, names: &[&str]) -> Vec<u8> {
        let starts = 28u32;
        let imports = starts + 8 + 24;
        let symbols = imports + 4 * names.len() as u32;
        let mut b = Vec::new();
        for w in [0, starts, imports, symbols, names.len() as u32, 1, 0] {
            b.extend(w.to_le_bytes());
        }
        b.extend(1u32.to_le_bytes()); // one segment
        b.extend(8u32.to_le_bytes()); // its info, relative to starts
        b.extend(24u32.to_le_bytes());
        b.extend(0x4000u16.to_le_bytes());
        b.extend(format.to_le_bytes());
        b.extend(0u64.to_le_bytes());
        b.extend(0u32.to_le_bytes());
        b.extend(1u16.to_le_bytes());
        b.extend(page_start.to_le_bytes());
        let mut strings = vec![0u8];
        for n in names {
            b.extend(((strings.len() as u32) << 9 | 1).to_le_bytes());
            strings.extend(n.as_bytes());
            strings.push(0);
        }
        b.extend(strings);
        b
    }

    fn slots(words: &[u64]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    fn run(blob: &[u8], data: &[u8]) -> Option<Fixups> {
        let seg = [Segment {
            vmaddr: 0x1_0000_8000,
            data,
        }];
        chained_fixups(blob, &seg, 0x1_0000_0000, |n| n != "_skip", |_| true)
    }

    #[test]
    fn follows_a_chain_of_binds_and_rebases() {
        let b = blob(PTR_64_OFFSET, 0, &["_dlsym", "_skip"]);
        let next = 2u64 << 51; // 2 × 4 bytes
        let data = slots(&[1 << 63 | next, next | 0x1234, 1 << 63 | 1, 1 << 63]);
        let f = run(&b, &data).unwrap();
        // The last slot isn't part of the chain; `_skip` is filtered out.
        assert_eq!(f.binds.len(), 1);
        assert_eq!(f.binds[&0x1_0000_8000], "_dlsym");
        assert_eq!(f.rebases[&0x1_0000_8008], 0x1_0000_1234);
    }

    #[test]
    fn arm64e_signed_and_plain_pointers() {
        let b = blob(PTR_ARM64E_USERLAND24, 0, &["_dlsym"]);
        let next = 1u64 << 51; // 1 × 8 bytes
        let data = slots(&[
            0b11 << 62 | next,
            1 << 63 | 0xffff << 32 | next | 0x40,
            0x80,
        ]);
        let f = run(&b, &data).unwrap();
        assert_eq!(f.binds[&0x1_0000_8000], "_dlsym");
        assert_eq!(f.rebases[&0x1_0000_8008], 0x1_0000_0040);
        assert_eq!(f.rebases[&0x1_0000_8010], 0x1_0000_0080);
    }

    #[test]
    fn malformed_input_is_rejected_or_bounded() {
        let good = blob(PTR_64_OFFSET, 0, &["_dlsym"]);
        for len in 0..good.len() {
            let _ = run(&good[..len], &slots(&[1 << 63]));
        }
        // Import count far beyond the blob must not allocate or loop.
        let mut huge = good.clone();
        huge[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(run(&huge, &[]).is_none());
        // An ordinal past the import table, and a chain leaving the segment.
        let f = run(&good, &slots(&[1 << 63 | 0xfff << 51 | 99])).unwrap();
        assert!(f.binds.is_empty());
        // Unknown pointer format.
        assert!(run(&blob(77, 0, &[]), &slots(&[0])).is_none());
        // A page without fixups.
        assert!(run(
            &blob(PTR_64, PAGE_START_NONE, &["_dlsym"]),
            &slots(&[1 << 63])
        )
        .unwrap()
        .binds
        .is_empty());
    }
}
