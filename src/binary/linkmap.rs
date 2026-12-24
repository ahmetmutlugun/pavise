//! Apple linker map files (`LD_GENERATE_MAP_FILE=YES`): which object file each
//! address of a linked binary came from.
//!
//! Vendor SDKs ship without debug info, so the debug map (`callsites.rs`)
//! can't name them once they are linked into the app. The link map can, and
//! still applies after `strip`, which doesn't move code.

use std::collections::HashMap;

use anyhow::{bail, Context, Result};

use crate::binary::callsites::module_of_object;

/// Where a range of the binary came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    /// Index into [`LinkMap::modules`].
    Module(usize),
    /// Xcode's own support libraries (compiler-rt, Swift back-deployment).
    Toolchain,
    /// Made by the linker, or from a file whose module can't be told.
    Unknown,
}

#[derive(Debug, Clone, Copy)]
pub struct Range {
    pub start: u64,
    pub end: u64,
    pub owner: Owner,
    /// The linker keeps one copy of this code for everyone that needs it, so
    /// `owner` is only the library it was found in first.
    pub shared: bool,
    /// Shared, and made by the compiler because `owner` uses it.
    pub specialized: bool,
}

/// A section's segment, name, address and size.
pub type Section = (String, String, u64, u64);

#[derive(Debug, Default)]
pub struct LinkMap {
    pub modules: Vec<String>,
    /// The target the binary was built from. It defines `_main`, except in
    /// extensions, where it is the one linked from its own object files.
    pub main_module: Option<usize>,
    /// File name of the linked binary.
    pub binary: String,
    /// Every section of the linked binary, sorted.
    pub sections: Vec<Section>,
    /// Link-time optimisation was used. It can move code of one module into
    /// another's function, which the map then lists under that other module.
    pub lto: bool,
    /// Address and size of `__TEXT,__text`.
    text: (u64, u64),
    /// Sorted by address, at most one per start address.
    ranges: Vec<Range>,
}

#[derive(PartialEq)]
enum Part {
    Other,
    Files,
    Sections,
    Symbols,
}

impl LinkMap {
    pub fn parse(data: &[u8]) -> Result<Self> {
        let mut map = LinkMap::default();
        let mut owners: HashMap<u32, Owner> = HashMap::new();
        let mut index: HashMap<String, usize> = HashMap::new();
        let mut target = None;
        let mut part = Part::Other;
        // Symbol names can hold any bytes, so split before decoding.
        for line in data.split(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(line);
            let line = line.trim_end_matches('\r');
            if let Some(header) = line.strip_prefix("# ") {
                // `# Address  Size  File  Name` is a column title, not a part.
                part = match header {
                    "Object files:" => Part::Files,
                    "Sections:" => Part::Sections,
                    "Symbols:" => Part::Symbols,
                    h if h.ends_with(':') => Part::Other,
                    h => {
                        if let Some(path) = h.strip_prefix("Path: ") {
                            map.binary = path.rsplit('/').next().unwrap_or(path).to_string();
                        }
                        if h.strip_prefix("Arch: ")
                            .is_some_and(|a| !a.starts_with("arm64"))
                        {
                            bail!("link map is for {h}, not arm64");
                        }
                        continue;
                    }
                };
                continue;
            }
            match part {
                Part::Files => {
                    if let Some((id, path)) = file_entry(line) {
                        // `/tmp/lto.o`, or `App_lto.o` from Xcode.
                        map.lto |= path.ends_with("/lto.o") || path.ends_with("_lto.o");
                        let owner = match module_of(path) {
                            Origin::Module(name) => {
                                let next = index.len();
                                let i = *index.entry(name.clone()).or_insert(next);
                                if i == next {
                                    map.modules.push(name);
                                }
                                if path.contains("/Objects-normal/") {
                                    target.get_or_insert(i);
                                }
                                Owner::Module(i)
                            }
                            Origin::Toolchain => Owner::Toolchain,
                            Origin::Unknown => Owner::Unknown,
                        };
                        owners.insert(id, owner);
                    }
                }
                Part::Sections => {
                    let mut f = line.split_whitespace();
                    if let (Some(addr), Some(size), Some(segment), Some(name)) = (
                        f.next().and_then(hex),
                        f.next().and_then(hex),
                        f.next(),
                        f.next(),
                    ) {
                        if (segment, name) == ("__TEXT", "__text") {
                            map.text = (addr, size);
                        }
                        map.sections
                            .push((segment.to_string(), name.to_string(), addr, size));
                    }
                }
                Part::Symbols => {
                    let Some((start, size, id, name)) = symbol_entry(line) else {
                        continue;
                    };
                    let owner = owners.get(&id).copied().unwrap_or(Owner::Unknown);
                    if name == "_main" {
                        if let Owner::Module(m) = owner {
                            map.main_module = Some(m);
                        }
                    }
                    map.ranges.push(Range {
                        start,
                        end: start.saturating_add(size),
                        owner,
                        shared: is_imported_type_helper(name) || is_specialization(name),
                        specialized: is_specialization(name),
                    });
                }
                Part::Other => {}
            }
        }
        if map.text.1 == 0 || map.ranges.is_empty() {
            bail!("not a linker map: no __text section or symbols");
        }
        map.main_module = map.main_module.or(target);
        map.sections.sort();
        map.merge_aliases();
        Ok(map)
    }

    /// Folded functions are listed as extra names at the kept copy's address,
    /// with size 0 and no file. Keep the real entry and remember it is shared.
    fn merge_aliases(&mut self) {
        self.ranges
            .sort_by_key(|r| (r.start, std::cmp::Reverse(r.end)));
        self.ranges.dedup_by(|alias, kept| {
            if alias.start != kept.start {
                return false;
            }
            kept.shared |= alias.shared || alias.owner == Owner::Unknown;
            if kept.owner == Owner::Unknown {
                kept.owner = alias.owner;
            }
            true
        });
        // Real functions don't overlap. Overlapping ones would be walked many times.
        for i in 1..self.ranges.len() {
            self.ranges[i - 1].end = self.ranges[i - 1].end.min(self.ranges[i].start);
        }
    }

    /// The range containing `addr`.
    pub fn at(&self, addr: u64) -> Option<&Range> {
        let i = self
            .ranges
            .partition_point(|r| r.start <= addr)
            .checked_sub(1)?;
        Some(&self.ranges[i]).filter(|r| addr < r.end)
    }

    /// Ranges inside `__TEXT,__text`, in address order.
    pub fn functions(&self) -> &[Range] {
        let (start, size) = self.text;
        let from = self.ranges.partition_point(|r| r.start < start);
        let to = self
            .ranges
            .partition_point(|r| r.start < start.saturating_add(size));
        &self.ranges[from..to]
    }
}

/// Generic code compiled for one type, such as `Array<CLLocationManager>.append`:
/// every module that uses it has a copy. Marked `T`, optionally `t` and the
/// numbers of dropped arguments, then `g` or `G` and 5 (the compiler pass).
fn is_specialization(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("_$s") else {
        return false;
    };
    rest.match_indices('T').any(|(i, _)| {
        let mark = &rest[i + 1..];
        let mark = mark.strip_prefix('t').map_or(mark, |m| {
            m.trim_start_matches(|c: char| c.is_ascii_digit() || c == '_')
        });
        mark.starts_with("g5") || mark.starts_with("G5")
    })
}

/// Swift emits helpers for imported ObjC/C types (`$sSo17CLLocationManagerCMa`,
/// the type's metadata accessor) into every module that needs one; the linker
/// keeps a single copy. An extension method (`$sSo17CLLocationManagerC5AdKitE…`)
/// has a module name after the type and belongs to that module alone.
fn is_imported_type_helper(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("_$sSo") else {
        return false;
    };
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let Ok(len) = rest[..digits].parse::<usize>() else {
        return false;
    };
    // Type name, then one letter for its kind (class, struct, …).
    let after = digits.saturating_add(len).saturating_add(1);
    rest.as_bytes()
        .get(after)
        .is_some_and(|b| !b.is_ascii_digit())
}

enum Origin {
    Module(String),
    Toolchain,
    Unknown,
}

fn module_of(path: &str) -> Origin {
    if path == "linker synthesized" {
        return Origin::Unknown;
    }
    if path.contains(".xctoolchain/usr/lib/") {
        return Origin::Toolchain;
    }
    // A static framework that is one object file: `…/Foo.framework/Foo`.
    let mut parts = path.rsplit('/');
    if let (Some(file), Some(dir)) = (parts.next(), parts.next()) {
        if !file.ends_with(')') && dir.strip_suffix(".framework") == Some(file) {
            return Origin::Module(file.to_string());
        }
    }
    module_of_object(path).map_or(Origin::Unknown, Origin::Module)
}

fn hex(s: &str) -> Option<u64> {
    u64::from_str_radix(s.strip_prefix("0x")?, 16).ok()
}

/// `[  2] /path/libFoo.a(x.o)`
fn file_entry(line: &str) -> Option<(u32, &str)> {
    let (id, path) = line.strip_prefix('[')?.split_once("] ")?;
    Some((id.trim().parse().ok()?, path))
}

/// `0x100004068<TAB>0x0000002C<TAB>[  2] _one`
fn symbol_entry(line: &str) -> Option<(u64, u64, u32, &str)> {
    let mut f = line.splitn(3, '\t');
    let (start, size) = (hex(f.next()?)?, hex(f.next()?.trim())?);
    let (id, name) = file_entry(f.next()?)?;
    Some((start, size, id, name))
}

/// Read and parse a link map file.
pub fn load(path: &std::path::Path) -> Result<LinkMap> {
    let data =
        std::fs::read(path).with_context(|| format!("Cannot read link map {}", path.display()))?;
    LinkMap::parse(&data).with_context(|| format!("Cannot use link map {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAP: &str = "# Path: /b/App
# Arch: arm64
# Object files:
[  0] linker synthesized
[  1] /b/Intermediates.noindex/App.build/Release-iphoneos/App.build/Objects-normal/arm64/main.o
[  2] /b/Products/AdKit.framework/AdKit(AdKit-arm64.o)
[  3] /b/Products/One.framework/One
[  4] /A/XcodeDefault.xctoolchain/usr/lib/swift/iphoneos/libswiftCompatibility56.a(x.o)
# Sections:
# Address\tSize    \tSegment\tSection
0x1000\t0x00000100\t__TEXT\t__text
0x2000\t0x00000010\t__DATA\t__objc_data
# Symbols:
# Address\tSize    \tFile  Name
0x1000\t0x00000020\t[  1] _main
0x1020\t0x00000020\t[  2] -[AdKit start]
0x1040\t0x00000010\t[  2] _$sSo17CLLocationManagerCMa
0x1050\t0x00000000\t[  0] _$s3One5ErrorV
0x1050\t0x00000010\t[  2] _$s5AdKit5ErrorV
0x1060\t0x00000010\t[  4] _swift_helper
0x2000\t0x00000010\t[  3] _OBJC_CLASS_$_One

# Dead Stripped Symbols:
#        \tSize    \tFile  Name
<<dead>>\t0x00000010\t[  2] _gone
";

    fn name(m: &LinkMap, addr: u64) -> String {
        match m.at(addr).map(|r| r.owner) {
            Some(Owner::Module(i)) => m.modules[i].clone(),
            other => format!("{other:?}"),
        }
    }

    #[test]
    fn addresses_map_to_modules() {
        let m = LinkMap::parse(MAP.as_bytes()).unwrap();
        assert_eq!(m.binary, "App");
        assert_eq!(m.sections[0].1, "__objc_data");
        assert_eq!(m.text, (0x1000, 0x100));
        assert_eq!(m.main_module.map(|i| m.modules[i].as_str()), Some("App"));
        assert_eq!(name(&m, 0x1000), "App");
        assert_eq!(name(&m, 0x103c), "AdKit");
        assert_eq!(name(&m, 0x1060), "Some(Toolchain)");
        assert_eq!(name(&m, 0x2008), "One");
        assert_eq!(name(&m, 0x1070), "None"); // gap
        assert_eq!(name(&m, 0xfff), "None");
        assert_eq!(m.functions().len(), 5);
    }

    #[test]
    fn shared_copies_are_marked() {
        let m = LinkMap::parse(MAP.as_bytes()).unwrap();
        assert!(!m.at(0x1020).unwrap().shared);
        assert!(m.at(0x1040).unwrap().shared); // imported-type helper
        assert!(m.at(0x1050).unwrap().shared); // folded with One's copy
        assert_eq!(name(&m, 0x1050), "AdKit");
    }

    #[test]
    fn extension_methods_are_not_shared() {
        assert!(is_imported_type_helper("_$sSo17CLLocationManagerCMa"));
        assert!(!is_imported_type_helper(
            "_$sSo17CLLocationManagerC5AdKitE5startyyF"
        ));
        for odd in [
            "_$sSo",
            "_$sSo99x",
            "_$sSo99999999999999999999999xC",
            "_main",
        ] {
            assert!(!is_imported_type_helper(odd));
        }
    }

    #[test]
    fn specializations_are_shared() {
        for name in [
            "_$sSa6appendyyxnFSo17CLLocationManagerC_Tg5",
            "_$ss22_ContiguousArrayBufferV5countAByxGSi_tcfCSo17CLLocationManagerC_Tt1g5",
            "_$sSD17dictionaryLiteralSDyxq_Gx_q_td_tcfCSS_ypTt0g5Tf4g_n",
            "_$s5AdKit4keepyyxlFSi_TG5TA",
        ] {
            assert!(is_specialization(name), "{name}");
        }
        for name in [
            "_$s5AdKit5startyyF",
            "_$s5AdKit3TagV",
            "-[Tg5 start]",
            "_$sT",
            "_$sTt",
        ] {
            assert!(!is_specialization(name), "{name}");
        }
    }

    #[test]
    fn the_target_is_known_without_a_main_function() {
        // An extension starts in NSExtensionMain.
        let map = MAP.replace("_main", "_$s3App5ShareC4loadyyF");
        let m = LinkMap::parse(map.as_bytes()).unwrap();
        assert_eq!(m.main_module.map(|i| m.modules[i].as_str()), Some("App"));
    }

    #[test]
    fn link_time_optimisation_is_noticed() {
        assert!(!LinkMap::parse(MAP.as_bytes()).unwrap().lto);
        for path in ["/tmp/lto.o", "/b/arm64/App_lto.o"] {
            let map = MAP.replace("# Sections:", &format!("[  5] {path}\n# Sections:"));
            assert!(LinkMap::parse(map.as_bytes()).unwrap().lto);
        }
    }

    #[test]
    fn other_files_are_rejected() {
        assert!(LinkMap::parse(b"hello").is_err());
        assert!(LinkMap::parse(b"").is_err());
        let x86 = MAP.replace("arm64\n# Object", "x86_64\n# Object");
        assert!(LinkMap::parse(x86.as_bytes()).is_err());
    }

    #[test]
    fn odd_bytes_in_names_are_kept() {
        let mut data = MAP.as_bytes().to_vec();
        data.extend(b"\n# Symbols:\n0x3000\t0x00000008\t[  2] literal string: \xff\xfe\n");
        let m = LinkMap::parse(&data).unwrap();
        assert_eq!(name(&m, 0x3000), "AdKit");
    }
}
