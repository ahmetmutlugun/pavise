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
}

#[derive(Debug, Default)]
pub struct LinkMap {
    pub modules: Vec<String>,
    /// Module that defines `_main`: the app target.
    pub main_module: Option<usize>,
    /// Address and size of `__TEXT,__text`; identifies the binary.
    pub text: (u64, u64),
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
                        let owner = match module_of(path) {
                            Origin::Module(name) => {
                                let next = index.len();
                                let i = *index.entry(name.clone()).or_insert(next);
                                if i == next {
                                    map.modules.push(name);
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
                    if let (Some(a), Some(s), Some("__TEXT"), Some("__text")) = (
                        f.next().and_then(hex),
                        f.next().and_then(hex),
                        f.next(),
                        f.next(),
                    ) {
                        map.text = (a, s);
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
                        shared: is_shared_name(name),
                    });
                }
                Part::Other => {}
            }
        }
        if map.text.1 == 0 || map.ranges.is_empty() {
            bail!("not a linker map: no __text section or symbols");
        }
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

/// Swift emits helpers for imported ObjC/C types (`$sSo17CLLocationManagerCMa`,
/// the type's metadata accessor) into every module that needs one; the linker
/// keeps a single copy. An extension method (`$sSo17CLLocationManagerC5AdKitE…`)
/// has a module name after the type and belongs to that module alone.
fn is_shared_name(name: &str) -> bool {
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
        assert!(is_shared_name("_$sSo17CLLocationManagerCMa"));
        assert!(!is_shared_name("_$sSo17CLLocationManagerC5AdKitE5startyyF"));
        for odd in [
            "_$sSo",
            "_$sSo99x",
            "_$sSo99999999999999999999999xC",
            "_main",
        ] {
            assert!(!is_shared_name(odd));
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
