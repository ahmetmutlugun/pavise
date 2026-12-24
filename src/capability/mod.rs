//! What each SDK in an app can do (contacts, motion, loading code by name…),
//! and the `pavise.lock` file that records it. See `docs/sdk-capabilities.md`.

pub mod lock;
pub mod markdown;
pub mod table;
pub mod trace;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use goblin::mach::load_command::CommandVariant;
use rayon::prelude::*;

use crate::binary::callsites::with_arm64;
use crate::binary::linkmap::{self, LinkMap};
use crate::unpacker::{ipa, ByteBudget};
use crate::MAX_IN_FLIGHT_BYTES;
use table::{Hit, Table};
use trace::Uses;

/// Holds references whose module the link map can't tell, so that nothing the
/// app can do goes unlisted.
pub const UNATTRIBUTED: &str = "(unattributed)";

/// Module → capability ID → the APIs that give it.
pub type Modules = BTreeMap<String, BTreeMap<String, BTreeSet<String>>>;

#[derive(Debug)]
pub struct Snapshot {
    pub modules: Modules,
    /// The main binary was split by its link map. Without one, SDKs linked
    /// into it are listed under the app itself.
    pub link_map: bool,
    /// Embedded binaries without arm64 code, which were not read.
    pub skipped: Vec<String>,
    /// Binaries built with link-time optimisation: code of one SDK may be
    /// listed under another.
    pub lto: Vec<String>,
}

/// Read what every module of the app at `ipa_path` can do. Each link map is
/// matched to the binary (app, extension or framework) it was made for.
pub fn collect(ipa_path: &Path, link_maps: &[PathBuf], table: &Table) -> Result<Snapshot> {
    let maps: Vec<LinkMap> = link_maps
        .par_iter()
        .map(|p| linkmap::load(p))
        .collect::<Result<_>>()?;
    let unpacked = ipa::unpack(ipa_path).context("Failed to unpack IPA")?;
    let main = unpacked
        .main_binary_path
        .as_deref()
        .context("Main binary not found (CFBundleExecutable unresolved)")?;
    let paths: Vec<&str> = std::iter::once(main)
        .chain(unpacked.extension_binary_paths.iter().map(String::as_str))
        .chain(unpacked.framework_binary_paths.iter().map(String::as_str))
        .collect();

    let names: BTreeSet<&str> = paths.iter().map(|p| file_name(p)).collect();

    let budget = ByteBudget::new(MAX_IN_FLIGHT_BYTES);
    let read: Vec<(&str, Option<usize>, Option<Uses>)> = paths
        .par_iter()
        .map(|&path| {
            let file = unpacked
                .archive
                .files
                .iter()
                .find(|f| f.path == path)
                .with_context(|| format!("{path} missing from archive"))?;
            let _permit = budget.acquire(file.size);
            let data = unpacked.archive.read(file)?;
            if is_encrypted(&data) {
                bail!("{path} is encrypted by the App Store; use the IPA exported from your own build");
            }
            let layout = trace::layout(&data);
            // Small binaries can have the same sections; their names differ.
            let map = maps.iter().position(|m| {
                layout.as_ref() == Some(&m.sections)
                    && (m.binary == file_name(path) || !names.contains(m.binary.as_str()))
            });
            Ok((path, map, trace::uses(&data, table, map.map(|i| &maps[i]))))
        })
        .collect::<Result<_>>()?;

    for (i, path) in link_maps.iter().enumerate() {
        if !read.iter().any(|(_, map, _)| *map == Some(i)) {
            bail!(
                "Link map {} doesn't match any binary in this IPA; both must come from the same build",
                path.display()
            );
        }
    }

    let mut out = Snapshot {
        modules: Modules::new(),
        link_map: false,
        skipped: Vec::new(),
        lto: Vec::new(),
    };
    for (path, map, uses) in read {
        let Some(uses) = uses else {
            if path == main {
                bail!("Main binary {path} has no arm64 code");
            }
            out.skipped.push(path.to_string());
            continue;
        };
        let Some(map) = map.map(|i| &maps[i]) else {
            out.add(table, &module_name(path), &uses.all);
            continue;
        };
        out.link_map |= path == main;
        if map.lto {
            out.lto.push(module_name(path));
        }
        // The app's own code goes by the binary's name, not the Xcode target's.
        let own = map.main_module.map(|i| map.modules[i].as_str());
        for (module, hits) in &uses.by_module {
            if own == Some(module) {
                out.add(table, &module_name(path), hits);
            } else {
                out.add(table, module, hits);
            }
        }
        out.add(table, UNATTRIBUTED, &uses.unattributed);
    }
    out.skipped.sort();
    Ok(out)
}

impl Snapshot {
    fn add(&mut self, table: &Table, module: &str, hits: &BTreeSet<Hit>) {
        for hit in hits {
            self.modules
                .entry(module.to_string())
                .or_default()
                .entry(table.id(hit.cap).to_string())
                .or_default()
                .insert(hit.api.clone());
        }
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// `…/AdKit.framework/AdKit` → `AdKit`, `…/Share.appex/Share` → `Share.appex`.
fn module_name(path: &str) -> String {
    let mut parts = path.rsplit('/');
    let file = parts.next().unwrap_or(path);
    match parts.next() {
        Some(dir) if dir.ends_with(".appex") => dir.to_string(),
        _ => file.to_string(),
    }
}

fn is_encrypted(data: &[u8]) -> bool {
    with_arm64(data, |m, _| {
        m.load_commands
            .iter()
            .any(|lc| matches!(&lc.command, CommandVariant::EncryptionInfo64(e) if e.cryptid != 0))
            .then_some(())
    })
    .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_names_from_paths() {
        for (path, name) in [
            ("Payload/A.app/A", "A"),
            ("Payload/A.app/Frameworks/AdKit.framework/AdKit", "AdKit"),
            ("Payload/A.app/PlugIns/Share.appex/Share", "Share.appex"),
            ("Payload/A.app/Frameworks/libx.dylib", "libx.dylib"),
        ] {
            assert_eq!(module_name(path), name);
        }
    }

    /// Two extensions whose sections have the same addresses and sizes.
    #[test]
    fn a_link_map_is_only_used_for_its_own_binary() {
        use crate::binary::callsites::tests_support::{branch, build_macho};
        use std::io::Write;

        let text_at = std::cell::Cell::new(0);
        let binary = |import: &str| {
            let code = |t: u32, stub: &dyn Fn(usize) -> u32| {
                text_at.set(t);
                vec![branch(0x1400_0000, t, stub(0))]
            };
            build_macho(1, code, &[import], &[])
        };
        let files = [
            ("App", binary("_sysctl")),
            ("PlugIns/One.appex/One", binary("_dlsym")),
            ("PlugIns/Two.appex/Two", binary("_getifaddrs")),
        ];
        let dir = tempfile::tempdir().unwrap();
        let ipa = dir.path().join("app.ipa");
        let mut zip = zip::ZipWriter::new(std::fs::File::create(&ipa).unwrap());
        let mut add = |path: &str, data: &[u8]| {
            let options = zip::write::SimpleFileOptions::default();
            zip.start_file(format!("Payload/App.app/{path}"), options)
                .unwrap();
            zip.write_all(data).unwrap();
        };
        for (path, data) in &files {
            add(path, data);
            let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
            let plist = format!(
                "<plist version=\"1.0\"><dict><key>CFBundleExecutable</key>\
                 <string>{name}</string></dict></plist>"
            );
            add(
                format!("{dir}/Info.plist").trim_start_matches('/'),
                plist.as_bytes(),
            );
        }
        zip.finish().unwrap();

        let t = text_at.get();
        let map = |name: &str, text_len: u32| {
            let path = dir.path().join(format!("{name}-{text_len}.map"));
            let text = format!(
                "# Path: /b/{name}.appex/{name}\n# Object files:\n\
                 [  1] /b/{name}Target.build/Objects-normal/arm64/x.o\n# Sections:\n\
                 {t:#x}\t{text_len:#x}\t__TEXT\t__text\n{:#x}\t0xc\t__TEXT\t__stubs\n\
                 # Symbols:\n{t:#x}\t0x4\t[  1] _start\n",
                t + 4
            );
            std::fs::write(&path, text).unwrap();
            path
        };
        let table = Table::embedded().unwrap();
        for maps in [vec![map("Two", 4)], vec![map("Two", 4), map("One", 4)]] {
            let s = collect(&ipa, &maps, &table).unwrap();
            // An extension has the same name with and without a link map.
            let names: Vec<_> = s.modules.keys().collect();
            assert_eq!(names, ["App", "One.appex", "Two.appex"]);
            let apis: Vec<_> = s.modules["Two.appex"].values().flatten().collect();
            assert_eq!(apis, ["_getifaddrs"]);
        }
        // Another build's map, and two maps of one binary.
        assert!(collect(&ipa, &[map("Two", 8)], &table).is_err());
        assert!(collect(&ipa, &[map("Two", 4), map("Two", 4)], &table).is_err());
    }
}
