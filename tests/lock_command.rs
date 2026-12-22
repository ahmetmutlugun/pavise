//! `pavise lock` through the real binary: files written and exit codes.

mod common;

use std::path::Path;
use std::process::{Command, Output};

use common::{minimal_macho, IpaBuilder};

fn lock(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pavise"))
        .arg("lock")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run pavise")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// An IPA file on disk; `scan` and `lock` both go by its extension or content.
fn ipa(dir: &Path, name: &str, framework: Option<Vec<u8>>) -> String {
    let mut b = IpaBuilder::new("App");
    if let Some(data) = framework {
        b = b.add_bundle_file("Frameworks/AdKit.framework/AdKit", data);
    }
    std::fs::copy(b.build().path(), dir.join(name)).unwrap();
    name.to_string()
}

/// arm64 Mach-O whose symbol table imports `symbols`.
fn macho_importing(symbols: &[&str]) -> Vec<u8> {
    let mut strings = vec![0u8];
    let mut nlists = Vec::new();
    for s in symbols {
        nlists.extend((strings.len() as u32).to_le_bytes());
        nlists.extend([0x01, 0, 0, 0]); // N_UNDF | N_EXT
        nlists.extend(0u64.to_le_bytes());
        strings.extend(s.as_bytes());
        strings.push(0);
    }
    let mut b = minimal_macho();
    b[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds
    b[20..24].copy_from_slice(&24u32.to_le_bytes()); // sizeofcmds
    let symoff = 32 + 24u32;
    let stroff = symoff + nlists.len() as u32;
    for w in [
        0x2, // LC_SYMTAB
        24,
        symoff,
        symbols.len() as u32,
        stroff,
        strings.len() as u32,
    ] {
        b.extend(w.to_le_bytes());
    }
    b.extend(nlists);
    b.extend(strings);
    b
}

const CONTACTS: &str = "_OBJC_CLASS_$_CNContactStore";

#[test]
fn an_update_that_can_do_more_fails_the_check_until_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let old = ipa(dir.path(), "old.ipa", Some(macho_importing(&["_dlsym"])));
    let new = ipa(
        dir.path(),
        "new.ipa",
        Some(macho_importing(&["_dlsym", CONTACTS])),
    );

    let out = lock(dir.path(), &[&old]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let written = std::fs::read_to_string(dir.path().join("pavise.lock")).unwrap();
    assert!(
        written.contains("AdKit:\n  - dynamic-loading\n"),
        "{written}"
    );

    assert_eq!(lock(dir.path(), &[&old, "--check"]).status.code(), Some(0));

    let out = lock(dir.path(), &[&new, "--check"]);
    assert_eq!(out.status.code(), Some(1));
    let shown = text(&out.stdout);
    assert!(
        shown.contains("AdKit") && shown.contains("CNContactStore"),
        "{shown}"
    );
    // --check never writes.
    let after = std::fs::read_to_string(dir.path().join("pavise.lock")).unwrap();
    assert_eq!(after, written);

    assert_eq!(
        lock(dir.path(), &[&new, "--accept", "AdKit"]).status.code(),
        Some(0)
    );
    assert_eq!(lock(dir.path(), &[&new, "--check"]).status.code(), Some(0));
    // The old build can now do less than the lockfile says: not a failure.
    assert_eq!(lock(dir.path(), &[&old, "--check"]).status.code(), Some(0));
}

#[test]
fn problems_exit_with_2() {
    let dir = tempfile::tempdir().unwrap();
    let app = ipa(dir.path(), "app.ipa", None);
    let fails = |args: &[&str], why: &str| {
        let out = lock(dir.path(), args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(text(&out.stderr).contains(why), "{}", text(&out.stderr));
    };
    fails(&[&app, "--check"], "pavise.lock not found");
    fails(&["missing.ipa"], "Error");
    std::fs::write(dir.path().join("bad.map"), "not a map").unwrap();
    fails(&[&app, "--link-map", "bad.map"], "not a linker map");
    std::fs::write(dir.path().join("pavise.lock"), "junk").unwrap();
    fails(&[&app, "--check"], "Not a valid pavise.lock");
}

#[test]
fn scanning_still_needs_a_file() {
    let out = Command::new(env!("CARGO_BIN_EXE_pavise")).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
}
