//! APK scanning against a real aapt-built APK (tests/fixtures/android).

use pavise::android::scan_apk;
use pavise::types::{Platform, Severity};
use pavise::ScanOptions;
use std::io::{Read, Write};
use std::path::PathBuf;

fn opts() -> ScanOptions {
    ScanOptions {
        rules_dir: None,
        min_severity: Severity::Info,
        network: false,
        show_progress: false,
        max_extracted_bytes: None,
        max_in_flight_bytes: None,
    }
}

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/android/tinyapp.apk")
}

#[test]
fn real_apk_manifest_is_decoded() {
    let r = scan_apk(&fixture(), &opts()).unwrap();
    assert_eq!(r.app_info.platform, Platform::Android);
    assert_eq!(r.app_info.identifier, "android.appsecurity.cts.tinyapp");
    assert_eq!(r.app_info.version, "1.0");
    assert_eq!(r.app_info.min_os_version, "API 23");
    // No targetSdkVersion: it defaults to minSdkVersion (23), below the
    // API 24 / 28 / 31 thresholds for user CAs, cleartext and backup.
    let ids: Vec<&str> = r.findings.iter().map(|f| f.id.as_str()).collect();
    for id in ["QS-AND-003", "QS-ANET-001", "QS-ANET-002"] {
        assert!(ids.contains(&id), "{id} missing from {ids:?}");
    }
    assert!(!ids.contains(&"QS-AND-001"), "tinyapp is not debuggable");
    // The launcher activity is exported on purpose and is not reported.
    assert!(!ids.contains(&"QS-AND-004"), "{ids:?}");
}

#[test]
fn string_pass_runs_on_apk_files() {
    // Copy the fixture and add an asset holding an AWS key id.
    let src = std::fs::File::open(fixture()).unwrap();
    let mut zin = zip::ZipArchive::new(src).unwrap();
    let out = tempfile::Builder::new().suffix(".apk").tempfile().unwrap();
    {
        let mut zout = zip::ZipWriter::new(out.reopen().unwrap());
        let o = zip::write::SimpleFileOptions::default();
        for i in 0..zin.len() {
            let mut e = zin.by_index(i).unwrap();
            let name = e.name().unwrap().to_string();
            let mut buf = Vec::new();
            e.read_to_end(&mut buf).unwrap();
            zout.start_file(name, o).unwrap();
            zout.write_all(&buf).unwrap();
        }
        zout.start_file("assets/config.json", o).unwrap();
        zout.write_all(br#"{"aws_key_id": "AKIAIOSFODNN7EXAMPL3"}"#)
            .unwrap();
        zout.finish().unwrap();
    }
    let r = scan_apk(out.path(), &opts()).unwrap();
    assert!(
        r.secrets.iter().any(|s| s.rule_id == "QS-SEC-002"),
        "{:?}",
        r.secrets.iter().map(|s| &s.rule_id).collect::<Vec<_>>()
    );
}
