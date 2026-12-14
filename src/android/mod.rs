//! Android APK scanning (prototype).
//!
//! Reuses the platform-neutral parts of the IPA pipeline: the ZIP unpacker and
//! its zip-bomb limits, the per-file string pass (secrets, URLs, emails,
//! ciphers, IPs), bundled trust-store / weak-key checks, tracker detection by
//! domain, scoring and every report format. Android-specific analysis so far
//! is the manifest (`manifest.rs`, decoded by `axml.rs`). DEX API usage,
//! native-library hardening, signing certificates and the network security
//! config are planned (see docs/android-plan.md).

pub mod axml;
pub mod manifest;

use anyhow::{Context, Result};
use rayon::prelude::*;
use std::path::Path;
use std::time::Instant;
use tracing::info;

use crate::patterns::{engine::PatternEngine, secrets, trackers::TrackerDetector};
use crate::scoring::owasp::compute_score;
use crate::types::{AuditEntry, DomainInfo, ScanReport, SecretMatch, Severity};
use crate::unpacker::ipa::{unpack_with_limit, MAX_TOTAL_EXTRACTED};
use crate::{resources, FileScan, ScanOptions, MAX_IN_FLIGHT_BYTES};

/// AXML files start with chunk type 0x0003, header size 8.
pub fn is_axml(data: &[u8]) -> bool {
    data.starts_with(&[0x03, 0x00, 0x08, 0x00])
}

/// Render an AXML tree as `tag attr="value"` lines so the text scanners can
/// read strings that the compiled file stores as UTF-16.
fn axml_text(root: &axml::Element) -> String {
    fn walk(e: &axml::Element, out: &mut String) {
        out.push_str(&e.name);
        for (k, v) in &e.attrs {
            out.push_str(&format!(" {k}=\"{v}\""));
        }
        out.push('\n');
        for c in &e.children {
            walk(c, out);
        }
    }
    let mut out = String::new();
    walk(root, &mut out);
    out
}

/// Scan an Android `.apk`.
pub fn scan_apk(path: &Path, opts: &ScanOptions) -> Result<ScanReport> {
    let start = Instant::now();
    let mut log: Vec<AuditEntry> = Vec::new();
    let mut record = |step: String| {
        log.push(AuditEntry {
            elapsed_ms: start.elapsed().as_millis() as u64,
            step,
        })
    };

    // 1. Unpack (same limits as IPAs; the iOS bundle fields stay empty).
    let max_total = opts.max_extracted_bytes.unwrap_or(MAX_TOTAL_EXTRACTED);
    let unpacked = unpack_with_limit(path, max_total).context("Failed to unpack APK")?;
    let archive = &unpacked.archive;
    record(format!(
        "Unpacked APK: {} files, {:.1} MB",
        archive.files.len(),
        unpacked.hashes.size_bytes as f64 / 1_048_576.0
    ));

    // 2. Manifest.
    let manifest_file = archive
        .files
        .iter()
        .find(|f| f.path == "AndroidManifest.xml")
        .context("AndroidManifest.xml not found in APK")?;
    let manifest_root = axml::parse(&archive.read(manifest_file)?)
        .context("Failed to decode AndroidManifest.xml")?;
    let manifest = manifest::analyze(&manifest_root);
    let mut app_info = manifest.app_info;
    let mut all_findings = manifest.findings;
    record(format!(
        "Manifest: {} v{} ({}), min {} target {}, {} permissions, {} findings",
        app_info.name,
        app_info.version,
        app_info.identifier,
        app_info.min_os_version,
        app_info.sdk_name,
        app_info.permissions.len(),
        all_findings.len()
    ));

    // ABIs from native library folders (lib/<abi>/*.so).
    let mut abis: Vec<String> = archive
        .files
        .iter()
        .filter_map(|f| {
            let mut parts = f.path.split('/');
            (parts.next() == Some("lib") && f.path.ends_with(".so"))
                .then(|| parts.next().map(str::to_string))
                .flatten()
        })
        .collect();
    abis.sort();
    abis.dedup();
    app_info.supported_platforms = abis;

    // 3. One parallel pass over every file: string scan + trust store.
    let pattern_engine = PatternEngine::load(opts.rules_dir.as_deref())?;
    let tracker_detector = TrackerDetector::load(opts.rules_dir.as_deref())?;
    let budget =
        crate::unpacker::ByteBudget::new(opts.max_in_flight_bytes.unwrap_or(MAX_IN_FLIGHT_BYTES));
    let scans: Vec<FileScan> = archive
        .files
        .par_iter()
        .filter(|f| !secrets::is_noise_file(&f.path))
        .map(|f| -> Result<FileScan> {
            let _permit = budget.acquire(f.size);
            let data = archive.read(f)?;
            let mut scan = FileScan::default();
            // Compiled XML keeps its strings as UTF-16: scan a text rendering.
            let rendered = is_axml(&data)
                .then(|| axml::parse(&data).ok().map(|r| axml_text(&r)))
                .flatten();
            let text_bytes: &[u8] = rendered.as_deref().map_or(&data, str::as_bytes);
            crate::scan_strings(f, text_bytes, &pattern_engine, &mut scan);
            scan.findings.extend(resources::trust::scan(&f.path, &data));
            Ok(scan)
        })
        .collect::<Result<_>>()?;

    let mut all_secrets: Vec<SecretMatch> = Vec::new();
    let mut all_emails = Vec::new();
    let mut all_domains: Vec<DomainInfo> = Vec::new();
    for s in scans {
        all_secrets.extend(s.secrets);
        all_emails.extend(s.emails);
        all_domains.extend(s.domains);
        all_findings.extend(s.findings);
    }
    all_emails.sort();
    all_emails.dedup();
    all_domains.sort_by(|a, b| a.domain.cmp(&b.domain));
    all_domains.dedup_by(|a, b| a.domain == b.domain);
    all_secrets = secrets::deduplicate(all_secrets);
    all_secrets = secrets::drop_superseded(all_secrets);
    secrets::mark_known_test_keys(&mut all_secrets);
    all_findings = crate::deduplicate_findings(all_findings);
    record(format!(
        "String scan: {} secrets, {} domains, {} emails",
        all_secrets.len(),
        all_domains.len(),
        all_emails.len()
    ));

    // 4. Trackers (by domain only until DEX class signatures land).
    let domain_strings: Vec<String> = all_domains.iter().map(|d| d.domain.clone()).collect();
    let trackers = tracker_detector.detect(&domain_strings, &[], &[]);

    // 5. Score, map, filter.
    let (security_score, grade) = compute_score(&all_findings, &all_secrets);
    for f in &mut all_findings {
        if let Some((cat, masvs)) = crate::scoring::mapping::owasp_for(&f.id) {
            f.owasp_mobile = Some(cat.to_string());
            f.owasp_masvs = masvs.map(str::to_string);
        }
    }
    for s in &mut all_secrets {
        if let Some((cat, masvs)) = crate::scoring::mapping::owasp_for(&s.rule_id) {
            s.owasp_mobile = Some(cat.to_string());
            s.owasp_masvs = masvs.map(str::to_string);
        }
    }
    let all_findings = crate::filter_by_severity(all_findings, &opts.min_severity);
    let owasp_summary =
        crate::compute_owasp_summary(&all_findings, &all_secrets, &opts.min_severity);
    let scan_duration_ms = start.elapsed().as_millis() as u64;
    record(format!(
        "Scoring: {security_score}/100 ({grade}), {} high findings",
        all_findings
            .iter()
            .filter(|f| f.severity == Severity::High)
            .count()
    ));
    info!("APK scan completed in {scan_duration_ms}ms — score: {security_score}/100 ({grade})");

    Ok(ScanReport {
        scanner: crate::types::ScannerInfo::current(),
        app_info,
        file_hashes: unpacked.hashes,
        main_binary: None,
        framework_binaries: Vec::new(),
        extension_binaries: Vec::new(),
        findings: all_findings,
        domains: all_domains,
        emails: all_emails,
        trackers,
        secrets: all_secrets,
        firebase: None,
        scan_duration_ms,
        security_score,
        grade,
        scan_log: log,
        domain_intel: Vec::new(),
        framework_components: Vec::new(),
        provisioning: None,
        owasp_summary,
        baseline_diff: None,
    })
}
