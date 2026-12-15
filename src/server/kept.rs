//! Opt-in report keeping ("Keep this report"): a scan's report saved to disk
//! for `PAVISE_KEEP_DAYS` so its owner can reopen it after the 1 h in-memory
//! store has dropped it. Off unless `PAVISE_KEEP_DIR` is set.
//!
//! One JSON file per scan id, `<uuid>.json`, holding the report, its expiry
//! and the SHA-256 of a random deletion code. The code itself is returned once
//! to the uploader and never stored. The IPA is never kept. See
//! [kept reports](../../docs/kept-reports.md).

use std::{
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::types::ScanReport;

/// Request header that carries the deletion code on `DELETE /api/scan/:id`.
pub const DELETE_TOKEN_HEADER: &str = "x-pavise-delete-token";
/// Response header with the deletion code, sent once when a report is kept.
pub const KEPT_TOKEN_HEADER: &str = "x-pavise-delete-token";
/// Response header with the kept report's scan id (the JSON body has none).
pub const KEPT_SCAN_ID_HEADER: &str = "x-pavise-scan-id";
/// Response header with the kept report's expiry (Unix seconds).
pub const KEPT_UNTIL_HEADER: &str = "x-pavise-kept-until";

const SECS_PER_DAY: u64 = 24 * 60 * 60;

/// Longest `PAVISE_KEEP_DAYS` accepted (10 years).
pub const MAX_KEEP_DAYS: u64 = 3650;

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// What a successful keep hands back to the uploader.
pub struct Kept {
    pub token: String,
    pub expires_unix: u64,
}

/// On-disk record, written by reference so saving doesn't copy the report.
#[derive(Serialize)]
struct RecordRef<'a> {
    version: u32,
    created_unix: u64,
    expires_unix: u64,
    token_sha256: &'a str,
    report: &'a ScanReport,
}

#[derive(Deserialize)]
struct Record {
    expires_unix: u64,
    report: ScanReport,
}

/// Only the fields the sweep and delete need (serde skips the report).
#[derive(Deserialize)]
struct RecordMeta {
    expires_unix: u64,
    #[serde(default)]
    token_sha256: String,
}

/// The canonical file for `id`, or `None` if `id` isn't a UUID. Parsing and
/// re-formatting the id is what keeps request input out of the path.
fn path_for(dir: &Path, id: &str) -> Option<PathBuf> {
    let id = Uuid::parse_str(id).ok()?;
    Some(dir.join(format!("{}.json", id.hyphenated())))
}

/// True for names this module writes (`<hyphenated-uuid>.json`), so the sweep
/// and the cap never touch anything else that shares the directory.
fn is_report_name(name: &str) -> bool {
    name.strip_suffix(".json")
        .and_then(|stem| {
            let id = Uuid::parse_str(stem).ok()?;
            Some(id.hyphenated().to_string() == stem)
        })
        .unwrap_or(false)
}

fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// Constant-time, so response timing can't reveal a stored hash prefix.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

fn new_token() -> String {
    // Two v4 UUIDs: 244 random bits from the OS RNG.
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn unix_to_time(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

/// Number of kept reports in `dir`.
pub fn count(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .filter(|e| is_report_name(&e.file_name().to_string_lossy()))
                .count()
        })
        .unwrap_or(0)
}

/// Write `report` under `id`, kept for `days` from `now`. Atomic: the file
/// appears complete or not at all. Refused once `dir` holds `max_reports`
/// (a soft cap: concurrent saves can overshoot it by a few).
///
/// The file's modification time is set to its expiry, so the sweep can skip
/// live reports without reading them.
pub fn save(
    dir: &Path,
    id: &str,
    report: &ScanReport,
    days: u64,
    max_reports: usize,
    now: u64,
) -> std::io::Result<Kept> {
    let path = path_for(dir, id)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad scan id"))?;
    if count(dir) >= max_reports {
        return Err(std::io::Error::new(
            std::io::ErrorKind::StorageFull,
            format!("kept-report limit of {max_reports} reached"),
        ));
    }
    let token = new_token();
    let token_sha256 = hash_token(&token);
    let expires_unix = now.saturating_add(days.saturating_mul(SECS_PER_DAY));
    let record = RecordRef {
        version: 1,
        created_unix: now,
        expires_unix,
        token_sha256: &token_sha256,
        report,
    };
    let json = serde_json::to_vec(&record).map_err(std::io::Error::other)?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".kept-")
        .suffix(".tmp")
        .tempfile_in(dir)?;
    tmp.write_all(&json)?;
    tmp.as_file().set_modified(unix_to_time(expires_unix))?;
    tmp.as_file().sync_all()?;
    tmp.persist(&path).map_err(|e| e.error)?;
    Ok(Kept {
        token,
        expires_unix,
    })
}

/// True if a kept report file exists for `id` (expired or not).
pub fn exists(dir: &Path, id: &str) -> bool {
    path_for(dir, id).is_some_and(|p| p.exists())
}

/// The kept report for `id` if it exists and hasn't expired. An expired
/// file is deleted on the spot, so expiry never waits for the sweep.
pub fn load(dir: &Path, id: &str, now: u64) -> Option<(ScanReport, u64)> {
    let path = path_for(dir, id)?;
    let bytes = std::fs::read(&path).ok()?;
    let record: Record = match serde_json::from_slice(&bytes) {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "Unreadable kept report");
            return None;
        }
    };
    if record.expires_unix <= now {
        std::fs::remove_file(&path).ok();
        return None;
    }
    Some((record.report, record.expires_unix))
}

#[derive(Debug, PartialEq, Eq)]
pub enum DeleteOutcome {
    Deleted,
    WrongToken,
    NotFound,
}

/// Delete the kept report for `id` if `token` is its deletion code.
pub fn delete(dir: &Path, id: &str, token: &str, now: u64) -> DeleteOutcome {
    let Some(path) = path_for(dir, id) else {
        return DeleteOutcome::NotFound;
    };
    let Ok(bytes) = std::fs::read(&path) else {
        return DeleteOutcome::NotFound;
    };
    let Ok(record) = serde_json::from_slice::<RecordMeta>(&bytes) else {
        return DeleteOutcome::NotFound;
    };
    if record.expires_unix <= now {
        std::fs::remove_file(&path).ok();
        return DeleteOutcome::NotFound;
    }
    if !same(&hash_token(token.trim()), &record.token_sha256) {
        return DeleteOutcome::WrongToken;
    }
    match std::fs::remove_file(&path) {
        Ok(()) => DeleteOutcome::Deleted,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => DeleteOutcome::NotFound,
        Err(e) => {
            tracing::error!(error = %e, "Failed to delete kept report");
            DeleteOutcome::NotFound
        }
    }
}

/// Delete every expired kept report, and temp files left by a crash mid-save.
/// Returns how many reports were removed.
///
/// Only `<uuid>.json` files are considered. A file whose modification time
/// (set to its expiry by `save`) is still in the future is skipped unread.
/// Otherwise the file is read: a read error leaves it alone (it may be
/// transient), an unparseable file is deleted (it can never be served), and a
/// parsed one is deleted only if its recorded expiry has passed.
pub fn sweep(dir: &Path, now: u64) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(".kept-") && name.ends_with(".tmp") {
            let stale = entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age.as_secs() > 3600);
            if stale {
                std::fs::remove_file(&path).ok();
            }
            continue;
        }
        if !is_report_name(&name) {
            continue;
        }
        let mtime = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        if mtime.is_some_and(|m| m > now) {
            continue;
        }
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(error = %e, "Kept report unreadable during sweep; left in place");
                continue;
            }
        };
        let expired = match serde_json::from_slice::<RecordMeta>(&bytes) {
            Ok(meta) if meta.expires_unix > now => {
                // Live, but its mtime was changed: restore it so later
                // sweeps skip the file again. Best effort.
                if let Ok(f) = std::fs::File::options().write(true).open(&path) {
                    f.set_modified(unix_to_time(meta.expires_unix)).ok();
                }
                false
            }
            Ok(_) => true,
            Err(e) => {
                tracing::warn!(error = %e, "Corrupt kept report deleted");
                true
            }
        };
        if expired && std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_rejects_non_uuid_ids() {
        let dir = Path::new("/kept");
        assert!(path_for(dir, "../etc/passwd").is_none());
        assert!(path_for(dir, "").is_none());
        let id = Uuid::new_v4().to_string();
        assert_eq!(path_for(dir, &id), Some(dir.join(format!("{id}.json"))));
        // Other UUID spellings map to the same canonical file.
        let upper = id.to_uppercase();
        assert_eq!(path_for(dir, &upper), path_for(dir, &id));
    }

    #[test]
    fn tokens_are_long_and_distinct() {
        let a = new_token();
        assert_eq!(a.len(), 64);
        assert_ne!(a, new_token());
    }

    #[test]
    fn same_is_exact() {
        assert!(same("abc", "abc"));
        assert!(!same("abc", "abd"));
        assert!(!same("abc", "ab"));
    }
}
