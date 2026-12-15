use std::{path::PathBuf, time::Duration};

use super::proxy::{Cidr, EdgeSecret};

/// Resolved server configuration parsed from environment variables.
///
/// All values are read once at startup. Invalid values are collected and
/// reported together so every misconfiguration is visible at once rather
/// than one-at-a-time.
#[derive(Debug, Clone)]
pub struct Config {
    /// TCP port to listen on. Env: `PORT` (default: 3000).
    pub port: u16,
    /// Directory containing Vite-built frontend assets. Env: `PAVISE_DIST_DIR`.
    pub dist_dir: PathBuf,
    /// Maximum simultaneous IPA scans. Env: `PAVISE_MAX_SCANS` (default: 4).
    pub max_concurrent_scans: usize,
    /// Maximum upload size in bytes. Env: `PAVISE_MAX_UPLOAD_BYTES` (default: 512 MiB).
    ///
    /// The old default was 15 GiB which could exhaust memory inside an 8 GiB
    /// Docker container before the scan even started.
    pub max_upload_bytes: u64,
    /// Directory for chunked-upload temp files. Env: `PAVISE_UPLOAD_DIR`.
    pub upload_dir: PathBuf,
    /// Maximum requests per IP per minute. Env: `PAVISE_RATE_LIMIT` (default: 20).
    pub rate_limit_max: u32,
    /// How long the hash cache keeps a report for re-uploads of the same file.
    /// Env: `PAVISE_CACHE_TTL_HOURS` (default: 1, matching the 1 h result store and the
    /// scan page's "kept in memory for one hour" promise).
    pub cache_ttl: Duration,
    /// Max entries in each of the result store and hash cache; oldest evicted
    /// first. Env: `PAVISE_CACHE_MAX_ENTRIES` (default: 256).
    pub cache_max_entries: usize,
    /// Zip-bomb cap on one scan's total decompressed bytes (declared sizes).
    /// Env: `PAVISE_MAX_EXTRACTED_BYTES` (default: 1.5 GiB).
    pub max_extracted_bytes: u64,
    /// Max bytes of inflated files one scan holds at once; bounds its peak
    /// memory. Env: `PAVISE_MAX_IN_FLIGHT_BYTES` (default: 512 MiB).
    pub max_in_flight_bytes: u64,
    /// Max concurrent headless-Chrome PDF renders. Env: `PAVISE_MAX_PDF` (default: 2).
    pub max_pdf_renders: usize,
    /// Max in-progress chunked uploads (bounds disk use). Env:
    /// `PAVISE_MAX_UPLOAD_SESSIONS` (default: 16); a single IP may hold 2.
    pub max_upload_sessions: usize,
    /// Time allowed to receive one request body. Env: `PAVISE_BODY_TIMEOUT_SECS` (default: 300).
    pub body_timeout: Duration,
    /// Peers whose `CF-Connecting-IP` / `X-Forwarded-For` headers are believed.
    /// Env: `PAVISE_TRUSTED_PROXY` — comma-separated IPs/CIDRs; `1`/`true`
    /// means loopback + private ranges. Unset: headers are ignored.
    pub trusted_proxies: Vec<Cidr>,
    /// `PAVISE_EDGE_SECRET`: required on a request before `CF-Connecting-IP` is believed.
    pub edge_secret: Option<EdgeSecret>,
    /// Directory for opt-in kept reports. Env: `PAVISE_KEEP_DIR`. Unset turns
    /// the feature off (the scan page hides the checkbox). Put it on a volume.
    pub keep_dir: Option<PathBuf>,
    /// Days a kept report lives. Env: `PAVISE_KEEP_DAYS` (default: 365, max: 3650).
    pub keep_days: u64,
    /// Most kept reports on disk; further keeps are refused (the scan still
    /// succeeds). Env: `PAVISE_KEEP_MAX` (default: 10000).
    pub keep_max: usize,
}

impl Config {
    /// Parse and validate every environment variable.
    ///
    /// All invalid values are collected before returning so operators see the
    /// full list of problems in a single startup failure.
    pub fn from_env() -> Result<Self, Vec<String>> {
        let mut errors: Vec<String> = Vec::new();

        let port = parse_u16("PORT", 3000, &mut errors);

        let dist_dir = std::env::var("PAVISE_DIST_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                let manifest = std::env::var("CARGO_MANIFEST_DIR")
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| PathBuf::from("."));
                manifest.join("web/dist")
            });

        let max_concurrent_scans = parse_nonzero_usize("PAVISE_MAX_SCANS", 4, &mut errors);
        let max_upload_bytes =
            parse_nonzero_u64("PAVISE_MAX_UPLOAD_BYTES", 512 * 1024 * 1024, &mut errors);
        let rate_limit_max = parse_nonzero_u32("PAVISE_RATE_LIMIT", 20, &mut errors);
        let cache_ttl_hours = parse_nonzero_u64("PAVISE_CACHE_TTL_HOURS", 1, &mut errors);
        let cache_max_entries = parse_nonzero_usize("PAVISE_CACHE_MAX_ENTRIES", 256, &mut errors);
        let max_extracted_bytes = parse_nonzero_u64(
            "PAVISE_MAX_EXTRACTED_BYTES",
            1536 * 1024 * 1024,
            &mut errors,
        );
        let max_in_flight_bytes = parse_nonzero_u64(
            "PAVISE_MAX_IN_FLIGHT_BYTES",
            crate::MAX_IN_FLIGHT_BYTES,
            &mut errors,
        );
        let max_pdf_renders = parse_nonzero_usize("PAVISE_MAX_PDF", 2, &mut errors);
        let max_upload_sessions =
            parse_nonzero_usize("PAVISE_MAX_UPLOAD_SESSIONS", 16, &mut errors);
        let body_timeout_secs = parse_nonzero_u64("PAVISE_BODY_TIMEOUT_SECS", 300, &mut errors);
        let trusted_proxies = match std::env::var("PAVISE_TRUSTED_PROXY") {
            Ok(v) => Cidr::parse_list(&v).unwrap_or_else(|e| {
                errors.push(format!("PAVISE_TRUSTED_PROXY={v:?}: {e}"));
                Vec::new()
            }),
            Err(_) => Vec::new(),
        };
        let edge_secret = std::env::var("PAVISE_EDGE_SECRET")
            .ok()
            .and_then(|v| EdgeSecret::new(&v));

        let keep_days = parse_nonzero_u64("PAVISE_KEEP_DAYS", 365, &mut errors);
        if keep_days > super::kept::MAX_KEEP_DAYS {
            errors.push(format!(
                "PAVISE_KEEP_DAYS={keep_days} is too long; the most is {}",
                super::kept::MAX_KEEP_DAYS
            ));
        }
        let keep_max = parse_nonzero_u64("PAVISE_KEEP_MAX", 10_000, &mut errors) as usize;
        let keep_dir = std::env::var("PAVISE_KEEP_DIR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from);

        let upload_dir = std::env::var("PAVISE_UPLOAD_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir().join("pavise-uploads"));

        if !errors.is_empty() {
            return Err(errors);
        }

        if let Err(e) = std::fs::create_dir_all(&upload_dir) {
            return Err(vec![format!(
                "Cannot create upload directory '{}': {e}",
                upload_dir.display()
            )]);
        }

        if let Some(dir) = &keep_dir {
            if let Err(e) = std::fs::create_dir_all(dir) {
                return Err(vec![format!(
                    "Cannot create kept-report directory '{}': {e}",
                    dir.display()
                )]);
            }
        }

        let cfg = Config {
            port,
            dist_dir,
            max_concurrent_scans,
            max_upload_bytes,
            upload_dir,
            rate_limit_max,
            cache_ttl: Duration::from_secs(cache_ttl_hours.saturating_mul(3600)),
            cache_max_entries,
            max_extracted_bytes,
            max_in_flight_bytes,
            max_pdf_renders,
            max_upload_sessions,
            body_timeout: Duration::from_secs(body_timeout_secs),
            trusted_proxies,
            edge_secret,
            keep_dir,
            keep_days,
            keep_max,
        };

        tracing::info!(
            port = cfg.port,
            max_concurrent_scans = cfg.max_concurrent_scans,
            max_upload_mb = cfg.max_upload_bytes / (1024 * 1024),
            rate_limit_per_min = cfg.rate_limit_max,
            cache_ttl_hours = cache_ttl_hours,
            max_extracted_mb = cfg.max_extracted_bytes / (1024 * 1024),
            max_in_flight_mb = cfg.max_in_flight_bytes / (1024 * 1024),
            trusted_proxies = cfg.trusted_proxies.len(),
            edge_secret = cfg.edge_secret.is_some(),
            keep_reports = cfg.keep_dir.is_some(),
            keep_days = cfg.keep_days,
            keep_max = cfg.keep_max,
            dist_dir = %cfg.dist_dir.display(),
            upload_dir = %cfg.upload_dir.display(),
            "Pavise server configuration resolved"
        );

        Ok(cfg)
    }

    /// Convenience constructor used by integration tests.
    pub fn for_testing() -> Self {
        let upload_dir = std::env::temp_dir().join("pavise-test-uploads");
        std::fs::create_dir_all(&upload_dir).ok();
        Config {
            port: 0,
            dist_dir: PathBuf::from("web/dist"),
            max_concurrent_scans: 2,
            max_upload_bytes: 2 * 1024 * 1024, // 2 MiB — enough to test 413 cheaply
            upload_dir,
            rate_limit_max: 100,
            cache_ttl: Duration::from_secs(3600),
            cache_max_entries: 8,
            max_extracted_bytes: 64 * 1024 * 1024,
            max_in_flight_bytes: 16 * 1024 * 1024,
            max_pdf_renders: 1,
            max_upload_sessions: 4,
            body_timeout: Duration::from_secs(30),
            trusted_proxies: Vec::new(),
            edge_secret: None,
            keep_dir: None,
            keep_days: 365,
            keep_max: 10_000,
        }
    }
}

// ── Env-var parse helpers ────────────────────────────────────────────────────

fn parse_u16(name: &str, default: u16, errors: &mut Vec<String>) -> u16 {
    match std::env::var(name) {
        Ok(v) => v.parse().unwrap_or_else(|_| {
            errors.push(format!("{name}={v:?} is not a valid port number (0-65535)"));
            default
        }),
        Err(_) => default,
    }
}

fn parse_nonzero_usize(name: &str, default: usize, errors: &mut Vec<String>) -> usize {
    match std::env::var(name) {
        Ok(v) => match v.parse::<usize>() {
            Ok(0) => {
                errors.push(format!("{name}=0 is invalid; must be at least 1"));
                default
            }
            Ok(n) => n,
            Err(_) => {
                errors.push(format!("{name}={v:?} is not a valid positive integer"));
                default
            }
        },
        Err(_) => default,
    }
}

fn parse_nonzero_u32(name: &str, default: u32, errors: &mut Vec<String>) -> u32 {
    match std::env::var(name) {
        Ok(v) => match v.parse::<u32>() {
            Ok(0) => {
                errors.push(format!("{name}=0 is invalid; must be at least 1"));
                default
            }
            Ok(n) => n,
            Err(_) => {
                errors.push(format!("{name}={v:?} is not a valid positive integer"));
                default
            }
        },
        Err(_) => default,
    }
}

fn parse_nonzero_u64(name: &str, default: u64, errors: &mut Vec<String>) -> u64 {
    match std::env::var(name) {
        Ok(v) => match v.parse::<u64>() {
            Ok(0) => {
                errors.push(format!("{name}=0 is invalid; must be at least 1"));
                default
            }
            Ok(n) => n,
            Err(_) => {
                errors.push(format!("{name}={v:?} is not a valid positive integer"));
                default
            }
        },
        Err(_) => default,
    }
}
