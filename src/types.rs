use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A single timestamped entry in the scan audit log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Milliseconds elapsed from scan start when this step completed.
    pub elapsed_ms: u64,
    /// Human-readable description of the step and its outcome.
    pub step: String,
}

/// Severity level for findings and secrets, ordered from most to least critical.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    High,
    Warning,
    Info,
    Secure,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::High => write!(f, "HIGH"),
            Severity::Warning => write!(f, "WARNING"),
            Severity::Info => write!(f, "INFO"),
            Severity::Secure => write!(f, "SECURE"),
        }
    }
}

/// Target mobile platform for the analyzed app.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Platform {
    IOS,
}

impl std::fmt::Display for Platform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Platform::IOS => write!(f, "iOS"),
        }
    }
}

/// A single security finding discovered during analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub category: String,
    pub cwe: Option<String>,
    pub owasp_mobile: Option<String>,
    pub owasp_masvs: Option<String>,
    pub evidence: Vec<String>,
    pub remediation: Option<String>,
}

/// An iOS permission (privacy key) declared in Info.plist.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Permission {
    pub key: String,
    pub status: String,
    pub description: String,
    pub reason: String,
}

/// Metadata extracted from the app's Info.plist.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppInfo {
    pub name: String,
    pub identifier: String,
    pub version: String,
    pub build: String,
    pub platform: Platform,
    pub min_os_version: String,
    pub sdk_name: String,
    pub app_type: String,
    pub supported_platforms: Vec<String>,
    pub permissions: Vec<Permission>,
}

impl Default for AppInfo {
    fn default() -> Self {
        AppInfo {
            name: String::new(),
            identifier: String::new(),
            version: String::new(),
            build: String::new(),
            platform: Platform::IOS,
            min_os_version: String::new(),
            sdk_name: String::new(),
            app_type: String::new(),
            supported_platforms: Vec::new(),
            permissions: Vec::new(),
        }
    }
}

/// A single binary-level security protection check result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryProtection {
    pub name: String,
    pub enabled: bool,
    pub severity: Severity,
    pub description: String,
}

/// Analysis results for a single Mach-O binary (main executable or framework).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryInfo {
    pub path: String,
    pub arch: String,
    pub bits: u8,
    pub protections: Vec<BinaryProtection>,
}

/// A domain or URL discovered in app resources or binary strings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainInfo {
    pub domain: String,
    pub context: String,
}

/// Cryptographic hashes and size of the original IPA file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileHashes {
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    pub size_bytes: u64,
}

/// A potential secret or credential found in app resources.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretMatch {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub matched_value: String,
    pub file_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    /// OWASP Mobile Top 10 2024 category (set from `scoring::mapping`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owasp_mobile: Option<String>,
    /// MASVS v2 control (set from `scoring::mapping`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owasp_masvs: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// A third-party analytics or advertising tracker detected in the app.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackerMatch {
    pub name: String,
    pub website: Option<String>,
    pub categories: Vec<String>,
    pub detection_evidence: String,
}

/// Firebase configuration extracted from GoogleService-Info.plist.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirebaseInfo {
    pub project_id: Option<String>,
    pub database_url: Option<String>,
    pub api_key: Option<String>,
    pub bundle_id: Option<String>,
    pub google_app_id: Option<String>,
    #[serde(default)]
    pub storage_bucket: Option<String>,
}

/// The pavise build that produced a report, so a report kept as evidence
/// names the exact scanner.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannerInfo {
    pub name: String,
    pub version: String,
    /// Short git commit of the build; absent when built outside a checkout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
}

impl ScannerInfo {
    pub fn current() -> Self {
        let commit = env!("PAVISE_GIT_COMMIT");
        ScannerInfo {
            // The crates.io package is `pavise-cli`; the tool is `pavise`.
            name: "pavise".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            commit: (!commit.is_empty()).then(|| commit.to_string()),
        }
    }

    /// `0.1.0 (caeee79)`, or `0.1.0` without a commit.
    pub fn version_string() -> &'static str {
        static VERSION: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        VERSION.get_or_init(|| {
            let info = Self::current();
            match info.commit {
                Some(c) => format!("{} ({})", info.version, c),
                None => info.version,
            }
        })
    }
}

/// Complete results of an IPA security scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    /// Scanner build; empty in reports written before this field existed.
    #[serde(default)]
    pub scanner: ScannerInfo,
    pub app_info: AppInfo,
    pub file_hashes: FileHashes,
    pub main_binary: Option<BinaryInfo>,
    pub framework_binaries: Vec<BinaryInfo>,
    /// App extension (`.appex`) executables.
    #[serde(default)]
    pub extension_binaries: Vec<BinaryInfo>,
    pub findings: Vec<Finding>,
    pub domains: Vec<DomainInfo>,
    pub emails: Vec<String>,
    pub trackers: Vec<TrackerMatch>,
    pub secrets: Vec<SecretMatch>,
    pub firebase: Option<FirebaseInfo>,
    pub scan_duration_ms: u64,
    pub security_score: u8,
    pub grade: String,
    /// Timestamped audit log of analysis steps. Always populated.
    pub scan_log: Vec<AuditEntry>,
    /// Per-domain geolocation and threat intel. Populated only when --network is used.
    pub domain_intel: Vec<DomainGeoInfo>,
    /// Third-party framework components with version info (software composition analysis).
    pub framework_components: Vec<FrameworkComponent>,
    /// Parsed provisioning profile. Present only in dev/ad-hoc/enterprise builds.
    pub provisioning: Option<ProvisioningInfo>,
    /// OWASP Mobile Top 10 summary: maps M1..M10 → list of finding IDs.
    #[serde(default)]
    pub owasp_summary: HashMap<String, Vec<String>>,
    /// Diff against a saved baseline report. Populated only when `--baseline` is used.
    pub baseline_diff: Option<DiffResult>,
    /// Public-key algorithms and TLS libraries in the app, by quantum status.
    /// Informational: never scored, and not reduced by `--min-severity`.
    #[serde(default)]
    pub crypto_inventory: CryptoInventory,
}

/// Which public-key cryptography the app references (see `docs/pqc-inventory.md`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoInventory {
    pub public_key: Vec<CryptoAsset>,
    pub tls_stacks: Vec<TlsStack>,
}

/// Whether a large quantum computer would break an algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QuantumStatus {
    Vulnerable,
    /// Post-quantum, including hybrids with a classical algorithm.
    PostQuantum,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CryptoPurpose {
    KeyExchange,
    Encryption,
    Signature,
    /// Only a key type is referenced; what the key does isn't visible.
    KeyMaterial,
}

/// One public-key algorithm used for one purpose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoAsset {
    pub algorithm: String,
    pub purpose: CryptoPurpose,
    pub status: QuantumStatus,
    /// APIs that name it, e.g. `CryptoKit P256.Signing`.
    pub apis: Vec<String>,
    pub binaries: Vec<String>,
}

/// Whether a TLS library can do hybrid post-quantum key exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HybridSupport {
    Supported,
    NotSupported,
    /// The build doesn't show it.
    Unknown,
}

impl From<bool> for HybridSupport {
    fn from(supported: bool) -> Self {
        if supported {
            HybridSupport::Supported
        } else {
            HybridSupport::NotSupported
        }
    }
}

/// A TLS library shipped inside the app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsStack {
    pub library: String,
    pub version: Option<String>,
    /// Built-in X25519MLKEM768 support.
    pub hybrid_key_exchange: HybridSupport,
    pub binaries: Vec<String>,
}

/// A third-party framework component with version information extracted from
/// its embedded Info.plist. Used for software composition analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrameworkComponent {
    /// Name of the framework (e.g. "Alamofire").
    pub name: String,
    /// Bundle identifier (e.g. "org.alamofire.Alamofire").
    pub bundle_id: Option<String>,
    /// Version string from CFBundleShortVersionString.
    pub version: Option<String>,
    /// Full path inside the IPA archive.
    pub path: String,
    /// Source repository URL (from SPM `Package.resolved`); enables OSV lookup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
}

/// Parsed content of embedded.mobileprovision.
/// Present only in development, ad-hoc, and enterprise builds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvisioningInfo {
    /// Human-readable profile name.
    pub name: Option<String>,
    /// Developer team name.
    pub team_name: Option<String>,
    /// Team identifier (10-char Apple ID).
    pub team_id: Option<String>,
    /// Profile type: "development", "ad-hoc", "enterprise", or "app-store".
    pub profile_type: String,
    /// ISO-8601 expiration date string.
    pub expiration_date: Option<String>,
    /// Number of provisioned device UDIDs (ad-hoc only).
    pub provisioned_device_count: usize,
}

/// Comparison result between the current scan and a saved baseline report.
/// Populated when `--baseline` is supplied.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffResult {
    /// Finding IDs that appear in the current scan but not in the baseline.
    pub new_findings: Vec<String>,
    /// Finding IDs that were present in the baseline but are gone now.
    pub fixed_findings: Vec<String>,
    /// Number of secrets new vs baseline.
    pub new_secrets: usize,
    /// Number of secrets resolved vs baseline.
    pub fixed_secrets: usize,
    /// current score − baseline score (positive = improvement).
    pub score_delta: i16,
    /// True if the letter grade changed between baseline and current.
    pub grade_changed: bool,
}

/// Geolocation and threat intelligence for a single domain/IP.
/// Populated when `--network` is supplied.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainGeoInfo {
    pub domain: String,
    pub ip: Option<String>,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub city: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub isp: Option<String>,
    /// True if the server's country appears on the OFAC sanctions list.
    pub is_ofac_sanctioned: bool,
}
