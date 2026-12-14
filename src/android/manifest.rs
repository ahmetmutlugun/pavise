//! `AndroidManifest.xml` checks: debug/test flags, backup, cleartext traffic,
//! user-CA trust, exported components and the permission inventory.
//!
//! Platform defaults depend on `targetSdkVersion`, so each check states the
//! default it assumes when the attribute is absent.

use super::axml::Element;
use crate::types::{AppInfo, Finding, Permission, Platform, Severity};

/// Runtime ("dangerous") permissions.
const DANGEROUS: &[&str] = &[
    "READ_CALENDAR",
    "WRITE_CALENDAR",
    "CAMERA",
    "READ_CONTACTS",
    "WRITE_CONTACTS",
    "GET_ACCOUNTS",
    "ACCESS_FINE_LOCATION",
    "ACCESS_COARSE_LOCATION",
    "ACCESS_BACKGROUND_LOCATION",
    "ACCESS_MEDIA_LOCATION",
    "RECORD_AUDIO",
    "READ_PHONE_STATE",
    "READ_PHONE_NUMBERS",
    "CALL_PHONE",
    "ANSWER_PHONE_CALLS",
    "READ_CALL_LOG",
    "WRITE_CALL_LOG",
    "ADD_VOICEMAIL",
    "USE_SIP",
    "PROCESS_OUTGOING_CALLS",
    "BODY_SENSORS",
    "BODY_SENSORS_BACKGROUND",
    "ACTIVITY_RECOGNITION",
    "SEND_SMS",
    "RECEIVE_SMS",
    "READ_SMS",
    "RECEIVE_WAP_PUSH",
    "RECEIVE_MMS",
    "READ_EXTERNAL_STORAGE",
    "WRITE_EXTERNAL_STORAGE",
    "READ_MEDIA_IMAGES",
    "READ_MEDIA_VIDEO",
    "READ_MEDIA_AUDIO",
    "POST_NOTIFICATIONS",
    "NEARBY_WIFI_DEVICES",
    "BLUETOOTH_SCAN",
    "BLUETOOTH_CONNECT",
    "BLUETOOTH_ADVERTISE",
    "UWB_RANGING",
];

/// Special-access permissions granted outside the runtime prompt; each one
/// gives the app reach well beyond its own sandbox.
const SPECIAL: &[(&str, &str)] = &[
    (
        "SYSTEM_ALERT_WINDOW",
        "draw over other apps (overlay / tapjacking)",
    ),
    ("REQUEST_INSTALL_PACKAGES", "install other APKs"),
    (
        "MANAGE_EXTERNAL_STORAGE",
        "read and write all shared storage",
    ),
    ("QUERY_ALL_PACKAGES", "list every installed app"),
    (
        "PACKAGE_USAGE_STATS",
        "read which apps the user opens and when",
    ),
    ("WRITE_SETTINGS", "change system settings"),
    (
        "BIND_ACCESSIBILITY_SERVICE",
        "read the screen and act for the user",
    ),
    (
        "BIND_NOTIFICATION_LISTENER_SERVICE",
        "read all notifications",
    ),
    ("BIND_DEVICE_ADMIN", "device administration"),
    ("READ_PRIVILEGED_PHONE_STATE", "read device identifiers"),
];

pub struct ManifestResult {
    pub app_info: AppInfo,
    pub findings: Vec<Finding>,
    pub target_sdk: Option<i64>,
    pub min_sdk: Option<i64>,
    /// `@xml/…` resource id of the network security config, if declared.
    pub network_security_config: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn finding(
    id: &str,
    title: &str,
    severity: Severity,
    category: &str,
    cwe: &str,
    description: String,
    evidence: Vec<String>,
    remediation: &str,
) -> Finding {
    Finding {
        id: id.to_string(),
        title: title.to_string(),
        description,
        severity,
        category: category.to_string(),
        cwe: Some(cwe.to_string()),
        owasp_mobile: None, // set from scoring::mapping
        owasp_masvs: None,
        evidence,
        remediation: Some(remediation.to_string()),
    }
}

pub fn analyze(root: &Element) -> ManifestResult {
    let package = root.attr_str("package").unwrap_or_default().to_string();
    let sdk = root.children_named("uses-sdk").next();
    let min_sdk = sdk.and_then(|s| s.attr_int("minSdkVersion"));
    // Absent targetSdkVersion defaults to minSdkVersion, then to 1.
    let target_sdk = sdk.and_then(|s| s.attr_int("targetSdkVersion")).or(min_sdk);
    let app = root.children_named("application").next();
    let mut findings = Vec::new();

    // --- Debug / test builds -------------------------------------------
    if app.and_then(|a| a.attr_bool("debuggable")) == Some(true) {
        findings.push(finding(
            "QS-AND-001",
            "Application is debuggable",
            Severity::High,
            "configuration",
            "CWE-489",
            "android:debuggable=\"true\" lets anyone with USB or adb access attach a debugger, \
             run code as the app (run-as) and read its private data."
                .to_string(),
            vec!["<application android:debuggable=\"true\">".to_string()],
            "Remove android:debuggable from the manifest; release build types set it to false.",
        ));
    }
    if app.and_then(|a| a.attr_bool("testOnly")) == Some(true) {
        findings.push(finding(
            "QS-AND-002",
            "Test-only build",
            Severity::Warning,
            "configuration",
            "CWE-489",
            "android:testOnly=\"true\" marks a build from the IDE. It installs only with \
             `adb install -t` and should never be distributed."
                .to_string(),
            vec!["<application android:testOnly=\"true\">".to_string()],
            "Distribute release builds produced by `assembleRelease` / `bundleRelease`.",
        ));
    }

    // --- Backup --------------------------------------------------------
    // Default is true. From targetSdk 31 adb backup is off by default, but
    // cloud backup and device-to-device transfer still copy app data.
    let allow_backup = app.and_then(|a| a.attr_bool("allowBackup"));
    let backup_open = match allow_backup {
        Some(v) => v,
        None => target_sdk.is_none_or(|t| t < 31),
    };
    if backup_open {
        findings.push(finding(
            "QS-AND-003",
            "App data can be backed up",
            Severity::Warning,
            "storage",
            "CWE-530",
            format!(
                "android:allowBackup is {}. Backups copy the app's private files and \
                 databases off the device (adb backup below API 31, cloud and device \
                 transfer on every version), including tokens and cached personal data.",
                match allow_backup {
                    Some(_) => "true".to_string(),
                    None => format!(
                        "unset (defaults to true, targetSdk {})",
                        fmt_sdk(target_sdk)
                    ),
                }
            ),
            vec![format!(
                "android:allowBackup={}",
                allow_backup.map_or("unset".to_string(), |v| v.to_string())
            )],
            "Set android:allowBackup=\"false\", or limit what is copied with \
             android:dataExtractionRules / android:fullBackupContent.",
        ));
    }

    // --- Network -------------------------------------------------------
    let nsc = app
        .and_then(|a| a.attr("networkSecurityConfig"))
        .map(|v| v.to_string());
    let cleartext = app.and_then(|a| a.attr_bool("usesCleartextTraffic"));
    // Without a network security config, cleartext defaults to allowed below targetSdk 28.
    let cleartext_open = match cleartext {
        Some(v) => v,
        None => nsc.is_none() && target_sdk.is_none_or(|t| t < 28),
    };
    if cleartext_open {
        findings.push(finding(
            "QS-ANET-001",
            "Cleartext HTTP traffic allowed",
            Severity::Warning,
            "network",
            "CWE-319",
            format!(
                "The app permits unencrypted HTTP for every host ({}). Anyone on the \
                 network path can read or change that traffic.",
                match cleartext {
                    Some(_) => "android:usesCleartextTraffic=\"true\"".to_string(),
                    None => format!(
                        "no usesCleartextTraffic or network security config, targetSdk {}",
                        fmt_sdk(target_sdk)
                    ),
                }
            ),
            vec![format!(
                "usesCleartextTraffic={}, networkSecurityConfig={}",
                cleartext.map_or("unset".to_string(), |v| v.to_string()),
                nsc.as_deref().unwrap_or("none")
            )],
            "Use HTTPS. If a few hosts still need HTTP, allow them in a network security \
             config <domain-config cleartextTrafficPermitted=\"true\"> and keep the base config strict.",
        ));
    }
    if nsc.is_none() && target_sdk.is_some_and(|t| t < 24) {
        findings.push(finding(
            "QS-ANET-002",
            "User-installed CA certificates are trusted",
            Severity::Warning,
            "network",
            "CWE-295",
            format!(
                "Apps targeting API 23 or lower (this one: {}) trust CA certificates the \
                 user or a device policy installs. A malicious or coerced profile can then \
                 intercept the app's TLS traffic.",
                fmt_sdk(target_sdk)
            ),
            vec![format!("targetSdkVersion={}", fmt_sdk(target_sdk))],
            "Target API 24 or later, or add a network security config whose base config \
             trusts only <certificates src=\"system\"/>.",
        ));
    }

    // --- Exported components -------------------------------------------
    let mut exposed = Vec::new();
    if let Some(app) = app {
        for kind in [
            "activity",
            "activity-alias",
            "service",
            "receiver",
            "provider",
        ] {
            for c in app.children_named(kind) {
                if is_exported(c, kind, target_sdk)
                    && c.attr_str("permission").is_none()
                    && !(kind == "provider" && c.attr_str("readPermission").is_some())
                    && !is_launcher(c)
                {
                    exposed.push(format!(
                        "{kind} {}",
                        qualify(c.attr_str("name").unwrap_or("?"), &package)
                    ));
                }
            }
        }
    }
    if !exposed.is_empty() {
        exposed.sort();
        findings.push(finding(
            "QS-AND-004",
            "Exported components without a permission",
            Severity::Warning,
            "platform",
            "CWE-926",
            format!(
                "{} component(s) can be started or queried by any other app on the device \
                 and require no permission. Each is an entry point for intents an attacker controls.",
                exposed.len()
            ),
            exposed,
            "Set android:exported=\"false\" on components that only the app uses. For the \
             rest, require a signature-level permission and validate every incoming intent.",
        ));
    }

    // --- Permissions ---------------------------------------------------
    let mut permissions = Vec::new();
    let mut special = Vec::new();
    for tag in ["uses-permission", "uses-permission-sdk-23"] {
        for p in root.children_named(tag) {
            let Some(name) = p.attr_str("name") else {
                continue;
            };
            let short = name.strip_prefix("android.permission.").unwrap_or(name);
            let (status, reason) = if DANGEROUS.contains(&short) {
                (
                    "dangerous",
                    "Runtime permission: the user is asked at first use.".to_string(),
                )
            } else if let Some((_, what)) = SPECIAL.iter().find(|(s, _)| *s == short) {
                special.push(format!("{short}: {what}"));
                ("special", format!("Special access: {what}."))
            } else {
                ("normal", "Granted at install without a prompt.".to_string())
            };
            permissions.push(Permission {
                key: name.to_string(),
                status: status.to_string(),
                description: String::new(),
                reason,
            });
        }
    }
    // Services bound with a special permission (accessibility, notification listener).
    if let Some(app) = app {
        for s in app.children_named("service") {
            if let Some(perm) = s.attr_str("permission") {
                let short = perm.strip_prefix("android.permission.").unwrap_or(perm);
                if let Some((_, what)) = SPECIAL.iter().find(|(p, _)| *p == short) {
                    special.push(format!(
                        "{short} on service {}: {what}",
                        qualify(s.attr_str("name").unwrap_or("?"), &package)
                    ));
                }
            }
        }
    }
    if !special.is_empty() {
        special.sort();
        special.dedup();
        findings.push(finding(
            "QS-AND-005",
            "Special-access permissions",
            Severity::Info,
            "platform",
            "CWE-250",
            format!(
                "The app asks for {} special-access capability(ies) that reach beyond its own \
                 sandbox. They are legitimate for some apps and a common pattern in malware.",
                special.len()
            ),
            special,
            "Confirm each one is needed for a feature the user can see; drop the rest.",
        ));
    }

    let label = app
        .and_then(|a| a.attr_str("label"))
        .filter(|l| !l.is_empty())
        .unwrap_or(&package)
        .to_string();
    let app_info = AppInfo {
        name: label,
        identifier: package,
        version: root
            .attr("versionName")
            .map(|v| v.to_string())
            .unwrap_or_default(),
        build: root
            .attr("versionCode")
            .map(|v| v.to_string())
            .unwrap_or_default(),
        platform: Platform::Android,
        min_os_version: min_sdk.map(|v| format!("API {v}")).unwrap_or_default(),
        sdk_name: target_sdk.map(|v| format!("API {v}")).unwrap_or_default(),
        app_type: "Android".to_string(),
        supported_platforms: Vec::new(),
        permissions,
    };
    ManifestResult {
        app_info,
        findings,
        target_sdk,
        min_sdk,
        network_security_config: nsc,
    }
}

fn fmt_sdk(v: Option<i64>) -> String {
    v.map_or("unknown".to_string(), |v| v.to_string())
}

/// `.Foo` and `Foo` are relative to the package.
fn qualify(name: &str, package: &str) -> String {
    if name.starts_with('.') {
        format!("{package}{name}")
    } else if !name.contains('.') && !package.is_empty() {
        format!("{package}.{name}")
    } else {
        name.to_string()
    }
}

fn is_exported(c: &Element, kind: &str, target_sdk: Option<i64>) -> bool {
    if let Some(v) = c.attr_bool("exported") {
        return v;
    }
    if kind == "provider" {
        // Providers were exported by default below API 17.
        return target_sdk.is_none_or(|t| t < 17);
    }
    // An intent filter made the component exported by default; from API 31
    // the attribute is mandatory and such an APK does not install.
    c.children_named("intent-filter").next().is_some() && target_sdk.is_none_or(|t| t < 31)
}

/// The launcher activity is meant to be started by other apps (the home screen).
fn is_launcher(c: &Element) -> bool {
    c.children_named("intent-filter").any(|f| {
        f.children_named("action")
            .any(|a| a.attr_str("name") == Some("android.intent.action.MAIN"))
            && f.children_named("category")
                .any(|a| a.attr_str("name") == Some("android.intent.category.LAUNCHER"))
    })
}

#[cfg(test)]
mod tests {
    use super::super::axml::{
        encode::{encode, Node::*, Val::*},
        parse,
    };
    use super::*;

    const NAME: u32 = 0x0101_0003;
    const EXPORTED: u32 = 0x0101_0010;

    fn ids(r: &ManifestResult) -> Vec<&str> {
        r.findings.iter().map(|f| f.id.as_str()).collect()
    }

    #[test]
    fn insecure_old_manifest_fires_each_check() {
        let bytes = encode(&[
            Start("manifest", vec![("package", 0, S("com.example.app"))]),
            Start(
                "uses-sdk",
                vec![
                    ("minSdkVersion", 0x0101_020c, I(19)),
                    ("targetSdkVersion", 0x0101_0270, I(22)),
                ],
            ),
            End,
            Start(
                "uses-permission",
                vec![("name", NAME, S("android.permission.CAMERA"))],
            ),
            End,
            Start(
                "uses-permission",
                vec![("name", NAME, S("android.permission.SYSTEM_ALERT_WINDOW"))],
            ),
            End,
            Start("application", vec![("debuggable", 0x0101_000f, B(true))]),
            Start("activity", vec![("name", NAME, S(".Main"))]),
            Start("intent-filter", vec![]),
            Start(
                "action",
                vec![("name", NAME, S("android.intent.action.MAIN"))],
            ),
            End,
            Start(
                "category",
                vec![("name", NAME, S("android.intent.category.LAUNCHER"))],
            ),
            End,
            End,
            End,
            Start(
                "receiver",
                vec![("name", NAME, S(".Sms")), ("exported", EXPORTED, B(true))],
            ),
            End,
            Start(
                "provider",
                vec![
                    ("name", NAME, S("com.example.app.Files")),
                    ("exported", EXPORTED, B(true)),
                ],
            ),
            End,
            End,
            End,
        ]);
        let r = analyze(&parse(&bytes).unwrap());
        let ids = ids(&r);
        for id in [
            "QS-AND-001",
            "QS-AND-003",
            "QS-ANET-001",
            "QS-ANET-002",
            "QS-AND-004",
            "QS-AND-005",
        ] {
            assert!(ids.contains(&id), "{id} missing from {ids:?}");
        }
        let exported = r.findings.iter().find(|f| f.id == "QS-AND-004").unwrap();
        assert_eq!(
            exported.evidence,
            vec![
                "provider com.example.app.Files".to_string(),
                "receiver com.example.app.Sms".to_string()
            ],
            "launcher activity must not be listed"
        );
        assert_eq!(r.app_info.identifier, "com.example.app");
        assert_eq!(r.app_info.platform, Platform::Android);
        let cam = r
            .app_info
            .permissions
            .iter()
            .find(|p| p.key.ends_with("CAMERA"))
            .unwrap();
        assert_eq!(cam.status, "dangerous");
    }

    #[test]
    fn modern_hardened_manifest_is_clean() {
        let bytes = encode(&[
            Start("manifest", vec![("package", 0, S("com.example.safe"))]),
            Start(
                "uses-sdk",
                vec![
                    ("minSdkVersion", 0x0101_020c, I(26)),
                    ("targetSdkVersion", 0x0101_0270, I(35)),
                ],
            ),
            End,
            Start("application", vec![("allowBackup", 0x0101_0280, B(false))]),
            Start(
                "service",
                vec![("name", NAME, S(".Sync")), ("exported", EXPORTED, B(false))],
            ),
            End,
            End,
            End,
        ]);
        let r = analyze(&parse(&bytes).unwrap());
        assert!(r.findings.is_empty(), "unexpected: {:?}", ids(&r));
        assert_eq!(r.target_sdk, Some(35));
    }
}
