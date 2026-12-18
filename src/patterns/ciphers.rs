//! Weak cipher and insecure mode detection for CommonCrypto (QS-CRYPTO-001…006).
//!
//! Two sources feed the same rules:
//! - Text: the constant names (`kCCAlgorithmDES`) in bundled headers, source
//!   or debug strings ([`scan_for_weak_ciphers`]).
//! - Code: the constants are C enum values that compile to integers, so a
//!   built app never contains their names. [`scan_cipher_calls`] reads the
//!   immediate arguments of each `CCCrypt`/`CCCryptor*` call site in arm64
//!   code instead (see [`callsites::const_args`]).
//!
//! [`callsites::const_args`]: crate::binary::callsites::const_args

use crate::binary::callsites::{self, ConstCall};
use crate::binary::symbols::{binary_name, demote, Origin};
use crate::types::{Finding, Severity};

struct Rule {
    /// The CommonCrypto constant (also the text needle).
    constant: &'static str,
    id: &'static str,
    title: &'static str,
    severity: Severity,
    /// Why it is weak; follows a sentence saying where it was found.
    why: &'static str,
    masvs: &'static str,
    remediation: &'static str,
}

const RULES: &[Rule] = &[
    Rule {
        constant: "kCCAlgorithmDES",
        id: "QS-CRYPTO-001",
        title: "Weak Cipher: DES Algorithm Detected",
        severity: Severity::High,
        why: "DES uses a 56-bit key that modern hardware can brute-force in hours. It is \
            cryptographically broken and must not be used to protect sensitive data.",
        masvs: "MSTG-CRYPTO-4",
        remediation: "Replace DES with AES-256 in GCM mode (kCCAlgorithmAES + kCCKeySizeAES256). \
            Generate a fresh random IV for every encryption operation.",
    },
    Rule {
        constant: "kCCAlgorithm3DES",
        id: "QS-CRYPTO-002",
        title: "Weak Cipher: Triple-DES (3DES) Detected",
        severity: Severity::Warning,
        why: "Triple-DES provides ~112 bits of effective security and is vulnerable to Sweet32 \
            birthday attacks on long sessions. NIST deprecated 3DES in 2023.",
        masvs: "MSTG-CRYPTO-4",
        remediation: "Migrate to AES-256-GCM. If legacy compatibility is required, prefer AES-128 at minimum.",
    },
    Rule {
        constant: "kCCAlgorithmRC4",
        id: "QS-CRYPTO-003",
        title: "Weak Cipher: RC4 Stream Cipher Detected",
        severity: Severity::High,
        why: "RC4 has multiple practical cryptographic weaknesses (biased key bytes, BEAST/NOMORE \
            attacks) and was prohibited by RFC 7465 for TLS use. It must not be used to protect \
            confidentiality.",
        masvs: "MSTG-CRYPTO-4",
        remediation: "Replace RC4 with AES-256-GCM or ChaCha20-Poly1305.",
    },
    Rule {
        constant: "kCCAlgorithmRC2",
        id: "QS-CRYPTO-004",
        title: "Weak Cipher: RC2 Algorithm Detected",
        severity: Severity::High,
        why: "RC2 is a 1987-vintage variable-key-size cipher with known related-key weaknesses. \
            It should not be used in new code.",
        masvs: "MSTG-CRYPTO-4",
        remediation: "Replace RC2 with AES-256-GCM.",
    },
    Rule {
        constant: "kCCOptionECBMode",
        id: "QS-CRYPTO-005",
        title: "Insecure Block Cipher Mode: ECB Detected",
        severity: Severity::High,
        why: "ECB (Electronic Codebook) encrypts each block independently under the same key. \
            Identical plaintext blocks produce identical ciphertext blocks, leaking data patterns \
            (the 'ECB penguin' attack). ECB must not be used for general data encryption.",
        masvs: "MSTG-CRYPTO-3",
        remediation: "Use GCM mode (CCCryptorGCM or kCCAlgorithmAES with a random IV and \
            authentication tag). Never reuse an IV under the same key.",
    },
    Rule {
        constant: "kCCAlgorithmBlowfish",
        id: "QS-CRYPTO-006",
        title: "Outdated Cipher: Blowfish Algorithm Detected",
        severity: Severity::Warning,
        why: "Blowfish uses a 64-bit block size, making it vulnerable to birthday attacks \
            (Sweet32) when large volumes of data are encrypted under the same key. It is not \
            recommended for new implementations.",
        masvs: "MSTG-CRYPTO-4",
        remediation: "Replace Blowfish with AES-256-GCM.",
    },
];

fn finding(rule: &Rule, severity: Severity, description: String, evidence: Vec<String>) -> Finding {
    Finding {
        id: rule.id.to_string(),
        title: rule.title.to_string(),
        description,
        severity,
        category: "cryptography".to_string(),
        cwe: Some("CWE-327".to_string()),
        owasp_mobile: Some("M5".to_string()),
        owasp_masvs: Some(rule.masvs.to_string()),
        evidence,
        remediation: Some(rule.remediation.to_string()),
    }
}

/// Scan extracted text for weak cipher constant names (headers, source and
/// debug strings that ship in the bundle).
pub fn scan_for_weak_ciphers(text: &str, source_path: &str) -> Vec<Finding> {
    RULES
        .iter()
        .filter(|r| text.contains(r.constant))
        .map(|r| {
            finding(
                r,
                r.severity.clone(),
                format!(
                    "The constant '{}' was found in extracted strings. {}",
                    r.constant, r.why
                ),
                vec![format!("'{}' detected in {}", r.constant, source_path)],
            )
        })
        .collect()
}

/// CommonCrypto calls that take an algorithm. Arguments read: x1–x3.
/// `CCCrypt(op, alg, options, …)`, `CCCryptorCreate(op, alg, options, …)`,
/// `CCCryptorCreateFromData(op, alg, options, …)`,
/// `CCCryptorCreateWithMode(op, mode, alg, padding, …)`.
const CALLS: &[&str] = &[
    "_CCCrypt",
    "_CCCryptorCreate",
    "_CCCryptorCreateFromData",
    "_CCCryptorCreateWithMode",
];
const WITH_MODE: &str = "_CCCryptorCreateWithMode";

// CommonCrypto values (CommonCryptor.h).
const ALG_DES: u64 = 1;
const ALG_3DES: u64 = 2;
const ALG_RC4: u64 = 4;
const ALG_RC2: u64 = 5;
const ALG_BLOWFISH: u64 = 6;
const OPTION_PKCS7: u64 = 1;
const OPTION_ECB: u64 = 2;
const MODE_ECB: u64 = 1;
const PADDING_PKCS7: u64 = 1;
const ECB_RULE: &str = "QS-CRYPTO-005";

/// Whether the call pads its input. ECB without padding takes whole blocks:
/// that is how CTR, IGE or XTS are built from AES one block at a time.
fn padded(call: &ConstCall) -> bool {
    if call.symbol == WITH_MODE {
        call.args[2] == Some(PADDING_PKCS7)
    } else {
        call.args[1].is_some_and(|o| o & OPTION_PKCS7 != 0)
    }
}

/// Rules a call's constant arguments trigger. Unknown values trigger nothing.
fn rules_for(call: &ConstCall) -> Vec<&'static Rule> {
    let (first, second) = (call.args[0], call.args[1]);
    let (alg, ecb) = if call.symbol == WITH_MODE {
        (second, first.map(|m| m == MODE_ECB))
    } else {
        (first, second.map(|o| o & OPTION_ECB != 0))
    };
    let mut ids = Vec::new();
    match alg {
        Some(ALG_DES) => ids.push("QS-CRYPTO-001"),
        Some(ALG_3DES) => ids.push("QS-CRYPTO-002"),
        Some(ALG_RC4) => ids.push("QS-CRYPTO-003"),
        Some(ALG_RC2) => ids.push("QS-CRYPTO-004"),
        Some(ALG_BLOWFISH) => ids.push("QS-CRYPTO-006"),
        _ => {}
    }
    // RC4 is a stream cipher: CommonCrypto ignores the ECB option for it.
    if ecb == Some(true) && alg != Some(ALG_RC4) {
        ids.push(ECB_RULE);
    }
    ids.into_iter()
        .filter_map(|id| RULES.iter().find(|r| r.id == id))
        .collect()
}

/// Evidence lines kept per finding; the rest are counted.
const EVIDENCE_CAP: usize = 10;

/// QS-CRYPTO findings from CommonCrypto call sites in one arm64 Mach-O
/// (`path` in the bundle). Library code is reported one severity lower, as
/// are app-binary calls that the debug map places only in dependencies.
pub fn scan_cipher_calls(data: &[u8], path: &str, origin: Origin) -> Vec<Finding> {
    let Some(found) = callsites::const_args(data, CALLS, &[1, 2, 3]) else {
        return Vec::new();
    };
    let binary = binary_name(path);
    let app = found.app_module.as_deref();
    let mut out = Vec::new();
    for rule in RULES {
        let calls: Vec<&ConstCall> = found
            .calls
            .iter()
            .filter(|c| rules_for(c).iter().any(|r| r.id == rule.id))
            .collect();
        if calls.is_empty() {
            continue;
        }
        let mut evidence: Vec<String> = calls
            .iter()
            .take(EVIDENCE_CAP)
            .map(|c| {
                let module = match (&c.module, app) {
                    (Some(m), Some(a)) if m == a => format!(" in {m} (app code)"),
                    (Some(m), _) => format!(" in {m}"),
                    (None, _) => String::new(),
                };
                let unpadded = if rule.id == ECB_RULE && !padded(c) {
                    ", no padding"
                } else {
                    ""
                };
                format!(
                    "{binary}: {}({}{unpadded}) at {:#x}{module}",
                    c.symbol, rule.constant, c.pc
                )
            })
            .collect();
        if calls.len() > EVIDENCE_CAP {
            evidence.push(format!(
                "…and {} more call sites",
                calls.len() - EVIDENCE_CAP
            ));
        }
        let symbols = {
            let mut s: Vec<&str> = calls
                .iter()
                .map(|c| c.symbol.trim_start_matches('_'))
                .collect();
            s.sort_unstable();
            s.dedup();
            s.join(", ")
        };
        let mut description = format!(
            "{binary} passes {} to {symbols} at {} call site(s), read from the compiled \
            arm64 code. {}",
            rule.constant,
            calls.len(),
            rule.why
        );
        let mut severity = rule.severity.clone();
        if rule.id == ECB_RULE && calls.iter().all(|c| !padded(c)) {
            severity = Severity::Info;
            description.push_str(
                " Every call uses ECB without padding, which is how CTR, IGE or XTS modes are \
                built from AES one block at a time; that alone is not a weakness, so this is \
                informational. Check that the code around these calls implements such a mode \
                rather than encrypting data directly with ECB.",
            );
        }
        // Debug map: every call site in a module other than the app's.
        let dependency_only = app.is_some()
            && calls
                .iter()
                .all(|c| c.module.as_deref().is_some_and(|m| Some(m) != app));
        if origin == Origin::Library {
            severity = demote(severity);
            description.push_str(
                " The calls are in a bundled framework, not the app's own executable, so \
                severity is lowered.",
            );
        } else if dependency_only {
            let mut deps: Vec<&str> = calls.iter().filter_map(|c| c.module.as_deref()).collect();
            deps.sort_unstable();
            deps.dedup();
            severity = demote(severity);
            description.push_str(&format!(
                " Every call site is in statically linked dependency code ({}), not the \
                app's own code, so severity is lowered.",
                deps.join(", ")
            ));
        }
        out.push(finding(rule, severity, description, evidence));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::callsites::tests_support::{branch, build_macho, movz, NOP};

    const BL: u32 = 0x9400_0000;
    const APP_OBJ: &str =
        "/b/Intermediates.noindex/App.build/Release-iphoneos/App.build/Objects-normal/arm64/c.o";
    const DEP_OBJ: &str = "/b/Build/libPods-App-Legacy.a(crypt.o)";

    /// `CCCrypt(enc, alg, options)` then
    /// `CCCryptorCreateWithMode(enc, mode, alg, padding = PKCS7)`.
    fn binary(
        alg: u32,
        options: u32,
        mode: u32,
        mode_alg: u32,
        fns: &[(&str, &str, u32, u32)],
    ) -> Vec<u8> {
        build_macho(
            11,
            |t, stub| {
                vec![
                    movz(0, 0),
                    movz(1, alg),
                    movz(2, options),
                    branch(BL, t + 12, stub(0)),
                    NOP,
                    movz(0, 0),
                    movz(1, mode),
                    movz(2, mode_alg),
                    movz(3, 1),
                    branch(BL, t + 36, stub(1)),
                    NOP,
                ]
            },
            &["_CCCrypt", "_CCCryptorCreateWithMode"],
            fns,
        )
    }

    fn ids(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.id.as_str()).collect()
    }

    #[test]
    fn des_ecb_and_blowfish_from_immediates() {
        // CCCrypt(DES, PKCS7|ECB); WithMode(ECB, Blowfish).
        let data = binary(1, 3, 1, 6, &[]);
        let f = scan_cipher_calls(&data, "Payload/A.app/A", Origin::App);
        assert_eq!(ids(&f), ["QS-CRYPTO-001", "QS-CRYPTO-005", "QS-CRYPTO-006"]);
        assert_eq!(f[0].severity, Severity::High);
        assert!(f[0].evidence[0].starts_with("A: _CCCrypt(kCCAlgorithmDES) at 0x"));
        let ecb = &f[1];
        assert_eq!(ecb.evidence.len(), 2, "{:?}", ecb.evidence);
        assert!(ecb
            .description
            .contains("CCCrypt, CCCryptorCreateWithMode at 2 call site(s)"));
    }

    #[test]
    fn aes_cbc_is_clean() {
        // CCCrypt(AES, PKCS7); WithMode(CBC, AES).
        let data = binary(0, 1, 2, 0, &[]);
        assert!(scan_cipher_calls(&data, "Payload/A.app/A", Origin::App).is_empty());
    }

    #[test]
    fn unpadded_aes_ecb_is_informational() {
        // CCCrypt(AES, ECB only): a block primitive for CTR/IGE.
        let data = binary(0, 2, 2, 0, &[]);
        let f = scan_cipher_calls(&data, "Payload/A.app/A", Origin::App);
        assert_eq!(ids(&f), ["QS-CRYPTO-005"]);
        assert_eq!(f[0].severity, Severity::Info);
        assert!(f[0].evidence[0].contains("(kCCOptionECBMode, no padding)"));
        assert!(f[0].description.contains("one block at a time"));
        // A padded WithMode(ECB) call among them keeps High.
        let data = binary(0, 2, 1, 0, &[]);
        let f = scan_cipher_calls(&data, "Payload/A.app/A", Origin::App);
        assert_eq!(f[0].severity, Severity::High);
    }

    #[test]
    fn rc4_ignores_ecb_option() {
        let data = binary(4, 2, 2, 0, &[]);
        let f = scan_cipher_calls(&data, "Payload/A.app/A", Origin::App);
        assert_eq!(ids(&f), ["QS-CRYPTO-003"]);
    }

    #[test]
    fn framework_calls_are_demoted() {
        let data = binary(1, 0, 2, 0, &[]);
        let path = "Payload/A.app/Frameworks/Old.framework/Old";
        let f = scan_cipher_calls(&data, path, Origin::Library);
        assert_eq!(ids(&f), ["QS-CRYPTO-001"]);
        assert_eq!(f[0].severity, Severity::Warning);
        assert!(f[0].evidence[0].starts_with("Old.framework: "));
    }

    #[test]
    fn dependency_only_calls_are_demoted_and_named() {
        // Both calls inside Legacy (a pod); _main is App.
        let fns = [(APP_OBJ, "_main", 0, 1), (DEP_OBJ, "_legacy", 1, 9)];
        let f = scan_cipher_calls(&binary(1, 0, 2, 0, &fns), "Payload/A.app/A", Origin::App);
        assert_eq!(f[0].severity, Severity::Warning);
        assert!(
            f[0].evidence[0].ends_with(" in Legacy"),
            "{:?}",
            f[0].evidence
        );
        assert!(f[0].description.contains("(Legacy)"));

        // The DES call in the app's own code keeps High.
        let fns = [(APP_OBJ, "_main", 0, 5), (DEP_OBJ, "_legacy", 5, 5)];
        let f = scan_cipher_calls(&binary(1, 0, 2, 0, &fns), "Payload/A.app/A", Origin::App);
        assert_eq!(f[0].severity, Severity::High);
        assert!(f[0].evidence[0].ends_with(" in App (app code)"));
    }

    #[test]
    fn no_commoncrypto_import_no_findings() {
        let data = crate::binary::callsites::tests_support::macho_with_calls();
        assert!(scan_cipher_calls(&data, "Payload/A.app/A", Origin::App).is_empty());
    }
}
