//! Cryptography inventory: which public-key algorithms each binary references,
//! and which TLS libraries are bundled, sorted by whether a large quantum
//! computer would break them. See `docs/pqc-inventory.md`.
//!
//! An import shows that the code *references* an algorithm, not that it runs.
//! Everything here is informational and never scored.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use aho_corasick::{packed, AhoCorasick};

use crate::binary::symbols::binary_name;
use crate::resources::eol::LibraryVersion;
use crate::types::{
    CryptoAsset, CryptoInventory, CryptoPurpose, Finding, HybridSupport, QuantumStatus, Severity,
    TlsStack,
};

use CryptoPurpose::{Encryption, KeyExchange, KeyMaterial, Signature};
use QuantumStatus::{PostQuantum, Vulnerable};

/// One recognised import.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Use {
    algorithm: &'static str,
    purpose: CryptoPurpose,
    status: QuantumStatus,
    api: String,
}

fn make_use(
    algorithm: &'static str,
    purpose: CryptoPurpose,
    status: QuantumStatus,
    api: impl Into<String>,
) -> Use {
    Use {
        algorithm,
        purpose,
        status,
        api: api.into(),
    }
}

fn classify(symbol: &str) -> Option<Use> {
    cryptokit(symbol)
        .or_else(|| security_framework(symbol))
        .or_else(|| c_library(symbol))
}

/// CryptoKit (or a dynamic swift-crypto, module `Crypto`) Swift symbols.
/// Prefixes checked against binaries built with Xcode 26.6; see the tests.
fn cryptokit(symbol: &str) -> Option<Use> {
    let (module, rest) = [("CryptoKit", "_$s9CryptoKit"), ("Crypto", "_$s6Crypto")]
        .into_iter()
        .find_map(|(m, p)| symbol.strip_prefix(p).map(|r| (m, r)))?;
    let (enclave, rest) = match rest.strip_prefix("13SecureEnclaveO") {
        Some(r) => ("SecureEnclave.", r),
        None => ("", rest),
    };
    let api = |name: &str| format!("{module} {enclave}{name}");

    for (mangled, name, algorithm, purpose) in [
        ("8MLKEM768O", "MLKEM768", "ML-KEM-768", KeyExchange),
        ("9MLKEM1024O", "MLKEM1024", "ML-KEM-1024", KeyExchange),
        (
            "19XWingMLKEM768X25519O",
            "XWingMLKEM768X25519",
            "X-Wing (ML-KEM-768 + X25519)",
            KeyExchange,
        ),
        ("7MLDSA65O", "MLDSA65", "ML-DSA-65", Signature),
        ("7MLDSA87O", "MLDSA87", "ML-DSA-87", Signature),
    ] {
        if rest.starts_with(mangled) {
            return Some(make_use(algorithm, purpose, PostQuantum, api(name)));
        }
    }
    for (mangled, name, agreement, signing) in [
        ("4P256O", "P256", "ECDH P-256", "ECDSA P-256"),
        ("4P384O", "P384", "ECDH P-384", "ECDSA P-384"),
        ("4P521O", "P521", "ECDH P-521", "ECDSA P-521"),
        ("10Curve25519O", "Curve25519", "X25519", "Ed25519"),
    ] {
        let Some(rest) = rest.strip_prefix(mangled) else {
            continue;
        };
        return if rest.starts_with("12KeyAgreementO") {
            let api = api(&format!("{name}.KeyAgreement"));
            Some(make_use(agreement, KeyExchange, Vulnerable, api))
        } else if rest.starts_with("7SigningO") {
            let api = api(&format!("{name}.Signing"));
            Some(make_use(signing, Signature, Vulnerable, api))
        } else {
            None
        };
    }
    None
}

/// Security.framework constants. The ML-KEM/ML-DSA constants it exports are
/// not in the public headers, so they are left out.
fn security_framework(symbol: &str) -> Option<Use> {
    let name = symbol.strip_prefix('_')?;
    let (algorithm, purpose) = match name {
        "kSecAttrKeyTypeRSA" => ("RSA", KeyMaterial),
        "kSecAttrKeyTypeEC" | "kSecAttrKeyTypeECSECPrimeRandom" => {
            ("Elliptic curve (NIST)", KeyMaterial)
        }
        _ => {
            let alg = name.strip_prefix("kSecKeyAlgorithm")?;
            [
                ("RSAEncryption", "RSA", Encryption),
                ("RSASignature", "RSA", Signature),
                ("ECDSASignature", "ECDSA", Signature),
                ("ECDHKeyExchange", "ECDH", KeyExchange),
                ("ECIESEncryption", "ECIES", Encryption),
            ]
            .into_iter()
            .find(|(p, _, _)| alg.starts_with(p))
            .map(|(_, a, u)| (a, u))?
        }
    };
    Some(make_use(
        algorithm,
        purpose,
        Vulnerable,
        format!("Security {name}"),
    ))
}

/// OpenSSL/BoringSSL and liboqs functions, when they come from another binary.
/// A statically linked, stripped library leaves no imports to see.
fn c_library(symbol: &str) -> Option<Use> {
    let name = symbol.strip_prefix('_')?;
    let (algorithm, purpose, status) = match name {
        "RSA_public_encrypt" | "RSA_private_decrypt" => ("RSA", Encryption, Vulnerable),
        "RSA_sign" | "RSA_verify" | "RSA_sign_pss_mgf1" | "RSA_verify_PKCS1_PSS_mgf1" => {
            ("RSA", Signature, Vulnerable)
        }
        "ECDSA_sign" | "ECDSA_verify" | "ECDSA_do_sign" | "ECDSA_do_verify" => {
            ("ECDSA", Signature, Vulnerable)
        }
        "ECDH_compute_key" => ("ECDH", KeyExchange, Vulnerable),
        "DH_compute_key" | "DH_generate_key" => ("Diffie-Hellman", KeyExchange, Vulnerable),
        "X25519" | "X25519_keypair" => ("X25519", KeyExchange, Vulnerable),
        "ED25519_sign" | "ED25519_verify" => ("Ed25519", Signature, Vulnerable),
        "OQS_KEM_new" => ("liboqs KEM", KeyExchange, PostQuantum),
        "OQS_SIG_new" => ("liboqs signature", Signature, PostQuantum),
        _ => return None,
    };
    Some(make_use(algorithm, purpose, status, name))
}

/// Per-binary results, collected across the scan and merged by [`build`].
#[derive(Debug, Default)]
pub struct Collector {
    assets: BTreeMap<(QuantumStatus, CryptoPurpose, &'static str), Merged>,
    tls: BTreeMap<TlsLibrary, BTreeSet<String>>,
}

#[derive(Debug, Default)]
struct Merged {
    apis: BTreeSet<String>,
    binaries: BTreeSet<String>,
}

impl Collector {
    pub fn add_imports(&mut self, path: &str, imports: &[String]) {
        for u in imports.iter().filter_map(|s| classify(s)) {
            let e = self
                .assets
                .entry((u.status, u.purpose, u.algorithm))
                .or_default();
            e.apis.insert(u.api);
            e.binaries.insert(binary_name(path).to_string());
        }
    }

    pub fn add_tls(&mut self, path: &str, stacks: Vec<TlsLibrary>) {
        for s in stacks {
            self.tls
                .entry(s)
                .or_default()
                .insert(binary_name(path).to_string());
        }
    }

    pub fn build(self) -> CryptoInventory {
        CryptoInventory {
            public_key: self
                .assets
                .into_iter()
                .map(|((status, purpose, algorithm), m)| CryptoAsset {
                    algorithm: algorithm.to_string(),
                    purpose,
                    status,
                    apis: m.apis.into_iter().collect(),
                    binaries: m.binaries.into_iter().collect(),
                })
                .collect(),
            tls_stacks: self
                .tls
                .into_iter()
                .map(|(tls, binaries)| TlsStack {
                    library: tls.library.to_string(),
                    version: tls.version,
                    hybrid_key_exchange: tls.hybrid_key_exchange,
                    binaries: binaries.into_iter().collect(),
                })
                .collect(),
        }
    }
}

/// A TLS library compiled into one binary.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TlsLibrary {
    library: &'static str,
    version: Option<String>,
    hybrid_key_exchange: HybridSupport,
}

/// Strings TLS libraries compile into themselves.
const MARKERS: [&str; 6] = [
    "NO_SUPPORTED_VERSIONS_ENABLED",
    "ECDHE-RSA-AES128-GCM-SHA256",
    "crypto/tls.(*Conn)",
    "/rustls-0.",
    "TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256",
    "X25519MLKEM768",
];
const BORINGSSL: usize = 0; // error reason only BoringSSL's libssl has
const OPENSSL_CIPHER: usize = 1; // OpenSSL-family cipher name (BoringSSL too)
const GO: usize = 2; // method name in Go's function table
const RUSTLS: usize = 3; // crate path in panic locations
const MBEDTLS: usize = 4; // mbedTLS's own cipher-suite spelling
const HYBRID: usize = 5; // TLS group name

/// Which `MARKERS` occur in `data`. The SIMD searcher needs CPU support, so an
/// automaton stands in elsewhere (as in `resources::trust`).
fn markers_in(data: &[u8]) -> [bool; MARKERS.len()] {
    static PACKED: OnceLock<Option<packed::Searcher>> = OnceLock::new();
    static AUTOMATON: OnceLock<AhoCorasick> = OnceLock::new();
    let mut seen = [false; MARKERS.len()];
    if let Some(s) = PACKED.get_or_init(|| packed::Searcher::new(MARKERS)) {
        for m in s.find_iter(data) {
            seen[m.pattern().as_usize()] = true;
        }
    } else {
        let ac = AUTOMATON.get_or_init(|| AhoCorasick::new(MARKERS).expect("TLS markers"));
        for m in ac.find_iter(data) {
            seen[m.pattern().as_usize()] = true;
        }
    }
    seen
}

/// TLS libraries inside a Mach-O. `versions` are its library banners.
///
/// The hybrid group's *name* only proves support where the name table is the
/// table of implemented groups (BoringSSL, Go). OpenSSL also lists group names
/// in its trace output (3.3 names Kyber groups it can't do), so there the
/// version decides: ML-KEM arrived in 3.5. rustls names every group in an enum
/// and support depends on its crypto provider, so it stays unknown.
pub fn tls_libraries(data: &[u8], versions: &[LibraryVersion]) -> Vec<TlsLibrary> {
    let seen = markers_in(data);

    let mut out = Vec::new();
    let mut push = |library, version, hybrid_key_exchange| {
        out.push(TlsLibrary {
            library,
            version,
            hybrid_key_exchange,
        })
    };
    if seen[BORINGSSL] {
        push("BoringSSL", None, seen[HYBRID].into());
    } else if seen[OPENSSL_CIPHER] {
        match versions.iter().find(|v| v.product == "openssl") {
            Some(v) => push(
                "OpenSSL",
                Some(v.version.clone()),
                openssl_has_mlkem(&v.version),
            ),
            None => push("OpenSSL-compatible", None, HybridSupport::Unknown),
        }
    }
    if seen[GO] {
        push("Go crypto/tls", None, seen[HYBRID].into());
    }
    if seen[RUSTLS] {
        push("rustls", None, HybridSupport::Unknown);
    }
    if seen[MBEDTLS] {
        push("mbedTLS", None, HybridSupport::Unknown);
    }
    out
}

fn openssl_has_mlkem(version: &str) -> HybridSupport {
    let mut parts = version.split('.').map(|p| p.parse::<u32>().ok());
    match (parts.next().flatten(), parts.next().flatten()) {
        (Some(major), Some(minor)) => ((major, minor) >= (3, 5)).into(),
        _ => HybridSupport::Unknown,
    }
}

/// QS-PQC-001…004, all Info.
pub fn findings(inv: &CryptoInventory) -> Vec<Finding> {
    let assets = |status: QuantumStatus, purposes: &[CryptoPurpose]| -> Vec<&CryptoAsset> {
        inv.public_key
            .iter()
            .filter(|a| a.status == status && purposes.contains(&a.purpose))
            .collect()
    };
    let evidence = |list: &[&CryptoAsset]| -> Vec<String> {
        list.iter()
            .map(|a| {
                format!(
                    "{}: {} ({})",
                    a.binaries.join(", "),
                    a.algorithm,
                    a.apis.join(", ")
                )
            })
            .collect()
    };
    let finding =
        |id: &str, title: &str, description: &str, evidence, remediation: Option<&str>| Finding {
            id: id.to_string(),
            title: title.to_string(),
            description: description.to_string(),
            severity: Severity::Info,
            category: "crypto".to_string(),
            cwe: None,
            owasp_mobile: None,
            owasp_masvs: None,
            evidence,
            remediation: remediation.map(str::to_string),
        };

    let mut out = Vec::new();
    let confidentiality = assets(Vulnerable, &[KeyExchange, Encryption]);
    if !confidentiality.is_empty() {
        out.push(finding(
            "QS-PQC-001",
            "Quantum-vulnerable key exchange or encryption",
            "The app references RSA, Diffie-Hellman or elliptic-curve algorithms that protect \
             confidentiality. They are secure against today's computers, but data captured now \
             could be decrypted later if a large enough quantum computer is built. This matters \
             most for data that must stay secret for many years.",
            evidence(&confidentiality),
            Some(
                "Inventory what these keys protect. For long-lived secrets, plan a move to a \
                 hybrid scheme such as CryptoKit's XWingMLKEM768X25519 with HPKE (iOS 26+).",
            ),
        ));
    }
    let signatures = assets(Vulnerable, &[Signature]);
    if !signatures.is_empty() {
        out.push(finding(
            "QS-PQC-002",
            "Quantum-vulnerable signatures",
            "The app references RSA or elliptic-curve signatures. A future quantum computer could \
             forge them, but recorded signatures give an attacker nothing today, so this is less \
             urgent than key exchange.",
            evidence(&signatures),
            Some(
                "Keep signature algorithms replaceable. CryptoKit offers MLDSA65 and MLDSA87 on \
                 iOS 26+.",
            ),
        ));
    }
    let post_quantum = assets(PostQuantum, &[KeyExchange, Encryption, Signature]);
    if !post_quantum.is_empty() {
        out.push(finding(
            "QS-PQC-003",
            "Post-quantum cryptography referenced",
            "The app references post-quantum algorithms. This shows the code is present, not that \
             every connection or stored secret uses it.",
            evidence(&post_quantum),
            None,
        ));
    }
    let old_tls: Vec<String> = inv
        .tls_stacks
        .iter()
        .filter(|t| t.hybrid_key_exchange == HybridSupport::NotSupported)
        .map(|t| {
            let version = t.version.as_deref().map(|v| format!(" {v}"));
            format!(
                "{}: {}{}",
                t.binaries.join(", "),
                t.library,
                version.unwrap_or_default()
            )
        })
        .collect();
    if !old_tls.is_empty() {
        out.push(finding(
            "QS-PQC-004",
            "Bundled TLS library without post-quantum key exchange",
            "The app ships its own TLS library, in a build that has no built-in X25519MLKEM768 \
             key exchange. Connections made through it use classical key exchange even on iOS \
             versions whose system TLS supports the hybrid one.",
            old_tls,
            Some(
                "Update the library (OpenSSL 3.5 or later, or a current BoringSSL or Go build), or \
                 use URLSession or Network.framework.",
            ),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn describe(symbol: &str) -> Option<(&'static str, CryptoPurpose, QuantumStatus, String)> {
        classify(symbol).map(|u| (u.algorithm, u.purpose, u.status, u.api))
    }

    /// Imports copied from `nm -u` of Swift programs built with Xcode 26.6
    /// (`-O -target arm64-apple-ios26.0`).
    #[test]
    fn classifies_symbols_from_real_builds() {
        for (symbol, algorithm, purpose, status, api) in [
            (
                "_$s9CryptoKit8MLKEM768O10PrivateKeyVAEyKcfC",
                "ML-KEM-768",
                KeyExchange,
                PostQuantum,
                "CryptoKit MLKEM768",
            ),
            (
                "_$s9CryptoKit9MLKEM1024O9PublicKeyVMa",
                "ML-KEM-1024",
                KeyExchange,
                PostQuantum,
                "CryptoKit MLKEM1024",
            ),
            (
                "_$s9CryptoKit19XWingMLKEM768X25519O10PrivateKeyVMa",
                "X-Wing (ML-KEM-768 + X25519)",
                KeyExchange,
                PostQuantum,
                "CryptoKit XWingMLKEM768X25519",
            ),
            (
                "_$s9CryptoKit7MLDSA87O10PrivateKeyVAEyKcfC",
                "ML-DSA-87",
                Signature,
                PostQuantum,
                "CryptoKit MLDSA87",
            ),
            (
                "_$s9CryptoKit13SecureEnclaveO7MLDSA65O10PrivateKeyVMa",
                "ML-DSA-65",
                Signature,
                PostQuantum,
                "CryptoKit SecureEnclave.MLDSA65",
            ),
            (
                "_$s9CryptoKit13SecureEnclaveO4P256O7SigningO10PrivateKeyVMa",
                "ECDSA P-256",
                Signature,
                Vulnerable,
                "CryptoKit SecureEnclave.P256.Signing",
            ),
            (
                "_$s9CryptoKit4P384O12KeyAgreementO07PrivateD0VAGycfC",
                "ECDH P-384",
                KeyExchange,
                Vulnerable,
                "CryptoKit P384.KeyAgreement",
            ),
            (
                "_$s9CryptoKit10Curve25519O12KeyAgreementO06PublicD0VMa",
                "X25519",
                KeyExchange,
                Vulnerable,
                "CryptoKit Curve25519.KeyAgreement",
            ),
            (
                "_$s9CryptoKit10Curve25519O7SigningO10PrivateKeyVMa",
                "Ed25519",
                Signature,
                Vulnerable,
                "CryptoKit Curve25519.Signing",
            ),
            (
                "_kSecKeyAlgorithmRSAEncryptionOAEPSHA256",
                "RSA",
                Encryption,
                Vulnerable,
                "Security kSecKeyAlgorithmRSAEncryptionOAEPSHA256",
            ),
            (
                "_kSecKeyAlgorithmECDHKeyExchangeStandard",
                "ECDH",
                KeyExchange,
                Vulnerable,
                "Security kSecKeyAlgorithmECDHKeyExchangeStandard",
            ),
        ] {
            assert_eq!(
                describe(symbol),
                Some((algorithm, purpose, status, api.to_string())),
                "{symbol}"
            );
        }
    }

    #[test]
    fn symmetric_and_shared_types_are_ignored() {
        for symbol in [
            "_$s9CryptoKit3AESO3GCMO9SealedBoxVMa",
            "_$s9CryptoKit6SHA256VMa",
            "_$s9CryptoKit12SymmetricKeyVMa",
            "_$s9CryptoKit12SharedSecretVMa",
            "_$s9CryptoKit3KEMO19EncapsulationResultVMa",
            "_kSecAttrKeyType",
            "_SecKeyCreateRandomKey",
            "_CC_SHA256",
        ] {
            assert_eq!(classify(symbol), None, "{symbol}");
        }
    }

    fn openssl(version: &str) -> LibraryVersion {
        LibraryVersion {
            path: "a".into(),
            product: "openssl",
            library: "OpenSSL",
            version: version.into(),
            native: true,
        }
    }

    fn tls(text: &str, versions: &[LibraryVersion]) -> Vec<(&'static str, HybridSupport)> {
        tls_libraries(text.as_bytes(), versions)
            .into_iter()
            .map(|t| (t.library, t.hybrid_key_exchange))
            .collect()
    }

    #[test]
    fn tls_hybrid_support_per_library() {
        use HybridSupport::{NotSupported, Supported, Unknown};
        let boring = "NO_SUPPORTED_VERSIONS_ENABLED\0ECDHE-RSA-AES128-GCM-SHA256\0";
        assert_eq!(tls(boring, &[]), [("BoringSSL", NotSupported)]);
        let draft = format!("{boring}X25519Kyber768Draft00\0");
        assert_eq!(tls(&draft, &[]), [("BoringSSL", NotSupported)]);
        let hybrid = format!("{boring}X25519MLKEM768\0");
        assert_eq!(tls(&hybrid, &[]), [("BoringSSL", Supported)]);

        // OpenSSL: the version decides, not a group name in the trace table.
        let ossl = "ECDHE-RSA-AES128-GCM-SHA256\0X25519MLKEM768\0";
        for (v, pq) in [
            ("1.1.1b", false),
            ("3.3.2", false),
            ("3.5.0", true),
            ("4.0.1", true),
        ] {
            assert_eq!(tls(ossl, &[openssl(v)]), [("OpenSSL", pq.into())], "{v}");
        }
        assert_eq!(tls(ossl, &[]), [("OpenSSL-compatible", Unknown)]);
        // libcrypto alone has the banner but no TLS.
        assert_eq!(tls("SHA256 part", &[openssl("1.1.1b")]), []);

        assert_eq!(
            tls("crypto/tls.(*Conn).Read\0P256X25519MLKEM768", &[]),
            [("Go crypto/tls", Supported)]
        );
        assert_eq!(
            tls("/rustls-0.23.5/src/x.rs\0X25519MLKEM768", &[]),
            [("rustls", Unknown)]
        );
        // QEMU's crypto/tlscreds.c is not Go, and CryptoKit's X-Wing symbol
        // is not a TLS stack.
        assert_eq!(tls("../crypto/tlscreds.c", &[]), []);
        assert_eq!(tls("_$s9CryptoKit19XWingMLKEM768X25519O", &[]), []);
    }

    #[test]
    fn findings_split_by_urgency_and_stay_info() {
        let mut c = Collector::default();
        let imports: Vec<String> = [
            "_$s9CryptoKit4P256O12KeyAgreementO07PrivateD0VMa",
            "_$s9CryptoKit4P256O7SigningO10PrivateKeyVMa",
            "_$s9CryptoKit8MLKEM768O10PrivateKeyVMa",
            "_kSecAttrKeyTypeRSA",
        ]
        .map(String::from)
        .to_vec();
        c.add_imports("Payload/A.app/A", &imports);
        c.add_imports("Payload/A.app/Frameworks/K.framework/K", &imports[..1]);
        c.add_tls(
            "Payload/A.app/Frameworks/ssl.framework/ssl",
            tls_libraries(b"ECDHE-RSA-AES128-GCM-SHA256", &[openssl("1.1.1b")]),
        );
        let inv = c.build();
        assert_eq!(inv.public_key.len(), 4);
        let f = findings(&inv);
        let ids: Vec<&str> = f.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(
            ids,
            ["QS-PQC-001", "QS-PQC-002", "QS-PQC-003", "QS-PQC-004"]
        );
        assert!(f.iter().all(|f| f.severity == Severity::Info));
        assert_eq!(
            f[0].evidence,
            ["A, K.framework: ECDH P-256 (CryptoKit P256.KeyAgreement)"]
        );
        assert_eq!(f[3].evidence, ["ssl.framework: OpenSSL 1.1.1b"]);
        // A key type alone (pinning code imports it) is inventory, not a finding.
        let mut c = Collector::default();
        c.add_imports("Payload/A.app/A", &imports[3..]);
        let inv = c.build();
        assert_eq!(inv.public_key[0].purpose, KeyMaterial);
        assert!(findings(&inv).is_empty());
    }
}
