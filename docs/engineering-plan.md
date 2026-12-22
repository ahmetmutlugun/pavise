# Engineering plan (2026-12-18)

Order of work, owned by Claude. Each phase ends with `cargo test`, clippy, fmt and a
`pavise-testapps` run with no new failures. Details for phases 1–2 are in [detection-gaps.md](detection-gaps.md).

## Phase 1: CommonCrypto cipher arguments (QS-CRYPTO-001…006): done 2026-12-18

`kCCAlgorithmDES` etc. compile to integers, so the string rules miss every real call.
- Extend `src/binary/callsites.rs`: for each `BL` to the stub of `_CCCrypt`,
  `_CCCryptorCreate`, `_CCCryptorCreateWithMode`, `_CCCryptorCreateFromData`, walk
  back in the block for immediates in w1/w2 (`MOVZ`, `ORR wN, wzr, #imm`, `MOV wN, wM`).
- Works with or without a debug map (attribution is optional: with one, findings say
  which module calls). Known-immediate values only; a loaded register is not a finding.
- Tests: synthetic Mach-O with a stub and `MOVZ w1,#1; MOVZ w2,#2; BL stub`.
  Close the six `known_gaps` in `pavise-testapps/expect/dvia-ng.yaml`.

## Phase 2: Hand-written SPKI pinning (QS-API-023): done 2026-12-18

`all_of` symbol groups on `ApiRule` (`src/binary/symbols.rs`): fire when every symbol
of a group is imported (`SecTrustEvaluateWithError` + `SecCertificateCopyKey` +
`SecKeyCopyExternalRepresentation`). Check the corpus for false positives. Closes the
Fortress gap and a false QS-NET-004 on hand-pinned apps.

## Phase 3: Crypto inventory and post-quantum readiness (blog tie-in): detection done 2026-12-21

See [pqc-inventory.md](pqc-inventory.md). Left: a test app in `pavise-testapps`, and the blog post.

Context: NSA advisory PP-26-4956 (2026-12-02) asks vendors to inventory
quantum-vulnerable crypto now; CNSA 2.0 applies to new NSS acquisitions from
2027-01-01. 2026 resource estimates for breaking RSA-2048 and P-256 dropped sharply
(still no demonstrated break). Pavise can answer "what crypto does this app ship?".
- Report section "Cryptography inventory" (JSON + HTML + SARIF as Info), no score impact:
  - Classical-weak (scored, phases 1–2): DES/3DES/RC4/RC2/Blowfish/ECB, MD5/SHA-1.
  - Quantum-vulnerable public key: `SecKey*` with `kSecAttrKeyTypeRSA`/`ECSECPrimeRandom`
    (imported data symbols), CryptoKit `P256/P384/P521/Curve25519` (Swift mangled imports),
    OpenSSL/BoringSSL RSA/EC/ECDH entry points.
  - Post-quantum: CryptoKit `MLKEM768/1024`, `MLDSA65/87`, `XWingMLKEM768X25519` (iOS 26),
    liboqs, OpenSSL ≥ 3.5 ML-KEM.
  - TLS: system URLSession (hybrid X25519MLKEM768 on iOS 26+) vs bundled TLS stacks,
    with version from existing banner detection (no hybrid KEX in old builds).
- New rule IDs `QS-PQC-001…` (Info). Verify each Swift symbol name against a real
  Xcode 26 build in `pavise-testapps` before shipping; never claim from docs alone.
- Blog data: run the 33-app corpus, aggregate counts only. Don't name apps with open
  issues. Say plainly that harvest-now-decrypt-later matters for key exchange, less for
  signatures, and that the quantum numbers are estimates.

## Phase 4: Android

History: APK/ELF scanning was removed in the iOS-only refactor (`cda6b2e`, 2026-09-25).
A new prototype (AXML decoder, manifest rules QS-AND-001…005, QS-ANET-001…002) is on
`origin/android/apk-prototype` (`58f3041`, unmerged, 9 commits behind `main`); its plan
is `docs/android-plan.md` on that branch.
1. Rebase the prototype, review, merge behind the CLI only.
2. Split `scan_ipa` into a platform front end + shared passes; golden tests guard iOS output.
3. Android-like ZIP fallback (BadPack tampering: malware uses it to break other tools).
4. `resources.arsc`, network security config (+ pins), signing v1/v2/v3 (debug cert, Janus).
5. DEX string/method tables → `rules/android_apis.yaml`; `Cipher.getInstance("DES/ECB…")`
   strings feed the phase-3 crypto inventory. Native libs: ELF hardening, 16 KB alignment.
6. Server/web upload of `.apk`, platform-aware HTML/PDF, Action `app-path`.
7. Malware risk signals (MobSF's public scanner is mostly APKs, often people checking
   for malware): accessibility/overlay/SMS/device-admin abuse combos, dynamic code
   loading, packers, opt-in hash reputation lookup (`--network`, user's own API key).
   Wording: "risk signals", never "clean" or "not malware". APKiD rules are GPL-3.0:
   don't copy them into this MPL-2.0 repo; write our own signatures.

## Private suite upkeep (before the next release gate)

`pavise-testapps` fails on `main` too: its harness still depends on crate `pavise`
(now `pavise-cli`), and expectations predate the 2026-10 attribution changes
(QS-ENT-001/SEC-001 now Info on dev builds, compiler-rt `_sscanf` no longer API-001).

Fixtures: Android test APKs go in `pavise-testapps` (new P-phase), synthetic APKs here.
