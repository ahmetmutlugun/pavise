# Deferred Detection Gaps

Rules that missed real behaviour in compiled binaries. All were found by the private
`pavise-testapps` suite (known_gaps in its `expect/*.yaml`). Each fix is larger than a
regex or list change. Recorded 2026-09-25.

## 1. CommonCrypto ciphers: QS-CRYPTO-001…006 (done 2026-12-18)

`kCCAlgorithmDES` etc. compile to integer immediates, so the text rules only see headers.
`callsites::const_args` maps `__stubs` to imports, finds each `BL`/`B` to `CCCrypt`,
`CCCryptorCreate[FromData|WithMode]`, and walks back ≤24 instructions in straight-line code
for `MOVZ`/`MOVN`/`ORR #imm`/`MOV wN, wM` into x1–x3 (`ciphers::scan_cipher_calls`). Any
branch, load or other write makes the value unknown: no finding. No debug map needed.
- **ECB without padding is Info.** Telegram (IGE), ZipArchive (CTR) and a React Native app
  call AES with `kCCOptionECBMode` alone: a one-block primitive for another mode. Only ECB
  with PKCS7 padding (bulk data) keeps High. Corpus: 3 apps gain Info, no score changes.
- Misses: values passed through struct tables or function parameters (DVIA-NG's framework
  3DES). Cost: ~1–2% scan time on the largest corpus apps.

## 2. Hash-based pinning: QS-API-023 (Fortress)

**Problem.** QS-API-023 only knows anchor-certificate pinning
(`SecTrustSetAnchorCertificates[Only]`) and TrustKit. SPKI pinning written by hand in the
`urlSession(_:didReceive:)` delegate imports none of these. It uses
`SecTrustEvaluateWithError` + `SecTrustCopyCertificateChain` (or
`SecTrustGetCertificateAtIndex`) + `SecCertificateCopyKey` +
`SecKeyCopyExternalRepresentation`, then hashes the key. QS-API-023 in the app's own
binaries also settles the NET-004 pinning check (`pinning_settled` in `src/lib.rs`), so a
miss can surface as a false QS-NET-004 when the string signal also misses.

**Fix: an `all_of` symbol group** on `ApiRule` (`src/binary/symbols.rs`):
- `all_of: [[_SecTrustEvaluateWithError, _SecCertificateCopyKey, _SecKeyCopyExternalRepresentation]]`.
  The rule fires if any `symbols` entry matches or every symbol of one group is imported.
  The evidence lists the group.
- Each symbol alone is ordinary TLS or key handling. Only the combination indicates pinning,
  so don't add them to `symbols`.
- Check on the corpus that apps like Bitwarden or Signal-style clients gain it and plain
  URLSession apps don't. Then close the known_gap in `pavise-testapps/expect/fortress.yaml`.

## Not pavise work

API-011/API-019 (real Substrate/Realm SDKs) and the SEC-010/SEC-021 Decoy traps (App Store
symbols upload, iOS Rust staticlib) need fixtures from `pavise-testapps` P2 (Polyglot).
Nothing needs to change in pavise.
