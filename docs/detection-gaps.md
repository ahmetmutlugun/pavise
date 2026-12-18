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

## 2. Hash-based pinning: QS-API-023 (done 2026-12-18)

Hand-written SPKI pinning imports no anchor or TrustKit symbol. `ApiRule.all_of` groups
(`src/binary/symbols.rs`) fire when every symbol of a group is imported **and** their call
sites fit in 16 KiB of `__text` (`GROUP_SPAN`): `SecTrustEvaluateWithError` + a chain
accessor + `SecCertificateCopyKey` + `SecKeyCopyExternalRepresentation`, or
`SecTrustCopyKey` + export.
- **Why co-location.** Mattermost imports all four, but from Alamofire, CryptorRSA,
  CryptorECC and MSAL, 470 KB apart; that would falsely settle QS-NET-004 for any
  Alamofire app that exports a key. The test apps' pinning code spans 160 B–2.2 KB.
- Corpus: no finding or score changes. Fortress and Atlas gaps closed; Decoy still clean.

## Not pavise work

API-011/API-019 (real Substrate/Realm SDKs) and the SEC-010/SEC-021 Decoy traps (App Store
symbols upload, iOS Rust staticlib) need fixtures from `pavise-testapps` P2 (Polyglot).
Nothing needs to change in pavise.
