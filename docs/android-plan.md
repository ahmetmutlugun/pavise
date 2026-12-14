# Android support plan

Status (2026-12-14): prototype on branch `android/apk-prototype`, not released.
Full write-up with milestones: the "Pavise Android support plan" doc.

## What the prototype does

- `pavise app.apk` scans an APK (`src/android/`); server and web UI still take IPAs only.
- `axml.rs`: own AXML decoder (no new deps, MSRV 1.88). Attribute names resolve
  through the resource map, so renamed/blanked names (obfuscators) still read.
  Truncated files give a partial tree, never a panic.
- `manifest.rs`: QS-AND-001 debuggable, 002 testOnly, 003 backup, 004 exported
  components without permission (launcher excluded), 005 special-access
  permissions; QS-ANET-001 cleartext allowed, 002 user CAs trusted (target < 24).
  Defaults follow `targetSdkVersion` (absent: `minSdkVersion`).
- Reused unchanged: unpacker limits, per-file string pass (secrets, URLs,
  emails, ciphers, IPs), trust-store / weak EC key checks, scoring, reports.
  Compiled XML is scanned as rendered text (its strings are UTF-16).
- `is_code_binary()` treats DEX and ELF like Mach-O for endpoint/email context.

## Tests

- Unit: `android::axml`, `android::manifest` (encoder in `axml::encode`).
- `tests/android_scan.rs` on `tests/fixtures/android/tinyapp.apk` (AOSP CTS, Apache-2.0).
- Ran on all 57 `apk-info` 1.1.1 fixtures: 49 scan; 2 are empty archives;
  6 BadPack-style ZIP tampering cases (shifted local headers or central
  directory, wrong stored size, unknown method, encryption flag) fail in the
  `zip` crate, which Android itself tolerates. Needs an Android-like ZIP fallback.

## Next (see the plan doc for order and detail)

1. Split `scan_ipa` into platform front end + shared passes (golden test guards).
2. `resources.arsc` (label, Firebase strings), network security config (+ pins).
3. Native libs: goblin `elf32`/`elf64`; NX, RELRO, canary, FORTIFY, 16 KB alignment.
4. Signing block v1/v2/v3: cert summary, debug cert, Janus (v1-only, minSdk < 24).
5. DEX method/string tables -> `rules/android_apis.yaml`, trackers by package.
6. Web upload of `.apk`, platform-aware HTML/PDF, Action `app-path`.

## Crate options

`apk-info` 1.1.1 (Apache-2.0, active, AXML/ARSC/Android-like ZIP/signing v1-v3.2)
needs Rust 1.95 + edition 2024. `dex` 0.5 (MIT) last released 2021.
Decompilers (jadx, apktool: Apache-2.0, Java; androguard: Apache-2.0, Python)
are not needed for rule checks and would end sub-second scans.
