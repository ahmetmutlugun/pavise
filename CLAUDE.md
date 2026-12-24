# Pavise Development Guide

## Overview

Fast iOS IPA static security analyzer

## Project Structure

- **src/main.rs**: CLI (clap); scans IPAs only (`.apk` is rejected with exit 2); `--version` and the
  report's `scanner` field carry the git commit from `build.rs` (`PAVISE_GIT_COMMIT` env without `.git`)
- **src/lib.rs**: Orchestrator; `scan_ipa()` entry point
- **src/unpacker/**: ZIP extraction, binary location, hashing
- **src/manifest/**: Info.plist, entitlements, privacy manifest, provisioning profile parsing
- **src/binary/**: Mach-O parsing (goblin 0.8, only through `reader.rs`, which bounds untrusted input), symbols, `__ustring`/ObjC class names, arm64 call-site
  attribution of risky imports to app code vs dependencies (`callsites.rs`)
- **src/capability/**: `pavise lock`: what each SDK can do, traced through a link map (`src/lock_cmd.rs` is the CLI)
- **src/patterns/**: Regex scanning (secrets, trackers, URLs, emails)
- **src/resources/**: Firebase config, cert classification, SCA
- **src/scoring/**: severity × class scoring (`owasp.rs`); single rule-ID → OWASP 2024 / MASVS v2 table (`mapping.rs`)
- **src/report/**: JSON, SARIF 2.1.0, HTML (Tera), web result fragment (`web.rs`; shares `view.rs` with the PDF — see [scan page docs](docs/scan-page.md)), PDF (brief summary: own template `report.pdf.tera` printed by headless Chrome — needs Chrome/Chromium; see [PDF docs](docs/pdf-report.md))
- **src/server/**: axum web server (`build_router`, handlers, proxy-aware rate limit, caps); `src/serve.rs` is startup only — see [server docs](docs/server.md)
- **src/network/**: DNS + offline IP2Location GeoIP, OSV.dev CVE lookup, Firebase open-backend probes (--network flag)
- **rules/**: YAML rule files, embedded at build time (`src/rules.rs`); `--rules DIR` replaces them
- **docs/usage.md**: Full CLI, exit code, GitHub Action, Docker, and custom-rules reference (linked from `README.md`)

## Benchmarks

- [MobSF comparison](docs/mobsf-comparison.md): 32-app corpus timing, median 26× faster (2026-10-26)
- [EOL library detection](docs/eol-data.md): banner-based library versions, endoflife.date snapshots in `data/eol/`, weekly refresh (2026-09-25)
- [App Store privacy checks](docs/app-store-privacy.md): privacy manifest rules QS-PRIV-001…003 (ITMS-91053/91061), Apple SDK list, coverage gaps (2026-10-26)
- [Trust-store checks](docs/trust-store-checks.md): bundled root stores, pins and weak EC keys QS-CERT-003…007 (eMudhra compromise, distrusted CAs), sourced `data/distrusted_cas.tsv` (2026-10-26)
- [Finding attribution](docs/finding-attribution.md): library-vs-app API severity, call-site attribution, URL/domain/email noise, dev-build and Firebase-key context (2026-10-05)

## Plans

- [Engineering plan](docs/engineering-plan.md): CCCrypt args, SPKI pinning, crypto/PQC inventory, Android (2026-12-18)
- [Crypto inventory and PQC](docs/pqc-inventory.md): QS-PQC-001…004 (Info), how algorithms and TLS libraries are detected, corpus numbers (2026-12-21)
- [Deferred detection gaps](docs/detection-gaps.md): CCCrypt call-site analysis (CRYPTO-001…006), hash-based pinning (API-023) (2026-09-25)
- [SDK capability lockfile](docs/sdk-capabilities.md): `pavise lock`, link-map attribution, pitfalls, what's left; prototype in `prototypes/sdk-capabilities/` (2026-12-21)
- [Releasing](docs/releasing.md): tag → binaries + checksums, Homebrew tap, crates.io `pavise-cli`, Action asset names (2026-10-23)
- [Railway deploy](docs/deploy-railway.md): config, env sizing, CPU/memory measurements (2026-09-25)
- [Kept reports](docs/kept-reports.md): opt-in on-disk reports with deletion codes, `PAVISE_KEEP_DIR`/`_DAYS`/`_MAX`, no hashes or IPs in logs (2026-12-14)

## Private Test Suite

Real Xcode-built test IPAs (Fortress, DVIA-NG, score matrix, FP decoys) and their harness live in a separate
private repo, **`pavise-testapps`**, checked out next to this one at `../pavise-testapps` (plan: `../pavise-testapps/docs/plan.md`).
This repo must never depend on it; if it's missing, public `tests/` still build and pass. Bugs it finds get a
synthetic regression test here (`IpaBuilder`).

## Development Patterns

1. **Parallel**: Use `rayon` for independent checks
2. **Error handling**: Return `Result<T>` with context; exit code 1 on high findings, 2 on error
3. **Tracing**: `tracing::info!`, `debug!` for audit logs; `--verbose` shows timing
4. **Rules**: Load YAML via serde_yaml; no RegexSet over Unicode patterns on binary text (see [perf notes](docs/deploy-railway.md#performance-pitfalls))
5. **Memory**: `UnpackedArchive::read` inflates lazily; only plists/profiles/lockfiles + main binary stay in RAM
6. **Plists**: parse untrusted plists with `plist_safe::parse`, never `plist::from_bytes`/`Value::from_reader` directly (nesting cap; deep input overflowed the stack)
7. **Mach-O**: parse with `binary::reader`, never `Mach::parse`, `MachO::imports` or `MachO::symbols` (goblin trusts counts and
   indexes in the file). Release builds must unwind on panic, so a parser bug fails one scan, not the server

## Agent Rules

- Keep any documentation under 100 lines
- Store any docs in docs/ and reference them in CLAUDE.md
- If you solve big/rare/persistent problems that might come up again, document it
- Don't cheat in test-cases
- cargo check/build/test code changes
- Your code will be reviewed by Codex
