<p align="center">
  <a href="https://pavise.app">
    <img src="docs/assets/banner.svg" alt="Pavise — Sub-second static security analysis for iOS IPA files" width="100%">
  </a>
</p>

<p align="center">
  <a href="https://pavise.app"><img src="https://img.shields.io/badge/web%20scanner-pavise.app-28e99f?style=flat-square&labelColor=1c1b2a" alt="Web Scanner"></a>
  <a href="https://crates.io/crates/pavise-cli"><img src="https://img.shields.io/crates/v/pavise-cli?style=flat-square&labelColor=1c1b2a" alt="Crates.io"></a>
  <a href="https://github.com/ahmetmutlugun/pavise/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/ahmetmutlugun/pavise/ci.yml?style=flat-square&labelColor=1c1b2a&label=CI" alt="CI"></a>
  <a href="https://ghcr.io/ahmetmutlugun/pavise"><img src="https://img.shields.io/badge/docker-ghcr.io-71adff?style=flat-square&labelColor=1c1b2a" alt="Docker"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MPL--2.0-8b8aa6?style=flat-square&labelColor=1c1b2a" alt="License: MPL-2.0"></a>
</p>

<p align="center">
  Inspect any iOS <code>.ipa</code> for hardcoded secrets, binary weaknesses, privacy manifest gaps, tracker SDKs, and distrusted root CAs — in under a second.<br>
  Try it with zero setup at <a href="https://pavise.app"><strong>pavise.app</strong></a>, or run locally and in CI.
</p>

<p align="center">
  <img src="docs/assets/cli-preview.svg" alt="Example scan: MyApp.ipa scores C, 65/100, with two high findings and one warning" width="100%">
</p>

### Why Pavise

- **Private by default.** The CLI runs fully offline; your IPA never leaves your machine unless you pass `--network`. On [pavise.app](https://pavise.app) there's no account, the upload is deleted when the scan ends, and the report lives in memory for an hour unless you choose to keep it.
- **Fast.** Median 0.47 s per app vs 12.1 s for MobSF on 32 open-source IPAs ([benchmark](docs/mobsf-comparison.md)). One static binary, no Docker or Python setup.
- **Built for CI.** SARIF for GitHub Code Scanning, a ready GitHub Action, baselines to diff new vs fixed findings, and exit codes you can gate a build on.
- **Catches App Store rejections early.** Flags missing privacy manifests (ITMS-91053 / ITMS-91061) before App Review does.

### What It Catches

| Layer | Coverage |
|---|---|
| **Binary protections** | PIE, NX, ARC, encryption, RPATH, stack canaries |
| **Secrets & keys** | 29 patterns (AWS, GCP, Azure, GitHub, Stripe, Slack, OpenAI, …) |
| **Risky iOS APIs** | 24 dangerous APIs, attributed to app code vs. third-party SDKs |
| **Trust stores & certs** | Bundled distrusted/compromised CAs (e.g. eMudhra), weak EC keys, SPKI pins ([details](docs/trust-store-checks.md)) |
| **App Store privacy** | Missing `PrivacyInfo.xcprivacy`, ITMS-91053 / ITMS-91061 checks ([details](docs/app-store-privacy.md)) |
| **Trackers & supply chain** | 19 analytics/ad SDKs, framework inventory, end-of-life libraries |
| **Manifest & network** | `Info.plist`, entitlements, provisioning profiles, optional DNS/GeoIP (`--network`) |

<p align="center">
  <a href="docs/mobsf-comparison.md">
    <img src="docs/assets/benchmark.svg" alt="Median scan time on 32 open-source apps: Pavise 0.47 s, MobSF 12.1 s, median 26× faster" width="100%">
  </a>
</p>

---

## Install

```bash
# Homebrew (macOS & Linux, arm64 / x86_64)
brew install ahmetmutlugun/tap/pavise

# Prebuilt binary (verifies checksum; override path with PAVISE_INSTALL_DIR)
curl -fsSL https://raw.githubusercontent.com/ahmetmutlugun/pavise/main/install.sh | sh

# From source (Rust 1.88+)
cargo install --locked pavise-cli

# Docker (CLI or default web UI server)
docker run --rm -v "$PWD:/work" ghcr.io/ahmetmutlugun/pavise pavise /work/app.ipa
```

Prebuilt release tarballs are also on the [releases page](https://github.com/ahmetmutlugun/pavise/releases).

## Run

```bash
pavise app.ipa                                  # Terminal summary + JSON to stdout
pavise app.ipa --format html -o report.html     # Standalone HTML report
pavise app.ipa --format sarif -o report.sarif   # GitHub Code Scanning / IDE
pavise app.ipa --format pdf -o report.pdf       # PDF summary (needs Chrome/Chromium)
pavise app.ipa --baseline prev.json             # Diff new & fixed findings
pavise app.ipa --min-severity high --quiet      # Score line only
pavise app.ipa --explain QS-BIN-001             # Detailed remediation for one finding
```

Exit codes: `0` clean · `1` high-severity findings · `2` scan or CLI error.

## GitHub Actions

```yaml
- uses: ahmetmutlugun/pavise/.github/actions/pavise@v0.3.1
  with:
    ipa-path: build/App.ipa
    format: sarif          # sarif | json | html | pdf
    fail-on: high          # high | warning | info | none
```

Writes a grade table to the job summary and exposes `score`, `grade`, `findings-count`, and `report-path` (upload SARIF via `github/codeql-action/upload-sarif`).

## Docs & Agent Reference

> **Looking for every flag, custom YAML rules, offline GeoIP, or server config?**
> Read **[`docs/usage.md`](docs/usage.md)** — compact technical reference designed for developers and coding agents.

Additional guides: [trust-store checks](docs/trust-store-checks.md) · [App Store privacy](docs/app-store-privacy.md) · [MobSF benchmark](docs/mobsf-comparison.md) · [web server](docs/server.md)

## Contributing

Bug reports, false positives and new secret patterns are welcome as [issues](https://github.com/ahmetmutlugun/pavise/issues). If Pavise saved you a MobSF run or an App Store rejection, a ⭐ helps other iOS developers find it.

## License

[MPL-2.0](LICENSE)
