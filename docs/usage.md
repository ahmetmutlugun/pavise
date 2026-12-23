# Pavise CLI & Integration Reference

Complete reference for running `pavise`, integrating it into CI, and customizing rules.
Scans iOS `.ipa` files only (max 2 GiB; `.apk` and other extensions exit with code `2`).

## Installation

- **Homebrew (macOS & Linux, arm64/x86_64):** `brew install ahmetmutlugun/tap/pavise`
- **Install script (verifies checksum; set `PAVISE_INSTALL_DIR` to override `/usr/local/bin`):**
  `curl -fsSL https://raw.githubusercontent.com/ahmetmutlugun/pavise/main/install.sh | sh`
- **Prebuilt binaries:** [GitHub Releases](https://github.com/ahmetmutlugun/pavise/releases)
- **From source (Rust 1.88+):** `cargo install --locked pavise-cli` (crate `pavise-cli`, binary `pavise`)
- **Docker (`linux/amd64`, `linux/arm64`):**
  - CLI: `docker run --rm -v "$PWD:/work" ghcr.io/ahmetmutlugun/pavise pavise /work/app.ipa`
  - Web UI server (default container entrypoint): `docker run --rm -p 3000:3000 ghcr.io/ahmetmutlugun/pavise`

## CLI Options

`pavise [OPTIONS] <FILE.ipa>`

| Flag | Default | Description |
|------|---------|-------------|
| `-f, --format <FMT>` | `json` | `json`, `sarif` (2.1.0), `html`, or `pdf` (requires `-o` and Chrome/Chromium) |
| `-o, --output <FILE>` | stdout | Write report to file (human summary still prints to stderr unless `-q`) |
| `--min-severity <LVL>` | `info` | Lowest severity reported: `high`, `warning`, `info`, or `secure` (adds passing checks) |
| `--baseline <FILE>` | — | Diff against a previous JSON report (`[NEW]`/`[FIXED]` tags + `baseline_diff` field) |
| `--explain <ID>` | — | Run scan and print description, evidence, CWE/OWASP/MASVS, and remediation for one ID |
| `-r, --rules <DIR>` | embedded | Replace all four embedded rule files with a custom directory |
| `--network` | off | Enable DNS resolution, IP geolocation, OSV.dev CVE lookups, and Firebase probes |
| `--geoip-db <FILE>` | auto | Offline IP2Location LITE BIN (DB1–DB11); overrides `$PAVISE_GEOIP_DB`, `~/.pavise/...`, `<exe_dir>/data/geoip/...`, else falls back to ip-api.com |
| `-q, --quiet` | off | Print score line only (`<score>/100 <grade> — <N> high, <M> warning findings`) |
| `-v, --verbose` | off | Include per-step audit timing log on stderr (`pavise=debug`) |
| `--no-color` | off | Disable ANSI colors |

### Exit Codes

- `0` — Scan completed with no `high`-severity findings or secrets.
- `1` — Scan completed with one or more `high`-severity findings or secrets.
- `2` — CLI/input/scan error (bad extension, missing/empty/>2 GiB file, invalid `--rules`, PDF without `-o`).

## Capability Lockfile (`pavise lock`)

Records what each SDK in the app can do (contacts, location…) in `pavise.lock`, and fails when a new
build can do more. Commit the file. How it works and its limits: [sdk-capabilities.md](sdk-capabilities.md).

```bash
pavise lock App.ipa --link-map App-LinkMap-normal-arm64.txt            # write pavise.lock
pavise lock App.ipa --link-map … --check                               # compare, write nothing
pavise lock App.ipa --link-map … --accept AdKit                        # approve one SDK's changes
```

- Set `LD_GENERATE_MAP_FILE=YES` in Xcode; the map is in DerivedData, under `Build/Intermediates.noindex/`.
  Without it, SDKs linked into the app are listed under the app. Repeat `--link-map` for extensions.
- The IPA and maps must come from the same build. App Store-encrypted IPAs are rejected.
- `--check --markdown FILE` also writes the result as Markdown.
- Exit codes: `0` nothing new, `1` new capabilities, `2` error (including a missing lockfile).

## GitHub Action

Runs on Linux and macOS (`x86_64` and `arm64`). Writes a grade/severity table to `$GITHUB_STEP_SUMMARY`.

```yaml
- id: pavise
  uses: ahmetmutlugun/pavise/.github/actions/pavise@v0.3.0
  with:
    ipa-path: build/App.ipa
    format: sarif          # sarif | json | html | pdf
    min-severity: info     # high | warning | info | secure
    fail-on: high          # high | warning | info | none
    version: latest        # release tag (e.g. v0.3.0) or latest
```

**Lockfile:** `lockfile` and `link-map` run `pavise lock --check`; see [setup](sdk-capabilities.md#github-action).
**Outputs:** `score` (0–100), `grade` (A–F), `findings-count`, `report-path`, `new-capabilities`.
Upload `steps.pavise.outputs.report-path` with `github/codeql-action/upload-sarif` for GitHub Code Scanning.

## Custom Rules

Default rules live in `rules/` (`secrets.yaml`, `ios_apis.yaml`, `trackers.yaml`, `permissions.yaml`)
and are compiled into the binary. `--rules DIR` replaces the entire set, so copy all four files
before editing; a missing or unparseable file fails with exit `2`.

```yaml
# rules/secrets.yaml entry
- id: QS-SEC-002
  title: "AWS Access Key ID"
  pattern: "AKIA[0-9A-Z]{16}"
  severity: high          # high | warning | info
  category: secrets
```

## Deep-Dive Docs

- [Trust stores, pins & weak EC keys](trust-store-checks.md) (`QS-CERT-003…007`)
- [App Store privacy manifests](app-store-privacy.md) (`QS-PRIV-001…003`, ITMS-91053 / ITMS-91061)
- [Finding attribution](finding-attribution.md) (app code vs. third-party SDKs)
- [EOL library detection](eol-data.md) (`endoflife.date` snapshots)
- [MobSF benchmark](mobsf-comparison.md) (32-app corpus methodology & numbers)
- [PDF report](pdf-report.md) · [Web server (`pavise-server`)](server.md) · [Railway deploy](deploy-railway.md)
