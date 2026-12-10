# Pavise vs MobSF Benchmark

## Corpus timing (2026-10-26) — current numbers

32 open-source IPAs from `benchmarks/corpus` (Mattermost excluded: MobSF rejects its archive).
Apple M5 (10 cores). pavise 0.1.3 (offline, `PAVISE_ARGS=--verbose`). MobSF 4.6.1 in Docker
with `MOBSF_DOMAIN_MALWARE_SCAN=0`. Its online domain check otherwise waits on network
lookups, for 20+ minutes on OnionBrowser. One cold run per app; MobSF's time covers
upload, scan and JSON report over REST. Raw data: `benchmarks/runs/_timings.tsv` (local).

| | pavise | MobSF |
|---|---|---|
| Median per app | **0.47 s** | 12.1 s |
| Total (32 apps, 2.6 GB) | **36 s** | 836 s |
| Largest (Provenance, 1 GB) | **14.2 s** | 196 s |
| Under 1 second | 23 of 32 | 0 |

Speedup per app: median **26×**, range 7–81×. Cite "median 26× faster on 32 open-source
apps".

## Methodology

- Corpus: `benchmarks/fetch_corpus.sh` (manifest + SHA-256 in `benchmarks/corpus/`).
- Run: `benchmarks/run_bench.sh`. Pavise is `target/release/pavise <ipa> -o out.json -q`.
- MobSF: `POST /api/v1/upload` → `POST /api/v1/scan` over REST, wall-clock around both.
