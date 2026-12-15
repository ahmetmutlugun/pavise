# Kept reports (opt-in)

By default a scan's report lives in memory for 1 hour and the IPA is deleted
when the scan ends. Ticking **Keep this report** on the scan page (or adding
`?keep=1` to `POST /api/scan` / `POST /api/upload/:id/scan`) saves the report
to disk so its owner can reopen it later. Code: `src/server/kept.rs`.

## Turning it on

| Variable | Default | Purpose |
|---|---|---|
| `PAVISE_KEEP_DIR` | unset (off) | Directory for kept reports. Mount a volume here, or they vanish on redeploy |
| `PAVISE_KEEP_DAYS` | 365 | Days a kept report lives (max 3650) |
| `PAVISE_KEEP_MAX` | 10000 | Most kept reports on disk; past it keeping is refused and the scan still succeeds |

With `PAVISE_KEEP_DIR` unset the checkbox is hidden (`__PAVISE_KEEP_DAYS__`
in `scan.html` is served as `0`) and `?keep=1` is ignored.

On Railway: add a volume to the `pavise` service mounted at e.g. `/data`, then
set `PAVISE_KEEP_DIR=/data/kept` (a directory of its own: the sweep only touches
`<uuid>.json` and `.kept-*.tmp` files, but keep it separate anyway). Reports
measured 10–70 KB on the test apps, so the default cap needs about 1 GB; size
the volume, or `PAVISE_KEEP_MAX`, with headroom for large apps.

The cap is what bounds disk use: a re-upload of a recently scanned file is a
cache hit that needs no scan slot, so only the rate limit and the cap throttle
`?keep=1`. Once full, new keeps are refused until reports expire or are deleted.

## Turning it off

Empty the directory first. With `PAVISE_KEEP_DIR` unset, nothing serves,
sweeps or deletes those files, and the scan page's **Delete now** can't reach them.

## What is stored

One file per scan, `<scan-uuid>.json`:

- `report`: the full scan report, as the JSON download (secret matches are
  already masked). It includes the app's name, bundle ID, version and the
  IPA's SHA-256.
- `created_unix`, `expires_unix`.
- `token_sha256`: SHA-256 of the deletion code. The code itself is sent to
  the uploader once and never stored.

The IPA itself is never kept.

## API

- Scan response, when kept: `X-Pavise-Scan-Id`, `X-Pavise-Kept-Until` (Unix
  seconds) and `X-Pavise-Delete-Token` (64 hex chars), plus `Cache-Control: no-store`.
- `GET /api/scan/:id`, `/json`, `/pdf`: served from memory, else from disk.
  A disk hit is put back in the memory store for the next hour, unless the
  report expires sooner.
- `DELETE /api/scan/:id` with `X-Pavise-Delete-Token`: 204 deleted, 403
  wrong code, 404 unknown or expired, 400 no code. Rate-limited.

The scan page stores the code with the entry in the browser's scan history and
shows it with the result, with a **Delete now** button.

## Expiry and safety

- Reads check `expires_unix` and delete an expired file on the spot. The
  10-minute `evict_expired` sweep deletes the rest, plus `.kept-*.tmp` files
  older than an hour (left by a crash mid-save; saves are atomic renames).
- `save` sets a file's mtime to its expiry, so the sweep skips live reports
  unread. A due file is parsed: expired or corrupt is deleted, a read error
  (e.g. out of file descriptors) leaves it in place.
- Delete holds the memory-store lock across the file delete and also drops
  the report from the 1 h hash cache, so no copy of it stays in memory.
- Ids are parsed as UUIDs and re-formatted before they touch a path, so a
  request id can't escape the directory.
- Code comparison is constant-time. Anyone holding a scan id can read a kept
  report (ids are random v4 UUIDs, as before), so the id is the bearer secret
  and the page says so.

## Logs

Log lines carry the scan id only: no file hash (not even a prefix) and no
client IP, because Railway keeps logs for 30 days.
