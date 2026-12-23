# Server-fit audit & improvements (2026-12-23)

Two parallel audits (`audit-handlers.md`, `audit-infra.md`) reviewed the whole
Go backend for EdgeOne-era patterns that don't fit a single Linux server.

## Implemented & deployed

| # | Issue | Fix |
|---|---|---|
| 1 | `csh-stats.service` unit was rewritten but never `daemon-reload` + restarted — the old Node `server.mjs` was still serving port 8788 | Reloaded/restarted; now `/opt/csh-backend-go/bin/csh-stats` (9 MB RSS vs Node 32 MB) |
| 2 | `ProtectSystem=strict` + `ReadWritePaths=/var/lib/csh-backend/csh-api` made `/var/lib/csh-backend/env-queue` read-only, so `/api/admin/env` edits could not write patches (while `csh-env-apply.path` exists on the server) | Added `/var/lib/csh-backend/env-queue` to `ReadWritePaths`; verified writable via `systemd-run` |
| 3 | Structured `csh.log.v1` JSON access logs and panic recovery from the Node adapter were missing | Added `accessLogger` middleware in `cmd/csh-api/main.go`: `rid/m/p/ip/ua/ref/st/ms/bytes`, redacted `/dl/<ticket>`, plus `recover()` with stack trace logging |
| 4 | No `ReadTimeout`/`WriteTimeout`; no `sdb.Close()` on shutdown; no WAL checkpoint | Added `ReadTimeout=120s` (`WriteTimeout=0` for `/api/dl` streaming), graceful `Shutdown` with 10s drain, 10-min periodic `PRAGMA wal_checkpoint(TRUNCATE)`, `Close()` on exit |
| 5 | HTTP transport used defaults (`MaxIdleConnsPerHost=2`) | Tuned `http.Transport`: 64 idle conns, 16 per host, 30s keepalive, 5s dial/TLS timeout, HTTP/2 |
| 6 | `riskSettingsOf` only updated cache timestamp when `cfg:settings` existed → KV re-read on every call when no overrides; returned shared mutable map | Always sets timestamp; returns a copy; `dlSettingsInvalidate()` added on admin settings save |
| 7 | `statusHits` map could grow unbounded under >2000 distinct IPs in one window | Added hard cap fallback (clears down to 2000) |
| 8 | Redundant `kv_prefix` index on `WITHOUT ROWID` primary key | Removed |
| 9 | `csh-stats` shutdown used `srv.Close()`, raced on `saveTimer`/`dirty` | Graceful `Shutdown`, `saveTimer` guarded by `saveMu`, `ReadTimeout`/`WriteTimeout=60s` |
| 10 | Daily backup tarred raw `state.db-wal` (inconsistent snapshot) and omitted `/opt/csh-backend-go` | Backup script uses `sqlite3 .backup` for a consistent snapshot and includes Go binaries; tested successfully |

## Measured result (after upgrade)

- `/api/ping` p50: **0.713 ms** (was 3.628 ms before this upgrade)
- `/healthz` p50: **0.399 ms**
- 1200-request mixed load: 0 unexpected responses; 40 concurrent burst: 40/40 200
- RSS: `csh-api` ~24.8 MB, `csh-stats` ~9.1 MB (Node stats was 32.4 MB)
- 0 panics / 0 fatal errors in logs

## Known remaining EdgeOne-era items (not changed; low impact or parity-required)

- `gate:cfg` / `gate:files` still emulate EdgeOne Durable Object read-modify-write
  in a single KV key (`dl_shared.go`). On a single-instance server with `SQLiteKV`
  writes serialized, the lost-update risk is much lower, but a future refactor
  could normalize these into proper SQL tables.
- `statusIPOf` trusts the first `X-Forwarded-For` segment (matches original spec
  §10.2). nginx overwrites `X-Real-IP` on the public path, and `/api/status`
  is read-only, so impact is limited to rate-limit bypass on direct upstream access.
- Fire-and-forget goroutines (healthPrune, telemetry writes) are EdgeOne
  `waitUntil` equivalents; they are short-lived and bounded by SQLite writes.
- `CSH_ENV_FILE` is startup-only; env changes apply via the root
  `csh-env-apply.path` queue + service restart (same as original).
- `/api/admin/server` and `/api/admin/fleet` return EdgeOne-era placeholder
  zeros/empty arrays; kept for API parity.
