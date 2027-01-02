> **当前形态（2027-01）**：生产运行在自建 ECS 上，Node canon 为主链（127.0.0.1:8786）、Go 为备链（127.0.0.1:8787，`CSH_KV_BACKEND=sqlite`）；接口与运维口径见 `docs/后端使用文档.md`。下方为 Go 重写初期说明，保留作背景。

# ClassSoftwareHub Backend — Go Rewrite

This is a modular Go rewrite of the original Node.js backend located at
`/opt/csh-backend` on `154.9.253.147`. The public HTTP interface is kept
identical: same paths, methods, request parameters, response JSON shapes,
status codes, KV state keys and algorithms (OSS V4 signing, HMAC tickets,
license codes, risk model scoring).

## Backup

The original backend was backed up before any changes:

- `backup/csh-backend-full.tar.gz` — `/opt/csh-backend` source (including all `.bak-*` files)
- `backup/csh-backend-state.tar.gz` — `/var/lib/csh-backend` KV state (~26k files)
- `backup/csh-backend-etc.tar.gz` — `/etc/csh-backend` env files (contains secrets; keep private)
- `backup/csh-backend-nginx.tar.gz` — nginx vhost snapshot

The same tarballs remain on the server under `/tmp/csh-backup/`.

## Architecture

```
classsoftwarehub-go/
├── cmd/
│   ├── csh-api/main.go        # API adapter: 127.0.0.1:8787, /healthz, body limit
│   └── csh-stats/main.go      # visit statistics service: 127.0.0.1:8788
├── internal/
│   ├── config/config.go       # systemd-style env file loader
│   ├── store/kv.go            # file-backed KV (get/put/delete/list, tmp+rename)
│   ├── crypto/crypto.go       # SHA-256 / HMAC helpers
│   ├── httpkit/httpkit.go     # request context, client IP, proxy headers
│   └── api/
│       ├── router.go          # route table (matches routeRequest + admin routes)
│       ├── response.go        # CORS + JSON helpers (matches json()/admJson())
│       ├── context.go         # RequestContext / App
│       ├── oss_signing.go     # OSS V4 presign (PUT/POST/GET/copy)
│       ├── handlers_submit.go # /api/submit, /api/echocave, /api/feedback
│       ├── handlers_download.go # /api/dl-ticket, /api/dl, relay, OSS listing
│       ├── handlers_admin_dl.go # purge/files/dl-stats/oss-check/dl-mode/...
│       ├── handlers_icon_preview.go # /api/icon, /api/preview
│       ├── announce.go        # /api/announce/*
│       ├── status_full.go     # /api/status
│       ├── handlers_license.go # /api/license/activate
│       ├── risk.go            # device/IP/license/risk middleware
│       └── handlers_admin.go  # all /api/admin/* endpoints
├── deploy/                    # systemd unit files
└── build.ps1                  # cross-platform-friendly build wrapper
```

## Behavioral parity

A detailed behavioral specification was extracted from the original source
before the rewrite:

- `spec-core.md` — constants, OSS signing, settings, submit gates, CORS, status, announce
- `spec-download.md` — submit/echo/feedback, download tickets, relay protocol, purge/GC, icon/preview
- `spec-risk.md` — license codes, risk model, ML scoring, IP bans, all admin endpoints

The Go implementation follows these specs function by function. Every endpoint
uses the same KV keys (e.g. `gate:files`, `cfg:settings`, `dl:...`, `lic:...`)
so the existing state directory can be reused without migration.

## Build

```powershell
.\build.ps1                       # builds bin/csh-api.exe and bin/csh-stats.exe
```

The build script uses a local portable Go toolchain and workspace-local cache
directories so it works in restricted environments.

On the Linux server:

```bash
go build -o bin/csh-api ./cmd/csh-api
go build -o bin/csh-stats ./cmd/csh-stats
```

## Deploy (on the server)

1. Stop the Node services: `systemctl stop csh-api csh-stats`
2. Copy the binaries to `/opt/csh-backend-go/bin/` and make them executable.
3. Install the unit files from `deploy/` into `/etc/systemd/system/`.
4. `systemctl daemon-reload && systemctl enable --now csh-api csh-stats`
5. Verify: `curl -sk https://api.classsoftwarehub.cn/healthz` and `/api/status`.

The env files and state directories stay exactly where they are, so no data
migration is needed. nginx configuration does not change.

## Rollback

The original Node backend and its state are intact at `/opt/csh-backend` and
in the backup tarballs. To roll back: stop the Go services, start the original
`csh-api.service` / `csh-stats.service` units (saved copies can be restored
from the backup), and reload nginx if it was changed.

## Storage

The default backend is now **SQLite** (`modernc.org/sqlite`, pure Go) instead of
the EdgeOne-era file-per-key KV. A single indexed table with WAL replaces
6,000+ tiny files on ext4; Get/Put/List are all much faster and state is
transactional. The file KV remains available via `CSH_KV_BACKEND=file`.
See [STORAGE.md](STORAGE.md) for configuration, benchmarks and the deployment
record.

## Frontend (Vue 3)

The status page and the admin console are now Vue 3 single-file pages:

- `internal/api/assets/status.html` — status page rewritten in Vue. **CSS is
  byte-identical** to the original (verified: 8,332 chars, whitespace-normalized
  match); only the imperative DOM-building JS was replaced by Vue templates.
- `internal/api/assets/admin.html` — admin console rewritten in Vue with an
  optimized UX: reactive forms with dirty-state tracking, per-tab settings
  filtering, searchable device/env lists, loading spinners, toast feedback,
  and responsive layout. The original mojibake (broken Chinese text) is fixed.
- `internal/api/assets/vendor/vue.global.prod.js` — Vue 3.5.13 production build,
  vendored locally. No CDN dependency; everything is embedded in the Go binary.

Both pages keep the exact same API endpoints and served paths (`/`, `/status`,
`/admin`, `/favicon.ico`, plus `/assets/vendor/vue.global.prod.js`).

## Verification

The Go rewrite was run locally against a copy of the real state directory and
env file, and compared endpoint-by-endpoint against the live Node backend on
the server. Result: **35/36 API cases matched exactly** (status codes and JSON
bodies).

The Vue pages were rendered in headless Edge and checked via DOM dumps:
status page renders 3 component groups / 13 rows / 1170 day-bars with no
unresolved template placeholders; admin console renders all tabs and settings
sub-pages correctly under a valid session. The single non-exact case was `/api/status`, whose only differences
were live/dynamic values (request timestamps, probe durations, and OSS object
counts that changed on the server after the state backup was taken) — every
structural field, feature list, history record, and config flag matched.

Both services build cleanly with `go build` and pass `go vet ./...`:

- `bin/csh-api.exe` — 64 handlers covering every route in the original router,
  plus the risk/license/device middleware chain, OSS V4 signing, download
  tickets, relay protocol, license codes, and the admin console API.
- `bin/csh-stats.exe` — PV/UV/online counting, GitHub proxy, and dashboard.

Verification scripts used (kept in the workspace root for reference):

- `parity_test2.py` — 10 core endpoints against remote Node + local Go
- `parity_test3.py` — 36 endpoints including all POST/admin/sign routes
- `diff_status.py` — full structural diff of `/api/status`
- `parity_stats.py` — stats service endpoints
