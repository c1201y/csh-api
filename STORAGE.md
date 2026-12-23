# Storage backend: SQLite (server deployment)

## Why the change

The original backend was written for EdgeOne Pages and used an EdgeOne Blob KV
emulated on the server as **one file per key** (`/var/lib/csh-backend/csh-api/state`,
6,058 files / 26 MB). On a real Linux server this is costly: every `Get` is an
`open/read/close`, every `Put` is a temp-file + fsync + rename, and `List(prefix)`
walks the entire directory tree.

The Go rewrite keeps the same `Get/Put/Delete/List` KV interface, so the storage
layer was swapped for **SQLite** (`modernc.org/sqlite`, pure Go, CGO-free):

- one indexed table (`kv(k TEXT PRIMARY KEY, v TEXT)`), `WITHOUT ROWID`
- WAL journal mode, `synchronous=NORMAL`, `busy_timeout=5000`
- serialized writes in-process (single `writeMu`), concurrent reads (8 conns)
- `List(prefix)` uses an indexed `LIKE 'prefix%'` query instead of walking files

The old file KV is still available (`CSH_KV_BACKEND=file`) for rollback.

## Configuration

`/etc/systemd/system/csh-api.service` now sets:

```
Environment=CSH_KV_BACKEND=sqlite
Environment=CSH_SQLITE_PATH=/var/lib/csh-backend/csh-api/state.db
```

Optional one-time migration on startup:

```
Environment=CSH_KV_MIGRATE_FROM=/var/lib/csh-backend/csh-api/state
```

Or migrate offline:

```bash
CSH_KV_BACKEND=sqlite CSH_SQLITE_PATH=... CSH_KV_MIGRATE_FROM=... \
  /opt/csh-backend-go/bin/csh-api -migrate
```

## Benchmarks

Two sets of measurements. `kvbench` measures raw KV operations with 6,000 seeded
keys; HTTP benchmarks use 300 keep-alive requests per endpoint.

### Raw KV — real server (2 vCPU, 1.9 GB RAM, Debian 12)

| operation          | file KV     | SQLite      | speedup |
|--------------------|-------------|-------------|---------|
| seed 6,000 keys    | 719 ms      | 373 ms      | 1.9x    |
| Get (20,000 ops)   | 11.7 µs     | 12.7 µs     | ~1.0x*  |
| Put (20,000 ops)   | 116.5 µs    | 60.9 µs     | 1.9x    |
| List(prefix)       | 38.6 ms     | 4.5 ms      | 8.6x    |
| migrate 6,058 keys | —           | 140 ms      | —       |

\* `Get` is similar on the fast local filesystem because the OS page cache
serves small files well; SQLite's advantage is much larger on writes, range
queries, and cold/complex workloads. On Windows (NTFS, slower filesystem) the
same benchmark showed Get 2.0x, Put 3.2x, List 18.9x.

### HTTP endpoints — Node (old) vs Go+SQLite (new), same server

Keep-alive, 300 requests each, server-side latency (curl/python overhead excluded):

| endpoint            | Node avg  | Go+SQLite avg | improvement |
|---------------------|-----------|---------------|-------------|
| `/api/ping`         | 0.994 ms  | 0.448 ms      | 2.2x faster |
| `/api/nope`         | 1.050 ms  | 0.430 ms      | 2.4x faster |
| `/api/admin/session`| 0.702 ms  | 0.189 ms      | 3.7x faster |

Memory: Go API RSS ≈ 21 MB. The original Node process was ~100 MB.
`/api/status` p50 ≈ 9 ms (occasional slower responses are external OSS/GitHub
probes, not storage).

## Deployment record (2026-12-22)

1. Backed up original systemd units to `/root/go-deploy-backup/`.
2. Uploaded static Linux binaries to `/opt/csh-backend-go/bin/`.
3. Stopped the Node `csh-api`, migrated 6,058 keys to SQLite in 140 ms.
4. Installed new `csh-api.service` / `csh-stats.service` units.
5. Started both services; `systemctl is-active` → active/active.
6. Verified `/healthz`, `/api/ping`, `/api/status`, `/api/admin/session`,
   `/api/nope` all return expected status codes.
7. `sqlite3 PRAGMA integrity_check` → `ok`; 6,059 rows in `kv`.
8. Original file state directory kept untouched at
   `/var/lib/csh-backend/csh-api/state` for rollback.

## Rollback

```bash
systemctl stop csh-api csh-stats
cp /root/go-deploy-backup/csh-api.service /etc/systemd/system/
cp /root/go-deploy-backup/csh-stats.service /etc/systemd/system/
systemctl daemon-reload
systemctl start csh-api csh-stats        # original Node services
```

The file KV still contains all pre-migration state, so no data is lost.
