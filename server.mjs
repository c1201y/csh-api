// csh-api 的 Ubuntu/Node 运行适配层。
//
// 上游 functions/ 是按 EdgeOne Pages 的 onRequest(context) 写的，运行时只用到
// Web Request / Response、fetch、crypto.subtle 与一个 CSH_STATE KV。本文件把这些
// 能力接到 Node http 上：
//   浏览器/桌面端 -> Nginx(127.0.0.1:8787) -> 本进程 -> functions/api/[[default]].js
//
// 不修改上游业务代码；状态存储用文件版 KV（CSH_STATE），见 kv-file.mjs。
import http from 'node:http'
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { Readable } from 'node:stream'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { loadEnvFile } from './env.mjs'
import { createFileKv } from './kv-file.mjs'

const ROOT = path.dirname(fileURLToPath(import.meta.url))
const DEFAULT_ENV_FILE = '/etc/csh-backend/csh-api.env'

loadEnvFile(process.env.CSH_ENV_FILE || DEFAULT_ENV_FILE)

// 上游 functions/ 在 ECS 上也带请求日志；这里默认关掉它，由本适配层统一记录，
// 否则同一个请求会写出两行。显式设置 CSH_EDGE_REQLOG=1 可保留两套。
if (process.env.CSH_EDGE_REQLOG === undefined) process.env.CSH_EDGE_REQLOG = '0'

const PORT = Number(process.env.PORT || 8787)
const HOST = process.env.HOST || '127.0.0.1'
const STATE_DIR = process.env.CSH_STATE_DIR || '/var/lib/csh-backend/csh-api/state'
const MAX_BODY_BYTES = Number(process.env.CSH_MAX_BODY_BYTES || 16 * 1024 * 1024)

// ── 访问日志（csh.log.v1）─────────────────────────────────────────────
// 默认写 stdout（systemd → journald）；设置 CSH_ACCESS_LOG_FILE 时再落一份 JSONL 文件，
// 便于 gh-dash 采集与 scripts/log-export.mjs 直接导出训练集。
// 不记录 Cookie / Authorization / 查询串，/dl/<ticket> 只保留前缀。
const ACCESS_LOG_FILE = process.env.CSH_ACCESS_LOG_FILE || ''
const ACCESS_LOG_MAX_BYTES = Number(process.env.CSH_ACCESS_LOG_MAX_BYTES || 32 * 1024 * 1024)
const ACCESS_LOG_KEEP = Number(process.env.CSH_ACCESS_LOG_KEEP || 4)
let accessStream = null
let accessSize = 0

function openAccessStream(file) {
  fs.mkdirSync(path.dirname(file), { recursive: true })
  const stream = fs.createWriteStream(file, { flags: 'a', mode: 0o640 })
  stream.on('error', () => {})
  try { fs.chmodSync(file, 0o640); accessSize = fs.statSync(file).size } catch { accessSize = 0 }
  return stream
}
if (ACCESS_LOG_FILE) {
  try { accessStream = openAccessStream(ACCESS_LOG_FILE) } catch (e) {
    console.error(`[csh-api] access log file unavailable (${e.message}), stdout only`)
  }
}
function rotateAccess() {
  if (!ACCESS_LOG_FILE) return
  try {
    accessStream.end()
    try { fs.rmSync(`${ACCESS_LOG_FILE}.${ACCESS_LOG_KEEP}`, { force: true }) } catch {}
    for (let i = ACCESS_LOG_KEEP - 1; i >= 1; i--) {
      try { fs.renameSync(`${ACCESS_LOG_FILE}.${i}`, `${ACCESS_LOG_FILE}.${i + 1}`) } catch {}
    }
    try { fs.renameSync(ACCESS_LOG_FILE, `${ACCESS_LOG_FILE}.1`) } catch {}
    accessStream = openAccessStream(ACCESS_LOG_FILE)
  } catch {}
}
function accessLog(lvl, evt, fields = {}) {
  try {
    const line = JSON.stringify({ v: 1, ts: new Date().toISOString(), svc: 'csh-api', rt: 'node', lvl, evt, ...fields })
    if (lvl === 'error') console.error(line)
    else if (lvl === 'warn') console.warn(line)
    else console.log(line)
    if (accessStream) {
      accessStream.write(line + '\n')
      accessSize += Buffer.byteLength(line) + 1
      if (ACCESS_LOG_MAX_BYTES > 0 && accessSize >= ACCESS_LOG_MAX_BYTES) rotateAccess()
    }
  } catch {}
}
function logPath(p) {
  return String(p || '').replace(/^\/dl\/[^/]+/, '/dl/[redacted]')
}

// 上游 gateKv() 会优先使用全局 CSH_STATE；必须在本进程加载业务模块之前设置。
globalThis.CSH_STATE = createFileKv(STATE_DIR)

const handlers = {
  api: await import(pathToFileURL(path.join(ROOT, 'functions/api/[[default]].js')).href),
  admin: await import(pathToFileURL(path.join(ROOT, 'functions/admin.js')).href),
  status: await import(pathToFileURL(path.join(ROOT, 'functions/status.js')).href)
}

function isLoopback(address) {
  const value = String(address || '')
  return value === '127.0.0.1' || value === '::1' || value === '::ffff:127.0.0.1'
}

function firstHeader(req, name) {
  const value = req.headers[name]
  return Array.isArray(value) ? value[0] : value
}

function clientIp(req) {
  const peer = String(req.socket.remoteAddress || '')
  // 只有来自本机 Nginx 的连接才信任 X-Real-IP；直接暴露端口时忽略伪造头。
  if (isLoopback(peer)) {
    const real = firstHeader(req, 'x-real-ip')
    if (real) return real
  }
  return peer.replace(/^::ffff:/, '')
}

async function toWebRequest(req) {
  const ip = clientIp(req)
  const proto = isLoopback(req.socket.remoteAddress) && firstHeader(req, 'x-forwarded-proto') === 'https' ? 'https' : 'http'
  const host = firstHeader(req, 'host') || `${HOST}:${PORT}`
  const url = new URL(req.url || '/', `${proto}://${host}`)

  const headers = new Headers()
  for (const [key, value] of Object.entries(req.headers)) {
    if (value === undefined || key === 'set-cookie') continue
    if (Array.isArray(value)) for (const item of value) headers.append(key, item)
    else headers.set(key, value)
  }
  // 覆盖可伪造的来源头：上游按 eo-connecting-ip -> cf-connecting-ip -> true-client-ip -> x-real-ip 取 IP。
  headers.set('eo-connecting-ip', ip)
  headers.set('cf-connecting-ip', ip)
  headers.set('true-client-ip', ip)
  headers.set('x-real-ip', ip)

  const init = { method: req.method || 'GET', headers, redirect: 'manual' }
  if (init.method !== 'GET' && init.method !== 'HEAD') {
    const length = Number(firstHeader(req, 'content-length') || 0)
    if (Number.isFinite(length) && length > MAX_BODY_BYTES) {
      const err = new Error('request body too large')
      err.statusCode = 413
      throw err
    }
    const chunks = []
    let bytes = 0
    for await (const chunk of req) {
      bytes += chunk.length
      if (bytes > MAX_BODY_BYTES) {
        req.resume()
        const err = new Error('request body too large')
        err.statusCode = 413
        throw err
      }
      chunks.push(chunk)
    }
    init.body = Buffer.concat(chunks, bytes)
  }
  return new Request(url, init)
}

function selectHandler(pathname) {
  if (pathname === '/healthz') return null
  if (pathname === '/admin' || pathname.startsWith('/admin/')) return handlers.admin
  if (pathname === '/' || pathname === '/status' || pathname.startsWith('/status/')) return handlers.status
  if (pathname === '/api' || pathname.startsWith('/api/')) return handlers.api
  return false
}

function writeWebResponse(nodeRes, response) {
  nodeRes.statusCode = response.status
  nodeRes.statusMessage = response.statusText || ''
  for (const [key, value] of response.headers) {
    if (key.toLowerCase() === 'set-cookie') continue
    nodeRes.setHeader(key, value)
  }
  // Node 18.14+ / 20 支持 getSetCookie()；避免多条 Set-Cookie 被逗号拼坏。
  const cookies = typeof response.headers.getSetCookie === 'function' ? response.headers.getSetCookie() : []
  if (cookies.length) nodeRes.setHeader('set-cookie', cookies)

  if (!response.body) {
    nodeRes.end()
    return
  }
  Readable.fromWeb(response.body)
    .on('error', (err) => {
      console.error('[csh-api] response stream error:', err && err.message)
      nodeRes.destroy(err)
    })
    .pipe(nodeRes)
}

const pending = new Set()
function waitUntil(task) {
  const p = Promise.resolve(task)
    .catch((err) => console.error('[csh-api] waitUntil task failed:', err && err.message))
    .finally(() => pending.delete(p))
  pending.add(p)
}

const server = http.createServer(async (req, res) => {
  const started = Date.now()
  const rid = firstHeader(req, 'x-request-id') || crypto.randomUUID()
  const logBase = {
    rid,
    m: req.method,
    p: logPath(String(req.url || '/').split('?')[0]),
    ip: clientIp(req),
    ua: String(firstHeader(req, 'user-agent') || '').slice(0, 300),
    ref: String(firstHeader(req, 'referer') || '').slice(0, 300),
  }
  try {
    if (!req.headers['x-request-id']) req.headers['x-request-id'] = rid
    const request = await toWebRequest(req)
    const pathname = new URL(request.url).pathname
    if (pathname === '/healthz') {
      const body = JSON.stringify({ ok: true, service: 'csh-api', time: new Date().toISOString() })
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' })
      res.end(body)
      return
    }
    const handler = selectHandler(pathname)
    if (!handler) {
      res.writeHead(404, { 'content-type': 'application/json; charset=utf-8' })
      res.end(JSON.stringify({ ok: false, error: 'not found' }))
      return
    }
    const response = await handler.onRequest({ request, env: process.env, waitUntil })
    if (!(response instanceof Response)) {
      res.writeHead(500, { 'content-type': 'application/json; charset=utf-8' })
      res.end(JSON.stringify({ ok: false, error: 'handler did not return a Response' }))
      return
    }
    writeWebResponse(res, response)
    if (process.env.CSH_ACCESS_LOG !== '0') {
      const lvl = response.status >= 500 ? 'error' : response.status >= 400 ? 'warn' : 'info'
      accessLog(lvl, 'req', {
        ...logBase,
        st: response.status,
        ms: Date.now() - started,
        bytes: Number(response.headers.get('content-length')) || 0,
      })
    }
  } catch (err) {
    const status = Number(err && err.statusCode) || 500
    if (process.env.CSH_ACCESS_LOG !== '0') {
      accessLog('error', 'req-error', {
        ...logBase,
        st: status,
        ms: Date.now() - started,
        err: String((err && err.message) || err).slice(0, 500),
      })
    }
    console.error('[csh-api]', err && err.stack ? err.stack : err)
    if (!res.headersSent) {
      res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' })
      res.end(JSON.stringify({ ok: false, error: status === 413 ? 'request body too large' : 'internal error' }))
    } else {
      res.destroy(err)
    }
  }
})

server.requestTimeout = Number(process.env.CSH_REQUEST_TIMEOUT_MS || 120000)
server.headersTimeout = Number(process.env.CSH_HEADERS_TIMEOUT_MS || 65000)
server.keepAliveTimeout = Number(process.env.CSH_KEEPALIVE_TIMEOUT_MS || 5000)

server.listen(PORT, HOST, () => {
  console.log(`[csh-api] listening on http://${HOST}:${PORT} state=${STATE_DIR}`)
})

let stopping = false
async function shutdown(signal) {
  if (stopping) return
  stopping = true
  console.log(`[csh-api] ${signal} received, shutting down`)
  server.close()
  await Promise.race([
    Promise.allSettled([...pending]),
    new Promise((resolve) => setTimeout(resolve, 5000))
  ])
  process.exit(0)
}

process.on('SIGTERM', () => void shutdown('SIGTERM'))
process.on('SIGINT', () => void shutdown('SIGINT'))
