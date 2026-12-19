
import {
  crawlerEngineOfUa, crawlerStaticEngine, CRAWLER_ENGINE_NAMES,
  crawlerSanitizeRanges, crawlerApplyRanges, crawlerRangesDoc,
} from './crawler-guard.js'

const LOG_SVC = 'csh-api'

function logPath(p) {
  return String(p || '').replace(/^\/dl\/[^/]+/, '/dl/[redacted]')
}

function edgeLog(lvl, evt, fields = {}) {
  try {
    const line = JSON.stringify({
      v: 1,
      ts: new Date().toISOString(),
      svc: LOG_SVC,
      rt: 'edgeone',
      lvl,
      evt,
      ...fields,
    })
    if (lvl === 'error') console.error(line)
    else if (lvl === 'warn') console.warn(line)
    else console.log(line)
  } catch {}
}

// 必须与站点 软件数据/categories.json 的 key 保持一致（2026-10 前端改版后为以下六类）
const CATEGORIES = ['classroom', 'office', 'system', 'media', 'network', 'utility']

// 下载项 kind 白名单，与站点 downloadLink.ts 的 DECLARED 一致；
// 不在白名单内的值不入库，详情页会按链接自动推断
const DOWNLOAD_KINDS = ['file', 'store', 'netdisk', 'page']

const PLATFORM_KEY_RE = /^[a-z0-9][a-z0-9.-]{0,30}$/
const MAX_PLATFORMS_PER_APP = 16
const MAX_VERSIONS_PER_PLATFORM = 32
const PLATFORMS_JSON_PATH = '软件数据/platforms.json'

const ECHO_MAX_LEN = 200
const ECHO_MARKER = '回声洞'

const ECHO_MAX_PER_DAY = 10
const FEEDBACK_MAX_PER_DAY = 10

const FEEDBACK_KINDS = ['report', 'suggestion']
const FEEDBACK_SUBKINDS = ['interaction', 'link', 'other']
const FEEDBACK_TITLE_MAX = 80
const FEEDBACK_DETAIL_MAX = 4000
const FEEDBACK_CONTACT_MAX = 4000

const AGE_ARMOR_PREFIX = '-----BEGIN AGE ENCRYPTED FILE-----'

if (typeof Response.json !== 'function') {
  Response.json = (data, init) => {
    const h = new Headers((init && init.headers) || {})
    if (!h.has('content-type')) h.set('content-type', 'application/json')
    return new Response(JSON.stringify(data), { status: (init && init.status) || 200, headers: h })
  }
}

const OSS_ALGO = 'OSS4-HMAC-SHA256'

const OSS_SIGN_TTL = 3600

const OSS_MAX_BYTES = 2.5 * 1024 * 1024 * 1024

const SIGN_PER_IP_PER_DAY = 20
const SIGN_GLOBAL_PER_DAY = 3000
const SIGN_GLOBAL_BYTES_PER_DAY = 20 * 1024 * 1024 * 1024

const SIGN_DAY_KEY_PREFIX = 'sg:'

const DL_TICKET_TTL = 900

const DL_DAILY_LIMIT = 25

async function dlDailyLimit(env, S) {
  const values = S || (await settingsOf(env))
  return Number(values.dlDailyLimit) >= 0 ? Number(values.dlDailyLimit) : DL_DAILY_LIMIT
}

function ipDailyCapOf(S, dayLimit) {
  const explicit = Number(S && S.dlIpDailyCap)
  if (Number.isFinite(explicit) && explicit > 0) return explicit
  const per = Number(dayLimit) || 0
  return per > 0 ? per * 8 : 0
}

const DL_KEY_PREFIX = /^(?:upload|soft|releases)\//

const RELEASE_PREFIX = 'releases'

const DL_RELAY_PORT = 8091

const DL_MODE_DEFAULT = 'auto'

const DIRECT_TTL_TIERS = [
  [50 * 1024 * 1024, 300],
  [250 * 1024 * 1024, 900],
  [1024 * 1024 * 1024, 1200],
  [Infinity, 1800],
]

function directTtlFor(size) {
  const max = DIRECT_TTL_TIERS[DIRECT_TTL_TIERS.length - 1][1]
  const n = Number(size) || 0
  if (n <= 0) return max
  for (const [limit, ttl] of DIRECT_TTL_TIERS) if (n <= limit) return ttl
  return max
}

const GC_ORPHAN_MINUTES = 15

const GC_MAX_DELETE = 100

const GC_STALE_RECORD_HOURS = 24

const REGISTRY_ID = '__index__'

const FILE_KEY_PREFIX = 'f:'

const BYTES_KEY_PREFIX = 'm:'

const CFG_KEY = 'cfg'

const FILE_LIST_MAX = 1000

const MAX_PURGE_BATCH = 200

const ICON_PREFIX = 'icon'

const ICON_MAX_BYTES = 5 * 1024 * 1024

const ICON_SIGN_MAX_BYTES = 1024 * 1024

const ICON_EDGE_TTL = 604800

const PREVIEW_PREFIX = 'preview'
const PREVIEW_ORPHAN_MINUTES = 15
const PREVIEW_MAX_BYTES = 5 * 1024 * 1024
const PREVIEW_MAX_DIMENSION = 8192
const PREVIEW_MAX_PIXELS = 40 * 1000 * 1000
const PREVIEW_HEADER_BYTES = 64 * 1024
const MAX_PREVIEWS_PER_APP = 5
const PREVIEW_URL_MAX = 2048
const PREVIEW_API_ORIGIN = 'https://api.classsoftwarehub.cn'
const PREVIEW_EDGE_TTL = 31536000
const PREVIEW_SIGN_TYPES = new Set([
  'image/png',
  'image/jpeg',
  'image/jpg',
  'image/webp',
  'image/gif',
  'image/bmp',
  'image/x-ms-bmp',
  'application/octet-stream',
])
const PREVIEW_READ_TYPES = new Set(['image/png', 'image/jpeg', 'image/webp', 'image/gif', 'image/bmp'])

const CONTENT_TYPE_RE = /^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}$/
const DEFAULT_CONTENT_TYPE = 'application/octet-stream'

const MAX_DOWNLOADS_PER_APP = 5

const SUBMIT_REQUIRE_SOURCE = true

const SUBMIT_MAX_PENDING = 3

const SUBMIT_MAX_PER_DAY = 6

const SUBMIT_WINDOW_MS = 24 * 3600 * 1000

const SUBMIT_KEY_PREFIX = 's:'

const ANN_ID = '__announce__'

const ANN_BIND_PREFIX = 'ann:d:'

const ANN_MSG_PREFIX = 'ann:m:'

const ANN_RL_PREFIX = 'ann:r:'

const ANN_TEXT_MAX = 100

const ANN_FROM_MAX = 20

const ANN_TTL = 180

const ANN_BIND_TTL = 12 * 3600

/** 在线设备心跳的最小落盘间隔：轮询很频繁，但绑定有效期有 12 小时。 */
const ANN_TOUCH_MS = 60 * 1000

const ANN_RATE_MS = 10 * 1000
const ANN_SEND_PER_MIN = 20

const ANN_DURATION_MIN = 10
const ANN_DURATION_MAX = 120
const ANN_DURATION_DEFAULT = 30

const ANN_PAIR_DEVICE_MAX = 128

const ANN_NEW_PAIR_PER_IP_DAY = 100
// ---- 远程控制中继（配对码通道）：安卓教师端只输入 6 位配对码即可跨网络操控教室电脑 ----
const RMC_ID = '__remote__'
const RMC_TEXT_MAX = 200
const RMC_FROM_MAX = 20
const RMC_RESULT_MAX = 240
const RMC_TTL = 60
const RMC_RESULT_TTL = 90
const RMC_BIND_TTL = 12 * 3600
const RMC_TOUCH_MS = 30 * 1000
const RMC_SEND_PER_MIN = 40
const RMC_PAIR_DEVICE_MAX = 128
const RMC_IMAGE_MAX_BYTES = 1200 * 1024

const UNSAFE_NAME_RE = /[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069\\:*?"<>|%#]+/g

function pad2(n) {
  return String(n).padStart(2, '0')
}

function uriEncode(value) {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase()
  )
}

function toHex(buffer) {
  const bytes = new Uint8Array(buffer)
  let out = ''
  for (const b of bytes) out += b.toString(16).padStart(2, '0')
  return out
}

async function hmacSha256(keyBytes, data) {
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  )
  const payload = typeof data === 'string' ? new TextEncoder().encode(data) : data
  return crypto.subtle.sign('HMAC', key, payload)
}

const textEncoder = new TextEncoder()

async function sha256Hex(text) {
  return toHex(await crypto.subtle.digest('SHA-256', textEncoder.encode(text)))
}

function ossSafeName(raw) {
  const base = String(raw || '')
    .replace(/^.*[\\/]/, '')
    .replace(UNSAFE_NAME_RE, '_')
    .replace(/^\.+/, '')
    .replace(/\.{2,}/g, '.')
    .replace(/[ .]+$/, '')
    .trim()
  return (base || 'file').slice(0, 100)
}

function cleanText(raw, max) {
  const s = String(raw ?? '')
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '')
    .replace(/[\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, '')
    .replace(/\r\n?/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim()
  return typeof max === 'number' ? s.slice(0, max) : s
}

function sniffImage(bytes) {
  const b = new Uint8Array(bytes)

  const at = (i, arr) => arr.every((v, k) => b[i + k] === v)
  if (at(0, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return 'image/png'
  if (at(0, [0xff, 0xd8, 0xff])) return 'image/jpeg'
  if (at(0, [0x47, 0x49, 0x46, 0x38])) return 'image/gif'
  if (at(0, [0x42, 0x4d])) return 'image/bmp'
  if (at(0, [0x52, 0x49, 0x46, 0x46]) && at(8, [0x57, 0x45, 0x42, 0x50])) return 'image/webp'
  if (at(0, [0x00, 0x00, 0x01, 0x00])) return 'image/x-icon'
  return ''
}

function previewU16BE(b, o) {
  return (b[o] << 8) | b[o + 1]
}
function previewU32BE(b, o) {
  return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0
}
function previewU16LE(b, o) {
  return b[o] | (b[o + 1] << 8)
}
function previewU32LE(b, o) {
  return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0
}

/** 只从文件头读尺寸；未知/损坏格式返回 null，交给魔数校验决定是否放行。 */
function previewDimensionsOf(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  const n = b.length
  if (n >= 24 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) {
    return { width: previewU32BE(b, 16), height: previewU32BE(b, 20) }
  }
  if (n >= 10 && b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46) {
    return { width: previewU16LE(b, 6), height: previewU16LE(b, 8) }
  }
  if (n >= 26 && b[0] === 0x42 && b[1] === 0x4d) {
    const width = previewU32LE(b, 18) | 0
    const height = Math.abs(previewU32LE(b, 22) | 0)
    if (width > 0 && height > 0) return { width, height }
  }
  if (n >= 4 && b[0] === 0xff && b[1] === 0xd8) {
    let i = 2
    while (i + 3 < n) {
      if (b[i] !== 0xff) { i += 1; continue }
      while (i < n && b[i] === 0xff) i += 1
      if (i >= n) break
      const marker = b[i++]
      if (marker === 0xd8 || marker === 0x01 || marker === 0xd9 || (marker >= 0xd0 && marker <= 0xd7)) continue
      if (i + 1 >= n) break
      const len = previewU16BE(b, i)
      if (len < 2 || i + len > n) break
      if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc) {
        if (i + 7 < n) return { width: previewU16BE(b, i + 5), height: previewU16BE(b, i + 3) }
        break
      }
      i += len
    }
  }
  if (n >= 30 && b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 &&
      b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50) {
    const fourcc = String.fromCharCode(b[12], b[13], b[14], b[15])
    if (fourcc === 'VP8X') {
      return {
        width: 1 + b[24] + (b[25] << 8) + (b[26] << 16),
        height: 1 + b[27] + (b[28] << 8) + (b[29] << 16),
      }
    }
    if (fourcc === 'VP8L' && n >= 25 && b[20] === 0x2f) {
      const bits = b[21] | (b[22] << 8) | (b[23] << 16) | (b[24] << 24)
      return { width: 1 + (bits & 0x3fff), height: 1 + ((bits >>> 14) & 0x3fff) }
    }
    if (fourcc === 'VP8 ' && n >= 30 && b[23] === 0x9d && b[24] === 0x01 && b[25] === 0x2a) {
      return { width: previewU16LE(b, 26) & 0x3fff, height: previewU16LE(b, 28) & 0x3fff }
    }
  }
  return null
}

function previewDimensionsOk(prefix) {
  const size = previewDimensionsOf(prefix)
  if (!size) return { ok: true, unknown: true }
  if (!Number.isFinite(size.width) || !Number.isFinite(size.height) || size.width <= 0 || size.height <= 0) {
    return { ok: true, unknown: true }
  }
  if (size.width > PREVIEW_MAX_DIMENSION || size.height > PREVIEW_MAX_DIMENSION ||
      size.width * size.height > PREVIEW_MAX_PIXELS) {
    return { ok: false, reason: 'too_large', width: size.width, height: size.height }
  }
  return { ok: true, width: size.width, height: size.height }
}

async function ossPresignPut(env, key, contentType, expiresIn) {
  const bucket = String(env.OSS_BUCKET).trim()
  const region = String(env.OSS_REGION || 'cn-shanghai').trim()
  const endpoint = String(env.OSS_ENDPOINT || `oss-${region}.aliyuncs.com`).trim()
  const host = `${bucket}.${endpoint}`

  const now = new Date()
  const dateStr = `${now.getUTCFullYear()}${pad2(now.getUTCMonth() + 1)}${pad2(now.getUTCDate())}`
  const amzDate = `${dateStr}T${pad2(now.getUTCHours())}${pad2(now.getUTCMinutes())}${pad2(now.getUTCSeconds())}Z`

  const credentialScope = `${dateStr}/${region}/oss/aliyun_v4_request`
  const canonicalUri = `/${bucket}/${key.split('/').map(uriEncode).join('/')}`





  const additionalHeaders = 'host'

  const query = {
    'x-oss-additional-headers': additionalHeaders,
    'x-oss-credential': `${env.OSS_ACCESS_KEY_ID}/${credentialScope}`,
    'x-oss-date': amzDate,
    'x-oss-expires': String(expiresIn),
    'x-oss-signature-version': OSS_ALGO,
  }
  const canonicalQuery = Object.keys(query)
    .sort()
    .map((k) => `${uriEncode(k)}=${uriEncode(query[k])}`)
    .join('&')

  const canonicalHeaders = `content-type:${contentType}\nhost:${host}\n`
  const canonicalRequest = [
    'PUT',
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    additionalHeaders,
    'UNSIGNED-PAYLOAD',
  ].join('\n')

  const stringToSign = [
    OSS_ALGO,
    amzDate,
    credentialScope,
    await sha256Hex(canonicalRequest),
  ].join('\n')

  const secretBytes = textEncoder.encode(`aliyun_v4${env.OSS_ACCESS_KEY_SECRET}`)
  const kDate = await hmacSha256(secretBytes, dateStr)
  const kRegion = await hmacSha256(kDate, region)
  const kService = await hmacSha256(kRegion, 'oss')
  const kSigning = await hmacSha256(kService, 'aliyun_v4_request')
  const signature = toHex(await hmacSha256(kSigning, stringToSign))

  const signedQuery = `${canonicalQuery}&x-oss-signature=${signature}`
  return {
    url: `https://${host}/${key.split('/').map(uriEncode).join('/')}?${signedQuery}`,
    publicUrl: `${String(env.OSS_PUBLIC_BASE || `https://${host}`).replace(/\/+$/, '')}/${key
      .split('/')
      .map(uriEncode)
      .join('/')}`,
    host,
  }
}

/**
 * 生成 OSS **POST Policy** 上传表单（V4）。
 *
 * 预签名 PUT 的 Content-Length 无法进入签名，客户端可声明 1 字节再传 2.5GB。
 * POST Policy 的 `content-length-range` 由 OSS 在上传时强制校验，是唯一能在
 * 落盘前绑定大小的方式。字段以表单形式返回，旧客户端仍可用 url 走 PUT。
 */
async function ossPresignPost(env, key, contentType, maxBytes, expiresIn) {
  const bucket = String(env.OSS_BUCKET).trim()
  const region = String(env.OSS_REGION || 'cn-shanghai').trim()
  const endpoint = String(env.OSS_ENDPOINT || `oss-${region}.aliyuncs.com`).trim()
  const host = `${bucket}.${endpoint}`

  const now = new Date()
  const dateStr = `${now.getUTCFullYear()}${pad2(now.getUTCMonth() + 1)}${pad2(now.getUTCDate())}`
  const amzDate = `${dateStr}T${pad2(now.getUTCHours())}${pad2(now.getUTCMinutes())}${pad2(now.getUTCSeconds())}Z`
  const credential = `${env.OSS_ACCESS_KEY_ID}/${dateStr}/${region}/oss/aliyun_v4_request`

  const policy = {
    expiration: new Date(Date.now() + expiresIn * 1000).toISOString(),
    conditions: [
      ['eq', '$key', key],
      ['eq', '$Content-Type', contentType],
      ['content-length-range', 1, Math.max(1, Math.floor(maxBytes))],
      { 'x-oss-signature-version': OSS_ALGO },
      { 'x-oss-credential': credential },
      { 'x-oss-date': amzDate },
    ],
  }
  const policyB64 = toBase64(JSON.stringify(policy))

  const secretBytes = textEncoder.encode(`aliyun_v4${env.OSS_ACCESS_KEY_SECRET}`)
  const kDate = await hmacSha256(secretBytes, dateStr)
  const kRegion = await hmacSha256(kDate, region)
  const kService = await hmacSha256(kRegion, 'oss')
  const kSigning = await hmacSha256(kService, 'aliyun_v4_request')
  const signature = toHex(await hmacSha256(kSigning, policyB64))

  return {
    host: `https://${host}`,
    fields: {
      key,
      policy: policyB64,
      'x-oss-signature-version': OSS_ALGO,
      'x-oss-credential': credential,
      'x-oss-date': amzDate,
      'x-oss-signature': signature,
      'Content-Type': contentType,
      success_action_status: '200',
    },
  }
}

/**
 *
 * 与上传版的差别有三处：方法换成 GET、CanonicalHeaders 只剩 host（GET 不订 content-type）、
 *
 * 所以有效期必须短（跟票据同寿 15 分钟），否则被转发出去就是一条长期有效的公开直链。
 */
async function ossPresignGet(env, key, expiresIn, fileName) {
  const bucket = String(env.OSS_BUCKET).trim()
  const region = String(env.OSS_REGION || 'cn-shanghai').trim()
  const endpoint = String(env.OSS_ENDPOINT || `oss-${region}.aliyuncs.com`).trim()
  const host = `${bucket}.${endpoint}`

  const now = new Date()
  const dateStr = `${now.getUTCFullYear()}${pad2(now.getUTCMonth() + 1)}${pad2(now.getUTCDate())}`
  const amzDate = `${dateStr}T${pad2(now.getUTCHours())}${pad2(now.getUTCMinutes())}${pad2(now.getUTCSeconds())}Z`
  const credentialScope = `${dateStr}/${region}/oss/aliyun_v4_request`

  const query = {
    'x-oss-additional-headers': 'host',
    'x-oss-credential': `${env.OSS_ACCESS_KEY_ID}/${credentialScope}`,
    'x-oss-date': amzDate,
    'x-oss-expires': String(expiresIn),
    'x-oss-signature-version': OSS_ALGO,
  }
  if (fileName) {
    query['response-content-disposition'] =
      `attachment; filename*=UTF-8''${encodeURIComponent(fileName)}`
  }
  const canonicalQuery = Object.keys(query)
    .sort()
    .map((k) => `${uriEncode(k)}=${uriEncode(query[k])}`)
    .join('&')

  const canonicalUri = `/${bucket}/${key.split('/').map(uriEncode).join('/')}`
  const canonicalHeaders = `host:${host}\n`
  const additionalHeaders = 'host'
  const canonicalRequest = [
    'GET',
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    additionalHeaders,
    'UNSIGNED-PAYLOAD',
  ].join('\n')

  const stringToSign = [
    OSS_ALGO,
    amzDate,
    credentialScope,
    await sha256Hex(canonicalRequest),
  ].join('\n')

  const secretBytes = textEncoder.encode(`aliyun_v4${env.OSS_ACCESS_KEY_SECRET}`)
  const kDate = await hmacSha256(secretBytes, dateStr)
  const kRegion = await hmacSha256(kDate, region)
  const kService = await hmacSha256(kRegion, 'oss')
  const kSigning = await hmacSha256(kService, 'aliyun_v4_request')
  const signature = toHex(await hmacSha256(kSigning, stringToSign))

  return `https://${host}/${key.split('/').map(uriEncode).join('/')}?${canonicalQuery}&x-oss-signature=${signature}`
}

async function registryOp(env, payload) {
  if (!env.DL_GATE) return null
  try {
    const id = env.DL_GATE.idFromName(REGISTRY_ID)
    const res = await env.DL_GATE.get(id).fetch('https://dl-gate/op', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
    return await res.json()
  } catch (err) {
    console.error('registry op error:', err && err.message)
    return null
  }
}

function registryPut(env, record) {
  return registryOp(env, { op: 'file-put', record })
}

async function registryGet(env, key) {
  const out = await registryOp(env, { op: 'file-get', key })
  return (out && out.file) || null
}

/**
 * 返回 null 表示这次读取本身失败（调用方据此决定是否跳过校验，避免 fail-closed 误伤）。
 */
async function registryGetMany(env, keys) {
  const list = [...new Set((keys || []).filter(Boolean))].slice(0, 200)
  if (!list.length) return {}
  const out = await registryOp(env, { op: 'file-gets', keys: list })
  if (!out || !out.ok || !out.files) return null
  return out.files
}

/** 限并发地跑一组异步任务，结果按输入顺序返回。 */
async function mapLimit(items, limit, worker) {
  const list = Array.isArray(items) ? items : []
  const width = Math.max(1, Math.min(Number(limit) || 1, list.length || 1))
  const out = new Array(list.length)
  let cursor = 0
  const run = async () => {
    while (true) {
      const i = cursor++
      if (i >= list.length) return
      out[i] = await worker(list[i], i)
    }
  }
  await Promise.all(Array.from({ length: width }, run))
  return out
}

function registryClaim(env, keys) {
  const list = [...new Set((keys || []).filter(Boolean))]
  if (!list.length) return null
  return registryOp(env, { op: 'file-claim', keys: list })
}

async function registryUnclaimed(env) {
  const out = await registryOp(env, { op: 'unclaimed-list' })
  return out && Array.isArray(out.files) ? out.files : null
}

async function registryCfgGet(env) {
  const out = await registryOp(env, { op: 'cfg-get' })
  return (out && out.cfg) || null
}

function registryCfgSet(env, patch) {
  return registryOp(env, { op: 'cfg-set', cfg: patch })
}

function previewKeyOk(key) {
  if (typeof key !== 'string' || key.length < 8 || key.length > 300) return false
  if (!key.startsWith(PREVIEW_PREFIX + '/')) return false
  if (key.includes('..') || key.includes('//') || key.includes('%')) return false
  if (/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\\?#]/.test(key)) return false
  return key.split('/').every((part) => part && part !== '.' && part !== '..')
}

/** 只认本站规范化的预览地址；外部宿主、oss://、icon/dl 路由一律不是预览引用。 */
function normalizePreviewUrl(raw) {
  if (typeof raw !== 'string') return ''
  const value = raw.trim()
  if (!value || value.length > PREVIEW_URL_MAX) return ''
  if (/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/.test(value)) return ''
  let u
  try {
    u = new URL(value)
  } catch {
    return ''
  }
  if (u.protocol !== 'https:' || u.origin !== PREVIEW_API_ORIGIN || u.pathname !== '/api/preview') return ''
  if (u.username || u.password || u.hash || [...u.searchParams.keys()].length !== 1) return ''
  if (!u.searchParams.has('k')) return ''
  const key = u.searchParams.get('k')
  if (!previewKeyOk(key)) return ''
  return `${PREVIEW_API_ORIGIN}/api/preview?k=${encodeURIComponent(key)}`
}

function normalizePreviews(raw) {
  if (raw === undefined) return { ok: true, value: null }
  if (!Array.isArray(raw)) return { ok: false, error: 'previews 必须是数组' }
  if (raw.length > MAX_PREVIEWS_PER_APP) {
    return { ok: false, error: `previews 最多 ${MAX_PREVIEWS_PER_APP} 个` }
  }
  const out = []
  for (const item of raw) {
    if (typeof item !== 'string' || !item.trim() || item.length > PREVIEW_URL_MAX) {
      return { ok: false, error: 'previews 必须是非空且有长度上限的字符串' }
    }
    const normalized = normalizePreviewUrl(item)
    if (!normalized) {
      return { ok: false, error: 'previews 只能包含本站规范的 /api/preview 托管地址' }
    }
    if (!out.includes(normalized)) out.push(normalized)
  }
  return { ok: true, value: out }
}

/** 预览图 HEAD 校验：确认超限才可清理，长度缺失/网络结论不明时只拒绝、不误删。 */
function previewHeadCheck(headers, record) {
  const actual = Number(headers && headers['content-length'])
  const declared = Number(record && record.size)
  if (!Number.isFinite(actual) || actual <= 0 || !Number.isFinite(declared) || declared <= 0) {
    return { ok: false, purge: false, reason: '预览图 Content-Length 或登记大小无效', actual, declared }
  }
  if (actual > PREVIEW_MAX_BYTES || declared > PREVIEW_MAX_BYTES || actual > declared) {
    return { ok: false, purge: true, reason: '预览图超出大小上限或与登记不符', actual, declared, limit: PREVIEW_MAX_BYTES }
  }
  return { ok: true, actual, declared }
}

function ossKeyOfUrl(url) {
  const raw = String(url ?? '').trim()
  if (!raw) return ''
  const key = (() => {
    const m = /^oss:\/\/(.+)$/i.exec(raw)
    if (m) {
      const body = m[1].split(/[?#]/)[0].replace(/^\/+/, '')


      try {
        return decodeURIComponent(body)
      } catch {
        return ''
      }
    }
    try {
      const u = new URL(raw)
      if (u.pathname === '/api/preview') {
        const normalized = normalizePreviewUrl(raw)
        return normalized ? new URL(normalized).searchParams.get('k') || '' : ''
      }
      if (u.pathname === '/api/icon' || u.pathname === '/api/dl') {
        return u.searchParams.get('k') || ''
      }
    } catch {

    }
    return ''
  })()


  if (!key || key.includes('..') || /[\u0000-\u001f\u007f\\]/.test(key)) return ''
  if (key.startsWith(PREVIEW_PREFIX + '/') && !previewKeyOk(key)) return ''
  return key
}

function collectOssKeys(data) {
  const keys = [ossKeyOfUrl(data?.icon)]
  for (const item of Array.isArray(data?.downloads) ? data.downloads : []) {
    keys.push(ossKeyOfUrl(item?.url))
  }
  for (const preview of Array.isArray(data?.previews) ? data.previews : []) {
    keys.push(ossKeyOfUrl(preview))
  }
  return [...new Set(keys.filter(Boolean))]
}

/** 平台 key 归一化：小写、去重、限量；非数组按「旧版投稿」处理返回空数组 */
function normalizePlatforms(raw) {
  if (!Array.isArray(raw)) return []
  const out = []
  for (const item of raw) {
    const key = typeof item === 'string' ? item.trim().toLowerCase() : ''
    if (!key || out.includes(key)) continue
    out.push(key)
    if (out.length >= MAX_PLATFORMS_PER_APP) break
  }
  return out
}

async function knownPlatformKeys(env) {
  try {
    const apiBase = `https://api.github.com/repos/${env.GITHUB_OWNER}/${env.GITHUB_REPO}/contents`
    const res = await fetch(`${apiBase}/${encodePath(PLATFORMS_JSON_PATH)}?ref=${env.GITHUB_BRANCH}`, {
      headers: githubHeaders(env),
    })
    if (!res.ok) return null
    const info = await res.json()
    const list = JSON.parse(atob(String(info.content || '').replace(/\s/g, '')))
    if (!Array.isArray(list)) return null
    return new Set(list.map((item) => item && item.key).filter((key) => typeof key === 'string'))
  } catch (err) {
    console.error('platforms.json fetch failed:', err && err.message)
    return null
  }
}

/** _系统版本 落库前的清洗：只保留已选平台下的合法版本 key，空结果返回 null */
function sanitizePlatformMeta(raw, allowedPlatforms) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const out = {}
  for (const [pk, versions] of Object.entries(raw)) {
    if (!PLATFORM_KEY_RE.test(pk)) continue
    if (allowedPlatforms.length && !allowedPlatforms.includes(pk)) continue
    if (!Array.isArray(versions)) continue
    const list = []
    for (const v of versions) {
      const key = typeof v === 'string' ? v.trim().toLowerCase() : ''
      if (!key || !PLATFORM_KEY_RE.test(key) || list.includes(key)) continue
      list.push(key)
      if (list.length >= MAX_VERSIONS_PER_PLATFORM) break
    }
    if (list.length) out[pk] = list
  }
  return Object.keys(out).length ? out : null
}

function pickNum(cfgValue, envValue, fallback) {
  for (const v of [cfgValue, envValue]) {
    if (v === null || v === undefined || v === '') continue
    const n = Number(v)
    if (Number.isFinite(n)) return n
  }
  return fallback
}

function pickBool(cfgValue, envValue, fallback) {
  for (const v of [cfgValue, envValue]) {
    if (v === true || v === 'true' || v === 1 || v === '1') return true
    if (v === false || v === 'false' || v === 0 || v === '0') return false
  }
  return fallback
}

// 字段结构：{ key, group, label, type, def(env), min, max, unit, options, hint }

const SETTINGS_KEY = 'cfg:settings'
const SETTINGS_CACHE_MS = 15 * 1000

const SETTINGS_ISOLATE_MS = 10 * 1000
let settingsIsolateCache = null

function settingsInvalidate() {
  settingsIsolateCache = null
}

const SETTING_GROUPS = [
  { id: 'download', title: '下载与分发', hint: '下载票据、上传签名与流量配额' },
  { id: 'submit', title: '投稿与审核', hint: '软件投稿的频次与待审上限' },
  { id: 'community', title: '社区内容', hint: '回声洞与反馈的每日额度，两者都会在 GitHub 仓库落提交' },
  { id: 'announce', title: '教室喊话', hint: '文本长度、在线注册表规模与限频' },
  { id: 'reputation', title: '设备信誉', hint: '按设备码计的上限：超限 429，封禁优先' },
  { id: 'risk', title: '风险模型', hint: '模型推理、自动封禁、IP 白名单与 SSH 联动' },
  { id: 'license', title: '授权与激活', hint: '激活有效期、授权闸门与设备登记' },
  { id: 'admin', title: '后台与安全', hint: '会话时长、登录失败锁定' },
]

const SETTING_FIELDS = [
  {
    key: 'dlDailyLimit',
    group: 'download',
    label: '每设备每日下载次数',
    type: 'num',
    min: 0,
    max: 10000,
    unit: '次',
    def: (env) => pickNum(null, env.DL_DAILY_LIMIT, DL_DAILY_LIMIT),
    hint: '同一台设备 24 小时内最多取几次下载票据，0 表示不限。',
  },
  {
    key: 'dlIpDailyCap',
    group: 'download',
    label: '每来源 IP 每日下载兜底',
    type: 'num',
    min: 0,
    max: 100000,
    unit: '次',
    def: () => 0,
    hint: '设备码可以换，IP 不好换：这里再记一本按 IP 的总账。0 表示按「每设备额度 ×8」自动推算。',
  },
  {
    key: 'dlTicketMinutes',
    group: 'download',
    label: '下载票据有效期',
    type: 'num',
    min: 5,
    max: 240,
    unit: '分钟',
    def: () => Math.round(DL_TICKET_TTL / 60),
    hint: '票据与直链同一时间过期。调长会让被转发链接的风险窗口变大。',
  },
  {
    key: 'dlMode',
    group: 'download',
    label: '下载通道',
    type: 'enum',
    options: ['auto', 'relay', 'direct'],
    def: (env) => String(env.DL_MODE || DL_MODE_DEFAULT).toLowerCase(),
    hint: 'auto 优先直连 OSS；relay 强制走中继；direct 只签直链。',
  },
  {
    key: 'signPerIpPerDay',
    group: 'download',
    label: '每来源每日上传签名',
    type: 'num',
    min: 1,
    max: 1000,
    unit: '次',
    def: (env) => pickNum(null, env.SIGN_PER_IP_PER_DAY, SIGN_PER_IP_PER_DAY),
    hint: '上传前取直传签名的次数上限，按来源 IP 计。',
  },
  {
    key: 'signGlobalPerDay',
    group: 'download',
    label: '全局每日上传签名',
    type: 'num',
    min: 1,
    max: 100000,
    unit: '次',
    def: (env) => pickNum(null, env.SIGN_GLOBAL_PER_DAY, SIGN_GLOBAL_PER_DAY),
    hint: '所有来源合计的每日上传签名上限。',
  },
  {
    key: 'signGlobalGbPerDay',
    group: 'download',
    label: '全局每日上送流量',
    type: 'num',
    min: 1,
    max: 2000,
    unit: 'GB',
    def: (env) =>
      Math.round(pickNum(null, env.SIGN_GLOBAL_BYTES_PER_DAY, SIGN_GLOBAL_BYTES_PER_DAY) / 1073741824),
    hint: '每日上传总量上限，防止被当成免费网盘。',
  },
  {
    key: 'submitMaxPerDay',
    group: 'submit',
    label: '每设备每日投稿',
    type: 'num',
    min: 0,
    max: 200,
    unit: '次',
    def: (env) => pickNum(null, env.SUBMIT_MAX_PER_DAY, SUBMIT_MAX_PER_DAY),
    hint: '同一台设备 24 小时内最多提交几次，0 表示不限。',
  },
  {
    key: 'submitMaxPending',
    group: 'submit',
    label: '每设备待审上限',
    type: 'num',
    min: 0,
    max: 100,
    unit: '条',
    def: (env) => pickNum(null, env.SUBMIT_MAX_PENDING, SUBMIT_MAX_PENDING),
    hint: '同设备同时挂起多少条待审投稿后拒绝新提交，0 表示不限。',
  },
  {
    key: 'submitRequireSource',
    group: 'submit',
    label: '强制要求安装包或仓库',
    type: 'bool',
    def: (env) => pickBool(null, env.SUBMIT_REQUIRE_SOURCE, SUBMIT_REQUIRE_SOURCE),
    hint: '打开时只填外链的投稿会被拒绝。',
  },
  {
    key: 'echoMaxPerDay',
    group: 'community',
    label: '回声洞每日条数',
    type: 'num',
    min: 0,
    max: 200,
    unit: '条',
    def: () => ECHO_MAX_PER_DAY,
    hint: '每来源每天最多投几张字条，0 表示不限。',
  },
  {
    key: 'echoMaxLen',
    group: 'community',
    label: '回声洞字数上限',
    type: 'num',
    min: 20,
    max: 2000,
    unit: '字',
    def: () => ECHO_MAX_LEN,
    hint: '单张字条允许的最大字数。',
  },
  {
    key: 'feedbackMaxPerDay',
    group: 'community',
    label: '反馈每日条数',
    type: 'num',
    min: 0,
    max: 200,
    unit: '条',
    def: () => FEEDBACK_MAX_PER_DAY,
    hint: '每来源每天最多提交几条反馈，0 表示不限。',
  },
  {
    key: 'annTextMax',
    group: 'announce',
    label: '喊话字数上限',
    type: 'num',
    min: 10,
    max: 500,
    unit: '字',
    def: () => ANN_TEXT_MAX,
    hint: '客户端与后台共用这个上限。',
  },
  {
    key: 'annTtlSec',
    group: 'announce',
    label: '喊话保留时长',
    type: 'num',
    min: 10,
    max: 3600,
    unit: '秒',
    def: () => ANN_TTL,
    hint: '一条喊话在存储里保留多久；超过仍未被取走就丢弃。',
  },
  {
    key: 'annRateSec',
    group: 'announce',
    label: '喊话最小间隔',
    type: 'num',
    min: 0,
    max: 3600,
    unit: '秒',
    def: () => Math.round(ANN_RATE_MS / 1000),
    hint: '同一配对码两次发送之间的冷却时间，0 表示不限（后台发送不受此限）。',
  },
  {
    key: 'annPairDeviceMax',
    group: 'announce',
    label: '单配对码在线设备上限',
    type: 'num',
    min: 1,
    max: 1024,
    unit: '台',
    def: () => ANN_PAIR_DEVICE_MAX,
    hint: '一个配对码最多登记多少台设备，超过后新设备返回「已满」。',
  },
  {
    key: 'annNewPairPerIpDay',
    group: 'announce',
    label: '每来源每日新建配对码',
    type: 'num',
    min: 1,
    max: 10000,
    unit: '个',
    def: () => ANN_NEW_PAIR_PER_IP_DAY,
    hint: '配对码只有 6 位，这个配额挡住用随机码刷出大量注册表。',
  },
  {
    key: 'repDlTicketMin',
    group: 'reputation',
    label: '下载票据 · 每分钟',
    type: 'num',
    min: 1,
    max: 100000,
    unit: '次',
    def: () => 60,
    hint: '同一设备每分钟能取几次下载票据；7 个接口按设备码分别计数。',
  },
  {
    key: 'repDlTicketDay',
    group: 'reputation',
    label: '下载票据 · 每日',
    type: 'num',
    min: 1,
    max: 1000000,
    unit: '次',
    def: () => 1200,
  },
  {
    key: 'repOssSignMin',
    group: 'reputation',
    label: '上传签名 · 每分钟',
    type: 'num',
    min: 1,
    max: 100000,
    unit: '次',
    def: () => 40,
  },
  {
    key: 'repOssSignDay',
    group: 'reputation',
    label: '上传签名 · 每日',
    type: 'num',
    min: 1,
    max: 1000000,
    unit: '次',
    def: () => 800,
  },
  {
    key: 'repMirrorSignMin',
    group: 'reputation',
    label: '加速签名 · 每分钟',
    type: 'num',
    min: 1,
    max: 100000,
    unit: '次',
    def: () => 40,
  },
  {
    key: 'repMirrorSignDay',
    group: 'reputation',
    label: '加速签名 · 每日',
    type: 'num',
    min: 1,
    max: 1000000,
    unit: '次',
    def: () => 800,
  },
  {
    key: 'repSubmitMin',
    group: 'reputation',
    label: '投稿 · 每分钟',
    type: 'num',
    min: 1,
    max: 10000,
    unit: '次',
    def: () => 6,
  },
  {
    key: 'repSubmitDay',
    group: 'reputation',
    label: '投稿 · 每日',
    type: 'num',
    min: 1,
    max: 10000,
    unit: '次',
    def: () => 30,
  },
  {
    key: 'repEchoMin',
    group: 'reputation',
    label: '回声洞 · 每分钟',
    type: 'num',
    min: 1,
    max: 10000,
    unit: '次',
    def: () => 20,
  },
  {
    key: 'repEchoDay',
    group: 'reputation',
    label: '回声洞 · 每日',
    type: 'num',
    min: 1,
    max: 10000,
    unit: '次',
    def: () => 200,
  },
  {
    key: 'repFeedbackMin',
    group: 'reputation',
    label: '反馈 · 每分钟',
    type: 'num',
    min: 1,
    max: 10000,
    unit: '次',
    def: () => 10,
  },
  {
    key: 'repFeedbackDay',
    group: 'reputation',
    label: '反馈 · 每日',
    type: 'num',
    min: 1,
    max: 10000,
    unit: '次',
    def: () => 100,
  },
  {
    key: 'repActivateMin',
    group: 'reputation',
    label: '激活尝试 · 每分钟',
    type: 'num',
    min: 1,
    max: 10000,
    unit: '次',
    def: () => 10,
  },
  {
    key: 'repActivateDay',
    group: 'reputation',
    label: '激活尝试 · 每日',
    type: 'num',
    min: 1,
    max: 10000,
    unit: '次',
    def: () => 60,
  },
  {
    key: 'licEnforce',
    group: 'license',
    label: '授权闸门',
    type: 'bool',
    def: (env) => String(env.CSH_LIC_ENFORCE || '').toLowerCase() === 'true',
    hint: '关闭时只记日志不拦截；打开后未授权的构建立即被拒绝。',
  },
  {
    key: 'licEnforceAt',
    group: 'license',
    label: '定时开闸时间',
    type: 'iso',
    def: (env) => String(env.CSH_LIC_ENFORCE_AT || ''),
    hint: '到点后自动开闸，无需人工干预。留空表示不定时。',
  },
  {
    key: 'licDays',
    group: 'license',
    label: '激活有效期',
    type: 'num',
    min: 1,
    max: 3650,
    unit: '天',
    def: (env) => Number(env.CSH_LICENSE_DAYS || 365),
    hint: '激活码换来的令牌有效期。',
  },
  {
    key: 'licOfficialDays',
    group: 'license',
    label: '官方构建令牌有效期',
    type: 'num',
    min: 1,
    max: 365,
    unit: '天',
    def: (env) => Number(env.CSH_OFFICIAL_TOKEN_DAYS || 30),
    hint: '带构建签名的客户端自动换来的令牌有效期，缩短可加快密钥轮换的生效速度。',
  },
  {
    key: 'licTryPerDay',
    group: 'license',
    label: '每来源每日激活尝试',
    type: 'num',
    min: 1,
    max: 1000,
    unit: '次',
    def: (env) => Number(env.CSH_LIC_TRY_PER_DAY || 30),
    hint: '防止离线爆破激活码。',
  },
  {
    key: 'licDeviceRegPerIpDay',
    group: 'license',
    label: '每来源每日登记设备',
    type: 'num',
    min: 1,
    max: 100000,
    unit: '台',
    def: () => LIC_DEV_REG_PER_IP_DAY,
    hint: '同一个 IP 每天最多让多少台「首次出现」的设备进入后台列表。',
  },
  {
    key: 'licTouchHours',
    group: 'license',
    label: '设备活跃刷新间隔',
    type: 'num',
    min: 1,
    max: 168,
    unit: '小时',
    def: () => Math.round(LIC_TOUCH_TTL_MS / 3600000),
    hint: '同一设备多久刷新一次最近活跃时间，调小会让写入更频繁。',
  },
  {
    key: 'licLegacyUntil',
    group: 'license',
    label: '旧客户端豁免截止',
    type: 'iso',
    def: (env) => String(env.CSH_LIC_LEGACY_UNTIL || ''),
    hint: '没有构建签名的老版本在此时间前不受闸门影响。留空表示不豁免。',
  },
  {
    key: 'licBrowserStrict',
    group: 'license',
    label: '网页端严格判定',
    type: 'bool',
    def: (env) => String(env.CSH_LIC_BROWSER_STRICT || 'true').toLowerCase() !== 'false',
    hint: '要求网页请求同时带齐 Fetch 元数据、来源白名单与正常浏览器 UA。站点被误伤时可临时关闭。',
  },
  {
    key: 'licCodeMaxDevices',
    group: 'license',
    label: '单个激活码可绑定设备数',
    type: 'num',
    min: 0,
    max: 100,
    unit: '台',
    def: (env) => Number(env.CSH_LIC_CODE_MAX_DEVICES || 5),
    hint: '同一枚激活码最多换多少台设备的令牌，0 表示不限。重装同机不重复计数。',
  },
  {
    key: 'admSessionHours',
    group: 'admin',
    label: '后台会话时长',
    type: 'num',
    min: 1,
    max: 168,
    unit: '小时',
    def: () => ADM_SESSION_TTL_HOURS,
    hint: '登录后 Cookie 的有效期，过期需要重新登录。',
  },
  {
    key: 'admLoginFailLimit',
    group: 'admin',
    label: '登录失败锁定阈值',
    type: 'num',
    min: 1,
    max: 100,
    unit: '次',
    def: () => ADM_LOGIN_FAIL_LIMIT,
    hint: '同一来源在窗口期内失败多少次后暂时禁止登录。',
  },
  {
    key: 'admLoginFailWindowMin',
    group: 'admin',
    label: '登录失败统计窗口',
    type: 'num',
    min: 1,
    max: 1440,
    unit: '分钟',
    def: () => Math.round(ADM_LOGIN_FAIL_WINDOW_MS / 60000),
    hint: '锁定时长与统计窗口一致，从最后一次失败开始算。',
  },
  {
    key: 'riskMlOn',
    group: 'risk',
    label: '模型推理',
    type: 'bool',
    def: (env) => riskEnvFlag(env, 'CSH_RISK_ML', true),
    hint: '关闭后只用规则信号；模型管理、解释与本地巡检仍可用。',
  },
  {
    key: 'riskAutoBan',
    group: 'risk',
    label: '模型自动封禁',
    type: 'bool',
    def: (env) => riskEnvFlag(env, 'CSH_RISK_AUTOBAN', true),
    hint: '高置信请求在本次响应直接 429，并临时封禁来源 IP。',
  },
  {
    key: 'riskMlAct',
    group: 'risk',
    label: '自动封禁最低模型分',
    type: 'num',
    min: 0.5,
    max: 0.999,
    def: (env) => riskEnvNum(env, 'CSH_RISK_ML_ACT', 0.9, 0.5, 0.999),
    hint: '还需叠加至少一条强规则信号；调低会增加误封。',
  },
  {
    key: 'riskChallengeOn',
    group: 'risk',
    label: '模型分自动触发 JS 挑战',
    type: 'bool',
    def: (env) => riskEnvFlag(env, 'CSH_RISK_CHALLENGE', true),
    hint: '疑似自动化流量达到触发分时，要求浏览器先完成一次短时 JS 挑战；关闭后只记录不挑战。',
  },
  {
    key: 'riskChallengeScore',
    group: 'risk',
    label: 'JS 挑战触发模型分',
    type: 'num',
    min: 0.5,
    max: 0.999,
    def: (env) => riskEnvNum(env, 'CSH_RISK_CHALLENGE_SCORE', 0.72, 0.5, 0.999),
    hint: '命中自动化纹理且模型分达到该值、但低于自动封禁线时触发；调低会更容易出现挑战。',
  },
  {
    key: 'riskBanBaseMin',
    group: 'risk',
    label: '首次封禁时长',
    type: 'num',
    min: 1,
    max: 1440,
    unit: '分钟',
    def: (env) => riskEnvNum(env, 'CSH_RISK_AUTOBAN_MIN', 10, 1, 1440),
    hint: '7 天内再犯按 3 倍递进，最长不超过下面的上限。',
  },
  {
    key: 'riskBanMaxMin',
    group: 'risk',
    label: '封禁时长上限',
    type: 'num',
    min: 1,
    max: 1440,
    unit: '分钟',
    def: (env) => riskEnvNum(env, 'CSH_RISK_AUTOBAN_MAX_MIN', 60, 1, 1440),
    hint: '递进封禁的封顶值；手动封禁不受此限制。',
  },
  {
    key: 'riskAllowIps',
    group: 'risk',
    label: '封禁白名单',
    type: 'ips',
    def: (env) => String(env.CSH_RISK_ALLOW_IPS || '').trim(),
    hint: '精确 IP 或 IPv4 CIDR，逗号分隔。白名单最高优先，手动封禁也会被拒绝。',
  },
  {
    key: 'riskSshBan',
    group: 'risk',
    label: 'SSH 失败联动封禁',
    type: 'bool',
    def: (env) => riskEnvFlag(env, 'CSH_RISK_SSH_BAN', true),
    hint: '观测台上报的 SSH 失败量达标时，封禁该 IP 的 API 访问。',
  },
  {
    key: 'riskSshHits',
    group: 'risk',
    label: 'SSH 失败次数阈值',
    type: 'num',
    min: 2,
    max: 500,
    unit: '次',
    def: (env) => riskEnvNum(env, 'CSH_RISK_SSH_BAN_HITS', 8, 2, 500),
    hint: '统计窗口内累计失败次数达到该值即封禁。',
  },
  {
    key: 'riskSshInvalidHits',
    group: 'risk',
    label: 'SSH 无效用户名阈值',
    type: 'num',
    min: 1,
    max: 100,
    unit: '次',
    def: (env) => riskEnvNum(env, 'CSH_RISK_SSH_INVALID_HITS', 3, 1, 100),
    hint: '使用不存在的用户名尝试登录时，达到该次数即加速封禁，通常应低于总失败阈值。',
  },
  {
    key: 'riskSshBanMin',
    group: 'risk',
    label: 'SSH 联动封禁时长',
    type: 'num',
    min: 1,
    max: 1440,
    unit: '分钟',
    def: (env) => riskEnvNum(env, 'CSH_RISK_SSH_BAN_MIN', 60, 1, 1440),
    hint: 'SSH 攻击 IP 的 API 封禁时长。',
  },
  {
    key: 'riskSshWindowMin',
    group: 'risk',
    label: 'SSH 统计窗口',
    type: 'num',
    min: 1,
    max: 1440,
    unit: '分钟',
    def: (env) => Math.round(riskEnvNum(env, 'CSH_RISK_SSH_WINDOW_MS', 15 * 60000, 60000, 86400000) / 60000),
    hint: '只统计最近这段时间内的 SSH 失败。',
  },
  {
    key: 'riskBanMinHits',
    group: 'risk',
    label: '重复命中封禁阈值',
    type: 'num',
    min: 1,
    max: 20,
    unit: '次',
    def: (env) => riskEnvNum(env, 'CSH_RISK_BAN_HITS', 3, 1, 20),
    hint: '滑动窗口内同一 IP 高置信命中达到该次数才自动封禁；调高更保守。',
  },
  {
    key: 'riskBanMinPaths',
    group: 'risk',
    label: '重复命中路径数',
    type: 'num',
    min: 2,
    max: 10,
    unit: '条',
    def: (env) => riskEnvNum(env, 'CSH_RISK_BAN_PATHS', 2, 2, 10),
    hint: '与上面的次数同时满足才会触发重复命中封禁，避免单接口抖动误封。',
  },
  {
    key: 'riskTrustHours',
    group: 'risk',
    label: '误报解封信任时长',
    type: 'num',
    min: 0,
    max: 168,
    unit: '小时',
    def: (env) => riskEnvNum(env, 'CSH_RISK_TRUST_HOURS', 24, 0, 168),
    hint: '手动解封并标记误报后，该 IP 在此期间不会被自动封禁；0 表示关闭。',
  },
  {
    key: 'riskActionLine',
    group: 'risk',
    label: '动作线（置信度）',
    type: 'num',
    min: 1,
    max: 100,
    def: (env) => riskEnvNum(env, 'CSH_RISK_ACTION_LINE', 70, 1, 100),
    hint: '累计置信度达到该分数且有多条独立证据时才执行封禁；低于此线只标记。',
  },
  {
    key: 'riskThrottleLine',
    group: 'risk',
    label: '限流建议线',
    type: 'num',
    min: 1,
    max: 100,
    def: (env) => riskEnvNum(env, 'CSH_RISK_THROTTLE_LINE', RISK_MEDIUM, 1, 100),
    hint: '达到该分数在观测台标记为“建议限流”，但不自动阻断。',
  },
  {
    key: 'riskMinEvidence',
    group: 'risk',
    label: '动作最少证据类数',
    type: 'num',
    min: 1,
    max: 6,
    unit: '类',
    def: (env) => riskEnvNum(env, 'CSH_RISK_MIN_EVIDENCE', 2, 1, 6),
    hint: '动作线之上仍需至少这么多类独立信号（或跨多路径累积），单一指标不会判死刑。',
  },
  {
    key: 'riskOssBan',
    group: 'risk',
    label: 'OSS 面联动封禁',
    type: 'bool',
    def: (env) => riskEnvFlag(env, 'CSH_RISK_OSS_BAN', true),
    hint: 'OSS 鉴权失败/越权列举达到阈值时封禁来源 IP；纯下载量不会触发。',
  },
  {
    key: 'riskOssHits',
    group: 'risk',
    label: 'OSS 失败次数阈值',
    type: 'num',
    min: 2,
    max: 500,
    unit: '次',
    def: (env) => riskEnvNum(env, 'CSH_RISK_OSS_HITS', 4, 2, 500),
    hint: 'OSS 401/403、越权列举或删除在统计窗口内达到该次数即封禁。',
  },
  {
    key: 'riskDlBan',
    group: 'risk',
    label: '下载面联动封禁',
    type: 'bool',
    def: (env) => riskEnvFlag(env, 'CSH_RISK_DL_BAN', true),
    hint: '签名失败、路径探测、盗链达到阈值时封禁；多线程分段下载不计入。',
  },
  {
    key: 'riskDlHits',
    group: 'risk',
    label: '下载面失败次数阈值',
    type: 'num',
    min: 2,
    max: 500,
    unit: '次',
    def: (env) => riskEnvNum(env, 'CSH_RISK_DL_HITS', 8, 2, 500),
    hint: '下载面签名失败、探测或盗链在统计窗口内达到该次数即封禁。',
  },
  {
    key: 'riskMirrorBan',
    group: 'risk',
    label: '镜像面联动封禁',
    type: 'bool',
    def: (env) => riskEnvFlag(env, 'CSH_RISK_MIRROR_BAN', true),
    hint: '镜像路径穿越/仓库探测达到阈值时封禁来源 IP。',
  },
  {
    key: 'riskMirrorHits',
    group: 'risk',
    label: '镜像面失败次数阈值',
    type: 'num',
    min: 2,
    max: 500,
    unit: '次',
    def: (env) => riskEnvNum(env, 'CSH_RISK_MIRROR_HITS', 6, 2, 500),
    hint: '镜像面探测在统计窗口内达到该次数即封禁。',
  },
  {
    key: 'riskSiteBan',
    group: 'risk',
    label: '全站代理联动封禁',
    type: 'bool',
    def: (env) => riskEnvFlag(env, 'CSH_RISK_SITE_BAN', true),
    hint: '全站代理的扫描器探测、敏感路径与 444 断连达到阈值时封禁。',
  },
  {
    key: 'riskSiteHits',
    group: 'risk',
    label: '全站代理失败次数阈值',
    type: 'num',
    min: 2,
    max: 500,
    unit: '次',
    def: (env) => riskEnvNum(env, 'CSH_RISK_SITE_HITS', 6, 2, 500),
    hint: '全站代理扫描/探测在统计窗口内达到该次数即封禁。',
  },
  {
    key: 'riskSiteCriticalHits',
    group: 'risk',
    label: '凭据文件快速封禁阈值',
    type: 'num',
    min: 1,
    max: 20,
    unit: '个路径',
    def: (env) => riskEnvNum(env, 'CSH_RISK_SITE_CRITICAL_HITS', 2, 1, 20),
    hint: '同一 IP 请求不同凭据/密钥文件（.aws、.git、.env、.npmrc 等）达到该数量即快速封禁。',
  },
  {
    key: 'riskWebBan',
    group: 'risk',
    label: '主站 web 联动封禁',
    type: 'bool',
    def: (env) => riskEnvFlag(env, 'CSH_RISK_WEB_BAN', true),
    hint: '主站扫描器探测、敏感路径与 444 断连达到阈值时封禁。',
  },
  {
    key: 'riskWebHits',
    group: 'risk',
    label: '主站失败次数阈值',
    type: 'num',
    min: 2,
    max: 500,
    unit: '次',
    def: (env) => riskEnvNum(env, 'CSH_RISK_WEB_HITS', 6, 2, 500),
    hint: '主站扫描/探测在统计窗口内达到该次数即封禁。',
  },
  {
    key: 'riskWwwBan',
    group: 'risk',
    label: '官网 www 联动封禁',
    type: 'bool',
    def: (env) => riskEnvFlag(env, 'CSH_RISK_WWW_BAN', true),
    hint: '官网扫描器探测与敏感路径达到阈值时封禁。',
  },
  {
    key: 'riskWwwHits',
    group: 'risk',
    label: '官网失败次数阈值',
    type: 'num',
    min: 2,
    max: 500,
    unit: '次',
    def: (env) => riskEnvNum(env, 'CSH_RISK_WWW_HITS', 6, 2, 500),
    hint: '官网扫描/探测在统计窗口内达到该次数即封禁。',
  },
  {
    key: 'riskMode',
    group: 'risk',
    label: '防护模式',
    type: 'num',
    min: 0,
    max: 2,
    def: () => 1,
    hint: '0 = 仅记录（只打分不自动封禁）；1 = 正常接管；2 = 高敏（阈值收紧，仍保留白名单与爬虫放行）。',
  },

  { key: 'riskSshMode', group: 'risk', label: 'SSH 面模式', type: 'num', min: 0, max: 2, def: () => 1, hint: '0 仅记录 / 1 正常接管 / 2 高敏' },
  { key: 'riskOssMode', group: 'risk', label: 'OSS 面模式', type: 'num', min: 0, max: 2, def: () => 1, hint: '0 仅记录 / 1 正常接管 / 2 高敏' },
  { key: 'riskDlMode', group: 'risk', label: '下载面模式', type: 'num', min: 0, max: 2, def: () => 1, hint: '0 仅记录 / 1 正常接管 / 2 高敏' },
  { key: 'riskMirrorMode', group: 'risk', label: '镜像面模式', type: 'num', min: 0, max: 2, def: () => 1, hint: '0 仅记录 / 1 正常接管 / 2 高敏' },
  { key: 'riskSiteMode', group: 'risk', label: '全站面模式', type: 'num', min: 0, max: 2, def: () => 1, hint: '0 仅记录 / 1 正常接管 / 2 高敏' },
  { key: 'riskWebMode', group: 'risk', label: '主站面模式', type: 'num', min: 0, max: 2, def: () => 1, hint: '0 仅记录 / 1 正常接管 / 2 高敏' },
  { key: 'riskWwwMode', group: 'risk', label: '官网面模式', type: 'num', min: 0, max: 2, def: () => 1, hint: '0 仅记录 / 1 正常接管 / 2 高敏' },
  { key: 'riskGeneralMode', group: 'risk', label: '通用端口模式', type: 'num', min: 0, max: 2, def: () => 1, hint: '0 仅记录 / 1 正常接管 / 2 高敏；覆盖 RDP、FRP、AstrBot 等非 SSH/下载的通用对外端口。' },
  { key: 'riskGeneralBan', group: 'risk', label: '通用端口联动封禁', type: 'bool', def: (e) => riskEnvFlag(e, 'CSH_RISK_GENERAL_BAN', true), hint: '通用端口的扫描/爆破证据达到阈值时封禁来源 IP。' },
  { key: 'riskGeneralHits', group: 'risk', label: '通用端口命中阈值', type: 'num', min: 2, max: 500, unit: '次', def: (e) => riskEnvNum(e, 'CSH_RISK_GENERAL_HITS', 8, 2, 500), hint: '统计窗口内该来源在通用端口的探测/失败次数达到该值即封禁。' },
  { key: 'riskGeneralBanMin', group: 'risk', label: '通用端口封禁时长', type: 'num', min: 1, max: 1440, unit: '分钟', def: (e) => riskEnvNum(e, 'CSH_RISK_GENERAL_MIN', 60, 1, 1440), hint: '通用端口封禁的基础时长。' },
  { key: 'riskCoordBan', group: 'risk', label: '协同探测联动封禁', type: 'bool', def: (env) => riskEnvFlag(env, 'CSH_RISK_COORD_BAN', true), hint: '多个来源在 20 分钟内使用高度相似的探测路径与 UA 时，整组拒绝。' },
  { key: 'riskCoordIps', group: 'risk', label: '协同封禁最少来源数', type: 'num', min: 3, max: 10, unit: '个', def: (env) => riskEnvNum(env, 'CSH_RISK_COORD_IPS', 3, 3, 10), hint: '至少这么多不同 IP 共享同一组探测路径才触发。' },
  { key: 'riskCoordPaths', group: 'risk', label: '协同封禁最少路径数', type: 'num', min: 3, max: 12, unit: '个', def: (env) => riskEnvNum(env, 'CSH_RISK_COORD_PATHS', 4, 3, 12), hint: '同一组探测路径至少包含这么多条敏感路径。' },
  { key: 'riskCoordMin', group: 'risk', label: '协同封禁时长', type: 'num', min: 5, max: 1440, unit: '分钟', def: (env) => riskEnvNum(env, 'CSH_RISK_COORD_MIN', 60, 5, 1440), hint: '命中协同探测时每个来源的基础封禁时长。' },
  {
    key: 'riskDeviceLink',
    group: 'risk',
    label: '封禁联动设备码',
    type: 'bool',
    def: (env) => riskEnvFlag(env, 'CSH_RISK_DEVICE_LINK', true),
    hint: '已登记设备随 IP 一起被封禁；只在事件带设备码且该设备已登记时生效。',
  },
  {
    key: 'riskLearnOn',
    group: 'risk',
    label: '自学习',
    type: 'bool',
    def: (env) => riskEnvFlag(env, 'CSH_RISK_LEARN', true),
    hint: '用人工标注与高置信自动样本做增量更新，带锚点守卫与版本回滚。',
  },
  {
    key: 'riskLearnMin',
    group: 'risk',
    label: '自动学习最少新增标注',
    type: 'num',
    min: 5,
    max: 500,
    unit: '条',
    def: (env) => riskEnvNum(env, 'CSH_RISK_LEARN_MIN', 20, 5, 500),
    hint: '新增标注达到该数量后，下次巡检触发一次自动学习；手动学习不受限制。',
  },
  {
    key: 'riskLearnIntervalMin',
    group: 'risk',
    label: '自动学习检查周期',
    type: 'num',
    min: 1,
    max: 1440,
    unit: '分钟',
    def: (env) => riskEnvNum(env, 'CSH_RISK_LEARN_INTERVAL_MIN', 5, 1, 1440),
    hint: '每隔 N 分钟检查一次待学习样本；达到样本阈值且距离上次训练超过最小间隔时才训练。',
  },
]

/**
 * 只读一次存储，请求结束随 env 一起丢弃。这样后台改完参数，下一个请求就生效，
 */
const SETTINGS_MEMO_KEY = '__settingsMemo'

function settingField(key) {
  return SETTING_FIELDS.find((f) => f.key === key) || null
}

function settingsDefaults(env) {
  const out = {}
  for (const f of SETTING_FIELDS) {
    try {
      out[f.key] = f.def(env || {})
    } catch {
      out[f.key] = null
    }
  }
  return out
}

/** 把后台传来的原始值收敛到字段定义上：类型、范围、选项都要过。 */
function settingCoerce(field, raw) {
  if (field.type === 'bool') {
    if (raw === true || raw === 'true' || raw === 1 || raw === '1') return { ok: true, value: true }
    if (raw === false || raw === 'false' || raw === 0 || raw === '0') return { ok: true, value: false }
    return { ok: false, error: '只能是开或关' }
  }
  if (field.type === 'num') {
    const n = Number(raw)
    if (!Number.isFinite(n)) return { ok: false, error: '需要一个数字' }
    const v = Math.round(n * 1000) / 1000
    if (field.min !== undefined && v < field.min) return { ok: false, error: `不能小于 ${field.min}` }
    if (field.max !== undefined && v > field.max) return { ok: false, error: `不能大于 ${field.max}` }
    return { ok: true, value: v }
  }
  if (field.type === 'enum') {
    const s = String(raw ?? '').trim().toLowerCase()
    if (!Array.isArray(field.options) || !field.options.includes(s)) {
      return { ok: false, error: '取值不在允许范围内' }
    }
    return { ok: true, value: s }
  }
  if (field.type === 'ips') {
    const s = String(raw ?? '').trim()
    if (s.length > 512) return { ok: false, error: 'IP 列表太长了' }
    const parts = s.split(',').map((x) => x.trim()).filter(Boolean)
    for (const part of parts) {
      const [base, bits] = part.split('/')
      if (bits === undefined) {
        if (riskIpv4Int(part) != null) continue
        if (/^[0-9a-fA-F:.]{3,64}$/.test(part) && part.includes(':')) continue
        return { ok: false, error: `IP 格式不正确：${part.slice(0, 32)}` }
      }
      const n = Number(bits)
      if (riskIpv4Int(base) == null || !Number.isInteger(n) || n < 0 || n > 32) {
        return { ok: false, error: `CIDR 格式不正确：${part.slice(0, 32)}` }
      }
    }
    return { ok: true, value: parts.join(',') }
  }
  const s = String(raw ?? '').trim()
  if (s.length > 64) return { ok: false, error: '太长了' }
  if (field.type === 'iso') {
    if (!s) return { ok: true, value: '' }
    const t = Date.parse(s)
    if (!Number.isFinite(t)) return { ok: false, error: '需要形如 2026-12-02T00:00:00Z 的时间' }
    return { ok: true, value: new Date(t).toISOString() }
  }
  return { ok: true, value: s }
}

/** 读一次存储并算出生效值；同一次请求内复用。 */
async function settingsBundle(env) {
  const now = Date.now()
  const memo = env && env[SETTINGS_MEMO_KEY]
  if (memo && memo.values && now - memo.at < SETTINGS_CACHE_MS) return memo

  const defaults = settingsDefaults(env)
  let stored
  if (settingsIsolateCache && now - settingsIsolateCache.at < SETTINGS_ISOLATE_MS) {
    stored = settingsIsolateCache.stored
  } else {
    stored = null
    try {
      const kv = await gateKv()
      if (kv) stored = await kvJson(kv, SETTINGS_KEY)
    } catch {}
    settingsIsolateCache = { at: now, stored }
  }
  const raw = stored && stored.v && typeof stored.v === 'object' ? stored.v : {}
  const overrides = {}
  const values = Object.assign({}, defaults)
  for (const key of Object.keys(raw)) {
    const field = settingField(key)
    if (!field) continue
    const out = settingCoerce(field, raw[key])
    if (!out.ok) continue
    overrides[key] = out.value
    values[key] = out.value
  }
  const bundle = {
    at: now,
    values,
    defaults,
    overrides,
    meta: stored ? { at: Number(stored.at) || 0, by: String(stored.by || '') } : null,
  }
  if (env && typeof env === 'object') {
    try {
      Object.defineProperty(env, SETTINGS_MEMO_KEY, {
        value: bundle,
        writable: true,
        configurable: true,
        enumerable: false,
      })
    } catch {}
  }
  return bundle
}

/** 最常用的入口：只要生效值。 */
async function settingsOf(env) {
  const bundle = await settingsBundle(env)
  return bundle.values || {}
}

async function registryHas(env, key) {
  const out = await registryOp(env, { op: 'file-get', key })
  if (out === null) return null
  const f = out.file
  return !!(f && !f.deleted)
}

async function submitterIdOf(data) {
  const raw = String((data && (data._设备 || data.fp)) || '').trim()
  if (raw.length < 8 || raw.length > 256) return ''
  return (await sha256Hex(raw)).slice(0, 16)
}

/**
 * 待审计数走 GitHub search 接口，限额只有 30 次/分钟。投稿重试、重复提交都会打同一份查询，
 * 结果在 1 分钟内不会变，缓一下能省掉大部分调用。失败不缓存，避免把错误状态钉住。
 */
const PENDING_CACHE_MS = 60 * 1000
const PENDING_CACHE_MAX = 500
const pendingCache = new Map()

async function countPendingIssues(env, sid) {
  if (!sid) return -1

  const cached = pendingCache.get(sid)
  if (cached && Date.now() - cached.at < PENDING_CACHE_MS) return cached.n

  const q = `repo:${env.GITHUB_OWNER}/${env.GITHUB_REPO} is:issue is:open label:待审核 "csh-submitter:${sid}"`
  try {
    const res = await fetch(
      `https://api.github.com/search/issues?q=${encodeURIComponent(q)}&per_page=1`,
      { headers: githubHeaders(env) }
    )
    if (!res.ok) {
      console.error('pending search failed:', res.status)
      return -1
    }
    const j = await res.json()
    const n = Number(j && j.total_count)
    if (!Number.isFinite(n)) return -1
    if (pendingCache.size > PENDING_CACHE_MAX) pendingCache.clear()
    pendingCache.set(sid, { n, at: Date.now() })
    return n
  } catch (err) {
    console.error('pending search error:', err && err.message)
    return -1
  }
}

/** 后台是否显式改过这一项（改过就以后台为准，没改过保留旧的注册表配置语义）。 */
function settingOverridden(bundle, key) {
  return !!(bundle && bundle.overrides &&
    Object.prototype.hasOwnProperty.call(bundle.overrides, key))
}

/** 投稿三项限制的生效值：后台设置 → 旧的注册表配置 → 出厂默认。 */
async function submitLimits(env) {
  const cfg = await registryCfgGet(env)
  const bundle = await settingsBundle(env)
  return {
    requireSource: settingOverridden(bundle, 'submitRequireSource')
      ? !!bundle.overrides.submitRequireSource
      : pickBool(cfg && cfg.requireSource, env.SUBMIT_REQUIRE_SOURCE, SUBMIT_REQUIRE_SOURCE),
    maxPending: settingOverridden(bundle, 'submitMaxPending')
      ? Number(bundle.overrides.submitMaxPending)
      : pickNum(cfg && cfg.maxPending, env.SUBMIT_MAX_PENDING, SUBMIT_MAX_PENDING),
    maxPerDay: settingOverridden(bundle, 'submitMaxPerDay')
      ? Number(bundle.overrides.submitMaxPerDay)
      : pickNum(cfg && cfg.maxPerDay, env.SUBMIT_MAX_PER_DAY, SUBMIT_MAX_PER_DAY),
  }
}

async function submitGate(env, data, sid) {
  const { requireSource, maxPending, maxPerDay } = await submitLimits(env)

  if (requireSource) {
    const hasUpload = collectOssKeys(data).some((k) => /^upload\//.test(k))
    const hasGithub = !!String(data.github || '').trim()
    if (!hasUpload && !hasGithub) {
      // 也没有可上传的安装包，只能给官网下载页 / 应用商店。原先一律拒收，
      //   ① 填了可辨认的官方来源（官网或 store 字段）；
      //    可达性由维护者在审核 Issue 时人工确认，服务端探测会拖慢提交且易误判。
      const hasWebsite = !!String(data.website || '').trim()
      const hasStore = !!String(data.store || '').trim()
      const downloads = Array.isArray(data.downloads) ? data.downloads : []
      const hasExternalLink = downloads.some((item) => {
        const url = String((item && item.url) || '').trim()
        if (!/^https?:\/\//i.test(url)) return false
        try {
          new URL(url)
          return true
        } catch {
          return false
        }
      })

      if (!hasWebsite && !hasStore && !hasExternalLink) {
        return {
          ok: false,
          status: 403,
          error:
            '这条投稿没有任何来源：请至少填写「官方网站」或「应用商店链接」，' +
            '并在下载项里给出一条下载地址（官网下载页 / 网盘 / 直链均可）。' +
            '如果软件有公开仓库，填 GitHub 仓库会更方便审核。',
        }
      }
    }
  }

  if (!sid) return { ok: true }

  if (maxPerDay > 0) {
    const tick = await registryOp(env, { op: 'submit-tick', sid })
    if (tick && tick.ok && Number(tick.used) > maxPerDay) {
      return {
        ok: false,
        status: 429,
        error: `提交太频繁：同一台设备 24 小时内最多提交 ${maxPerDay} 次，请稍后再试。`,
      }
    }
  }

  if (maxPending > 0) {
    const n = await countPendingIssues(env, sid)
    if (n >= 0 && n >= maxPending) {
      return {
        ok: false,
        status: 429,
        error: `你还有 ${n} 条投稿在等待审核（上限 ${maxPending} 条），请等管理员处理完再提交新的。`,
      }
    }
  }

  return { ok: true }
}

async function signGate(env, src, bytes) {
  if (!env.DL_GATE) return { allowed: true }
  const S = await settingsOf(env)
  try {
    const id = env.DL_GATE.idFromName('__sign__')
    const res = await env.DL_GATE.get(id).fetch('https://dl-gate/sign-check', {
      method: 'POST',
      body: JSON.stringify({


        op: 'sign-check',
        ip: src,
        bytes: Math.max(0, Number(bytes) || 0),

        perIp: pickNum(null, S.signPerIpPerDay, SIGN_PER_IP_PER_DAY),
        perDay: pickNum(null, S.signGlobalPerDay, SIGN_GLOBAL_PER_DAY),
        bytesPerDay: pickNum(
          null,
          gbToBytes(S.signGlobalGbPerDay),
          SIGN_GLOBAL_BYTES_PER_DAY
        ),
      }),
    })
    const out = await res.json()
    if (out && out.allowed === false) {
      return {
        allowed: false,
        scope: out.scope || 'global',
        message:
          out.scope === 'ip'
            ? '上传请求过于频繁，请稍后再试。'
            : '今天的上传配额已用完，请明天再试，或改用官网 / GitHub 外链。',
      }
    }
    return { allowed: true }
  } catch (err) {
    console.error('sign gate error:', err && err.message)
    return { allowed: true }
  }
}

async function handleOssSign(request, env, ctx) {
  let data
  try {
    data = await request.json()
  } catch {
    return json({ error: '请求格式错误' }, 400, request, env)
  }

  if (!env.OSS_BUCKET || !env.OSS_ACCESS_KEY_ID || !env.OSS_ACCESS_KEY_SECRET) {
    return json({ error: '上传服务未配置' }, 503, request, env)
  }

  const purpose = String(data?.purpose || '')
  const isIcon = purpose === 'icon'
  const isPreview = purpose === PREVIEW_PREFIX
  const size = Number(data?.size)
  if (!Number.isFinite(size) || size <= 0) {
    return json({ error: '缺少文件大小' }, 400, request, env)
  }


  const sizeLimit = isPreview ? PREVIEW_MAX_BYTES : (isIcon ? ICON_SIGN_MAX_BYTES : OSS_MAX_BYTES)
  if (size > sizeLimit) {
    return json({ error: isPreview ? '预览图太大' : (isIcon ? '图标文件太大' : '文件太大') }, 413, request, env)
  }

  const rawType = String(data?.contentType || '').trim().toLowerCase().split(';')[0].trim()
  const contentType = CONTENT_TYPE_RE.test(rawType) ? rawType : DEFAULT_CONTENT_TYPE
  // 防止把 SVG/HTML 伪装成 image/png 上传。
  if (isPreview && !PREVIEW_SIGN_TYPES.has(contentType)) {
    return json({ error: '预览图只支持 PNG / JPEG / WebP / GIF / BMP' }, 415, request, env)
  }

  const src = (await sha256Hex(reqIp(request))).slice(0, 24)
  const gate = await signGate(env, src, size)
  if (!gate.allowed) {
    return json({ error: gate.message, scope: gate.scope }, 429, request, env)
  }


  const now = new Date()
  const stamp = `${now.getUTCFullYear()}${pad2(now.getUTCMonth() + 1)}${pad2(now.getUTCDate())}`
  const uniq = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`

  const prefix = isPreview ? PREVIEW_PREFIX : (isIcon ? ICON_PREFIX : String(env.OSS_PREFIX || 'upload').replace(/^\/+|\/+$/g, ''))
  const key = `${prefix}/${stamp.slice(0, 4)}/${stamp.slice(4, 6)}/${uniq}-${ossSafeName(data?.name)}`



  const fph = data?.fp ? (await sha256Hex(String(data.fp))).slice(0, 16) : ''
  const regTask = registryPut(env, {
    key,
    size,
    name: ossSafeName(data?.name),
    ctype: contentType,
    origin: isPreview ? PREVIEW_PREFIX : (isIcon ? ICON_PREFIX : 'file'),
    fph,
    ts: Date.now(),
    deleted: 0,
  })

  if (ctx) ctx.waitUntil(regTask)
  else await regTask

  try {
    const signed = await ossPresignPut(env, key, contentType, OSS_SIGN_TTL)
    // POST Policy 把实际大小硬绑在声明值以内；PUT 仅作旧客户端兼容。
    let post = null
    try {
      post = await ossPresignPost(env, key, contentType, Math.min(size, sizeLimit), OSS_SIGN_TTL)
    } catch (err) {
      console.error('oss post policy error:', err && err.message)
    }
    return json(
      {
        success: true,
        uploadMode: post ? 'post' : 'put',
        url: signed.url,
        post,
        publicUrl: signed.publicUrl,
        key,
        contentType,
        expiresIn: OSS_SIGN_TTL,
        maxBytes: sizeLimit,


        orphanMinutes: isPreview ? PREVIEW_ORPHAN_MINUTES : await gcOrphanMinutes(env),
      },
      200,
      request,
      env
    )
  } catch (err) {
    console.error('oss sign error:', err && err.message)
    return json({ error: '签发上传地址失败' }, 500, request, env)
  }
}

const MIRROR_SIGN_HOST = 'download.classsoftwarehub.cn'

function isGithubFileUrl(raw) {
  let parsed
  try {
    parsed = new URL(raw)
  } catch {
    return false
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false
  const host = parsed.hostname.toLowerCase()
  if (host === 'github.com' || host === 'www.github.com') {
    return /^\/[^/]+\/[^/]+\/(releases\/download|archive)\//.test(parsed.pathname)
  }
  return (
    host === 'objects.githubusercontent.com' ||
    host === 'github-releases.githubusercontent.com' ||
    host === 'codeload.github.com' ||
    host === 'raw.githubusercontent.com'
  )
}

async function handleMirrorSign(request, env) {
  if (!env.SIGN_API_KEY) {
    return json({ error: '加速服务未配置' }, 503, request, env)
  }

  const target = (new URL(request.url).searchParams.get('url') || '').trim()
  if (!isGithubFileUrl(target)) {
    return json({ error: '仅支持 GitHub 文件直链' }, 400, request, env)
  }

  const srcIp = clientIpOf(request)
  if (env.DL_GATE) {
    try {
      const src = (await sha256Hex(srcIp)).slice(0, 24)
      const id = env.DL_GATE.idFromName('__mirror__')
      const res = await env.DL_GATE.get(id).fetch('https://dl-gate/mirror-check', {
        method: 'POST',
        body: JSON.stringify({ op: 'mirror-check', ip: src }),
      })
      const gate = await res.json()
      if (gate && gate.allowed === false) {
        console.warn(`mirror-sign rate limited ip=${src} scope=${gate.scope}`)
        return json(
          {
            error: gate.scope === 'ip'
              ? '加速链接申请过于频繁，请稍后再试。'
              : '今天的加速链接配额已用完，请明天再试。',
            scope: gate.scope,
            used: gate.used,
            limit: gate.limit,
          },
          429,
          request,
          env
        )
      }
    } catch (err) {
      console.error('mirror sign gate error:', err && err.message)
    }
  }

  try {
    const res = await fetch(
      `https://${MIRROR_SIGN_HOST}/sign?url=${encodeURIComponent(target)}${srcIp ? `&ip=${encodeURIComponent(srcIp)}` : ''}`,
      {
        headers: {
          'X-Api-Key': env.SIGN_API_KEY,
          'User-Agent': 'classsoftwarehub-worker',
        },
      }
    )
    if (!res.ok) {
      console.error('mirror sign error:', res.status, (await res.text()).slice(0, 200))
      return json({ error: '签发加速链接失败' }, 502, request, env)
    }
    const data = await res.json()
    if (!data || !data.url) {
      return json({ error: '签发加速链接失败' }, 502, request, env)
    }
    return json(
      {
        success: true,
        url: data.url,
        expiresAt: typeof data.expiresAt === 'number' ? data.expiresAt : null,
        ttl: typeof data.ttl === 'number' ? data.ttl : null,
      },
      200,
      request,
      env
    )
  } catch (err) {
    console.error('mirror sign error:', err && err.message)
    return json({ error: '签发加速链接失败' }, 502, request, env)
  }
}


const EMBED_SIGN_HOST = 'gh.classsoftwarehub.cn:8083'
const EMBED_LAUNCH_TTL_MS = 120000
const EMBED_GRANT_TTL_MS = 15 * 60 * 1000
const embedSignHits = new Map()

function embedRepoOk(raw) {
  const repo = String(raw || '').trim()
  if (!repo || repo.length > 220) return ''
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) return ''
  const [owner, name] = repo.split('/')
  if (!owner || !name || owner === '.' || owner === '..' || name === '.' || name === '..') return ''
  if (owner.endsWith('.git') || name.endsWith('.git')) return ''
  return `${owner}/${name}`
}

function b64urlBytes(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf)
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function embedRateOk(ip) {
  const now = Date.now()
  let e = embedSignHits.get(ip)
  if (!e || e.reset < now) {
    e = { n: 0, reset: now + 60000 }
    embedSignHits.set(ip, e)
  }
  if (embedSignHits.size > 5000) {
    for (const [k, v] of embedSignHits) if (v.reset < now) embedSignHits.delete(k)
  }
  e.n += 1
  return e.n <= 12
}

async function handleEmbedSign(request, env) {
  if (!env.EMBED_SECRET) {
    return json({ error: '内嵌签名未配置' }, 503, request, env)
  }
  const sp = new URL(request.url).searchParams
  const rawUrl = (sp.get('url') || '').trim()
  let repo = ''
  let path = ''
  let q = ''
  if (rawUrl) {
    let u
    try { u = new URL(rawUrl) } catch { return json({ error: 'GitHub 页面地址不合法' }, 400, request, env) }
    const host = u.hostname.toLowerCase()
    if (u.protocol !== 'https:' || (host !== 'github.com' && host !== 'www.github.com') || u.username || u.password || u.port) {
      return json({ error: '仅支持 https://github.com 页面' }, 400, request, env)
    }
    const seg = u.pathname.split('/').filter(Boolean)
    if (seg.length < 2) return json({ error: 'GitHub 页面需包含 owner/repo' }, 400, request, env)
    repo = embedRepoOk(`${seg[0]}/${seg[1]}`)
    path = u.pathname
    q = u.search
  } else {
    repo = embedRepoOk(sp.get('repo'))
    path = repo ? `/${repo}` : ''
  }
  if (!repo || !path || path.length > 1200 || q.length > 600) {
    return json({ error: '仅支持 owner/repo 形式的 GitHub 仓库页面' }, 400, request, env)
  }
  if (!path.startsWith(`/${repo}`) || path.includes(String.fromCharCode(92)) || path.split('/').some((x) => x === '.' || x === '..') || /%(?:2e|2f|5c)/i.test(path) || /[ -]/.test(path) || /[ -]/.test(q)) {
    return json({ error: 'GitHub 页面路径不合法' }, 400, request, env)
  }

  const ip = clientIpOf(request)
  if (!embedRateOk(ip)) {
    return json({ error: '打开过于频繁，请稍后再试' }, 429, request, env)
  }

  const jtiBytes = crypto.getRandomValues(new Uint8Array(12))
  const uaFp = (await sha256Hex(String(request.headers.get('user-agent') || ''))).slice(0, 24)
  const claim = {
    v: 1,
    typ: 'launch',
    mode: 'root',
    repo,
    path,
    q,
    ua: uaFp,
    exp: Date.now() + EMBED_LAUNCH_TTL_MS,
    jti: b64urlBytes(jtiBytes),
  }
  const payload = b64urlBytes(textEncoder.encode(JSON.stringify(claim)))
  const keyBytes = textEncoder.encode(String(env.EMBED_SECRET))
  const sig = b64urlBytes(await hmacSha256(keyBytes, payload))
  const token = `${payload}.${sig}`
  const url = `https://${EMBED_SIGN_HOST}/_embed_auth?t=${encodeURIComponent(token)}`
  console.log(`embed-sign repo=${repo} ip=${ip}`)
  const res = json(
    { success: true, url, repo, path, launchExpiresAt: claim.exp, grantExpiresAt: Date.now() + EMBED_GRANT_TTL_MS },
    200,
    request,
    env
  )
  res.headers.set('Cache-Control', 'no-store')
  return res
}

function getOrigin(request, env) {
  const raw = (env.ALLOWED_ORIGIN || '').trim()
  if (!raw) return '*'

  const list = raw.split(',').map(s => s.trim()).filter(Boolean)
  if (list.includes('*')) return '*'

  const origin = request.headers.get('Origin') || ''
  return list.includes(origin) ? origin : ''
}

function corsHeaders(request, env) {
  const origin = getOrigin(request, env)
  const headers = {
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers':
      'Content-Type, X-CSH-Device, X-CSH-Did, X-CSH-Build, X-CSH-Sig, X-CSH-Lic, X-Purge-Token',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin',
  }
  if (origin) headers['Access-Control-Allow-Origin'] = origin
  return headers
}

function json(data, status, request, env) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', ...corsHeaders(request, env) },
  })
}

function toBase64(str) {
  const bytes = new TextEncoder().encode(str)
  let binary = ''
  for (const b of bytes) binary += String.fromCharCode(b)
  return btoa(binary)
}

function encodePath(path) {
  return path.split('/').map(encodeURIComponent).join('/')
}

function githubHeaders(env) {
  return {
    Authorization: `Bearer ${env.GITHUB_TOKEN}`,
    Accept: 'application/vnd.github+json',
    'User-Agent': 'classsoftwarehub-worker',
    'X-GitHub-Api-Version': '2022-11-28',
  }
}

const ID_RE = /^[a-z0-9][a-z0-9-]*$/

const ALLOWED_URL_SCHEMES = new Set(['http', 'https', 'oss', 'ms-windows-store'])

function urlSchemeOk(url) {
  const m = /^([a-z][a-z0-9+.-]*):/i.exec(String(url).trim())
  if (!m) return true
  return ALLOWED_URL_SCHEMES.has(m[1].toLowerCase())
}

function validate(d) {
  const errors = []

  if (!d.id || !ID_RE.test(d.id)) errors.push('id 只能用小写英文、数字、短横线，且以字母或数字开头')
  if (d.id && d.id.length > 60) errors.push('id 太长')
  if (!d.name) errors.push('缺少软件名称')
  if (!d.category) errors.push('缺少分类')
  if (d.category && !CATEGORIES.includes(d.category)) errors.push('分类不合法')
  if (!d.tagline) errors.push('缺少一句话简介')
  if (!d.description) errors.push('缺少详细介绍')

  if (d.downloads && !Array.isArray(d.downloads)) errors.push('downloads 必须是数组')


  if (Array.isArray(d.downloads) && d.downloads.length > MAX_DOWNLOADS_PER_APP) {
    errors.push(`下载项最多 ${MAX_DOWNLOADS_PER_APP} 个，更多版本请在详情里给官网或 GitHub Releases 链接`)
  }
  if (d.previews !== undefined) {
    const previews = normalizePreviews(d.previews)
    if (!previews.ok) errors.push(previews.error)
  }
  if (d.name && String(d.name).length > 120) errors.push('软件名称太长（最多 120 字）')
  if (d.tagline && String(d.tagline).length > 300) errors.push('一句话简介太长（最多 300 字）')
  if (d.description && String(d.description).length > 8000) errors.push('详细介绍太长（最多 8000 字）')

  for (const key of ['icon', 'website', 'github', 'store']) {
    if (d[key] && typeof d[key] === 'string' && !/^https?:\/\//.test(d[key])) {
      errors.push(`${key} 必须以 http:// 或 https:// 开头`)
    }
  }


  if (Array.isArray(d.downloads)) {
    d.downloads.forEach((item, i) => {
      const url = item && typeof item.url === 'string' ? item.url.trim() : ''
      if (url && !urlSchemeOk(url)) {
        errors.push(`第 ${i + 1} 个下载项的地址协议不受支持（只允许 http(s):// 或 oss://）`)
      }
    })
  }

  if (d.platforms !== undefined && d.platforms !== null) {
    if (!Array.isArray(d.platforms)) {
      errors.push('platforms 必须是数组')
    } else if (d.platforms.length > MAX_PLATFORMS_PER_APP) {
      errors.push(`platforms 最多 ${MAX_PLATFORMS_PER_APP} 个`)
    } else {
      for (const key of d.platforms) {
        const k = typeof key === 'string' ? key.trim().toLowerCase() : ''
        if (!PLATFORM_KEY_RE.test(k)) {
          errors.push(`platforms 含非法平台标识：${String(key).slice(0, 20)}`)
          break
        }
      }
    }
  }

  if (d._系统版本 !== undefined && d._系统版本 !== null) {
    if (typeof d._系统版本 !== 'object' || Array.isArray(d._系统版本)) {
      errors.push('_系统版本 格式不正确')
    } else {
      for (const [pk, versions] of Object.entries(d._系统版本)) {
        if (!PLATFORM_KEY_RE.test(String(pk).trim().toLowerCase()) ||
            !Array.isArray(versions) || versions.length > MAX_VERSIONS_PER_PLATFORM) {
          errors.push('_系统版本 格式不正确')
          break
        }
        if (versions.some((v) => !PLATFORM_KEY_RE.test(typeof v === 'string' ? v.trim().toLowerCase() : ''))) {
          errors.push('_系统版本 含非法版本标识')
          break
        }
      }
    }
  }

  return errors
}

async function handleSubmit(request, env) {
  let data
  try {
    data = await request.json()
  } catch {
    return json({ error: '请求格式错误' }, 400, request, env)
  }

  const errors = validate(data)
  if (errors.length) return json({ error: errors.join('；') }, 400, request, env)


  // sid 由客户端字段派生，删掉 _设备 就能让限额整体失效。缺失时退回可信 IP 摘要，
  const sid =
    (await submitterIdOf(data)) ||
    (await submitterIdOf({ fp: `ip:${reqIp(request)}` }))
  const gate = await submitGate(env, data, sid)
  if (!gate.ok) return json({ error: gate.error }, gate.status, request, env)




  {
    const sKv = await gateKv()
    const gMax = Math.max(0, Number(env.CSH_SUBMIT_GLOBAL_PER_DAY ?? 20))
    if (gMax > 0 && !(await globalDailyAllow(sKv, 'submit', gMax))) {
      return json({ error: '今日公共投稿名额已满，请明天再试。' }, 429, request, env)
    }
  }

  const referenced = [...new Set(collectOssKeys(data).filter((k) => /^(?:upload|preview)\//.test(k)))]
  const previewReferenced = referenced.filter((k) => k.startsWith(PREVIEW_PREFIX + '/'))
  const regMap = await registryGetMany(env, referenced)
  if (!regMap && previewReferenced.length) {
    return json({ error: '预览图登记表暂不可用，请稍后重试。' }, 503, request, env)
  }

  if (regMap) {
    const unknown = referenced.filter((k) => {
      const f = regMap[k]
      return !f || f.deleted || (k.startsWith(PREVIEW_PREFIX + '/') && String(f.origin) !== PREVIEW_PREFIX)
    })
    if (unknown.length) {
      return json(
        {
          error:
            '附件里有本站未登记的文件地址（可能已被自动清理，或不是由本站上传的）。' +
            '请重新在页面上传一次再提交。',
          invalid: unknown,
        },
        400,
        request,
        env
      )
    }
  }

  const gone = []
  const oversize = []
  if (referenced.length) {
    const probes = await mapLimit(referenced, 4, async (k) => {
      const isPreview = k.startsWith(PREVIEW_PREFIX + '/')
      try {
        const probe = await relayOpen(env, k, 'HEAD')
        if (!probe.reader) return isPreview ? { key: k, invalid: true, reason: 'HEAD 无响应' } : null
        try { probe.reader.releaseLock() } catch {}
        try { probe.socket.close() } catch {}
        if (probe.status === 404) return { key: k, gone: true }
        if (probe.status >= 200 && probe.status < 300) {
          // 与登记值/上限比对，超限对象立即删除，避免「签 1 字节传 2.5GB」。
          const actual = Number(probe.headers && probe.headers['content-length'])
          const rec = (regMap && regMap[k]) || null
          const declared = rec && Number.isFinite(Number(rec.size)) ? Number(rec.size) : 0
          if (isPreview) {
            // 预览图是公开资源，长度缺失/非有限值必须失败关闭，不能凭猜测放行。
            const checked = previewHeadCheck(probe.headers, rec)
            if (!checked.ok) return { key: k, invalid: true, ...checked }
          } else {
            const limit = rec && String(rec.origin) === ICON_PREFIX ? ICON_SIGN_MAX_BYTES : OSS_MAX_BYTES
            if (Number.isFinite(actual) && actual > 0 && (actual > limit || (declared > 0 && actual > declared))) {
              return { key: k, actual, declared, limit }
            }
          }
        } else if (isPreview) {
          return { key: k, invalid: true, reason: `预览图 HEAD HTTP ${probe.status}` }
        }
        return null
      } catch (err) {
        console.error('submit probe error:', err && err.message)
        return isPreview ? { key: k, invalid: true, reason: '预览图 HEAD 探测失败' } : null
      }
    })
    for (const p of probes) {
      if (!p) continue
      if (p.gone) gone.push(p.key)
      else oversize.push(p)
    }
    if (oversize.length) {
      for (const item of oversize) {
        // 仅清理已确认超限/不符的对象；网络异常或长度缺失不应误删上传内容。
        const purgeable = item.key.startsWith(PREVIEW_PREFIX + '/') ? item.purge === true : true
        if (!purgeable) continue
        try {
          await purgeOne(env, item.key)
        } catch (err) {
          console.error('oversize purge error:', err && err.message)
        }
      }
      return json(
        {
          error: '上传文件的实际大小与登记不符或超出上限，已拒绝；确认超限的对象已清理，请重新上传。',
          invalid: oversize,
        },
        413,
        request,
        env
      )
    }
    if (gone.length) {
      const mins = await gcOrphanMinutes(env)
      return json(
        {
          error: `附件已因长时间未提交被自动清理（上传后 ${mins} 分钟内需完成提交），请重新上传后再提交`,
          missing: gone,
        },
        409,
        request,
        env
      )
    }
  }

  const timestamp = Date.now()
  const filePath = `submissions/${data.id}-${timestamp}.json`
  const apiBase = `https://api.github.com/repos/${env.GITHUB_OWNER}/${env.GITHUB_REPO}/contents`
  const headers = githubHeaders(env)

  const appsPath = `软件数据/apps/${data.id}.json`
  const appsCheckRes = await fetch(
    `${apiBase}/${encodePath(appsPath)}?ref=${env.GITHUB_BRANCH}`,
    { headers }
  )
  const idAlreadyExists = appsCheckRes.ok

  const platforms = normalizePlatforms(data.platforms)
  if (platforms.length) {
    const known = await knownPlatformKeys(env)
    if (known) {
      const unknownKeys = platforms.filter((key) => !known.has(key))
      if (unknownKeys.length) {
        return json(
          { error: `platforms 含站点未定义的平台：${unknownKeys.join('、')}，请刷新页面后重新选择` },
          400,
          request,
          env
        )
      }
    }
  }

  const downloads = (data.downloads || [])
    .filter(x => x && x.url)
    .map(x => {
      const item = { platform: cleanText(x.platform, 120) }
      const note = cleanText(x.note, 500)
      if (note) item.note = note
      const sizeLabel = cleanText(x.size, 60)
      if (sizeLabel) item.size = sizeLabel



      const hash = typeof x.hash === 'string' ? x.hash.replace(/[^0-9a-f]/gi, '').toLowerCase() : ''
      if (hash) item.hash = hash
      const kind = typeof x.kind === 'string' ? x.kind.trim().toLowerCase() : ''
      if (DOWNLOAD_KINDS.includes(kind)) item.kind = kind
      item.url = cleanText(x.url, 1000)
      return item
    })

  const fileContent = {
    id: data.id,
    name: cleanText(data.name, 120),
    icon: cleanText(data.icon, 1000),
    category: data.category,
    tagline: cleanText(data.tagline, 300),
    description: cleanText(data.description, 8000),
    version: cleanText(data.version, 60),
    size: cleanText(data.size, 60),
    system: cleanText(data.system, 200),
    website: cleanText(data.website, 1000),
    github: cleanText(data.github, 1000),
    downloads,
    sort: typeof data.sort === 'number' ? data.sort : 99,
  }
  const previews = normalizePreviews(data.previews)
  if (previews.value !== null) fileContent.previews = previews.value
  const notice = cleanText(data.notice, 1000)
  if (notice) fileContent.notice = notice
  // platforms 原样进入站点数据（首页「系统」筛选用）；旧版投稿没有这个字段时不写
  if (platforms.length) fileContent.platforms = platforms
  const store = cleanText(data.store, 1000)
  if (store) fileContent.store = store
  const maintainerNote = cleanText(data.维护备注, 1000)
  if (maintainerNote) fileContent['维护备注'] = maintainerNote

  const submissionContent = {
    _提交时间: new Date(timestamp).toISOString(),
    _原始ID冲突: idAlreadyExists,
    ...fileContent,
  }



  if (sid) submissionContent._提交指纹 = sid











  const SUBMISSION_META_KEYS = new Set(['_联系方式', '_系统版本'])
  for (const key of Object.keys(data)) {
    if (!SUBMISSION_META_KEYS.has(key) || key in submissionContent) continue
    const value = data[key]
    if (typeof value === 'string') {
      const limit = key === '_联系方式' ? 4000 : 300
      const cleaned = cleanText(value, limit)
      if (cleaned) submissionContent[key] = cleaned
    } else if (typeof value === 'number' || typeof value === 'boolean') {
      submissionContent[key] = value
    } else if (key === '_系统版本') {
      const meta = sanitizePlatformMeta(value, platforms)
      if (meta) submissionContent[key] = meta
    }
  }

  const content = JSON.stringify(submissionContent, null, 2)

  const createRes = await fetch(`${apiBase}/${encodePath(filePath)}`, {
    method: 'PUT',
    headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      message: `submit: ${data.name} (${data.id})`,
      content: toBase64(content),
      branch: env.GITHUB_BRANCH,
    }),
  })

  if (!createRes.ok) {
    const errText = await createRes.text()
    console.error('GitHub API error:', createRes.status, errText)
    return json({ error: '提交失败，请稍后再试' }, 500, request, env)
  }





  try {
    const claimed = await registryClaim(env, collectOssKeys(fileContent))
    if (claimed && Array.isArray(claimed.claimed) && claimed.claimed.length) {
      console.log('claimed:', claimed.claimed.length)
    }
  } catch (err) {
    console.error('claim error:', err && err.message)
  }

  // 刚新增一条待审记录，把待审数缓存作废，避免同一分钟内的连投绕过上限。
  pendingCache.delete(sid)

  return json({
    success: true,
    message: idAlreadyExists
      ? '提交成功！该 ID 已存在，管理员审核后会处理。'
      : '提交成功！管理员审核通过后会自动上线。',
  }, 200, request, env)
}

async function handleEchoCave(request, env) {
  let data
  try {
    data = await request.json()
  } catch {
    return json({ error: '请求格式错误' }, 400, request, env)
  }

  const S = await settingsOf(env)
  const text = typeof data?.text === 'string' ? data.text.trim() : ''
  if (!text) return json({ error: '先写一句话再投稿吧。' }, 400, request, env)
  const maxLen = Math.max(20, Number(S.echoMaxLen) || ECHO_MAX_LEN)
  if (text.length > maxLen) {
    return json({ error: `字条太长啦，最多 ${maxLen} 个字。` }, 400, request, env)
  }

  const echoKv = await gateKv()
  const dailyMax = Number(S.echoMaxPerDay) || 0
  if (dailyMax > 0 && !(await ipDailyAllow(echoKv, 'echo', dailyMax, request))) {
    return json({ error: `今天已经投过 ${dailyMax} 条了，明天再来吧。` }, 429, request, env)
  }
  {
    const gMax = Math.max(0, Number(env.CSH_ECHO_GLOBAL_PER_DAY ?? 30))
    if (gMax > 0 && !(await globalDailyAllow(echoKv, 'echo', gMax))) {
      return json({ error: '今日公共字条名额已满，请明天再试。' }, 429, request, env)
    }
  }

  const apiBase = `https://api.github.com/repos/${env.GITHUB_OWNER}/${env.GITHUB_REPO}/contents`
  const headers = githubHeaders(env)


  const stamp = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`
  const filePath = `submissions/echo-${stamp}.json`
  const content =
    JSON.stringify(
      { _类型: ECHO_MARKER, text, _提交时间: new Date().toISOString() },
      null,
      2
    ) + '\n'

  const createRes = await fetch(`${apiBase}/${encodePath(filePath)}`, {
    method: 'PUT',
    headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      message: 'submit: 回声洞字条',
      content: toBase64(content),
      branch: env.GITHUB_BRANCH,
    }),
  })

  if (!createRes.ok) {
    console.error('echo draft error:', createRes.status, await createRes.text())
    return json({ error: '投稿失败，请稍后再试' }, 500, request, env)
  }

  return json(
    { success: true, message: '投稿成功！审核通过后会出现在回声洞里。' },
    200,
    request,
    env
  )
}

async function handleFeedback(request, env) {
  let data
  try {
    data = await request.json()
  } catch {
    return json({ error: '请求格式错误' }, 400, request, env)
  }

  const fbKv = await gateKv()
  const fbMax = Number((await settingsOf(env)).feedbackMaxPerDay) || 0
  if (fbMax > 0 && !(await ipDailyAllow(fbKv, 'fb', fbMax, request))) {
    return json({ error: `今天已经提交过 ${fbMax} 条反馈了，明天再来吧。` }, 429, request, env)
  }

  {
    const gMax = Math.max(0, Number(env.CSH_FEEDBACK_GLOBAL_PER_DAY ?? 80))
    if (gMax > 0 && !(await globalDailyAllow(fbKv, 'fb', gMax))) {
      return json({ error: '今日公共反馈名额已满，请明天再试。' }, 429, request, env)
    }
  }

  const str = (value) => (typeof value === 'string' ? value.trim() : '')
  const kind = str(data?.kind)
  const subKind = str(data?.subKind)
  const appId = str(data?.appId)

  const title = str(data?.title).replace(/\s+/g, ' ')
  const detail = str(data?.detail)
  const contact = str(data?.contact)

  if (!FEEDBACK_KINDS.includes(kind)) {
    return json({ error: '请选择反馈类型' }, 400, request, env)
  }
  if (kind === 'report' && !FEEDBACK_SUBKINDS.includes(subKind)) {
    return json({ error: '请选择问题类型' }, 400, request, env)
  }
  if (!title) return json({ error: '请填写标题' }, 400, request, env)
  if (title.length > FEEDBACK_TITLE_MAX) {
    return json({ error: `标题太长啦，最多 ${FEEDBACK_TITLE_MAX} 个字。` }, 400, request, env)
  }
  if (!detail) return json({ error: '请填写详细描述' }, 400, request, env)
  if (detail.length > FEEDBACK_DETAIL_MAX) {
    return json({ error: `描述太长啦，最多 ${FEEDBACK_DETAIL_MAX} 个字。` }, 400, request, env)
  }


  if (appId && !/^[a-z0-9-]{1,60}$/.test(appId)) {
    return json({ error: '涉及的软件 ID 不合法' }, 400, request, env)
  }
  if (contact.length > FEEDBACK_CONTACT_MAX) {
    return json({ error: '联系方式太长啦。' }, 400, request, env)
  }

  if (contact && !contact.startsWith(AGE_ARMOR_PREFIX)) {
    return json({ error: '联系方式必须先在本地加密后再提交' }, 400, request, env)
  }

  const draft = {
    _类型: '反馈',
    kind,
    subKind: kind === 'report' ? subKind : '',
    appId,
    title,
    detail,
  }
  if (contact) draft.contact = contact
  draft._提交时间 = new Date().toISOString()

  const apiBase = `https://api.github.com/repos/${env.GITHUB_OWNER}/${env.GITHUB_REPO}/contents`
  const headers = githubHeaders(env)
  const stamp = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`
  const filePath = `submissions/feedback-${stamp}.json`
  const content = JSON.stringify(draft, null, 2) + '\n'

  const createRes = await fetch(`${apiBase}/${encodePath(filePath)}`, {
    method: 'PUT',
    headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      message: `submit: 反馈 ${title.slice(0, 40)}`,
      content: toBase64(content),
      branch: env.GITHUB_BRANCH,
    }),
  })

  if (!createRes.ok) {
    console.error('feedback draft error:', createRes.status, await createRes.text())
    return json({ error: '提交失败，请稍后再试' }, 500, request, env)
  }

  return json(
    { success: true, message: '反馈已提交！会尽快出现在公开议题列表里。' },
    200,
    request,
    env
  )
}

function dlKeyOk(key) {
  if (typeof key !== 'string') return false
  if (key.length < 8 || key.length > 400) return false
  if (!DL_KEY_PREFIX.test(key)) return false
  if (key.includes('..') || key.includes('//')) return false
  if (/[\u0000-\u001f\u007f\\]/.test(key)) return false
  return true
}

function dlFileName(key, override) {
  const raw = (override && String(override)) || key.split('/').pop() || 'download'
  const clean = raw
    .replace(/^.*[\\/]/, '')
    .replace(/[\u0000-\u001f\u007f\\:*?"<>|]+/g, '_')
    .replace(/^\.+/, '')
    .trim()
  return clean || 'download'
}

async function dlTicketSig(env, exp, fpHash, key, mode) {
  const secret = textEncoder.encode(String(env.DL_SIGN_SECRET || ''))
  // mode 进签名：/api/dl 据此跳过不可用的上游。历史票据不带 m（等价 mode 为空），
  const payload = mode ? `${exp}|${fpHash}|${key}|${mode}` : `${exp}|${fpHash}|${key}`
  return toHex(await hmacSha256(secret, payload)).slice(0, 32)
}

function indexOfCrlfCrlf(buf) {
  for (let i = 3; i < buf.length; i++) {
    if (buf[i - 3] === 13 && buf[i - 2] === 10 && buf[i - 1] === 13 && buf[i] === 10) return i - 3
  }
  return -1
}

async function ossSignedUrl(env, method, key, extraQuery) {
  const bucket = String(env.OSS_BUCKET).trim()
  const region = String(env.OSS_REGION || 'cn-shanghai').trim()
  const endpoint = String(env.OSS_ENDPOINT || `oss-${region}.aliyuncs.com`).trim()
  const host = `${bucket}.${endpoint}`
  const now = new Date()
  const dateStr = `${now.getUTCFullYear()}${pad2(now.getUTCMonth() + 1)}${pad2(now.getUTCDate())}`
  const amzDate = `${dateStr}T${pad2(now.getUTCHours())}${pad2(now.getUTCMinutes())}${pad2(now.getUTCSeconds())}Z`
  const credentialScope = `${dateStr}/${region}/oss/aliyun_v4_request`
  const encKey = key.split('/').map(uriEncode).join('/')
  const canonicalUri = `/${bucket}/${encKey}`
  const query = Object.assign({
    'x-oss-additional-headers': 'host',
    'x-oss-credential': `${env.OSS_ACCESS_KEY_ID}/${credentialScope}`,
    'x-oss-date': amzDate,
    'x-oss-expires': '900',
    'x-oss-signature-version': OSS_ALGO,
  }, extraQuery || {})
  const canonicalQuery = Object.keys(query)
    .sort()
    .map((k) => `${uriEncode(k)}=${uriEncode(query[k])}`)
    .join('&')
  const canonicalHeaders = `host:${host}\n`
  const canonicalRequest = [method, canonicalUri, canonicalQuery, canonicalHeaders, 'host', 'UNSIGNED-PAYLOAD'].join('\n')
  const stringToSign = [OSS_ALGO, amzDate, credentialScope, await sha256Hex(canonicalRequest)].join('\n')
  const secretBytes = textEncoder.encode(`aliyun_v4${env.OSS_ACCESS_KEY_SECRET}`)
  const kDate = await hmacSha256(secretBytes, dateStr)
  const kRegion = await hmacSha256(kDate, region)
  const kService = await hmacSha256(kRegion, 'oss')
  const kSigning = await hmacSha256(kService, 'aliyun_v4_request')
  const signature = toHex(await hmacSha256(kSigning, stringToSign))
  return `https://${host}/${encKey}?${canonicalQuery}&x-oss-signature=${signature}`
}

function relayHttpBase(env) {
  const host = String(env.RELAY_HOST || '').trim()
  const token = String(env.RELAY_TOKEN || '')
  if (!host || !token) return null
  const scheme = String(env.RELAY_SCHEME || 'http').trim() || 'http'
  const port = Number(env.RELAY_PORT) || DL_RELAY_PORT
  return { base: `${scheme}://${host}:${port}`, token }
}

async function wrapUpstream(res, method) {
  const hdrs = {}
  res.headers.forEach((v, k) => { hdrs[k.toLowerCase()] = v })
  const sock = {
    close() {
      try { if (res.body) res.body.cancel() } catch {}
    },
  }
  if (method === 'HEAD') {
    const dummy = new ReadableStream().getReader()
    return { status: res.status, headers: hdrs, reader: dummy, socket: sock, first: new Uint8Array(0) }
  }
  if (method === 'DELETE') {
    const reader = res.body ? res.body.getReader() : new ReadableStream().getReader()
    return { status: res.status, headers: hdrs, reader, socket: sock, first: new Uint8Array(0) }
  }
  if (!res.ok) {
    let t = ''
    try { t = await res.text() } catch {}
    return { status: res.status, text: t.slice(0, 200) }
  }
  return { status: res.status, headers: hdrs, body: res.body, socket: sock, first: new Uint8Array(0) }
}

/**
 *       中继网络不可达，或给出非确定性回答（5xx / 401 / 404…）时回落 OSS 签名直连；
 *       供 auto 选路在中继不可用时使用，也用于强制对比测试。
 */
async function relayOpen(env, key, method, range, prefer) {
  const relay = prefer === 'oss' ? null : relayHttpBase(env)
  if (relay) {
    const path = '/' + key.split('/').map(encodeURIComponent).join('/')
    const headers = { 'X-Api-Key': relay.token }
    if (range) headers['Range'] = range
    let res = null
    try {
      res = await fetch(relay.base + path, { method, headers })
    } catch (err) {
      // 中继网络不可达 → 回落 OSS 签名直连
    }
    if (res && (res.status < 300 || res.status === 416)) {
      return await wrapUpstream(res, method)
    }
    try { if (res && res.body) res.body.cancel() } catch (err) {}
  }
  let url
  try {
    url = await ossSignedUrl(env, method, key)
  } catch (err) {
    return { status: 503, text: '下载服务未配置' }
  }
  let res
  try {
    res = await fetch(url, { method, headers: range ? { Range: range } : {} })
  } catch (err) {
    return { status: 502, text: '存储暂不可用' }
  }
  return await wrapUpstream(res, method)
}

/**
 * 401/403 = 令牌被拒；5xx = 中继故障；网络异常 = 不可达；其余（含 404）算活。
 */
async function relayProbe(env, key) {
  const relay = relayHttpBase(env)
  if (!relay) return false
  const path = key ? '/' + key.split('/').map(encodeURIComponent).join('/') : '/?list&max-keys=1'
  try {
    const res = await fetch(relay.base + path, { method: 'HEAD', headers: { 'X-Api-Key': relay.token } })
    return res.status < 500 && res.status !== 401 && res.status !== 403
  } catch (err) {
    return false
  }
}

/** 中继探测状态码：null = 未配置，0 = 网络不可达，其余为实际 HTTP 状态码 */
async function relayProbeStatus(env) {
  const relay = relayHttpBase(env)
  if (!relay) return null
  try {
    const res = await fetch(`${relay.base}/?list&max-keys=1`, {
      headers: { 'X-Api-Key': relay.token },
    })
    return res.status
  } catch (err) {
    return 0
  }
}

function relayRespond(relay, method, fileName) {
  const upstream = relay.headers['content-length']
  const out = new Headers()
  if (relay.headers['content-type']) out.set('Content-Type', relay.headers['content-type'])
  if (relay.headers['content-range']) out.set('Content-Range', relay.headers['content-range'])
  if (upstream) out.set('Content-Length', upstream)
  out.set('Accept-Ranges', 'bytes')
  out.set('Cache-Control', 'private, no-store')
  out.set('X-Content-Type-Options', 'nosniff')
  if (method !== 'HEAD' && fileName) {
    out.set('Content-Disposition', `attachment; filename*=UTF-8''${encodeURIComponent(fileName)}`)
  }

  if (method === 'HEAD') {
    try { relay.reader.releaseLock() } catch {}
    try { relay.socket.close() } catch {}
    return new Response(null, { status: relay.status, headers: out })
  }

  if (relay.body) {
    return new Response(relay.body, { status: relay.status, headers: out })
  }
  if (!relay.reader) {
    return new Response(null, { status: relay.status, headers: out })
  }

  const stream = new ReadableStream({
    start(controller) {
      if (relay.first && relay.first.length) controller.enqueue(relay.first)
    },
    async pull(controller) {
      try {
        const { value, done } = await relay.reader.read()
        if (done) {
          controller.close()
          try { relay.socket.close() } catch {}
          return
        }
        if (value) {
          const bytes = value instanceof Uint8Array ? value : new Uint8Array(value.buffer || value)
          if (bytes.length) controller.enqueue(bytes)
        }
      } catch (err) {
        controller.error(err)
        try { relay.socket.close() } catch {}
      }
    },
    cancel() {
      try { relay.reader.releaseLock() } catch {}
      try { relay.socket.close() } catch {}
    },
  })
  return new Response(stream, { status: relay.status, headers: out })
}

function parseListXml(xml) {
  const objects = []
  const blocks = xml.split('<Contents>').slice(1)
  for (const b of blocks) {
    const keyM = /<Key>([\s\S]*?)<\/Key>/.exec(b)
    const sizeM = /<Size>([\s\S]*?)<\/Size>/.exec(b)
    const lmM = /<LastModified>([\s\S]*?)<\/LastModified>/.exec(b)
    if (keyM) {
      objects.push({
        key: decodeXml(keyM[1]),
        size: Number(sizeM ? sizeM[1] : 0) || 0,
        lastModified: lmM ? lmM[1] : '',
      })
    }
  }
  const truncM = /<IsTruncated>([\s\S]*?)<\/IsTruncated>/.exec(xml)
  const nextM = /<NextContinuationToken>([\s\S]*?)<\/NextContinuationToken>/.exec(xml)
  const truncated = !!(truncM && truncM[1].trim() === 'true' && nextM)
  return { objects, nextToken: truncated ? decodeXml(nextM[1]) : '' }
}

/**
 *
 * `truncated` 必须原样带出：这份清单会被用来判断「某个键到底在不在桶里」，
 */
function parseRelayList(text) {
  let data = null
  try {
    data = JSON.parse(text)
  } catch (err) {
    const xml = parseListXml(text)
    return xml.objects.length ? { objects: xml.objects, truncated: !!xml.nextToken } : null
  }
  const objs = Array.isArray(data) ? data : data?.objects || []
  const objects = objs
    .map((o) =>
      typeof o === 'string'
        ? { key: o, size: 0, lastModified: '' }
        : {
            key: o?.key || o?.Key || '',
            size: Number(o?.size ?? o?.Size) || 0,
            // 中继原样透传 OSS 的 ISO 串（上传完成时刻），交给 Date 解析
            lastModified: o?.lastModified || o?.LastModified || '',
          }
    )
    .filter((o) => typeof o.key === 'string' && o.key)
  return { objects, truncated: data?.isTruncated === true || data?.truncated === true }
}

async function relayListDetailed(env, prefix) {
  const relay = relayHttpBase(env)
  if (relay) {
    try {
      const q = prefix ? `?list&prefix=${encodeURIComponent(prefix)}` : '?list'
      const res = await fetch(`${relay.base}/${q}`, {
        headers: { 'X-Api-Key': relay.token },
      })
      if (res.ok) {
        const parsed = parseRelayList(await res.text())
        if (parsed) return parsed
      }
    } catch (err) {
      // 中继不可达 → 回落 OSS 列举
    }
  }
  let token = ''
  const objects = []
  for (let page = 0; page < 20; page++) {
    const q = { 'list-type': '2', 'max-keys': '1000' }
    if (prefix) q.prefix = prefix
    if (token) q['continuation-token'] = token
    let res
    try {
      res = await fetch(await ossSignedUrl(env, 'GET', '', q))
    } catch (err) {
      return null
    }
    if (!res.ok) return null
    const xml = await res.text()
    const parsed = parseListXml(xml)
    objects.push(...parsed.objects)
    if (!parsed.nextToken) return { objects, truncated: false }
    token = parsed.nextToken
  }
  return { objects, truncated: true }
}

function decodeXml(s) {
  return s
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, d) => String.fromCharCode(Number(d)))
    .replace(/&amp;/g, '&')
}

async function relayListObjects(env, prefix) {
  const out = await relayListDetailed(env, prefix)
  return out === null ? null : out.objects
}

async function relayList(env, prefix) {
  const objs = await relayListObjects(env, prefix)
  return objs === null ? null : objs.map((o) => o.key)
}

async function dlModeWanted(env) {
  const bundle = await settingsBundle(env)
  const fromAdmin = bundle.overrides && bundle.overrides.dlMode
  if (fromAdmin) return fromAdmin
  const out = await registryOp(env, { op: 'cfg-get' })
  const stored = out && out.cfg && out.cfg.mode
  const raw = String(stored || bundle.values.dlMode || env.DL_MODE || DL_MODE_DEFAULT).trim().toLowerCase()
  return raw === 'relay' || raw === 'backend' || raw === 'direct' ? raw : 'auto'
}

function gbToBytes(value) {
  const n = Number(value)
  return Number.isFinite(n) && n > 0 ? Math.round(n * 1024 * 1024 * 1024) : 0
}

async function buildDirectUrl(env, key, fileName, ttl) {
  if (!env.OSS_BUCKET || !env.OSS_ACCESS_KEY_ID || !env.OSS_ACCESS_KEY_SECRET) return null
  try {
    return await ossPresignGet(env, key, ttl || DL_TICKET_TTL, fileName)
  } catch (err) {
    console.error('direct presign error:', err && err.message)
    return null
  }
}

async function handleDlTicket(request, env, ctx) {
  let data
  try {
    data = await request.json()
  } catch {
    return json({ error: '请求格式错误' }, 400, request, env)
  }

  const relayReady = !!(env.RELAY_HOST && env.RELAY_TOKEN)
  const ossReady = !!(env.OSS_BUCKET && env.OSS_ACCESS_KEY_ID && env.OSS_ACCESS_KEY_SECRET)
  if (!relayReady && !ossReady) {
    return json({ error: '下载服务未配置' }, 503, request, env)
  }
  // 票据签名密钥是下载链唯一的完整性保证。缺失时 HMAC 会用空密钥，签名可离线复算，
  if (!String(env.DL_SIGN_SECRET || '').trim()) {
    console.error('dl-ticket: DL_SIGN_SECRET missing')
    return json({ error: '下载服务未配置（签名密钥缺失）' }, 503, request, env)
  }

  const key = String(data?.key || '').trim()
  if (!dlKeyOk(key)) return json({ error: '下载地址无效' }, 400, request, env)

  // 配额键必须由服务端派生：客户端 fp 可任意轮换，等于没有每日限额。
  const device = deviceIdOf(request)
  const ua = String(request.headers.get('user-agent') || '').slice(0, 128)
  const fp = device || `ip:${clientIpOf(request)}|ua:${ua}`
  const fpHash = (await sha256Hex(fp)).slice(0, 16)

  if (device) {
    try {
      const ban = await licBanInfo(await gateKv(), device)
      if (ban) {
        return json({ error: licBanMessage(ban), code: 'csh_device_banned' }, 429, request, env)
      }
    } catch (err) {
      console.error('dl ban check error:', err && err.message)
    }
  }






  const reg = await registryOp(env, { op: 'file-get', key })
  if (reg && reg.ok) {
    if (reg.file && reg.file.deleted) return json({ error: '文件已被清理' }, 404, request, env)
    if (!reg.file && key.startsWith('upload/')) {
      return json({ error: '下载地址无效' }, 404, request, env)
    }
  }

  const S = await settingsOf(env)
  const ticketTtl = Math.min(
    86400,
    Math.max(60, Math.round(Number(S.dlTicketMinutes) * 60) || DL_TICKET_TTL)
  )

  if (env.DL_GATE) {
    const dayLimit = await dlDailyLimit(env, S)
    try {
      const id = env.DL_GATE.idFromName(fpHash)
      const res = await env.DL_GATE.get(id).fetch('https://dl-gate/check', {
        method: 'POST',
        body: JSON.stringify({ limit: dayLimit }),
      })
      const gate = await res.json()
      if (!gate.allowed) {
        return json(
          {
            error: `今天的下载额度已用完（每台设备每天 ${gate.limit} 次），明天再来吧`,
            used: gate.used,
            limit: gate.limit,
            remaining: 0,
          },
          429,
          request,
          env
        )
      }
      var gateInfo = gate
    } catch (err) {
      console.error('dl gate error:', err && err.message)
    }

    if (device) {
      const ipCap = ipDailyCapOf(S, dayLimit)
      if (ipCap > 0) {
        try {
          const ipHash = (await sha256Hex('ip:' + clientIpOf(request))).slice(0, 16)
          const res = await env.DL_GATE.get(env.DL_GATE.idFromName('ip:' + ipHash)).fetch(
            'https://dl-gate/check',
            { method: 'POST', body: JSON.stringify({ limit: ipCap }) }
          )
          const gate = await res.json()
          if (!gate.allowed) {
            return json(
              {
                error: `这个网络的今日下载次数已达上限（${gate.limit} 次），明天再来吧。`,
                used: gate.used,
                limit: gate.limit,
                remaining: 0,
                scope: 'ip',
              },
              429,
              request,
              env
            )
          }
        } catch (err) {
          console.error('dl ip gate error:', err && err.message)
        }
      }
    }
  }

  const rec = (reg && reg.file) || null
  const size = rec && Number.isFinite(Number(rec.size)) ? Number(rec.size) : 0

  const preferRaw = String(data?.prefer || '').trim().toLowerCase()
  const want =
    preferRaw === 'relay' || preferRaw === 'backend' || preferRaw === 'direct' ? preferRaw : await dlModeWanted(env)
  const stats = (await registryOp(env, { op: 'stats' })) || {}
  const relayUsed = Number(stats.relay) || 0
  const relayCap = gbToBytes(env.DL_RELAY_MONTHLY_GB)
  const relayFull = relayCap > 0 && relayUsed >= relayCap

  const exp = Math.floor(Date.now() / 1000) + ticketTtl
  const origin = new URL(request.url).origin
  const backendReady = relayReady || ossReady

  const directTtl = directTtlFor(size)
  const directPath = rec ? await buildDirectUrl(env, key, dlFileName(key), directTtl) : null

  let mode
  if (want === 'auto') {
    if (relayReady && !relayFull) mode = 'relay'
    else if (ossReady) mode = 'backend'
    else mode = 'direct'
  } else {
    mode = want
  }
  if (mode === 'relay' && !relayReady) mode = ossReady ? 'backend' : 'direct'
  if (mode === 'backend' && !ossReady) mode = relayReady ? 'relay' : 'direct'
  if (mode === 'direct' && !directPath) mode = relayReady ? 'relay' : ossReady ? 'backend' : 'direct'
  if (!backendReady && !directPath) {
    return json({ error: '下载服务暂时不可用' }, 503, request, env)
  }

  // auto + 中继：直探测活（不走内部回落），令牌被拒或不可达就转后端直连，
  // 避免每个下载请求都先撞一次不可用的中继。
  if (want === 'auto' && mode === 'relay' && backendReady) {
    let alive = false
    try {
      alive = await relayProbe(env, key)
    } catch (err) {
      console.error('relay probe error:', err && err.message)
    }
    if (!alive) mode = ossReady ? 'backend' : 'direct'
  }

  const sig = await dlTicketSig(env, exp, fpHash, key, mode === 'direct' ? '' : mode)
  const url =
    mode === 'direct'
      ? directPath
      : `${origin}/api/dl?k=${encodeURIComponent(key)}&e=${exp}&h=${fpHash}&s=${sig}` +
        `&f=${encodeURIComponent(fp)}&m=${mode}`


  if (size > 0) {
    const meter = registryOp(env, { op: 'bytes-add', mode, bytes: size })
    if (ctx) ctx.waitUntil(meter)
    else await meter
  }

  return json(
    {
      success: true,
      mode,
      url,
      key,
      size: size || undefined,

      expiresIn: mode === 'direct' ? directTtl : ticketTtl,
      dailyLimit: gateInfo && gateInfo.limit > 0 ? gateInfo.limit : undefined,
      remaining:
        gateInfo && gateInfo.limit > 0
          ? Math.max(0, gateInfo.limit - gateInfo.used)
          : undefined,
    },
    200,
    request,
    env
  )
}

async function handleDl(request, env) {
  const url = new URL(request.url)
  const key = url.searchParams.get('k') || ''
  const exp = Number(url.searchParams.get('e') || 0)
  const fpHash = url.searchParams.get('h') || ''
  const sig = url.searchParams.get('s') || ''
  const fp = url.searchParams.get('f') || ''
  const mode = url.searchParams.get('m') || ''

  if (!dlKeyOk(key)) return json({ error: '下载地址无效' }, 400, request, env)
  if (!String(env.DL_SIGN_SECRET || '').trim()) {
    return json({ error: '下载服务未配置（签名密钥缺失）' }, 503, request, env)
  }
  if (!Number.isFinite(exp) || exp * 1000 < Date.now()) {
    return json({ error: '下载链接已过期，请回站点重新点击下载' }, 410, request, env)
  }
  if (!ctEqual(sig, await dlTicketSig(env, exp, fpHash, key, mode))) {
    return json({ error: '下载地址无效' }, 403, request, env)
  }
  if (!fp || !ctEqual((await sha256Hex(fp)).slice(0, 16), fpHash)) {
    return json({ error: '设备校验失败，请回站点重新点击下载' }, 403, request, env)
  }

  const method = request.method === 'HEAD' ? 'HEAD' : 'GET'
  let relay
  try {
    // m=backend：票据签发时已探明中继不可用，直接走后端直连 OSS，不再撞中继
    relay = await relayOpen(env, key, method, request.headers.get('Range'), mode === 'backend' ? 'oss' : 'relay')
  } catch (err) {
    console.error('relay error:', err && err.message)
    return json({ error: '下载服务暂时不可用' }, 502, request, env)
  }
  if (!relay.reader && !relay.body) {
    return json({ error: relay.text || '下载失败' }, relay.status || 502, request, env)
  }
  return relayRespond(relay, method, dlFileName(key, url.searchParams.get('n')))
}

function adminOk(request, env) {
  const expect = String(env.PURGE_TOKEN || '')
  if (!expect) return false
  return ctEqual(request.headers.get('x-purge-token') || '', expect)
}

function objectKeyOk(key) {
  return dlKeyOk(key) || iconKeyOk(key) || previewKeyOk(key)
}

async function purgeOne(env, key, options) {


  if (options && options.onlyRegistry) {
    try {
      await registryOp(env, { op: 'file-del', key })
      return { key, ok: true, registryOnly: true }
    } catch (err) {
      return { key, ok: false, error: err && err.message }
    }
  }
  const relay = await relayOpen(env, key, 'DELETE')
  if (!relay.reader) {
    return { key, ok: false, status: relay.status || 0, error: relay.text || '' }
  }

  let text = new TextDecoder().decode(relay.first)
  while (true) {
    const { value, done } = await relay.reader.read()
    if (done) break
    text += new TextDecoder().decode(value)
  }
  try { relay.socket.close() } catch {}
  const ok = relay.status >= 200 && relay.status < 300
  if (ok) await registryOp(env, { op: 'file-del', key })
  return { key, ok, status: relay.status, body: text.slice(0, 120) }
}

async function handlePurge(request, env) {
  if (!adminOk(request, env)) return json({ error: '未授权' }, 401, request, env)

  let data
  try {
    data = await request.json()
  } catch {
    return json({ error: '请求格式错误' }, 400, request, env)
  }

  const keys = []
  if (data?.key) keys.push(String(data.key).trim())
  if (Array.isArray(data?.keys)) for (const k of data.keys) keys.push(String(k || '').trim())

  const prefix = String(data?.prefix || '').trim()
  if (prefix) {
    if (prefix.length < 8 || !/^(?:upload|soft|icon|preview|releases)\//.test(prefix) || prefix.includes('..')) {
      return json(
        { error: 'prefix 非法：只允许 upload/ soft/ icon/ preview/ releases/ 之下的路径' },
        400,
        request,
        env
      )
    }

    let listed = null
    try {
      listed = await relayList(env, prefix)
    } catch (err) {
      console.error('purge list error:', err && err.message)
    }
    if (listed === null) {
      return json({ error: '列目录失败（中继不可用或返回异常），未执行任何删除' }, 502, request, env)
    }

    const safe = listed.filter((k) => k.startsWith(prefix) && objectKeyOk(k))
    if (!safe.length) {
      return json(
        { success: true, count: 0, results: [], note: '桶里这个前缀下没有对象' },
        200,
        request,
        env
      )
    }
    if (safe.length > MAX_PURGE_BATCH) {
      return json(
        {
          error: `这个前缀下有 ${safe.length} 个对象，超过一次 ${MAX_PURGE_BATCH} 个的上限；请缩小 prefix 或分批传 keys`,
          count: safe.length,
          deleted: 0,
        },
        400,
        request,
        env
      )
    }
    for (const k of safe) keys.push(k)
  }

  const unique = [...new Set(keys.filter(Boolean))]
  if (!unique.length) return json({ error: '缺少 key / keys / prefix' }, 400, request, env)
  const invalid = unique.filter((k) => !objectKeyOk(k))
  if (invalid.length) {
    return json({ error: 'key 非法', invalid: invalid.slice(0, 5) }, 400, request, env)
  }








  if (data?.requireRegistry) {
    const foreign = []
    for (const k of unique) {
      // 登记表不可用（null）也必须失败关闭，不能把「查不到」误当成「有所有权」。
      if ((await registryHas(env, k)) !== true) foreign.push(k)
    }
    if (foreign.length) {
      return json(
        { error: 'key 不在登记表里（不是本站签出的对象），已拒绝删除', invalid: foreign.slice(0, 5) },
        400,
        request,
        env
      )
    }
  }

  const results = []
  for (const key of unique) {
    try {
      results.push(await purgeOne(env, key))
    } catch (err) {
      results.push({ key, ok: false, error: err && err.message })
    }
  }
  return json(
    { success: results.every((r) => r.ok), count: results.length, results },
    200,
    request,
    env
  )
}

async function handleFiles(request, env) {
  if (!adminOk(request, env)) return json({ error: '未授权' }, 401, request, env)
  const url = new URL(request.url)
  const prefix = url.searchParams.get('prefix') || ''

  if (url.searchParams.get('source') === 'bucket') {
    let objs = null
    try {
      objs = await relayListObjects(env, prefix)
    } catch (err) {
      console.error('files bucket list error:', err && err.message)
    }
    if (objs === null) return json({ error: '列目录失败（中继不可用或返回异常）' }, 502, request, env)

    return json(
      {
        ok: true,
        source: 'bucket',
        prefix,
        count: objs.length,
        keys: objs.map((o) => o.key),
        objects: objs,
      },
      200,
      request,
      env
    )
  }

  const out = await registryOp(env, {
    op: 'file-list',
    prefix,
    limit: Number(url.searchParams.get('limit')) || FILE_LIST_MAX,
    all: url.searchParams.get('all') === '1',
  })
  if (!out) return json({ error: '登记表不可用' }, 503, request, env)
  return json({ ...out, source: 'registry' }, 200, request, env)
}

async function handleDlStats(request, env) {
  if (!adminOk(request, env)) return json({ error: '未授权' }, 401, request, env)
  const out = await registryOp(env, { op: 'stats' })
  if (!out) return json({ error: '统计不可用' }, 503, request, env)
  const cfg = await registryCfgGet(env)
  return json(
    {
      ...out,
      mode: await dlModeWanted(env),
      modeSource: cfg && cfg.mode ? 'runtime' : 'env',
      envMode: String(env.DL_MODE || DL_MODE_DEFAULT),
      orphanMinutes: await gcOrphanMinutes(env),
      staleRecordHours: await gcStaleRecordHours(env),
      relayMonthlyGB: Number(env.DL_RELAY_MONTHLY_GB) || 0,
      directMonthlyGB: Number(env.DL_DIRECT_MONTHLY_GB) || 0,


      lastGc: (cfg && cfg.lastGc) || null,
      submitGate: await submitLimits(env),
    },
    200,
    request,
    env
  )
}

async function handleOssCheck(request, env) {
  if (!adminOk(request, env)) return json({ error: '未授权' }, 401, request, env)
  const base = String(env.OSS_PUBLIC_BASE || '').replace(/\/+$/, '')
  if (!base) return json({ error: '未配置 OSS_PUBLIC_BASE，无法探测' }, 503, request, env)

  const url = new URL(request.url)
  let key = url.searchParams.get('k') || ''
  if (!key) {
    for (const prefix of ['icon/', 'preview/', 'upload/', 'releases/', '']) {
      const objs = await relayListObjects(env, prefix)
      if (objs && objs.length) {
        key = objs[0].key
        break
      }
    }
  }
  if (!key) return json({ ok: false, error: '桶里没有可用对象做探测' }, 409, request, env)

  const target = `${base}/${key.split('/').map(encodeURIComponent).join('/')}`
  let status = 0
  try {
    const res = await fetch(target, { method: 'GET', headers: { Range: 'bytes=0-0' } })
    status = res.status
  } catch (err) {
    return json({ ok: false, error: `探测请求失败：${(err && err.message) || err}` }, 502, request, env)
  }
  const isPrivate = status === 403 || status === 401 || status === 404
  return json(
    {
      ok: true,
      key,
      status,
      private: isPrivate,
      hint: isPrivate
        ? '桶是私有的，匿名直读被拒（预期）'
        : '⚠️ 桶当前可被匿名直读：请把 Bucket ACL 改回 private，并检查有没有给对象设 public-read',
    },
    200,
    request,
    env
  )
}

async function handleDlMode(request, env) {
  if (!adminOk(request, env)) return json({ error: '未授权' }, 401, request, env)

  if (request.method === 'GET') {
    const cfg = await registryCfgGet(env)
    const limits = await submitLimits(env)
    return json(
      {
        success: true,
        mode: await dlModeWanted(env),
        modeSource: cfg && cfg.mode ? 'runtime' : 'env',
        envMode: String(env.DL_MODE || DL_MODE_DEFAULT),
        orphanMinutes: await gcOrphanMinutes(env),
        staleRecordHours: await gcStaleRecordHours(env),


        requireSource: limits.requireSource,
        maxPending: limits.maxPending,
        maxPerDay: limits.maxPerDay,
        lastGc: (cfg && cfg.lastGc) || null,
        updatedAt: (cfg && cfg.updatedAt) || null,
        options: ['auto', 'relay', 'backend', 'direct'],
      },
      200,
      request,
      env
    )
  }

  let data
  try {
    data = await request.json()
  } catch {
    return json({ error: '请求格式错误' }, 400, request, env)
  }



  const patch = {}

  if (data && data.mode !== undefined) {
    const raw = String(data.mode || '').trim().toLowerCase()


    if (raw !== 'auto' && raw !== 'relay' && raw !== 'backend' && raw !== 'direct') {
      return json({ error: 'mode 只接受 auto / relay / backend / direct' }, 400, request, env)
    }
    patch.mode = raw
  }

  if (data && data.orphanMinutes !== undefined) {
    const n = Number(data.orphanMinutes)
    if (!Number.isFinite(n) || n < 1 || n > 7 * 24 * 60) {
      return json({ error: 'orphanMinutes 必须是 1 ~ 10080 之间的分钟数' }, 400, request, env)
    }
    patch.orphanMinutes = Math.round(n)
  }

  if (data && data.staleRecordHours !== undefined) {
    const n = Number(data.staleRecordHours)
    if (!Number.isFinite(n) || n < 1 || n > 24 * 365) {
      return json({ error: 'staleRecordHours 必须是 1 ~ 8760 之间的小时数' }, 400, request, env)
    }
    patch.staleRecordHours = Math.round(n)
  }

  if (data && data.maxPending !== undefined) {
    const n = Number(data.maxPending)
    if (!Number.isFinite(n) || n < 0 || n > 100) {
      return json({ error: 'maxPending 必须是 0 ~ 100 之间的整数（0 = 关闭这道闸门）' }, 400, request, env)
    }
    patch.maxPending = Math.round(n)
  }

  if (data && data.maxPerDay !== undefined) {
    const n = Number(data.maxPerDay)
    if (!Number.isFinite(n) || n < 0 || n > 1000) {
      return json({ error: 'maxPerDay 必须是 0 ~ 1000 之间的整数（0 = 关闭这道闸门）' }, 400, request, env)
    }
    patch.maxPerDay = Math.round(n)
  }

  if (data && data.requireSource !== undefined) {
    patch.requireSource = pickBool(data.requireSource, undefined, SUBMIT_REQUIRE_SOURCE)
  }

  if (!Object.keys(patch).length) {
    return json(
      {
        error:
          '没有要改的项。可传 mode / orphanMinutes / staleRecordHours / maxPending / maxPerDay / requireSource',
      },
      400,
      request,
      env
    )
  }

  const saved = await registryCfgSet(env, patch)
  if (!saved) return json({ error: '配置保存失败（DO 不可用）' }, 503, request, env)
  return json(
    { success: true, changed: Object.keys(patch), ...patch, updatedAt: saved.updatedAt || null },
    200,
    request,
    env
  )
}

async function handleLink(request, env) {
  if (!adminOk(request, env)) return json({ error: '未授权' }, 401, request, env)
  let data
  try {
    data = await request.json()
  } catch {
    return json({ error: '请求格式错误' }, 400, request, env)
  }
  const key = String(data?.key || '').trim()
  if (!objectKeyOk(key)) return json({ error: 'key 非法' }, 400, request, env)
  const ttl = Math.min(Math.max(Number(data?.ttl) || DL_TICKET_TTL, 60), 3600)
  const url = await buildDirectUrl(env, key, dlFileName(key), ttl)
  if (!url) return json({ error: 'OSS 未配置或签名失败' }, 503, request, env)
  return json({ success: true, mode: 'direct', url, key, expiresIn: ttl }, 200, request, env)
}

async function ossPresignCopy(env, fromKey, toKey) {
  const bucket = String(env.OSS_BUCKET).trim()
  const region = String(env.OSS_REGION || 'cn-shanghai').trim()
  const endpoint = String(env.OSS_ENDPOINT || `oss-${region}.aliyuncs.com`).trim()
  const host = `${bucket}.${endpoint}`

  const now = new Date()
  const dateStr = `${now.getUTCFullYear()}${pad2(now.getUTCMonth() + 1)}${pad2(now.getUTCDate())}`
  const amzDate = `${dateStr}T${pad2(now.getUTCHours())}${pad2(now.getUTCMinutes())}${pad2(now.getUTCSeconds())}Z`
  const credentialScope = `${dateStr}/${region}/oss/aliyun_v4_request`



  const encodeKey = (k) => k.split('/').map(uriEncode).join('/')
  const copySource = `/${bucket}/${encodeKey(fromKey)}`
  const contentType = 'application/octet-stream'

  const query = {
    'x-oss-additional-headers': 'host',
    'x-oss-credential': `${env.OSS_ACCESS_KEY_ID}/${credentialScope}`,
    'x-oss-date': amzDate,
    'x-oss-expires': String(OSS_SIGN_TTL),
    'x-oss-signature-version': OSS_ALGO,
  }
  const canonicalQuery = Object.keys(query)
    .sort()
    .map((k) => `${uriEncode(k)}=${uriEncode(query[k])}`)
    .join('&')

  const canonicalUri = `/${bucket}/${encodeKey(toKey)}`

  const canonicalHeaders =
    `content-type:${contentType}\nhost:${host}\nx-oss-copy-source:${copySource}\n`
  const canonicalRequest = [
    'PUT',
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    'host',
    'UNSIGNED-PAYLOAD',
  ].join('\n')

  const stringToSign = [OSS_ALGO, amzDate, credentialScope, await sha256Hex(canonicalRequest)].join('\n')
  const secretBytes = textEncoder.encode(`aliyun_v4${env.OSS_ACCESS_KEY_SECRET}`)
  const kDate = await hmacSha256(secretBytes, dateStr)
  const kRegion = await hmacSha256(kDate, region)
  const kService = await hmacSha256(kRegion, 'oss')
  const kSigning = await hmacSha256(kService, 'aliyun_v4_request')
  const signature = toHex(await hmacSha256(kSigning, stringToSign))

  return {
    url: `https://${host}/${encodeKey(toKey)}?${canonicalQuery}&x-oss-signature=${signature}`,
    headers: { 'content-type': contentType, 'x-oss-copy-source': copySource },
  }
}

async function handlePromote(request, env) {
  if (!adminOk(request, env)) return json({ error: '未授权' }, 401, request, env)
  if (!env.OSS_BUCKET || !env.OSS_ACCESS_KEY_ID || !env.OSS_ACCESS_KEY_SECRET) {
    return json({ error: 'OSS 未配置' }, 503, request, env)
  }
  let data
  try {
    data = await request.json()
  } catch {
    return json({ error: '请求格式错误' }, 400, request, env)
  }
  const fromKey = String(data?.key || '').trim()

  if (!/^upload\//.test(fromKey) || !dlKeyOk(fromKey)) {
    return json({ error: 'key 非法：只能迁移 upload/ 之下的对象' }, 400, request, env)
  }


  const base = fromKey.split('/').pop() || 'file'
  const now = new Date()
  const yyyy = String(now.getUTCFullYear())
  const mm = pad2(now.getUTCMonth() + 1)
  const toKey = String(data?.to || '').trim() || `${RELEASE_PREFIX}/${yyyy}/${mm}/${base}`
  if (!dlKeyOk(toKey) || !toKey.startsWith(RELEASE_PREFIX + '/')) {
    return json({ error: 'to 非法：目标必须落在 releases/ 之下' }, 400, request, env)
  }
  if (toKey === fromKey) return json({ error: '源和目标相同' }, 400, request, env)

  try {
    const signed = await ossPresignCopy(env, fromKey, toKey)
    const res = await fetch(signed.url, { method: 'PUT', headers: signed.headers })
    const text = await res.text()
    if (!res.ok) {
      console.error('promote copy failed:', res.status, text.slice(0, 300))
      return json(
        { error: `OSS 复制失败（HTTP ${res.status}）`, detail: text.slice(0, 300) },
        502,
        request,
        env
      )
    }

    const rec = await registryGet(env, fromKey)
    await registryPut(env, {
      key: toKey,
      size: (rec && Number(rec.size)) || 0,
      name: (rec && rec.name) || base,
      ctype: (rec && rec.ctype) || 'application/octet-stream',
      origin: RELEASE_PREFIX,
      fph: (rec && rec.fph) || '',
      ts: Date.now(),
      promotedFrom: fromKey,
      claimed: Date.now(),
      synced: 1,
      deleted: 0,
    })
    return json({ success: true, from: fromKey, to: toKey }, 200, request, env)
  } catch (err) {
    console.error('promote error:', err && err.message)
    return json({ error: `OSS 复制异常：${err && err.message}` }, 502, request, env)
  }
}

async function gcStaleRecordHours(env) {
  const cfg = await registryCfgGet(env)
  const fromCfg = Number(cfg && cfg.staleRecordHours)
  if (Number.isFinite(fromCfg) && fromCfg > 0) return fromCfg
  const fromEnv = Number(env && env.GC_STALE_RECORD_HOURS)
  if (Number.isFinite(fromEnv) && fromEnv > 0) return fromEnv
  return GC_STALE_RECORD_HOURS
}

async function gcOrphanMinutes(env) {
  const cfg = await registryCfgGet(env)
  const fromCfg = Number(cfg && cfg.orphanMinutes)
  if (Number.isFinite(fromCfg) && fromCfg > 0) return fromCfg
  const n = Number(env.GC_ORPHAN_MINUTES)
  return Number.isFinite(n) && n > 0 ? n : GC_ORPHAN_MINUTES
}

function gcMinutesForKey(key, globalMinutes) {
  const n = Number(globalMinutes)
  if (String(key || '').startsWith(PREVIEW_PREFIX + '/')) {
    return Number.isFinite(n) && n > 0 ? Math.min(n, PREVIEW_ORPHAN_MINUTES) : PREVIEW_ORPHAN_MINUTES
  }
  return Number.isFinite(n) && n > 0 ? n : GC_ORPHAN_MINUTES
}

async function runGc(env, options) {
  const opts = options || {}
  const dry = opts.dry !== false
  const minutes = Number(opts.minutes) > 0 ? Number(opts.minutes) : await gcOrphanMinutes(env)

  const pool = await registryUnclaimed(env)
  if (pool === null) {
    return { ok: false, error: '登记表不可用，整轮跳过（未做任何删除）' }
  }
  const pending = new Map()
  for (const f of pool) if (f && f.key) pending.set(f.key, f)

  const report = {
    dry,
    minutes,
    previewMinutes: PREVIEW_ORPHAN_MINUTES,
    scanned: 0,
    pending: pending.size,
    orphan: [],
    deleted: [],
    failed: [],
    skipped: false,

    staleRecords: [],
    droppedRecords: [],
    listingComplete: true,
    staleRecordHours: null,
  }


  const present = new Set()
  let listingComplete = true
  report.listingComplete = true
  for (const prefix of ['upload/', 'icon/', 'preview/']) {
    const page = await relayListDetailed(env, prefix)
    if (page === null) {
      return { ok: false, error: `列桶失败（${prefix}），整轮跳过（未做任何删除）` }
    }
    if (page.truncated) {
      listingComplete = false
      report.listingComplete = false
    }
    report.scanned += page.objects.length
    for (const o of page.objects) {
      present.add(o.key)
      if (!pending.has(o.key)) continue
      const t = Date.parse(o.lastModified)
      if (!Number.isFinite(t)) continue
      const keyMinutes = gcMinutesForKey(o.key, minutes)
      if (t > Date.now() - keyMinutes * 60000) continue
      report.orphan.push({
        key: o.key,
        size: o.size,
        lastModified: o.lastModified,
        ageMinutes: Math.floor((Date.now() - t) / 60000),
        expireMinutes: keyMinutes,
      })
    }
  }








  const staleRecordHours = await gcStaleRecordHours(env)
  report.staleRecordHours = staleRecordHours
  const staleCutoff = Date.now() - staleRecordHours * 3600000
  if (listingComplete) {
    for (const f of pool) {
      if (!f || !f.key || present.has(f.key)) continue
      if (!Number.isFinite(f.ts) || f.ts > staleCutoff) continue
      report.staleRecords.push({
        key: f.key,
        size: f.size,
        signedAgoHours: Math.floor((Date.now() - f.ts) / 3600000),
      })
    }
    if (!dry) {
      for (const item of report.staleRecords) {
        const r = await purgeOne(env, item.key, { onlyRegistry: true })
        if (r.ok) report.droppedRecords.push(item.key)
        else report.failed.push({ key: item.key, error: r.error || `HTTP ${r.status}` })
      }
    }
  }


  if (report.orphan.length > GC_MAX_DELETE) {
    report.skipped = true
    report.error = `候选 ${report.orphan.length} 个，超过单轮上限 ${GC_MAX_DELETE}，本轮不执行删除`
    return { ok: true, ...report }
  }

  if (!dry) {
    for (const item of report.orphan) {
      const r = await purgeOne(env, item.key)
      if (r.ok) report.deleted.push(item.key)
      else report.failed.push({ key: item.key, error: r.error || `HTTP ${r.status}` })
    }
  }
  return { ok: true, ...report }
}

async function handleGc(request, env) {
  if (!adminOk(request, env)) return json({ error: '未授权' }, 401, request, env)
  let data = {}
  try {
    data = (await request.json()) || {}
  } catch {
    data = {}
  }
  const minutes = Number(data?.minutes) || 0
  if (minutes > 0 && data?.persist === true) {
    const saved = await registryCfgSet(env, { orphanMinutes: minutes })
    if (!saved) return json({ error: '配置保存失败（DO 不可用）' }, 503, request, env)
  }
  const out = await runGc(env, {
    dry: data?.dry !== false,
    minutes,
  })
  return json({ ...out, persisted: minutes > 0 && data?.persist === true }, out.ok ? 200 : 503, request, env)
}

async function handleRegistrySync(request, env) {
  if (!adminOk(request, env)) return json({ error: '未授权' }, 401, request, env)
  let data = {}
  try {
    data = (await request.json()) || {}
  } catch {
    data = {}
  }
  const dry = data?.dry !== false

  const known = await registryOp(env, { op: 'file-map' })
  if (!known || !Array.isArray(known.files)) {
    return json({ error: '登记表不可用' }, 503, request, env)
  }
  const have = new Set(known.files.filter((f) => f && !f.deleted).map((f) => f.key))

  const bucket = []
  for (const prefix of ['upload/', 'icon/', 'preview/', 'releases/', 'soft/']) {
    const objs = await relayListObjects(env, prefix)
    if (objs === null) {
      return json({ error: `列桶失败（${prefix}），本轮跳过` }, 502, request, env)
    }
    for (const o of objs) bucket.push(o)
  }

  const missing = bucket.filter((o) => !have.has(o.key))
  const ghost = known.files
    .filter((f) => f && !f.deleted && !have.has(f.key))
    .filter((f) => !bucket.some((o) => o.key === f.key))
    .map((f) => f.key)

  const added = []
  if (!dry) {
    for (const o of missing) {
      const origin = o.key.split('/')[0]
      await registryPut(env, {
        key: o.key,
        size: o.size,
        name: o.key.split('/').pop() || '',
        ctype: '',
        origin,
        fph: '',
        ts: Number.isFinite(Date.parse(o.lastModified)) ? Date.parse(o.lastModified) : Date.now(),
        synced: 1,
        deleted: 0,
      })
      added.push(o.key)
    }
  }

  return json(
    {
      ok: true,
      dry,
      bucket: bucket.length,
      registry: have.size,

      missingCount: missing.length,
      missing: missing.slice(0, 50).map((o) => ({ key: o.key, size: o.size, lastModified: o.lastModified })),

      ghostCount: ghost.length,
      ghost: ghost.slice(0, 50),
      added: added.length,
    },
    200,
    request,
    env
  )
}

const KV_FILES = 'gate:files'
const KV_META = 'gate:meta'
const KV_CFG = 'gate:cfg'
const KV_SUBMIT = 'gate:submit'
const KV_HB = 'gate:hb'

let blobKvPromise = null

function blobKey(key) {
  return String(key).split('/').map(encodeURIComponent).join('/')
}

async function blobKv() {
  if (!blobKvPromise) {
    blobKvPromise = (async () => {
      try {
        const mod = await import('@edgeone/pages-blob')
        const store = mod.getStore('csh-state')
        return {
          async get(key) {
            const v = await store.get(blobKey(key), { type: 'text', consistency: 'strong' })
            return v === undefined ? null : v
          },
          async put(key, value) {
            await store.set(blobKey(key), String(value))
          },
          async delete(key) {
            await store.delete(blobKey(key))
          },
          async list(prefix) {
            const res = await store.list({ prefix: blobKey(prefix), consistency: 'strong' })
            return (res.blobs || []).map((b) =>
              String(b.key || '')
                .split('/')
                .map((seg) => {
                  try {
                    return decodeURIComponent(seg)
                  } catch {
                    return seg
                  }
                })
                .join('/')
            )
          },
        }
      } catch (err) {
        return null
      }
    })()
  }
  return blobKvPromise
}

async function gateKv() {
  if (typeof CSH_STATE !== 'undefined' && CSH_STATE) return CSH_STATE
  return blobKv()
}

async function kvJson(kv, key) {
  const v = await kv.get(key)
  if (v === null || v === undefined) return null
  try { return JSON.parse(v) } catch { return null }
}

async function kvSave(kv, key, value) {
  await kv.put(key, JSON.stringify(value))
}

const kvUpdateChains = new Map()
async function kvUpdate(kv, key, update) {
  if (typeof kv.update === 'function') return kv.update(key, update)
  const previous = kvUpdateChains.get(key) || Promise.resolve()
  const task = previous.catch(() => {}).then(async () => {
    const current = await kvJson(kv, key)
    const next = await update(current)
    if (next === undefined) return undefined
    await kvSave(kv, key, next)
    return next
  })
  kvUpdateChains.set(key, task)
  try { return await task } finally {
    if (kvUpdateChains.get(key) === task) kvUpdateChains.delete(key)
  }
}

function alive(v) {
  return !!v && (!Number.isFinite(v._exp) || v._exp > Date.now())
}

function gateDay() {
  return new Date(Date.now() + 8 * 3600 * 1000).toISOString().slice(0, 10)
}

function gateMonth() {
  return new Date(Date.now() + 8 * 3600 * 1000).toISOString().slice(0, 7)
}

const MIRROR_SIGN_PER_IP_PER_DAY = 300
const MIRROR_SIGN_GLOBAL_PER_DAY = 20000

/**
 * 加速链接签发配额。与上传配额分开计数，避免一条下载链被批量铸造后
 * 还能顺带把上传额度刷空；IP 由调用方传入可信边缘地址的哈希。
 */
async function gateMirrorCheck(kv, body) {
  const day = gateDay()
  const key = 'gate:ms:' + day
  let rec = (await kvJson(kv, key)) || null
  if (!alive(rec) || rec.day !== day) rec = { day, n: 0, ips: {} }
  const ips = rec.ips && typeof rec.ips === 'object' ? rec.ips : {}
  const src = String(body.ip || 'unknown').slice(0, 32)
  const perIp = Math.max(1, Number(body.perIp) || MIRROR_SIGN_PER_IP_PER_DAY)
  const perDay = Math.max(1, Number(body.perDay) || MIRROR_SIGN_GLOBAL_PER_DAY)
  const ipN = Number(ips[src]) || 0
  const n = Number(rec.n) || 0
  if (n >= perDay) return { allowed: false, scope: 'global', limit: perDay, used: n, remaining: 0 }
  if (ipN >= perIp) return { allowed: false, scope: 'ip', limit: perIp, used: ipN, remaining: 0 }
  rec.n = n + 1
  ips[src] = ipN + 1
  rec.ips = ips
  await kvSave(kv, key, rec)
  if (Math.random() < 0.02) {
    try { await kv.delete('gate:ms:' + new Date(Date.now() - 2 * 86400000).toISOString().slice(0, 10)) } catch {}
  }
  return { allowed: true, used: rec.n, limit: perDay, remaining: Math.max(0, perDay - rec.n) }
}

async function gateSignCheck(kv, body) {
  const day = gateDay()
  const key = 'gate:sg:' + day
  let rec = (await kvJson(kv, key)) || null
  if (!alive(rec) || rec.day !== day) rec = { day, n: 0, bytes: 0, ips: {} }
  const ips = rec.ips && typeof rec.ips === 'object' ? rec.ips : {}
  const src = String(body.ip || 'unknown').slice(0, 32)
  const perIp = Math.max(1, Number(body.perIp) || SIGN_PER_IP_PER_DAY)
  const perDay = Math.max(1, Number(body.perDay) || SIGN_GLOBAL_PER_DAY)
  const bytesCap = Number(body.bytesPerDay)
  const bytes = Math.max(0, Number(body.bytes) || 0)
  const ipN = Number(ips[src]) || 0
  const n = Number(rec.n) || 0
  const used = Number(rec.bytes) || 0
  if (n >= perDay) return { allowed: false, scope: 'global', limit: perDay, used: n, remaining: 0 }
  if (Number.isFinite(bytesCap) && bytesCap > 0 && used + bytes > bytesCap) {
    return { allowed: false, scope: 'global', limit: perDay, used: n, remaining: 0 }
  }
  if (ipN >= perIp) return { allowed: false, scope: 'ip', limit: perIp, used: ipN, remaining: 0 }
  rec.n = n + 1
  rec.bytes = used + bytes
  ips[src] = ipN + 1
  rec.ips = ips
  await kvSave(kv, key, rec)
  if (Math.random() < 0.02) {
    try { await kv.delete('gate:sg:' + new Date(Date.now() - 2 * 86400000).toISOString().slice(0, 10)) } catch {}
  }
  return { allowed: true, used: rec.n, limit: perDay, remaining: Math.max(0, perDay - rec.n) }
}

async function gateQuota(kv, name, body) {
  let limit = DL_DAILY_LIMIT
  if (Number.isFinite(Number(body.limit))) limit = Number(body.limit)
  const day = gateDay()
  const key = 'gate:q:' + String(name).slice(0, 80)
  let rec = (await kvJson(kv, key)) || null
  if (!alive(rec) || rec.day !== day) rec = { day, n: 0 }
  if (limit <= 0) return { allowed: true, day, used: Number(rec.n) || 0, limit: 0, unlimited: true }
  if (rec.n >= limit) return { allowed: false, day, used: rec.n, limit }
  rec.n += 1
  await kvSave(kv, key, rec)
  return { allowed: true, day, used: rec.n, limit }
}

async function gateRegistry(kv, body) {
  const op = String(body.op || '')
  if (op === 'file-put') {
    const rec = body.record || {}
    const key = String(rec.key || '')
    if (!key) return { ok: false, error: 'key 为空' }
    const files = (await kvJson(kv, KV_FILES)) || {}
    const prev = files[key] || null
    files[key] = Object.assign({}, rec, { key })
    await kvSave(kv, KV_FILES, files)
    if (!prev || prev.deleted) {
      const meta = (await kvJson(kv, KV_META)) || { files: 0, icons: 0, pending: 0 }
      meta.files = (Number(meta.files) || 0) + 1
      if (String(rec.origin) === ICON_PREFIX) meta.icons = (Number(meta.icons) || 0) + 1
      if (!rec.claimed && !rec.synced) meta.pending = (Number(meta.pending) || 0) + 1
      meta.updated = Date.now()
      await kvSave(kv, KV_META, meta)
    }
    return { ok: true, key, existed: !!prev }
  }
  if (op === 'file-get') {
    const files = (await kvJson(kv, KV_FILES)) || {}
    return { ok: true, file: files[String(body.key || '')] || null }
  }
  if (op === 'file-gets') {
    const keys = Array.isArray(body.keys) ? body.keys.slice(0, 200) : []
    const files = (await kvJson(kv, KV_FILES)) || {}
    const out = {}
    for (const k of keys) {
      const key = String(k || '')
      out[key] = files[key] || null
    }
    return { ok: true, files: out }
  }
  if (op === 'file-del') {
    const files = (await kvJson(kv, KV_FILES)) || {}
    const cur = files[String(body.key || '')]
    if (!cur) return { ok: true, existed: false }
    if (!cur.deleted) {
      files[cur.key] = Object.assign({}, cur, { deleted: 1, deletedAt: Date.now() })
      await kvSave(kv, KV_FILES, files)
      const meta = (await kvJson(kv, KV_META)) || { files: 0, icons: 0, pending: 0 }
      meta.files = Math.max(0, (Number(meta.files) || 0) - 1)
      if (String(cur.origin) === ICON_PREFIX) meta.icons = Math.max(0, (Number(meta.icons) || 0) - 1)
      if (!cur.claimed && !cur.synced) meta.pending = Math.max(0, (Number(meta.pending) || 0) - 1)
      meta.updated = Date.now()
      await kvSave(kv, KV_META, meta)
    }
    return { ok: true, existed: true }
  }
  if (op === 'file-claim') {
    const keys = Array.isArray(body.keys) ? body.keys : []
    const files = (await kvJson(kv, KV_FILES)) || {}
    const claimed = []
    let metaDirty = false
    const meta = (await kvJson(kv, KV_META)) || { files: 0, icons: 0, pending: 0 }
    for (const k of keys) {
      const cur = files[String(k || '')]
      if (!cur || cur.claimed) continue
      files[cur.key] = Object.assign({}, cur, { claimed: Date.now() })
      claimed.push(cur.key)
      if (!cur.deleted && !cur.synced) {
        meta.pending = Math.max(0, (Number(meta.pending) || 0) - 1)
        metaDirty = true
      }
    }
    if (metaDirty) {
      meta.updated = Date.now()
      await kvSave(kv, KV_META, meta)
    }
    await kvSave(kv, KV_FILES, files)
    return { ok: true, claimed }
  }
  if (op === 'unclaimed-list' || op === 'file-map' || op === 'file-list') {
    const files = (await kvJson(kv, KV_FILES)) || {}
    let filesOut = []
    if (op === 'unclaimed-list') {
      for (const k of Object.keys(files)) {
        const v = files[k]
        if (!v || v.deleted || v.claimed || v.synced) continue
        filesOut.push(v)
        if (filesOut.length >= FILE_LIST_MAX) break
      }
    } else if (op === 'file-map') {
      for (const k of Object.keys(files)) {
        if (files[k]) filesOut.push(files[k])
        if (filesOut.length >= FILE_LIST_MAX) break
      }
    } else {
      const pfx = String(body.prefix || '')
      const limit = Math.min(Number(body.limit) || FILE_LIST_MAX, FILE_LIST_MAX)
      for (const k of Object.keys(files)) {
        if (!k.startsWith(pfx)) continue
        const v = files[k]
        if (!body.all && v.deleted) continue
        filesOut.push(v)
      }
      filesOut.sort((a, b) => (b.ts || 0) - (a.ts || 0))
      filesOut = filesOut.slice(0, limit)
    }
    return { ok: true, count: filesOut.length, files: filesOut }
  }
  if (op === 'bytes-add') {
    const mode = body.mode === 'relay' ? 'relay' : 'direct'
    const bytes = Math.max(0, Number(body.bytes) || 0)
    const month = gateMonth()
    const key = 'gate:m:' + month
    let rec = (await kvJson(kv, key)) || null
    if (!alive(rec) || rec.month !== month) rec = { month, relay: 0, direct: 0 }
    rec[mode] = (Number(rec[mode]) || 0) + bytes
    await kvSave(kv, key, rec)
    return { ok: true, month, relay: rec.relay, direct: rec.direct }
  }
  if (op === 'stats') {
    const month = gateMonth()
    const used = (await kvJson(kv, 'gate:m:' + month)) || {}
    const meta = (await kvJson(kv, KV_META)) || { files: 0, icons: 0, pending: 0 }
    return {
      ok: true,
      month,
      relay: Number(used.relay) || 0,
      direct: Number(used.direct) || 0,
      files: Number(meta.files) || 0,
      icons: Number(meta.icons) || 0,
      pending: Number(meta.pending) || 0,
    }
  }
  if (op === 'cfg-get') {
    const cfg = (await kvJson(kv, KV_CFG)) || null
    return { ok: true, cfg }
  }
  if (op === 'cfg-set') {
    const cur = (await kvJson(kv, KV_CFG)) || {}
    const patch = body.cfg || {}
    const next = Object.assign({}, cur)
    for (const k of Object.keys(patch)) {
      if (patch[k] === null || patch[k] === undefined) delete next[k]
      else next[k] = patch[k]
    }
    next.updatedAt = Date.now()
    await kvSave(kv, KV_CFG, next)
    return { ok: true, cfg: next, updatedAt: next.updatedAt }
  }
  if (op === 'submit-tick') {
    const sid = String(body.sid || '').slice(0, 32)
    if (!sid) return { ok: false, error: 'sid 为空' }
    const blob = (await kvJson(kv, KV_SUBMIT)) || {}
    const now = Date.now()
    const prev = blob[sid] || { ts: [] }
    const ts = (Array.isArray(prev.ts) ? prev.ts : []).filter(
      (t) => Number.isFinite(t) && now - t < SUBMIT_WINDOW_MS
    )
    ts.push(now)
    blob[sid] = { ts, updated: now }
    for (const k of Object.keys(blob)) {
      if (!blob[k] || !Number.isFinite(blob[k].updated) || now - blob[k].updated > 30 * 86400000) delete blob[k]
    }
    await kvSave(kv, KV_SUBMIT, blob)
    return { ok: true, used: ts.length }
  }
  if (op === 'submit-prune') {
    const days = Number(body.days) > 0 ? Number(body.days) : 30
    const cutoff = Date.now() - days * 86400000
    const blob = (await kvJson(kv, KV_SUBMIT)) || {}
    let removed = 0
    for (const k of Object.keys(blob)) {
      if (!blob[k] || !Number.isFinite(blob[k].updated) || blob[k].updated < cutoff) {
        delete blob[k]
        removed += 1
      }
    }
    if (removed) await kvSave(kv, KV_SUBMIT, blob)
    return { ok: true, removed }
  }
  return { ok: false, error: 'unknown op' }
}

async function gateAnn(kv, body) {
  const op = String(body.op || '')
  const pairCode = String(body.pairCode || '')
  const C = body && body.cfg && typeof body.cfg === 'object' ? body.cfg : {}
  const annTtlSec = Number(C.ttlSec) > 0 ? Number(C.ttlSec) : ANN_TTL
  const annRateMs = Number.isFinite(Number(C.rateMs)) ? Number(C.rateMs) : ANN_RATE_MS
  const pairDeviceMax = Number(C.pairDeviceMax) > 0 ? Number(C.pairDeviceMax) : ANN_PAIR_DEVICE_MAX
  if (op === 'ann-send') {
    const src = String(body.src || '').slice(0, 40)
    if (src && body.rate !== false) {
      const srcKey = 'gate:ann:s:' + src
      const sr = (await kvJson(kv, srcKey)) || null
      const now = Date.now()
      const win = 60 * 1000
      const fresh = sr && Number.isFinite(sr.w) && now - sr.w < win
      const n = fresh ? Number(sr.n) || 0 : 0
      if (n >= ANN_SEND_PER_MIN) return { ok: false, error: 'rate_limited' }
      await kvSave(kv, srcKey, { w: fresh ? sr.w : now, n: n + 1, _exp: now + 3600 * 1000 })
    }
    const rateKey = 'gate:ann:r:' + pairCode
    const prev = (await kvJson(kv, rateKey)) || null
    // rate: false 供管理后台使用：喊话由已登录的维护者触发，不受间隔限制
    if (body.rate !== false && alive(prev) && Number.isFinite(prev.t) && Date.now() - prev.t < annRateMs) {
      return { ok: false, error: 'rate_limited' }
    }
    const regKey = 'gate:ann:d:' + pairCode
    const reg = (await kvJson(kv, regKey)) || {}
    const cutoff = Date.now() - ANN_BIND_TTL * 1000
    let cleaned = false
    for (const dev of Object.keys(reg)) {
      const v = reg[dev]
      const t = v && typeof v === 'object' ? v.t : v
      if (!Number.isFinite(t) || t < cutoff) { delete reg[dev]; cleaned = true }
    }
    if (cleaned) await kvSave(kv, regKey, reg)
    let targets
    if (Array.isArray(body.targets)) {
      targets = [...new Set(body.targets.map(String).filter((t) => reg[t]))]
      if (targets.length === 0) return { ok: false, error: 'no_device' }
    } else {
      targets = Object.keys(reg)
      if (targets.length === 0) return { ok: false, error: 'no_device' }
    }
    await kvSave(kv, rateKey, { t: Date.now() })
    await kvSave(kv, 'gate:ann:m:' + pairCode, {
      _exp: Date.now() + annTtlSec * 1000,
      id: String(body.id || ''),
      text: String(body.text || ''),
      from: String(body.from || ''),
      duration: Number(body.duration) || ANN_DURATION_DEFAULT,
      ts: Date.now(),
      targets,
      consumed: {},
    })
    return { ok: true, devices: targets.length, skipped: body.targets ? body.targets.length - targets.length : 0 }
  }
  if (op === 'ann-poll') {
    const deviceId = String(body.deviceId || '')
    const name = String(body.name || '').slice(0, 32)
    const regKey = 'gate:ann:d:' + pairCode
    const msgKey = 'gate:ann:m:' + pairCode
    const [regRaw, msg] = await Promise.all([kvJson(kv, regKey), kvJson(kv, msgKey)])
    const reg = regRaw || {}
    const prev = reg[deviceId]
    const now = Date.now()
    if (!prev && Object.keys(reg).length === 0 && body.ipHash && body.cfg && body.cfg.newPairMax) {
      const day = new Date(now).toISOString().slice(0, 10)
      const quotaKey = `ann:pair:${body.ipHash}:${day}`
      const next = await kvUpdate(kv, quotaKey, (current) => {
        const used = Number(current?.n) || 0
        return used >= Number(body.cfg.newPairMax) ? undefined : { n: used + 1, _exp: now + 2 * 86400 * 1000 }
      })
      if (!next) return { ok: false, error: 'pair_quota' }
    }
    const stale = !prev || now - (Number(prev.t) || 0) > ANN_TOUCH_MS
    if (stale || String((prev && prev.n) || '') !== name) {
      // 单个配对码下最多登记这么多台在线设备，防止用随机设备码把注册表撑大
      if (!prev && Object.keys(reg).length >= pairDeviceMax) {
        return { ok: false, error: 'pair_full' }
      }
      reg[deviceId] = { t: now, n: name }
      await kvSave(kv, regKey, reg)
    }
    if (!alive(msg)) {
      if (msg) { try { await kv.delete(msgKey) } catch {} }
      return { ok: true, msg: null }
    }
    if (Array.isArray(msg.targets) && !msg.targets.includes(deviceId)) return { ok: true, msg: null }
    if (msg.consumed && msg.consumed[deviceId]) return { ok: true, msg: null }
    if (!msg.consumed) msg.consumed = {}
    msg.consumed[deviceId] = true
    const tgt = Array.isArray(msg.targets) && msg.targets.length ? msg.targets : [deviceId]
    if (Object.keys(msg.consumed).length >= tgt.length) {
      try { await kv.delete(msgKey) } catch {}
    } else {
      await kvSave(kv, msgKey, msg)
    }
    return { ok: true, msg }
  }
  if (op === 'ann-list') {
    // 避免拿到 6 位码后匿名枚举教室里在线的是谁。
    // 注意：poll 本身不需要鉴权，攻击者可以先 poll 注册自己的设备码再 list，
    // 所以路由层（handleAnnounceList）必须用管理令牌兜底，这里的绑定校验只是补充。
    const deviceId = String(body.deviceId || '').trim()
    const regKey = 'gate:ann:d:' + pairCode
    const reg = (await kvJson(kv, regKey)) || {}
    if (body.admin !== true) {
      if (!/^[0-9a-f]{16,64}$/i.test(deviceId)) return { ok: false, error: 'bad_request' }
      if (!reg[deviceId]) return { ok: false, error: 'forbidden' }
    }
    const cutoff = Date.now() - ANN_BIND_TTL * 1000
    const devices = []
    let cleaned = false
    for (const [dev, v] of Object.entries(reg)) {
      const t = v && typeof v === 'object' ? v.t : v
      if (!Number.isFinite(t) || t < cutoff) {
        delete reg[dev]
        cleaned = true
        continue
      }
      devices.push({ id: dev, name: v && typeof v === 'object' ? String(v.n || '') : '', ts: t })
    }
    // 同上：没清理就不写，避免覆盖并发心跳
    if (cleaned) await kvSave(kv, regKey, reg)
    devices.sort((a, b) => b.ts - a.ts)
    return { ok: true, devices }
  }
  return { ok: false, error: 'unknown op' }
}

// ---- 远程控制中继 op ----
async function gateRelay(kv, body) {
  const op = String(body.op || '')
  const pairCode = String(body.pairCode || '')
  const now = Date.now()
  if (op === 'rmc-exec') {
    const src = String(body.src || '').slice(0, 40)
    if (src) {
      const srcKey = 'gate:rmc:s:' + src
      const sr = (await kvJson(kv, srcKey)) || null
      const win = 60 * 1000
      const fresh = sr && Number.isFinite(sr.w) && now - sr.w < win
      const n = fresh ? Number(sr.n) || 0 : 0
      if (n >= RMC_SEND_PER_MIN) return { ok: false, error: 'rate_limited' }
      await kvSave(kv, srcKey, { w: fresh ? sr.w : now, n: n + 1, _exp: now + 3600 * 1000 })
    }
    const regKey = 'gate:rmc:d:' + pairCode
    const reg = (await kvJson(kv, regKey)) || {}
    const cutoff = now - RMC_BIND_TTL * 1000
    let cleaned = false
    for (const dev of Object.keys(reg)) {
      const v = reg[dev]
      const t = v && typeof v === 'object' ? v.t : v
      if (!Number.isFinite(t) || t < cutoff) { delete reg[dev]; cleaned = true }
    }
    if (cleaned) await kvSave(kv, regKey, reg)
    if (Object.keys(reg).length === 0) return { ok: false, error: 'no_device' }
    const id = `${now.toString(36)}-${Math.random().toString(36).slice(2, 8)}`
    const job = cleanRelayJob(body)
    await kvSave(kv, 'gate:rmc:j:' + pairCode + ':' + id, {
      _exp: now + RMC_TTL * 1000,
      id,
      job,
      ts: now,
    })
    await kvSave(kv, 'gate:rmc:q:' + pairCode, { id, ts: now, _exp: now + RMC_TTL * 1000 })
    return { ok: true, id }
  }
  if (op === 'rmc-poll') {
    const deviceId = String(body.deviceId || '')
    const regKey = 'gate:rmc:d:' + pairCode
    const prev = (await kvJson(kv, regKey)) || {}
    if (!prev[deviceId] && Object.keys(prev).length >= RMC_PAIR_DEVICE_MAX) {
      return { ok: false, error: 'pair_full' }
    }
    const touch = prev[deviceId]
    if (!touch || now - (Number(touch.t) || 0) > RMC_TOUCH_MS) {
      prev[deviceId] = { t: now }
      await kvSave(kv, regKey, prev)
    }
    const qKey = 'gate:rmc:q:' + pairCode
    const pending = (await kvJson(kv, qKey)) || null
    if (!pending || !pending.id) return { ok: true, job: null }
    const jKey = 'gate:rmc:j:' + pairCode + ':' + pending.id
    const rec = (await kvJson(kv, jKey)) || null
    if (!rec || !alive(rec)) {
      try { await kv.delete(jKey) } catch {}
      return { ok: true, job: null }
    }
    if (rec.takenBy && rec.takenBy !== deviceId) return { ok: true, job: null }
    const isNew = !rec.takenBy
    rec.takenBy = deviceId
    if (isNew) await kvSave(kv, jKey, rec)
    return { ok: true, id: rec.id, job: rec.job }
  }
  if (op === 'rmc-result') {
    const id = String(body.id || '')
    if (!id) return { ok: false, error: 'bad_request' }
    const jKey = 'gate:rmc:j:' + pairCode + ':' + id
    const rec = (await kvJson(kv, jKey)) || null
    if (!rec) return { ok: false, error: 'not_found' }
    const result = {
      _exp: now + RMC_RESULT_TTL * 1000,
      id,
      ok: body.ok === true,
      result: String(body.result == null ? '' : body.result).slice(0, RMC_RESULT_MAX),
      error: String(body.error == null ? '' : body.error).slice(0, RMC_RESULT_MAX),
      done: true,
      ts: now,
      by: String(body.deviceId || '').slice(0, 64),
    }
    await kvSave(kv, 'gate:rmc:r:' + pairCode + ':' + id, result)
    rec.done = true
    if (rec.takenBy) {
      await kvSave(kv, 'gate:rmc:res:' + pairCode + ':' + rec.takenBy, { id, ts: now, _exp: now + RMC_RESULT_TTL * 1000 })
    }
    try { await kv.delete(jKey) } catch {}
    return { ok: true }
  }
  if (op === 'rmc-check') {
    const id = String(body.id || '')
    const rKey = 'gate:rmc:r:' + pairCode + ':' + id
    const rec = (await kvJson(kv, rKey)) || null
    if (!rec || !alive(rec)) return { ok: true, done: false }
    return { ok: true, done: true, id: rec.id, ok: rec.ok, result: rec.result, error: rec.error, ts: rec.ts }
  }
  if (op === 'rmc-status') {
    const regKey = 'gate:rmc:d:' + pairCode
    const reg = (await kvJson(kv, regKey)) || {}
    const cutoff = now - RMC_BIND_TTL * 1000
    let n = 0
    for (const dev of Object.keys(reg)) {
      const v = reg[dev]
      const t = v && typeof v === 'object' ? v.t : v
      if (Number.isFinite(t) && t >= cutoff) n += 1
    }
    return { ok: true, online: n }
  }
  return { ok: false, error: 'unknown op' }
}

function cleanRelayJob(body) {
  const job = {}
  const action = String(body.action || '').slice(0, 40)
  job.action = action
  if (body.text !== undefined && body.text !== null) job.text = String(body.text).slice(0, RMC_TEXT_MAX)
  if (body.from !== undefined && body.from !== null) job.from = String(body.from).slice(0, RMC_FROM_MAX)
  if (body.duration !== undefined) job.duration = Math.max(0, Math.min(600, Number(body.duration) || 0))
  if (body.speak !== undefined) job.speak = body.speak === true
  if (body.minutes !== undefined) job.minutes = Math.max(0, Math.min(600, Number(body.minutes) || 0))
  if (body.level !== undefined) job.level = Math.max(0, Math.min(100, Number(body.level) || 0))
  if (body.muted !== undefined) job.muted = body.muted === true
  if (body.stretch !== undefined) job.stretch = body.stretch === true
  if (typeof body.image === 'string' && body.image.length > 0 && body.image.length <= RMC_IMAGE_MAX_BYTES) {
    job.image = body.image
  }
  return job
}

async function relayOp(env, payload) {
  if (!env.DL_GATE) return null
  try {
    const id = env.DL_GATE.idFromName(RMC_ID)
    const res = await env.DL_GATE.get(id).fetch('https://dl-gate/op', {
      method: 'POST',
      body: JSON.stringify(Object.assign({}, payload)),
    })
    return await res.json()
  } catch (err) {
    console.error('relay op error:', err && err.message)
    return null
  }
}

async function gateDispatch(kv, name, body) {
  const op = String(body.op || 'check')
  if (name === ANN_ID) return gateAnn(kv, body)
  if (name === RMC_ID) return gateRelay(kv, body)
  if (op === 'sign-check') return gateSignCheck(kv, body)
  if (op === 'mirror-check') return gateMirrorCheck(kv, body)
  if (name === REGISTRY_ID) return gateRegistry(kv, body)
  return gateQuota(kv, name, body)
}

function makeGate(kv) {
  if (!kv) return null
  const makeStub = (name) => ({
    async fetch(_url, init) {
      let body = {}
      try { body = JSON.parse((init && init.body) || '{}') } catch {}
      let out
      try {
        out = await gateDispatch(kv, name, body)
      } catch (err) {
        out = { ok: false, error: String((err && err.message) || err).slice(0, 120) }
      }
      return new Response(JSON.stringify(out || { ok: false }), {
        headers: { 'content-type': 'application/json' },
      })
    },
  })
  return {
    idFromName(name) { return makeStub(name) },
    get(stub) { return stub },
  }
}

function iconKeyOk(key) {
  if (typeof key !== 'string') return false
  if (key.length < 6 || key.length > 300) return false
  if (!key.startsWith(ICON_PREFIX + '/')) return false
  if (key.includes('..') || key.includes('//')) return false
  if (/[\u0000-\u001f\u007f\\]/.test(key)) return false
  return true
}

async function handleIcon(request, env, ctx) {
  const url = new URL(request.url)
  const key = url.searchParams.get('k') || ''
  if (!iconKeyOk(key)) return json({ error: '图标地址无效' }, 400, request, env)

  const method = request.method === 'HEAD' ? 'HEAD' : 'GET'






  const cache = globalThis.caches && globalThis.caches.default
  const cacheKey = new Request(`https://icon.cache.invalid/?k=${encodeURIComponent(key)}`)
  if (ctx && cache) {
    try {
      const hit = await cache.match(cacheKey)
      if (hit) {
        const headers = new Headers(hit.headers)
        headers.set('X-Icon-Cache', 'HIT')
        return new Response(method === 'HEAD' ? null : hit.body, { status: hit.status, headers })
      }
    } catch (err) {

      console.error('icon cache read error:', err && err.message)
    }
  }

  let relay
  try {
    relay = await relayOpen(env, key, method, request.headers.get('Range'))
  } catch (err) {
    console.error('icon relay error:', err && err.message)
    return json({ error: '图标服务暂时不可用' }, 502, request, env)
  }
  if (!relay.reader && !relay.body) return json({ error: relay.text || '图标不存在' }, relay.status || 502, request, env)

  const size = Number(relay.headers['content-length'] || 0)
  if (size > ICON_MAX_BYTES) {
    if (relay.reader) { try { relay.reader.releaseLock() } catch {} }
    try { relay.socket.close() } catch {}
    return json({ error: '图标文件过大' }, 413, request, env)
  }

  const res = relayRespond(relay, method, null)
  const headers = new Headers(res.headers)
  headers.set('Cache-Control', `public, max-age=${ICON_EDGE_TTL}, immutable`)
  headers.set('Access-Control-Allow-Origin', '*')



  headers.set('X-Content-Type-Options', 'nosniff')
  headers.set('Content-Security-Policy', "default-src 'none'; sandbox")


  headers.set('Content-Type', DEFAULT_CONTENT_TYPE)

  if (method === 'HEAD') {
    return new Response(null, { status: res.status, headers })
  }



  const body = await res.arrayBuffer()






  const sniffed = sniffImage(body)
  if (!sniffed) {
    return json({ error: '不是受支持的图片格式（只收 PNG / JPEG / GIF / WebP / BMP / ICO）' }, 415, request, env)
  }
  headers.set('Content-Type', sniffed)

  if (ctx && cache && res.status === 200) {
    const cacheHeaders = new Headers(headers)
    cacheHeaders.delete('X-Icon-Cache')
    ctx.waitUntil(
      cache.put(cacheKey, new Response(body, { status: 200, headers: cacheHeaders })).catch((err) => {
        console.error('icon cache write error:', err && err.message)
      })
    )
  }

  headers.set('X-Icon-Cache', 'MISS')
  return new Response(body, { status: res.status, headers })
}

function closePreviewRelay(relay) {
  if (!relay) return
  try { if (relay.previewReader) relay.previewReader.releaseLock() } catch {}
  try { if (relay.reader) relay.reader.releaseLock() } catch {}
  try { relay.socket.close() } catch {}
}

async function readPreviewPrefix(relay, size = 12) {
  const reader = relay.body ? relay.body.getReader() : relay.reader
  if (!reader) return null
  relay.previewReader = reader
  const prefix = new Uint8Array(Math.max(12, size))
  let offset = 0
  let rest = new Uint8Array(0)
  while (offset < prefix.length) {
    const { value, done } = await reader.read()
    if (done) return offset > 0 ? { reader, prefix: prefix.slice(0, offset), rest, emitPrefix: true } : null
    if (!value) continue
    const bytes = value instanceof Uint8Array ? value : new Uint8Array(value.buffer || value)
    const needed = prefix.length - offset
    if (bytes.length >= needed) {
      prefix.set(bytes.subarray(0, needed), offset)
      rest = bytes.slice(needed)
      break
    }
    prefix.set(bytes, offset)
    offset += bytes.length
  }
  return { reader, prefix, rest }
}

function cappedPreviewStream(relay, initial) {
  const emitPrefix = initial.emitPrefix !== false
  let total = emitPrefix ? initial.prefix.length + initial.rest.length : 0
  return new ReadableStream({
    start(controller) {
      if (total + (emitPrefix ? initial.prefix.length : 0) + initial.rest.length > PREVIEW_MAX_BYTES) {
        controller.error(new Error('preview size limit exceeded'))
        closePreviewRelay(relay)
        return
      }
      if (emitPrefix && initial.prefix.length) controller.enqueue(initial.prefix)
      if (initial.rest.length) controller.enqueue(initial.rest)
    },
    async pull(controller) {
      try {
        const { value, done } = await initial.reader.read()
        if (done) {
          controller.close()
          closePreviewRelay(relay)
          return
        }
        if (!value) return
        const bytes = value instanceof Uint8Array ? value : new Uint8Array(value.buffer || value)
        if (total + bytes.byteLength > PREVIEW_MAX_BYTES) {
          controller.error(new Error('preview size limit exceeded'))
          closePreviewRelay(relay)
          return
        }
        total += bytes.byteLength
        if (bytes.byteLength) controller.enqueue(bytes)
      } catch (err) {
        controller.error(err)
        closePreviewRelay(relay)
      }
    },
    cancel() {
      closePreviewRelay(relay)
    },
  })
}

function previewHeaders(relay, type, method) {
  const headers = new Headers()
  const length = Number(relay.headers['content-length'])
  if (Number.isFinite(length) && length >= 0) headers.set('Content-Length', String(length))
  if (relay.headers['content-range']) headers.set('Content-Range', relay.headers['content-range'])
  headers.set('Content-Type', type)
  headers.set('Accept-Ranges', 'bytes')
  headers.set('Cache-Control', `public, max-age=${PREVIEW_EDGE_TTL}, immutable`)
  headers.set('Access-Control-Allow-Origin', '*')
  headers.set('X-Content-Type-Options', 'nosniff')
  headers.set('Content-Security-Policy', "default-src 'none'; sandbox")
  if (method === 'HEAD') headers.delete('Content-Range')
  return headers
}

async function handlePreview(request, env) {
  const url = new URL(request.url)
  const key = url.searchParams.get('k') || ''
  // 与持久化 URL 保持同一严格形状：仅一个 k，且只能读 preview/ 下的安全对象键。
  if ([...url.searchParams.keys()].length !== 1 || !url.searchParams.has('k') || !previewKeyOk(key)) {
    return json({ error: '预览图地址无效' }, 400, request, env)
  }
  const method = request.method === 'HEAD' ? 'HEAD' : 'GET'
  const range = request.headers.get('Range')
  if (range && !/^bytes=(?:\d*-\d*)$/.test(range.trim())) {
    return new Response(null, { status: 416, headers: { 'Accept-Ranges': 'bytes' } })
  }

  let relay
  try {
    relay = await relayOpen(env, key, method, range)
  } catch (err) {
    console.error('preview relay error:', err && err.message)
    return json({ error: '预览图服务暂时不可用' }, 502, request, env)
  }
  if (!relay.reader && !relay.body) {
    if (relay.status === 416) return new Response(null, { status: 416, headers: { 'Accept-Ranges': 'bytes' } })
    return json({ error: '预览图不存在或暂不可用' }, relay.status === 404 ? 404 : 502, request, env)
  }
  if (![200, 206].includes(relay.status)) {
    closePreviewRelay(relay)
    return json({ error: '预览图不存在或暂不可用' }, relay.status === 404 ? 404 : 502, request, env)
  }

  const declared = Number(relay.headers['content-length'])
  if ((Number.isFinite(declared) && declared > PREVIEW_MAX_BYTES) || (method === 'HEAD' && (!Number.isFinite(declared) || declared <= 0))) {
    closePreviewRelay(relay)
    return json({ error: '预览图文件过大或长度无效' }, method === 'HEAD' ? 502 : 413, request, env)
  }
  const totalMatch = /^bytes \d+-\d+\/(\d+)$/.exec(relay.headers['content-range'] || '')
  if (totalMatch && Number(totalMatch[1]) > PREVIEW_MAX_BYTES) {
    closePreviewRelay(relay)
    return json({ error: '预览图文件过大' }, 413, request, env)
  }

  let initial = null
  try {
    if (method === 'GET' && relay.status === 200) {
      initial = await readPreviewPrefix(relay, PREVIEW_HEADER_BYTES)
    } else {
      // HEAD 和 Range 的正文不从对象第 0 字节开始，必须另取前缀做魔数校验。
      const prefixRelay = await relayOpen(env, key, 'GET', `bytes=0-${PREVIEW_HEADER_BYTES - 1}`)
      if (prefixRelay.reader || prefixRelay.body) {
        if ([200, 206].includes(prefixRelay.status)) {
          const probed = await readPreviewPrefix(prefixRelay, PREVIEW_HEADER_BYTES)
          if (probed && PREVIEW_READ_TYPES.has(sniffImage(probed.prefix))) {
            const reader = relay.body ? relay.body.getReader() : relay.reader
            relay.previewReader = reader
            initial = { reader, prefix: probed.prefix, rest: new Uint8Array(0), emitPrefix: false }
          }
        }
        closePreviewRelay(prefixRelay)
      }
    }
  } catch (err) {
    console.error('preview prefix error:', err && err.message)
    closePreviewRelay(relay)
    return json({ error: '预览图校验失败' }, 415, request, env)
  }
  const type = initial ? sniffImage(initial.prefix) : ''
  if (!initial || !PREVIEW_READ_TYPES.has(type)) {
    closePreviewRelay(relay)
    return json({ error: '不是受支持的预览图格式（只收 PNG / JPEG / WebP / GIF / BMP）' }, 415, request, env)
  }
  const dims = previewDimensionsOk(initial.prefix)
  if (!dims.ok) {
    closePreviewRelay(relay)
    return json({ error: '预览图尺寸过大（最长边 8192px、总像素不超过 4000 万）' }, 413, request, env)
  }
  if (initial.prefix.length + initial.rest.length > PREVIEW_MAX_BYTES) {
    closePreviewRelay(relay)
    return json({ error: '预览图文件过大' }, 413, request, env)
  }

  const headers = previewHeaders(relay, type, method)
  if (method === 'HEAD') {
    closePreviewRelay(relay)
    return new Response(null, { status: relay.status, headers })
  }
  return new Response(cappedPreviewStream(relay, initial), { status: relay.status, headers })
}

async function announceOp(env, payload) {
  if (!env.DL_GATE) return null
  try {
    const S = await settingsOf(env)
    const body = Object.assign({}, payload, {
      cfg: {
        textMax: Number(S.annTextMax) || ANN_TEXT_MAX,
        ttlSec: Number(S.annTtlSec) || ANN_TTL,
        rateMs: Number.isFinite(Number(S.annRateSec)) ? Number(S.annRateSec) * 1000 : ANN_RATE_MS,
        pairDeviceMax: Number(S.annPairDeviceMax) || ANN_PAIR_DEVICE_MAX,
        newPairMax: Math.max(1, Number(S.annNewPairPerIpDay) || ANN_NEW_PAIR_PER_IP_DAY),
      },
    })
    const id = env.DL_GATE.idFromName(ANN_ID)
    const res = await env.DL_GATE.get(id).fetch('https://dl-gate/op', {
      method: 'POST',
      body: JSON.stringify(body),
    })
    return await res.json()
  } catch (err) {
    console.error('announce op error:', err && err.message)
    return null
  }
}

async function handleAnnounceSend(request, env) {
  let data
  try {
    data = await request.json()
  } catch {
    return json({ error: 'bad_request' }, 400, request, env)
  }

  const pairCode = String(data?.pairCode || '').trim()
  const text = String(data?.text || '').trim()
  const from = String(data?.from || '').trim()
  let duration = Number(data?.duration) || ANN_DURATION_DEFAULT
  const annTextMax = Math.max(10, Number((await settingsOf(env)).annTextMax) || ANN_TEXT_MAX)

  if (!/^\d{6}$/.test(pairCode)) return json({ error: 'bad_request' }, 400, request, env)
  if (!text || text.length > annTextMax) {
    return json({ error: 'bad_request' }, 400, request, env)
  }
  if (from.length > ANN_FROM_MAX) return json({ error: 'bad_request' }, 400, request, env)
  if (!(duration >= ANN_DURATION_MIN && duration <= ANN_DURATION_MAX)) {
    duration = ANN_DURATION_DEFAULT
  }

  const id = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`


  const targets = Array.isArray(data?.targets)
    ? data.targets.map((t) => String(t).trim()).filter((t) => /^[0-9a-f]{16,64}$/i.test(t))
    : undefined
  const src = (await sha256Hex(`${clientIpOf(request)}|${deviceIdOf(request)}`)).slice(0, 24)
  const out = await announceOp(env, { op: 'ann-send', pairCode, text, from, duration, id, targets, src })
  if (!out) return json({ error: 'internal' }, 500, request, env)
  if (out.ok) return json({ ok: true, id, devices: out.devices || 0 }, 200, request, env)
  if (out.error === 'rate_limited') return json({ error: 'rate_limited' }, 429, request, env)
  if (out.error === 'no_device') return json({ error: 'no_device' }, 403, request, env)
  return json({ error: 'internal' }, 500, request, env)
}

async function handleRelayExec(request, env) {
  let data
  try { data = await request.json() } catch { return json({ error: 'bad_request' }, 400, request, env) }
  const pairCode = String(data?.pairCode || '').trim()
  if (!/^\d{6}$/.test(pairCode)) return json({ error: 'bad_request' }, 400, request, env)
  const action = String(data?.action || '').trim()
  if (!action) return json({ error: 'bad_request' }, 400, request, env)
  const src = (await sha256Hex(`${clientIpOf(request)}|${deviceIdOf(request)}`)).slice(0, 24)
  const out = await relayOp(env, Object.assign({}, data, { op: 'rmc-exec', pairCode, action, src }))
  if (!out) return json({ error: 'internal' }, 500, request, env)
  if (out.ok) return json({ ok: true, id: out.id }, 200, request, env)
  if (out.error === 'rate_limited') return json({ error: 'rate_limited' }, 429, request, env)
  if (out.error === 'no_device') return json({ error: 'no_device' }, 403, request, env)
  return json({ error: 'internal' }, 500, request, env)
}

async function handleRelayPoll(request, env) {
  const url = new URL(request.url)
  const deviceId = (url.searchParams.get('deviceId') || '').trim()
  const pairCode = (url.searchParams.get('pairCode') || '').trim()
  if (!/^[0-9a-f]{16,64}$/i.test(deviceId) || !/^\d{6}$/.test(pairCode)) {
    return json({ error: 'bad_request' }, 400, request, env)
  }
  const out = await relayOp(env, { op: 'rmc-poll', deviceId, pairCode })
  if (!out) return json({ error: 'internal' }, 500, request, env)
  if (!out.ok) {
    if (out.error === 'pair_full') return json({ error: 'pair_full', message: '这个配对码下的设备数已满。' }, 429, request, env)
    return json({ error: out.error || 'unknown_pair' }, 403, request, env)
  }
  if (!out.job) return new Response(null, { status: 204, headers: corsHeaders(request, env) })
  return json({ ok: true, id: out.id, job: out.job }, 200, request, env)
}

async function handleRelayResult(request, env) {
  let data
  try { data = await request.json() } catch { return json({ error: 'bad_request' }, 400, request, env) }
  const pairCode = String(data?.pairCode || '').trim()
  const id = String(data?.id || '').trim()
  const deviceId = String(data?.deviceId || '').trim()
  if (!/^\d{6}$/.test(pairCode) || !id || !/^[0-9a-f]{16,64}$/i.test(deviceId)) {
    return json({ error: 'bad_request' }, 400, request, env)
  }
  const out = await relayOp(env, {
    op: 'rmc-result', pairCode, id, deviceId,
    ok: data?.ok === true,
    result: data?.result == null ? '' : String(data.result),
    error: data?.error == null ? '' : String(data.error),
  })
  if (!out) return json({ error: 'internal' }, 500, request, env)
  if (!out.ok) return json({ error: out.error || 'not_found' }, 403, request, env)
  return json({ ok: true }, 200, request, env)
}

async function handleRelayCheck(request, env) {
  const url = new URL(request.url)
  const pairCode = (url.searchParams.get('pairCode') || '').trim()
  const id = (url.searchParams.get('id') || '').trim()
  if (!/^\d{6}$/.test(pairCode) || !id) return json({ error: 'bad_request' }, 400, request, env)
  const out = await relayOp(env, { op: 'rmc-check', pairCode, id })
  if (!out) return json({ error: 'internal' }, 500, request, env)
  if (!out.ok) return json({ error: out.error || 'internal' }, 403, request, env)
  return json({ ok: true, done: out.done === true, id: out.id || '', ok: out.ok === true, result: out.result || null, error: out.error || null, ts: out.ts || 0 }, 200, request, env)
}

async function handleRelayStatus(request, env) {
  const url = new URL(request.url)
  const pairCode = (url.searchParams.get('pairCode') || '').trim()
  if (!/^\d{6}$/.test(pairCode)) return json({ error: 'bad_request' }, 400, request, env)
  const out = await relayOp(env, { op: 'rmc-status', pairCode })
  if (!out) return json({ error: 'internal' }, 500, request, env)
  if (!out.ok) return json({ error: out.error || 'internal' }, 403, request, env)
  return json({ ok: true, online: Math.max(0, Number(out.online) || 0) }, 200, request, env)
}
async function handleAnnouncePoll(request, env) {
  const url = new URL(request.url)
  const deviceId = (url.searchParams.get('deviceId') || '').trim()
  const pairCode = (url.searchParams.get('pairCode') || '').trim()
  const name = (url.searchParams.get('name') || '').trim().slice(0, 32)
  if (!/^[0-9a-f]{16,64}$/i.test(deviceId) || !/^\d{6}$/.test(pairCode)) {
    return json({ error: 'bad_request' }, 400, request, env)
  }

  const ipHash = (await sha256Hex(reqIp(request))).slice(0, 24)
  const out = await announceOp(env, { op: 'ann-poll', deviceId, pairCode, name, ipHash })
  if (!out) return json({ error: 'internal' }, 500, request, env)
  if (!out.ok) {
    if (out.error === 'pair_full') {
      return json({ error: 'pair_full', message: '这个配对码下的设备数已满。' }, 429, request, env)
    }
    if (out.error === 'pair_quota') {
      return json({ error: 'pair_quota' }, 429, request, env)
    }
    return json({ error: out.error || 'unknown_pair' }, 403, request, env)
  }
  if (!out.msg) return new Response(null, { status: 204, headers: corsHeaders(request, env) })
  return json(
    {
      id: out.msg.id,
      text: out.msg.text,
      from: out.msg.from,
      duration: out.msg.duration,
      ts: out.msg.ts,
    },
    200,
    request,
    env
  )
}

async function handleAnnounceList(request, env) {
  if (!adminOk(request, env)) return json({ error: '未授权' }, 401, request, env)
  const url = new URL(request.url)
  const pairCode = (url.searchParams.get('pairCode') || '').trim()
  if (!/^\d{6}$/.test(pairCode)) return json({ error: 'bad_request' }, 400, request, env)

  const out = await announceOp(env, { op: 'ann-list', pairCode, admin: true })
  if (!out) return json({ error: 'internal' }, 500, request, env)
  if (!out.ok) {
    return json({ error: out.error || 'forbidden' }, out.error === 'bad_request' ? 400 : 403, request, env)
  }
  return json({ ok: true, devices: out.devices || [] }, 200, request, env)
}

// 官方包里由打包脚本注入一份构建签名（build-stamp.txt），请求头带上；
// 协议与迁移顺序见 csh-win7-repo/docs/正版校验与服务端接入.md，

const LIC_ACTIVATE_PATH = '/api/license/activate'

const CHALLENGE_COOKIE = 'csh_clr'
const CHALLENGE_TTL_MS = 10 * 60 * 1000
const CHALLENGE_MARK_MS = 10 * 60 * 1000
const CHALLENGE_NONCE_MS = 2 * 60 * 1000
const CHALLENGE_DIFFICULTY = 16
const challengeMarks = new Map()
const challengeFails = new Map()
const challengeRl = new Map()

function challengeSecret(env) {
  return String((env && (env.CSH_CHALLENGE_SECRET || env.CSH_LICENSE_SECRET)) || '')
}

function challengeEqual(a, b) {
  const x = String(a || ''), y = String(b || '')
  if (x.length !== y.length) return false
  let out = 0
  for (let i = 0; i < x.length; i++) out |= x.charCodeAt(i) ^ y.charCodeAt(i)
  return out === 0
}

function challengeB64(text) {
  return btoa(String(text)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')
}

function challengeUnb64(text) {
  let s = String(text || '').replace(/-/g, '+').replace(/_/g, '/')
  while (s.length % 4) s += '='
  return atob(s)
}

async function challengeSign(env, payload) {
  const secret = challengeSecret(env)
  if (!secret) return ''
  const body = challengeB64(payload)
  const sig = toHex(await hmacSha256(new TextEncoder().encode(secret), body))
  return `${body}.${sig}`
}

async function challengeRead(env, token) {
  const secret = challengeSecret(env)
  if (!secret || !token) return null
  const i = token.lastIndexOf('.')
  if (i < 1) return null
  const body = token.slice(0, i)
  const sig = token.slice(i + 1)
  const want = toHex(await hmacSha256(new TextEncoder().encode(secret), body))
  if (!challengeEqual(sig, want)) return null
  try {
    const obj = JSON.parse(challengeUnb64(body))
    return obj && obj.e > Date.now() ? obj : null
  } catch {
    return null
  }
}

function challengeCookie(request) {
  for (const part of String(request.headers.get('cookie') || '').split(';')) {
    const at = part.indexOf('=')
    if (at < 0) continue
    if (part.slice(0, at).trim() === CHALLENGE_COOKIE) return part.slice(at + 1).trim()
  }
  return ''
}

function challengeMark(ip, score) {
  const key = String(ip || '')
  if (!key || key === 'unknown') return
  challengeMarks.set(key, { until: Date.now() + CHALLENGE_MARK_MS, score: Number(score) || 0 })
  if (challengeMarks.size > 5000) {
    const now = Date.now()
    for (const [k, v] of challengeMarks) {
      if (v.until <= now) challengeMarks.delete(k)
      if (challengeMarks.size <= 4000) break
    }
  }
}

function challengeNeeded(ip, env) {
  if (String((env && env.CSH_CHALLENGE_FORCE) || '') === '1') return true
  const rec = challengeMarks.get(String(ip || ''))
  return !!rec && rec.until > Date.now()
}

function challengeRate(ip, kind, perMinute, globalPerMinute) {
  const minute = Math.floor(Date.now() / 60000)
  const key = `${kind}:${ip}:${minute}`
  const gkey = `${kind}:__global__:${minute}`
  let rec = challengeRl.get(key)
  if (!rec) { rec = { n: 0 }; challengeRl.set(key, rec) }
  let global = challengeRl.get(gkey)
  if (!global) { global = { n: 0 }; challengeRl.set(gkey, global) }
  if (rec.n >= perMinute || global.n >= globalPerMinute) return false
  rec.n++
  global.n++
  if (challengeRl.size > 10000) {
    for (const [k, v] of challengeRl) {
      if (!k.endsWith(`:${minute}`)) challengeRl.delete(k)
      if (challengeRl.size <= 8000) break
    }
  }
  return true
}

function challengeFail(ip, now = Date.now()) {
  const key = String(ip || '')
  if (!key || key === 'unknown') return 0
  let rec = challengeFails.get(key)
  if (!rec || now - rec.at > CHALLENGE_MARK_MS) rec = { n: 0, at: now, until: 0 }
  rec.n++
  rec.at = now
  if (rec.n >= 3) rec.until = now + 5 * 60 * 1000
  challengeFails.set(key, rec)
  if (challengeFails.size > 5000) {
    for (const [k, v] of challengeFails) {
      if (now - v.at > CHALLENGE_MARK_MS) challengeFails.delete(k)
      if (challengeFails.size <= 4000) break
    }
  }
  return rec.until
}

function challengeBlocked(ip, now = Date.now()) {
  const rec = challengeFails.get(String(ip || ''))
  return !!rec && rec.until > now
}

function challengeHtml() {
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>安全验证</title>
<style>html,body{height:100%;margin:0}body{display:grid;place-items:center;background:#f6f6f6;color:#201f1e;font:15px/1.6 "Segoe UI",system-ui,sans-serif}.box{width:min(520px,86vw);padding:28px;border:1px solid rgba(0,0,0,.12);border-radius:8px;background:#fff;box-shadow:0 8px 28px rgba(0,0,0,.08)}h1{font-size:20px;margin:0 0 10px}p{margin:0;color:#605e5c}.bar{height:4px;background:#0f6cbd;width:0;transition:width .2s;margin-top:18px;border-radius:2px}.msg{margin-top:10px;font-size:13px;color:#a4262c;min-height:20px}</style></head><body><div class="box"><h1>正在验证浏览器</h1><p>这是防止自动化脚本的短时验证，完成后会自动返回页面。</p><div class="bar" id="bar"></div><div class="msg" id="msg"></div></div>
<script>(async function(){var msg=document.getElementById('msg'),bar=document.getElementById('bar');function fail(t){msg.textContent=t||'验证失败，请刷新重试'}function bits(a){var n=0;for(var i=0;i<a.length;i++){var b=parseInt(a[i],16);if(b===0){n+=4;continue}if(b<2)n+=3;else if(b<4)n+=2;else if(b<8)n+=1;break}return n}try{var r=await fetch('/api/challenge/nonce',{credentials:'same-origin',cache:'no-store'});if(!r.ok)throw new Error('nonce '+r.status);var d=await r.json();var i=0,h='';while(i<2000000){var buf=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(d.nonce+':'+i));var a=Array.from(new Uint8Array(buf)).map(function(x){return x.toString(16).padStart(2,'0')}).join('');if(bits(a)>=d.difficulty){h=a;break}i++;if(i%256===0)bar.style.width=Math.min(92,(i/50000)*100)+'%'}if(!h)throw new Error('计算超时');bar.style.width='96%';var v=await fetch('/api/challenge/verify',{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json'},body:JSON.stringify({nonce:d.nonce,counter:String(i)})});if(!v.ok)throw new Error('verify '+v.status);bar.style.width='100%';location.reload()}catch(e){fail(e&&e.message)}})();</script></body></html>`
}

async function handleChallenge(request, env, url) {
  const ip = reqIp(request)
  const path = url.pathname
  if (path === '/api/challenge/page') {
    return new Response(challengeHtml(), { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" } })
  }
  if (path === '/api/challenge/check') {
    const scope = String((env && env.CSH_CHALLENGE_SCOPE) || 'all')
    if (scope === 'v6' && !ip.includes(':')) return new Response(null, { status: 204, headers: { 'Cache-Control': 'no-store' } })
    const token = await challengeRead(env, challengeCookie(request))
    if (token && token.k === 'c') {
      const [ih, uh] = await Promise.all([sha256Hex(ip), sha256Hex(String(request.headers.get('user-agent') || ''))])
      if (token.i === ih && token.u === uh) return new Response(null, { status: 204, headers: { 'Cache-Control': 'no-store' } })
    }
    const ua = String(request.headers.get('user-agent') || '')
    if (crawlerEngineOfUa(ua)) return new Response(null, { status: 204, headers: { 'Cache-Control': 'no-store' } })
    if (challengeBlocked(ip)) return new Response(null, { status: 401, headers: { 'Cache-Control': 'no-store' } })
    if (challengeNeeded(ip, env)) return new Response(null, { status: 401, headers: { 'Cache-Control': 'no-store' } })
    return new Response(null, { status: 204, headers: { 'Cache-Control': 'no-store' } })
  }
  if (path === '/api/challenge/nonce') {
    if (!challengeRate(ip, 'nonce', 20, 600)) return json({ error: '请求过于频繁' }, 429, request, env)
    if (!challengeSecret(env)) return json({ error: '挑战服务未配置' }, 503, request, env)
    const payload = { k: 'n', e: Date.now() + CHALLENGE_NONCE_MS, d: CHALLENGE_DIFFICULTY, r: crypto.randomUUID() }
    const nonce = await challengeSign(env, JSON.stringify(payload))
    return json({ nonce, difficulty: payload.d, exp: payload.e }, 200, request, env)
  }
  if (path === '/api/challenge/verify' && request.method === 'POST') {
    if (!challengeRate(ip, 'verify', 10, 300)) return json({ error: '请求过于频繁' }, 429, request, env)
    if (challengeBlocked(ip)) return json({ error: '验证失败次数过多，请稍后再试' }, 429, request, env)
    let body = {}
    try { body = (await request.json()) || {} } catch { return json({ error: '请求格式错误' }, 400, request, env) }
    const nonce = String(body.nonce || '')
    const counter = String(body.counter || '')
    const n = await challengeRead(env, nonce)
    if (!n || n.k !== 'n' || !/^\d{1,9}$/.test(counter)) { challengeFail(ip); return json({ error: '挑战已过期' }, 403, request, env) }
    const hash = await sha256Hex(`${nonce}:${counter}`)
    let zeroBits = 0
    for (const ch of hash) {
      const b = parseInt(ch, 16)
      if (b === 0) { zeroBits += 4; continue }
      if (b < 2) zeroBits += 3
      else if (b < 4) zeroBits += 2
      else if (b < 8) zeroBits += 1
      break
    }
    if (zeroBits < Number(n.d) || zeroBits < CHALLENGE_DIFFICULTY) { challengeFail(ip); return json({ error: '验证未通过' }, 403, request, env) }
    const ua = String(request.headers.get('user-agent') || '')
    const [ih, uh] = await Promise.all([sha256Hex(ip), sha256Hex(ua)])
    const token = await challengeSign(env, JSON.stringify({ k: 'c', e: Date.now() + CHALLENGE_TTL_MS, i: ih, u: uh }))
    const domain = String((env && env.CSH_COOKIE_DOMAIN) || '')
    const cookie = [`${CHALLENGE_COOKIE}=${token}`, 'Path=/', 'HttpOnly', 'Secure', 'SameSite=Lax', `Max-Age=${Math.floor(CHALLENGE_TTL_MS / 1000)}`]
    if (domain) cookie.push(`Domain=${domain}`)
    return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'Set-Cookie': cookie.join('; ') } })
  }
  return json({ error: 'Not Found' }, 404, request, env)
}


const LIC_GATED_PREFIXES = ['/api/submit', '/api/echocave', '/api/feedback', '/api/oss-sign']

const LIC_CODE_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ'

const LIC_CODE_EPOCH_MS = Date.UTC(2020, 0, 1)

const LIC_CODE_LEN = 16

const LIC_TRY_KEY = 'lic:try:'

const LIC_DEVICE_KEY = 'lic:d:'

/** 单个激活码已绑定的设备集合（存设备码哈希，不存明文）。 */
const LIC_CODE_USE_KEY = 'lic:cu:'
const LIC_CODE_USE_TTL_MS = 400 * 24 * 3600 * 1000

const LIC_DENY_BODY = {
  error: '您使用的 ClassSoftwareHub 不是正版，请输入激活码激活。',
  code: 'csh_license_required',
}

// 会话用 HttpOnly Cookie + HMAC 签名，密钥取 CSH_ADMIN_SESSION_SECRET，
// 已发出的码可用性 —— 要真正作废只能吊销（仅对未激活生效）或轮换密钥。

const ADM_COOKIE = 'csh_adm'

const ADM_SESSION_TTL_HOURS = 12

const ADM_LOGIN_FAIL_LIMIT = 10

const ADM_LOGIN_FAIL_WINDOW_MS = 30 * 60 * 1000

const ADM_MAX_BATCH = 50

const ADM_INDEX_CAP = 200

const ADM_SEQ_KEY = 'lic:seq'

const ADM_CODE_INDEX_KEY = 'lic:c:idx'

const ADM_DEV_INDEX_KEY = 'lic:dev:idx'

/** 设备索引容量。与激活码索引分开：设备数随机器规模增长，激活码数随签发量增长。 */
const ADM_DEV_INDEX_CAP = 500

const ADM_BAN_KEY = 'lic:ban:'

const ADM_FAIL_KEY = 'adm:fail:'

const ADM_DEV_BACKFILL_KEY = 'lic:dev:backfill'

function admUser(env) {
  return String((env && env.CSH_ADMIN_USER) || 'admin').trim().slice(0, 64) || 'admin'
}

function admSecret(env) {
  return String((env && (env.CSH_ADMIN_SESSION_SECRET || env.CSH_LICENSE_SECRET)) || '')
}

function admReady(env) {
  return !!admSecret(env) && !!(env.CSH_ADMIN_PASS || env.CSH_ADMIN_PASS_SHA256)
}

/** 后台响应：不带任何 CORS 头，禁止缓存，避免会话数据被中间层留存。 */
function admJson(data, status, headers) {
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      ...(headers || {}),
    },
  })
}

function admCookieGet(request, name) {
  const raw = request.headers.get('cookie') || ''
  for (const part of raw.split(';')) {
    const at = part.indexOf('=')
    if (at < 0) continue
    if (part.slice(0, at).trim() !== name) continue
    try {
      return decodeURIComponent(part.slice(at + 1).trim())
    } catch {
      return ''
    }
  }
  return ''
}

function admCookieSet(token, maxAge) {
  const parts = [
    `${ADM_COOKIE}=${encodeURIComponent(token)}`,
    'Path=/',
    `Max-Age=${maxAge}`,
    'HttpOnly',
    'Secure',
    'SameSite=Strict',
  ]
  return parts.join('; ')
}

/** 请求来源校验：Cookie 已是 SameSite=Strict，这里再挡一层被嵌入/跨站提交的场景。 */
function admSameOrigin(request) {
  const site = String(request.headers.get('sec-fetch-site') || '').toLowerCase()
  if (site && site !== 'same-origin' && site !== 'none') return false

  const raw = request.headers.get('origin') || request.headers.get('referer') || ''
  if (!raw) return true
  try {
    const host = new URL(request.url).host
    return new URL(raw).host === host
  } catch {
    return false
  }
}

function clientIpOf(request) {
  const h = request.headers
  for (const name of ['eo-connecting-ip', 'cf-connecting-ip', 'true-client-ip', 'x-real-ip']) {
    const value = String(h.get(name) || '').split(',')[0].trim()
    if (value) return value.slice(0, 64) || 'unknown'
  }
  const chain = String(h.get('x-forwarded-for') || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
  const last = chain.length ? chain[chain.length - 1] : ''
  return last.slice(0, 64) || 'unknown'
}

function reqIp(request) {
  return clientIpOf(request)
}

/** 客户端设备码：与 deviceIdOk 同一形态，避免把任意头写进存储键。 */
let DEVICE_KEY_MODE = 'device'
const DEVICE_ALIAS_PREFIX = 'dev:alias:'

function deviceIdOf(request) {
  const did = String(request.headers.get('x-csh-did') || '').trim()
  const dev = String(request.headers.get('x-csh-device') || '').trim()
  const pick = (v) => (deviceIdOk(v) ? v : '')
  if (DEVICE_KEY_MODE === 'did') return pick(did) || pick(dev)
  return pick(dev) || pick(did)
}

async function rememberDeviceAlias(kv, did, dev, now) {
  if (!kv || !deviceIdOk(did) || !deviceIdOk(dev) || did === dev) return
  const exp = now + 90 * 24 * 3600 * 1000
  for (const [key, value] of [[did, dev], [dev, did]]) {
    const k = DEVICE_ALIAS_PREFIX + key
    const prev = await kvJson(kv, k).catch(() => null)
    if (!prev || prev.v !== value) await kvSave(kv, k, { v: value, at: now, _exp: exp })
  }
}

/** 定长比较，避免按字符提前返回泄漏密码前缀。 */
/**
 * 只接受 Authorization: Bearer 或 X-CSH-Admin-Token，且令牌必须足够长。
 */
function admServiceOk(request, env) {
  const expect = String(env.CSH_ADMIN_API_TOKEN || '').trim()
  if (expect.length < 16) return false
  const auth = String(request.headers.get('authorization') || '').trim()
  const bearer = /^bearer\s+/i.test(auth) ? auth.replace(/^bearer\s+/i, '').trim() : ''
  const direct = String(request.headers.get('x-csh-admin-token') || '').trim()
  return ctEqual(bearer || direct, expect)
}

function ctEqual(a, b) {
  const x = String(a)
  const y = String(b)
  let diff = x.length ^ y.length
  const n = Math.max(x.length, y.length)
  for (let i = 0; i < n; i++) diff |= (x.charCodeAt(i) || 0) ^ (y.charCodeAt(i) || 0)
  return diff === 0
}

async function admPasswordOk(env, pass) {
  const hashed = String(env.CSH_ADMIN_PASS_SHA256 || '').trim().toLowerCase()
  if (hashed) return ctEqual(await sha256Hex(String(pass)), hashed)
  const plain = String(env.CSH_ADMIN_PASS || '')
  return plain.length > 0 && ctEqual(pass, plain)
}

async function admIssueSession(env, hours) {
  const span = Number(hours) > 0 ? Number(hours) : ADM_SESSION_TTL_HOURS
  const exp = Math.floor(Date.now() / 1000) + Math.round(span * 3600)
  const mac = new Uint8Array(
    await hmacSha256(textEncoder.encode(admSecret(env)), `admin|v1|${admUser(env)}|${exp}`)
  )
  return { token: `v1.${exp}.${licHex(mac.slice(0, 16))}`, exp }
}

async function admSession(request, env) {
  if (!admReady(env)) return null
  const parts = admCookieGet(request, ADM_COOKIE).split('.')
  if (parts.length !== 3 || parts[0] !== 'v1') return null

  const exp = Number(parts[1])
  if (!Number.isFinite(exp) || exp * 1000 <= Date.now()) return null

  const mac = new Uint8Array(
    await hmacSha256(textEncoder.encode(admSecret(env)), `admin|v1|${admUser(env)}|${exp}`)
  )
  if (!ctEqual(parts[2].toLowerCase(), licHex(mac.slice(0, 16)))) return null
  return { user: admUser(env), exp }
}

async function admIndex(kv, key) {
  const list = await kvJson(kv, key)
  return Array.isArray(list) ? list : []
}

async function admIndexSave(kv, key, list) {
  const cap = key === ADM_DEV_INDEX_KEY ? ADM_DEV_INDEX_CAP : ADM_INDEX_CAP
  await kvSave(kv, key, list.slice(0, cap))
}

/** 激活码本体：16 位 Crockford base32，展示时按 4 位分组并加 CSH- 前缀。 */
async function licMakeCode(env, serial) {
  const dayNumber = Math.floor((Date.now() - LIC_CODE_EPOCH_MS) / 86400000) & 0xffff
  const payload = Uint8Array.from([
    (dayNumber >> 8) & 0xff,
    dayNumber & 0xff,
    (serial >> 16) & 0xff,
    (serial >> 8) & 0xff,
    serial & 0xff,
  ])
  const mac = new Uint8Array(
    await hmacSha256(textEncoder.encode(String(env.CSH_LICENSE_SECRET)), `code|${licHex(payload)}`)
  )
  const raw = new Uint8Array(10)
  raw.set(payload, 0)
  raw.set(mac.slice(0, 5), 5)
  const body = licBase32Encode(raw)
  return { code: 'CSH-' + body.match(/.{4}/g).join('-'), serial }
}

/** 设备封禁记录。until = 0 表示永久。 */
async function licBanInfo(kv, device) {
  if (!kv || !device) return null
  const rec = await kvJson(kv, ADM_BAN_KEY + device)
  if (!rec) return null
  const until = Number(rec.until) || 0
  if (until > 0 && until <= Date.now()) return null
  return rec
}

function licBanMessage(ban) {
  const until = Number(ban && ban.until) || 0
  const reason = String((ban && ban.reason) || '').trim()
  const tail = until > 0 ? `解封时间 ${new Date(until).toLocaleString('zh-CN')}` : '永久停用'
  return `该设备已被停用${reason ? `（${reason}）` : ''}，${tail}。如有疑问请联系开发者。`
}

/** 激活成功后回写对账索引：哪个码被哪台设备、什么时候用掉。 */
async function licRecordActivation(kv, info) {
  if (!kv) return
  const now = Date.now()
  try {
    const codes = await admIndex(kv, ADM_CODE_INDEX_KEY)
    const serial = Number(info.serial) || 0
    const hit = codes.find((c) => c && Number(c.s) === serial)
    if (hit) {
      hit.u = info.device
      hit.ua = now
      hit.n = Number(hit.n || 0) + 1
      await admIndexSave(kv, ADM_CODE_INDEX_KEY, codes)
    } else if (serial > 0) {
      codes.unshift({ s: serial, c: '', at: 0, note: '外部签发', ext: 1, u: info.device, ua: now, n: 1 })
      await admIndexSave(kv, ADM_CODE_INDEX_KEY, codes)
    }
  } catch {}

  try {
    const devices = await admIndex(kv, ADM_DEV_INDEX_KEY)
    const prev = devices.find((d) => d && d.d === info.device)
    const entry = {
      d: info.device,
      at: now,
      first: (prev && Number(prev.first)) || now,
      tail: String(info.tail || '').slice(0, 8),
      s: Number(info.serial) || 0,
      build: String(info.build || '').slice(0, 96),
      ver: String(info.version || '').slice(0, 32),
    }
    const rest = devices.filter((d) => d && d.d !== info.device)
    await admIndexSave(kv, ADM_DEV_INDEX_KEY, [entry].concat(rest))
  } catch {}
}

/**
 * 同一设备至多每 6 小时刷新一次时间戳，避免每个请求都写存储。
 */
const LIC_TOUCH_TTL_MS = 6 * 3600 * 1000

const ONLINE_KEY = 'dev:live'

/** 在线窗口：心跳 60 秒一次，窗口取 5 倍，容忍连续几次丢包或写冲突。 */
const ONLINE_WINDOW_MS = 300 * 1000

/** 在线心跳最小落盘间隔。 */
const ONLINE_TOUCH_MS = 60 * 1000

const ONLINE_MEMO = new Map()
const ONLINE_MEMO_CAP = 2000

async function touchOnline(kv, device, now) {
  const memo = ONLINE_MEMO.get(device)
  if (memo && now - memo < ONLINE_TOUCH_MS - 5000) return false

  const table = (await kvJson(kv, ONLINE_KEY)) || {}
  const prev = Number(table[device]) || 0
  if (prev && now - prev < ONLINE_TOUCH_MS) {
    ONLINE_MEMO.set(device, prev)
    return false
  }
  for (const key of Object.keys(table)) {
    const ts = Number(table[key]) || 0
    if (!ts || now - ts > ONLINE_WINDOW_MS) delete table[key]
  }
  table[device] = now
  await kvSave(kv, ONLINE_KEY, table)

  if (ONLINE_MEMO.size >= ONLINE_MEMO_CAP) ONLINE_MEMO.clear()
  ONLINE_MEMO.set(device, now)
  return true
}

/** 每来源每天最多登记多少台“首次出现”的设备，挡住随机设备码刷存储。 */
const LIC_DEV_REG_PER_IP_DAY = 500

const LIC_DEV_REG_KEY = 'lic:reg:'

/** 设备码合法形态：16–64 位十六进制（与客户端 DeviceIdentity 输出一致）。 */
function deviceIdOk(device) {
  return /^[0-9a-f]{16,64}$/i.test(String(device || ''))
}

async function licTouchDevice(env, request) {
  const did = String(request.headers.get('x-csh-did') || '').trim().slice(0, 64)
  const dev = String(request.headers.get('x-csh-device') || '').trim().slice(0, 64)
  const device = deviceIdOf(request)
  if (!deviceIdOk(device)) return

  const kv = await gateKv()
  if (!kv) return

  const now = Date.now()
  const build = String(request.headers.get('x-csh-build') || '').slice(0, 96)
  const ver = String(request.headers.get('x-csh-ver') || '').slice(0, 32)

  const S = await settingsOf(env)
  const touchTtlMs = Math.max(1, Number(S.licTouchHours) || 6) * 3600 * 1000
  const regMax = Math.max(1, Number(S.licDeviceRegPerIpDay) || LIC_DEV_REG_PER_IP_DAY)

  const prev = await kvJson(kv, LIC_DEVICE_KEY + device)
  const lastAt = Number(prev && prev.at) || 0
  if (did && dev && did !== dev && (!prev || prev.did !== did || prev.dev !== dev)) {
    try { await rememberDeviceAlias(kv, did, dev, now) } catch {}
  }

  try {
    await touchOnline(kv, device, now)
  } catch {}

  if (prev && now - lastAt < touchTtlMs) return

  if (!prev) {
    const ipHash = (await sha256Hex(reqIp(request))).slice(0, 24)
    const day = new Date(now).toISOString().slice(0, 10)
    const regKey = `${LIC_DEV_REG_KEY}${ipHash}:${day}`
    const used = Number((await kvJson(kv, regKey))?.n) || 0
    if (used >= regMax) return
    try {
      await kvSave(kv, regKey, { n: used + 1, _exp: now + 2 * 86400 * 1000 })
    } catch {}
  }

  const rec = prev || { tail: '', serial: 0 }
  if (did) rec.did = did
  if (dev) rec.dev = dev
  if (!Number(rec.first) || Number(rec.first) > now) rec.first = now
  rec.at = now
  rec._exp = now + 400 * 24 * 3600 * 1000
  if (build && !rec.build) rec.build = build
  if (ver && !rec.ver) rec.ver = ver
  try {
    await kvSave(kv, LIC_DEVICE_KEY + device, rec)
  } catch {}

  // 索引只用于后台展示：新设备插入，老设备仅刷新时间戳（同样受节流约束）
  try {
    const devices = await admIndex(kv, ADM_DEV_INDEX_KEY)
    const hit = devices.find((d) => d && d.d === device)
    if (hit) {
      if (now - (Number(hit.at) || 0) < touchTtlMs) return
      hit.at = now
      if (build && !hit.build) hit.build = build
      if (ver && !hit.ver) hit.ver = ver
      await admIndexSave(kv, ADM_DEV_INDEX_KEY, devices)
    } else {
      devices.unshift({ d: device, at: now, first: rec.first, tail: '', s: 0, build, ver })
      await admIndexSave(kv, ADM_DEV_INDEX_KEY, devices)
    }
  } catch {}
}

//   2. 敏感接口按设备限速：超每分钟/每日上限即 429，并记一条违规事件。

const REP_EVENT_PREFIX = 'lic:ev:'
const REP_EVENT_CAP = 80
const REP_EVENT_THROTTLE_MS = 10 * 60 * 1000

const REP_TIER_BASE = [
  ['/api/dl-ticket', 'repDlTicketMin', 'repDlTicketDay', 60, 1200],
  ['/api/oss-sign', 'repOssSignMin', 'repOssSignDay', 40, 800],
  ['/api/mirror-sign', 'repMirrorSignMin', 'repMirrorSignDay', 40, 800],
  ['/api/submit', 'repSubmitMin', 'repSubmitDay', 6, 30],
  ['/api/echocave', 'repEchoMin', 'repEchoDay', 20, 200],
  ['/api/feedback', 'repFeedbackMin', 'repFeedbackDay', 10, 100],
  ['/api/license/activate', 'repActivateMin', 'repActivateDay', 10, 60],
  ['/api/ping', 'repPingMin', 'repPingDay', 12, 2000],
]

/** 先按路径找到这一档（不读设置），命中后再算生效值。 */
function repTierBase(pathname) {
  for (const row of REP_TIER_BASE) {
    if (pathname === row[0] || pathname.startsWith(row[0] + '/')) return row
  }
  return null
}

/** 生效上限：后台设置 → 出厂值。 */
function repTierOf(pathname, S) {
  const row = repTierBase(pathname)
  if (!row) return null
  const [, minKey, dayKey, defMin, defDay] = row
  const perMin = Number(S && S[minKey]) > 0 ? Number(S[minKey]) : defMin
  const perDay = Number(S && S[dayKey]) > 0 ? Number(S[dayKey]) : defDay
  return { perMin, perDay }
}

/** 设备事件环形日志。默认 10 分钟节流，避免每个请求都写存储。 */
async function repLogEvent(kv, device, ev) {
  if (!kv || !device) return
  const key = REP_EVENT_PREFIX + device
  try {
    const prev = (await kvJson(kv, key)) || null
    if (prev && Number.isFinite(prev.at) && Date.now() - prev.at < REP_EVENT_THROTTLE_MS && prev.k === ev.kind) return
    const events = Array.isArray(prev && prev.events) ? prev.events : []
    events.unshift({ ts: Date.now(), ...ev })
    await kvSave(kv, key, { at: Date.now(), k: ev.kind, events: events.slice(0, REP_EVENT_CAP) })
  } catch {}
}

/** 每设备每分钟/每日计数。返回 { ok:false } 由调用方转 429。 */
async function repCheck(kv, device, tier, pathname) {
  const day = gateDay()
  const key = 'lic:rep:' + device + ':' + day
  const now = Date.now()
  const minute = Math.floor(now / 60000)
  let rec = (await kvJson(kv, key)) || null
  if (!rec || rec.day !== day) rec = { day, m: minute, mn: 0, n: 0, _exp: now + 2 * 86400000 }
  if (rec.m !== minute) {
    rec.m = minute
    rec.mn = 0
  }
  rec._exp = now + 2 * 86400000
  if (rec.n >= tier.perDay) return { ok: false, scope: 'day', limit: tier.perDay, used: rec.n }
  if (rec.mn >= tier.perMin) return { ok: false, scope: 'minute', limit: tier.perMin, used: rec.mn }
  rec.n += 1
  rec.mn += 1
  await kvSave(kv, key, rec)
  await repLogEvent(kv, device, { kind: 'request', path: pathname })
  const burst = rec.mn >= Math.max(3, Math.ceil(tier.perMin * 0.75))
  return { ok: true, used: rec.n, limit: tier.perDay, burst }
}

//      必须多个维度同时命中（例如探测路径 + 扫描器 UA）才会升高；

const RISK_DEVICE_PREFIX = 'lic:risk:d:'
const RISK_IP_PREFIX = 'lic:risk:i:'
const RISK_INDEX_KEY = 'lic:risk:index'
const RISK_INDEX_CAP = 300
const RISK_TTL_MS = 7 * 86400000
const RISK_HALF_MS = 30 * 60 * 1000
const RISK_WRITE_GAP_MS = 30 * 1000
const RISK_HIGH = 60
const RISK_MEDIUM = 35
const RISK_LOW = 15

const RISK_HIST_HALF_MS = 3 * 86400000
const RISK_EVIDENCE_CAP = 400
const RISK_PATH_WINDOW_MS = 15 * 60 * 1000
const RISK_PATH_CAP = 60
const RISK_COMBO_GAP_MS = 15 * 60 * 1000
const RISK_BACKFILL_KEY = 'lic:risk:backfill'

// 默认开启，用环境变量调时长/阈值/白名单，不在代码里写死。
const RISK_IP_BAN_PREFIX = 'lic:banip:'
const RISK_IP_BAN_INDEX_KEY = 'lic:banip:idx'
const RISK_IP_BAN_INDEX_CAP = 300
const RISK_IP_BAN_RETAIN_MS = 7 * 86400000
// 蜜罐预黑名单：只保留 3 天（最近一次命中续期）；后续无 UA 请求直接封禁。
const RISK_HP_PREFIX = 'lic:risk:hp:'
const RISK_HP_INDEX_KEY = 'lic:risk:hp:idx'
const RISK_HP_INDEX_CAP = 2000
const RISK_HP_TTL_MS = 3 * 86400000
const RISK_HP_CACHE_MS = 60 * 1000
const RISK_ML_HIT_WINDOW_MS = 10 * 60 * 1000
const RISK_ML_HIT_CAP = 40
const RISK_CRIT_PATH_PREFIX = 'lic:risk:crit:'
const RISK_CRIT_PATH_WINDOW_MS = 15 * 60 * 1000
const RISK_CRIT_PATH_CAP = 24
const RISK_TRUST_PREFIX = 'lic:risk:trust:'
const RISK_TRUST_INDEX_KEY = 'lic:risk:trust:idx'
const RISK_TRUST_CAP = 300
// 注意：脚本 UA（curl/wget/python 等）和缺少 UA 都不在此列——命令行客户端与 SDK
const RISK_AUTOBAN_STRONG = [
  'probe_path', 'sensitive_query', 'scanner_ua', 'headless_ua', 'bad_method',
  'bad_device_id', 'dl_probe', 'mirror_path', 'mirror_repo_probe',
  'header_abuse', 'missing_device',
]

function riskEnvFlag(env, name, fallback) {
  const raw = String((env && env[name]) ?? '').trim().toLowerCase()
  if (!raw) return fallback
  if (['off', '0', 'false', 'no'].includes(raw)) return false
  if (['on', '1', 'true', 'yes'].includes(raw)) return true
  return fallback
}

function riskEnvNum(env, name, fallback, min, max) {
  const raw = env && env[name]
  // 未配置或空字符串必须走 fallback；Number('') === 0 会把所有缺省值压到下限。
  if (raw === undefined || raw === null || String(raw).trim() === '') return fallback
  const n = Number(raw)
  if (!Number.isFinite(n)) return fallback
  return Math.max(min, Math.min(max, n))
}

/** 生效配置：后台参数（KV）优先，环境变量只提供出厂值。 */
function riskAutoBanCfg(env, S) {
  const V = S || {}
  const pick = (key, fallback) => (V[key] !== undefined && V[key] !== null ? V[key] : fallback)
  const winMin = Number(V.riskSshWindowMin)
  const cfg = {
    on: pick('riskAutoBan', riskEnvFlag(env, 'CSH_RISK_AUTOBAN', true)),
    mlOn: pick('riskMlOn', riskEnvFlag(env, 'CSH_RISK_ML', true)),
    mlAct: pick('riskMlAct', riskEnvNum(env, 'CSH_RISK_ML_ACT', 0.9, 0.5, 0.999)),
    baseMin: pick('riskBanBaseMin', riskEnvNum(env, 'CSH_RISK_AUTOBAN_MIN', 10, 1, 1440)),
    maxMin: pick('riskBanMaxMin', riskEnvNum(env, 'CSH_RISK_AUTOBAN_MAX_MIN', 60, 1, 1440)),
    sshOn: pick('riskSshBan', riskEnvFlag(env, 'CSH_RISK_SSH_BAN', true)),
    sshHits: pick('riskSshHits', riskEnvNum(env, 'CSH_RISK_SSH_BAN_HITS', 8, 2, 500)),
    sshInvalidHits: pick('riskSshInvalidHits', riskEnvNum(env, 'CSH_RISK_SSH_INVALID_HITS', 3, 1, 100)),
    sshMin: pick('riskSshBanMin', riskEnvNum(env, 'CSH_RISK_SSH_BAN_MIN', 60, 1, 1440)),
    sshWindowMs: Number.isFinite(winMin) && winMin > 0
      ? Math.max(60000, Math.min(86400000, Math.round(winMin * 60000)))
      : riskEnvNum(env, 'CSH_RISK_SSH_WINDOW_MS', 15 * 60000, 60000, 86400000),
    allow: String(pick('riskAllowIps', (env && env.CSH_RISK_ALLOW_IPS) || ''))
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
  }
  cfg.sshInvalidHits = Math.max(1, Math.min(cfg.sshHits, Number(cfg.sshInvalidHits) || 3))
  const clamp = (n, lo, hi, fb) => {
    const v = Number(n)
    return Number.isFinite(v) ? Math.max(lo, Math.min(hi, v)) : fb
  }
  cfg.minHits = clamp(pick('riskBanMinHits', riskEnvNum(env, 'CSH_RISK_BAN_HITS', 3, 1, 20)), 1, 20, 3)
  cfg.challengeOn = pick('riskChallengeOn', riskEnvFlag(env, 'CSH_RISK_CHALLENGE', true)) !== false
  cfg.challengeScore = clamp(pick('riskChallengeScore', riskEnvNum(env, 'CSH_RISK_CHALLENGE_SCORE', 0.72, 0.5, 0.999)), 0.5, 0.999, 0.72)
  cfg.minPaths = clamp(pick('riskBanMinPaths', riskEnvNum(env, 'CSH_RISK_BAN_PATHS', 2, 2, 10)), 2, 10, 2)
  cfg.trustHours = clamp(pick('riskTrustHours', riskEnvNum(env, 'CSH_RISK_TRUST_HOURS', 24, 0, 168)), 0, 168, 24)
  cfg.markLine = clamp(pick('riskMarkLine', RISK_LOW), 1, 100, RISK_LOW)
  cfg.throttleLine = clamp(pick('riskThrottleLine', RISK_MEDIUM), 1, 100, RISK_MEDIUM)
  cfg.actionLine = clamp(pick('riskActionLine', riskEnvNum(env, 'CSH_RISK_ACTION_LINE', 70, 1, 100)), 1, 100, 70)
  cfg.minEvidence = clamp(pick('riskMinEvidence', riskEnvNum(env, 'CSH_RISK_MIN_EVIDENCE', 2, 1, 6)), 1, 6, 2)
  cfg.ossOn = pick('riskOssBan', riskEnvFlag(env, 'CSH_RISK_OSS_BAN', true)) !== false
  cfg.dlOn = pick('riskDlBan', riskEnvFlag(env, 'CSH_RISK_DL_BAN', true)) !== false
  cfg.mirrorOn = pick('riskMirrorBan', riskEnvFlag(env, 'CSH_RISK_MIRROR_BAN', true)) !== false
  cfg.siteOn = pick('riskSiteBan', riskEnvFlag(env, 'CSH_RISK_SITE_BAN', true)) !== false
  cfg.deviceLink = pick('riskDeviceLink', riskEnvFlag(env, 'CSH_RISK_DEVICE_LINK', true)) !== false
  cfg.coordOn = pick('riskCoordBan', riskEnvFlag(env, 'CSH_RISK_COORD_BAN', true)) !== false
  cfg.coordIps = clamp(pick('riskCoordIps', riskEnvNum(env, 'CSH_RISK_COORD_IPS', 3, 3, 10)), 3, 10, 3)
  cfg.coordPaths = clamp(pick('riskCoordPaths', riskEnvNum(env, 'CSH_RISK_COORD_PATHS', 4, 3, 12)), 3, 12, 4)
  cfg.coordMin = clamp(pick('riskCoordMin', riskEnvNum(env, 'CSH_RISK_COORD_MIN', 60, 5, 1440)), 5, 1440, 60)
  const modeNum = Number(pick('riskMode', 1))
  cfg.mode = modeNum === 0 ? 'record' : modeNum === 2 ? 'high' : 'normal'
  if (cfg.mode === 'record') cfg.on = false
  if (cfg.mode === 'high') {
    cfg.mlAct = Math.min(cfg.mlAct, 0.72)
    cfg.actionLine = Math.min(cfg.actionLine, 55)
    cfg.minEvidence = Math.max(1, cfg.minEvidence - 1)
    for (const k of ['ossHits', 'dlHits', 'mirrorHits', 'siteHits', 'webHits', 'wwwHits']) {
      if (Number.isFinite(cfg[k])) cfg[k] = Math.max(2, Math.round(cfg[k] * 0.7))
    }
  }
  cfg.ossHits = clamp(pick('riskOssHits', riskEnvNum(env, 'CSH_RISK_OSS_HITS', 4, 2, 500)), 2, 500, 4)
  cfg.dlHits = clamp(pick('riskDlHits', riskEnvNum(env, 'CSH_RISK_DL_HITS', 8, 2, 500)), 2, 500, 8)
  cfg.mirrorHits = clamp(pick('riskMirrorHits', riskEnvNum(env, 'CSH_RISK_MIRROR_HITS', 6, 2, 500)), 2, 500, 6)
  cfg.siteHits = clamp(pick('riskSiteHits', riskEnvNum(env, 'CSH_RISK_SITE_HITS', 6, 2, 500)), 2, 500, 6)
  cfg.siteCriticalHits = clamp(pick('riskSiteCriticalHits', riskEnvNum(env, 'CSH_RISK_SITE_CRITICAL_HITS', 2, 1, 20)), 1, 20, 2)
  cfg.webOn = pick('riskWebBan', riskEnvFlag(env, 'CSH_RISK_WEB_BAN', true)) !== false
  cfg.wwwOn = pick('riskWwwBan', riskEnvFlag(env, 'CSH_RISK_WWW_BAN', true)) !== false
  cfg.webHits = clamp(pick('riskWebHits', riskEnvNum(env, 'CSH_RISK_WEB_HITS', 6, 2, 500)), 2, 500, 6)
  cfg.wwwHits = clamp(pick('riskWwwHits', riskEnvNum(env, 'CSH_RISK_WWW_HITS', 6, 2, 500)), 2, 500, 6)
  cfg.webBanMin = clamp(pick('riskWebBanMin', riskEnvNum(env, 'CSH_RISK_WEB_BAN_MIN', 30, 1, 1440)), 1, 1440, 30)
  cfg.wwwBanMin = clamp(pick('riskWwwBanMin', riskEnvNum(env, 'CSH_RISK_WWW_BAN_MIN', 30, 1, 1440)), 1, 1440, 30)
  cfg.ossBanMin = clamp(pick('riskOssBanMin', riskEnvNum(env, 'CSH_RISK_OSS_BAN_MIN', 60, 1, 1440)), 1, 1440, 60)
  cfg.dlBanMin = clamp(pick('riskDlBanMin', riskEnvNum(env, 'CSH_RISK_DL_BAN_MIN', 30, 1, 1440)), 1, 1440, 30)
  cfg.mirrorBanMin = clamp(pick('riskMirrorBanMin', riskEnvNum(env, 'CSH_RISK_MIRROR_BAN_MIN', 30, 1, 1440)), 1, 1440, 30)
  cfg.siteBanMin = clamp(pick('riskSiteBanMin', riskEnvNum(env, 'CSH_RISK_SITE_BAN_MIN', 30, 1, 1440)), 1, 1440, 30)
  cfg.learnOn = pick('riskLearnOn', riskEnvFlag(env, 'CSH_RISK_LEARN', true)) !== false
  cfg.learnMin = clamp(pick('riskLearnMin', riskEnvNum(env, 'CSH_RISK_LEARN_MIN', 20, 5, 500)), 5, 500, 20)
  cfg.netOn = pick('riskNetBan', riskEnvFlag(env, 'CSH_RISK_NETBAN', true)) !== false
  cfg.netMinIps = clamp(pick('riskNetMinIps', riskEnvNum(env, 'CSH_RISK_NET_MIN_IPS', 3, 2, 10)), 2, 10, 3)
  cfg.netMinHits = clamp(pick('riskNetMinHits', riskEnvNum(env, 'CSH_RISK_NET_MIN_HITS', 12, 3, 200)), 3, 200, 12)
  cfg.netWindowMin = clamp(pick('riskNetWindowMin', riskEnvNum(env, 'CSH_RISK_NET_WINDOW_MIN', 10, 1, 60)), 1, 60, 10)
  cfg.netBanMin = clamp(pick('riskNetBanMin', riskEnvNum(env, 'CSH_RISK_NET_BAN_MIN', 360, 30, 1440)), 30, 1440, 360)
  const modeOf = (k) => {
    const n = Number(pick(k, 1))
    return n === 0 ? 'record' : n === 2 ? 'high' : 'normal'
  }
  cfg.surfaceModes = {
    ssh: modeOf('riskSshMode'),
    oss: modeOf('riskOssMode'),
    download: modeOf('riskDlMode'),
    mirror: modeOf('riskMirrorMode'),
    site: modeOf('riskSiteMode'),
    web: modeOf('riskWebMode'),
    www: modeOf('riskWwwMode'),
  }
  const surfaceKeys = {
    ssh: ['sshOn', 'sshHits', 'sshMin'],
    oss: ['ossOn', 'ossHits', 'ossBanMin'],
    download: ['dlOn', 'dlHits', 'dlBanMin'],
    mirror: ['mirrorOn', 'mirrorHits', 'mirrorBanMin'],
    site: ['siteOn', 'siteHits', 'siteBanMin'],
    web: ['webOn', 'webHits', 'webBanMin'],
    www: ['wwwOn', 'wwwHits', 'wwwBanMin'],
  }
  cfg.surfaceTuned = {}
  for (const [src, [onKey, hitsKey, minKey]] of Object.entries(surfaceKeys)) {
    const m = cfg.surfaceModes[src]
    if (m === 'record') { cfg[onKey] = false; continue }
    cfg[onKey] = true
    if (m !== 'high') continue
    cfg[hitsKey] = Math.max(2, Math.round(Number(cfg[hitsKey]) * 0.6))
    cfg[minKey] = Math.min(1440, Math.round(Number(cfg[minKey]) * 1.5))
    cfg.surfaceTuned[src] = {
      actionLine: Math.min(cfg.actionLine, 50),
      throttleLine: Math.min(cfg.throttleLine, 50),
      minEvidence: Math.max(1, cfg.minEvidence - 1),
    }
  }
  if (cfg.surfaceModes.ssh === 'high') {
    cfg.sshInvalidHits = Math.max(1, Math.round(Number(cfg.sshInvalidHits) * 0.6))
  }
  if (['site', 'web', 'www'].some((k) => cfg.surfaceModes[k] === 'high')) cfg.siteCriticalHits = 1
  cfg.generalOn = pick('riskGeneralBan', riskEnvFlag(env, 'CSH_RISK_GENERAL_BAN', true)) !== false
  cfg.generalHits = clamp(pick('riskGeneralHits', riskEnvNum(env, 'CSH_RISK_GENERAL_HITS', 8, 2, 500)), 2, 500, 8)
  cfg.generalBanMin = clamp(pick('riskGeneralBanMin', riskEnvNum(env, 'CSH_RISK_GENERAL_MIN', 60, 1, 1440)), 1, 1440, 60)
  cfg.surfaceModes.general = modeOf('riskGeneralMode')
  if (cfg.surfaceModes.general === 'record') cfg.generalOn = false
  else if (cfg.surfaceModes.general === 'high') {
    cfg.generalOn = true
    cfg.generalHits = Math.max(2, Math.round(cfg.generalHits * 0.6))
    cfg.generalBanMin = Math.min(1440, Math.round(cfg.generalBanMin * 1.5))
    cfg.surfaceTuned = cfg.surfaceTuned || {}
    cfg.surfaceTuned.general = { actionLine: Math.min(cfg.actionLine, 50), throttleLine: Math.min(cfg.throttleLine, 50), minEvidence: Math.max(1, cfg.minEvidence - 1) }
  }
  riskMlRuntimeOn = !!cfg.mlOn
  return cfg
}

/** 白名单支持单个 IP 与 IPv4 CIDR；为空时不放行任何来源。 */
function riskIpAllowlisted(env, ip, allow) {
  const text = String(ip || '').trim()
  if (!text) return false
  const list = Array.isArray(allow) ? allow : riskAutoBanCfg(env).allow
  for (const item of list) {
    if (item === text) return true
    const m = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(item)
    if (!m) continue
    const bits = Number(m[2])
    const a = riskIpv4Int(text)
    const b = riskIpv4Int(m[1])
    if (a == null || b == null || bits < 0 || bits > 32) continue
    if (bits === 0) return true
    const mask = bits === 32 ? 0xffffffff : (~((1 << (32 - bits)) - 1)) >>> 0
    if ((a & mask) === (b & mask)) return true
  }
  return false
}

function riskIpv4Int(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(ip || ''))
  if (!m) return null
  const parts = m.slice(1).map(Number)
  if (parts.some((n) => n > 255)) return null
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0
}

// 单信号权重刻意都低于 RISK_HIGH，避免“一个指标就判死刑”。
const RISK_WEIGHTS = {
  probe_path: 35,
  ssh_brute: 32,
  banned_hit: 30,
  scanner_ua: 25,
  rate_limited: 25,
  auth_brute: 25,
  dl_probe: 25,
  mirror_path: 25,
  sensitive_query: 22,
  oss_auth_fail: 22,
  bad_device_id: 20,
  bad_method: 20,
  path_sweep: 20,
  oss_list_abuse: 20,
  dl_sign_fail: 18,
  crawl_sweep: 15,
  header_abuse: 15,
  burst: 12,
  multi_probe: 12,
  headless_ua: 12,
  oss_burst: 15,
  dl_range_abuse: 15,
  ssh_invalid_user: 14,
  ssh_root_attempt: 14,
  ssh_sudo_fail: 14,
  oss_delete: 14,
  mirror_repo_probe: 12,
  combo: 10,
  repeat_offender: 10,
  script_ua: 10,
  dl_hotlink: 8,
  ssh_accepted: 8,
  missing_device: 8,
  bot_ua: 8,
  err4xx: 8,
  oss_list: 4,
  site_drop: 20,
  site_critical: 60,
  ml_anomaly: 10,
  ml_high: 18,
  ml_repeat: 12,
}

// 风险。所有上限都低于 RISK_HIGH，单一信号再高频也无法单独定性，必须多类证据叠加。
const RISK_SIGNAL_CAP = {
  script_ua: 20, bot_ua: 16, err4xx: 20, burst: 20,
  rate_limited: 25, oss_list: 12, ml_anomaly: 20, ml_repeat: 24,
  missing_device: 16, header_abuse: 30, headless_ua: 30, dl_hotlink: 32,
  crawl_sweep: 30, multi_probe: 30, combo: 20, repeat_offender: 20,
  oss_burst: 30, oss_list_abuse: 40, dl_range_abuse: 40,
  dl_probe: 40, mirror_path: 40, mirror_repo_probe: 40,
  probe_path: 45, sensitive_query: 40, scanner_ua: 40, bad_device_id: 40,
  bad_method: 24, banned_hit: 40, ssh_brute: 45, auth_brute: 45,
  oss_auth_fail: 40, oss_delete: 40, dl_sign_fail: 40,
  ssh_invalid_user: 40, ssh_root_attempt: 40, ssh_sudo_fail: 40, ssh_accepted: 40,
  site_drop: 40, path_sweep: 40, site_critical: 80,
}
const RISK_SIGNAL_CAP_DEFAULT = 40

function riskSignalCap(name) {
  const v = RISK_SIGNAL_CAP[name]
  return v === undefined ? RISK_SIGNAL_CAP_DEFAULT : v
}

/** 一组信号的理论分上限；旧记录里已移除的信号（如 empty_ua）不再计分。 */
function riskScoreCap(reasons) {
  let sum = 0
  for (const name of Object.keys(reasons || {})) {
    if (!RISK_WEIGHTS[name]) continue
    sum += riskSignalCap(name)
  }
  return Math.min(100, sum)
}

const RISK_LABELS = {
  probe_path: '探测敏感路径',
  banned_hit: '封禁后继续请求',
  scanner_ua: '扫描器特征 UA',
  rate_limited: '触发设备限流',
  sensitive_query: '注入/越权参数',
  bad_device_id: '伪造/非法设备码',
  bad_method: '异常请求方法',
  path_sweep: '多路径扫描',
  crawl_sweep: '多路径爬取',
  header_abuse: '请求头异常',
  burst: '短时高频突发',
  multi_probe: '多路径探测',
  headless_ua: '无头浏览器 UA',
  combo: '多类信号组合',
  repeat_offender: '历史风险重现',
  script_ua: '脚本/命令行 UA',
  missing_device: '敏感接口缺少设备码',
  bot_ua: '爬虫/采集 UA',
  err4xx: '连续 4xx 错误',
  auth_brute: '后台登录爆破',
  ssh_brute: 'SSH 密码爆破',
  ssh_invalid_user: 'SSH 探测非法用户',
  ssh_root_attempt: 'SSH 尝试 root 登录',
  ssh_sudo_fail: 'SSH 提权失败',
  ssh_accepted: 'SSH 登录成功',
  oss_auth_fail: 'OSS 鉴权失败',
  oss_list_abuse: 'OSS 高频列举',
  oss_burst: 'OSS 请求洪峰',
  oss_delete: 'OSS 删除操作',
  oss_list: 'OSS 列举操作',
  dl_probe: '下载接口探测',
  dl_sign_fail: '下载签名校验失败',
  dl_range_abuse: '异常 Range 请求',
  dl_hotlink: '下载外链盗用',
  mirror_path: '镜像路径穿越',
  mirror_repo_probe: '镜像仓库探测',
  site_drop: '站点异常断连',
  site_critical: '凭据/密钥文件探测',
  ml_anomaly: '模型判定异常请求',
  ml_high: '模型高置信异常',
  ml_repeat: '模型高置信重复',
}

// 由引擎根据上下文推导，不接受请求特征直接注入。
const RISK_DERIVED = new Set(['multi_probe', 'path_sweep', 'combo', 'repeat_offender'])

const RISK_STRONG_SIGNALS = new Set([
  ...RISK_AUTOBAN_STRONG,
  'oss_auth_fail', 'oss_list_abuse', 'oss_delete',
  'ssh_invalid_user', 'ssh_root_attempt', 'ssh_sudo_fail', 'ssh_accepted',
  'mirror_repo_probe', 'dl_sign_fail', 'dl_hotlink', 'site_drop', 'site_critical',
])

const RISK_PROBE_RE = /(?:^|\/)(?:\.env|\.git|\.svn|\.hg|\.aws|\.ssh|wp-admin|wp-login|wp-content|phpmyadmin|xmlrpc\.php|cgi-bin|actuator|solr|console|boaform|hnap1|vendor\/phpunit|server-status|docker\.sock)(?:\/|$|\.)|(?:^|\/)\.\.(?:\/|$)|%2e%2e|etc\/passwd|proc\/self\/environ/i
// 凭据/密钥文件：正常用户不会请求，2 个不同路径即可快速封禁。
const RISK_CRITICAL_RE = /(?:^|\/)(?:\.aws\/(?:credentials|config)|\.git\/(?:config|credentials)|\.git-credentials|\.docker\/config\.json|\.npmrc|\.netrc|\.pypirc|\.cargo\/credentials(?:\.toml)?|\.env(?:\.[a-z0-9]+)?|id_rsa|\.ssh\/(?:id_rsa|id_ed25519|config)|\.azure\/accessTokens\.json|\.config\/containers\/auth\.json|\.codex\/auth\.json|\.claude\/\.credentials\.json|\.continue\/config\.json|\.vscode\/mcp\.json|\.cursor\/mcp\.json|\.mcp\.json|credentials\.json|firebaseServiceAccountKey\.json|terraform\.tfstate|secret\.ya?ml|\.htpasswd)(?:\/|$|\.)/i
const RISK_INJECT_RE = /(?:union(?:\s|\+|%20)+(?:all(?:\s|\+|%20)+)?select\b|information_schema|sleep\s*\(|benchmark\s*\(|<script|onerror\s*=|javascript:|\bselect\b.+\bfrom\b|\bdrop\s+table\b|\bor\s+1\s*=\s*1\b)/i
const RISK_SCANNER_UA_RE = /(sqlmap|nikto|nmap|masscan|zgrab|nuclei|acunetix|nessus|dirbuster|gobuster|wfuzz|ffuf|hydra|wpscan|joomscan|whatweb|pocsuite|xray|goby|visionheight|l9scan|zern-scanner|leakix|censys|shodan|expanse|cortex-xpanse|palo alto|binaryedge|netlas|onyphe|internet-measurement|securitytrails|driftnet|w3af|feroxbuster|xsstrike|commix|dirsearch|nmap scripting engine)/i
const RISK_HEADLESS_UA_RE = /(headlesschrome|phantomjs|puppeteer|playwright|selenium|scrapy)/i
const RISK_SCRIPT_UA_RE = /(curl\/|wget\/|python-requests|python-urllib|go-http-client|java\/|okhttp|libwww|httpclient|axios\/|node-fetch)/i
const RISK_BOT_UA_RE = /(semrushbot|ahrefsbot|mj12bot|petalbot|bytespider|dotbot|blexbot|serpstatbot)/i
const RISK_DEVICE_REQUIRED = new Set(['/api/dl-ticket', '/api/oss-sign', '/api/mirror-sign', '/api/license/activate'])

function riskLevelOf(score) {
  const s = Number(score) || 0
  if (s >= RISK_HIGH) return 'high'
  if (s >= RISK_MEDIUM) return 'medium'
  if (s >= RISK_LOW) return 'low'
  return ''
}

/**
 *   throttle  标记“建议限流”，仍不阻断（避免单一频率指标误伤下载器）
 */
function riskDecisionOf(score, evidence, paths, cfg) {
  const conf = Math.max(0, Math.min(100, Math.round(Number(score) || 0)))
  const strong = Array.isArray(evidence) ? evidence.length : Math.max(0, Number(evidence) || 0)
  const pathN = Math.max(0, Number(paths) || 0)
  const minPaths = Math.max(2, Number(cfg && cfg.minPaths) || 2)
  const enough = strong >= Math.max(1, Number(cfg && cfg.minEvidence) || 1) || pathN >= minPaths
  if (conf >= (Number(cfg && cfg.actionLine) || 70) && enough) return { conf, tier: 'ban', strong, paths: pathN }
  if (conf >= (Number(cfg && cfg.throttleLine) || RISK_MEDIUM)) return { conf, tier: 'throttle', strong, paths: pathN }
  if (conf >= (Number(cfg && cfg.markLine) || RISK_LOW)) return { conf, tier: 'mark', strong, paths: pathN }
  return { conf, tier: 'none', strong, paths: pathN }
}

function riskFreshScore(rec, now = Date.now()) {
  const at = Number(rec && rec.at) || now
  const score = Number(rec && rec.s) || 0
  const decayed = Math.max(0, Math.round(score * Math.pow(0.5, Math.max(0, now - at) / RISK_HALF_MS)))
  return Math.min(decayed, riskScoreCap(rec && rec.r))
}

function riskReasons(rec, compact) {
  const out = []
  for (const [name, r] of Object.entries((rec && rec.r) || {})) {
    if (!RISK_WEIGHTS[name]) continue
    const item = { key: name, label: RISK_LABELS[name] || name, n: Math.max(1, Number(r && r.n) || 1), w: Number(RISK_WEIGHTS[name]) || 0 }
    if (!compact && r && r.last) item.last = Number(r.last) || 0
    if (!compact && r && r.ex) item.ex = String(r.ex).slice(0, 80)
    out.push(item)
  }
  out.sort((a, b) => b.w - a.w || b.n - a.n)
  return compact ? out.map((x) => [x.key, x.n]) : out
}

/** 索引里只存 {信号: 次数}，展示时按权重表还原成带标签的列表。 */
function riskReasonsFromCompact(map) {
  const out = []
  for (const [name, n] of Object.entries(map || {})) {
    const w = Number(RISK_WEIGHTS[name]) || 0
    if (!w) continue
    out.push({ key: name, label: RISK_LABELS[name] || name, n: Math.max(1, Number(n) || 1), w })
  }
  out.sort((a, b) => b.w - a.w || b.n - a.n)
  return out
}

/** 路径/查询参数特征：探测路径与注入风格参数是两类独立证据。 */
function riskPathSignals(path, search) {
  const out = {}
  let decoded = String(path || '')
  try { decoded = decodeURIComponent(decoded) } catch {}
  decoded = decoded.slice(0, 200)
  if (RISK_PROBE_RE.test(decoded)) out.probe_path = decoded.slice(0, 80)
  let query = String(search || '').slice(0, 300)
  try { query = decodeURIComponent(query) } catch {}
  if (RISK_INJECT_RE.test(decoded + '?' + query)) out.sensitive_query = `${decoded}?${query}`.slice(0, 80)
  return out
}

function riskUaSignal(ua) {
  const text = String(ua || '')
  if (!text) return {}
  if (RISK_SCANNER_UA_RE.test(text)) return { scanner_ua: text.slice(0, 60) }
  if (RISK_HEADLESS_UA_RE.test(text)) return { headless_ua: text.slice(0, 60) }
  if (RISK_SCRIPT_UA_RE.test(text)) return { script_ua: text.slice(0, 60) }
  if (RISK_BOT_UA_RE.test(text)) return { bot_ua: text.slice(0, 60) }
  return {}
}

function riskMethodSignal(method) {
  const m = String(method || 'GET').toUpperCase()
  return ['GET', 'HEAD', 'POST', 'OPTIONS'].includes(m) ? {} : { bad_method: m }
}

// OSS 面看签发/列举/删除/鉴权失败，镜像面看目标地址与仓库路径，站点面沿用通用探测。
const RISK_SURFACE = new Map([
  ['/api/dl', 'download'],
  ['/api/dl-ticket', 'download'],
  ['/api/icon', 'download'],
  ['/api/preview', 'download'],
  ['/api/link', 'download'],
  ['/api/oss-sign', 'oss'],
  ['/api/oss-check', 'oss'],
  ['/api/files', 'oss'],
  ['/api/purge', 'oss'],
  ['/api/promote', 'oss'],
  ['/api/gc', 'oss'],
  ['/api/dl-mode', 'oss'],
  ['/api/mirror-sign', 'mirror'],
  ['/api/registry-sync', 'mirror'],
  ['/api/submit', 'site'],
  ['/api/feedback', 'site'],
  ['/api/echocave', 'site'],
  ['/api/status', 'site'],
  ['/api/license/activate', 'site'],
  ['/api/embed-sign', 'site'],
  ['/api/ping', 'site'],
])

function riskSurfaceOf(pathname) {
  const p = String(pathname || '')
  const hit = RISK_SURFACE.get(p)
  if (hit) return hit
  if (p.startsWith('/api/admin/')) return 'admin'
  if (p.startsWith('/api/announce/') || p.startsWith('/api/workspace/') || p.startsWith('/api/remote/')) return 'site'
  return p.startsWith('/api/') ? 'other' : ''
}

/** 日志里带服务标识时以服务为准：github-dl=下载，oss=OSS，github-site/gh-mirror=镜像。 */
function riskSurfaceOfEvent(ev) {
  const service = String((ev && ev.service) || '')
  if (service === 'github-dl') return 'download'
  if (service === 'oss') return 'oss'
  if (service === 'github-site' || service === 'github-mirror' || service === 'gh-mirror') return 'mirror'
  return riskSurfaceOf(ev && ev.path)
}

function riskRootHost(host) {
  const parts = String(host || '').toLowerCase().split('.').filter(Boolean)
  return parts.length <= 2 ? parts.join('.') : parts.slice(-2).join('.')
}

function riskRefererSignal(referer, host) {
  if (!referer) return {}
  let ref
  try { ref = new URL(referer) } catch { return { dl_hotlink: 'bad-referer' } }
  if (ref.protocol !== 'https:' && ref.protocol !== 'http:') return {}
  const a = riskRootHost(ref.hostname)
  const b = riskRootHost(host)
  if (!a || !b || a === b) return {}
  return { dl_hotlink: ref.hostname.slice(0, 60) }
}

function riskRangeSignal(range) {
  const text = String(range || '')
  if (!text) return {}
  const parts = text.split(',').length
  return parts > 8 ? { dl_range_abuse: `${parts} 段` } : {}
}

const RISK_INTERNAL_TARGET_RE = /(?:^|[/@:])(?:127\.0\.0\.1|localhost|0\.0\.0\.0|169\.254\.169\.254|10\.\d|192\.168\.\d|172\.(?:1[6-9]|2\d|3[01])\.|\[::1\])|(?:^|\/)\.\.(?:\/|$)/i
const RISK_GITHUB_HOST_RE = /(?:^|\.)(?:github\.com|githubusercontent\.com|codeload\.github\.com)$/i

/** 下载/镜像面的目标参数：内网地址或穿越路径是明确的探测行为。 */
function riskTargetSignals(surface, search) {
  const out = {}
  let params
  try { params = new URLSearchParams(search) } catch { return out }
  const raw = params.get('url') || params.get('target') || params.get('key') || params.get('path') || ''
  if (!raw) return out
  let decoded = raw
  try { decoded = decodeURIComponent(raw) } catch {}
  if (RISK_INTERNAL_TARGET_RE.test(decoded)) {
    if (surface === 'download') out.dl_probe = decoded.slice(0, 80)
    else if (surface === 'mirror') out.mirror_path = decoded.slice(0, 80)
  }
  if (surface === 'mirror' && params.get('url')) {
    try {
      const u = new URL(raw)
      if (u.protocol !== 'https:' && u.protocol !== 'http:') out.mirror_repo_probe = raw.slice(0, 80)
      else if (!RISK_GITHUB_HOST_RE.test(u.hostname)) out.mirror_repo_probe = `${u.hostname}${u.pathname}`.slice(0, 80)
    } catch {
      out.mirror_repo_probe = raw.slice(0, 80)
    }
  }
  return out
}

/** 按接口面补充请求特征；返回额外信号，不改动通用信号。 */
function riskSurfaceSignals(surface, request, url) {
  if (!surface) return {}
  if (surface === 'download') {
    const out = { ...riskRangeSignal(request.headers.get('range')), ...riskRefererSignal(request.headers.get('referer'), url.host) }
    if (url.pathname === '/api/dl') {
      const p = url.searchParams
      if (!p.get('s') || !p.get('e') || !p.get('h') || !p.get('f')) out.dl_probe = '缺少签名参数'
    }
    return { ...out, ...riskTargetSignals(surface, url.search) }
  }
  if (surface === 'oss') {
    // 鉴权失败由响应后的 401/403 统一计入，避免把后台分页拉取误判成 OSS 枚举。
    const out = {}
    if (url.pathname === '/api/files') {
      const prefix = String(url.searchParams.get('prefix') || '')
      if (prefix.includes('..') || prefix.startsWith('/')) out.oss_list = prefix.slice(0, 80)
    }
    const key = url.searchParams.get('k') || url.searchParams.get('key') || ''
    if (key && RISK_INTERNAL_TARGET_RE.test(key)) out.dl_probe = key.slice(0, 80)
    return out
  }
  if (surface === 'mirror') return riskTargetSignals(surface, url.search)
  return {}
}

/** 只读取请求本身的特征，不产生存储写入。 */
function riskSignalsOf(request, url) {
  const surface = riskSurfaceOf(url.pathname)
  const out = {
    ...riskPathSignals(url.pathname, url.search),
    ...riskUaSignal(request.headers.get('user-agent')),
    ...riskSurfaceSignals(surface, request, url),
  }
  Object.assign(out, riskMethodSignal(request.method))

  let headerCount = 0
  let huge = 0
  try {
    for (const [, value] of request.headers) {
      headerCount++
      if (String(value).length > 4096) huge++
    }
  } catch {}
  if (headerCount > 64 || huge) out.header_abuse = `h${headerCount}/v${huge}`

  const rawDid = String(request.headers.get('x-csh-did') || request.headers.get('x-csh-device') || '').trim()
  if (rawDid && !deviceIdOk(rawDid)) out.bad_device_id = rawDid.slice(0, 40)
  if (!deviceIdOk(rawDid) && RISK_DEVICE_REQUIRED.has(url.pathname)) out.missing_device = 1
  return out
}

/** 历史日志只有字段没有 Request 对象，用同一套规则还原信号。 */
function riskHistSignalsOfEvent(ev) {
  const surface = riskSurfaceOfEvent(ev)
  const out = { ...riskPathSignals(ev.path, ev.query), ...riskUaSignal(ev.ua) }
  Object.assign(out, riskMethodSignal(ev.method))
  const status = Number(ev.status) || 0
  if ([401, 403, 404, 405].includes(status)) out.err4xx = status
  if (surface === 'download') {
    if (status === 401 || status === 403) out.dl_sign_fail = status
    const target = String(ev.target || ev.path || '')
    if (RISK_PROBE_RE.test(target)) out.dl_probe = target.slice(0, 80)
    if (ev.op === 'range-many') out.dl_range_abuse = String(ev.path || '').slice(0, 80)
    if (ev.op === 'hotlink') out.dl_hotlink = String(ev.path || '').slice(0, 80)
  } else if (surface === 'oss') {
    if (status === 401 || status === 403) out.oss_auth_fail = status
    if (String(ev.method || '').toUpperCase() === 'DELETE') out.oss_delete = String(ev.path || '').slice(0, 80)
    if (ev.op === 'list' || /[?&](?:list-type|prefix|delimiter|marker)=/.test(String(ev.path || ''))) {
      let prefix = ''
      try { prefix = new URLSearchParams(String(ev.path).split('?')[1] || '').get('prefix') || '' } catch {}
      const authed = status >= 200 && status < 400
      if (!authed || prefix.includes('..') || prefix.startsWith('/')) out.oss_list = String(ev.path || '').slice(0, 80)
    }
  } else if (surface === 'mirror') {
    const target = String(ev.path || ev.target || '')
    if (RISK_PROBE_RE.test(target)) out.mirror_path = target.slice(0, 80)
    if (status >= 400 && status < 500 && (/^\/[^/]+\/[^/]+\//.test(target) || /\.git/.test(target))) {
      out.mirror_repo_probe = `${status} ${target}`.slice(0, 80)
    }
  }
  const ml = riskMlSignalsWithModel(riskMlCachedModel(), riskMlHistEvent(ev, surface))
  Object.assign(out, ml)
  return out
}

// 模型存在 KV（lic:risk:model），运行时只读、按 60 秒缓存；模型缺失或损坏时规则引擎照常工作。
const RISK_MODEL_KEY = 'lic:risk:model'
const RISK_MODEL_PREV_KEY = 'lic:risk:model:prev'
const RISK_LEARN_KEY = 'lic:risk:model:train'
const RISK_LEARN_LOCK_KEY = 'lic:risk:learn:lock'
const RISK_FB_META_KEY = 'lic:risk:fb:meta'
const RISK_FB_PREFIX = 'lic:risk:fb:c:'
const RISK_FB_CHUNKS = 6
const RISK_FB_CHUNK_CAP = 200
const RISK_FB_TOKEN_MAX = 96
const RISK_ML_FEATURE = 'risk-request-v3'
const RISK_ML_DIM_MAX = 4096
const RISK_ML_CACHE_MS = 60 * 1000
const RISK_ML_RETRY_MS = 5 * 60 * 1000
const RISK_ML_MAX_JSON = 8 * 1024 * 1024
const RISK_ML_KNOWN_HOSTS = new Set([
  'classsoftwarehub.cn', 'www.classsoftwarehub.cn', 'download.classsoftwarehub.cn',
  'gh.classsoftwarehub.cn', 'api.classsoftwarehub.cn', 'docs.classsoftwarehub.cn',
  'classsoftwarehub.us.ci', 'submit.132614.xyz', '132614.xyz', 'xfane.com',
  '209.33.174.187', '8.159.148.101', '127.0.0.1', 'localhost',
])
const RISK_ML_PATH_KEYWORDS = [
  '.env', '.git', 'wp-admin', 'wp-login', 'wp-content', 'xmlrpc', 'phpmyadmin', 'adminer',
  'cgi-bin', 'actuator', 'swagger', 'graphql', 'console', 'manager', 'admin', 'login',
  'config', 'backup', 'database', 'dump', 'passwd', 'shadow', 'secret', 'token', 'shell',
  'webshell', 'vendor', 'debug', 'test', 'upload', 'install', 'setup', 'private',
  '.svn', '.hg', 'phpinfo', 'server-status', 'server-info', '_environment', '_profiler',
]
const RISK_ML_SENSITIVE_QUERY = [
  'url', 'file', 'path', 'cmd', 'exec', 'command', 'redirect', 'token', 'key', 'secret',
  'password', 'passwd', 'callback', 'next',
]
const RISK_ML_ASSET_EXT = new Set(['js', 'css', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'ico', 'woff', 'woff2', 'ttf', 'map', 'webp', 'avif'])
const RISK_ML_DL_SHAPES = [
  [/\/releases\/download\//, 'release'],
  [/\/releases\/latest\//, 'release'],
  [/\/archive\/refs\//, 'archive'],
  [/\/raw\//, 'raw'],
]
const RISK_ML_OSS_KEY_ROOTS = new Set(['gh-mirror', 'icon', 'preview', 'upload', 'release', 'releases', 'assets', 'cache'])
const RISK_ML_LEN_EDGES = [0, 4, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096]
const RISK_ML_RANGE_START_EDGES = [0, 1048576, 16777216, 268435456, 4294967296]
let riskMlCache = { at: 0, failedAt: 0, model: null }
let riskMlRuntimeOn = true

function riskMlHash(str) {
  let h = 0x811c9dc5
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i)
    h = Math.imul(h, 0x01000193) >>> 0
  }
  return h >>> 0
}

function riskMlIndex(tok, dim) {
  return riskMlHash(tok) % dim
}

function riskMlLenBucket(n, edges = RISK_ML_LEN_EDGES) {
  for (let i = 1; i < edges.length; i++) if (n < edges[i]) return `${edges[i - 1]}-${edges[i]}`
  return `>=${edges[edges.length - 1]}`
}

function riskMlCountBucket(n) {
  if (n <= 0) return '0'
  if (n === 1) return '1'
  if (n === 2) return '2'
  if (n <= 4) return '3-4'
  if (n <= 8) return '5-8'
  if (n <= 16) return '9-16'
  if (n <= 32) return '17-32'
  return '>32'
}

function riskMlRatioBucket(part, total) {
  if (!total) return '0'
  const r = part / total
  if (!part) return '0'
  if (r < 0.1) return '<10%'
  if (r < 0.25) return '<25%'
  if (r < 0.5) return '<50%'
  if (r < 0.75) return '<75%'
  return '>=75%'
}

function riskMlSafeExt(p) {
  const m = /\.([A-Za-z0-9]{1,8})$/.exec(p)
  return m ? m[1].toLowerCase() : ''
}

function riskMlNormSeg(seg) {
  return String(seg || '').toLowerCase().replace(/[^a-z0-9_-]/g, '').slice(0, 24)
}

function riskMlUaClass(ua) {
  const s = String(ua || '').toLowerCase()
  if (!s) return { cls: 'empty', vendor: '' }
  if (/sqlmap|nikto|nmap|masscan|zgrab|nuclei|acunetix|nessus|w3af|dirbuster|gobuster|ffuf|feroxbuster|wpscan|xsstrike|commix|visionheight|zern-scanner|l9scan|leakix|censys|shodan|expanse|palo alto|cortex-xpanse|binaryedge|netlas|onyphe|internet-measurement|securitytrails|driftnet|\bscan(?:ner)?\b/.test(s)) return { cls: 'scanner', vendor: '' }
  if (/python-requests|python-urllib|aiohttp|httpx|scrapy/.test(s)) return { cls: 'python', vendor: '' }
  if (/curl\//.test(s)) return { cls: 'curl', vendor: '' }
  if (/wget\//.test(s)) return { cls: 'wget', vendor: '' }
  if (/^git\/|git\/\d/.test(s)) return { cls: 'git', vendor: '' }
  if (/docker\/|containerd|skopeo|podman/.test(s)) return { cls: 'container', vendor: '' }
  if (/npm\/|yarn\/|pnpm\/|pip\/|cargo\/|composer\//.test(s)) return { cls: 'pkg', vendor: '' }
  if (/go-http-client|golang/.test(s)) return { cls: 'go', vendor: '' }
  if (/okhttp|java\/|httpclient|apache-httpclient/.test(s)) return { cls: 'java', vendor: '' }
  if (/node-fetch|axios|undici/.test(s)) return { cls: 'node', vendor: '' }
  if (/bot|crawler|spider|headlesschrome|phantomjs/.test(s)) return { cls: 'bot', vendor: '' }
  if (/mozilla|chrome|safari|firefox|edg\/|opr\//.test(s)) {
    const mobile = /mobile|android|iphone|ipad|harmonyos/.test(s) ? 'mobile' : 'desktop'
    const vendor = /edg\//.test(s) ? 'edge' : /firefox/.test(s) ? 'firefox' : /opr\//.test(s) ? 'opera' : /chrome/.test(s) ? 'chrome' : 'safari'
    return { cls: `browser-${mobile}`, vendor }
  }
  return { cls: 'other', vendor: '' }
}

const RISK_ML_WEB_REF_HOSTS = /(^|\.)(google\.[a-z.]+|bing\.com|baidu\.com|duckduckgo\.com|sogou\.com|so\.com|yandex\.[a-z.]+|github\.com|gist\.github\.com)$/
function riskMlRefClass(referer) {
  const s = String(referer || '').trim()
  if (!s) return 'none'
  try {
    const u = new URL(s)
    if (u.hostname === '127.0.0.1' || u.hostname === 'localhost') return 'local'
    if (RISK_ML_KNOWN_HOSTS.has(u.hostname.toLowerCase())) return 'known'
    if (RISK_ML_WEB_REF_HOSTS.test(u.hostname.toLowerCase())) return 'web'
    return 'external'
  } catch { return 'bad' }
}

function riskMlRangeClass(range) {
  const s = String(range || '').trim().toLowerCase()
  if (!s) return 'none'
  if (s.includes(',')) return 'multi'
  const m = /^bytes=(\d*)-(\d*)$/.exec(s)
  if (!m) return 'bad'
  if (!m[1] && m[2]) return 'suffix'
  if (m[1] && !m[2]) return 'open'
  const start = Number(m[1])
  const end = Number(m[2])
  if (Number.isFinite(end) && end - start > 100 * 1024 * 1024) return 'wide'
  return 'single'
}

function riskMlRangeStart(range) {
  const m = /^bytes=(\d+)-/.exec(String(range || '').trim())
  return m ? Number(m[1]) : 0
}

function riskMlHostClass(host) {
  const h = String(host || '').toLowerCase().split(':')[0]
  if (!h) return 'none'
  return RISK_ML_KNOWN_HOSTS.has(h) ? 'known' : 'other'
}

function riskMlPathTraits(p) {
  const s = String(p || '')
  const lower = s.toLowerCase()
  const out = []
  // 只认路径段级的 ..，避免把 compare/a...b 这类正常 URL 当作穿越。
  if (/(^|\/)\.\.(\/|$)/.test(lower) || lower.includes('%2e%2e') || lower.includes('%252e')) out.push('traversal')
  if (lower.includes('%00') || lower.includes('\0')) out.push('nullbyte')
  if (/\/\//.test(s)) out.push('doubleslash')
  if (lower.includes('${') || lower.includes('jndi')) out.push('jndi')
  const enc = (s.match(/%[0-9a-f]{2}/gi) || []).length
  out.push(`enc:${riskMlCountBucket(enc)}`)
  out.push(`dig:${riskMlRatioBucket((s.match(/\d/g) || []).length, s.length)}`)
  out.push(`up:${riskMlRatioBucket((s.match(/[A-Z]/g) || []).length, s.length)}`)
  out.push(`sp:${riskMlCountBucket((s.match(/[^A-Za-z0-9/._~-]/g) || []).length)}`)
  out.push(`dot:${riskMlCountBucket((s.match(/\./g) || []).length)}`)
  return out
}

/** ev = {service, method, path, query, headers, host, http}；headers 用小写键。 */
function riskMlTokens(ev) {
  const method = String(ev.method || 'GET').toUpperCase()
  const service = ['download', 'oss', 'mirror', 'site'].includes(ev.service) ? ev.service : 'site'
  const rawPath = String(ev.path || '/')
  const query = String(ev.query || '').replace(/^\?/, '')
  const headers = ev.headers || {}
  const ua = headers['user-agent'] || headers['User-Agent'] || ''
  const referer = headers.referer || headers.Referer || ''
  const range = headers.range || headers.Range || ''
  const xff = headers['x-forwarded-for'] || headers['X-Forwarded-For'] || ''
  const host = ev.host || headers.host || headers.Host || ''
  const proto = ev.proto || headers['x-forwarded-proto'] || ''
  const httpVer = ev.http || headers[':version'] || ''

  const tokens = [`svc:${service}`, `m:${method}`, `ms:${method}:${service}`]
  const pathOnly = rawPath.split('?')[0] || '/'
  const segs = pathOnly.split('/').filter(Boolean)
  const lowerPath = pathOnly.toLowerCase()
  const ext = riskMlSafeExt(lowerPath)

  tokens.push(`plen:${riskMlLenBucket(pathOnly.length)}`)
  tokens.push(`pdepth:${Math.min(12, segs.length)}`)
  tokens.push(`pext:${ext || 'none'}`)
  if (!segs.length) tokens.push('proot')
  if (RISK_ML_ASSET_EXT.has(ext)) tokens.push('passet')
  if (segs.length) tokens.push(`pfirst:${riskMlNormSeg(segs[0]) || 'empty'}`)
  if (segs.length > 1) tokens.push(`plast:${riskMlNormSeg(segs[segs.length - 1]) || 'empty'}`)
  if (segs[0] === 'gh' || (segs[1] === 'gh' && segs.length > 2)) {
    const at = segs[0] === 'gh' ? 1 : 2
    tokens.push('pgh')
    if (segs[at]) tokens.push(`pgh2:${riskMlNormSeg(segs[at])}`)
    if (segs[at] === 'api' || segs[at] === 'api.github.com') tokens.push('pghapi')
  }
  if (segs[0] === 'api' && segs[1]) tokens.push(`papi2:${riskMlNormSeg(segs[1])}`)
  for (const kw of RISK_ML_PATH_KEYWORDS) {
    // 点开头的敏感名按整段匹配：github.githubassets 里也含 ".git" 子串。
    const hit = kw.startsWith('.')
      ? segs.some((g) => g === kw || g.startsWith(kw + '.'))
      : lowerPath.includes(kw)
    if (hit) tokens.push(`pk:${kw}`)
  }
  for (const t of riskMlPathTraits(pathOnly)) tokens.push(`pt:${t}`)
  if (/\/api(\/|$)/.test(lowerPath)) tokens.push('papi')
  if (/\/(login|signin|signup|register|auth)(\/|$)/.test(lowerPath)) tokens.push('pauth')
  if (service === 'download') {
    const shape = RISK_ML_DL_SHAPES.find(([re]) => re.test(lowerPath))
    tokens.push(`dl:${shape ? shape[1] : 'other'}`)
  }
  if (service === 'oss') {
    // OSS 正常工作流都带对象键或以 ?list 拉清单；裸根路径只会出现在探测鉴权时。
    if (segs.length && !lowerPath.startsWith('/api/')) {
      const root = segs[0].toLowerCase()
      tokens.push(`okey:${RISK_ML_OSS_KEY_ROOTS.has(root) ? root : 'other'}`)
    }
  }
  if (segs.length) {
    const last = segs[segs.length - 1]
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(last)) tokens.push('puuid')
    else if (/^[0-9a-f]{32,128}$/i.test(last)) tokens.push('phex')
    else if (/^\d{1,12}$/.test(last)) tokens.push('pnum')
    else if (last.startsWith('.')) tokens.push('pdotfile')
    else if (last.length >= 24 && /[a-z]/i.test(last) && /\d/.test(last)) tokens.push('prand')
  }
  if (segs.length && segs[0].startsWith('.') && !/^\.well-known$/i.test(segs[0])) tokens.push('pdotdir')

  let qp = null
  try { qp = new URLSearchParams(query) } catch {}
  const qkeys = qp ? Array.from(new Set(qp.keys())) : []
  let qpairs = 0
  tokens.push(`qkeys:${riskMlCountBucket(qkeys.length)}`)
  tokens.push(`qlen:${riskMlLenBucket(query.length)}`)
  for (const k of qkeys.slice(0, 8)) tokens.push(`qk:${riskMlNormSeg(k) || 'empty'}`)
  for (const k of RISK_ML_SENSITIVE_QUERY) if (qkeys.includes(k)) tokens.push(`qsens:${k}`)
  if (qp) {
    for (const [k, v] of qp) {
      qpairs++
      const val = String(v || '')
      if (/^https?:\/\//i.test(val)) tokens.push('qhttp')
      if (val.includes('..')) tokens.push('qtraversal')
      if (/<script|javascript:|onerror=/i.test(val)) tokens.push('qxss')
      if (val.length > 200) tokens.push('qverylong')
      if (RISK_ML_SENSITIVE_QUERY.includes(k) && /^[A-Za-z0-9+/=_-]{16,}$/.test(val)) tokens.push('qopaque')
      if (k === 'url' || k === 'redirect' || k === 'next') tokens.push(`qredirect:${riskMlRefClass(val)}`)
      if (/^\d+$/.test(val)) tokens.push('qnum')
      if (/^[0-9a-f]{16,}$/i.test(val)) tokens.push('qhex')
      if (/^eyJ[A-Za-z0-9_-]{8,}/.test(val)) tokens.push('qjwt')
      if (val.includes('/')) tokens.push('qpath')
      if (/\s/.test(val)) tokens.push('qspace')
      if (/['"]/.test(val)) tokens.push('qquote')
      if (/[<>]/.test(val)) tokens.push('qangle')
      if (/[;|`]/.test(val)) tokens.push('qshell')
    }
  }
  tokens.push(`qpairs:${riskMlCountBucket(qpairs)}`)
  if (qpairs > qkeys.length) tokens.push('qdup')
  if (qkeys.length) tokens.push(`qset:${qkeys.slice(0, 4).map(riskMlNormSeg).filter(Boolean).sort().join('+')}`)
  // 列举参数：区分后台分页拉取（安全前缀）与越权列举（空/绝对/穿越前缀）。
  const hasListQ = qkeys.some((k) => k === 'list' || k === 'list-type' || k === 'marker' || k === 'delimiter')
    || (service === 'oss' && qkeys.includes('prefix'))
  if (hasListQ) {
    tokens.push('qlist')
    const pfx = String(qp ? qp.get('prefix') || '' : '').toLowerCase()
    const cls = !pfx ? 'none'
      : pfx.includes('..') ? 'trav'
      : pfx.startsWith('/') ? 'root'
      : /^(icon|preview|upload|release|releases|gh-mirror|assets|cache|mirror)\//.test(pfx) ? 'safe'
      : 'other'
    tokens.push(`qpfx:${cls}`)
  }
  if (service === 'oss' && !segs.length && !hasListQ) tokens.push('osroot')

  const uaInfo = riskMlUaClass(ua)
  tokens.push(`ua:${uaInfo.cls}`)
  if (uaInfo.vendor) tokens.push(`uav:${uaInfo.vendor}`)
  tokens.push(`ualen:${riskMlLenBucket(String(ua).length)}`)
  tokens.push(`ref:${riskMlRefClass(referer)}`)
  tokens.push(`range:${riskMlRangeClass(range)}`)
  const rs = riskMlRangeStart(range)
  if (rs) tokens.push(`rstart:${riskMlLenBucket(rs, RISK_ML_RANGE_START_EDGES)}`)
  const hops = xff ? String(xff).split(',').filter(Boolean).length : 0
  tokens.push(`xff:${riskMlCountBucket(hops)}`)
  if (headers.authorization || headers.Authorization) tokens.push('h:auth')
  if (headers.cookie || headers.Cookie) tokens.push('h:cookie')
  if (headers.origin || headers.Origin) tokens.push('h:origin')
  if (headers['content-type'] || headers['Content-Type']) tokens.push('h:ctype')
  tokens.push(`host:${riskMlHostClass(host)}`)
  if (proto) tokens.push(`proto:${String(proto).toLowerCase() === 'https' ? 'https' : 'http'}`)
  if (httpVer) tokens.push(`http:${String(httpVer).replace(/[^0-9.]/g, '').slice(0, 4)}`)
  return tokens
}

function riskMlCounts(tokens, dim) {
  const counts = new Map()
  for (const t of tokens) {
    const i = riskMlIndex(t, dim)
    const c = counts.get(i) || 0
    if (c < 3) counts.set(i, c + 1)
  }
  return counts
}

function riskMlSparseScore(model, tokens) {
  const counts = riskMlCounts(tokens, model.dim)
  let norm2 = 0
  for (const c of counts.values()) norm2 += c * c
  const norm = Math.sqrt(norm2) || 1
  let z = model.bias
  for (const [i, c] of counts) {
    const w = model.weights[i]
    if (w) z += w * (c / norm)
  }
  return { counts, norm, z }
}

/** 只接受与训练器同版本的稀疏权重模型；任何不合规字段都整份拒绝。 */
function riskMlCompile(raw) {
  if (!raw || typeof raw !== 'object') return null
  if (Number(raw.v) !== 1) return null
  if (String(raw.feature || '') !== RISK_ML_FEATURE) return null
  const dim = Math.floor(Number(raw.dim) || 0)
  if (dim < 64 || dim > RISK_ML_DIM_MAX) return null
  const list = Array.isArray(raw.weights) ? raw.weights : []
  if (!list.length || list.length > dim) return null
  const weights = new Float32Array(dim)
  let nonzero = 0
  for (const row of list) {
    if (!Array.isArray(row) || row.length !== 2) continue
    const i = Math.floor(Number(row[0]))
    const w = Number(row[1])
    if (!(i >= 0 && i < dim) || !Number.isFinite(w)) continue
    weights[i] = w
    if (w) nonzero++
  }
  if (!nonzero) return null
  const bias = Number(raw.bias)
  if (!Number.isFinite(bias)) return null
  const threshold = Math.min(0.99, Math.max(0.01, Number(raw.threshold) || 0.5))
  const highRaw = Number(raw.high)
  const high = Math.min(0.99, Math.max(threshold, Number.isFinite(highRaw) && highRaw > 0 ? highRaw : threshold + 0.15))
  return {
    v: 1,
    mv: Math.max(1, Math.floor(Number(raw.mv) || 1)),
    feature: RISK_ML_FEATURE,
    dim,
    bias,
    threshold,
    high,
    weights,
    createdAt: String(raw.createdAt || ''),
    samples: raw.samples && typeof raw.samples === 'object' ? raw.samples : null,
    metrics: raw.metrics && typeof raw.metrics === 'object' ? raw.metrics : null,
    nonzero,
  }
}

async function riskMlModel() {
  const now = Date.now()
  if (riskMlCache.model && now - riskMlCache.at < RISK_ML_CACHE_MS) return riskMlCache.model
  if (!riskMlCache.model && riskMlCache.failedAt && now - riskMlCache.failedAt < RISK_ML_RETRY_MS) return null
  riskMlCache.at = now
  try {
    const kv = await gateKv()
    if (!kv) {
      riskMlCache.failedAt = now
      return riskMlCache.model
    }
    const model = riskMlCompile(await kvJson(kv, RISK_MODEL_KEY))
    if (model) {
      riskMlCache.model = model
      riskMlCache.failedAt = 0
    } else {
      riskMlCache.failedAt = now
    }
    return model || riskMlCache.model
  } catch {
    riskMlCache.failedAt = now
    return riskMlCache.model
  }
}

/** 历史回溯是同步循环，直接用最近一次加载的模型；未加载过就跳过。 */
function riskMlCachedModel() {
  if (!riskMlRuntimeOn) return null
  return riskMlCache.model && Date.now() - riskMlCache.at < RISK_ML_CACHE_MS ? riskMlCache.model : null
}

function riskMlRequestEvent(request, url) {
  const headers = {}
  try {
    for (const [k, v] of request.headers) headers[String(k).toLowerCase()] = String(v).slice(0, 1024)
  } catch {}
  return {
    service: riskSurfaceOf(url.pathname) || 'site',
    method: request.method,
    path: url.pathname.slice(0, 512),
    query: url.search.replace(/^\?/, '').slice(0, 512),
    headers,
    host: url.host,
    http: headers[':version'] || '',
  }
}

function riskMlHistEvent(ev, surface) {
  const headers = {
    'user-agent': ev.ua || '',
    referer: ev.referer || '',
    range: ev.range || '',
    accept: ev.accept || '',
    'x-forwarded-for': ev.xff || '',
    host: ev.host || '',
  }
  return {
    service: surface || 'site',
    method: ev.method || 'GET',
    path: String(ev.path || '/').slice(0, 512),
    query: String(ev.query || '').replace(/^\?/, '').slice(0, 512),
    headers,
    host: ev.host || '',
    http: ev.http || '',
  }
}

/** 同步打分：返回 {p, signals, tokens}；纯内存，不读写存储。 */
function riskMlAssess(model, ev) {
  if (!model) return { p: 0, signals: {}, tokens: [] }
  const tokens = riskMlTokens(ev)
  const { counts, norm, z } = riskMlSparseScore(model, tokens)
  const p = z >= 0 ? 1 / (1 + Math.exp(-z)) : Math.exp(z) / (1 + Math.exp(z))
  if (p < model.threshold) return { p, signals: {}, tokens }
  const byIndex = new Map()
  for (const t of tokens) {
    const i = riskMlIndex(t, model.dim)
    if (!byIndex.has(i)) byIndex.set(i, t)
  }
  const hits = []
  for (const [i, c] of counts) {
    const w = model.weights[i]
    if (w > 0) hits.push([byIndex.get(i) || `#${i}`, w * (c / norm)])
  }
  hits.sort((a, b) => b[1] - a[1])
  const ex = `${p.toFixed(3)}${hits.length ? ' ' + hits.slice(0, 3).map((h) => h[0]).join(',') : ''}`.slice(0, 80)
  const signals = { ml_anomaly: ex }
  if (p >= model.high) signals.ml_high = ex
  return { p, signals, tokens }
}

/** 返回 {ml_anomaly[, ml_high]}；值附带最高贡献 token，方便后台解释。 */
function riskMlSignalsWithModel(model, ev) {
  try {
    return riskMlAssess(model, ev).signals
  } catch {
    return {}
  }
}

/** 后台/测试用：返回分数、命中信号和特征 token，不写存储。 */
function riskMlExplain(model, ev) {
  const tokens = riskMlTokens(ev)
  const { counts, norm, z } = riskMlSparseScore(model, tokens)
  const p = z >= 0 ? 1 / (1 + Math.exp(-z)) : Math.exp(z) / (1 + Math.exp(z))
  const contrib = []
  for (const [i, c] of counts) {
    const w = model.weights[i]
    if (!w) continue
    contrib.push([i, Math.round(w * (c / norm) * 1e6) / 1e6])
  }
  contrib.sort((a, b) => Math.abs(b[1]) - Math.abs(a[1]))
  const byIndex = new Map()
  for (const t of tokens) if (!byIndex.has(riskMlIndex(t, model.dim))) byIndex.set(riskMlIndex(t, model.dim), t)
  return {
    score: Math.round(p * 1e6) / 1e6,
    threshold: model.threshold,
    high: model.high,
    signals: riskMlSignalsWithModel(model, ev),
    tokens,
    top: contrib.slice(0, 12).map(([i, v]) => ({ token: byIndex.get(i) || `#${i}`, value: v })),
  }
}

const riskSeen = new Map()
function riskAllowWrite(key, signals, now, path) {
  const names = Object.keys(signals).sort().join(',')
  let entry = riskSeen.get(key)
  if (!entry || now - entry.at > 10 * 60 * 1000) {
    entry = { at: 0, names: '', paths: new Map() }
    riskSeen.set(key, entry)
  }
  const track = path && (signals.probe_path || signals.sensitive_query || signals.err4xx)
  let sweep = 0
  if (track) {
    for (const [h, ts] of entry.paths) if (now - ts > RISK_PATH_WINDOW_MS) entry.paths.delete(h)
    entry.paths.set(riskFnv(path), now)
    const n = entry.paths.size
    if (n === 3 || n === 8) sweep = n
  }
  const allow = !!sweep || !entry.at || now - entry.at >= RISK_WRITE_GAP_MS || entry.names !== names
  if (allow) {
    entry.at = now
    entry.names = names
  }
  if (riskSeen.size > 2000) {
    for (const [k, v] of riskSeen) if (now - v.at > 10 * 60 * 1000) riskSeen.delete(k)
  }
  return { allow, sweep }
}

async function riskIndexGet(kv) {
  const rec = await kvJson(kv, RISK_INDEX_KEY)
  return Array.isArray(rec && rec.items) ? rec.items : []
}

/** 稳定的 32 位散列，只用于内部键（路径/证据去重），不参与安全判定。 */
function riskFnv(text) {
  let h = 0x811c9dc5
  const s = String(text || '')
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i)
    h = Math.imul(h, 0x01000193) >>> 0
  }
  return h.toString(36)
}

function riskEvidenceHash(ev) {
  return riskFnv(`${ev.id || ''}|${ev.ts || ''}|${ev.ip || ''}|${ev.path || ''}|${ev.ua || ''}|${ev.status || ''}`)
}

/** 历史分：单个信号随重复次数缓慢加成（最多 1.5 倍），多类信号自然叠加，封顶 100。 */
function riskHistScore(hb) {
  let sum = 0
  for (const [name, r] of Object.entries(hb || {})) {
    const w = Number(RISK_WEIGHTS[name]) || 0
    if (!w) continue
    const n = Math.max(1, Number(r && r.n) || 1)
    sum += Math.round(w * Math.min(1.5, 1 + 0.05 * Math.log2(n)))
  }
  return Math.min(100, sum)
}

/** 历史分按“最新证据时间”锚定、3 天半衰期折算，旧证据逐步淡出。 */
function riskHistFresh(rec, now = Date.now()) {
  const at = Number(rec && rec.hat) || 0
  if (!at) return 0
  const score = Number(rec && rec.hs) || 0
  const decayed = Math.max(0, Math.round(score * Math.pow(0.5, Math.max(0, now - at) / RISK_HIST_HALF_MS)))
  return Math.min(decayed, riskScoreCap(rec && rec.hb))
}

/** 实时分与历史分取较大值：两者都是“同一对象可疑程度”的估计，取 max 避免重复计分。 */
function riskCombinedFresh(rec, now = Date.now()) {
  return Math.max(riskFreshScore(rec, now), riskHistFresh(rec, now))
}

function riskHistReasons(rec, compact) {
  const out = []
  for (const [name, r] of Object.entries((rec && rec.hb) || {})) {
    if (!RISK_WEIGHTS[name]) continue
    const item = { key: name, label: RISK_LABELS[name] || name, n: Math.max(1, Number(r && r.n) || 1), w: Number(RISK_WEIGHTS[name]) || 0 }
    if (!compact && r && r.last) item.last = Number(r.last) || 0
    if (!compact && r && r.ex) item.ex = String(r.ex).slice(0, 80)
    out.push(item)
  }
  out.sort((a, b) => b.w - a.w || b.n - a.n)
  return compact ? out.map((x) => [x.key, x.n]) : out
}

function riskDerive(rec, signals, meta) {
  const out = {}
  const now = meta.now
  const path = String(meta.path || '')
  if (path && (signals.probe_path || signals.sensitive_query || signals.err4xx)) {
    const map = rec.p && typeof rec.p === 'object' ? rec.p : {}
    for (const [k, v] of Object.entries(map)) if (now - Number(v) > RISK_PATH_WINDOW_MS) delete map[k]
    map[riskFnv(path)] = now
    const keys = Object.keys(map)
    if (keys.length > RISK_PATH_CAP) {
      keys.sort((a, b) => Number(map[a]) - Number(map[b]))
      for (const k of keys.slice(0, keys.length - RISK_PATH_CAP)) delete map[k]
    }
    rec.p = map
    const n = Math.max(Math.min(keys.length, RISK_PATH_CAP), Number(meta.sweep) || 0)
    if (n >= 3) out.multi_probe = `${n} 个不同路径`
    if (n >= 8) out.path_sweep = `${n} 个不同路径`
  }

  const recent = new Set(Object.keys(signals))
  for (const [name, r] of Object.entries(rec.r || {})) {
    if (RISK_DERIVED.has(name)) continue
    if (now - Number(r && r.last) <= RISK_COMBO_GAP_MS) recent.add(name)
  }
  if (recent.size >= 4 && now - (Number(rec.cbt) || 0) > RISK_COMBO_GAP_MS) {
    out.combo = `${recent.size} 类信号`
    rec.cbt = now
  }

  if (riskHistFresh(rec, now) >= RISK_LOW && now - (Number(rec.rpt) || 0) > RISK_COMBO_GAP_MS) {
    out.repeat_offender = `历史 ${riskHistFresh(rec, now)} 分`
    rec.rpt = now
  }
  return out
}

function riskIndexItem(kind, id, rec, now) {
  const compact = {}
  for (const [name, n] of riskReasons(rec, true)) compact[name] = n
  const hcompact = {}
  for (const [name, n] of riskHistReasons(rec, true)) hcompact[name] = n
  const item = {
    k: kind,
    id: String(id).slice(0, 64),
    s: Number(rec.s) || 0,
    at: Number(rec.at) || now,
    h: Number(rec.hits) || 0,
    r: compact,
    hs: Number(rec.hs) || 0,
    hat: Number(rec.hat) || 0,
    hr: hcompact,
  }
  if (kind === 'i') item.ip = String(rec.ip || id).slice(0, 64)
  return item
}

function riskIndexMerge(items, entries, now) {
  for (const { kind, id, rec } of entries) {
    const item = riskIndexItem(kind, id, rec, now)
    const at = items.findIndex((x) => x && x.k === kind && x.id === item.id)
    if (at >= 0) items[at] = item
    else if (riskCombinedFresh(item, now) >= RISK_LOW) items.push(item)
  }
  items.sort((a, b) => riskCombinedFresh(b, now) - riskCombinedFresh(a, now) || (Number(b.at) || 0) - (Number(a.at) || 0))
  return items.slice(0, RISK_INDEX_CAP)
}

async function riskIndexPut(kv, kind, id, rec, now) {
  try {
    const items = await riskIndexGet(kv)
    const merged = riskIndexMerge(items, [{ kind, id, rec }], now)
    await kvSave(kv, RISK_INDEX_KEY, { at: now, items: merged })
  } catch {}
}

/** 回溯时同一批的索引只写一次，避免每个 IP 都读写一遍索引键。 */
async function riskIndexPutMany(kv, entries, now) {
  if (!entries.length) return
  try {
    const items = await riskIndexGet(kv)
    await kvSave(kv, RISK_INDEX_KEY, { at: now, items: riskIndexMerge(items, entries, now) })
  } catch {}
}

async function riskApply(kv, kind, key, id, signals, meta) {
  const gate = riskAllowWrite(kind + ':' + key, signals, meta.now, meta.path)
  if (!gate.allow) return null
  if (gate.sweep) meta.sweep = gate.sweep
  const storageKey = (kind === 'd' ? RISK_DEVICE_PREFIX : RISK_IP_PREFIX) + key
  let rec = await kvJson(kv, storageKey)
  if (!rec || !alive(rec)) rec = { s: 0, at: meta.now, r: {}, hits: 0 }
  rec.s = riskFreshScore(rec, meta.now)
  const derived = riskDerive(rec, signals, meta)
  let add = 0
  for (const [name, info] of Object.entries({ ...signals, ...derived })) {
    if (RISK_DERIVED.has(name) && !(name in derived)) continue
    const w = Number(RISK_WEIGHTS[name]) || 0
    if (!w) continue
    add += w
    const r = rec.r[name] || { n: 0 }
    r.n = Math.min(999, (Number(r.n) || 0) + 1)
    r.w = w
    r.last = meta.now
    if (typeof info === 'string' && info) r.ex = String(info).slice(0, 80)
    rec.r[name] = r
  }
  if (!add && !rec.s) return rec
  rec.s = Math.min(riskScoreCap(rec.r), Math.min(100, Math.round((Number(rec.s) || 0) + add)))
  rec.at = meta.now
  rec.hits = Math.min(99999, (Number(rec.hits) || 0) + 1)
  if (meta.ip && meta.ip !== 'unknown') rec.ip = String(meta.ip).slice(0, 64)
  else if (rec.ip === 'unknown') delete rec.ip
  rec._exp = meta.now + RISK_TTL_MS
  try {
    await kvSave(kv, storageKey, rec)
    await riskIndexPut(kv, kind, id, rec, meta.now)
  } catch {}
  return rec
}

async function riskHistApplyMany(kv, kind, key, id, events, meta) {
  if (!Array.isArray(events) || !events.length) return { added: 0, skipped: 0 }
  const storageKey = (kind === 'd' ? RISK_DEVICE_PREFIX : RISK_IP_PREFIX) + key
  let rec = await kvJson(kv, storageKey)
  if (!rec || !alive(rec)) rec = { s: 0, at: meta.now, r: {}, hits: 0 }
  const hid = rec.hid && typeof rec.hid === 'object' ? rec.hid : {}
  const hb = rec.hb && typeof rec.hb === 'object' ? rec.hb : {}
  let added = 0
  let skipped = 0
  let newest = Number(rec.hat) || 0
  const droppedBefore = Number(rec.hm) || 0
  for (const ev of events) {
    const ts = Number(ev.ts) || meta.now
    const eh = riskEvidenceHash(ev)
    if (hid[eh]) { skipped++; continue }
    if (droppedBefore && ts <= droppedBefore) { skipped++; continue }
    hid[eh] = ts
    const sigs = ev._signals || riskHistSignalsOfEvent(ev)
    const weight = Math.max(1, Math.min(500, Number(ev.n) || 1))
    for (const [name, info] of Object.entries(sigs)) {
      if (!RISK_WEIGHTS[name]) continue
      const e = hb[name] || { n: 0, first: ts, last: ts }
      e.n = Math.min(999, (Number(e.n) || 0) + weight)
      e.first = Math.min(Number(e.first) || ts, ts)
      e.last = Math.max(Number(e.last) || 0, ts)
      if (typeof info === 'string' && info) e.ex = String(info).slice(0, 80)
      hb[name] = e
      newest = Math.max(newest, ts)
    }
    added++
  }
  if (!added) return { added: 0, skipped, rec }
  const entries = Object.entries(hid).sort((a, b) => Number(a[1]) - Number(b[1]))
  let dropped = droppedBefore
  if (entries.length > RISK_EVIDENCE_CAP) {
    for (const [k, t] of entries.slice(0, entries.length - RISK_EVIDENCE_CAP)) {
      dropped = Math.max(dropped, Number(t) || 0)
      delete hid[k]
    }
    rec.hm = dropped
  } else if (droppedBefore) {
    rec.hm = droppedBefore
  }
  // 路径覆盖度：探测/注入/扫描器/4xx 达到一定条数才算“扫描面”，
  // 普通爬取则要求更多不同记录，避免把少量 404 误判成扫描。
  const distinct = Object.keys(hid).length
  const strong =
    (Number(hb.probe_path && hb.probe_path.n) || 0) > 0 ||
    (Number(hb.sensitive_query && hb.sensitive_query.n) || 0) > 0 ||
    (Number(hb.scanner_ua && hb.scanner_ua.n) || 0) > 0
  const firstProbe = Math.min(
    Number(hb.probe_path && hb.probe_path.first) || newest,
    Number(hb.sensitive_query && hb.sensitive_query.first) || newest,
    Number(hb.err4xx && hb.err4xx.first) || newest,
  )
  if (strong && distinct >= 3) hb.multi_probe = { n: distinct, first: firstProbe, last: newest, ex: `${distinct} 条可疑记录` }
  else delete hb.multi_probe
  if (strong && distinct >= 8) hb.path_sweep = { n: distinct, first: firstProbe, last: newest, ex: `${distinct} 条可疑记录` }
  else delete hb.path_sweep
  if (!strong && distinct >= 20) hb.crawl_sweep = { n: distinct, first: firstProbe, last: newest, ex: `${distinct} 条记录` }
  else delete hb.crawl_sweep
  rec.hid = hid
  rec.hb = hb
  rec.hs = riskHistScore(hb)
  rec.hat = newest
  if (!meta.dryRun) {
    rec._exp = Math.max(Number(rec._exp) || 0, meta.now + RISK_TTL_MS)
    if (meta.ip && meta.ip !== 'unknown') rec.ip = String(meta.ip).slice(0, 64)
    else if (rec.ip === 'unknown') delete rec.ip
    try {
      await kvSave(kv, storageKey, rec)
      if (!meta.noIndex) await riskIndexPut(kv, kind, id, rec, meta.now)
    } catch {}
  }
  return { added, skipped, rec }
}

/** 后台展示用摘要：分数按半衰期折算到此刻，等级随分数实时变化，不额外写存储。 */
function riskSummary(rec, now = Date.now()) {
  if (!rec || typeof rec !== 'object') return null
  const live = riskFreshScore(rec, now)
  const hist = riskHistFresh(rec, now)
  const s = Math.max(live, hist)
  return {
    s,
    level: riskLevelOf(s),
    ls: live,
    at: Number(rec.at) || 0,
    hits: Number(rec.hits) || 0,
    ip: rec.ip && rec.ip !== 'unknown' ? String(rec.ip) : '',
    hs: hist,
    hat: Number(rec.hat) || 0,
    reasons: riskReasons(rec, false),
    histReasons: riskHistReasons(rec, false),
  }
}

/**
 * force=true 时允许记录后台路径（仅用于登录爆破这类必须观测的异常）。
 */
async function riskObserve(request, env, signals, extra, force) {
  try {
    const url = new URL(request.url)
    if (!force && url.pathname.startsWith('/api/admin/')) return
    const base = signals === null || signals === undefined ? riskSignalsOf(request, url) : signals
    const all = { ...base, ...(extra || {}) }
    if (!Object.keys(all).length) return
    const kv = await gateKv()
    if (!kv) return
    const now = Date.now()
    const ip = reqIp(request)
    const meta = { now, ip, path: url.pathname.slice(0, 200) }
    const device = deviceIdOf(request)
    if (device) {
      const known = await kvJson(kv, LIC_DEVICE_KEY + device)
      if (known && alive(known)) await riskApply(kv, 'd', device, device, all, meta)
    }
    if (ip && ip !== 'unknown') {
      const key = await riskIpHash(ip)
      if (key) await riskApply(kv, 'i', key, ip, all, meta)
    }
  } catch {}
}

// 下一个请求起由 ipGuard 直接 429。所有时长/阈值/白名单都可由环境变量覆盖。
const riskIpHashCache = new Map()
const riskIpBanCache = new Map()
const riskHpCache = new Map()
const RISK_IP_BAN_CACHE_MS = 15 * 1000
const riskMlHits = new Map()

const CRAWLER_VERIFIED_PREFIX = 'crawl:verified:'
const CRAWLER_VERIFIED_TTL = 7 * 86400000
const CRAWLER_RANGES_KEY = 'lic:crawler:ranges'
const CRAWLER_RANGES_TTL = 10 * 60 * 1000
let crawlerRangesCache = { at: 0, appliedAt: 0 }

async function crawlerRangesRefresh(kv) {
  const now = Date.now()
  if (now - crawlerRangesCache.at < CRAWLER_RANGES_TTL) return
  crawlerRangesCache.at = now
  if (!kv) return
  try {
    const doc = await kvJson(kv, CRAWLER_RANGES_KEY)
    if (doc && crawlerApplyRanges(doc)) crawlerRangesCache.appliedAt = Number(doc.at) || now
  } catch {}
}

async function crawlerVerified(ip, ua, kv, cache) {
  await crawlerRangesRefresh(kv)
  const engine = crawlerEngineOfUa(ua)
  if (!engine) return ''
  if (crawlerStaticEngine(ip, ua)) return engine
  const cacheKey = `${ip}|${engine}`
  if (cache && cache.has(cacheKey)) return cache.get(cacheKey)
  let out = ''
  try {
    if (kv) {
      const hash = await riskIpHash(ip)
      const rec = hash ? await kvJson(kv, CRAWLER_VERIFIED_PREFIX + hash) : null
      if (rec && rec.engine === engine && alive(rec)) out = engine
    }
  } catch {}
  if (cache) cache.set(cacheKey, out)
  return out
}

function crawlerVerifiedPut(kv, ip, engine, verified, by) {
  return riskIpHash(ip).then(async (hash) => {
    if (!hash) return false
    if (!verified) {
      await kv.delete(CRAWLER_VERIFIED_PREFIX + hash)
      return true
    }
    await kvSave(kv, CRAWLER_VERIFIED_PREFIX + hash, {
      engine: String(engine).slice(0, 24),
      at: Date.now(),
      by: String(by || 'dns').slice(0, 32),
      _exp: Date.now() + CRAWLER_VERIFIED_TTL,
    })
    return true
  })
}

function riskIpHash(ip) {
  const key = String(ip || '')
  if (!key) return Promise.resolve('')
  const hit = riskIpHashCache.get(key)
  if (hit) return hit
  const task = sha256Hex(key).then((h) => h.slice(0, 24)).catch(() => '')
  riskIpHashCache.set(key, task)
  if (riskIpHashCache.size > 2000) {
    for (const k of riskIpHashCache.keys()) {
      if (riskIpHashCache.size <= 1500) break
      riskIpHashCache.delete(k)
    }
  }
  return task
}

/**
 * 只存路径字符串，不存内容；条数封顶，避免被大量伪造路径刷存储。
 */
async function riskCriticalPathsMerge(kv, key, paths, now) {
  let rec = null
  try { rec = await kvJson(kv, RISK_CRIT_PATH_PREFIX + key) } catch {}
  const stored = rec && rec.paths && typeof rec.paths === 'object' ? rec.paths : {}
  const merged = {}
  for (const [p, ts] of Object.entries(stored)) {
    const t = Number(ts) || 0
    if (t >= now - RISK_CRIT_PATH_WINDOW_MS) merged[String(p).slice(0, 160)] = t
  }
  for (const p of paths) merged[String(p || '').slice(0, 160)] = now
  const out = {}
  for (const p of Object.keys(merged).sort((a, b) => merged[b] - merged[a]).slice(0, RISK_CRIT_PATH_CAP)) out[p] = merged[p]
  try {
    await kvSave(kv, RISK_CRIT_PATH_PREFIX + key, { at: now, paths: out, _exp: now + RISK_CRIT_PATH_WINDOW_MS + 60000 })
  } catch {}
  return out
}

/** 管理员标记误报并解封后，该 IP 在指定时长内不参与自动封禁。 */
async function riskIpTrusted(kv, ip, now) {
  if (!kv) return false
  const hash = await riskIpHash(ip)
  if (!hash) return false
  try {
    const rec = await kvJson(kv, RISK_TRUST_PREFIX + hash)
    return Number(rec && rec.until) > now
  } catch {
    return false
  }
}

async function riskIpTrustSet(kv, ip, hours, by, reason) {
  if (!kv) return null
  const text = String(ip || '').trim().slice(0, 64)
  const span = Math.max(0, Math.min(168, Number(hours) || 0))
  if (!text || text === 'unknown' || span <= 0) return null
  const hash = await riskIpHash(text)
  if (!hash) return null
  const now = Date.now()
  const rec = {
    ip: text,
    at: now,
    until: now + span * 3600000,
    hours: span,
    by: String(by || 'admin').slice(0, 32),
    reason: String(reason || '').slice(0, 80),
  }
  rec._exp = rec.until + 86400000
  await kvSave(kv, RISK_TRUST_PREFIX + hash, rec)
  await riskIpTrustIndexPut(kv, hash, rec)
  return rec
}

async function riskIpTrustIndexPut(kv, hash, rec) {
  try {
    const idx = await kvJson(kv, RISK_TRUST_INDEX_KEY)
    const items = Array.isArray(idx && idx.items) ? idx.items : []
    const item = { ip: rec.ip, at: rec.at, until: rec.until, by: rec.by, reason: rec.reason, h: hash }
    const at = items.findIndex((x) => x && (x.h === hash || x.ip === rec.ip))
    if (at >= 0) items[at] = item
    else items.unshift(item)
    const now = Date.now()
    const live = (x) => Number(x.until) > now
    items.sort((a, b) => (live(b) - live(a)) || (Number(b.at) || 0) - (Number(a.at) || 0))
    const kept = items.slice(0, RISK_TRUST_CAP)
    for (const x of items.slice(RISK_TRUST_CAP).slice(0, 20)) {
      if (x && x.h && !live(x)) {
        try { await kv.delete(RISK_TRUST_PREFIX + x.h) } catch {}
      }
    }
    await kvSave(kv, RISK_TRUST_INDEX_KEY, { at: now, items: kept })
  } catch {}
}

async function riskIpTrustList(kv, now) {
  if (!kv) return []
  try {
    const idx = await kvJson(kv, RISK_TRUST_INDEX_KEY)
    const items = Array.isArray(idx && idx.items) ? idx.items : []
    return items.filter((x) => x && Number(x.until) > now)
  } catch {
    return []
  }
}

async function riskIpTrustClear(kv, ip) {
  if (!kv) return false
  const text = String(ip || '').trim()
  if (!text) return false
  const hash = await riskIpHash(text)
  if (!hash) return false
  let had = false
  try {
    had = !!(await kvJson(kv, RISK_TRUST_PREFIX + hash))
    await kv.delete(RISK_TRUST_PREFIX + hash)
  } catch {}
  try {
    const idx = await kvJson(kv, RISK_TRUST_INDEX_KEY)
    const items = Array.isArray(idx && idx.items) ? idx.items.filter((x) => x && x.h !== hash && x.ip !== text) : []
    await kvSave(kv, RISK_TRUST_INDEX_KEY, { at: Date.now(), items })
  } catch {}
  return had
}

/** 记录同一 IP 的高置信命中；路径数用于区分“单次误报”和“持续探测”。 */
function riskMlNote(ip, path, now) {
  const key = String(ip || '')
  if (!key || key === 'unknown') return { n: 0, paths: 0 }
  let entry = riskMlHits.get(key)
  if (!entry || now - entry.at > RISK_ML_HIT_WINDOW_MS) {
    entry = { at: now, n: 0, paths: new Map() }
    riskMlHits.set(key, entry)
  }
  entry.n = Math.min(999, entry.n + 1)
  entry.at = now
  entry.paths.set(riskFnv(path), now)
  if (entry.paths.size > RISK_ML_HIT_CAP) {
    const keys = [...entry.paths.keys()]
    for (const k of keys.slice(0, keys.length - RISK_ML_HIT_CAP)) entry.paths.delete(k)
  }
  if (riskMlHits.size > 5000) {
    for (const [k, v] of riskMlHits) {
      if (now - v.at <= RISK_ML_HIT_WINDOW_MS) continue
      riskMlHits.delete(k)
      if (riskMlHits.size <= 3000) break
    }
  }
  return { n: entry.n, paths: entry.paths.size }
}


const RISK_TEXTURE_WINDOW_MS = 5 * 60 * 1000
const RISK_TEXTURE_BLOCK_MS = 5 * 60 * 1000
const RISK_TEXTURE_MIN_IPS = 60
const RISK_TEXTURE_MIN_NETS = 24
const RISK_TEXTURE_MIN_PATHS = 6
const RISK_TEXTURE_MAX = 5000
const RISK_TEXTURE_IGNORED_HEADERS = new Set([
  'host', 'connection', 'x-forwarded-for', 'x-real-ip', 'eo-connecting-ip',
  'cf-connecting-ip', 'true-client-ip', 'x-request-id', 'cf-ray', 'eo-log-uuid',
])
const riskTextureState = new Map()

function riskTextureNet(ip) {
  let text = String(ip || '').trim().toLowerCase()
  if (!text) return ''
  if (text.startsWith('::ffff:')) text = text.slice(7)
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(text)) {
    const p = text.split('.')
    return `v4:${p[0]}.${p[1]}.${p[2]}/24`
  }
  if (text.includes(':')) {
    const p = text.split(':').filter(Boolean)
    return `v6:${p.slice(0, 3).join(':')}/48`
  }
  return ''
}

function riskTextureClenBucket(raw) {
  const n = Number(raw)
  if (!Number.isFinite(n) || n < 0) return 'none'
  const edges = [0, 16, 64, 256, 1024, 4096, 16384, 65536, 262144]
  let i = 0
  while (i + 1 < edges.length && n >= edges[i + 1]) i++
  return `${edges[i]}+`
}

/** 只生成内存签名，不落盘、不读取蜜罐数据。 */
function riskTextureOf(request, url) {
  const order = []
  const names = []
  const values = {}
  for (const [rawName, rawValue] of request.headers) {
    const name = String(rawName || '').toLowerCase()
    if (!name || RISK_TEXTURE_IGNORED_HEADERS.has(name)) continue
    order.push(name)
    names.push(name)
    if (values[name] === undefined) values[name] = String(rawValue || '').slice(0, 160)
  }
  names.sort()
  const ua = String(request.headers.get('user-agent') || '')
  const accept = String(request.headers.get('accept') || '').slice(0, 160)
  const alang = String(request.headers.get('accept-language') || '').slice(0, 120)
  const secch = String(request.headers.get('sec-ch-ua') || '').slice(0, 160)
  const ctype = String(request.headers.get('content-type') || '').toLowerCase().slice(0, 100)
  const clen = riskTextureClenBucket(request.headers.get('content-length'))
  const path = String(url.pathname || '')
  const pathClass = path.split('/').filter(Boolean).slice(0, 3).join('/') || '/'
  const surface = riskSurfaceOf(path)
  const method = String(request.method || 'GET').toUpperCase()
  const hord = riskFnv(order.join(','))
  const hset = riskFnv(names.join(','))
  const sig = riskFnv([ua, hord, hset, accept, alang, secch, ctype, clen, method, pathClass, surface].join('\u0001'))
  const referer = !!request.headers.get('referer')
  const origin = !!request.headers.get('origin')
  const device = deviceIdOf(request)
  const suspicious = !device && (!referer && !origin || RISK_PROBE_RE.test(path) || !ua)
  return { sig, suspicious, ua: ua.slice(0, 120) }
}

function riskTextureBlocked(sig, now) {
  const e = riskTextureState.get(sig)
  if (!e) return 0
  if (e.until > now) return e.until
  if (now - e.at > RISK_TEXTURE_WINDOW_MS * 2) riskTextureState.delete(sig)
  return 0
}

function riskTextureObserve(texture, ip, path, now) {
  if (!texture || !ip || ip === 'unknown') return
  let e = riskTextureState.get(texture.sig)
  if (!e || now - e.at > RISK_TEXTURE_WINDOW_MS) {
    e = { at: now, ips: new Set(), nets: new Set(), paths: new Set(), suspicious: false, until: 0, ua: texture.ua, sig: texture.sig }
    riskTextureState.set(texture.sig, e)
  }
  e.at = now
  if (e.ips.size < 256) e.ips.add(ip)
  const net = riskTextureNet(ip)
  if (net && e.nets.size < 128) e.nets.add(net)
  if (e.paths.size < 64) e.paths.add(riskFnv(String(path || '/').slice(0, 220)))
  if (texture.suspicious) e.suspicious = true
  if (!e.until && e.suspicious && e.ips.size >= RISK_TEXTURE_MIN_IPS && e.nets.size >= RISK_TEXTURE_MIN_NETS && e.paths.size >= RISK_TEXTURE_MIN_PATHS) {
    e.until = now + RISK_TEXTURE_BLOCK_MS
    console.warn(`[risk] texture global block sig=${e.sig} ips=${e.ips.size} nets=${e.nets.size} paths=${e.paths.size} ua=${e.ua.slice(0, 80)}`)
  }
  if (riskTextureState.size > RISK_TEXTURE_MAX) {
    for (const [k, v] of riskTextureState) {
      if (now - v.at <= RISK_TEXTURE_WINDOW_MS) continue
      riskTextureState.delete(k)
      if (riskTextureState.size <= RISK_TEXTURE_MAX * 0.8) break
    }
  }
}

function riskBanMinutes(base, level, max) {
  const d = base * Math.pow(3, Math.min(2, Math.max(0, level)))
  return Math.max(1, Math.min(max, Math.round(d)))
}

function riskIpBanActive(rec, now = Date.now()) {
  if (!rec) return false
  const until = Number(rec.until) || 0
  return until === 0 || until > now
}

function riskIpBanCached(hash, now) {
  const hit = riskIpBanCache.get(hash)
  return hit && now - hit.at < RISK_IP_BAN_CACHE_MS ? hit : null
}

async function riskIpBanIndexPut(kv, hash, rec, now) {
  try {
    const idx = await kvJson(kv, RISK_IP_BAN_INDEX_KEY)
    const items = Array.isArray(idx && idx.items) ? idx.items : []
    const item = {
      ip: rec.ip, at: rec.at, until: rec.until, reason: rec.reason,
      s: rec.s, src: rec.src, lv: rec.lv, by: rec.by, h: hash,
      dev: Array.isArray(rec.dev) ? rec.dev.slice(0, 4) : [],
    }
    const at = items.findIndex((x) => x && (x.h === hash || x.ip === rec.ip))
    if (at >= 0) items[at] = item
    else items.unshift(item)
    const active = (x) => Number(x.until) === 0 || Number(x.until) > now
    items.sort((a, b) => (active(b) - active(a)) || (Number(b.at) || 0) - (Number(a.at) || 0))
    const kept = items.slice(0, RISK_IP_BAN_INDEX_CAP)
    const dropped = items.slice(RISK_IP_BAN_INDEX_CAP)
    for (const x of dropped.slice(0, 20)) {
      if (x && x.h && !active(x)) {
        try { await kv.delete(RISK_IP_BAN_PREFIX + x.h) } catch {}
      }
    }
    await kvSave(kv, RISK_IP_BAN_INDEX_KEY, { at: now, items: kept })
  } catch {}
}

/** 落地一条 IP 封禁；7 天内再次命中按时长升级（10m → 30m → 60m）。 */
async function riskIpBanApply(kv, env, ip, opts) {
  if (!kv) return null
  const text = String(ip || '').trim().slice(0, 64)
  if (!text || text === 'unknown') return null
  const cfg = (opts && opts.cfg) || riskAutoBanCfg(env)
  if (riskIpAllowlisted(env, text, cfg.allow)) return { skipped: 'allow', ip: text }
  const now = Date.now()
  const manual = opts && opts.manual === true
  // 管理员标记误报并解封过的 IP 进入短期信任，避免同一来源被反复自动封禁。
  if (!manual && Number(cfg.trustHours) > 0 && await riskIpTrusted(kv, text, now)) {
    return { skipped: 'trust', ip: text }
  }
  const hash = await riskIpHash(text)
  if (!hash) return null
  const prev = await kvJson(kv, RISK_IP_BAN_PREFIX + hash)
  let lv = 0
  if (prev && now - (Number(prev.at) || 0) < RISK_IP_BAN_RETAIN_MS) {
    lv = Math.min(3, (Number(prev.lv) || 0) + 1)
  }
  const fixed = Math.max(0, Number(opts && opts.fixedMin) || 0)
  const minutes = manual ? Math.max(0, Number(opts.minutes) || 0)
    : fixed > 0 ? Math.min(1440, Math.round(fixed))
      : riskBanMinutes(cfg.baseMin, lv, cfg.maxMin)
  const until = manual && minutes === 0 ? 0 : now + Math.max(1, minutes) * 60000
  const rec = {
    at: now,
    until,
    ip: text,
    reason: String((opts && opts.reason) || '').slice(0, 80),
    s: Math.max(0, Math.min(100, Math.round(Number(opts && opts.score) || 0))),
    sig: Array.isArray(opts && opts.signals) ? opts.signals.slice(0, 8).map((x) => String(x).slice(0, 32)) : [],
    lv,
    src: String((opts && opts.src) || 'ml').slice(0, 12),
    by: String((opts && opts.by) || 'auto').slice(0, 32),
    dev: Array.isArray(opts && opts.devices)
      ? opts.devices.slice(0, 4).map((d) => String(d).slice(-8)).filter(Boolean)
      : [],
  }
  if (until > 0) rec._exp = until + RISK_IP_BAN_RETAIN_MS
  await kvSave(kv, RISK_IP_BAN_PREFIX + hash, rec)
  riskIpBanCache.set(hash, { rec, at: now })
  await riskIpBanIndexPut(kv, hash, rec, now)
  if (!text.includes('/')) {
    riskRepAdd(kv, text, RISK_REP_WEIGHTS.ban, 'ban').catch(() => {})
    riskNetObserve(text, RISK_REP_WEIGHTS.ban, now)
  } else {
    riskSubnetBanMap.set(text, { ip: text, until, reason: rec.reason, src: rec.src, at: now })
  }
  if (opts && opts.audit !== false) {
    await admAudit(env, 'ip_ban', { ip: text, minutes, until, reason: rec.reason, src: rec.src }).catch(() => {})
  }
  return rec
}

async function riskIpBanClear(kv, env, ip, by) {
  if (!kv) return false
  const text = String(ip || '').trim()
  if (!text) return false
  if (text.includes('/')) riskSubnetBanMap.delete(text)
  const hash = await riskIpHash(text)
  const had = !!(await kvJson(kv, RISK_IP_BAN_PREFIX + hash))
  try { await kv.delete(RISK_IP_BAN_PREFIX + hash) } catch {}
  riskIpBanCache.set(hash, { rec: null, at: Date.now() })
  try {
    const idx = await kvJson(kv, RISK_IP_BAN_INDEX_KEY)
    const items = Array.isArray(idx && idx.items) ? idx.items : []
    const hit = items.find((x) => x && (x.h === hash || x.ip === text))
    if (hit) {
      hit.rev = Date.now()
      hit.until = Date.now()
      await kvSave(kv, RISK_IP_BAN_INDEX_KEY, { at: Date.now(), items })
    }
  } catch {}
  if (had) await admAudit(env, 'ip_unban', { ip: text, by: by || 'admin' }).catch(() => {})
  return had
}

/** 同步闸门：返回 Response = 直接 429；null = 放行。命中结果在进程内缓存 15 秒。 */
function riskHpBonus(env, hits) {
  const per = riskEnvNum(env, 'CSH_HP_SCORE_PER', 6, 0, 50)
  const max = riskEnvNum(env, 'CSH_HP_SCORE_MAX', 36, 0, 100)
  return Math.min(max, Math.round(per * Math.max(1, Number(hits) || 1)))
}

async function riskHpGet(kv, ip, now = Date.now()) {
  if (!kv) return null
  const text = String(ip || '').trim().slice(0, 64)
  if (!text || text === 'unknown') return null
  const hash = await riskIpHash(text)
  if (!hash) return null
  let hit = riskHpCache.get(hash)
  if (!hit || now - hit.at >= RISK_HP_CACHE_MS) {
    let rec = null
    try { rec = await kvJson(kv, RISK_HP_PREFIX + hash) } catch {}
    if (rec && Number(rec.until) <= now) rec = null
    hit = { rec, at: now }
    riskHpCache.set(hash, hit)
    if (riskHpCache.size > 4000) {
      for (const [k, v] of riskHpCache) {
        if (now - v.at <= RISK_HP_CACHE_MS * 2) continue
        riskHpCache.delete(k)
        if (riskHpCache.size <= 3000) break
      }
    }
  }
  return hit.rec && Number(hit.rec.until) > now ? hit.rec : null
}

async function riskHpHit(kv, ip, opts = {}) {
  if (!kv) return null
  const text = String(ip || '').trim().slice(0, 64)
  if (!text || text === 'unknown') return null
  const now = Date.now()
  const hash = await riskIpHash(text)
  if (!hash) return null
  let prev = null
  try { prev = await kvJson(kv, RISK_HP_PREFIX + hash) } catch {}
  const prevActive = prev && Number(prev.until) > now
  const add = Math.max(1, Math.min(10000, Number(opts.hits) || 1))
  const hits = Math.min(100000, (prevActive ? Number(prev.hits) || 0 : 0) + add)
  const first = prevActive ? Number(prev.first) || now : now
  const at = Math.max(now - RISK_HP_TTL_MS, Math.min(now, Number(opts.at) || now))
  const last = Math.max(prevActive ? Number(prev.last) || 0 : 0, at)
  const until = last + RISK_HP_TTL_MS
  const rec = { ip: text, hits, first, last, until, _exp: until }
  await kvSave(kv, RISK_HP_PREFIX + hash, rec)
  riskHpCache.set(hash, { rec, at: now })
  try {
    const idx = await kvJson(kv, RISK_HP_INDEX_KEY)
    let items = Array.isArray(idx && idx.items) ? idx.items : []
    const dead = items.filter((x) => x && Number(x.until) <= now)
    items = items.filter((x) => x && Number(x.until) > now)
    for (const x of dead.slice(0, 20)) {
      if (x.h) { try { await kv.delete(RISK_HP_PREFIX + x.h) } catch {} }
    }
    const item = { h: hash, ip: text, hits, until, last }
    const at2 = items.findIndex((x) => x.h === hash || x.ip === text)
    if (at2 >= 0) items[at2] = item
    else items.unshift(item)
    items.sort((a, b) => (Number(b.last) || 0) - (Number(a.last) || 0))
    await kvSave(kv, RISK_HP_INDEX_KEY, { at: now, items: items.slice(0, RISK_HP_INDEX_CAP) })
  } catch {}
  return rec
}

// 信誉分：事件权重累加、24h 半衰期衰减，落 KV 并维护 Top 索引供观测台展示。
// 复用 IP 封禁账本（ip 字段填 CIDR、src='subnet'），边缘 deny 与人工解封沿用现有链路。
const RISK_REP_PREFIX = 'lic:risk:rep:'
const RISK_REP_INDEX_KEY = 'lic:risk:rep:idx'
const RISK_REP_INDEX_CAP = 500
const RISK_REP_KEEP_MS = 30 * 86400000
const RISK_REP_HALF_MS = 24 * 3600000
const RISK_REP_MAX = 400
const RISK_REP_WEIGHTS = { hp: 8, decoy: 10, cred: 14, reuse: 24, sshfail: 4, sshaccept: 10, ml: 15, ban: 10, subnet: 20, report: 3 }
// 连坐只来自“预黑 IP 访问业务”，不算模型处置；旧记录里的 'subnet' 继续兼容读取。
const RISK_NETBAN_SRC = 'preban-net'
const RISK_NETBAN_SRCS = new Set(['preban-net', 'subnet'])
const RISK_MGMT_IPS = ['8.159.148.101', '209.33.174.187', '172.22.140.170']

const riskRepCache = new Map()

function riskRepDecay(score, dtMs) {
  const s = Number(score) || 0
  if (s <= 0) return 0
  return s * Math.pow(0.5, Math.max(0, Number(dtMs) || 0) / RISK_REP_HALF_MS)
}

function riskRepLevel(score) {
  const s = Number(score) || 0
  if (s >= 80) return 'critical'
  if (s >= 60) return 'high'
  if (s >= 30) return 'watch'
  return 'low'
}

function riskV6Groups(ip) {
  const s = String(ip || '').trim().toLowerCase().replace(/^::ffff:/, '').replace(/^\[|\]$/g, '').split('%')[0]
  if (!s.includes(':')) return null
  if ((s.match(/::/g) || []).length > 1) return null
  const [head, tail] = s.split('::')
  const a = head ? head.split(':') : []
  const b = tail ? tail.split(':') : []
  const fill = 8 - a.length - b.length
  if (fill < 0) return null
  const groups = a.concat(new Array(fill).fill('0'), b)
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g || ''))) return null
  return groups.map((g) => g.replace(/^0+(?=.)/, ''))
}

function riskSubnetOf(ip) {
  const s = String(ip || '').trim().toLowerCase()
  const v4 = riskIpv4Int(s)
  if (v4 != null) {
    const p = s.split('.')
    return `${p[0]}.${p[1]}.${p[2]}.0/24`
  }
  const g = riskV6Groups(s)
  if (g) return `${g.slice(0, 4).join(':')}::/64`
  return ''
}

function riskIpInCidr(ip, cidr) {
  const text = String(cidr || '').trim().toLowerCase()
  const slash = text.indexOf('/')
  const baseText = slash >= 0 ? text.slice(0, slash) : text
  const bits = slash >= 0 ? Number(text.slice(slash + 1)) : null
  const v4 = riskIpv4Int(ip)
  const b4 = riskIpv4Int(baseText)
  if (v4 != null && b4 != null) {
    const b = bits == null ? 32 : bits
    if (!Number.isInteger(b) || b < 0 || b > 32) return false
    if (b === 0) return true
    const mask = (0xffffffff << (32 - b)) >>> 0
    return (v4 & mask) === (b4 & mask)
  }
  const g = riskV6Groups(ip)
  const gb = riskV6Groups(baseText)
  if (!g || !gb) return false
  const b = bits == null ? 128 : bits
  if (!Number.isInteger(b) || b < 0 || b > 128) return false
  const val = (arr) => arr.reduce((n, x) => (n << 16n) | BigInt(parseInt(x, 16)), 0n)
  const maskV = (1n << 128n) - 1n
  const keep = (n) => (b === 0 ? 0n : n & (maskV - ((1n << BigInt(128 - b)) - 1n)))
  return keep(val(g)) === keep(val(gb))
}

function riskInPrivateNet(ip) {
  const s = String(ip || '').trim().toLowerCase()
  if (riskIpv4Int(s) != null) {
    return ['10.', '127.', '0.', '169.254.', '192.168.'].some((p) => s.startsWith(p)) ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(s) || /^(22[4-9]|23\d|24\d|25[0-5])\./.test(s)
  }
  const g = riskV6Groups(s)
  if (!g) return true
  const low = s.replace(/^\[|\]$/g, '')
  if (low === '::1' || low === '::') return true
  if (low.startsWith('fc') || low.startsWith('fd') || /^fe[89ab]/.test(low)) return true
  return false
}

async function riskRepIndexPut(kv, hash, rec, now) {
  try {
    const idx = await kvJson(kv, RISK_REP_INDEX_KEY)
    let items = Array.isArray(idx && idx.items) ? idx.items : []
    items = items.filter((x) => x && (Number(x.at) || 0) > now - RISK_REP_KEEP_MS)
    const item = {
      h: hash, ip: rec.ip, s: rec.s, at: rec.at, n: rec.n,
      lv: riskRepLevel(rec.s),
      k: Object.fromEntries(Object.entries(rec.kinds || {}).slice(0, 6)),
    }
    const at = items.findIndex((x) => x && (x.h === hash || x.ip === rec.ip))
    if (at >= 0) items[at] = item
    else items.unshift(item)
    items.sort((a, b) => (Number(b.s) || 0) - (Number(a.s) || 0))
    await kvSave(kv, RISK_REP_INDEX_KEY, { at: now, items: items.slice(0, RISK_REP_INDEX_CAP) })
  } catch {}
}

/** 加权累加信誉分；无 KV、私网或非法 IP 返回 null。 */
async function riskRepAdd(kv, ip, weight, kind) {
  if (!kv) return null
  const text = validIpText(ip)
  if (!text || riskInPrivateNet(text)) return null
  const w = Math.max(0, Math.min(100, Number(weight) || 0))
  if (!w) return null
  const hash = await riskIpHash(text)
  if (!hash) return null
  const now = Date.now()
  let prev = null
  try { prev = await kvJson(kv, RISK_REP_PREFIX + hash) } catch {}
  const base = prev ? riskRepDecay(prev.s, now - (Number(prev.at) || now)) : 0
  const s = Math.round(Math.min(RISK_REP_MAX, base + w) * 10) / 10
  const kinds = { ...(prev && prev.kinds && typeof prev.kinds === 'object' ? prev.kinds : {}) }
  const key = String(kind || 'event').slice(0, 12)
  kinds[key] = Math.min(9999, (Number(kinds[key]) || 0) + 1)
  const rec = { ip: text, s, at: now, n: (Number(prev && prev.n) || 0) + 1, kinds, _exp: now + RISK_REP_KEEP_MS }
  await kvSave(kv, RISK_REP_PREFIX + hash, rec)
  riskRepCache.set(hash, { rec, at: now })
  const prevScore = Number(prev && prev.s) || 0
  if (rec.n <= 3 || rec.n % 5 === 0 || (prevScore < 30 && s >= 30) || (prevScore < 60 && s >= 60)) {
    await riskRepIndexPut(kv, hash, rec, now)
  }
  return rec
}

async function riskRepGet(kv, ip, now = Date.now()) {
  const text = validIpText(ip)
  if (!text || !kv) return null
  const hash = await riskIpHash(text)
  const hit = riskRepCache.get(hash)
  let rec = hit && now - hit.at < 60000 ? hit.rec : null
  if (!rec) {
    try { rec = await kvJson(kv, RISK_REP_PREFIX + hash) } catch {}
    if (rec) riskRepCache.set(hash, { rec, at: now })
  }
  if (!rec) return null
  return { ...rec, s: Math.round(riskRepDecay(rec.s, now - (Number(rec.at) || now)) * 10) / 10 }
}

const riskNetAgg = new Map()
let riskSubnetBanMap = new Map()
let riskSubnetBanAt = 0
let riskSubnetBanLoading = null

function riskNetObserve(ip, weight, now = Date.now()) {
  const cidr = riskSubnetOf(ip)
  if (!cidr) return ''
  let a = riskNetAgg.get(cidr)
  if (!a) { a = { ips: new Map(), hits: 0, lastEval: 0 }; riskNetAgg.set(cidr, a) }
  const cur = a.ips.get(ip) || { n: 0, score: 0, last: 0 }
  cur.n += 1
  cur.score += Math.max(0, Number(weight) || 0)
  cur.last = now
  a.ips.set(ip, cur)
  a.hits += 1
  for (const [k, v] of a.ips) if (now - v.last > 2 * 3600000) a.ips.delete(k)
  if (riskNetAgg.size > 3000) {
    const ranked = [...riskNetAgg.entries()].sort((x, y) => {
      const last = (e) => Math.max(...[...e[1].ips.values()].map((v) => v.last), 0)
      return last(x) - last(y)
    })
    for (const [k] of ranked.slice(0, riskNetAgg.size - 2500)) riskNetAgg.delete(k)
  }
  return cidr
}

async function riskSubnetBansLoad(kv, now = Date.now()) {
  riskSubnetBanAt = now
  if (riskSubnetBanLoading) return riskSubnetBanLoading
  riskSubnetBanLoading = (async () => {
    try {
      const idx = await kvJson(kv, RISK_IP_BAN_INDEX_KEY)
      const items = Array.isArray(idx && idx.items) ? idx.items : []
      const next = new Map()
      for (const x of items) {
        if (!x || !x.ip || !RISK_NETBAN_SRCS.has(String(x.src))) continue
        const until = Number(x.until) || 0
        if (x.rev || (until > 0 && until <= now)) continue
        next.set(String(x.ip), x)
      }
      riskSubnetBanMap = next
    } catch {}
    riskSubnetBanLoading = null
  })()
  return riskSubnetBanLoading
}

function riskSubnetBanLookup(cidr, now = Date.now()) {
  if (!cidr) return null
  const rec = riskSubnetBanMap.get(cidr)
  if (!rec) return null
  const until = Number(rec.until) || 0
  return !rec.rev && (until === 0 || until > now) ? rec : null
}

function riskNetProtected(env, cfg, cidr) {
  const base = cidr.split('/')[0]
  if (riskInPrivateNet(base)) return true
  if (RISK_MGMT_IPS.some((ip) => riskIpInCidr(ip, cidr))) return true
  const allow = Array.isArray(cfg && cfg.allow) ? cfg.allow : []
  for (const item of allow) {
    if (!item) continue
    if (item.includes('/')) {
      if (riskIpInCidr(base, item) || riskIpInCidr(item.split('/')[0], cidr)) return true
    } else if (riskIpInCidr(item, cidr)) return true
  }
  return false
}

/** 网段连坐：窗口内 ≥N 个来源且（命中数达标或 ≥2 个高信誉来源）→ 封 CIDR。 */
async function riskNetEvaluate(kv, env, cfg, cidr, now = Date.now()) {
  if (!kv || !cidr || !cfg || !cfg.netOn) return null
  const a = riskNetAgg.get(cidr)
  if (!a) return null
  if (now - a.lastEval < 30000) return null
  a.lastEval = now
  const win = Math.max(60000, (Number(cfg.netWindowMin) || 10) * 60000)
  let distinct = 0
  for (const [, v] of a.ips) {
    if (now - v.last > win) continue
    distinct++
  }
  if (distinct < cfg.netMinIps) return null
  if (riskNetProtected(env, cfg, cidr)) return null
  const hash = await riskIpHash(cidr)
  let prev = null
  try { prev = await kvJson(kv, RISK_IP_BAN_PREFIX + hash) } catch {}
  if (prev && riskIpBanActive(prev, now) && String(prev.src) === RISK_NETBAN_SRC) return null
  const lv = prev && now - (Number(prev.at) || 0) < RISK_IP_BAN_RETAIN_MS ? Math.min(2, (Number(prev.lv) || 0) + 1) : 0
  const minutes = Math.min(1440, Math.round((Number(cfg.netBanMin) || 360) * Math.pow(2, lv)))
  const rec = await riskIpBanApply(kv, env, cidr, {
    reason: `preban-net:${distinct}IP`,
    score: 0,
    signals: ['preban_net', `net_ips_${Math.min(99, distinct)}`],
    src: RISK_NETBAN_SRC,
    by: 'preban-net',
    fixedMin: minutes,
    cfg,
  })
  if (rec && !rec.skipped) {
    riskSubnetBanMap.set(cidr, { ip: cidr, until: rec.until, reason: rec.reason, src: RISK_NETBAN_SRC, at: rec.at })
  }
  return rec
}

const RISK_HPFB_PREFIX = 'lic:risk:hpfb:'
const RISK_HPFB_META_KEY = 'lic:risk:hpfb:meta'
const RISK_HPFB_CHUNKS = 4
const RISK_HPFB_CHUNK_CAP = 200

async function riskHpfbMeta(kv) {
  let meta = null
  try { meta = await kvJson(kv, RISK_HPFB_META_KEY) } catch {}
  return {
    w: Number(meta && meta.w) || 0,
    total: Number(meta && meta.total) || 0,
    pending: Number(meta && meta.pending) || 0,
    merged: Number(meta && meta.merged) || 0,
    lastMergeAt: Number(meta && meta.lastMergeAt) || 0,
    lastResult: (meta && meta.lastResult) || null,
  }
}

async function riskHpfbChunks(kv) {
  return Promise.all(Array.from({ length: RISK_HPFB_CHUNKS }, (_, i) =>
    kvJson(kv, RISK_HPFB_PREFIX + i).then((c) => (Array.isArray(c && c.items) ? c.items : [])).catch(() => [])
  ))
}

/** 写入蜜罐样本；同 IP/方法/路径在专属通道内只保留一份。 */
async function riskHpfbAdd(kv, input) {
  if (!kv || !input) return null
  const ip = validIpText(input.ip)
  const tokens = riskFeedbackTokens(input.tokens)
  if (!ip || !tokens.length || riskInPrivateNet(ip)) return null
  const method = String(input.method || 'GET').toUpperCase().slice(0, 16)
  const path = String(input.path || '/').slice(0, 512)
  const id = riskFnv(`${ip}|${method}|${path}|1`)
  const meta = await riskHpfbMeta(kv)
  const chunks = await riskHpfbChunks(kv)
  for (const items of chunks) {
    const at = items.findIndex((x) => x && x.id === id)
    if (at >= 0) {
      items[at].ts = Date.now()
      return { duplicate: true, id }
    }
  }
  const sample = {
    id, ts: Date.now(), label: 1, p: null, ip, m: method, path,
    svc: String(input.service || input.svc || 'site').slice(0, 16),
    src: 'honeypot', t: tokens,
  }
  let idx = meta.w
  let items = chunks[idx] || []
  if (items.length >= RISK_HPFB_CHUNK_CAP) {
    idx = (idx + 1) % RISK_HPFB_CHUNKS
    items = []
  }
  items.push(sample)
  await kvSave(kv, RISK_HPFB_PREFIX + idx, { at: Date.now(), items })
  await kvSave(kv, RISK_HPFB_META_KEY, { ...meta, w: idx, total: meta.total + 1, pending: meta.pending + 1, at: Date.now() })
  return sample
}

async function riskHpfbMerge(kv, env, opts = {}) {
  if (!kv) return { ok: false, error: '状态存储不可用' }
  if (!riskEnvFlag(env, 'CSH_HP_LEARN', true)) return { ok: true, disabled: true }
  const force = opts.force === true
  const wantLearn = opts.learn !== false
  const min = riskEnvNum(env, 'CSH_HP_LEARN_MIN', 200, 20, 2000)
  const hours = riskEnvNum(env, 'CSH_HP_LEARN_HOURS', 24, 1, 168)
  const meta = await riskHpfbMeta(kv)
  const now = Date.now()
  if (!force && meta.pending < min) return { ok: true, skipped: 'below_min', pending: meta.pending, min }
  if (!force && meta.lastMergeAt && now - meta.lastMergeAt < hours * 3600000) {
    return { ok: true, skipped: 'throttled', pending: meta.pending, nextAt: meta.lastMergeAt + hours * 3600000 }
  }
  const chunks = await riskHpfbChunks(kv)
  let moved = 0
  let duplicate = 0
  let processed = 0
  for (const items of chunks) {
    for (const s of items) {
      if (!s || !s.id) continue
      processed++
      const r = await riskFeedbackAdd(kv, env, {
        ip: s.ip, label: 1, tokens: s.t, method: s.m, path: s.path,
        service: s.svc, src: 'honeypot', score: s.p,
      })
      if (r && r.duplicate) duplicate++
      else if (r) moved++
    }
  }
  for (let i = 0; i < RISK_HPFB_CHUNKS; i++) {
    try { await kvSave(kv, RISK_HPFB_PREFIX + i, { at: now, items: [] }) } catch {}
  }
  const learn = null
  const result = { at: now, processed, moved, duplicate, learn: learn && { ok: !!learn.ok, skipped: learn.skipped, error: learn.error } }
  await kvSave(kv, RISK_HPFB_META_KEY, {
    ...meta, w: 0, pending: 0, merged: meta.merged + processed, lastMergeAt: now, lastResult: result, at: now,
  })
  return { ok: true, ...result, pending: 0, min }
}

async function handleAdminHoneypotFeedback(request, env) {
  if (!admServiceOk(request, env)) {
    const sess = await admSession(request, env)
    if (!sess) return admJson({ error: '未登录' }, 401)
  }
  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)
  if (request.method === 'GET') {
    const meta = await riskHpfbMeta(kv)
    const chunks = await riskHpfbChunks(kv)
    const recent = chunks.flat().filter(Boolean).sort((a, b) => (b.ts || 0) - (a.ts || 0)).slice(0, 20)
      .map((s) => ({ ts: s.ts, ip: s.ip, m: s.m, path: String(s.path || '').slice(0, 120), svc: s.svc, tokens: (s.t || []).length }))
    return admJson({ ok: true, ...meta, recent })
  }
  if (!riskEnvFlag(env, 'CSH_HP_LEARN', true)) return admJson({ ok: true, disabled: true })
  let body
  try { body = await request.json() } catch { return admJson({ error: '请求格式错误' }, 400) }
  const list = Array.isArray(body && body.samples) ? body.samples.slice(0, 50) : []
  if (!list.length) return admJson({ error: '缺少 samples' }, 400)
  let added = 0
  let duplicate = 0
  let skipped = 0
  for (const raw of list) {
    const ip = validIpText(raw && raw.ip)
    if (!ip || riskInPrivateNet(ip)) { skipped++; continue }
    const method = String((raw && raw.method) || 'GET').toUpperCase()
    const path = String((raw && raw.path) || '/').slice(0, 512)
    const ua = String((raw && raw.ua) || '').slice(0, 300)
    const tokens = riskMlTokens({ method, path, headers: { 'user-agent': ua } })
    const r = await riskHpfbAdd(kv, { ip, method, path, tokens, service: raw && raw.service })
    if (!r) skipped++
    else if (r.duplicate) duplicate++
    else added++
  }
  const meta = await riskHpfbMeta(kv)
  return admJson({ ok: true, added, duplicate, skipped, pending: meta.pending })
}

async function handleAdminHoneypotMerge(request, env) {
  if (!admServiceOk(request, env)) {
    const sess = await admSession(request, env)
    if (!sess) return admJson({ error: '未登录' }, 401)
  }
  let body = {}
  try { body = await request.json() } catch {}
  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)
  return admJson(await riskHpfbMerge(kv, env, { force: !!(body && body.force), learn: !(body && body.learn === false) }))
}

async function handleAdminReputation(request, env) {
  if (!admServiceOk(request, env)) {
    const sess = await admSession(request, env)
    if (!sess) return admJson({ error: '未登录' }, 401)
  }
  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)
  const url = new URL(request.url)
  const limit = Math.max(1, Math.min(200, Number(url.searchParams.get('limit')) || 50))
  const now = Date.now()
  const idx = await kvJson(kv, RISK_REP_INDEX_KEY)
  const items = Array.isArray(idx && idx.items) ? idx.items : []
  const bans = await kvJson(kv, RISK_IP_BAN_INDEX_KEY)
  const banMap = new Map((Array.isArray(bans && bans.items) ? bans.items : []).map((x) => [String(x && x.ip), x]))
  const rows = items
    .filter((x) => x && x.ip && (Number(x.at) || 0) > now - RISK_REP_KEEP_MS)
    .map((x) => {
      const s = Math.round(riskRepDecay(x.s, now - (Number(x.at) || now)) * 10) / 10
      const ban = banMap.get(String(x.ip))
      const until = Number(ban && ban.until) || 0
      return {
        ip: String(x.ip),
        score: s,
        level: riskRepLevel(s),
        at: Number(x.at) || 0,
        n: Number(x.n) || 0,
        kinds: x.k && typeof x.k === 'object' ? x.k : {},
        subnet: riskSubnetOf(x.ip),
        banned: !!ban && !ban.rev && (until === 0 || until > now),
        banUntil: until,
        banSrc: String((ban && ban.src) || ''),
      }
    })
    .sort((a, b) => b.score - a.score)
    .slice(0, limit)
  return admJson({ ok: true, total: items.length, rows, levels: { watch: 30, high: 60, critical: 80 } })
}

async function handleAdminSubnets(request, env) {
  if (!admServiceOk(request, env)) {
    const sess = await admSession(request, env)
    if (!sess) return admJson({ error: '未登录' }, 401)
  }
  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)
  const now = Date.now()
  const idx = await kvJson(kv, RISK_IP_BAN_INDEX_KEY)
  const items = Array.isArray(idx && idx.items) ? idx.items : []
  const rows = items
    .filter((x) => x && x.ip && String(x.src) === RISK_NETBAN_SRC)
    .map((x) => {
      const until = Number(x.until) || 0
      return {
        cidr: String(x.ip), at: Number(x.at) || 0, until,
        active: !x.rev && (until === 0 || until > now),
        reason: String(x.reason || ''), score: Number(x.s) || 0, lv: Number(x.lv) || 0,
      }
    })
    .sort((a, b) => (b.active - a.active) || b.at - a.at)
    .slice(0, 200)
  const S = await settingsOf(env)
  const cfg = riskAutoBanCfg(env, S)
  return admJson({
    ok: true,
    total: rows.length,
    active: rows.filter((x) => x.active).length,
    cfg: { netOn: cfg.netOn, minIps: cfg.netMinIps, minHits: cfg.netMinHits, windowMin: cfg.netWindowMin, banMin: cfg.netBanMin },
    rows,
  })
}

//   1) 同 IP+端口+协议+路径+用户名 10 分钟内只算一次；
//   4) 只有带 payload（诱饵、凭据、敏感路径）且模型尚未高置信覆盖的样本才进专属学习通道。
const HP_INTAKE_DEDUP_MS = 10 * 60000
const HP_INTAKE_RATE_WINDOW_MS = 60000
const HP_INTAKE_RATE_MAX = 20
const HP_BRUTE_PORTS = new Set(['21', '22', '23', '1080', '2323', '3389', '1433', '3306', '5432', '5554', '5555', '6379', '9200', '11211', '27017'])
const HP_LEARN_PATH = /(\.env|wp-config|wp-login|\.git|\.ssh|id_rsa|kubeconfig|actuator|config\.(?:json|php|inc)|\.sql|dump|backup|\.zip|credential|\.npmrc|htpasswd|\.htaccess|database\.yml|docker-compose|terraform|phpmyadmin|manager\/html|graphql|xmlrpc)/i

const hpIntakeDedup = new Map()
const hpIntakeRate = new Map()

function hpIntakePrune(now) {
  for (const [k, t] of hpIntakeDedup) if (now - t > HP_INTAKE_DEDUP_MS) hpIntakeDedup.delete(k)
  for (const [k, r] of hpIntakeRate) if (now > r.resetAt + HP_INTAKE_RATE_WINDOW_MS) hpIntakeRate.delete(k)
}

function hpIntakeCount(ip, now) {
  let r = hpIntakeRate.get(ip)
  if (!r || now > r.resetAt) { r = { n: 0, resetAt: now + HP_INTAKE_RATE_WINDOW_MS }; hpIntakeRate.set(ip, r) }
  r.n++
  return r.n
}

/** 返回 {counts, bans}；会写入预黑、WAF 封禁、专属学习队列与信誉分。 */
async function riskHpIntake(kv, env, list) {
  const out = { accepted: 0, dedup: 0, rateLimited: 0, wafBan: 0, queuedLearn: 0, covered: 0, preban: 0, skipped: 0, netBans: [] }
  if (!kv || !Array.isArray(list) || !list.length) return out
  const now = Date.now()
  hpIntakePrune(now)
  const cfg = riskAutoBanCfg(env, await settingsOf(env))
  let model = null
  try { model = await riskMlModel() } catch {}
  const prebanHits = new Map()
  for (const raw of list.slice(0, 1000)) {
    const ip = String((raw && raw.ip) || '').trim().replace(/^::ffff:/, '').slice(0, 64)
    if (!validIpText(ip) || riskInPrivateNet(ip)) { out.skipped++; continue }
    const port = String((raw && raw.port) || '').slice(0, 6)
    const proto = String((raw && raw.proto) || '').slice(0, 16)
    const path = String((raw && raw.path) || '').slice(0, 512)
    const method = String((raw && raw.method) || 'GET').toUpperCase().slice(0, 16)
    const user = String((raw && raw.user) || '').slice(0, 96)
    const ua = String((raw && raw.ua) || '').slice(0, 300)
    const decoy = String((raw && raw.decoy) || '').slice(0, 40)
    const reuse = String((raw && raw.reuse) || '').slice(0, 40)
    const dkey = `${ip}|${port}|${proto}|${path}|${user}`
    const seen = hpIntakeDedup.get(dkey)
    if (seen && now - seen < HP_INTAKE_DEDUP_MS) { out.dedup++; continue }
    hpIntakeDedup.set(dkey, now)
    out.accepted++
    const count = hpIntakeCount(ip, now)
    const isDomain = proto.endsWith('-domain')
    const isBrute = !isDomain && HP_BRUTE_PORTS.has(port) && !decoy && (user || !path)
    if (isBrute) {
      prebanHits.set(ip, (prebanHits.get(ip) || 0) + 1)
      await riskRepAdd(kv, ip, RISK_REP_WEIGHTS.hp, 'hp').catch(() => {})
      continue
    }
    prebanHits.set(ip, (prebanHits.get(ip) || 0) + 1)
    const overRate = count > HP_INTAKE_RATE_MAX
    if (overRate) {
      out.rateLimited++
      await riskRepAdd(kv, ip, RISK_REP_WEIGHTS.hp, 'hp').catch(() => {})
      continue
    }
    const hasCred = method === 'POST' && !!(user || raw && raw.pass)
    const payload = !!(decoy || reuse || hasCred || HP_LEARN_PATH.test(path) || (raw && raw.cmd))
    const tokens = riskMlTokens({ method, path, headers: { 'user-agent': ua } })
    let learned = false
    if (payload && tokens.length) {
      let covered = false
      if (model && !decoy && !reuse) {
        try {
          const a = await riskMlAssess(model, { method, path, headers: { 'user-agent': ua } })
          covered = Number(a && a.p) >= Math.max(0.95, Number(model.high) || 0)
        } catch {}
      }
      if (covered) {
        out.covered++
      } else {
        const r = await riskHpfbAdd(kv, { ip, method, path, tokens, service: 'site' }).catch(() => null)
        if (r && !r.duplicate) out.queuedLearn++
        learned = true
      }
    }
    const w = decoy ? RISK_REP_WEIGHTS.decoy : reuse ? RISK_REP_WEIGHTS.reuse : hasCred ? RISK_REP_WEIGHTS.cred : RISK_REP_WEIGHTS.report
    await riskRepAdd(kv, ip, w, learned ? 'hp-learn' : 'hp').catch(() => {})
  }
  // 预黑（3 天滑动）：批量按 IP 合并写入，避免逐事件写放大。
  for (const [ip, hits] of prebanHits) {
    const rec = await riskHpHit(kv, ip, { hits, at: now }).catch(() => null)
    if (rec) out.preban++
  }
  return out
}

async function handleAdminHoneypotIntake(request, env) {
  if (!admServiceOk(request, env)) return admJson({ error: '未授权' }, 401)
  let body
  try { body = await request.json() } catch { return admJson({ error: '请求格式错误' }, 400) }
  const list = Array.isArray(body && body.events) ? body.events : []
  if (!list.length) return admJson({ error: '缺少 events' }, 400)
  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)
  const r = await riskHpIntake(kv, env, list)
  return admJson({ ok: true, ...r })
}

async function riskIpGuard(request, env, info, signals, url, cfg) {
  const ip = reqIp(request)
  if (!ip || ip === 'unknown' || riskIpAllowlisted(env, ip, cfg && cfg.allow)) return null
  const hash = await riskIpHash(ip)
  if (!hash) return null
  const now = Date.now()
  const cidr = riskSubnetOf(ip)
  if (cidr) {
    let srec = riskSubnetBanLookup(cidr, now)
    if (!srec && now - riskSubnetBanAt > 60000) {
      const kv0 = await gateKv()
      if (kv0) {
        await riskSubnetBansLoad(kv0, now)
        srec = riskSubnetBanLookup(cidr, now)
      }
    }
    if (srec) {
      if (info) info.ip_banned = `subnet:${Number(srec.until) || 0}`
      return riskIpBanResponse(srec, request, env)
    }
  }
  let hit = riskIpBanCached(hash, now)
  if (!hit) {
    const hot = !!signals && Object.keys(signals).length > 0
    const device = deviceIdOf(request)
    const surface = riskSurfaceOf(url.pathname)
    const sensitive = !!device || RISK_DEVICE_REQUIRED.has(url.pathname) ||
      surface === 'download' || surface === 'oss' || surface === 'mirror'
    // 干净的普通请求不额外读存储；带设备码/敏感面/可疑特征的请求才查一次封禁表。
    if (!hot && !sensitive) return null
    const kv = await gateKv()
    if (!kv) return null
    let rec = null
    try { rec = await kvJson(kv, RISK_IP_BAN_PREFIX + hash) } catch {}
    hit = { rec, at: now }
    riskIpBanCache.set(hash, hit)
    if (riskIpBanCache.size > 4000) {
      for (const [k, v] of riskIpBanCache) {
        if (now - v.at <= RISK_IP_BAN_CACHE_MS) continue
        riskIpBanCache.delete(k)
        if (riskIpBanCache.size <= 3000) break
      }
    }
  }
  const rec = hit && hit.rec
  if (!riskIpBanActive(rec, now)) return null
  if (info) info.ip_banned = `${rec.reason || rec.src}:${Number(rec.until) || 0}`
  return riskIpBanResponse(rec, request, env)
}

function riskIpBanResponse(rec, request, env) {
  if (admServiceOk(request, env)) return null
  const until = Number(rec && rec.until) || 0
  const when = until > 0 ? new Date(until).toLocaleString('zh-CN') : ''
  const resp = json(
    {
      error: until > 0 ? `该来源已被临时限制，请 ${when} 后再试。` : '该来源已被限制访问。',
      code: 'csh_ip_restricted',
      until,
      reason: String((rec && rec.reason) || '').slice(0, 80),
    },
    429,
    request,
    env
  )
  if (until > 0) resp.headers.set('Retry-After', String(Math.max(1, Math.ceil((until - Date.now()) / 1000))))
  return resp
}

/** 模型高置信 + 规则佐证（或短时多路径重复）才触发自动封禁，避免仅凭模型误伤。 */
function riskLiveVerdict(env, request, url, model, p, signals, repeat, cfg) {
  cfg = cfg || riskAutoBanCfg(env)
  if (!cfg.on || !model) return null
  const ip = reqIp(request)
  if (!ip || ip === 'unknown' || riskIpAllowlisted(env, ip, cfg.allow)) return null
  if (!(p >= Number(model.high))) return null
  const strong = RISK_AUTOBAN_STRONG.filter((k) => signals && signals[k])
  const actP = Math.max(Number(model.high) || 0.85, cfg.mlAct)
  const minStrong = Math.max(1, (Number(cfg.minEvidence) || 2) - 1)
  if (p >= actP && strong.length >= minStrong) {
    return {
      ip,
      reason: `ml+${strong.slice(0, 3).join('+')}`,
      score: Math.round(p * 100),
      signals: strong.concat(['ml_high']),
    }
  }
  // 模型高置信重复也必须有一类真正的规则证据；否则 CLI 正常遍历多个接口
  const minHits = Math.max(1, Number(cfg.minHits) || 3)
  const minPaths = Math.max(2, Number(cfg.minPaths) || 2)
  if (strong.length >= 1 && repeat && repeat.n >= minHits && repeat.paths >= minPaths) {
    return {
      ip,
      reason: `ml_repeat ${repeat.n}/${repeat.paths}`,
      score: Math.round(p * 100),
      signals: ['ml_high', 'ml_repeat'],
    }
  }
  return null
}

async function deviceGuard(request, env, info) {
  const url = new URL(request.url)
  if (!url.pathname.startsWith('/api/') || url.pathname.startsWith('/api/admin/')) return null
  const device = deviceIdOf(request)
  if (!device) return null

  const kv = await gateKv()
  if (!kv) return null

  const ban = await licBanInfo(kv, device)
  if (ban) {
    await repLogEvent(kv, device, { kind: 'banned', path: url.pathname })
    if (info) info.banned_hit = 1
    return json(
      { error: licBanMessage(ban), code: 'csh_device_banned', until: Number(ban.until) || 0 },
      429,
      request,
      env
    )
  }

  if (!repTierBase(url.pathname)) return null
  const tier = repTierOf(url.pathname, await settingsOf(env))
  if (!tier) return null

  const r = await repCheck(kv, device, tier, url.pathname)
  if (r.ok) {
    if (r.burst && info) info.burst = `${url.pathname}:${r.used}/${r.limit}`
    return null
  }

  await repLogEvent(kv, device, {
    kind: 'rate_limited',
    path: url.pathname,
    scope: r.scope,
    used: r.used,
    limit: r.limit,
  })
  if (info) info.rate_limited = `${url.pathname}:${r.scope}:${r.used}/${r.limit}`
  return json(
    {
      error:
        r.scope === 'minute'
          ? `请求过于频繁（每分钟最多 ${r.limit} 次），请稍后再试。`
          : `今天的请求次数已达上限（${r.limit} 次），请明天再试。`,
      code: 'csh_device_rate_limited',
      scope: r.scope,
      limit: r.limit,
      used: r.used,
    },
    429,
    request,
    env
  )
}

function licEnforce(env, S) {
  if (S && typeof S.licEnforce === 'boolean') {
    if (S.licEnforce) return true
    const at = Date.parse(String(S.licEnforceAt || ''))
    return Number.isFinite(at) && Date.now() >= at
  }
  if (String((env && env.CSH_LIC_ENFORCE) ?? '').toLowerCase() === 'true') return true
  // 定时开闸：到点自动生效，避免「到日子还得有人记得去控制台改一下再重新部署」。
  const at = Date.parse(String((env && env.CSH_LIC_ENFORCE_AT) || ''))
  return Number.isFinite(at) && Date.now() >= at
}

function licBytesFromHex(hex) {
  const text = String(hex || '').trim().toLowerCase()
  if (text.length === 0 || text.length % 2 !== 0 || !/^[0-9a-f]+$/.test(text)) return null
  const out = new Uint8Array(text.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(text.slice(i * 2, i * 2 + 2), 16)
  return out
}

function licHex(bytes) {
  let out = ''
  for (const b of bytes) out += b.toString(16).padStart(2, '0')
  return out
}

function licSameBytes(a, b) {
  if (!a || !b || a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i]
  return diff === 0
}

function licBase32Encode(bytes) {
  let bits = 0
  let value = 0
  let out = ''
  for (const byte of bytes) {
    value = (value << 8) | byte
    bits += 8
    while (bits >= 5) {
      out += LIC_CODE_ALPHABET[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
  }
  if (bits > 0) out += LIC_CODE_ALPHABET[(value << (5 - bits)) & 31]
  return out
}

function licBase32Decode(text) {
  const out = []
  let bits = 0
  let value = 0
  for (const ch of String(text || '').toUpperCase()) {
    const index = LIC_CODE_ALPHABET.indexOf(ch)
    if (index < 0) continue
    value = (value << 5) | index
    bits += 5
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255)
      bits -= 8
    }
  }
  return Uint8Array.from(out)
}

function licB64Url(bytes) {
  let binary = ''
  for (const b of bytes) binary += String.fromCharCode(b)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function licB64UrlDecode(text) {
  const padded = String(text || '').replace(/-/g, '+').replace(/_/g, '/')
  const binary = atob(padded + '='.repeat((4 - (padded.length % 4)) % 4))
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i)
  return out
}

/** 构建签名 = HMAC-SHA256(CSH_BUILD_SECRET, "v1|<buildId>")，与打包脚本同一算法。 */
async function licVerifyBuild(buildId, signature, env) {
  if (!buildId || !signature) return false
  if (buildId.length > 96 || buildId.indexOf('|') >= 0) return false

  const provided = licBytesFromHex(signature)
  if (!provided || provided.length !== 32) return false

  const payload = `v1|${buildId}`
  const secrets = [env.CSH_BUILD_SECRET, env.CSH_BUILD_SECRET_OLD]
  for (const secret of secrets) {
    if (!secret) continue
    const mac = new Uint8Array(await hmacSha256(textEncoder.encode(String(secret)), payload))
    if (licSameBytes(mac, provided)) return true
  }
  return false
}

function licNormalizeCode(input) {
  const text = String(input || '').replace(/[^0-9A-Za-z]/g, '').toUpperCase()
  return text.length === LIC_CODE_LEN + 3 && text.startsWith('CSH') ? text.slice(3) : text
}

/**
 * 纯离线校验，不建表；作废靠换密钥或维护黑名单。
 */
async function licVerifyCode(code, env) {
  const raw = licBase32Decode(code)
  if (raw.length !== 10) return { ok: false, reason: 'format' }

  const payload = raw.slice(0, 5)
  const mac = raw.slice(5)
  const expected = new Uint8Array(
    await hmacSha256(textEncoder.encode(String(env.CSH_LICENSE_SECRET)), `code|${licHex(payload)}`)
  )
  if (!licSameBytes(expected.slice(0, 5), mac)) return { ok: false, reason: 'signature' }

  const days = (payload[0] << 8) | payload[1]
  const serial = (payload[2] << 16) | (payload[3] << 8) | payload[4]
  return { ok: true, issuedAt: LIC_CODE_EPOCH_MS + days * 86400000, serial }
}

/** 令牌 = base64url(payloadJSON) + "." + base64url(HMAC-SHA256(secret, payloadJSON)[0..16]) */
async function licIssueToken(device, hint, days, env) {
  const lifespan = Number(days > 0 ? days : (env.CSH_LICENSE_DAYS || 365))
  const payload = {
    v: 1,
    d: String(device || '').slice(0, 64),
    e: lifespan > 0 ? Math.floor(Date.now() / 1000) + lifespan * 86400 : 0,
    n: String(hint || '').slice(0, 16),
  }
  const body = textEncoder.encode(JSON.stringify(payload))
  const mac = new Uint8Array(await hmacSha256(textEncoder.encode(String(env.CSH_LICENSE_SECRET)), body))
  return { token: `${licB64Url(body)}.${licB64Url(mac.slice(0, 16))}`, payload }
}

async function licVerifyToken(token, device, env) {
  if (!token || token.indexOf('.') < 0) return null

  const parts = String(token).split('.')
  if (parts.length !== 2) return null

  let body
  let mac
  try {
    body = licB64UrlDecode(parts[0])
    mac = licB64UrlDecode(parts[1])
  } catch {
    return null
  }
  if (body.length === 0 || mac.length !== 16) return null

  const expected = new Uint8Array(await hmacSha256(textEncoder.encode(String(env.CSH_LICENSE_SECRET)), body))
  if (!licSameBytes(expected.slice(0, 16), mac)) return null

  let payload
  try {
    payload = JSON.parse(new TextDecoder().decode(body))
  } catch {
    return null
  }
  if (!payload || payload.v !== 1) return null
  // 令牌必须绑定设备：早期实现允许 d 为空，那种令牌对所有设备通用，
  if (!payload.d) return null
  if (payload.d !== device) return null
  if (payload.e && payload.e * 1000 <= Date.now()) return null
  return payload
}

/**
 *
 * <p>这三个头浏览器都禁止页面脚本修改，普通 HTTP 客户端默认一个都不带 —— 提高伪造门槛，
 * 不是安全边界。判定失守的后果是「闸门对网页开放」，所以另外用来源白名单与脚本 UA 兜底：
 *
 */
const SCRIPT_UA_RE =
  /(?:curl|wget|python|httpx|httpie|aiohttp|okhttp|go-http-client|java\/|libwww|node-fetch|undici|axios|powershell|postmanruntime|insomnia|scrapy|guzzle|restsharp)/i

function licBrowserAllowed(request, env, settings) {
  const h = request.headers

  const mode = String(h.get('sec-fetch-mode') || '').trim().toLowerCase()
  if (!mode) return false

  const strict = !settings || settings.licBrowserStrict !== false
  if (strict) {
    const site = String(h.get('sec-fetch-site') || '').trim().toLowerCase()
    if (site !== 'same-origin' && site !== 'same-site' && site !== 'cross-site') return false
    const dest = String(h.get('sec-fetch-dest') || '').trim().toLowerCase()
    if (dest && dest !== 'empty') return false
    const ua = String(h.get('user-agent') || '')
    if (ua.length < 12 || SCRIPT_UA_RE.test(ua)) return false
  }

  const raw = h.get('origin') || h.get('referer') || ''
  let host
  try {
    host = new URL(raw).hostname.toLowerCase()
  } catch {
    return false
  }

  const list = String(env.CSH_LIC_BROWSER_ORIGINS || '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)
  return list.some((allowed) => host === allowed || host.endsWith('.' + allowed))
}

/** 旧客户端豁免窗口：完全不带构建标识的版本在截止日前照常放行。 */
function licLegacyOpen(env, S) {
  const until = String((S && S.licLegacyUntil) || env.CSH_LIC_LEGACY_UNTIL || '').trim()
  if (!until) return false
  const at = Date.parse(until)
  return Number.isFinite(at) && Date.now() < at
}

async function licenseGuard(request, env) {
  const url = new URL(request.url)
  if (!LIC_GATED_PREFIXES.some((prefix) => url.pathname === prefix || url.pathname.startsWith(prefix))) {
    return null
  }

  if (admServiceOk(request, env)) return null

  {
    const uaB = String(request.headers.get('user-agent') || '')
    const rawB = request.headers.get('origin') || request.headers.get('referer') || ''
    let hostB = ''
    if (rawB && rawB !== 'null') { try { hostB = new URL(rawB).hostname.toLowerCase() } catch {} }
    const allowB = String(env.CSH_LIC_BROWSER_ORIGINS || '').split(',').map((x) => x.trim().toLowerCase()).filter(Boolean)
    const originOkB = !!hostB && allowB.some((a) => hostB === a || hostB.endsWith('.' + a))
    const browserB = uaB.length >= 12 && !SCRIPT_UA_RE.test(uaB)
    if (browserB && (originOkB || rawB === '' || rawB === 'null')) return null
  }

  const device = String(
    request.headers.get('x-csh-device') || request.headers.get('x-csh-did') || ''
  ).slice(0, 64)
  const build = String(request.headers.get('x-csh-build') || '').trim()
  const signature = String(request.headers.get('x-csh-sig') || '').trim()

  if (device) {
    const kv = await gateKv()
    const ban = await licBanInfo(kv, device)
    if (ban) {
      return {
        deny: json(
          { error: licBanMessage(ban), code: 'csh_device_banned', until: Number(ban.until) || 0 },
          403,
          request,
          env
        ),
      }
    }
  }

  if (env.CSH_LICENSE_SECRET) {
    const payload = await licVerifyToken(request.headers.get('x-csh-lic'), device, env)
    if (payload) return null
  }

  let headers = null
  if (build && await licVerifyBuild(build, signature, env)) {
    if (env.CSH_LICENSE_SECRET && device) {
      // 官方构建只发短期令牌：密钥轮换或构建号作废后，最多一个周期自然失效。
      const S = await settingsOf(env)
      const officialDays = Math.max(1, Number(S.licOfficialDays) || 30)
      const issued = await licIssueToken(device, 'official', officialDays, env)
      headers = { 'X-CSH-Lic': issued.token, 'X-CSH-Lic-Exp': String(issued.payload.e) }
    } else {
      headers = null
    }
    return headers ? { headers } : null
  }

  const settings = await settingsOf(env)
  const exempt = (!build && licLegacyOpen(env, settings)) || licBrowserAllowed(request, env, settings)
  if (exempt) return null

  if (!licEnforce(env, settings)) {
    console.warn(`license: would deny ${url.pathname} build=${build || '(none)'}`)
    return null
  }

  return { deny: json(LIC_DENY_BODY, 403, request, env) }
}

/** POST /api/license/activate —— 激活码换令牌。兑换本身不能要求授权，否则死循环。 */
async function handleLicenseActivate(request, env) {
  if (request.method !== 'POST') return json({ error: '只接受 POST' }, 405, request, env)
  if (!env.CSH_LICENSE_SECRET) return json({ error: '激活服务未配置' }, 503, request, env)

  let body
  try {
    body = await request.json()
  } catch {
    return json({ error: '请求格式错误' }, 400, request, env)
  }

  const code = licNormalizeCode(body?.code)
  const device = String(body?.device || '').slice(0, 64)
  if (code.length !== LIC_CODE_LEN) {
    return json({ error: `激活码长度不对（应为 ${LIC_CODE_LEN} 个字符）。` }, 400, request, env)
  }
  if (!device) return json({ error: '缺少设备码。' }, 400, request, env)
  if (!deviceIdOk(device)) return json({ error: '设备码格式不对。' }, 400, request, env)

  const kv = await gateKv()

  // 被封禁的设备连换码的机会都没有，避免「换个码继续用」
  if (kv) {
    const ban = await licBanInfo(kv, device)
    if (ban) {
      return json({ error: licBanMessage(ban), code: 'csh_device_banned', until: Number(ban.until) || 0 }, 429, request, env)
    }
    const rep = await repCheck(kv, device, { perMin: 10, perDay: 60 }, LIC_ACTIVATE_PATH)
    if (!rep.ok) {
      await repLogEvent(kv, device, { kind: 'rate_limited', path: LIC_ACTIVATE_PATH, scope: rep.scope })
      return json(
        {
          error: rep.scope === 'minute' ? '激活尝试过于频繁，请稍后再试。' : '今日激活尝试次数过多，请明天再试。',
          code: 'csh_device_rate_limited',
          scope: rep.scope,
          limit: rep.limit,
          used: rep.used,
        },
        429,
        request,
        env
      )
    }
  }

  const src = (await sha256Hex(reqIp(request))).slice(0, 24)
  const tryLimit = Math.max(1, Number((await settingsOf(env)).licTryPerDay) || 30)
  const day = gateDay()
  const tryKey = LIC_TRY_KEY + day + ':' + src
  if (kv) {
    let rec = (await kvJson(kv, tryKey)) || null
    if (!alive(rec) || rec.day !== day) rec = { day, n: 0, _exp: Date.now() + 36 * 3600 * 1000 }
    const limit = tryLimit
    if (rec.n >= limit) {
      return json({ error: '今日激活尝试次数过多，请明天再试或把设备码发给开发者。' }, 429, request, env)
    }
    rec.n = Number(rec.n) + 1
    try { await kvSave(kv, tryKey, rec) } catch {}
  }

  const check = await licVerifyCode(code, env)
  if (!check.ok) {
    return json({ error: check.reason === 'signature' ? '激活码无效。' : '激活码格式不对。' }, 400, request, env)
  }

  // 吊销只对「尚未激活」的码有效：已发出去的令牌是离线凭证，收不回来，
  if (kv) {
    try {
      const codes = await admIndex(kv, ADM_CODE_INDEX_KEY)
      const hit = codes.find((c) => c && Number(c.s) === Number(check.serial))
      if (hit && hit.r) return json({ error: '激活码已被吊销，请联系开发者重新获取。' }, 403, request, env)
    } catch {}
  }

  const S2 = await settingsOf(env)
  const maxDevices = Math.max(0, Number(S2.licCodeMaxDevices) || 0)
  if (kv && maxDevices > 0) {
    try {
      const codeKey = LIC_CODE_USE_KEY + (await sha256Hex(code)).slice(0, 16)
      const rec = (await kvJson(kv, codeKey)) || null
      const bound = rec && Array.isArray(rec.d) ? rec.d.filter((x) => typeof x === 'string') : []
      const self = (await sha256Hex(device)).slice(0, 16)
      if (!bound.includes(self)) {
        if (bound.length >= maxDevices) {
          return json(
            {
              error: `这个激活码已绑定 ${bound.length} 台设备（上限 ${maxDevices} 台）。换机请把设备码 ${device} 发给开发者申请解绑。`,
              code: 'csh_code_exhausted',
              bound: bound.length,
              limit: maxDevices,
            },
            409,
            request,
            env
          )
        }
        bound.push(self)
        await kvSave(kv, codeKey, { d: bound, at: Date.now(), _exp: Date.now() + LIC_CODE_USE_TTL_MS })
      }
    } catch (err) {
      console.error('code use check error:', err && err.message)
    }
  }

  const licDays = Math.max(1, Number(S2.licDays) || 365)
  const issued = await licIssueToken(device, code.slice(-4), licDays, env)

  const deviceRec = {
    at: Date.now(),
    tail: code.slice(-4),
    serial: check.serial,
    build: String(body?.build || '').slice(0, 96),
    ver: String(body?.version || '').slice(0, 32),
    _exp: Date.now() + 400 * 24 * 3600 * 1000,
  }
  if (kv) {
    try { await kvSave(kv, LIC_DEVICE_KEY + device, deviceRec) } catch {}
    try { await repLogEvent(kv, device, { kind: 'activate', serial: check.serial }) } catch {}
    try {
      await licRecordActivation(kv, {
        device,
        serial: check.serial,
        tail: code.slice(-4),
        build: deviceRec.build,
        version: deviceRec.ver,
      })
    } catch {}
  }

  return json({
    success: true,
    message: '激活成功。',
    token: issued.token,
    expiresAt: issued.payload.e,
  }, 200, request, env)
}


function admLicenseSnapshot(env, S) {
  const s = S || {}
  return {
    enforce: licEnforce(env, S),
    enforceAt: String(s.licEnforceAt || '') || null,
    legacyUntil: String(s.licLegacyUntil || '') || null,
    days: Number(s.licDays) || 365,
    officialDays: Number(s.licOfficialDays) || 30,
    buildSecret: !!env.CSH_BUILD_SECRET,
    licenseSecret: !!env.CSH_LICENSE_SECRET,
  }
}

/** POST /api/admin/login */
async function handleAdminLogin(request, env) {
  if (!admSameOrigin(request)) return admJson({ error: '来源校验失败，请直接打开后台页面登录。' }, 403)
  if (!admReady(env)) {
    return admJson(
      {
        error: '后台未配置',
        detail: '需在环境变量里设置 CSH_ADMIN_PASS（或 CSH_ADMIN_PASS_SHA256）与 CSH_LICENSE_SECRET。',
      },
      503
    )
  }

  let body
  try {
    body = await request.json()
  } catch {
    return admJson({ error: '请求格式错误' }, 400)
  }

  const user = String(body?.user || '').trim().slice(0, 64)
  const pass = String(body?.pass || '')
  const kv = await gateKv()
  const failKey = ADM_FAIL_KEY + (await sha256Hex(reqIp(request))).slice(0, 24)
  const S = await settingsOf(env)
  const failLimit = Math.max(1, Number(S.admLoginFailLimit) || ADM_LOGIN_FAIL_LIMIT)
  const failWindowMs = Math.max(60000, (Number(S.admLoginFailWindowMin) || 30) * 60000)

  if (kv) {
    const rec = await kvJson(kv, failKey)
    if (rec && Number(rec.n) >= failLimit && Number(rec._exp) > Date.now()) {
      const mins = Math.max(1, Math.ceil((Number(rec._exp) - Date.now()) / 60000))
      return admJson({ error: `密码错误次数过多，请 ${mins} 分钟后再试。` }, 429)
    }
  }

  const okUser = ctEqual(user, admUser(env))
  const okPass = await admPasswordOk(env, pass)
  if (!okUser || !okPass) {
    if (kv) {
      const rec = (await kvJson(kv, failKey)) || { n: 0 }
      const n = (Number(rec.n) || 0) + 1
      try {
        await kvSave(kv, failKey, { n, _exp: Date.now() + failWindowMs })
      } catch {}
      if (n >= 3) await riskObserve(request, env, {}, { auth_brute: '/api/admin/login' }, true)
    }
    console.warn(`admin: login failed from ${reqIp(request)}`)
    return admJson({ error: '账号或密码不正确。' }, 401)
  }

  if (kv) {
    try {
      await kv.delete(failKey)
    } catch {}
  }

  const sessionHours = Math.max(1, Number(S.admSessionHours) || ADM_SESSION_TTL_HOURS)
  const issued = await admIssueSession(env, sessionHours)
  console.log(`admin: ${admUser(env)} logged in`)
  return admJson({ ok: true, user: admUser(env), exp: issued.exp }, 200, {
    'Set-Cookie': admCookieSet(issued.token, Math.round(sessionHours * 3600)),
  })
}

/** POST /api/admin/logout */
async function handleAdminLogout(request, env) {
  return admJson({ ok: true }, 200, { 'Set-Cookie': admCookieSet('', 0) })
}

/** GET /api/admin/session —— 页面加载时用它决定显示登录框还是控制台。 */
async function handleAdminSession(request, env) {
  const sess = await admSession(request, env)
  if (!sess) return admJson({ ok: false, ready: admReady(env) }, 401)
  const S = await settingsOf(env)
  return admJson({
    ok: true,
    user: sess.user,
    exp: sess.exp,
    license: admLicenseSnapshot(env, S),
    settingsOverrides: Object.keys((await settingsBundle(env)).overrides || {}).length,
  })
}

/** GET /api/admin/codes 列表；POST /api/admin/codes 批量签发。 */
async function handleAdminCodes(request, env) {
  const sess = await admSession(request, env)
  if (!sess && !admServiceOk(request, env)) return admJson({ error: '未登录' }, 401)

  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)

  if (request.method === 'GET') {
    const codes = await admIndex(kv, ADM_CODE_INDEX_KEY)
    return admJson({ ok: true, codes })
  }

  if (!admServiceOk(request, env) && !admSameOrigin(request)) return admJson({ error: '来源校验失败' }, 403)
  if (!env.CSH_LICENSE_SECRET) return admJson({ error: '未配置 CSH_LICENSE_SECRET，无法签发' }, 503)

  let body
  try {
    body = await request.json()
  } catch {
    return admJson({ error: '请求格式错误' }, 400)
  }

  const want = Math.min(ADM_MAX_BATCH, Math.max(1, Math.floor(Number(body?.count) || 1)))
  const note = cleanText(body?.note, 60)

  const seqRec = await kvJson(kv, ADM_SEQ_KEY)
  const codes = await admIndex(kv, ADM_CODE_INDEX_KEY)
  let seq = Math.max(Number(seqRec && seqRec.n) || 0, 0)
  for (const c of codes) seq = Math.max(seq, Number(c && c.s) || 0)

  const created = []
  const now = Date.now()
  for (let i = 0; i < want; i++) {
    if (seq >= 0xffffff) break
    seq += 1
    const made = await licMakeCode(env, seq)
    created.push({ s: made.serial, c: made.code, at: now, note, by: (sess && sess.user) || 'service', n: 0 })
  }
  if (!created.length) return admJson({ error: '序列号已用尽，需要更换签发规则' }, 507)

  await kvSave(kv, ADM_SEQ_KEY, { n: seq })
  await admIndexSave(kv, ADM_CODE_INDEX_KEY, created.concat(codes))
console.log(`admin: ${(sess && sess.user) || 'service'} issued ${created.length} code(s) note=${note || '-'}`)
  await admAudit(env, 'code-issue', {
    count: created.length,
    note,
    serials: created.map((c) => c.s),
  })


  return admJson({
    ok: true,
    note,
    codes: created.map((c) => ({ code: c.c, serial: c.s })),
  })
}

/** POST /api/admin/code-revoke —— 吊销/恢复。只影响未激活的码。 */
async function handleAdminCodeRevoke(request, env) {
  const sess = await admSession(request, env)
  if (!sess && !admServiceOk(request, env)) return admJson({ error: '未登录' }, 401)
  if (!admServiceOk(request, env) && !admSameOrigin(request)) return admJson({ error: '来源校验失败' }, 403)

  let body
  try {
    body = await request.json()
  } catch {
    return admJson({ error: '请求格式错误' }, 400)
  }

  const serial = Number(body?.serial) || 0
  if (!serial) return admJson({ error: '缺少序列号' }, 400)

  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)

  const codes = await admIndex(kv, ADM_CODE_INDEX_KEY)
  const hit = codes.find((c) => c && Number(c.s) === serial)
  if (!hit) return admJson({ error: '未找到该激活码记录' }, 404)

  const revoked = body?.revoke === false ? 0 : 1
  if (revoked && hit.u) {
    return admJson({ error: '该激活码已被使用，不能吊销；要停止使用请在设备列表里封禁。' }, 409)
  }
  hit.r = revoked
  await admIndexSave(kv, ADM_CODE_INDEX_KEY, codes)
console.log(`admin: ${(sess && sess.user) || 'service'} ${revoked ? 'revoked' : 'restored'} code #${serial}`)
  await admAudit(env, revoked ? 'code-revoke' : 'code-restore', { serial })

  return admJson({ ok: true, serial, revoked: !!revoked })
}

/** GET /api/admin/devices —— 已激活设备（按最近激活排序，最多 200 台）。 */
async function handleAdminDevices(request, env) {
  const sess = await admSession(request, env)
  if (!sess && !admServiceOk(request, env)) return admJson({ error: '未登录' }, 401)

  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)

  // 索引是后台上线后才维护的；老设备只留了 lic:d:<device> 记录，
  const backfilled = await licBackfillDevices(kv)

  const devices = await admIndex(kv, ADM_DEV_INDEX_KEY)

  // 风险分只从索引里读一次，避免每台设备一次 KV 读；分数折算到此刻再给前端。
  const now = Date.now()
  const riskByDevice = new Map()
  for (const it of await riskIndexGet(kv)) {
    if (it && it.k === 'd' && it.id) riskByDevice.set(String(it.id), it)
  }

  const live = (await kvJson(kv, ONLINE_KEY).catch(() => null)) || {}
  const rows = devices.map((d) => {
    const code = String((d && d.d) || '')
    const seen = Number(live[code]) || 0
    const base = {
      ...d,
      // 索引里的 at 受 6 小时节流约束，只说明「什么时候刷过档案」；
      at: Math.max(Number(d && d.at) || 0, seen),
      online: !!seen && now - seen <= ADM_ONLINE_WINDOW_MS,
      seen,
    }
    const item = riskByDevice.get(code)
    if (!item) return base
    const s = riskCombinedFresh(item, now)
    return {
      ...base,
      risk: {
        s,
        level: riskLevelOf(s),
        ls: riskFreshScore(item, now),
        at: Number(item.at) || 0,
        hits: Number(item.h) || 0,
        hs: riskHistFresh(item, now),
        hat: Number(item.hat) || 0,
        reasons: riskReasonsFromCompact(item.r),
        histReasons: riskReasonsFromCompact(item.hr),
      },
    }
  })
  return admJson({ ok: true, devices: rows, backfilled, riskAt: now, onlineWindow: ADM_ONLINE_WINDOW_MS })
}

/** GET /api/admin/risk?kind=d|i —— 风险清单（设备 / IP），按当前折算分数排序。 */
async function handleAdminRisk(request, env) {
  const sess = await admSession(request, env)
  if (!sess && !admServiceOk(request, env)) return admJson({ error: '未登录' }, 401)

  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)

  const kind = String(new URL(request.url).searchParams.get('kind') || '').trim()
  const now = Date.now()
  const counts = { high: 0, medium: 0, low: 0 }
  const items = []
  for (const it of await riskIndexGet(kv)) {
    if (!it || !it.id) continue
    if (kind && it.k !== kind) continue
    const hs = riskHistFresh(it, now)
    const s = riskCombinedFresh(it, now)
    const level = riskLevelOf(s)
    if (!level) continue
    counts[level]++
    items.push({
      kind: it.k,
      id: String(it.id),
      ip: String(it.ip || ''),
      s,
      level,
      ls: riskFreshScore(it, now),
      at: Number(it.at) || 0,
      hits: Number(it.h) || 0,
      hs,
      hat: Number(it.hat) || 0,
      reasons: riskReasonsFromCompact(it.r),
      histReasons: riskReasonsFromCompact(it.hr),
    })
  }
  items.sort((a, b) => b.s - a.s || b.at - a.at)
  return admJson({ ok: true, now, counts, items: items.slice(0, RISK_INDEX_CAP) })
}

/** GET/POST /api/admin/risk/model —— 查看、更新或删除轻量模型。 */
async function handleAdminRiskModel(request, env) {
  const sess = await admSession(request, env)
  const svc = admServiceOk(request, env)
  if (!sess && !svc) return admJson({ error: '未登录' }, 401)
  if (!svc) {
    const originFail = admSameOriginOrFail(request)
    if (originFail) return originFail
  }
  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)

  if (request.method === 'GET') {
    const model = await riskMlModel()
    const full = new URL(request.url).searchParams.get('full') === '1'
    const meta = model
      ? {
          loaded: true,
          mv: model.mv,
          feature: model.feature,
          dim: model.dim,
          weights: model.nonzero,
          bias: model.bias,
          threshold: model.threshold,
          high: model.high,
          createdAt: model.createdAt,
          samples: model.samples,
          metrics: model.metrics,
          cachedAt: riskMlCache.at,
        }
      : { loaded: false, cachedAt: riskMlCache.at, failedAt: riskMlCache.failedAt }
    let prev = null
    let feedback = null
    let train = null
    try {
      const p = await kvJson(kv, RISK_MODEL_PREV_KEY)
      if (p) prev = { mv: Math.max(1, Math.floor(Number(p.mv) || 1)), createdAt: String(p.createdAt || '') }
    } catch {}
    try {
      const m = await riskFeedbackMeta(kv)
      feedback = { total: m.total, pos: m.pos, neg: m.neg }
      train = (await kvJson(kv, RISK_LEARN_KEY)) || null
      if (train) train = { at: train.at, n: train.n, seq: train.seq, mv: train.mv, auto: !!train.auto }
    } catch {}
    let raw = null
    if (full && model) {
      try {
        const stored = await kvJson(kv, RISK_MODEL_KEY)
        if (stored && typeof stored === 'object') raw = stored
      } catch {}
    }
    return admJson(raw
      ? { ok: true, model: meta, prev, feedback, train, raw }
      : { ok: true, model: meta, prev, feedback, train })
  }

  let body
  try {
    body = await request.json()
  } catch {
    return admJson({ error: '请求格式错误' }, 400)
  }
  body = body && typeof body === 'object' ? body : {}

  if (body.rollback === true) {
    const r = await riskModelRollback(kv, env)
    return admJson(r, r.ok ? 200 : 400)
  }

  if (body.learn === true) {
    const r = await riskLearnRun(kv, env, {
      force: body.force === true,
      dryRun: body.dryRun === true,
      lr: body.lr,
      by: (sess && sess.user) || 'service',
    })
    return admJson(r, r.ok ? 200 : 400)
  }

  if (body.delete === true) {
    if (typeof kv.delete === 'function') await kv.delete(RISK_MODEL_KEY)
    riskMlCache = { at: 0, failedAt: 0, model: null }
    await admAudit(env, 'risk-model-delete', {})
    return admJson({ ok: true, deleted: true })
  }

  const source = body.model && typeof body.model === 'object' ? body.model : body
  if (!Array.isArray(source.weights) || JSON.stringify(source).length > RISK_ML_MAX_JSON) {
    return admJson({ error: '模型过大或缺少 weights' }, 400)
  }
  const model = riskMlCompile(source)
  if (!model) return admJson({ error: '模型格式不合规（feature/dim/weights 校验失败）' }, 400)

  if (body.dryRun === true) {
    return admJson({
      ok: true,
      dryRun: true,
      model: { feature: model.feature, dim: model.dim, weights: model.nonzero, threshold: model.threshold, high: model.high },
    })
  }

  const weights = []
  for (let i = 0; i < model.dim; i++) if (model.weights[i]) weights.push([i, model.weights[i]])
  await kvSave(kv, RISK_MODEL_KEY, {
    v: 1,
    mv: model.mv,
    feature: RISK_ML_FEATURE,
    dim: model.dim,
    bias: model.bias,
    threshold: model.threshold,
    high: model.high,
    weights,
    createdAt: model.createdAt || new Date().toISOString(),
    samples: model.samples,
    metrics: model.metrics,
  })
  riskMlCache = { at: Date.now(), failedAt: 0, model }
  await admAudit(env, 'risk-model-save', { dim: model.dim, weights: model.nonzero, threshold: model.threshold, high: model.high })
  console.log(`admin: risk model saved dim=${model.dim} weights=${model.nonzero} high=${model.high}`)
  return admJson({
    ok: true,
    model: { feature: model.feature, dim: model.dim, weights: model.nonzero, threshold: model.threshold, high: model.high },
  })
}

/** POST /api/admin/risk/explain { event } —— 用当前模型给一条请求打分，不写存储。 */
async function handleAdminRiskExplain(request, env) {
  const sess = await admSession(request, env)
  const svc = admServiceOk(request, env)
  if (!sess && !svc) return admJson({ error: '未登录' }, 401)
  if (!svc) {
    const originFail = admSameOriginOrFail(request)
    if (originFail) return originFail
  }

  const model = await riskMlModel()
  if (!model) return admJson({ error: '模型未加载', model: null }, 503)

  let body
  try {
    body = await request.json()
  } catch {
    return admJson({ error: '请求格式错误' }, 400)
  }
  const input = body && typeof body === 'object' ? body.event || body : null
  if (!input || typeof input !== 'object') return admJson({ error: '缺少 event' }, 400)

  const headers = {}
  if (input.headers && typeof input.headers === 'object') {
    for (const [k, v] of Object.entries(input.headers)) headers[String(k).toLowerCase().slice(0, 64)] = String(v).slice(0, 1024)
  }
  const event = {
    service: String(input.service || 'site').slice(0, 16),
    method: String(input.method || 'GET').slice(0, 16),
    path: String(input.path || '/').slice(0, 512),
    query: String(input.query || '').replace(/^\?/, '').slice(0, 512),
    headers,
    host: String(input.host || '').slice(0, 200),
    http: String(input.http || '').slice(0, 8),
  }
  return admJson({ ok: true, ...riskMlExplain(model, event) })
}

// 样本分块存放在 KV 环形区（6 × 200），只保留最近 1200 条，避免无限增长。

function riskFeedbackTokens(tokens) {
  const out = []
  if (!Array.isArray(tokens)) return out
  for (const t of tokens.slice(0, RISK_FB_TOKEN_MAX)) {
    const s = String(t || '').trim().slice(0, 80)
    if (s) out.push(s)
  }
  return out
}

async function riskFeedbackMeta(kv) {
  try {
    const meta = await kvJson(kv, RISK_FB_META_KEY)
    if (meta && typeof meta === 'object') {
      return {
        w: Math.max(0, Math.min(RISK_FB_CHUNKS - 1, Number(meta.w) || 0)),
        total: Math.max(0, Number(meta.total) || 0),
        pos: Math.max(0, Number(meta.pos) || 0),
        neg: Math.max(0, Number(meta.neg) || 0),
        at: Number(meta.at) || 0,
      }
    }
  } catch {}
  return { w: 0, total: 0, pos: 0, neg: 0, at: 0 }
}

async function riskFeedbackChunks(kv) {
  const rows = await Promise.all(
    Array.from({ length: RISK_FB_CHUNKS }, (_, i) =>
      kvJson(kv, RISK_FB_PREFIX + i).catch(() => null)
    )
  )
  return rows.map((c) => (Array.isArray(c && c.items) ? c.items : []))
}

async function riskFeedbackAdd(kv, env, input) {
  if (!kv || !input) return null
  const ip = validIpText(input.ip)
  const label = input.label === 0 || input.label === false ? 0 : 1
  const tokens = riskFeedbackTokens(input.tokens)
  if (!ip || !tokens.length) return null
  const method = String(input.method || 'GET').toUpperCase().slice(0, 16)
  const path = String(input.path || '/').slice(0, 512)
  const service = String(input.service || input.svc || '').slice(0, 16)
  const id = riskFnv(`${ip}|${method}|${path}|${label}`)
  const meta = await riskFeedbackMeta(kv)
  const chunks = await riskFeedbackChunks(kv)
  for (const items of chunks) {
    if (items.some((x) => x && x.id === id)) return { duplicate: true, id }
  }
  const score = Number(input.score)
  const sample = {
    id,
    ts: Date.now(),
    label,
    p: Number.isFinite(score) ? Math.max(0, Math.min(1, Math.round(score * 1e4) / 1e4)) : null,
    ip,
    m: method,
    path,
    svc: service,
    src: String(input.src || 'manual').slice(0, 12),
    t: tokens,
  }
  let idx = meta.w
  let items = chunks[idx] || []
  if (items.length >= RISK_FB_CHUNK_CAP) {
    idx = (idx + 1) % RISK_FB_CHUNKS
    items = []
  }
  items.push(sample)
  await kvSave(kv, RISK_FB_PREFIX + idx, { at: Date.now(), items })
  await kvSave(kv, RISK_FB_META_KEY, {
    w: idx,
    total: meta.total + 1,
    pos: meta.pos + (label ? 1 : 0),
    neg: meta.neg + (label ? 0 : 1),
    at: Date.now(),
  })
  return sample
}

/** 最近样本，按时间倒序；同 IP/方法/路径只保留最新一条（后标注覆盖先前判断）。 */
async function riskFeedbackList(kv, limit) {
  const chunks = await riskFeedbackChunks(kv)
  const all = []
  for (const items of chunks) {
    for (const x of items) {
      if (x && x.id && typeof x.ts === 'number') all.push(x)
    }
  }
  all.sort((a, b) => b.ts - a.ts)
  const newest = []
  const seen = new Set()
  for (const x of all) {
    const key = `${x.ip}|${x.m || ''}|${x.path || ''}`
    if (seen.has(key)) continue
    seen.add(key)
    newest.push(x)
  }
  const n = Math.max(1, Math.min(RISK_FB_CHUNKS * RISK_FB_CHUNK_CAP, Number(limit) || 50))
  return { stored: all.length, total: newest.length, items: newest.slice(0, n) }
}

async function riskFeedbackClear(kv) {
  let removed = 0
  try {
    const meta = await riskFeedbackMeta(kv)
    removed = meta.total
    for (let i = 0; i < RISK_FB_CHUNKS; i++) {
      try { await kv.delete(RISK_FB_PREFIX + i) } catch {}
    }
    try { await kv.delete(RISK_FB_META_KEY) } catch {}
  } catch {}
  return removed
}

function riskMlSigmoid(z) {
  return z >= 0 ? 1 / (1 + Math.exp(-z)) : Math.exp(z) / (1 + Math.exp(z))
}

function riskLearnEval(model, samples) {
  let correct = 0
  let pos = 0
  let neg = 0
  let tp = 0
  let tn = 0
  for (const s of samples) {
    const { z } = riskMlSparseScore(model, s.t || [])
    const pred = riskMlSigmoid(z) >= model.threshold ? 1 : 0
    if (pred === s.label) correct++
    if (s.label) { pos++; if (pred) tp++ } else { neg++; if (!pred) tn++ }
  }
  const n = samples.length || 1
  return {
    n: samples.length,
    acc: Math.round((correct / n) * 1e4) / 1e4,
    pos, tp,
    neg, tn,
  }
}

/** 锚点评分：正常请求不该被推高，典型攻击不该被压低；用于相对基线的守卫。 */
function riskLearnAnchorScores(model) {
  const benign = [
    { service: 'site', method: 'GET', path: '/', query: '', headers: { 'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36', accept: 'text/html,application/xhtml+xml' }, host: 'classsoftwarehub.cn', http: '2' },
    { service: 'site', method: 'GET', path: '/assets/app.js', query: '', headers: { 'user-agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15', accept: 'application/javascript' }, host: 'classsoftwarehub.cn', http: '2' },
    { service: 'site', method: 'POST', path: '/api/license/activate', query: '', headers: { 'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0 Safari/537.36', 'content-type': 'application/json' }, host: 'api.classsoftwarehub.cn', http: '2' },
  ]
  const attack = [
    { service: 'site', method: 'GET', path: '/.env', query: '', headers: { 'user-agent': 'sqlmap/1.7.2#stable' }, host: 'classsoftwarehub.cn', http: '1.1' },
    { service: 'site', method: 'GET', path: '/wp-login.php', query: '', headers: { 'user-agent': 'Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)' }, host: 'classsoftwarehub.cn', http: '1.1' },
    { service: 'site', method: 'GET', path: '/api/admin/settings', query: '', headers: { 'user-agent': 'python-requests/2.31' }, host: 'api.classsoftwarehub.cn', http: '1.1' },
  ]
  const scores = (list) => list.map((ev) => {
    const { z } = riskMlSparseScore(model, riskMlTokens(ev))
    return Math.round(riskMlSigmoid(z) * 1e4) / 1e4
  })
  const b = scores(benign)
  const a = scores(attack)
  return {
    benign: b,
    attack: a,
    benignMax: Math.max(...b),
    attackMin: Math.min(...a),
    threshold: model.threshold,
  }
}

async function riskLearnRun(kv, env, opts) {
  opts = opts || {}
  if (!kv) return { ok: false, error: '状态存储不可用' }
  const cfg = riskAutoBanCfg(env, await settingsOf(env))
  const force = opts.force === true
  const dryRun = opts.dryRun === true
  const by = String(opts.by || 'service').slice(0, 32)
  const model = await riskMlModel()
  if (!model) return { ok: false, error: '模型未加载' }

  const feedback = await riskFeedbackList(kv, RISK_FB_CHUNKS * RISK_FB_CHUNK_CAP)
  const list = { ...feedback, items: feedback.items.filter((x) => x && x.src !== 'honeypot') }
  const meta = await riskFeedbackMeta(kv)
  if (!force && list.items.length < cfg.learnMin) {
    return { ok: true, skipped: 'few', samples: list.items.length, min: cfg.learnMin, pending: list.items.length }
  }
  if (!list.items.length) return { ok: true, skipped: 'empty', samples: 0 }

  const now = Date.now()
  try {
    const lock = await kvJson(kv, RISK_LEARN_LOCK_KEY)
    if (lock && now - (Number(lock.at) || 0) < 5 * 60000 && !(force && now - (Number(lock.at) || 0) > 30000)) {
      return { ok: true, skipped: 'busy', retryAt: (Number(lock.at) || 0) + 5 * 60000 }
    }
    await kvSave(kv, RISK_LEARN_LOCK_KEY, { at: now, by })
  } catch {}

  const learnCfg = riskAutoBanCfg(env, await settingsOf(env))
  const samples = list.items.slice(0, 600)
  const lr = Math.max(0.05, Math.min(2, Number(opts.lr) || 0.5))
  const grad = new Float32Array(model.dim)
  let gbias = 0
  let used = 0
  for (const s of samples) {
    if (!s || !Array.isArray(s.t) || !s.t.length) continue
    const counts = riskMlCounts(s.t, model.dim)
    let norm2 = 0
    for (const c of counts.values()) norm2 += c * c
    const norm = Math.sqrt(norm2) || 1
    let z = model.bias
    for (const [i, c] of counts) z += model.weights[i] * (c / norm)
    const p = riskMlSigmoid(z)
    const y = s.label ? 1 : 0
    let g = p - y
    // 已正确且非常自信的样本只贡献很小梯度，避免个别样本被反复放大。
    if ((y === 1 && p > 0.97) || (y === 0 && p < 0.03)) g *= 0.2
    for (const [i, c] of counts) grad[i] += g * (c / norm)
    gbias += g
    used++
  }

  const weights0 = new Float32Array(model.weights)
  const build = (factor) => {
    const weights = new Float32Array(weights0)
    let bias = model.bias
    if (used > 0) {
      const scale = (-lr * factor) / used
      for (let i = 0; i < model.dim; i++) {
        if (!grad[i]) continue
        const d = Math.max(-0.15, Math.min(0.15, grad[i] * scale))
        weights[i] = Math.max(-100, Math.min(100, weights[i] + d))
      }
      bias = Math.max(-100, Math.min(100, bias + Math.max(-0.05, Math.min(0.05, gbias * scale))))
    }
    let nonzero = 0
    for (let i = 0; i < weights.length; i++) if (weights[i]) nonzero++
    return { weights, bias, nonzero }
  }

  if (!used) {
    try { await kv.delete(RISK_LEARN_LOCK_KEY) } catch {}
    return { ok: false, error: '没有可用样本', samples: 0 }
  }
  const before = riskLearnEval(model, samples)
  const baseAnchors = riskLearnAnchorScores(model)
  // 若一步跨太大，依次减半重试（最多 4 档），仍不达标才拒绝，兼顾学习效果与安全。
  let chosen = null
  let last = null
  for (const factor of [1, 0.5, 0.25, 0.1]) {
    const built = build(factor)
    if (!built.nonzero) break
    const candidate = { ...model, ...built }
    const after = riskLearnEval(candidate, samples)
    const next = riskLearnAnchorScores(candidate)
    const anchors = {
      ok: next.benignMax <= baseAnchors.benignMax + 0.01 &&
        next.attackMin >= baseAnchors.attackMin - 0.01,
      base: { benignMax: baseAnchors.benignMax, attackMin: baseAnchors.attackMin },
      next: { benignMax: next.benignMax, attackMin: next.attackMin },
      threshold: model.threshold,
    }
    last = { candidate, after, anchors, factor }
    if (anchors.ok && after.acc >= before.acc - 0.02) {
      chosen = last
      break
    }
  }
  if (!chosen) {
    try { await kv.delete(RISK_LEARN_LOCK_KEY) } catch {}
    const detail = last ? { anchors: last.anchors, before, after: last.after } : {}
    return { ok: false, error: '锚点守卫或反馈准确率未通过，已拒绝', ...detail, samples: used }
  }
  const weights = chosen.candidate.weights
  const bias = chosen.candidate.bias
  const after = chosen.after
  const anchors = chosen.anchors
  const result = {
    ok: true,
    samples: used,
    lr,
    usedLr: Math.round(lr * chosen.factor * 1e4) / 1e4,
    step: chosen.factor,
    before,
    after,
    anchors,
    mv: (Number(model.mv) || 1) + (dryRun ? 0 : 1),
  }
  if (dryRun) {
    try { await kv.delete(RISK_LEARN_LOCK_KEY) } catch {}
    result.dryRun = true
    result.learnCfg = { learnOn: learnCfg.learnOn, learnMin: learnCfg.learnMin }
    return result
  }

  const weightsOut = []
  for (let i = 0; i < model.dim; i++) if (weights[i]) weightsOut.push([i, Math.round(weights[i] * 1e6) / 1e6])
  const pos = samples.filter((s) => s.label).length
  const raw = {
    v: 1,
    mv: (Number(model.mv) || 1) + 1,
    feature: RISK_ML_FEATURE,
    dim: model.dim,
    bias: Math.round(bias * 1e6) / 1e6,
    threshold: model.threshold,
    high: model.high,
    weights: weightsOut,
    createdAt: model.createdAt || '',
    samples: { ...(model.samples || {}), learn: { at: now, n: used, pos, neg: used - pos } },
    metrics: { ...(model.metrics || {}), learn: { at: now, before, after, anchors } },
  }
  let prevRaw = null
  try { prevRaw = await kvJson(kv, RISK_MODEL_KEY) } catch {}
  if (prevRaw) await kvSave(kv, RISK_MODEL_PREV_KEY, prevRaw)
  await kvSave(kv, RISK_MODEL_KEY, raw)
  await kvSave(kv, RISK_LEARN_KEY, {
    at: now,
    seq: meta.total,
    n: used,
    pos,
    neg: used - pos,
    lr,
    by,
    auto: opts.auto === true,
    mv: raw.mv,
  })
  try { await kv.delete(RISK_LEARN_LOCK_KEY) } catch {}
  riskMlCache = { at: Date.now(), failedAt: 0, model: riskMlCompile(raw) }
  await admAudit(env, 'risk-model-learn', {
    mv: raw.mv, n: used, pos, neg: used - pos, acc: after.acc, auto: opts.auto === true,
  })
  console.log(`admin: risk model learned mv=${raw.mv} n=${used} acc=${after.acc}`)
  return result
}

async function riskLearnAuto(kv, env) {
  if (!kv) return { ok: false }
  const cfg = riskAutoBanCfg(env, await settingsOf(env))
  if (!cfg.learnOn) return { ok: true, skipped: 'off' }
  const meta = await riskFeedbackMeta(kv)
  const rec = (await kvJson(kv, RISK_LEARN_KEY)) || {}
  let seq = Math.max(0, Number(rec.seq) || 0)
  if (meta.total < seq) seq = 0
  if (meta.total - seq < cfg.learnMin) {
    return { ok: true, skipped: 'few', pending: Math.max(0, meta.total - seq), min: cfg.learnMin }
  }
  return riskLearnRun(kv, env, { auto: true, by: 'auto' })
}

/** POST /api/admin/risk/model/rollback —— 回滚到上一次自学习前的模型。 */
async function riskModelRollback(kv, env) {
  const prev = await kvJson(kv, RISK_MODEL_PREV_KEY)
  if (!prev) return { ok: false, error: '没有可回滚的模型版本' }
  const current = await kvJson(kv, RISK_MODEL_KEY)
  const prevModel = riskMlCompile(prev)
  if (!prevModel) return { ok: false, error: '上一版本模型已损坏' }
  if (current) await kvSave(kv, RISK_MODEL_PREV_KEY, current)
  else {
    try { await kv.delete(RISK_MODEL_PREV_KEY) } catch {}
  }
  await kvSave(kv, RISK_MODEL_KEY, prev)
  riskMlCache = { at: Date.now(), failedAt: 0, model: prevModel }
  await admAudit(env, 'risk-model-rollback', { mv: prevModel.mv })
  return { ok: true, mv: prevModel.mv, createdAt: prevModel.createdAt }
}

/** POST /api/admin/risk/model/learn { force?, dryRun?, auto? } */
async function handleAdminRiskLearn(request, env) {
  const sess = await admSession(request, env)
  const svc = admServiceOk(request, env)
  if (!sess && !svc) return admJson({ error: '未登录' }, 401)
  if (!svc) {
    const originFail = admSameOriginOrFail(request)
    if (originFail) return originFail
  }
  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)
  let body
  try { body = await request.json() } catch { body = {} }
  body = body && typeof body === 'object' ? body : {}
  const r = body.auto === true
    ? await riskLearnAuto(kv, env)
    : await riskLearnRun(kv, env, {
        force: body.force === true,
        dryRun: body.dryRun === true,
        lr: body.lr,
        by: (sess && sess.user) || 'service',
      })
  return admJson(r, r.ok ? 200 : 400)
}

/** POST /api/admin/risk/model/rollback */
async function handleAdminRiskRollback(request, env) {
  const sess = await admSession(request, env)
  const svc = admServiceOk(request, env)
  if (!sess && !svc) return admJson({ error: '未登录' }, 401)
  if (!svc) {
    const originFail = admSameOriginOrFail(request)
    if (originFail) return originFail
  }
  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)
  const r = await riskModelRollback(kv, env)
  return admJson(r, r.ok ? 200 : 400)
}

/** GET/POST /api/admin/risk/feedback —— 查看、添加、清空人工/自动标注。 */
async function handleAdminRiskFeedback(request, env) {
  const sess = await admSession(request, env)
  const svc = admServiceOk(request, env)
  if (!sess && !svc) return admJson({ error: '未登录' }, 401)
  if (!svc) {
    const originFail = admSameOriginOrFail(request)
    if (originFail) return originFail
  }
  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)

  if (request.method === 'GET') {
    const url = new URL(request.url)
    const limit = Math.max(1, Math.min(200, Number(url.searchParams.get('limit')) || 50))
    const list = await riskFeedbackList(kv, limit)
    const meta = await riskFeedbackMeta(kv)
    const train = (await kvJson(kv, RISK_LEARN_KEY)) || null
    const activePos = list.items.filter((x) => x.label).length
    return admJson({
      ok: true,
      stored: list.stored,
      total: list.total,
      pos: activePos,
      neg: list.items.length - activePos,
      lifetime: { total: meta.total, pos: meta.pos, neg: meta.neg },
      train: train && { at: train.at, n: train.n, seq: train.seq, mv: train.mv, auto: !!train.auto },
      items: list.items,
    })
  }

  let body
  try { body = await request.json() } catch { return admJson({ error: '请求格式错误' }, 400) }
  body = body && typeof body === 'object' ? body : {}
  const by = (sess && sess.user) || 'service'

  if (body.clear === true) {
    const removed = await riskFeedbackClear(kv)
    await admAudit(env, 'risk-feedback-clear', { removed })
    return admJson({ ok: true, removed })
  }

  const label = body.label === 0 || body.label === false ? 0 : 1
  const rec = await riskFeedbackAdd(kv, env, {
    ip: body.ip,
    path: body.path,
    method: body.method,
    service: body.service || body.svc,
    label,
    score: body.score,
    tokens: body.tokens,
    src: body.src || 'manual',
  })
  if (!rec) return admJson({ error: '缺少 IP 或特征 token' }, 400)
  const duplicate = !!rec.duplicate
  const ip = duplicate ? validIpText(body.ip) : rec.ip

  const cfg = riskAutoBanCfg(env, await settingsOf(env))
  let unbanned = false
  let trustUntil = 0
  if (label === 0) {
    unbanned = await riskIpBanClear(kv, env, ip, by)
    if (body.trust !== false && Number(cfg.trustHours) > 0) {
      const t = await riskIpTrustSet(kv, ip, cfg.trustHours, by, '误报标注')
      trustUntil = (t && t.until) || 0
    }
  } else if (body.untrust === true) {
    await riskIpTrustClear(kv, ip)
  }
  await admAudit(env, 'risk-feedback', {
    ip, label, path: String(body.path || '').slice(0, 512), duplicate, unbanned, trustUntil,
  })
  return admJson({
    ok: true,
    duplicate,
    item: duplicate ? { ip, label } : {
      id: rec.id, ip: rec.ip, label: rec.label, path: rec.path, m: rec.m, ts: rec.ts,
    },
    unbanned,
    trustUntil,
    trustHours: Number(cfg.trustHours) || 0,
  })
}

/** GET/POST /api/admin/ip-trust —— 误报信任名单。 */
async function handleAdminIpTrust(request, env) {
  const sess = await admSession(request, env)
  const svc = admServiceOk(request, env)
  if (!sess && !svc) return admJson({ error: '未登录' }, 401)
  if (!svc) {
    const originFail = admSameOriginOrFail(request)
    if (originFail) return originFail
  }
  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)
  const now = Date.now()
  if (request.method === 'GET') {
    const cfg = riskAutoBanCfg(env, await settingsOf(env))
    const items = await riskIpTrustList(kv, now)
    items.sort((a, b) => (Number(b.at) || 0) - (Number(a.at) || 0))
    return admJson({ ok: true, total: items.length, hours: cfg.trustHours, items })
  }
  let body
  try { body = await request.json() } catch { return admJson({ error: '请求格式错误' }, 400) }
  const ip = validIpText(body && body.ip)
  if (!ip) return admJson({ error: 'IP 格式不正确' }, 400)
  if (body && body.clear === true) {
    const had = await riskIpTrustClear(kv, ip)
    await admAudit(env, 'ip-trust-clear', { ip })
    return admJson({ ok: true, ip, removed: had })
  }
  const cfg = riskAutoBanCfg(env, await settingsOf(env))
  const hours = Math.max(1, Math.min(168, Number(body && body.hours) || cfg.trustHours))
  const rec = await riskIpTrustSet(kv, ip, hours, (sess && sess.user) || 'service', cleanText(body && body.reason, 80))
  if (!rec) return admJson({ error: '信任时长无效' }, 400)
  await admAudit(env, 'ip-trust', { ip, until: rec.until })
  return admJson({ ok: true, ip, until: rec.until, hours })
}

/** GET /api/admin/device-events?device= —— 单设备信誉详情：事件、封禁、当日报数。 */
async function handleAdminDeviceEvents(request, env) {
  const sess = await admSession(request, env)
  if (!sess && !admServiceOk(request, env)) return admJson({ error: '未登录' }, 401)

  const device = String(new URL(request.url).searchParams.get('device') || '').trim().slice(0, 64)
  if (!device) return admJson({ error: '缺少设备码' }, 400)

  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)

  const ev = (await kvJson(kv, REP_EVENT_PREFIX + device)) || null
  const ban = await licBanInfo(kv, device)
  const touch = await kvJson(kv, LIC_DEVICE_KEY + device)
  const usage = (await kvJson(kv, 'lic:rep:' + device + ':' + gateDay())) || null

  const riskRec = await kvJson(kv, RISK_DEVICE_PREFIX + device)
  const risk = riskSummary(riskRec)
  let ipRisk = null
  const recIp = riskRec && String(riskRec.ip || '')
  if (recIp && recIp !== 'unknown') {
    ipRisk = riskSummary(await kvJson(kv, RISK_IP_PREFIX + (await sha256Hex(recIp)).slice(0, 24)))
  }

  return admJson({
    ok: true,
    device,
    ban: ban || null,
    touch: touch || null,
    usage: usage ? { day: usage.day, dayCount: usage.n, minuteCount: usage.mn } : null,
    risk,
    ipRisk,
    events: Array.isArray(ev && ev.events) ? ev.events : [],
  })
}

//   4. 结果与实时分分开存放（hs/hat），展示时取两者较大值，避免重复计分。

/** 历史回溯概览：已入账的历史证据与命中情况。 */
async function riskBackfillStatus(kv) {
  const marker = await kvJson(kv, RISK_BACKFILL_KEY)
  const now = Date.now()
  const items = await riskIndexGet(kv)
  let hist = 0
  let histHigh = 0
  let last = 0
  for (const it of items) {
    if (!it) continue
    const hs = riskHistFresh(it, now)
    if (hs > 0) hist++
    if (hs >= RISK_HIGH) histHigh++
    last = Math.max(last, Number(it.hat) || 0)
  }
  return { marker: marker || null, hist, histHigh, lastHistAt: last, now }
}

/** 清空历史分（保留实时分与事件记录），用于纠正一次错误导入后重跑。 */
async function riskBackfillReset(kv) {
  const now = Date.now()
  const items = await riskIndexGet(kv)
  const kept = []
  for (const it of items) {
    if (!it || !it.id) continue
    const storageKey = (it.k === 'd' ? RISK_DEVICE_PREFIX : RISK_IP_PREFIX) + it.id
    const rec = await kvJson(kv, storageKey)
    if (rec) {
      delete rec.hs
      delete rec.hat
      delete rec.hb
      delete rec.hid
      delete rec.rpt
      try { await kvSave(kv, storageKey, rec) } catch {}
    }
    if (riskFreshScore(it, now) >= RISK_LOW) {
      delete it.hs
      delete it.hat
      delete it.hr
      kept.push(it)
    }
  }
  try { await kvSave(kv, RISK_INDEX_KEY, { at: now, items: kept.slice(0, RISK_INDEX_CAP) }) } catch {}
  try { await kvSave(kv, RISK_BACKFILL_KEY, { v: 1, at: now, resetAt: now, state: {}, events: {}, servers: {} }) } catch {}
  return { reset: true, kept: kept.length }
}

/** 把设备事件日志翻译成一条历史证据；只保留能说明问题的类型。 */
function riskHistEventOfDeviceEvent(device, e) {
  if (!e || typeof e !== 'object') return null
  const ts = Number(e.ts) || 0
  if (!ts) return null
  const path = String(e.path || '').slice(0, 200)
  const id = `${device}:${ts}:${e.kind || ''}:${path}`
  if (e.kind === 'rate_limited') return { id, ts, path, ua: '', method: 'POST', status: 429, _signals: { rate_limited: path } }
  if (e.kind === 'banned') return { id, ts, path, ua: '', method: 'GET', status: 429, _signals: { banned_hit: path } }
  if (e.kind === 'request') {
    const sig = riskPathSignals(path, '')
    return Object.keys(sig).length ? { id, ts, path, ua: '', method: 'GET', status: 0, _signals: sig } : null
  }
  return null
}

const RISK_SERVER_SRC = new Set(['ssh', 'oss', 'download', 'mirror', 'site', 'web', 'www', 'general'])

function riskServerEvent(raw, hint) {
  if (!raw || typeof raw !== 'object') return null
  const hintSrc = RISK_SERVER_SRC.has(hint) ? hint : ''
  const src = RISK_SERVER_SRC.has(raw.src) ? raw.src : hintSrc
  if (!src) return null
  const ts = Number(raw.ts) || 0
  if (!ts) return null
  const ip = String(raw.ip || '').trim().slice(0, 64)
  if (!ip || ip === 'unknown') return null
  // 事件 ID 必须稳定：同一份日志重放时要命中同一条证据，不能每次换 ID 重复计分。
  const id = String(raw.id || '').slice(0, 80) || `v${riskFnv([src, ts, ip, raw.user, raw.op, raw.result, raw.path, raw.method, raw.status].join('|'))}`
  const ev = {
    id,
    ts,
    ip,
    src,
    status: Number(raw.status) || 0,
    method: String(raw.method || '').toUpperCase().slice(0, 8),
    path: String(raw.path || raw.uri || raw.key || raw.target || '').slice(0, 300),
    ua: String(raw.ua || '').slice(0, 300),
    user: String(raw.user || '').slice(0, 64),
    op: String(raw.op || '').slice(0, 40),
    result: String(raw.result || '').slice(0, 24),
    device: deviceIdOk(raw.device) ? String(raw.device).slice(0, 64) : '',
    n: Math.max(1, Math.min(500, Number(raw.n) || 1)),
  }
  // 服务器事件没有 Request/URL 结构，信号直接按来源语义生成，避免走通用路径推断。
  ev._signals = riskServerSignalsOfEvent(ev)
  return ev
}

function riskServerSignalsOfEvent(ev) {
  const out = {}
  const result = String(ev.result || '').toLowerCase()
  if (ev.src === 'ssh') {
    const user = String(ev.user || '')
    if (/invalid|nosuch|no such|unknown/.test(result)) out.ssh_invalid_user = (user || 'invalid').slice(0, 40)
    else if (/fail|denied|error/.test(result)) out.ssh_brute = (user || ev.op || 'auth').slice(0, 40)
    if (user.toLowerCase() === 'root' && !/accept|success|ok/.test(result)) out.ssh_root_attempt = 'root'
    if (/accept|success/.test(result) || ev.op === 'accepted') out.ssh_accepted = `${user || '-'}@${ev.op || '-'}`.slice(0, 40)
    if (ev.op === 'sudo' && /fail|denied/.test(result)) out.ssh_sudo_fail = (user || 'sudo').slice(0, 40)
  } else if (ev.src === 'oss') {
    if (ev.status === 401 || ev.status === 403) out.oss_auth_fail = `${ev.method || 'GET'} ${ev.path || ''}`.slice(0, 80)
    if (ev.method === 'DELETE' || ev.op === 'delete') out.oss_delete = ev.path.slice(0, 80)
    // 列举本身不是攻击：Worker/后台会用密钥定期拉清单。只有鉴权失败或异常前缀才算枚举。
    if (ev.op === 'list' || /[?&](?:list-type|prefix|delimiter|marker)=/.test(ev.path)) {
      let prefix = ''
      try { prefix = new URLSearchParams(String(ev.path).split('?')[1] || '').get('prefix') || '' } catch {}
      const authed = ev.status >= 200 && ev.status < 400
      if (!authed || prefix.includes('..') || prefix.startsWith('/')) out.oss_list = ev.path.slice(0, 80)
    }
  } else if (ev.src === 'general') {
    if (ev.op === 'port_scan' || ev.op === 'port_flood') out.port_scan = String(ev.path || 'port').slice(0, 80)
    if (ev.status === 403 || ev.status === 444) out.port_deny = String(ev.path || 'port').slice(0, 80)
    if (RISK_SCANNER_UA_RE.test(ev.ua)) out.scanner_ua = String(ev.ua).slice(0, 60)
  } else if (ev.src === 'download') {
    if (ev.status === 401 || ev.status === 403) out.dl_sign_fail = `${ev.status} ${ev.path}`.slice(0, 80)
    if (RISK_PROBE_RE.test(ev.path)) out.dl_probe = ev.path.slice(0, 80)
    if (ev.op === 'range-many') out.dl_range_abuse = ev.path.slice(0, 80)
    if (ev.op === 'hotlink') out.dl_hotlink = ev.path.slice(0, 80)
    if (RISK_SCANNER_UA_RE.test(ev.ua)) out.scanner_ua = String(ev.ua).slice(0, 60)
    else if (RISK_HEADLESS_UA_RE.test(ev.ua)) out.headless_ua = String(ev.ua).slice(0, 60)
  } else if (ev.src === 'mirror') {
    if (RISK_PROBE_RE.test(ev.path)) out.mirror_path = ev.path.slice(0, 80)
    if (ev.status >= 400 && ev.status < 500 && (/^\/[^/]+\/[^/]+\//.test(ev.path) || /\.git/.test(ev.path))) {
      out.mirror_repo_probe = `${ev.status} ${ev.path}`.slice(0, 80)
    }
    if (RISK_SCANNER_UA_RE.test(ev.ua)) out.scanner_ua = String(ev.ua).slice(0, 60)
    else if (RISK_HEADLESS_UA_RE.test(ev.ua)) out.headless_ua = String(ev.ua).slice(0, 60)
  } else if (ev.src === 'site') {
    // 全站代理：444 是 nginx 主动断连，扫描器/无头浏览器与敏感路径直接计强信号。
    if (ev.status === 444) out.site_drop = ev.path.slice(0, 80) || '444'
    if (RISK_CRITICAL_RE.test(ev.path)) out.site_critical = ev.path.slice(0, 80)
    if (RISK_PROBE_RE.test(ev.path)) out.probe_path = ev.path.slice(0, 80)
    if (RISK_INJECT_RE.test(ev.path)) out.sensitive_query = ev.path.slice(0, 80)
    if (RISK_SCANNER_UA_RE.test(ev.ua)) out.scanner_ua = String(ev.ua).slice(0, 60)
    else if (RISK_HEADLESS_UA_RE.test(ev.ua)) out.headless_ua = String(ev.ua).slice(0, 60)
    if (ev.status === 401 || ev.status === 403) out.err4xx = String(ev.status)
  }
  return out
}

function riskServerAggEvent(ip, src, events) {
  let total = 0
  let fail = 0
  let newest = 0
  for (const ev of events) {
    total += ev.n
    newest = Math.max(newest, ev.ts)
    if (ev.status === 401 || ev.status === 403 || /fail|denied|invalid/.test(String(ev.result || ''))) fail += ev.n
  }
  const sigs = {}
  if (src === 'ssh') {
    if (total >= 40) sigs.ssh_brute = `${total} 次/时段`
  } else if (src === 'oss') {
    if (total >= 200) sigs.oss_burst = `${total} 次/时段`
    if (fail >= 40) sigs.oss_auth_fail = `${fail} 次失败`
  } else if (src === 'download' || src === 'mirror') {
    if (total >= 200) sigs.burst = `${total} 次/时段`
  }
  if (!Object.keys(sigs).length) return null
  const bucket = Math.floor(newest / 3600000) * 3600000
  return { id: `agg:${src}:${ip}:${bucket}`, ts: bucket, ip, path: '', ua: '', method: '', status: 0, src, n: 1, _signals: sigs }
}

async function riskBackfillServerEvents(kv, body, dryRun, src) {
  const list = Array.isArray(body.events) ? body.events.slice(0, 3000) : []
  if (!list.length) return { status: 400, data: { error: '缺少 events' } }
  const now = Date.now()
  const siteLike = source === 'site' || source === 'web' || source === 'www'
  const byIp = new Map()
  let ignored = 0
  for (const raw of list) {
    const ev = riskServerEvent(raw, src)
    if (!ev || ev.ts > now + 5 * 60000) { ignored++; continue }
    if (!byIp.has(ev.ip)) byIp.set(ev.ip, [])
    byIp.get(ev.ip).push(ev)
  }

  let added = 0
  let skipped = 0
  let touched = 0
  let errors = 0
  const indexEntries = []
  const tasks = [...byIp.entries()]
  let next = 0
  const worker = async () => {
    while (next < tasks.length) {
      const [ip, events] = tasks[next++]
      try {
        const agg = riskServerAggEvent(ip, src, events)
        const all = agg ? events.concat([agg]) : events
        const key = (await sha256Hex(ip)).slice(0, 24)
        const r = await riskHistApplyMany(kv, 'i', key, ip, all, { now, dryRun, ip, noIndex: true })
        added += r.added
        skipped += r.skipped
        if (r.added) {
          touched++
          if (r.rec) indexEntries.push({ kind: 'i', id: ip, rec: r.rec })
        }
      } catch {
        errors++
      }
    }
  }
  await Promise.all(new Array(Math.min(6, tasks.length)).fill(0).map(worker))
  if (!dryRun) await riskIndexPutMany(kv, indexEntries, now)

  if (!dryRun) {
    const marker = (await kvJson(kv, RISK_BACKFILL_KEY)) || { v: 1, state: {}, events: {} }
    marker.v = 1
    marker.at = now
    const servers = marker.servers && typeof marker.servers === 'object' ? marker.servers : {}
    const prev = servers[src] || {}
    servers[src] = {
      imported: (Number(prev.imported) || 0) + added,
      skipped: (Number(prev.skipped) || 0) + skipped,
      ipsTouched: (Number(prev.ipsTouched) || 0) + touched,
      lastAt: now,
    }
    marker.servers = servers
    try { await kvSave(kv, RISK_BACKFILL_KEY, marker) } catch {}
  }
  return {
    status: 200,
    data: {
      ok: true,
      source: src,
      dryRun,
      processed: list.length,
      ignored,
      ips: byIp.size,
      added,
      skipped,
      errors,
      summary: await riskBackfillStatus(kv),
    },
  }
}


async function riskBackfillState(kv, body, dryRun) {
  if (!kv || typeof kv.list !== 'function') return { status: 501, data: { error: '当前存储不支持前缀扫描' } }
  const marker = (await kvJson(kv, RISK_BACKFILL_KEY)) || { v: 1, state: {}, events: {} }
  const limit = Math.max(1, Math.min(300, Number(body.limit) || 80))
  const cursor = Math.max(0, Number(body.cursor) || Number(marker.state && marker.state.cursor) || 0)
  let keys = []
  let banKeys = []
  try {
    keys = (await kv.list(REP_EVENT_PREFIX)).map(String).filter((k) => k.startsWith(REP_EVENT_PREFIX))
  } catch {
    return { status: 502, data: { error: '扫描设备事件失败' } }
  }
  try { banKeys = (await kv.list(ADM_BAN_KEY)).map(String).filter((k) => k.startsWith(ADM_BAN_KEY)) } catch {}
  const all = keys.concat(banKeys)
  const end = Math.min(all.length, cursor + limit)
  const now = Date.now()
  let processed = 0
  let added = 0
  let skipped = 0

  for (const key of all.slice(cursor, end)) {
    if (key.startsWith(REP_EVENT_PREFIX)) {
      const device = key.slice(REP_EVENT_PREFIX.length)
      if (!device) continue
      const rec = await kvJson(kv, key)
      const events = Array.isArray(rec && rec.events) ? rec.events : []
      const list = events.map((e) => riskHistEventOfDeviceEvent(device, e)).filter(Boolean)
      if (!list.length) continue
      processed += list.length
      const r = await riskHistApplyMany(kv, 'd', device, device, list, { now, dryRun, ip: (rec && rec.ip) || '' })
      added += r.added
      skipped += r.skipped
    } else {
      const device = key.slice(ADM_BAN_KEY.length)
      const rec = await kvJson(kv, key)
      const ts = Number(rec && rec.at) || 0
      if (!device || !ts) continue
      const ev = {
        id: `ban:${device}:${ts}`,
        ts,
        path: '/api/admin/ban',
        ua: '',
        method: 'POST',
        status: 0,
        _signals: { banned_hit: rec.reason ? String(rec.reason).slice(0, 80) : '封禁记录' },
      }
      processed++
      const r = await riskHistApplyMany(kv, 'd', device, device, [ev], { now, dryRun })
      added += r.added
      skipped += r.skipped
    }
  }

  const done = end >= all.length
  if (!dryRun) {
    marker.v = 1
    marker.at = now
    const prev = marker.state || {}
    marker.state = {
      cursor: done ? 0 : end,
      done,
      total: all.length,
      processed: (Number(prev.processed) || 0) + processed,
      added: (Number(prev.added) || 0) + added,
      skipped: (Number(prev.skipped) || 0) + skipped,
      at: now,
    }
    try { await kvSave(kv, RISK_BACKFILL_KEY, marker) } catch {}
  }
  return {
    status: 200,
    data: {
      ok: true,
      source: 'state',
      dryRun,
      cursor,
      nextCursor: done ? 0 : end,
      total: all.length,
      processed,
      added,
      skipped,
      done,
      summary: await riskBackfillStatus(kv),
    },
  }
}

async function riskBackfillEvents(kv, body, dryRun) {
  const list = Array.isArray(body.events) ? body.events.slice(0, 3000) : []
  if (!list.length) return { status: 400, data: { error: '缺少 events' } }
  const now = Date.now()
  const byIp = new Map()
  let ignored = 0
  for (const raw of list) {
    if (!raw || typeof raw !== 'object') { ignored++; continue }
    const ip = String(raw.ip || '').trim().slice(0, 64)
    if (!ip || ip === 'unknown') { ignored++; continue }
    const ts = Number(raw.ts) || 0
    if (!ts || ts > now + 60000) { ignored++; continue }
    const ev = {
      id: String(raw.id || '').slice(0, 80),
      ts,
      ip,
      path: String(raw.path || raw.uri || '').slice(0, 500),
      query: String(raw.query || '').slice(0, 200),
      ua: String(raw.ua || '').slice(0, 300),
      method: String(raw.method || 'GET').slice(0, 8),
      status: Number(raw.status) || 0,
    }
    if (!byIp.has(ip)) byIp.set(ip, [])
    byIp.get(ip).push(ev)
  }

  let added = 0
  let skipped = 0
  let touched = 0
  let errors = 0
  const indexEntries = []
  const tasks = [...byIp.entries()]
  let next = 0
  const worker = async () => {
    while (next < tasks.length) {
      const [ip, events] = tasks[next++]
      try {
        const key = (await sha256Hex(ip)).slice(0, 24)
        const r = await riskHistApplyMany(kv, 'i', key, ip, events, { now, dryRun, ip, noIndex: true })
        added += r.added
        skipped += r.skipped
        if (r.added) {
          touched++
          if (r.rec) indexEntries.push({ kind: 'i', id: ip, rec: r.rec })
        }
      } catch {
        errors++
      }
    }
  }
  await Promise.all(new Array(Math.min(6, tasks.length)).fill(0).map(worker))
  if (!dryRun) await riskIndexPutMany(kv, indexEntries, now)

  if (!dryRun) {
    const marker = (await kvJson(kv, RISK_BACKFILL_KEY)) || { v: 1, state: {}, events: {} }
    marker.v = 1
    marker.at = now
    const prev = marker.events || {}
    marker.events = {
      imported: (Number(prev.imported) || 0) + added,
      skipped: (Number(prev.skipped) || 0) + skipped,
      ipsTouched: (Number(prev.ipsTouched) || 0) + touched,
      lastAt: now,
    }
    try { await kvSave(kv, RISK_BACKFILL_KEY, marker) } catch {}
  }
  return {
    status: 200,
    data: {
      ok: true,
      source: 'events',
      dryRun,
      processed: list.length,
      ignored,
      ips: byIp.size,
      added,
      skipped,
      errors,
      summary: await riskBackfillStatus(kv),
    },
  }
}

/** GET /api/admin/risk/backfill 概览；POST 执行一批（state 扫描或 events 导入）。 */
async function handleAdminRiskBackfill(request, env) {
  const sess = await admSession(request, env)
  if (!sess && !admServiceOk(request, env)) return admJson({ error: '未登录' }, 401)

  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)

  if (request.method === 'GET') {
    return admJson({ ok: true, ...(await riskBackfillStatus(kv)) })
  }

  riskAutoBanCfg(env, await settingsOf(env))
  await riskMlModel().catch(() => {})

  let body = {}
  try {
    body = (await request.json()) || {}
  } catch {
    return admJson({ error: '请求格式错误' }, 400)
  }
  const dryRun = body.dryRun === true
  const reset = body.reset === true
  const source = RISK_SERVER_SRC.has(body.source) ? body.source : body.source === 'events' ? 'events' : 'state'
  let out = {}
  if (reset) {
    if (dryRun) out = { reset: false }
    else {
      const cleared = await riskBackfillReset(kv)
      out = { reset: true, resetKept: cleared.kept }
    }
  }
  if (reset && source !== 'state' && !Array.isArray(body.events)) {
    return admJson({ ok: true, ...out, source, summary: await riskBackfillStatus(kv) })
  }
  const r = RISK_SERVER_SRC.has(source)
    ? await riskBackfillServerEvents(kv, body, dryRun, source)
    : source === 'events' ? await riskBackfillEvents(kv, body, dryRun) : await riskBackfillState(kv, body, dryRun)
  return admJson({ ...(r.data || {}), ...out }, r.status)
}

async function licBackfillDevices(kv) {
  if (!kv || typeof kv.list !== 'function') return false
  try {
    const marker = await kvJson(kv, ADM_DEV_BACKFILL_KEY)
    if (alive(marker)) return true

    const keys = await kv.list(LIC_DEVICE_KEY)
    const devices = await admIndex(kv, ADM_DEV_INDEX_KEY)
    const byDevice = new Map(devices.filter((d) => d && d.d).map((d) => [d.d, d]))

    for (const key of keys) {
      const device = String(key).slice(LIC_DEVICE_KEY.length)
      if (!device || byDevice.has(device)) continue
      const rec = await kvJson(kv, key)
      if (!alive(rec)) continue
      byDevice.set(device, {
        d: device,
        at: Number(rec.at) || 0,
        first: Number(rec.at) || 0,
        tail: String(rec.tail || '').slice(0, 8),
        s: Number(rec.serial) || 0,
        build: String(rec.build || '').slice(0, 96),
        ver: String(rec.ver || '').slice(0, 32),
      })
    }

    const merged = [...byDevice.values()].sort((a, b) => (Number(b.at) || 0) - (Number(a.at) || 0))
    await admIndexSave(kv, ADM_DEV_INDEX_KEY, merged)
    await kvSave(kv, ADM_DEV_BACKFILL_KEY, { at: Date.now(), n: merged.length })
    console.log(`admin: device index backfilled, ${merged.length} device(s)`)
    return true
  } catch (err) {
    console.warn('admin: device backfill failed:', String((err && err.message) || err).slice(0, 120))
    return false
  }
}

/** POST /api/admin/ban { device, hours, reason } —— hours=0 表示永久。 */
async function handleAdminBan(request, env) {
  const sess = await admSession(request, env)
  if (!sess && !admServiceOk(request, env)) return admJson({ error: '未登录' }, 401)
  if (!admServiceOk(request, env) && !admSameOrigin(request)) return admJson({ error: '来源校验失败' }, 403)

  let body
  try {
    body = await request.json()
  } catch {
    return admJson({ error: '请求格式错误' }, 400)
  }

  const device = String(body?.device || '').trim().slice(0, 64)
  if (!device) return admJson({ error: '缺少设备码' }, 400)
  if (!deviceIdOk(device)) return admJson({ error: '设备码格式不对' }, 400)

  const hours = Math.max(0, Math.min(24 * 3650, Number(body?.hours) || 0))
  const until = hours > 0 ? Date.now() + hours * 3600 * 1000 : 0
  const reason = cleanText(body?.reason, 80)

  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)

  await kvSave(kv, ADM_BAN_KEY + device, { at: Date.now(), until, reason, by: (sess && sess.user) || 'service' })

  const devices = await admIndex(kv, ADM_DEV_INDEX_KEY)
  const hit = devices.find((d) => d && d.d === device)
  if (hit) {
    hit.b = until
    await admIndexSave(kv, ADM_DEV_INDEX_KEY, devices)
  }

console.log(`admin: ${(sess && sess.user) || 'service'} banned ${device} until=${until || 'forever'} reason=${reason || '-'}`)
  await admAudit(env, 'ban', { device, hours, reason, until })

  return admJson({ ok: true, device, until })
}

/** POST /api/admin/unban { device } */
async function handleAdminUnban(request, env) {
  const sess = await admSession(request, env)
  if (!sess && !admServiceOk(request, env)) return admJson({ error: '未登录' }, 401)
  if (!admServiceOk(request, env) && !admSameOrigin(request)) return admJson({ error: '来源校验失败' }, 403)

  let body
  try {
    body = await request.json()
  } catch {
    return admJson({ error: '请求格式错误' }, 400)
  }

  const device = String(body?.device || '').trim().slice(0, 64)
  if (!device) return admJson({ error: '缺少设备码' }, 400)
  if (!deviceIdOk(device)) return admJson({ error: '设备码格式不对' }, 400)

  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)

  try {
    await kv.delete(ADM_BAN_KEY + device)
  } catch {}
  await admAudit(env, 'unban', { device })

  const devices = await admIndex(kv, ADM_DEV_INDEX_KEY)
  const hit = devices.find((d) => d && d.d === device)
  if (hit && 'b' in hit) {
    delete hit.b
    await admIndexSave(kv, ADM_DEV_INDEX_KEY, devices)
  }

  console.log(`admin: ${(sess && sess.user) || 'service'} unbanned ${device}`)
  return admJson({ ok: true, device })
}

/** 手动解封网段时允许 CIDR（仅 /24–/32 IPv4 与 /64 IPv6，与连坐生成口径一致）。 */
function validCidrText(text) {
  const s = String(text || '').trim().toLowerCase()
  const m = /^(.+)\/(\d{1,3})$/.exec(s)
  if (!m) return ''
  const base = validIpText(m[1])
  const bits = Number(m[2])
  if (!base) return ''
  if (base.includes(':')) return bits === 64 ? `${base}/${bits}` : ''
  return bits >= 24 && bits <= 32 ? `${base}/${bits}` : ''
}

function validIpText(text) {
  const s = String(text || '').trim()
  if (!s || s.length > 64 || s === 'unknown') return ''
  if (riskIpv4Int(s) != null) return s
  if (/^[0-9a-fA-F:.]{3,64}$/.test(s) && s.includes(':')) return s
  return ''
}

/** GET /api/admin/ip-bans —— 自动/手动 IP 封禁清单（含最近撤销记录）。 */
async function handleAdminIpBans(request, env) {
  const sess = await admSession(request, env)
  if (!sess && !admServiceOk(request, env)) return admJson({ error: '未登录' }, 401)
  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)
  const S = await settingsOf(env)
  const idx = await kvJson(kv, RISK_IP_BAN_INDEX_KEY)
  const now = Date.now()
  const items = Array.isArray(idx && idx.items) ? idx.items : []
  const rows = items
    .filter((x) => x && x.ip)
    .map((x) => {
      const until = Number(x.until) || 0
      const rev = Number(x.rev) || 0
      return {
        ip: String(x.ip),
        at: Number(x.at) || 0,
        until,
        active: !rev && (until === 0 || until > now),
        revokedAt: rev,
        reason: String(x.reason || ''),
        s: Number(x.s) || 0,
        src: String(x.src || ''),
        lv: Number(x.lv) || 0,
        by: String(x.by || ''),
        devices: Array.isArray(x.dev) ? x.dev.map((d) => String(d)).slice(0, 4) : [],
      }
    })
    .sort((a, b) => (b.active - a.active) || b.at - a.at)
    .slice(0, RISK_IP_BAN_INDEX_CAP)
  return admJson({
    ok: true,
    total: rows.length,
    active: rows.filter((x) => x.active).length,
    cfg: (() => {
      const c = riskAutoBanCfg(env, S)
      return {
        on: c.on, mlOn: c.mlOn, mlAct: c.mlAct, baseMin: c.baseMin, maxMin: c.maxMin,
        sshOn: c.sshOn, sshHits: c.sshHits, sshMin: c.sshMin, sshWindowMs: c.sshWindowMs,
        allow: c.allow.length, minHits: c.minHits, minPaths: c.minPaths,
        trustHours: c.trustHours, learnOn: c.learnOn, learnMin: c.learnMin,
        markLine: c.markLine, throttleLine: c.throttleLine, actionLine: c.actionLine,
        minEvidence: c.minEvidence, deviceLink: c.deviceLink, mode: c.mode,
        surfaces: {
          ssh: { on: c.sshOn, hits: c.sshHits, min: c.sshMin , mode: c.surfaceModes.ssh },
          oss: { on: c.ossOn, hits: c.ossHits, min: c.ossBanMin , mode: c.surfaceModes.oss },
          download: { on: c.dlOn, hits: c.dlHits, min: c.dlBanMin , mode: c.surfaceModes.download },
          mirror: { on: c.mirrorOn, hits: c.mirrorHits, min: c.mirrorBanMin , mode: c.surfaceModes.mirror },
          site: { on: c.siteOn, hits: c.siteHits, min: c.siteBanMin , mode: c.surfaceModes.site },
          web: { on: c.webOn, hits: c.webHits, min: c.webBanMin , mode: c.surfaceModes.web },
          www: { on: c.wwwOn, hits: c.wwwHits, min: c.wwwBanMin , mode: c.surfaceModes.www },
          general: { on: c.generalOn, hits: c.generalHits, min: c.generalBanMin, mode: c.surfaceModes.general },
        },
      }
    })(),
    rows,
  })
}

/** POST /api/admin/ip-ban { ip, minutes, reason } —— 手动封禁；minutes=0 表示永久。 */
async function handleAdminIpBan(request, env) {
  const sess = await admSession(request, env)
  if (!sess && !admServiceOk(request, env)) return admJson({ error: '未登录' }, 401)
  if (!admServiceOk(request, env) && !admSameOrigin(request)) return admJson({ error: '来源校验失败' }, 403)
  let body
  try { body = await request.json() } catch { return admJson({ error: '请求格式错误' }, 400) }
  const ip = validIpText(body && body.ip)
  if (!ip) return admJson({ error: 'IP 格式不正确' }, 400)
  const minutes = Math.max(0, Math.min(525600, Number(body && body.minutes) || 0))
  const reason = cleanText(body && body.reason, 80) || '手动封禁'
  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)
  const cfg = riskAutoBanCfg(env, await settingsOf(env))
  const rec = await riskIpBanApply(kv, env, ip, {
    manual: true, minutes, reason, src: 'manual', by: (sess && sess.user) || 'service', audit: false, cfg,
  })
  if (!rec || rec.skipped) return admJson({ error: '该 IP 在白名单内，未封禁' }, 400)
  await admAudit(env, 'ip_ban', { ip, minutes, until: rec.until, reason, src: 'manual' })
  return admJson({ ok: true, ip, until: rec.until })
}

/** POST /api/admin/ip-unban { ip, trust?, hours? } */
async function handleAdminIpUnban(request, env) {
  const sess = await admSession(request, env)
  if (!sess && !admServiceOk(request, env)) return admJson({ error: '未登录' }, 401)
  if (!admServiceOk(request, env) && !admSameOrigin(request)) return admJson({ error: '来源校验失败' }, 403)
  let body
  try { body = await request.json() } catch { return admJson({ error: '请求格式错误' }, 400) }
  const ip = validIpText(body && body.ip) || validCidrText(body && body.ip)
  if (!ip) return admJson({ error: 'IP 格式不正确' }, 400)
  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)
  const by = (sess && sess.user) || 'service'
  const had = await riskIpBanClear(kv, env, ip, by)
  let trustUntil = 0
  const trust = body && body.trust === true && !ip.includes('/')
  if (trust) {
    const cfg = riskAutoBanCfg(env, await settingsOf(env))
    const hours = Math.max(1, Math.min(168, Number(body && body.hours) || cfg.trustHours))
    const t = await riskIpTrustSet(kv, ip, hours, by, cleanText(body && body.reason, 80) || '误报解封')
    trustUntil = (t && t.until) || 0
  }
  return admJson({ ok: true, ip, removed: had, trustUntil })
}

const RISK_REPORT_WINDOW_MS = 15 * 60 * 1000

function riskServerPolicy(src, cfg) {
  if (src === 'ssh') return { on: cfg.sshOn, hits: cfg.sshHits, min: cfg.sshMin }
  if (src === 'oss') return { on: cfg.ossOn, hits: cfg.ossHits, min: cfg.ossBanMin }
  if (src === 'download') return { on: cfg.dlOn, hits: cfg.dlHits, min: cfg.dlBanMin }
  if (src === 'mirror') return { on: cfg.mirrorOn, hits: cfg.mirrorHits, min: cfg.mirrorBanMin }
  if (src === 'site') return { on: cfg.siteOn, hits: cfg.siteHits, min: cfg.siteBanMin }
  if (src === 'web') return { on: cfg.webOn, hits: cfg.webHits, min: cfg.webBanMin }
  if (src === 'www') return { on: cfg.wwwOn, hits: cfg.wwwHits, min: cfg.wwwBanMin }
  if (src === 'general') return { on: cfg.generalOn, hits: cfg.generalHits, min: cfg.generalBanMin }
  return { on: false, hits: Infinity, min: 0 }
}

/** 只统计明确的攻击证据条数；纯请求量不参与动作判定。 */
function riskServerHitCount(src, sig, n) {
  const has = (...keys) => keys.some((k) => sig && sig[k])
  if (src === 'ssh') return has('ssh_brute', 'ssh_invalid_user', 'ssh_root_attempt', 'ssh_sudo_fail') ? n : 0
  if (src === 'oss') return has('oss_auth_fail', 'oss_list_abuse', 'oss_delete') ? n : 0
  if (src === 'download') return has('dl_sign_fail', 'dl_probe', 'dl_hotlink', 'scanner_ua', 'headless_ua') ? n : 0
  if (src === 'mirror') return has('mirror_path', 'mirror_repo_probe', 'scanner_ua', 'headless_ua') ? n : 0
  // 401/403 在授权过期、站点维护时也会成批出现，不能单独触发封禁；只保留明确攻击特征。
  if (src === 'site' || src === 'web' || src === 'www') return has('site_drop', 'probe_path', 'sensitive_query', 'scanner_ua', 'site_critical') ? n : 0
  if (src === 'general') return has('port_scan', 'port_deny', 'scanner_ua') ? n : 0
  return 0
}

/** 封禁联动设备码：只处理已登记设备，避免随机设备码刷存储；随 IP 封禁同刻到期。 */
async function riskDeviceBanApply(kv, env, device, opts) {
  if (!kv || !deviceIdOk(device)) return null
  const known = await kvJson(kv, LIC_DEVICE_KEY + device)
  if (!known || !alive(known)) return null
  // 设备码不是密钥，任何人都能放进请求头。只有该设备确实在同一来源 IP 出现过，
  const ip = String((opts && opts.ip) || '').trim()
  if (ip) {
    const risk = await kvJson(kv, RISK_DEVICE_PREFIX + device)
    const seen = risk && String(risk.ip || '')
    if (!seen || seen === 'unknown' || seen !== ip) return null
  }
  const until = Math.max(0, Number(opts && opts.until) || 0)
  const reason = String((opts && opts.reason) || '').slice(0, 80)
  await kvSave(kv, ADM_BAN_KEY + device, { at: Date.now(), until, reason, by: 'risk-auto' })
  try {
    const devices = await admIndex(kv, ADM_DEV_INDEX_KEY)
    const hit = devices.find((d) => d && d.d === device)
    if (hit) {
      hit.b = until
      await admIndexSave(kv, ADM_DEV_INDEX_KEY, devices)
    }
  } catch {}
  await admAudit(env, 'device_ban_link', { device, until, reason }).catch(() => {})
  return { until }
}

async function handleAdminCrawlerVerify(request, env) {
  if (!admServiceOk(request, env)) return admJson({ error: '未登录' }, 401)
  let body
  try { body = await request.json() } catch { return admJson({ error: '请求格式错误' }, 400) }
  const ip = String((body && body.ip) || '').trim().slice(0, 64)
  const engine = String((body && body.engine) || '').trim().toLowerCase().slice(0, 24)
  if (!ip || !CRAWLER_ENGINE_NAMES.includes(engine)) return admJson({ error: '缺少 IP 或未知引擎' }, 400)
  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)
  const verified = body && body.verified === false ? false : true
  await crawlerVerifiedPut(kv, ip, engine, verified, 'dns')
  await admAudit(env, verified ? 'crawler_verify' : 'crawler_unverify', { ip, engine }).catch(() => {})
  return admJson({ ok: true, ip, engine, verified })
}

async function handleAdminCrawlerRanges(request, env) {
  if (!admServiceOk(request, env)) {
    const sess = await admSession(request, env)
    if (!sess) return admJson({ error: '未登录' }, 401)
  }
  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)
  if (request.method === 'GET') {
    const doc = await kvJson(kv, CRAWLER_RANGES_KEY)
    return admJson({
      ok: true,
      stored: !!doc,
      at: Number(doc && doc.at) || 0,
      source: doc ? 'kv' : 'bundled',
      ranges: crawlerRangesDoc(),
    })
  }
  let body
  try { body = await request.json() } catch { return admJson({ error: '请求格式错误' }, 400) }
  const ranges = crawlerSanitizeRanges(body && body.ranges)
  if (!ranges) return admJson({ error: 'ranges 为空或格式错误' }, 400)
  const at = Date.now()
  await kvSave(kv, CRAWLER_RANGES_KEY, { at, ranges, by: admUser(env), src: 'feed' })
  crawlerApplyRanges({ ranges })
  crawlerRangesCache = { at, appliedAt: at }
  await admAudit(env, 'crawler_ranges', { engines: Object.keys(ranges).length }).catch(() => {})
  return admJson({ ok: true, at, engines: Object.keys(ranges).length, ranges })
}

async function handleAdminHoneypotHit(request, env) {
  if (!admServiceOk(request, env)) return admJson({ error: '未授权' }, 401)
  let body
  try { body = await request.json() } catch { return admJson({ error: '请求格式错误' }, 400) }
  const list = Array.isArray(body && body.ips)
    ? body.ips.slice(0, 2000)
    : (body && body.ip ? [{ ip: body.ip, hits: body.hits, at: body.at }] : [])
  if (!list.length) return admJson({ error: '缺少 ips' }, 400)
  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)
  if (body && body.action === 'clear') {
    let cleared = 0
    for (const raw of list) {
      const ip = String((raw && raw.ip) || '').trim().replace(/^::ffff:/, '').slice(0, 64)
      const hash = await riskIpHash(ip)
      if (!hash) continue
      try { await kv.delete(RISK_HP_PREFIX + hash) } catch {}
      riskHpCache.delete(hash)
      cleared++
    }
    return admJson({ ok: true, cleared })
  }
  let accepted = 0
  let skipped = 0
  let maxUntil = 0
  const netSeen = new Set()
  for (const raw of list) {
    const ip = String((raw && raw.ip) || '').trim().replace(/^::ffff:/, '').slice(0, 64)
    if (!/^[0-9a-fA-F:.]+$/.test(ip)) { skipped++; continue }
    const rec = await riskHpHit(kv, ip, { hits: raw && raw.hits, at: raw && raw.at })
    if (!rec) { skipped++; continue }
    accepted++
    maxUntil = Math.max(maxUntil, Number(rec.until) || 0)
    const w = Math.min(40, RISK_REP_WEIGHTS.hp * Math.max(1, Number(raw && raw.hits) || 1))
    await riskRepAdd(kv, ip, w, 'hp').catch(() => {})
    if (raw && raw.decoy) await riskRepAdd(kv, ip, RISK_REP_WEIGHTS.decoy, 'decoy').catch(() => {})
    if (raw && raw.reuse) await riskRepAdd(kv, ip, RISK_REP_WEIGHTS.reuse, 'reuse').catch(() => {})
  }
  const netBans = []
  return admJson({
    ok: true, accepted, skipped, ttlDays: Math.round(RISK_HP_TTL_MS / 86400000), until: maxUntil,
    netBans, rep: true,
  })
}

async function handleAdminRiskReport(request, env) {
  if (!admServiceOk(request, env)) {
    const sess = await admSession(request, env)
    if (!sess) return admJson({ error: '未登录' }, 401)
  }
  let body
  try { body = await request.json() } catch { return admJson({ error: '请求格式错误' }, 400) }
  const source = String((body && body.source) || '')
  if (!RISK_SERVER_SRC.has(source)) {
    return admJson({ error: '仅支持 source=ssh|oss|download|mirror|site|web|www|general' }, 400)
  }
  const list = Array.isArray(body.events) ? body.events.slice(0, 2000) : []
  if (!list.length) return admJson({ error: '缺少 events' }, 400)
  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)

  const now = Date.now()
  const byIp = new Map()
  const crawlerCache = new Map()
  let ignored = 0
  for (const raw of list) {
    // 真实搜索引擎（官方 IP 段或 DNS 已验证）不进入风险账本，避免抓取被当成扫描。
    if (raw && raw.ua && await crawlerVerified(raw.ip, raw.ua, kv, crawlerCache)) { ignored++; continue }
    const ev = riskServerEvent({ ...raw, src: source }, source)
    if (!ev || ev.ts > now + 5 * 60000 || ev.ts < now - 7 * 86400000) { ignored++; continue }
    if (!byIp.has(ev.ip)) byIp.set(ev.ip, [])
    byIp.get(ev.ip).push(ev)
  }

  const cfg = riskAutoBanCfg(env, await settingsOf(env))
  const policy = riskServerPolicy(source, cfg)
  const windowMs = source === 'ssh' ? cfg.sshWindowMs : RISK_REPORT_WINDOW_MS
  let added = 0
  let skipped = 0
  let errors = 0
  const actions = []
  const tiers = []
  const indexEntries = []
  const entries = [...byIp.entries()]
  let cursor = 0
  const worker = async () => {
    while (cursor < entries.length) {
      const [ip, events] = entries[cursor++]
      try {
        const key = await riskIpHash(ip)
        if (!key) { ignored += events.length; continue }
        const prev = await kvJson(kv, RISK_IP_PREFIX + key)
        const hid = prev && prev.hid && typeof prev.hid === 'object' ? prev.hid : {}
        const fresh = events.filter((ev) => !hid[riskEvidenceHash(ev)])
        const r = await riskHistApplyMany(kv, 'i', key, ip, events, { now, ip, noIndex: true })
        added += r.added
        skipped += r.skipped
        if (r.rec) indexEntries.push({ kind: 'i', id: ip, rec: r.rec })

        let hits = 0
        let invalidHits = 0
        let accepted = false
        let newest = 0
        const strong = new Set()
        const paths = new Set()
        const devices = new Set()
        const downloadTargets = new Set()
        const criticalPaths = new Set()
        const probePaths = new Set()
        for (const ev of fresh) {
          if (ev.device) devices.add(ev.device)
          if (ev.ts < now - windowMs) continue
          const sig = ev._signals || {}
          if (siteLike && sig.site_critical) criticalPaths.add(String(ev.path || ''))
          if (sig.scanner_ua || sig.headless_ua || sig.probe_path || sig.sensitive_query || sig.dl_probe || sig.mirror_path || sig.mirror_repo_probe || sig.oss_list || sig.site_drop) probePaths.add(String(ev.path || ''))
          if (source === 'download' && (ev.status === 206 || ev.status === 304)) {
            newest = Math.max(newest, ev.ts)
            continue
          }
          if (source === 'download') {
            // 正常下载的同一目标只算一次；鉴权失败必须逐次累计，否则同一文件的签名爆破永远到不了阈值。
            const target = String(ev.path || '-')
            if (!downloadTargets.has(target) || ev.status >= 400) {
              const n = riskServerHitCount(source, sig, ev.n)
              if (n > 0) {
                downloadTargets.add(target)
                hits += 1
              }
            }
          } else {
            hits += riskServerHitCount(source, sig, ev.n)
          }
          if (source === 'ssh' && sig.ssh_invalid_user) invalidHits += Math.max(1, Number(ev.n) || 1)
          for (const name of Object.keys(sig)) if (RISK_STRONG_SIGNALS.has(name)) strong.add(name)
          if (ev.path) paths.add(ev.path)
          if (sig.ssh_accepted) accepted = true
          newest = Math.max(newest, ev.ts)
        }
        for (const name of Object.keys((r.rec && r.rec.hb) || {})) {
          if (RISK_STRONG_SIGNALS.has(name)) strong.add(name)
        }
        if (!fresh.length) continue
        const repW = Math.min(30, (source === 'ssh' ? 6 : 3) * Math.max(1, hits))
        await riskRepAdd(kv, ip, repW, source).catch(() => {})
        const conf = riskCombinedFresh(r.rec || prev, now)
        const tuned = cfg.surfaceTuned && cfg.surfaceTuned[source]
        const decision = riskDecisionOf(conf, strong.size, paths.size, tuned ? { ...cfg, ...tuned } : cfg)
        const invalidHit = source === 'ssh' && invalidHits >= cfg.sshInvalidHits
        let criticalCount = criticalPaths.size
        if (siteLike && criticalPaths.size) {
          const merged = await riskCriticalPathsMerge(kv, key, criticalPaths, now)
          criticalCount = Object.keys(merged).length
        }
        if (cfg.coordOn && probePaths.size >= 2) {
          try {
            let uaFam = ''
            for (const ev of fresh) {
              const ua = String(ev.ua || '').trim()
              if (ua) { uaFam = ua.replace(/[\d._-]+/g, '').toLowerCase().slice(0, 48); break }
            }
            if (uaFam) {
              const fp = crypto.createHash('sha1').update([...probePaths].sort().join('|') + '#' + uaFam).digest('hex').slice(0, 24)
              const ck = 'risk:coord:' + fp
              const prevC = await kvJson(kv, ck).catch(() => null)
              const ips = (prevC && prevC.ips && typeof prevC.ips === 'object') ? { ...prevC.ips } : {}
              const nowC = Date.now()
              for (const [k, v] of Object.entries(ips)) if (nowC - Number(v) > 20 * 60000) delete ips[k]
              ips[banIp(ip)] = nowC
              const ipN = Object.keys(ips).length
              const pathsC = [...new Set([...(prevC && prevC.paths ? prevC.paths : []), ...probePaths])].slice(0, 20)
              if (ipN >= cfg.coordIps && pathsC.length >= cfg.coordPaths) {
                for (const target of Object.keys(ips)) {
                  if (riskIpAllowlisted(env, target, cfg.allow)) continue
                  await riskIpBanApply(kv, env, target, { reason: 'coord:' + pathsC.length + '路径/' + ipN + 'IP', score: 85, signals: ['coord_probe'], src: 'coord', by: 'coord-report', fixedMin: cfg.coordMin, cfg })
                }
                try { await kv.delete(ck) } catch {}
                actions.push({ ip, until: nowC + cfg.coordMin * 60000, reason: 'coord:' + pathsC.length + '路径/' + ipN + 'IP', failN: 0, conf: 85, tier: 'ban', accepted: false, at: nowC, coord: true })
              } else {
                await kvSave(kv, ck, { ips, paths: pathsC, at: (prevC && prevC.at) || nowC, last: nowC, _exp: nowC + 21 * 60000 }).catch(() => {})
              }
            }
          } catch {}
        }
        const criticalHit = siteLike && criticalCount >= cfg.siteCriticalHits
        const hardHit = hits >= policy.hits || invalidHit || criticalHit || (source === 'ssh' && accepted && hits >= 2)
        const tier = hardHit ? 'ban' : decision.tier
        if (tier !== 'none') {
          tiers.push({
            ip, src: source, tier, conf, hits, invalidHits, criticalHits: criticalCount, evidence: strong.size, paths: paths.size,
            reasons: [...strong].slice(0, 6), at: newest || now,
          })
        }
        if (!cfg.on || !policy.on || riskIpAllowlisted(env, ip, cfg.allow)) continue
        if (tier !== 'ban') continue
        const hpRec2 = await riskHpGet(kv, ip).catch(() => null)
        const rec = await riskIpBanApply(kv, env, ip, {
          reason: hardHit ? (invalidHit ? `ssh-invalid:${invalidHits}次` : criticalHit ? `site-critical:${criticalCount}类` : `${source}:${hits}次`) : `risk:${conf}/${strong.size}类`,
          score: Math.min(100, Math.max(conf, Math.round(Math.min(100, hits * 6)))),
          signals: [...strong].slice(0, 8).concat(hardHit ? (invalidHit ? ['ssh_invalid_user', 'ssh_hits'] : criticalHit ? ['site_critical', 'site_hits'] : [`${source}_hits`]) : []),
          src: hpRec2 ? 'honeypot' : source,
          by: hpRec2 ? 'preban-report' : `${source}-report`,
          fixedMin: policy.min,
          devices: [...devices],
          cfg,
        })
        if (rec && !rec.skipped) {
          // 已封禁则清空路径集合，避免管理员解封后旧证据立刻再次触发。
          if (criticalHit) { try { await kv.delete(RISK_CRIT_PATH_PREFIX + key) } catch {} }
          actions.push({
            ip, until: rec.until, reason: rec.reason, failN: hits, conf,
            tier: 'ban', accepted, at: newest,
          })
          if (cfg.deviceLink) {
            for (const device of devices) {
              const linked = await riskDeviceBanApply(kv, env, device, { ip, until: rec.until, reason: `linked:${rec.reason}` })
              if (linked) {
                const hit = actions[actions.length - 1]
                hit.devices = (hit.devices || []).concat(device.slice(-8))
              }
            }
          }
        }
      } catch {
        errors++
      }
    }
  }
  await Promise.all(new Array(Math.min(6, entries.length)).fill(0).map(worker))
  await riskIndexPutMany(kv, indexEntries, now)
  const netBans = []

  return admJson({
    ok: true,
    source,
    processed: list.length,
    ignored,
    ips: byIp.size,
    added,
    skipped,
    errors,
    actions,
    tiers: tiers.slice(0, 200),
    netBans,
  })
}

/** 每来源每日配额（KV 计数，两天过期）。超限返回 false；存储不可用时放行，不因限流挂掉主流程。 */
async function ipDailyAllow(kv, scope, limit, request) {
  if (!kv) return true
  try {
    const ipHash = (await sha256Hex(reqIp(request))).slice(0, 24)
    const day = new Date().toISOString().slice(0, 10)
    const key = `quota:${scope}:${ipHash}:${day}`
    const next = await kvUpdate(kv, key, (current) => {
      const used = Number(current?.n) || 0
      return used >= limit ? undefined : { n: used + 1, _exp: Date.now() + 2 * 86400 * 1000 }
    })
    return !!next && Number(next.n) <= limit
  } catch {}
  return true
}

/** 全局每日总配额：所有来源合计，防止匿名接口被批量刷写仓库。 */
async function globalDailyAllow(kv, scope, limit) {
  if (!(limit > 0)) return true
  try {
    const day = new Date().toISOString().slice(0, 10)
    const key = `quota:global:${scope}:${day}`
    const next = await kvUpdate(kv, key, (current) => {
      const used = Number(current?.n) || 0
      return used >= limit ? undefined : { n: used + 1, _exp: Date.now() + 2 * 86400 * 1000 }
    })
    return !!next && Number(next.n) <= limit
  } catch {}
  return true
}

/** 通用键前缀枚举：兼容本仓 Blob 适配层（收字符串）与 Cloudflare KV 绑定（收 { prefix }）。 */
async function kvListKeys(kv, prefix) {
  if (!kv || typeof kv.list !== 'function') return []
  try {
    const res = await kv.list(prefix)
    if (Array.isArray(res)) return res.map((k) => String(k))
    if (res && Array.isArray(res.keys)) return res.keys.map((k) => String((k && k.name) || ''))
  } catch {}
  try {
    const res = await kv.list({ prefix })
    if (Array.isArray(res)) return res.map((k) => String(k))
    if (res && Array.isArray(res.keys)) return res.keys.map((k) => String((k && k.name) || ''))
  } catch {}
  return []
}

function handlePing(request, env) {
  const device = deviceIdOf(request)
  return json({ ok: true, ts: Date.now(), identified: device ? 1 : 0 }, 200, request, env)
}

/**
 * GET /api/gh-img?u= —— 官网更新日志图片代理。
 * 仅放行 GitHub 图片/发布附件主机，限制端口与凭据，完整读入后按 CDN 缓存返回。
 */
const GH_IMG_HOSTS = new Set([
  'github.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
  'user-images.githubusercontent.com',
  'private-user-images.githubusercontent.com',
  'raw.githubusercontent.com',
  'camo.githubusercontent.com',
])
const ghImgHits = new Map()

function ghImgAllowed(u) {
  if (u.protocol !== 'https:' || u.username || u.password) return false
  if (u.port && u.port !== '443') return false
  if (!GH_IMG_HOSTS.has(u.hostname.toLowerCase())) return false
  if (u.hostname.toLowerCase() !== 'github.com') return true
  const p = u.pathname
  return p.includes('/releases/download/') || p.includes('/user-attachments/') || p.includes('/assets/') || /^\/[A-Za-z0-9-]+\.png$/.test(p)
}

function ghImgRateOk(ip) {
  const now = Date.now()
  const bucket = Math.floor(now / 60000)
  const rec = ghImgHits.get(ip)
  if (!rec || rec.bucket !== bucket) { ghImgHits.set(ip, { bucket, n: 1 }); return true }
  rec.n += 1
  return rec.n <= 120
}

async function handleGhImage(request, env, url) {
  let target
  try { target = new URL(String(url.searchParams.get('u') || '')) } catch { return json({ error: 'bad url' }, 400, request, env) }
  if (!ghImgAllowed(target)) return json({ error: 'url not allowed' }, 400, request, env)
  const ip = String(request.headers.get('cf-connecting-ip') || request.headers.get('x-real-ip') || 'unknown')
  if (!ghImgRateOk(ip)) return json({ error: 'rate limited' }, 429, request, env)
  let up
  try {
    up = await fetch(target.toString(), {
      redirect: 'follow',
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; CSH-Site/1.0)', Accept: 'image/*,*/*;q=0.8' },
    })
  } catch { return json({ error: 'upstream fetch failed' }, 502, request, env) }
  let finalUrl
  try { finalUrl = new URL(up.url) } catch { return json({ error: 'bad upstream url' }, 502, request, env) }
  if (!GH_IMG_HOSTS.has(finalUrl.hostname.toLowerCase())) return json({ error: 'redirect not allowed' }, 502, request, env)
  const type = String(up.headers.get('content-type') || '').toLowerCase()
  const ext = (target.pathname.match(/\.(png|jpe?g|webp|gif|avif|bmp)$/i) || [])[1]
  const outType = type.startsWith('image/') ? type : ext ? (ext.toLowerCase() === 'jpg' ? 'image/jpeg' : 'image/' + ext.toLowerCase()) : ''
  if (!up.ok || !outType) return json({ error: 'not an image' }, 502, request, env)
  if (Number(up.headers.get('content-length') || 0) > 20 * 1024 * 1024) return json({ error: 'too large' }, 413, request, env)
  const buf = await up.arrayBuffer()
  if (buf.byteLength > 20 * 1024 * 1024) return json({ error: 'too large' }, 413, request, env)
  return new Response(buf, {
    status: 200,
    headers: {
      'Content-Type': outType,
      'Content-Length': String(buf.byteLength),
      'Cache-Control': 'public, max-age=86400, s-maxage=604800, stale-while-revalidate=86400',
      'Access-Control-Allow-Origin': '*',
      'X-Content-Type-Options': 'nosniff',
      'X-Robots-Tag': 'noindex',
    },
  })
}

const ADM_ONLINE_WINDOW_MS = 300 * 1000

async function admOnlineDevices(kv) {
  const now = Date.now()
  const pairs = (await kvListKeys(kv, 'gate:ann:d:'))
    .map((key) => ({ key, pair: key.slice('gate:ann:d:'.length) }))
    .filter((it) => /^\d{6}$/.test(it.pair))

  const [liveRaw, regs] = await Promise.all([
    kvJson(kv, ONLINE_KEY).catch(() => null),
    Promise.all(pairs.map((it) => kvJson(kv, it.key).catch(() => null))),
  ])

  const meta = new Map()
  regs.forEach((reg, i) => {
    if (!reg || typeof reg !== 'object') return
    const pair = pairs[i].pair
    for (const [dev, v] of Object.entries(reg)) {
      const ts = Number(v && typeof v === 'object' ? v.t : v)
      if (!Number.isFinite(ts)) continue
      meta.set(dev, {
        pair,
        name: String((v && typeof v === 'object' && v.n) || '').slice(0, 32),
        ts,
      })
    }
  })

  const live = liveRaw && typeof liveRaw === 'object' ? liveRaw : {}
  const out = []
  for (const dev of new Set([...Object.keys(live), ...meta.keys()])) {
    const tsLive = Number(live[dev]) || 0
    const m = meta.get(dev)
    const ts = Math.max(tsLive, (m && m.ts) || 0)
    if (!ts || now - ts > ADM_ONLINE_WINDOW_MS) continue
    out.push({
      d: dev,
      pair: (m && m.pair) || '',
      name: (m && m.name) || '',
      ts,
      via: m && m.pair ? 'announce' : 'heartbeat',
    })
  }
  out.sort((a, b) => b.ts - a.ts)
  return out
}

/** GET /api/admin/online —— 当前可喊话的在线设备。 */
async function handleAdminOnline(request, env) {
  const sess = await admSession(request, env)
  if (!sess && !admServiceOk(request, env)) return admJson({ error: '未登录' }, 401)

  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)

  const online = await admOnlineDevices(kv)
  return admJson({ ok: true, online, window: Math.round(ADM_ONLINE_WINDOW_MS / 1000) })
}

/** POST /api/admin/shout { text, duration, from, targets } —— 向在线设备喊话。 */
async function handleAdminShout(request, env) {
  const sess = await admSession(request, env)
  if (!sess && !admServiceOk(request, env)) return admJson({ error: '未登录' }, 401)
  if (!admServiceOk(request, env) && !admSameOrigin(request)) return admJson({ error: '来源校验失败' }, 403)

  let body
  try {
    body = await request.json()
  } catch {
    return admJson({ error: '请求格式错误' }, 400)
  }

  const text = String(body?.text || '').trim()
  if (!text) return admJson({ error: '喊话内容不能为空' }, 400)
  const shoutMax = Math.max(10, Number((await settingsOf(env)).annTextMax) || ANN_TEXT_MAX)
  if (text.length > shoutMax) return admJson({ error: `喊话内容最多 ${shoutMax} 字` }, 400)

  const duration = Math.min(
    ANN_DURATION_MAX,
    Math.max(ANN_DURATION_MIN, Number(body?.duration) || ANN_DURATION_DEFAULT)
  )
  const from = String(body?.from || '').trim().slice(0, ANN_FROM_MAX) || '管理员'

  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)

  const online = await admOnlineDevices(kv)
  if (online.length === 0) return admJson({ error: '当前没有在线设备', online: 0 }, 409)

  const wanted = Array.isArray(body?.targets)
    ? new Set(body.targets.map((t) => String(t).trim()).filter(Boolean))
    : null
  const pickedAll = wanted ? online.filter((d) => wanted.has(d.d)) : online
  if (pickedAll.length === 0) return admJson({ error: '选中的设备已离线', online: online.length }, 409)

  const picked = pickedAll.filter((d) => d.pair)
  const unreachable = pickedAll.length - picked.length
  if (picked.length === 0) {
    return admJson(
      {
        error: `选中的 ${unreachable} 台设备没有开启教室喊话，收不到喊话。请在这些机器上打开「教室喊话」并填写配对码。`,
        online: online.length,
        unreachable,
      },
      409
    )
  }

  const groups = new Map()
  for (const dev of picked) {
    if (!groups.has(dev.pair)) groups.set(dev.pair, [])
    groups.get(dev.pair).push(dev.d)
  }

  const id = `adm-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`
  let delivered = 0
  const failed = []
  for (const [pair, targets] of groups) {
    const out = await announceOp(env, {
      op: 'ann-send',
      pairCode: pair,
      text,
      from,
      duration,
      id,
      targets,
      rate: false,
    })
    if (out && out.ok) delivered += Number(out.devices) || targets.length
    else failed.push({ pair, error: (out && out.error) || 'internal' })
  }

console.log(`admin: ${(sess && sess.user) || 'service'} shout ${id} delivered=${delivered} pairs=${groups.size} text=${text.slice(0, 40)}`)
  await admAudit(env, 'shout', { delivered, pairs: groups.size, text: text.slice(0, 120), duration })

  return admJson({ ok: true, id, delivered, pairs: groups.size, failed, unreachable })
}


const ADM_AUDIT_KEY = 'cfg:audit'
const ADM_AUDIT_MAX = 300

/** 记一条后台操作。只保留最近 300 条，读改写一次，够回溯就行。 */
async function admAudit(env, action, detail) {
  try {
    const kv = await gateKv()
    if (!kv) return
    const list = (await kvJson(kv, ADM_AUDIT_KEY)) || []
    const entry = {
      at: Date.now(),
      by: admUser(env),
      act: String(action || '').slice(0, 40),
      detail: detail && typeof detail === 'object' ? detail : { text: String(detail || '').slice(0, 240) },
    }
    const next = [entry].concat(Array.isArray(list) ? list : []).slice(0, ADM_AUDIT_MAX)
    await kvSave(kv, ADM_AUDIT_KEY, next)
  } catch {}
}

function admSameOriginOrFail(request) {
  return admSameOrigin(request) ? null : admJson({ error: '来源校验失败' }, 403)
}

/** GET /api/admin/settings —— 分组后的参数、生效值、出厂值、是否被改过。 */
async function handleAdminSettingsGet(request, env) {
  const sess = await admSession(request, env)
  if (!sess && !admServiceOk(request, env)) return admJson({ error: '未登录' }, 401)

  const bundle = await settingsBundle(env)
  const groups = SETTING_GROUPS.map((g) => ({
    id: g.id,
    title: g.title,
    hint: g.hint || '',
    fields: SETTING_FIELDS.filter((f) => f.group === g.id).map((f) => ({
      key: f.key,
      label: f.label,
      type: f.type,
      unit: f.unit || '',
      min: f.min,
      max: f.max,
      options: f.options || null,
      hint: f.hint || '',
      value: bundle.values[f.key],
      def: bundle.defaults[f.key],
      overridden: settingOverridden(bundle, f.key),
    })),
  }))

  let audit = []
  try {
    const kv = await gateKv()
    if (kv) audit = ((await kvJson(kv, ADM_AUDIT_KEY)) || []).slice(0, 60)
  } catch {}

  return admJson({
    ok: true,
    groups,
    audit,
    updatedAt: bundle.meta ? bundle.meta.at : 0,
    updatedBy: bundle.meta ? bundle.meta.by : '',
    overrides: Object.keys(bundle.overrides || {}).length,
  })
}

/** POST /api/admin/settings { patch: {key: value}, reset: [key] | true } */
async function handleAdminSettingsSave(request, env) {
  const sess = await admSession(request, env)
  if (!sess && !admServiceOk(request, env)) return admJson({ error: '未登录' }, 401)
  if (!admServiceOk(request, env)) {
    const originFail = admSameOriginOrFail(request)
    if (originFail) return originFail
  }

  let body
  try {
    body = await request.json()
  } catch {
    return admJson({ error: '请求格式错误' }, 400)
  }

  const kv = await gateKv()
  if (!kv) return admJson({ error: '状态存储不可用' }, 503)

  const bundle = await settingsBundle(env)
  const stored = (await kvJson(kv, SETTINGS_KEY)) || {}
  const next = Object.assign({}, stored.v && typeof stored.v === 'object' ? stored.v : {})
  const errors = {}
  const changes = []

  const patch = body && body.patch && typeof body.patch === 'object' ? body.patch : {}
  for (const key of Object.keys(patch)) {
    const field = settingField(key)
    if (!field) {
      errors[key] = '未知参数'
      continue
    }
    const out = settingCoerce(field, patch[key])
    if (!out.ok) {
      errors[key] = out.error
      continue
    }
    const before = bundle.values[key]
    if (before === out.value) continue
    changes.push({ key, label: field.label, from: before, to: out.value })
    next[key] = out.value
  }

  const reset = body && body.reset
  const resetKeys =
    reset === true ? Object.keys(next) : Array.isArray(reset) ? reset.map((k) => String(k)) : []
  for (const key of resetKeys) {
    if (!Object.prototype.hasOwnProperty.call(next, key)) continue
    const field = settingField(key)
    if (!field) continue
    const before = bundle.values[key]
    delete next[key]
    if (before !== bundle.defaults[key]) {
      changes.push({ key, label: field.label, from: before, to: bundle.defaults[key], reset: true })
    }
  }

  if (Object.keys(errors).length > 0) {
    return admJson({ error: '有参数不合法', errors }, 400)
  }
  if (changes.length === 0) {
    return admJson({ ok: true, changed: 0, message: '没有改动' })
  }

  await kvSave(kv, SETTINGS_KEY, { v: next, at: Date.now(), by: admUser(env) })
  settingsInvalidate()
  await admAudit(env, 'settings', { changes: changes.slice(0, 24) })
  console.log(`admin: ${(sess && sess.user) || 'service'} settings changed=${changes.length}`)
  return admJson({ ok: true, changed: changes.length, changes })
}

/** GET /api/admin/audit —— 最近的后台操作。 */
async function handleAdminAudit(request, env) {
  const sess = await admSession(request, env)
  if (!sess) return admJson({ error: '未登录' }, 401)
  let audit = []
  try {
    const kv = await gateKv()
    if (kv) audit = ((await kvJson(kv, ADM_AUDIT_KEY)) || []).slice(0, ADM_AUDIT_MAX)
  } catch {}
  return admJson({ ok: true, audit })
}

async function workerFetch(request, env, ctx) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders(request, env) })
    }

    const url = new URL(request.url)

    let isClientApi = url.pathname.startsWith('/api/') && !url.pathname.startsWith('/api/admin/')

    if (isClientApi) {
      try {
        const ua = request.headers.get('user-agent') || ''
        if (crawlerEngineOfUa(ua)) {
          const kv = await gateKv()
          if (await crawlerVerified(reqIp(request), ua, kv)) isClientApi = false
        }
      } catch {}
    }

    if (isClientApi) {
      ctx.waitUntil(licTouchDevice(env, request).catch(() => {}))
    }

    const preRisk = isClientApi ? riskSignalsOf(request, url) : {}
    const riskInfo = {}
    const riskCfg = isClientApi ? riskAutoBanCfg(env, await settingsOf(env)) : null
    const texture = isClientApi ? riskTextureOf(request, url) : null
    if (texture) {
      const textureNow = Date.now()
      const textureUntil = riskTextureBlocked(texture.sig, textureNow)
      if (textureUntil > textureNow) {
        return json({
          error: '检测到自动化流量，已临时全局拦截，请稍后再试',
          code: 'csh_texture_blocked',
          retryAfter: Math.max(1, Math.ceil((textureUntil - textureNow) / 1000)),
        }, 429, request, env)
      }
      riskTextureObserve(texture, reqIp(request), url.pathname, textureNow)
    }
    const uaText = String(request.headers.get('user-agent') || '').trim()
    // 蜜罐预黑名单（3 天）：无 UA 后续请求直接封禁；有 UA 时给模型分加权。
    let hpRec = null
    if (isClientApi) {
      try { const kv = await gateKv(); if (kv) hpRec = await riskHpGet(kv, reqIp(request)) } catch {}
    }
    let mlModel = null
    let mlScore = 0
    let mlSignals = {}
    let mlRepeat = null
    let mlTokens = []
    if (isClientApi && riskCfg.mlOn) {
      try {
        mlModel = await riskMlModel()
        if (mlModel) {
          const assessed = riskMlAssess(mlModel, riskMlRequestEvent(request, url))
          mlScore = assessed.p
          mlSignals = assessed.signals
          mlTokens = assessed.tokens || []
          if (riskCfg.challengeOn && texture && mlScore >= riskCfg.challengeScore && mlScore < (Number(mlModel.high) || 0.9)) {
            challengeMark(reqIp(request), mlScore)
          }
          if (mlScore >= mlModel.high) {
            mlRepeat = riskMlNote(reqIp(request), url.pathname, Date.now())
          }
        }
      } catch {}
    }
    const liveSignals = { ...preRisk, ...mlSignals }
    if (mlRepeat) liveSignals.ml_repeat = `${mlRepeat.n} 次/${mlRepeat.paths} 路径`

    // 避免正常 API 请求仅因模型波动而持续产生记录。
    const recordRisk = () => {
      if (!isClientApi) return
      ctx.waitUntil((async () => {
        const keepMl = !!mlSignals.ml_high || Object.keys(preRisk).length > 0 || Object.keys(riskInfo).length > 0
        const signals = keepMl ? liveSignals : preRisk
        if (Object.keys(signals).length || Object.keys(riskInfo).length) {
          await riskObserve(request, env, signals, riskInfo)
        }
      })())
    }

    const rep = await deviceGuard(request, env, riskInfo)
    if (rep) {
      recordRisk()
      return rep
    }

    const ipBlocked = await riskIpGuard(request, env, riskInfo, liveSignals, url, riskCfg)
    if (ipBlocked) {
      recordRisk()
      return ipBlocked
    }

    // 蜜罐预黑名单：3 天内命中过蜜罐的 IP，后续无 UA 请求直接按自动封禁逻辑处理。
    if (hpRec && !uaText && riskCfg && riskCfg.on) {
      try {
        const kv = await gateKv()
        const ip = reqIp(request)
        const ban = await riskIpBanApply(kv, env, ip, {
          reason: `honeypot-preban:${hpRec.hits}次:no-ua`,
          score: 100,
          signals: [`honeypot_hits:${hpRec.hits}`],
          src: 'honeypot',
          by: 'auto',
          cfg: riskCfg,
        })
        if (ban && !ban.skipped) {
          riskInfo.ip_banned = `${ban.reason}:${Number(ban.until) || 0}`
          if (riskCfg.deviceLink) {
            const dev = deviceIdOf(request)
            if (dev) await riskDeviceBanApply(kv, env, dev, { ip, until: ban.until, reason: `linked:${ban.reason}` }).catch(() => {})
          }
          recordRisk()
          return riskIpBanResponse(ban, request, env)
        }
      } catch {}
    }

    if (hpRec && riskCfg && riskCfg.netOn) {
      try {
        const kv2 = await gateKv()
        if (kv2) {
          const cidr = riskNetObserve(reqIp(request), 1, Date.now())
          if (cidr) {
            const netRec = await riskNetEvaluate(kv2, env, riskCfg, cidr)
            if (netRec && !netRec.skipped) {
              riskInfo.ip_banned = `preban-net:${Number(netRec.until) || 0}`
              recordRisk()
              return riskIpBanResponse(netRec, request, env)
            }
          }
        }
      } catch {}
    }

    const verdict = hpRec ? null : riskLiveVerdict(env, request, url, mlModel, mlScore, liveSignals, mlRepeat, riskCfg)
    if (verdict) {
      try {
        const kv = await gateKv()
        const ban = await riskIpBanApply(kv, env, verdict.ip, {
          reason: verdict.reason,
          score: verdict.score,
          signals: verdict.signals,
          src: 'ml',
          by: 'auto',
          cfg: riskCfg,
        })
        if (ban && !ban.skipped) {
          riskInfo.ip_banned = `${ban.reason}:${Number(ban.until) || 0}`
          if (riskCfg.deviceLink) {
            const dev = deviceIdOf(request)
            if (dev) await riskDeviceBanApply(kv, env, dev, { ip: verdict.ip, until: ban.until, reason: `linked:${verdict.reason}` }).catch(() => {})
          }
          if (mlTokens.length) {
            ctx.waitUntil(riskFeedbackAdd(kv, env, {
              ip: verdict.ip,
              path: url.pathname,
              method: request.method,
              service: riskSurfaceOf(url.pathname),
              label: 1,
              score: mlScore,
              tokens: mlTokens,
              src: 'auto',
            }).catch(() => {}))
          }
          recordRisk()
          return riskIpBanResponse(ban, request, env)
        }
      } catch {}
    }

    const gate = await licenseGuard(request, env)
    if (gate && gate.deny) return gate.deny

    const response = await routeRequest(request, env, ctx)

    // 反复撞 4xx（猜路径/猜参数）也算一个低权重信号，必须与其它因子叠加才升级。
    // 下载面/OSS 面的 401/403 另有专门含义：签名或鉴权被拒，单独计数便于分面定级。
    if (isClientApi && response) {
      const status = response.status
      if ([401, 403, 404, 405].includes(status)) riskInfo.err4xx = status
      const surface = riskSurfaceOf(url.pathname)
      if (surface === 'download' && (status === 401 || status === 403)) riskInfo.dl_sign_fail = status
      if (surface === 'oss' && (status === 401 || status === 403)) riskInfo.oss_auth_fail = status
    }
    recordRisk()

    if (!gate || !gate.headers) return response

    try {
      const merged = new Response(response.body, response)
      for (const [name, value] of Object.entries(gate.headers)) merged.headers.set(name, value)
      return merged
    } catch {
      return response
    }
}

async function routeRequest(request, env, ctx) {
    const url = new URL(request.url)

    if (url.pathname.startsWith('/api/admin/')) {
      if (url.pathname === '/api/admin/login' && request.method === 'POST') return handleAdminLogin(request, env)
      if (url.pathname === '/api/admin/logout' && request.method === 'POST') return handleAdminLogout(request, env)
      if (url.pathname === '/api/admin/session' && request.method === 'GET') return handleAdminSession(request, env)
      if (url.pathname === '/api/admin/codes' && (request.method === 'GET' || request.method === 'POST')) {
        return handleAdminCodes(request, env)
      }
      if (url.pathname === '/api/admin/code-revoke' && request.method === 'POST') {
        return handleAdminCodeRevoke(request, env)
      }
      if (url.pathname === '/api/admin/devices' && request.method === 'GET') return handleAdminDevices(request, env)
      if (url.pathname === '/api/admin/device-events' && request.method === 'GET') {
        return handleAdminDeviceEvents(request, env)
      }
      if (url.pathname === '/api/admin/ban' && request.method === 'POST') return handleAdminBan(request, env)
      if (url.pathname === '/api/admin/unban' && request.method === 'POST') return handleAdminUnban(request, env)
      if (url.pathname === '/api/admin/ip-bans' && request.method === 'GET') return handleAdminIpBans(request, env)
      if (url.pathname === '/api/admin/ip-ban' && request.method === 'POST') return handleAdminIpBan(request, env)
      if (url.pathname === '/api/admin/ip-unban' && request.method === 'POST') return handleAdminIpUnban(request, env)
      if (url.pathname === '/api/admin/online' && request.method === 'GET') return handleAdminOnline(request, env)
      if (url.pathname === '/api/admin/risk' && request.method === 'GET') return handleAdminRisk(request, env)
      if (url.pathname === '/api/admin/risk/report' && request.method === 'POST') return handleAdminRiskReport(request, env)
      if (url.pathname === '/api/admin/honeypot-hit' && request.method === 'POST') return handleAdminHoneypotHit(request, env)
      if (url.pathname === '/api/admin/honeypot-intake' && request.method === 'POST') return handleAdminHoneypotIntake(request, env)
      if (url.pathname === '/api/admin/risk/feedback/honeypot' && (request.method === 'GET' || request.method === 'POST')) {
        return handleAdminHoneypotFeedback(request, env)
      }
      if (url.pathname === '/api/admin/risk/feedback/honeypot/merge' && request.method === 'POST') {
        return handleAdminHoneypotMerge(request, env)
      }
      if (url.pathname === '/api/admin/risk/reputation' && request.method === 'GET') {
        return handleAdminReputation(request, env)
      }
      if (url.pathname === '/api/admin/risk/subnets' && request.method === 'GET') {
        return handleAdminSubnets(request, env)
      }
      if (url.pathname === '/api/admin/crawler/verify' && request.method === 'POST') return handleAdminCrawlerVerify(request, env)
      if (url.pathname === '/api/admin/crawler/ranges' && (request.method === 'GET' || request.method === 'POST')) {
        return handleAdminCrawlerRanges(request, env)
      }
      if (url.pathname === '/api/admin/risk/backfill' && (request.method === 'GET' || request.method === 'POST')) {
        return handleAdminRiskBackfill(request, env)
      }
      if (url.pathname === '/api/admin/risk/model' && (request.method === 'GET' || request.method === 'POST')) {
        return handleAdminRiskModel(request, env)
      }
      if (url.pathname === '/api/admin/risk/model/learn' && request.method === 'POST') {
        return handleAdminRiskLearn(request, env)
      }
      if (url.pathname === '/api/admin/risk/model/rollback' && request.method === 'POST') {
        return handleAdminRiskRollback(request, env)
      }
      if (url.pathname === '/api/admin/risk/feedback' && (request.method === 'GET' || request.method === 'POST')) {
        return handleAdminRiskFeedback(request, env)
      }
      if (url.pathname === '/api/admin/ip-trust' && (request.method === 'GET' || request.method === 'POST')) {
        return handleAdminIpTrust(request, env)
      }
      if (url.pathname === '/api/admin/risk/explain' && request.method === 'POST') {
        return handleAdminRiskExplain(request, env)
      }
      if (url.pathname === '/api/admin/shout' && request.method === 'POST') return handleAdminShout(request, env)
      if (url.pathname === '/api/admin/settings') {
        if (request.method === 'GET') return handleAdminSettingsGet(request, env)
        if (request.method === 'POST') return handleAdminSettingsSave(request, env)
      }
      if (url.pathname === '/api/admin/audit' && request.method === 'GET') return handleAdminAudit(request, env)
      return admJson({ error: 'Not Found' }, 404)
    }

    if (url.pathname === '/api/status' && request.method === 'GET') return handleStatus(request, env)
    if (url.pathname.startsWith('/api/challenge/')) return handleChallenge(request, env, url)
    if (url.pathname === LIC_ACTIVATE_PATH && request.method === 'POST') return handleLicenseActivate(request, env)
    if (url.pathname === '/api/ping' && (request.method === 'GET' || request.method === 'POST')) {
      return handlePing(request, env)
    }
    if (url.pathname === '/api/gh-img' && request.method === 'GET') {
      return handleGhImage(request, env, url)
    }
    if (url.pathname === '/api/submit' && request.method === 'POST') {
      return handleSubmit(request, env)
    }
    if (url.pathname === '/api/echocave' && request.method === 'POST') {
      return handleEchoCave(request, env)
    }
    if (url.pathname === '/api/feedback' && request.method === 'POST') {
      return handleFeedback(request, env)
    }
    if (url.pathname === '/api/oss-sign' && request.method === 'POST') {
      return handleOssSign(request, env, ctx)
    }
    if (url.pathname === '/api/mirror-sign' && request.method === 'GET') {
      return handleMirrorSign(request, env)
    }
    if (url.pathname === '/api/embed-sign' && request.method === 'GET') {
      return handleEmbedSign(request, env)
    }
    if (url.pathname === '/api/icon' && (request.method === 'GET' || request.method === 'HEAD')) {
      return handleIcon(request, env, ctx)
    }
    if (url.pathname === '/api/preview' && (request.method === 'GET' || request.method === 'HEAD')) {
      return handlePreview(request, env)
    }
    if (url.pathname === '/api/dl-ticket' && request.method === 'POST') {
      return handleDlTicket(request, env, ctx)
    }
    if (url.pathname === '/api/dl' && (request.method === 'GET' || request.method === 'HEAD')) {
      return handleDl(request, env)
    }
    if (url.pathname === '/api/purge' && request.method === 'POST') {
      return handlePurge(request, env)
    }

    if (url.pathname === '/api/files' && request.method === 'GET') {
      return handleFiles(request, env)
    }
    if (url.pathname === '/api/dl-stats' && request.method === 'GET') {
      return handleDlStats(request, env)
    }
    if (url.pathname === '/api/link' && request.method === 'POST') {
      return handleLink(request, env)
    }
    if (url.pathname === '/api/promote' && request.method === 'POST') {
      return handlePromote(request, env)
    }
    if (url.pathname === '/api/gc' && request.method === 'POST') {
      return handleGc(request, env)
    }
    if (url.pathname === '/api/registry-sync' && request.method === 'POST') {
      return handleRegistrySync(request, env)
    }
    if (url.pathname === '/api/dl-mode' && (request.method === 'GET' || request.method === 'POST')) {
      return handleDlMode(request, env)
    }
    if (url.pathname === '/api/oss-check' && request.method === 'GET') {
      return handleOssCheck(request, env)
    }
    if (url.pathname === '/api/announce/send' && request.method === 'POST') {
      return handleAnnounceSend(request, env)
    }
    if (url.pathname === '/api/announce/poll' && request.method === 'GET') {
      return handleAnnouncePoll(request, env)
    }
    if (url.pathname === '/api/announce/list' && request.method === 'GET') {
      return handleAnnounceList(request, env)
    }
    if (url.pathname === '/api/remote/exec' && request.method === 'POST') {
      return handleRelayExec(request, env)
    }
    if (url.pathname === '/api/remote/poll' && request.method === 'GET') {
      return handleRelayPoll(request, env)
    }
    if (url.pathname === '/api/remote/result' && request.method === 'POST') {
      return handleRelayResult(request, env)
    }
    if (url.pathname === '/api/remote/check' && request.method === 'GET') {
      return handleRelayCheck(request, env)
    }
    if (url.pathname === '/api/remote/status' && request.method === 'GET') {
      return handleRelayStatus(request, env)
    }

    return json({ error: 'Not Found' }, 404, request, env)
}

const STATUS_PROBE_MS = 45 * 1000
let statusProbeCache = null

async function statusProbes(env) {
  const now = Date.now()
  if (statusProbeCache && now - statusProbeCache.at < STATUS_PROBE_MS) return statusProbeCache.data

  const data = { oss: false, ossFiles: null, ossObjects: 0, ossProbeMs: 0, githubApi: false }
  try {
    const t0 = Date.now()
    const l = await relayListDetailed(env, '')
    data.oss = l !== null
    data.ossProbeMs = Date.now() - t0
    data.ossObjects = l ? l.objects.length : 0
    data.ossFiles = l ? l.objects.length : null
  } catch (err) {
    console.error('status oss probe error:', err && err.message)
  }
  try {
    const r = await fetch('https://api.github.com/rate_limit', {
      headers: { 'User-Agent': 'csh-status' },
    })
    data.githubApi = r.ok
  } catch {}

  statusProbeCache = { at: now, data }
  return data
}

async function handleStatus(request, env) {
  const started = Date.now()
  const kv = await gateKv()
  const out = { ok: true, time: new Date().toISOString(), runtime: 'edgeone-pages', services: {}, stats: null, lastGc: null }
  out.services.kv = false
  if (kv) {
    try {
      await kvSave(kv, KV_HB, { t: started })
      const hb = await kvJson(kv, KV_HB)
      out.services.kv = !!(hb && hb.t === started)
    } catch (err) {
      out.kvError = String((err && err.message) || err).slice(0, 160)
    }
  }
  const ossConfig = !!(env.OSS_ACCESS_KEY_ID && env.OSS_ACCESS_KEY_SECRET && env.OSS_BUCKET)
  const githubConfig = !!(env.GITHUB_TOKEN && env.GITHUB_OWNER && env.GITHUB_REPO)
  const gateOk = out.services.kv
  const missingOss = ossConfig ? [] : ['OSS_ACCESS_KEY_ID/SECRET']
  const missingGithub = githubConfig ? [] : ['GITHUB_TOKEN']
  out.services.ossConfig = ossConfig
  out.services.signConfig = !!env.SIGN_API_KEY
  out.services.githubConfig = githubConfig
  out.services.licenseConfig = !!(env.CSH_BUILD_SECRET && env.CSH_LICENSE_SECRET)
  out.services.adminConfig = admReady(env)
  out.admin = { user: admUser(env), ready: admReady(env) }
  const statusSettings = await settingsOf(env)
  out.license = {
    enforce: licEnforce(env, statusSettings),
    enforceAt: String(statusSettings.licEnforceAt || '') || null,
    buildSecret: !!env.CSH_BUILD_SECRET,
    licenseSecret: !!env.CSH_LICENSE_SECRET,
    legacyUntil: String(statusSettings.licLegacyUntil || '') || null,
  }
  out.features = [
    {
      key: 'announce', name: '教室喊话',
      ok: gateOk,
      need: gateOk ? [] : ['状态存储（Blob/KV）'],
    },
    {
      key: 'submit', name: '软件投稿',
      ok: ossConfig && gateOk,
      need: [].concat(missingOss, gateOk ? [] : ['状态存储']),
    },
    {
      key: 'ossSign', name: '投稿直传签名',
      ok: ossConfig,
      need: missingOss,
    },
    {
      key: 'echoCave', name: '回声洞提交',
      ok: githubConfig,
      need: missingGithub,
    },
    {
      key: 'feedback', name: '问题反馈',
      ok: githubConfig,
      need: missingGithub,
    },
    {
      key: 'dl', name: '下载闸门/加速',
      ok: ossConfig && !!env.SIGN_API_KEY && gateOk,
      need: [].concat(missingOss, env.SIGN_API_KEY ? [] : ['SIGN_API_KEY'], gateOk ? [] : ['状态存储']),
    },
  ]
  const probes = await statusProbes(env)
  out.services.oss = probes.oss
  out.ossProbeMs = probes.ossProbeMs
  out.ossObjectsProbed = probes.ossObjects
  out.ossFiles = probes.ossFiles
  out.services.githubApi = probes.githubApi
  try {
    const s = await registryOp(env, { op: 'stats' })
    if (s && s.ok) out.stats = { files: s.files, icons: s.icons, pending: s.pending, month: s.month, relay: s.relay, direct: s.direct }
  } catch (err) {}
  try {
    const c = await registryOp(env, { op: 'cfg-get' })
    if (c && c.cfg) out.lastGc = c.cfg.lastGc || null
  } catch (err) {}
  const relayStatus = await relayProbeStatus(env)
  out.dl = {
    mode: await dlModeWanted(env),
    relayConfigured: relayStatus !== null,
    relayStatus,
    backendReady: !!(env.OSS_BUCKET && env.OSS_ACCESS_KEY_ID && env.OSS_ACCESS_KEY_SECRET),
  }
  const checks = [out.services.kv, out.services.oss, out.services.githubApi]
  out.ok = checks.every(Boolean)
  out.ms = Date.now() - started
  return json(out, out.ok ? 200 : 503, request, env)
}

const ENV_DEFAULTS = {
  ALLOWED_ORIGIN: '*',
  GITHUB_OWNER: 'c1201y',
  GITHUB_REPO: 'classsoftwarehub',
  GITHUB_BRANCH: 'main',
  OSS_BUCKET: 'classsoftwarehub',
  OSS_REGION: 'cn-shanghai',
  OSS_ENDPOINT: 'oss-cn-shanghai.aliyuncs.com',
  OSS_PUBLIC_BASE: 'https://classsoftwarehub.oss-cn-shanghai.aliyuncs.com',
  OSS_PREFIX: 'upload',
  DL_MODE: 'auto',
  DL_DAILY_LIMIT: '25',
  DL_DIRECT_MONTHLY_GB: '0',
  DL_RELAY_MONTHLY_GB: '0',
  GC_ORPHAN_MINUTES: '15',
  GC_STALE_RECORD_HOURS: '24',
  SUBMIT_REQUIRE_SOURCE: 'true',
  SUBMIT_MAX_PER_DAY: '6',
  SUBMIT_MAX_PENDING: '3',
  CSH_LIC_ENFORCE: 'false',
  CSH_LIC_ENFORCE_AT: '2026-12-02T00:00:00Z',
  CSH_LICENSE_DAYS: '365',
  CSH_OFFICIAL_TOKEN_DAYS: '30',
  CSH_LIC_LEGACY_UNTIL: '',
  CSH_LIC_BROWSER_ORIGINS: 'classsoftwarehub.cn,www.classsoftwarehub.cn',
  CSH_LIC_TRY_PER_DAY: '30',
  // 管理后台：密码必须由控制台提供，代码里不留默认值
  CSH_ADMIN_USER: 'admin',
}

export async function onRequest(context) {
  const env = Object.assign({}, ENV_DEFAULTS, context.env || {})
  DEVICE_KEY_MODE = String(env.CSH_DEVICE_KEY || 'device').toLowerCase() === 'did' ? 'did' : 'device'
  const kv = await gateKv()
  env.DL_GATE = makeGate(kv)
  const ctx = {
    waitUntil(p) {
      if (context.waitUntil) context.waitUntil(Promise.resolve(p).catch(() => {}))
    },
  }
  const req = context.request
  try {
    if (kv && req.method === 'POST') {
      const u = new URL(req.url)
      if (u.pathname === '/api/dl-ticket' || u.pathname === '/api/oss-sign' || u.pathname === '/api/submit') {
        const cfg = (await kvJson(kv, KV_CFG)) || {}
        const last = (cfg.lastGc && Number(cfg.lastGc.at)) || 0
        if (Date.now() - last > 5 * 60 * 1000) {
          cfg.lastGc = { at: Date.now(), lazy: true }
          await kvSave(kv, KV_CFG, cfg)
          ctx.waitUntil(runGc(env, { dry: false }).catch(() => {}))
        }
      }
    }
  } catch (err) {}
  const started = Date.now()
  const url0 = new URL(req.url)
  const h = req.headers
  const rid = h.get('eo-request-id') || h.get('x-request-id') ||
    (globalThis.crypto && crypto.randomUUID ? crypto.randomUUID() : String(started))
  const base = {
    rid,
    m: req.method,
    p: logPath(url0.pathname),
    ip: h.get('eo-connecting-ip') || h.get('true-client-ip') || h.get('x-real-ip') || '',
    cty: h.get('eo-country') || h.get('x-eo-country') || '',
    ua: (h.get('user-agent') || '').slice(0, 300),
    ref: (h.get('referer') || '').slice(0, 300),
  }
  // ECS 适配层会自己记一条带真实 IP 的请求日志；这里关掉，避免同一请求出两行。
  const reqLog = String(env.CSH_EDGE_REQLOG ?? '1') !== '0'
  try {
    const res = await workerFetch(req, env, ctx)
    const sample = rid ? rid.charCodeAt(rid.length - 1) % 10 === 0 : true
    if (reqLog && (url0.pathname.startsWith('/api/') || res.status >= 400 || sample)) {
      const lvl = res.status >= 500 ? 'error' : res.status >= 400 ? 'warn' : 'info'
      edgeLog(lvl, 'req', { ...base, st: res.status, ms: Date.now() - started })
    }
    return res
  } catch (err) {
    if (reqLog) {
      edgeLog('error', 'req-error', {
        ...base,
        st: 500,
        ms: Date.now() - started,
        err: String((err && err.message) || err).slice(0, 500),
      })
    }
    throw err
  }
}

export { collectOssKeys, gcMinutesForKey, normalizePreviewUrl, normalizePreviews, ossKeyOfUrl, previewHeadCheck, previewKeyOk, previewDimensionsOf, previewDimensionsOk }
