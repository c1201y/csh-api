// 预览图生命周期回归测试：纯函数 + 真实 onRequest，仅使用内存状态和 mock fetch。
import {
  collectOssKeys,
  gcMinutesForKey,
  normalizePreviewUrl,
  normalizePreviews,
  onRequest,
  ossKeyOfUrl,
  previewHeadCheck,
  previewKeyOk,
  previewDimensionsOf,
  previewDimensionsOk,
} from '../functions/api/%5B%5Bdefault%5D%5D.js'

const MAX = 5 * 1024 * 1024
const ORIGIN = 'https://api.classsoftwarehub.cn'
const previewUrl = (key) => `${ORIGIN}/api/preview?k=${encodeURIComponent(key)}`
const store = new Map()
globalThis.CSH_STATE = {
  async get(key) { return store.has(key) ? store.get(key) : null },
  async put(key, value) { store.set(key, String(value)) },
  async delete(key) { store.delete(key) },
  async list(prefix) { return [...store.keys()].filter((key) => key.startsWith(prefix)) },
}

const env = {
  CSH_EDGE_REQLOG: '0',
  CSH_LICENSE_SECRET: 'test-license-secret',
  CSH_BUILD_SECRET: 'test-build-secret',
  CSH_LIC_ENFORCE: 'false',
  CSH_LIC_ENFORCE_AT: '',
  OSS_ACCESS_KEY_ID: 'test-access-key',
  OSS_ACCESS_KEY_SECRET: 'test-secret',
  OSS_BUCKET: 'test-bucket',
  OSS_REGION: 'cn-shanghai',
  OSS_ENDPOINT: 'oss-cn-shanghai.aliyuncs.com',
  GITHUB_TOKEN: 'test-github-token',
  GITHUB_OWNER: 'test-owner',
  GITHUB_REPO: 'test-repo',
  SUBMIT_REQUIRE_SOURCE: 'false',
  SUBMIT_MAX_PENDING: '0',
  SUBMIT_MAX_PER_DAY: '100',
  SIGN_PER_IP_PER_DAY: '100',
  SIGN_GLOBAL_PER_DAY: '1000',
}

let failed = 0
const pending = []
function log(name, ok, extra) {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`)
  if (!ok) failed++
}
async function flush() { await Promise.allSettled(pending.splice(0)) }
async function call(path, { method = 'GET', body, headers = {} } = {}) {
  const init = { method, headers: { origin: ORIGIN, ...headers } }
  if (body !== undefined) {
    init.headers['content-type'] = 'application/json'
    init.body = JSON.stringify(body)
  }
  const response = await onRequest({
    request: new Request(ORIGIN + path, init),
    env,
    waitUntil(p) { pending.push(p) },
  })
  await flush()
  return response
}
async function jsonOf(response) {
  const text = await response.text()
  try { return { status: response.status, data: JSON.parse(text) } }
  catch { return { status: response.status, data: text } }
}

// ── URL / schema ──────────────────────────────────────────────────────
const five = Array.from({ length: 5 }, (_, i) => previewUrl(`preview/test/${i}.png`))
const accepted = normalizePreviews(five)
log('五个预览图被接受', accepted.ok && accepted.value.length === 5)
log('六个预览图被拒绝', !normalizePreviews([...five, previewUrl('preview/test/6.png')]).ok)
log('旧记录缺少 previews 保持兼容', normalizePreviews(undefined).value === null)
log('空预览图数组被接受', normalizePreviews([]).ok && normalizePreviews([]).value.length === 0)
log('非数组预览图被拒绝', !normalizePreviews('preview/test/a.png').ok)
log('空字符串预览图被拒绝', !normalizePreviews(['']).ok)

const canonical = previewUrl('preview/test/a.png')
const normalized = normalizePreviewUrl(`  ${canonical.replace(/%2F/g, '/')}  `)
log('预览 URL 归一化为固定 API 源站', normalized === canonical, normalized)
const unsafeUrls = [
  'https://evil.example/api/preview?k=preview/test/a.png',
  'http://api.classsoftwarehub.cn/api/preview?k=preview/test/a.png',
  'oss://preview/test/a.png',
  `${ORIGIN}/api/icon?k=preview/test/a.png`,
  `${ORIGIN}/api/dl?k=preview/test/a.png`,
  'data:image/png;base64,AAAA',
  'javascript:alert(1)',
  'ms-windows-store://pdp/test',
  previewUrl('preview/../secret.png'),
  previewUrl('preview/test/a%00.png'),
  `${canonical}&extra=1`,
  `${canonical}#fragment`,
]
log('外部/任意协议/不安全预览 URL 全部拒绝',
  unsafeUrls.every((value) => !normalizePreviewUrl(value)),
  unsafeUrls.filter((value) => normalizePreviewUrl(value)).join(', '))
log('预览 URL 解析拒绝外部源站和 fragment',
  !ossKeyOfUrl(unsafeUrls[0]) && !ossKeyOfUrl(`${canonical}#fragment`))
log('重复预览图归一化去重', normalizePreviews([canonical, canonical.replace(/%2F/g, '/')]).value.length === 1)

const collected = collectOssKeys({
  icon: `${ORIGIN}/api/icon?k=icon/test/a.png`,
  downloads: [{ url: 'oss://upload/test/a.zip' }],
  previews: [canonical],
})
log('托管引用收集包含预览图且保留图标/下载项',
  collected.includes('preview/test/a.png') && collected.includes('icon/test/a.png') && collected.includes('upload/test/a.zip'))

// ── key / HEAD size validation ────────────────────────────────────────
const badKeys = ['', 'icon/test/a.png', 'upload/test/a.zip', 'preview/', 'preview/../a.png',
  'preview//a.png', 'preview/test/a%2epng', 'preview/test/a\\b.png', 'preview/test/a?b.png', 'preview/test/a\u0000.png']
log('预览对象键严格限制', badKeys.every((key) => !previewKeyOk(key)) && previewKeyOk('preview/test/a.png'))

const pngHeader = (w, h) => new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 0, 0, 0, 1,
  (w >>> 24) & 255, (w >>> 16) & 255, (w >>> 8) & 255, w & 255,
  (h >>> 24) & 255, (h >>> 16) & 255, (h >>> 8) & 255, h & 255,
])
log('预览尺寸解析正确', previewDimensionsOf(pngHeader(1920, 1080)).width === 1920 &&
  previewDimensionsOf(pngHeader(1920, 1080)).height === 1080)
log('预览尺寸超限被拒绝', previewDimensionsOf(pngHeader(9000, 100)).width === 9000 &&
  previewDimensionsOk(pngHeader(9000, 100)).ok === false)
log('预览总像素超限被拒绝', previewDimensionsOk(pngHeader(8000, 6000)).ok === false)
log('HEAD 实际/登记大小恰好 5 MiB 被接受',
  previewHeadCheck({ 'content-length': String(MAX) }, { size: MAX }).ok)
log('HEAD 实际大小超 5 MiB 被拒绝且可清理',
  !previewHeadCheck({ 'content-length': String(MAX + 1) }, { size: MAX + 1 }).ok &&
  previewHeadCheck({ 'content-length': String(MAX + 1) }, { size: MAX + 1 }).purge)
log('HEAD 登记大小超 5 MiB 被拒绝且可清理',
  previewHeadCheck({ 'content-length': '10' }, { size: MAX + 1 }).purge)
log('HEAD 实际大于登记值被拒绝且可清理',
  previewHeadCheck({ 'content-length': '11' }, { size: 10 }).purge)
log('HEAD 缺失/非有限 Content-Length 失败关闭且不误删',
  [undefined, '', 'NaN', 'Infinity'].every((value) => {
    const checked = previewHeadCheck({ 'content-length': value }, { size: 10 })
    return !checked.ok && checked.purge === false
  }))

// ── signing ───────────────────────────────────────────────────────────
const signed = await jsonOf(await call('/api/oss-sign', {
  method: 'POST',
  body: { purpose: 'preview', size: MAX, contentType: 'image/png', name: 'a.png', fp: 'preview-test-device' },
}))
await flush()
const registry = JSON.parse(store.get('gate:files') || '{}')
const signedRecord = signed.data.key && registry[signed.data.key]
log('预览签名恰好 5 MiB 成功并使用 preview/ 前缀',
  signed.status === 200 && signed.data.maxBytes === MAX && signed.data.key.startsWith('preview/'))
log('预览签名登记 origin=preview', !!signedRecord && signedRecord.origin === 'preview' && signedRecord.size === MAX)
log('预览图未提交回收时间固定为 15 分钟', signed.data.orphanMinutes === 15)
log('管理员调大回收时间也不能延长预览图 TTL',
  gcMinutesForKey('preview/2026/11/a.png', 120) === 15)
log('管理员调小回收时间会提前清理预览图',
  gcMinutesForKey('preview/2026/11/a.png', 5) === 5)
log('普通附件仍使用全局回收时间',
  gcMinutesForKey('upload/2026/11/a.zip', 120) === 120)
const overSigned = await jsonOf(await call('/api/oss-sign', {
  method: 'POST',
  body: { purpose: 'preview', size: MAX + 1, contentType: 'image/png', name: 'a.png' },
}))
log('预览签名超 5 MiB 一字节被拒绝', overSigned.status === 413)
for (const contentType of ['image/svg+xml', 'text/html']) {
  const rejected = await jsonOf(await call('/api/oss-sign', {
    method: 'POST',
    body: { purpose: 'preview', size: 10, contentType, name: 'a.png' },
  }))
  log(`预览签名拒绝 ${contentType}`, rejected.status === 415)
}

// ── read route restrictions ───────────────────────────────────────────
const realFetch = globalThis.fetch
let forbiddenFetchCalls = 0
globalThis.fetch = async () => { forbiddenFetchCalls++; throw new Error('must not fetch') }
const restricted = [
  '/api/preview?k=icon/test/a.png',
  '/api/preview?k=upload/test/a.zip',
  '/api/preview?k=preview/../a.png',
  '/api/preview?k=preview/test/a%00.png',
  `/api/preview?k=${encodeURIComponent(canonicalKeyForRestriction())}`,
  '/api/preview?k=preview%2Ftest%2Fa.png&extra=1',
]
function canonicalKeyForRestriction() { return 'preview/test/a%2epng' }
const restrictionResults = []
const restrictionBodies = []
for (const path of restricted) {
  const response = await call(path)
  restrictionResults.push(response.status)
  restrictionBodies.push(await response.text())
}
log('读取路由在对象键/查询不合法时不访问 OSS',
  restrictionResults.every((status) => status === 400) && forbiddenFetchCalls === 0,
  `statuses=${restrictionResults.join(',')} calls=${forbiddenFetchCalls} bodies=${restrictionBodies.join(' | ').slice(0, 240)}`)
globalThis.fetch = realFetch

// ── public GET / HEAD / Range and magic bytes ─────────────────────────
const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 1, 2, 3, 4, 5, 6, 7])
const objects = new Map([
  ['preview/test/valid.png', png],
  ['preview/test/photo.jpg', new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3, 4, 5, 6, 7, 8])],
  ['preview/test/anim.gif', new Uint8Array([0x47,0x49,0x46,0x38,0x39,0x61,1,0,1,0,0,0,0])],
  ['preview/test/image.webp', new Uint8Array([0x52, 0x49, 0x46, 0x46, 1, 2, 3, 4, 0x57, 0x45, 0x42, 0x50])],
  ['preview/test/image.bmp', new TextEncoder().encode('BM-test-data')],
  ['preview/test/icon.ico', new Uint8Array([0, 0, 1, 0, 1, 2, 3, 4, 5, 6, 7, 8])],
  ['preview/test/spoof.png', new TextEncoder().encode('<html>not an image</html>')],
  ['preview/test/vector.svg', new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"></svg>')],
  ['preview/test/large.png', new Uint8Array(MAX + 1)],
])
globalThis.fetch = async (input, init = {}) => {
  const url = new URL(String(input))
  if (url.hostname !== 'test-bucket.oss-cn-shanghai.aliyuncs.com') throw new Error(`unexpected fetch ${url.hostname}`)
  const key = decodeURIComponent(url.pathname.slice(1))
  if (key === 'preview/test/chunked.png') {
    const body = new ReadableStream({
      start(controller) {
        controller.enqueue(png)
        controller.enqueue(new Uint8Array(MAX))
        controller.close()
      },
    })
    return new Response(body, { status: 200, headers: { 'content-type': 'application/octet-stream' } })
  }
  const bytes = objects.get(key)
  if (!bytes) return new Response(null, { status: 404 })
  const method = String(init.method || 'GET').toUpperCase()
  const headers = { 'content-type': 'text/html' }
  if (method === 'HEAD') {
    headers['content-length'] = String(bytes.length)
    return new Response(null, { status: 200, headers })
  }
  const range = new Headers(init.headers).get('range')
  if (range) {
    const match = /^bytes=(\d+)-(\d*)$/.exec(range)
    const start = Number(match[1])
    const end = match[2] ? Math.min(Number(match[2]), bytes.length - 1) : bytes.length - 1
    const body = bytes.slice(start, end + 1)
    headers['content-length'] = String(body.length)
    headers['content-range'] = `bytes ${start}-${end}/${bytes.length}`
    return new Response(body, { status: 206, headers })
  }
  headers['content-length'] = String(bytes.length)
  return new Response(bytes, { status: 200, headers })
}

const read = await call(`/api/preview?k=${encodeURIComponent('preview/test/valid.png')}`)
const readBytes = new Uint8Array(await read.arrayBuffer())
log('公开 GET 返回嗅探后的 PNG 与安全/缓存头',
  read.status === 200 && read.headers.get('content-type') === 'image/png' &&
  read.headers.get('x-content-type-options') === 'nosniff' &&
  read.headers.get('content-security-policy') === "default-src 'none'; sandbox" &&
  read.headers.get('access-control-allow-origin') === '*' &&
  read.headers.get('cache-control').includes('immutable'))
log('公开读取不暴露签名 OSS URL',
  Buffer.from(readBytes).equals(Buffer.from(png)) &&
  ![...read.headers].some(([name, value]) => /x-oss-signature|aliyuncs\.com/i.test(name + value)))
for (const [key, type] of [
  ['preview/test/photo.jpg', 'image/jpeg'],
  ['preview/test/anim.gif', 'image/gif'],
  ['preview/test/image.webp', 'image/webp'],
  ['preview/test/image.bmp', 'image/bmp'],
]) {
  const response = await call(`/api/preview?k=${encodeURIComponent(key)}`)
  await response.arrayBuffer()
  log(`公开读取支持 ${type}`, response.status === 200 && response.headers.get('content-type') === type)
}
const ico = await jsonOf(await call(`/api/preview?k=${encodeURIComponent('preview/test/icon.ico')}`))
log('公开预览读取不放宽到 ICO', ico.status === 415)
for (const key of ['preview/test/spoof.png', 'preview/test/vector.svg']) {
  const rejected = await jsonOf(await call(`/api/preview?k=${encodeURIComponent(key)}`))
  log(`公开读取拒绝伪装/非栅格图片 ${key}`, rejected.status === 415)
}
const head = await call(`/api/preview?k=${encodeURIComponent('preview/test/valid.png')}`, { method: 'HEAD' })
log('公开 HEAD 校验魔数并返回图片元数据',
  head.status === 200 && head.body === null && head.headers.get('content-type') === 'image/png' &&
  head.headers.get('content-length') === String(png.length))
const range = await call(`/api/preview?k=${encodeURIComponent('preview/test/valid.png')}`, { headers: { range: 'bytes=4-7' } })
const rangeBytes = new Uint8Array(await range.arrayBuffer())
log('公开 Range 中继保留 206 与区间正文',
  range.status === 206 && range.headers.get('content-range') === `bytes 4-7/${png.length}` &&
  Buffer.from(rangeBytes).equals(Buffer.from(png.slice(4, 8))))
const large = await jsonOf(await call(`/api/preview?k=${encodeURIComponent('preview/test/large.png')}`))
log('公开读取拒绝超 5 MiB 对象', large.status === 413)
const chunked = await call(`/api/preview?k=${encodeURIComponent('preview/test/chunked.png')}`)
let streamCapped = false
try { await chunked.arrayBuffer() } catch { streamCapped = true }
log('无 Content-Length 的流式读取也被 5 MiB 上限截断', chunked.status === 413 || (chunked.status === 200 && streamCapped))

// ── submission persistence and backward compatibility ────────────────
const submitKey = 'preview/test/submit.png'
objects.set(submitKey, png)
const files = JSON.parse(store.get('gate:files') || '{}')
files[submitKey] = { key: submitKey, size: png.length, origin: 'preview', claimed: 0, deleted: 0, ts: Date.now() }
store.set('gate:files', JSON.stringify(files))
let submittedContent = null
globalThis.fetch = async (input, init = {}) => {
  const url = new URL(String(input))
  const method = String(init.method || 'GET').toUpperCase()
  if (url.hostname === 'api.github.com' && url.pathname.includes('/search/issues')) {
    return Response.json({ total_count: 0 })
  }
  if (url.hostname === 'api.github.com' && method === 'GET') {
    return new Response(null, { status: 404 })
  }
  if (url.hostname === 'api.github.com' && method === 'PUT') {
    const payload = JSON.parse(init.body)
    submittedContent = JSON.parse(Buffer.from(payload.content, 'base64').toString('utf8'))
    return Response.json({ content: { path: 'submissions/test.json' } }, { status: 201 })
  }
  if (url.hostname === 'test-bucket.oss-cn-shanghai.aliyuncs.com' && method === 'HEAD') {
    return new Response(null, { status: 200, headers: { 'content-length': String(png.length) } })
  }
  throw new Error(`unexpected submit fetch ${method} ${url.host}`)
}
const baseSubmission = {
  name: 'Preview Test', category: 'utility', tagline: 'test', description: 'test',
  downloads: [], _设备: 'preview-submit-device',
}
const submitted = await jsonOf(await call('/api/submit', {
  method: 'POST',
  body: { ...baseSubmission, id: 'preview-test', previews: [` ${previewUrl(submitKey).replace(/%2F/g, '/')} `] },
}))
log('投稿校验预览 HEAD 并把规范化 URL 持久化到 fileContent',
  submitted.status === 200 && JSON.stringify(submittedContent.previews) === JSON.stringify([previewUrl(submitKey)]),
  `status=${submitted.status}`)
const legacy = await jsonOf(await call('/api/submit', {
  method: 'POST',
  body: { ...baseSubmission, id: 'preview-legacy', _设备: 'preview-legacy-device' },
}))
log('无预览图的旧式投稿不新增 previews 字段',
  legacy.status === 200 && submittedContent && !Object.prototype.hasOwnProperty.call(submittedContent, 'previews'),
  `status=${legacy.status}`)
globalThis.fetch = realFetch

console.log(failed ? `\n${failed} 项失败` : '\n全部通过')
process.exitCode = failed ? 1 : 0
