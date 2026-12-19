// 本地回归：配对码中继 /api/remote/*
import { onRequest } from '../functions/api/[[default]].js'

const store = new Map()
globalThis.CSH_STATE = {
  async get(key) { return store.has(key) ? store.get(key) : null },
  async put(key, value) { store.set(key, String(value)) },
  async delete(key) { store.delete(key) },
  async list(prefix) { return [...store.keys()].filter((k) => k.startsWith(prefix)) },
}
const env = {
  CSH_LIC_ENFORCE: 'false',
  CSH_RISK_ML_ON: '0',
  CSH_RISK_AUTOBAN: '0',
}
const base = 'https://api.classsoftwarehub.cn'
const devId = 'a51b1e8577592a11dae14078fc407361'
const pairCode = '441169'
let failed = 0
function check(name, ok, extra) {
  if (!ok) { failed++; console.log('FAIL ', name, extra || '') }
  else console.log('PASS ', name)
}
async function req(method, path, body, headers) {
  const h = Object.assign({ 'x-csh-device': devId, 'content-type': 'application/json', 'user-agent': 'ClassSoftwareHub-Android/teacher-test' }, headers || {})
  const r = await onRequest({ request: new Request(base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) }), env, waitUntil() {} })
  let j = null
  try { j = await r.json() } catch {}
  return { status: r.status, body: j }
}
// 1. 没有设备时 exec 返回 no_device
let r = await req('POST', '/api/remote/exec', { pairCode, action: 'ping' })
check('无设备 exec 403 no_device', r.status === 403 && r.body && r.body.error === 'no_device', JSON.stringify(r))
// 2. 设备 poll 建立绑定，无任务返回 204
r = await req('GET', `/api/remote/poll?pairCode=${pairCode}&deviceId=${devId}`)
check('poll 无任务 204', r.status === 204, JSON.stringify(r))
// 3. exec 排入任务
r = await req('POST', '/api/remote/exec', { pairCode, action: 'announce', text: '测试', duration: 15 })
const jobId = r.body && r.body.id
check('exec 返回 id', r.status === 200 && !!jobId, JSON.stringify(r))
// 4. poll 取到任务
r = await req('GET', `/api/remote/poll?pairCode=${pairCode}&deviceId=${devId}`)
check('poll 返回 job', r.status === 200 && r.body && r.body.job && r.body.job.action === 'announce' && r.body.job.text === '测试', JSON.stringify(r))
// 5. 另一设备 poll 拿不到这个任务（takenBy 隔离）
r = await req('GET', `/api/remote/poll?pairCode=${pairCode}&deviceId=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb`)
check('其他设备 poll 无任务', r.status === 204, JSON.stringify(r))
// 6. 设备回报结果
r = await req('POST', '/api/remote/result', { pairCode, id: jobId, deviceId: devId, ok: true, result: '已喊话' })
check('result 接受', r.status === 200 && r.body.ok === true, JSON.stringify(r))
// 7. check 查到结果
r = await req('GET', `/api/remote/check?pairCode=${pairCode}&id=${jobId}`)
check('check 返回结果', r.status === 200 && r.body.done === true && r.body.result === '已喊话', JSON.stringify(r))
// 8. status 在线数
r = await req('GET', `/api/remote/status?pairCode=${pairCode}`)
check('status 在线 2（含被拒设备）', r.status === 200 && r.body.online === 2, JSON.stringify(r))
// 9. 参数校验
r = await req('POST', '/api/remote/exec', { pairCode: 'abc', action: 'ping' })
check('bad pairCode 400', r.status === 400, JSON.stringify(r))
console.log(failed ? `失败 ${failed} 项` : '全部通过')
process.exit(failed ? 1 : 0)