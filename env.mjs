// 读取 KEY=VALUE 形式的 env 文件，不依赖 dotenv。
//
// 规则与 systemd EnvironmentFile 接近：
//   - 支持 # 注释与空行；
//   - 支持单引号 / 双引号包裹的值；
//   - 支持可选的 export 前缀；
//   - 已存在的 process.env 优先，方便临时覆盖排查。
import fs from 'node:fs'

function unquote(value) {
  const text = value.trim()
  if (text.length >= 2) {
    const first = text[0]
    const last = text[text.length - 1]
    if (first === '"' && last === '"') {
      return text.slice(1, -1).replace(/\\n/g, '\n').replace(/\\r/g, '\r').replace(/\\t/g, '\t').replace(/\\"/g, '"').replace(/\\\\/g, '\\')
    }
    if (first === "'" && last === "'") return text.slice(1, -1)
  }
  return text
}

export function parseEnvFile(text) {
  const out = {}
  for (const rawLine of String(text).split(/\r?\n/)) {
    let line = rawLine.trim()
    if (!line || line.startsWith('#')) continue
    if (line.startsWith('export ')) line = line.slice(7).trim()
    const eq = line.indexOf('=')
    if (eq <= 0) continue
    const key = line.slice(0, eq).trim()
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue
    out[key] = unquote(line.slice(eq + 1))
  }
  return out
}

export function loadEnvFile(file) {
  if (!file) return {}
  let text
  try {
    text = fs.readFileSync(file, 'utf8')
  } catch (err) {
    if (err && (err.code === 'ENOENT' || err.code === 'EACCES')) return {}
    throw err
  }
  const parsed = parseEnvFile(text)
  for (const [key, value] of Object.entries(parsed)) {
    if (process.env[key] === undefined) process.env[key] = value
  }
  return parsed
}
