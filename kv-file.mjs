// 文件版 KV：给 csh-api 的 CSH_STATE 提供一个与 EdgeOne Blob 同形的
// get / put / delete / list 接口。
//
// 设计取舍：
//   - 单进程、单实例部署；写操作串行化，避免 gate:files 这类整表 JSON 的
//     并发读改写互相覆盖。
//   - 每个 key 编码成一段安全路径；不做哈希，便于运维直接看出存了哪些键。
//   - 写入使用临时文件 + rename，进程崩溃不会留下半截 JSON。
import fs from 'node:fs/promises'
import path from 'node:path'
import crypto from 'node:crypto'

function encodeSegment(segment) {
  // encodeURIComponent 不会转义 "." / ".."，需要单独处理，防止路径穿越。
  return encodeURIComponent(segment).replace(/^\.+$/, (s) => s.replace(/\./g, '%2E'))
}

function decodeSegment(segment) {
  try {
    return decodeURIComponent(segment)
  } catch {
    return segment
  }
}

function keyToRelative(key) {
  const parts = String(key).split('/')
  if (parts.length === 0) return '_'
  return parts.map(encodeSegment).join(path.sep)
}

function relativeToKey(relative) {
  return relative.split(path.sep).map(decodeSegment).join('/')
}

export function createFileKv(rootDir) {
  const root = path.resolve(rootDir)
  let writeChain = Promise.resolve()

  async function filePath(key) {
    return path.join(root, keyToRelative(key))
  }

  async function get(key) {
    try {
      return await fs.readFile(await filePath(key), 'utf8')
    } catch (err) {
      if (err && err.code === 'ENOENT') return null
      throw err
    }
  }

  async function put(key, value) {
    const target = await filePath(key)
    const run = async () => {
      await fs.mkdir(path.dirname(target), { recursive: true })
      const tmp = `${target}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`
      const handle = await fs.open(tmp, 'w', 0o600)
      try {
        await handle.writeFile(String(value), 'utf8')
        await handle.sync()
      } finally {
        await handle.close()
      }
      await fs.rename(tmp, target)
    }
    const task = writeChain.then(run, run)
    // 即使本次写失败，也不能让后续写永远挂在 rejected 链上。
    writeChain = task.catch(() => {})
    return task
  }

  async function del(key) {
    const target = await filePath(key)
    const run = async () => {
      try {
        await fs.unlink(target)
      } catch (err) {
        if (!err || err.code !== 'ENOENT') throw err
      }
    }
    const task = writeChain.then(run, run)
    writeChain = task.catch(() => {})
    return task
  }

  async function list(prefix) {
    const wanted = String(prefix || '')
    const found = []
    async function walk(dir, relative) {
      let entries
      try {
        entries = await fs.readdir(dir, { withFileTypes: true })
      } catch (err) {
        if (err && err.code === 'ENOENT') return
        throw err
      }
      for (const entry of entries) {
        const nextRelative = relative ? path.join(relative, entry.name) : entry.name
        if (entry.isDirectory()) {
          await walk(path.join(dir, entry.name), nextRelative)
        } else if (entry.isFile() && !entry.name.includes('.tmp-')) {
          const key = relativeToKey(nextRelative)
          if (key.startsWith(wanted)) found.push(key)
        }
      }
    }
    await walk(root, '')
    return found
  }

  return { get, put, delete: del, list }
}
