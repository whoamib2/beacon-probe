import http from 'node:http'
import https from 'node:https'
import crypto from 'node:crypto'
import { runProbe } from '../../beacon-oci/downlog-work/src/server/checks'

const PORT = Number(process.env.PORT || 4080)
const SECRET = process.env.PROBE_SECRET || ''
const PROBE_ID = process.env.PROBE_ID || 'probe'
const NAME = process.env.PROBE_NAME || PROBE_ID
const REGION = process.env.PROBE_REGION || ''
const PING = process.env.PROBE_PING === '1'
const started = Date.now()
const SUPPORTED = new Set(['http', 'tcp', 'ping'])
let active = 0
const MAX_ACTIVE = 40

function send(res: http.ServerResponse, code: number, body: unknown) {
  const text = JSON.stringify(body)
  res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store', 'content-length': Buffer.byteLength(text) })
  res.end(text)
}

function authorized(req: http.IncomingMessage): boolean {
  if (!SECRET || SECRET.length < 16) return false
  const header = String(req.headers.authorization || '')
  const m = /^Bearer\s+(.+)$/i.exec(header)
  if (!m) return false
  const a = crypto.createHash('sha256').update(m[1].trim()).digest()
  const b = crypto.createHash('sha256').update(SECRET).digest()
  return crypto.timingSafeEqual(a, b)
}

function readBody(req: http.IncomingMessage, max = 64 * 1024): Promise<string> {
  return new Promise((resolve, reject) => {
    let size = 0
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => {
      size += c.length
      if (size > max) { reject(new Error('Body too large')); req.destroy(); return }
      chunks.push(c)
    })
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}

function egressIp(): Promise<string | null> {
  return new Promise((resolve) => {
    const req = https.get('https://api.ipify.org?format=json', { timeout: 8000 }, (res) => {
      let data = ''
      res.on('data', (c) => { data += c })
      res.on('end', () => { try { resolve(JSON.parse(data).ip || null) } catch { resolve(null) } })
    })
    req.on('timeout', () => req.destroy())
    req.on('error', () => resolve(null))
  })
}

const meta = () => ({ probeId: PROBE_ID, name: NAME, region: REGION })

const server = http.createServer(async (req, res) => {
  const url = (req.url || '/').split('?')[0]
  try {
    if (req.method === 'GET' && (url === '/health' || url === '/')) {
      return send(res, 200, { ok: true, ...meta(), uptimeSec: Math.round((Date.now() - started) / 1000), ping: PING, version: 1 })
    }
    if (req.method === 'GET' && url === '/egress') {
      if (!authorized(req)) return send(res, 401, { error: 'unauthorized' })
      return send(res, 200, { ...meta(), ip: await egressIp() })
    }
    if (req.method === 'POST' && url === '/probe') {
      if (!authorized(req)) return send(res, 401, { error: 'unauthorized' })
      if (active >= MAX_ACTIVE) return send(res, 503, { error: 'busy' })
      let input: any
      try { input = JSON.parse(await readBody(req)) } catch { return send(res, 400, { error: 'invalid json' }) }
      const type = String(input?.type || '')
      const target = String(input?.target || '')
      const timeoutMs = Math.min(60000, Math.max(500, Number(input?.timeoutMs) || 10000))
      const config = input?.config && typeof input.config === 'object' ? input.config : {}
      const checkedAt = new Date().toISOString()
      if (!target) return send(res, 400, { error: 'target required' })
      if (!SUPPORTED.has(type) || (type === 'ping' && !PING)) {
        return send(res, 200, { status: 'unsupported', responseMs: null, statusCode: null, error: null, note: type + ' checks are not supported at ' + NAME, details: null, ...meta(), checkedAt })
      }
      active++
      try {
        const r = await runProbe({ type, target, timeoutMs, config })
        const status = r.skipped ? 'unsupported' : r.ok ? 'up' : 'down'
        return send(res, 200, {
          status,
          responseMs: r.responseMs,
          statusCode: r.statusCode,
          error: r.error,
          note: r.note,
          snippet: r.snippet,
          keyword: r.keyword ?? null,
          timing: r.timing ?? null,
          headers: r.headers ?? null,
          sslExpiresAt: r.sslExpiresAt ?? null,
          sslIssuer: r.sslIssuer ?? null,
          sslError: r.sslError ?? null,
          details: r.details ?? null,
          ...meta(),
          checkedAt,
        })
      } finally {
        active--
      }
    }
    send(res, 404, { error: 'not found' })
  } catch (err) {
    send(res, 500, { error: err instanceof Error ? err.message : 'error' })
  }
})
server.keepAliveTimeout = 65000
server.listen(PORT, '0.0.0.0', () => console.log('beacon-probe ' + PROBE_ID + ' listening on ' + PORT + (SECRET ? '' : ' (PROBE_SECRET missing: all probe calls will be rejected)')))
