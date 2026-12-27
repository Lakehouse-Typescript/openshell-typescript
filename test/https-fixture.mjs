import { execFileSync } from 'node:child_process'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { createServer } from 'node:https'
import { once } from 'node:events'
const provider = 'demo'
export async function temp(t) {
  const dir = await mkdtemp(join(tmpdir(), 'osts-egress-'))
  t.after(() => rm(dir, { force: true, recursive: true }))
  return dir
}
export async function fixture(t) {
  const cwd = await temp(t)
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-nodes',
      '-days',
      '1',
      '-subj',
      '/CN=localhost',
      '-addext',
      'subjectAltName=IP:127.0.0.1',
      '-out',
      'cert',
      '-keyout',
      'key',
    ],
    { cwd, stdio: 'ignore' },
  )
  const cert = await readFile(join(cwd, 'cert'), 'utf8')
  const calls = []
  const server = createServer({ cert, key: await readFile(join(cwd, 'key')) }, async (req, res) => {
    let body = ''
    for await (const chunk of req) body += chunk
    calls.push({
      url: req.url,
      method: req.method,
      auth: req.headers.authorization,
      headers: req.headers,
      body,
    })
    if (req.url === '/token' && server.emit('token', calls.at(-1), res)) return
    if (req.url === '/hang') {
      server.emit('waiting')
      return
    }
    if (req.url === '/redirect') {
      res.writeHead(302, { location: 'https://example.org' })
      res.end()
      return
    }
    if (req.url === '/echo') {
      res.end(req.headers.authorization)
      return
    }
    if (req.headers.authorization) res.setHeader('x-private', req.headers.authorization)
    res.end(JSON.stringify({ ok: true }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const port = server.address().port
  const route = {
    workspace: 'default',
    provider,
    origin: 'https://127.0.0.1:' + port,
    binary: '/usr/bin/curl',
    credential: 'EXAMPLE_TOKEN',
    methods: ['GET', 'POST'],
    paths: ['/ok', '/echo', '/redirect', '/hang'],
    ca: cert,
  }
  return {
    route,
    port,
    calls,
    server,
    mtls: { ca: Buffer.from(cert), cert: Buffer.from(cert), key: await readFile(join(cwd, 'key')) },
  }
}
