// This entry point runs entirely inside the mount, PID and network namespaces.
import { Worker } from './worker.js'
import { randomUUID } from 'node:crypto'
import { createServer as createHttpServer, request, type IncomingHttpHeaders } from 'node:http'
import { createServer, connect as h2connect, type ServerHttp2Stream, type Http2Stream } from 'node:http2'
import { Socket } from 'node:net'
import { spawn } from 'node:child_process'
import { existsSync } from 'node:fs'
import { readdir, readFile, readlink, realpath, access } from 'node:fs/promises'
import { setTimeout as delay } from 'node:timers/promises'
import { once } from 'node:events'
import { constants } from 'node:os'
import { frame, records, Tag, type Launch } from './wire.js'

const image = process.argv[2] === '--image'
const shell = image && !existsSync('/bin/bash') ? '/bin/sh' : '/bin/bash'
const sttyPath = image && !existsSync('/usr/bin/stty') ? '/bin/stty' : '/usr/bin/stty'
const script = image
  ? ['/.openshell/ld.so', '--inhibit-cache', '--library-path', '/.openshell', '/.openshell/script']
  : ['/usr/bin/script']
function quote(arg: string) {
  return "'" + arg.replaceAll("'", "'\\''") + "'"
}

// util-linux script owns the PTY master. Its direct child holds the slave.
async function resize(pid: number, cols: number, rows: number) {
  for (let attempt = 0; attempt < 20; attempt++) {
    const children = await readFile('/proc/' + pid + '/task/' + pid + '/children', 'utf8')
    const child = children.trim().split(' ')[0]
    if (child) {
      const tty = await readlink('/proc/' + child + '/fd/0')
      if (/^\/dev\/pts\/\d+$/.test(tty)) {
        const stty = spawn(sttyPath, ['-F', tty, 'cols', String(cols), 'rows', String(rows)], {
          stdio: 'ignore',
        })
        if ((await once(stty, 'close'))[0] !== 0) throw new Error('Terminal resize failed')
        return
      }
    }
    await delay(5)
  }
  throw new Error('Terminal unavailable')
}
const processInstanceId = randomUUID()
let worker: Worker
async function execute(stream: Http2Stream) {
  const input = records(stream)
  const first = await input.next()
  if (first.done || first.value.tag !== Tag.Start) throw new Error('Expected launch record')
  const spec: Launch = JSON.parse(first.value.data.toString())
  let argv = spec.login
    ? [shell, '-lc', shell === '/bin/bash' ? 'exec -- "$@"' : 'exec "$@"', shell, ...spec.command]
    : spec.command
  const env = { ...process.env, ...spec.environment, ...worker.environment(spec.providerSnapshot) }
  if (spec.tty) {
    env.SHELL = '/bin/sh'
    const size = sttyPath + ' cols ' + (spec.cols || 80) + ' rows ' + (spec.rows || 24)
    argv = [...script, '-qefc', size + ' && exec ' + argv.map(quote).join(' '), '/dev/null']
  }
  const child = spawn(argv[0]!, argv.slice(1), { cwd: spec.workdir, env, detached: true })
  function terminate() {
    if (!child.pid) return
    try {
      process.kill(-child.pid, 'SIGKILL')
    } catch {
      /* already reaped */
    }
  }
  stream.once('close', terminate)
  child.stdin.on('error', () => child.stdin.destroy())
  const main = spec.main ? worker.main() : undefined
  let launchError = ''
  const exited = new Promise<number>((resolve) => {
    child.once('error', (error: NodeJS.ErrnoException) => {
      if (main) launchError = error.message + '\n'
      else stream.write(frame(Tag.Error, error.message + '\n'))
      resolve(error.code === 'ENOENT' ? 127 : 126)
    })
    child.once('close', (code, signal) => resolve(code ?? 128 + (signal ? constants.signals[signal] : 0)))
  })
  async function send(pipe: NodeJS.ReadableStream, tag: Tag) {
    if (main) pipe.setEncoding('utf8')
    for await (const chunk of pipe) {
      if (main) {
        await main.log(String(chunk), tag === Tag.Error ? 'ERROR' : 'INFO')
        continue
      }
      if (!stream.write(frame(tag, chunk))) await once(stream, 'drain')
    }
  }
  async function receive() {
    for await (const { tag, data } of input) {
      if (tag === Tag.Resize && spec.tty && child.pid) {
        const { cols, rows } = JSON.parse(data.toString())
        await resize(child.pid, cols, rows)
        continue
      }
      if (tag !== Tag.Input) throw new Error('Expected stdin record')
      if (!child.stdin.destroyed && !child.stdin.write(data)) await once(child.stdin, 'drain').catch(() => {})
    }
    child.stdin.end()
  }
  void receive().catch(terminate)
  try {
    const [code] = await Promise.all([exited, send(child.stdout, Tag.Output), send(child.stderr, Tag.Error)])
    if (main) {
      if (launchError) await main.log(launchError, 'ERROR')
      await main.finish(code)
    }
    stream.end(frame(Tag.Exit, String(code)))
  } finally {
    main?.close()
    stream.off('close', terminate)
    terminate()
  }
}

// Resolve every backend inside the sandbox's network namespace. The only
// possible destination is its own loopback interface and a validated port.
function bridge(
  stream: ServerHttp2Stream,
  headers: IncomingHttpHeaders,
  port: number,
  path: string,
  h2: boolean,
) {
  const method = String(headers[':method'])
  const clean = (h: IncomingHttpHeaders) =>
    Object.fromEntries(
      Object.entries(h).filter(
        ([key]) =>
          !key.startsWith(':') &&
          !['connection', 'transfer-encoding', 'keep-alive', 'upgrade', 'proxy-connection'].includes(key),
      ),
    )
  const abort = () => stream.close(2)
  if (h2) {
    const backend = h2connect('http://127.0.0.1:' + port)
    backend.on('error', abort)
    const call = backend.request(
      { ...clean(headers), ':method': method, ':path': path },
      { endStream: false },
    )
    call.on('error', abort)
    call.once('response', (reply) => {
      if (stream.destroyed) return
      stream.respond({ ...clean(reply), ':status': reply[':status'] })
      call.pipe(stream)
    })
    stream.once('close', () => backend.destroy())
    stream.pipe(call)
    return
  }
  const call = request(
    { host: '127.0.0.1', port, path, method, headers: clean(headers), agent: false },
    (reply) => {
      if (stream.destroyed) {
        reply.destroy()
        return
      }
      reply.on('error', abort)
      try {
        stream.respond({ ...clean(reply.headers), ':status': reply.statusCode })
      } catch {
        reply.destroy()
        abort()
        return
      }
      reply.pipe(stream)
    },
  )
  call.on('error', abort)
  stream.once('close', () => call.destroy())
  stream.pipe(call)
}

// Resolve the socket's sending process inside this sandbox. Only the
// supervisor supplies the executable path on the private transport.
async function caller(socket: Socket) {
  const addr = (port: number) => '0100007F:' + port.toString(16).toUpperCase().padStart(4, '0')
  const local = addr(socket.remotePort!),
    remote = addr(socket.localPort!)
  const rows = (await readFile('/proc/net/tcp', 'utf8'))
    .trim()
    .split('\n')
    .map((row) => row.trim().split(/\s+/))
  const inode = rows.find((fields) => fields[1] === local && fields[2] === remote && fields[3] === '01')?.[9]
  if (!inode || inode === '0') return
  for (const pid of await readdir('/proc')) {
    if (!/^\d+$/.test(pid) || Number(pid) === process.pid) continue
    const dir = '/proc/' + pid
    try {
      const exe = await readlink(dir + '/exe')
      for (const fd of await readdir(dir + '/fd')) {
        if ((await readlink(dir + '/fd/' + fd).catch(() => '')) !== 'socket:[' + inode + ']') continue
        if ((await readlink(dir + '/exe')) === exe) return exe
      }
    } catch {
      /* process exited */
    }
  }
}
async function providerListener() {
  const fd = new Socket({ fd: 4, readable: true, writable: true })
  const link = h2connect('http://gateway', { createConnection: () => fd })
  link.on('error', () => {})
  link.once('close', () => process.exit(1))
  const listener = createHttpServer({ maxHeaderSize: 8192, requestTimeout: 30000 }, (req, res) => {
    const deny = () => {
      if (!res.headersSent) res.writeHead(403)
      res.end()
    }
    void (async () => {
      if (
        !req.url?.startsWith('/') ||
        (!req.headers.authorization &&
          !req.url.startsWith('/_network/') &&
          !req.url.startsWith('/openshell.v1.OpenShell/')) ||
        !['GET', 'HEAD', 'POST'].includes(req.method!)
      )
        return deny()
      const binary = await caller(req.socket)
      if (!binary || res.destroyed) return deny()
      const observe = worker.endpoints.begin(req.url, binary)
      const stream = link.request(
        {
          ':method': req.method,
          ':path': req.url,
          'x-openshell-binary': binary,
          'content-type': req.headers['content-type'] ?? '',
          ...(req.headers.authorization ? { authorization: req.headers.authorization } : {}),
        },
        { endStream: false },
      )
      stream.on('error', deny)
      stream.on('response', (headers) => {
        observe?.(Number(headers['x-openshell-result']))
        if (res.destroyed) return stream.destroy()
        res.writeHead(Number(headers[':status']), {
          'content-type': 'application/json',
          'cache-control': 'no-store',
          connection: 'close',
        })
        stream.pipe(res)
      })
      res.once('close', () => stream.destroy())
      req.pipe(stream)
    })().catch(deny)
  })
  listener.maxConnections = 32
  listener.maxRequestsPerSocket = 1
  listener.listen(0, '127.0.0.1')
  await once(listener, 'listening')
  const address = listener.address()
  if (!address || typeof address === 'string') throw new Error('Provider listener failed')
  return address.port
}
const broker = process.argv.includes('--provider-bridge') ? providerListener() : Promise.resolve(0)

const channel = new Socket({ fd: 3, readable: true, writable: true })
const server = createServer()
server.on('stream', (stream, headers) => {
  stream.on('error', () => {})
  const path = headers[':path'] ?? ''
  const route = /^\/http\/(1|2)\/(\d+)(\/.*)$/.exec(path)
  if (route) {
    try {
      bridge(stream as ServerHttp2Stream, headers, Number(route[2]), route[3]!, route[1] === '2')
    } catch {
      stream.close(2)
    }
    return
  }
  if (path === '/ready') {
    void (async () => {
      const port = await broker
      const requested: string[] = JSON.parse(String(headers['x-binaries'] ?? '[]'))
      const binaries = []
      for (const file of requested) {
        try {
          await access(file, 1)
          if ((await realpath(file)) === file) binaries.push(file)
        } catch {
          /* unavailable in image */
        }
      }
      worker = new Worker(String(headers['x-sandbox-id']), processInstanceId)
      void worker.run().then(
        () => process.exit(0),
        () => process.exit(1),
      )
      stream.end(JSON.stringify({ ready: true, port, binaries, processInstanceId }))
    })().catch(() => stream.close(2))
    return
  }
  if (path === '/exec') {
    void execute(stream).catch(() => stream.close(2))
    return
  }
  stream.close(1)
})
channel.on('close', () => process.exit(0))
server.emit('connection', channel)
