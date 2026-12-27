import { Control, type ControlHooks } from './control.js'
import { imageMounts, imageSupervisor } from './image-runtime.js'
import type { PreparedImage } from './images.js'
import { Freezer } from './cgroup.js'
import { basename } from 'node:path'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import type { SandboxSession } from './sessions.js'
import type { Bridge } from './egress.js'
import { createServer, connect, type ClientHttp2Session, type ClientHttp2Stream } from 'node:http2'
import type { Socket } from 'node:net'
import { fileURLToPath } from 'node:url'
import { Code, ConnectError } from '@connectrpc/connect'
import {
  type SandboxPolicy,
  type ExecSandboxRequest,
  type ExecSandboxEvent,
  ExecSandboxEventSchema,
} from './raw.js'
import { create } from '@bufbuild/protobuf'
import { frame, records, Tag, type Input, type Launch } from './wire.js'

export function checkEnvironment(env: Record<string, string>) {
  for (const [key, value] of Object.entries(env)) {
    if (!/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(key) || value.includes('\0'))
      throw new ConnectError('Invalid environment entry', Code.InvalidArgument)
  }
}
async function mounts(directory: string, policy: SandboxPolicy, image?: PreparedImage) {
  const fs = policy.filesystem!
  const args = [
    '--unshare-all',
    '--unshare-user',
    '--disable-userns',
    '--die-with-parent',
    '--new-session',
    '--cap-drop',
    'ALL',
    '--hostname',
    'sandbox',
    '--clearenv',
    '--setenv',
    'PATH',
    image ? '/usr/local/bin:/usr/bin:/bin' : '/opt:/usr/bin:/bin',
    '--setenv',
    'HOME',
    '/sandbox',
    '--setenv',
    'LANG',
    'C.UTF-8',
    '--setenv',
    'TERM',
    'xterm-256color',
    ...(image ? await imageMounts(image.root) : []),
    '--proc',
    '/proc',
    '--dev',
    '/dev',
    ...(image
      ? []
      : [
          '--symlink',
          'usr/bin',
          '/bin',
          '--symlink',
          'usr/lib',
          '/lib',
          '--symlink',
          'usr/lib64',
          '/lib64',
          '--ro-bind',
          process.execPath,
          '/opt/node',
          '--ro-bind',
          fileURLToPath(new URL('./supervisor.js', import.meta.url)),
          '/opt/supervisor.mjs',
        ]),
    fs.includeWorkdir || fs.readWrite.includes('/sandbox') ? '--bind' : '--ro-bind',
    directory,
    '/sandbox',
    '--size',
    '67108864',
    '--tmpfs',
    '/tmp',
  ]
  if (!fs.readWrite.includes('/tmp')) args.push('--remount-ro', '/tmp')
  if (!image)
    for (const path of [
      '/usr/bin',
      '/usr/lib',
      '/usr/lib64',
      '/usr/share/perl',
      '/usr/share/perl5',
      '/usr/share/terminfo',
      '/usr/share/nodejs',
    ])
      args.push('--ro-bind-try', path, path)
  return [
    ...args,
    '--chdir',
    '/sandbox',
    '--remount-ro',
    '/',
    '--',
    ...(image ? imageSupervisor : ['/opt/node', '/opt/supervisor.mjs']),
  ]
}

export class Runtime {
  private link?: Control
  get control() {
    if (!this.link) throw new ConnectError('Supervisor handshake required', Code.FailedPrecondition)
    return this.link
  }
  activate(hooks: ControlHooks) {
    if (this.link) throw new ConnectError('Supervisor already activated', Code.AlreadyExists)
    this.link = new Control(this.credentials, this.processInstanceId, hooks)
    const ready = this.control.sync()
    this.control.attach(this.socket)
    return ready
  }
  private constructor(
    private credentials: SandboxSession,
    private socket: Socket,
    private session: ClientHttp2Session,
    readonly close: () => Promise<void>,

    readonly processInstanceId: string,
    readonly brokerPort: number,
    readonly binaries: string[],
    readonly freezer?: Freezer,
  ) {}
  get sessionId() {
    return this.credentials.sessionId
  }
  static async start(
    credentials: SandboxSession,
    directory: string,
    policy: SandboxPolicy,
    onFailure: () => void,
    image?: PreparedImage,
    bridge?: Bridge,
  ) {
    const args = [
      '--core=0',
      '--nofile=1024',
      '--fsize=268435456',
      '--',
      '/usr/bin/bwrap',
      ...(await mounts(directory, policy, image)),
      ...(bridge ? ['--provider-bridge'] : []),
    ]
    const freezer = await Freezer.create(basename(directory))
    const command = freezer ? '/usr/bin/bash' : '/usr/bin/prlimit'
    if (freezer)
      args.unshift(
        '-ec',
        'echo "$$" > "$1/cgroup.procs"; shift; exec "$@"',
        'launcher',
        freezer.directory,
        '/usr/bin/prlimit',
      )
    const child = spawn(command, args, {
      stdio: ['ignore', 'ignore', 'pipe', 'pipe', bridge ? 'pipe' : 'ignore', 'pipe'],
      env: { PATH: '/usr/bin:/bin' },
    })
    let diagnostic = '',
      closing = false
    child.stderr!.on('data', (chunk) => {
      if (diagnostic.length < 2048) diagnostic += chunk
    })
    child.on('error', (err) => {
      diagnostic = err.message
    })
    const done = new Promise<void>((resolve) => child.on('close', () => resolve())).then(() =>
      freezer?.remove(),
    )
    const sessionId = credentials.sessionId
    if (bridge) {
      const outgoing = createServer({ settings: { maxConcurrentStreams: 32 } })
      outgoing.on('sessionError', () => {})
      outgoing.on('stream', (stream, headers) => {
        stream.on('error', () => {})
        void bridge
          .handle(sessionId, stream as import('node:http2').ServerHttp2Stream, headers)
          .catch(() => stream.close(2))
      })
      outgoing.emit('connection', child.stdio[4])
    }
    const session = connect('http://sandbox', { createConnection: () => child.stdio[3] as Socket })
    session.on('error', () => {})
    let runtime: Runtime | undefined
    const close = async () => {
      if (closing) return done
      closing = true
      runtime?.link?.close()
      credentials.close()
      session.destroy()
      child.kill('SIGKILL')
      await done
    }
    session.on('close', () => {
      if (!closing) {
        void close()
        onFailure()
      }
    })
    try {
      const ready = session.request(
        {
          ':path': '/ready',
          'x-sandbox-id': basename(directory),
          'x-binaries': JSON.stringify(bridge?.binaries ?? []),
        },
        { signal: AbortSignal.timeout(5000) },
      )
      let answer = ''
      for await (const data of ready) answer += data
      const { ready: ok, port, binaries, processInstanceId } = JSON.parse(answer)
      if (
        !ok ||
        typeof processInstanceId !== 'string' ||
        !processInstanceId ||
        !Number.isInteger(port) ||
        Boolean(port) !== Boolean(bridge) ||
        !Array.isArray(binaries)
      )
        throw new Error('Invalid startup response')
      runtime = new Runtime(
        credentials,
        child.stdio.at(5) as Socket,
        session,
        close,
        processInstanceId,
        port,
        binaries,
        freezer,
      )
      return runtime
    } catch (error) {
      await close()
      throw new ConnectError(
        'Sandbox startup failed: ' + (diagnostic.trim() || String(error)),
        Code.FailedPrecondition,
      )
    }
  }
  async *exec(
    req: ExecSandboxRequest,
    signal: AbortSignal,
    input?: AsyncIterable<Input>,
    providerSnapshot?: string,
    main = false,
  ): AsyncGenerator<ExecSandboxEvent> {
    if (
      !req.command[0] ||
      req.command.some((s) => s.includes('\0')) ||
      (req.workdir && !req.workdir.startsWith('/')) ||
      req.workdir.includes('\0')
    )
      throw new ConnectError('Provide an argv command and absolute working directory', Code.InvalidArgument)
    checkEnvironment(req.environment)
    const duration = req.executionTimeout
    const ms = duration ? Number(duration.seconds) * 1000 + Math.ceil(duration.nanos / 1e6) : 0
    if (ms < 0 || ms > 2147483647 || (duration && (duration.nanos < 0 || duration.nanos >= 1e9)))
      throw new ConnectError('Invalid execution timeout', Code.InvalidArgument)
    if (req.cols > 65535 || req.rows > 65535)
      throw new ConnectError('Invalid terminal size', Code.InvalidArgument)
    const launch: Launch = {
      login: !req.noLoginShell,
      command: req.command,
      workdir: req.workdir || '/sandbox',
      environment: req.environment,
      providerSnapshot,
      main,
      tty: req.tty,
      cols: req.cols,
      rows: req.rows,
    }
    const channel = this.session.request({ ':path': '/exec', ':method': 'POST' }, { signal })
    // A membership revocation can abort between async iterator pulls.
    // Keep an error listener attached for the full stream lifetime.
    channel.on('error', () => {})
    let timedOut = false
    const timer = ms
      ? setTimeout(() => {
          timedOut = true
          channel.close(8)
        }, ms)
      : undefined
    channel.write(frame(Tag.Start, JSON.stringify(launch)))
    if (req.stdin.length) channel.write(frame(Tag.Input, req.stdin))
    let inputError: unknown
    void pump(channel, input).catch((e) => {
      inputError = e
      channel.destroy()
    })
    try {
      for await (const { tag, data } of records(channel)) {
        if (tag === Tag.Exit && /^\d{1,3}$/.test(data.toString())) {
          yield create(ExecSandboxEventSchema, {
            payload: { case: 'exit', value: { exitCode: Number(data.toString()) } },
          })
          return
        }
        if (tag !== Tag.Output && tag !== Tag.Error) throw new Error('Unexpected sandbox frame')
        yield create(ExecSandboxEventSchema, {
          payload: { case: tag === Tag.Output ? 'stdout' : 'stderr', value: { data } },
        })
      }
    } catch (e) {
      if (!timedOut) throw inputError ?? ConnectError.from(e, Code.Unavailable)
    } finally {
      clearTimeout(timer)
      channel.destroy()
    }
    if (inputError) throw inputError
    if (!timedOut) throw new ConnectError('Sandbox stream ended early', Code.Unavailable)
    yield create(ExecSandboxEventSchema, {
      payload: { case: 'exit', value: { exitCode: 124, timedOut: true } },
    })
  }
  http(
    port: number,
    h2: boolean,
    method: string,
    path: string,
    headers: import('node:http').IncomingHttpHeaders,
    signal: AbortSignal,
  ) {
    const channel = this.session.request(
      { ...headers, ':path': '/http/' + (h2 ? '2' : '1') + '/' + port + path, ':method': method },
      { signal, endStream: false },
    )
    channel.on('error', () => {})
    return channel
  }
}
async function pump(channel: ClientHttp2Stream, input: AsyncIterable<Input> | undefined) {
  if (input)
    for await (const data of input) {
      if (channel.destroyed) return
      const packet =
        data instanceof Uint8Array ? frame(Tag.Input, data) : frame(Tag.Resize, JSON.stringify(data))
      if (!channel.write(packet)) await once(channel, 'drain')
    }
  channel.end()
}
