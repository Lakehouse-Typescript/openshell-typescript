import { X509Certificate } from 'node:crypto'
import { once } from 'node:events'
import { createSecureServer, type ServerHttp2Session } from 'node:http2'
import { TLSSocket } from 'node:tls'
import {
  Code,
  createContextKey,
  createContextValues,
  type HandlerContext,
  type ServiceImpl,
} from '@connectrpc/connect'
import { connectNodeAdapter } from '@connectrpc/connect-node'
import { OpenShell, SandboxPhase, type GetSandboxProviderStatusRequest } from './raw.js'
import { fail, nameOf, scope, unsupported } from './resources.js'
import type { Box } from './sandbox.js'
import type { attachments } from './attachments.js'

export interface PeerOptions {
  ca: Buffer
  cert: Buffer
  key: Buffer
  /** Replica ID to SHA-256 fingerprint of its client certificate. */
  replicas: Record<string, string>
  /** Defaults to a dedicated ephemeral port on IPv4 loopback. */
  port?: number
}

const identity = createContextKey<string>('')
function peer(ctx: HandlerContext) {
  return ctx.values.get(identity) || fail('Gateway peer certificate required', Code.PermissionDenied)
}
export function peerHandlers(
  boxes: ReadonlyMap<string, Box>,
  target: (req: GetSandboxProviderStatusRequest) => Box,
  bindings: ReturnType<typeof attachments>,
) {
  function lookup(id: string) {
    if (!id) fail('Supply the sandbox ID')
    for (const box of boxes.values()) if (box.id === id) return box
  }
  function owner(id: string) {
    const box = lookup(id) ?? fail('Sandbox not found', Code.NotFound)
    return box.running.control.active()
  }
  return {
    peerReportProviderReadiness(req, ctx) {
      peer(ctx)
      return owner(req.sandboxId).observe(req.observation)
    },
    peerReportEndpointStatus(req, ctx) {
      peer(ctx)
      return owner(req.sandboxId).reportEndpoints(req)
    },
    async peerGetSandboxProviderStatus(req, ctx) {
      peer(ctx)
      const box = target(req)
      const link = box.running.control.active()
      const result = await bindings.handlers.getSandboxProviderStatus(req)
      if (box.running.control !== link.active()) fail('Session moved', Code.FailedPrecondition)
      return result
    },
    peerNotifyConfigUpdate(req, ctx) {
      peer(ctx)
      const change = req.scope
      // Discovery reads the current catalog on demand and holds no derived cache.
      if (change.case === 'discovery') {
        if (!change.value.selection.case) fail('Choose a discovery scope')
        scope(change.value, true)
        return {}
      }
      const publish = (box: Box) => void box.running.control.sync().catch(() => {})
      if (change.case === 'sandbox') {
        const { sandboxId, sessionId } = change.value
        if (!sessionId) fail('Supply the session ID')
        const box = lookup(sandboxId)
        if (!box || box.phase !== SandboxPhase.READY || box.running.sessionId !== sessionId)
          return { staleOwner: true }
        publish(box)
        return {}
      }
      let workspace: string | undefined, provider: string | undefined
      if (change.case === 'workspace') workspace = nameOf(change.value)
      else if (change.case === 'provider') {
        workspace = nameOf(change.value.workspace)
        provider = nameOf(change.value.name)
      } else if (change.case !== 'allConnected' || !change.value) fail('Choose a notification scope')
      for (const box of boxes.values()) {
        if (
          box.phase !== SandboxPhase.READY ||
          (workspace && box.sandbox.metadata!.workspace !== workspace) ||
          (provider && !box.sandbox.spec!.providers.includes(provider))
        )
          continue
        publish(box)
      }
      return {}
    },
    async *peerRelay(input, ctx) {
      const replica = peer(ctx)
      const stream = input[Symbol.asyncIterator]()
      const first = await stream.next()
      if (first.done || first.value.payload.case !== 'init') fail('Expected a peer relay init frame')
      const { sandboxId, relayOpen, requesterReplicaId } = first.value.payload.value
      if (requesterReplicaId !== replica) fail('Replica identity mismatch', Code.PermissionDenied)
      if (!relayOpen || !/^[-a-zA-Z0-9_.]{1,128}$/.test(relayOpen.channelId)) fail('Choose a relay channel')
      if (relayOpen.target.case !== 'tcp') unsupported('SSH relay')
      const { host, port } = relayOpen.target.value
      async function* bytes() {
        while (true) {
          const next = await stream.next()
          if (next.done) return
          if (next.value.payload.case !== 'data') fail('Expected peer relay data')
          yield next.value.payload.value
        }
      }
      for await (const value of owner(sandboxId).forward(
        host,
        port,
        bytes(),
        ctx.signal,
        relayOpen.channelId,
        relayOpen.serviceId,
      ))
        yield { payload: { case: 'data' as const, value } }
    },
  } satisfies Partial<ServiceImpl<typeof OpenShell>>
}

function trustRoots(pem: Buffer) {
  const blocks = pem.toString('ascii').match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g)
  if (!blocks?.length) throw new TypeError('Supply a trusted PEM certificate bundle')
  return blocks.map((block) => new X509Certificate(block).fingerprint256)
}

// The peer listener has a dedicated trust bundle and only installs the five
// peer methods. Neither operator headers nor request fields confer peer identity.
export async function listenPeers(
  options: PeerOptions,
  handlers: ReturnType<typeof peerHandlers>,
  operatorCa?: Buffer,
) {
  const pins = new Map<string, string>()
  if (
    !options?.replicas ||
    Array.isArray(options.replicas) ||
    typeof options.replicas !== 'object' ||
    !options.ca?.length ||
    !options.key?.length ||
    !options.cert?.length ||
    (options.port !== undefined &&
      (!Number.isInteger(options.port) || options.port < 0 || options.port > 65535))
  )
    throw new TypeError('Supply peer TLS credentials and a replica map')
  const roots = new Set(trustRoots(options.ca))
  if (operatorCa && trustRoots(operatorCa).some((hash) => roots.has(hash)))
    throw new TypeError('Choose separate peer and operator trust roots')
  for (const [replica, hash] of Object.entries(options.replicas)) {
    if (
      !/^[a-zA-Z0-9._-]{1,128}$/.test(replica) ||
      typeof hash !== 'string' ||
      !/^([0-9a-f]{2}:){31}[0-9a-f]{2}$/i.test(hash) ||
      pins.has(hash.toUpperCase())
    )
      throw new TypeError('Choose a distinct SHA-256 certificate fingerprint for each replica')
    pins.set(hash.toUpperCase(), replica)
  }
  if (!pins.size) throw new TypeError('Authorize at least one replica')
  const server = createSecureServer(
    {
      ca: options.ca,
      cert: options.cert,
      key: options.key,
      requestCert: true,
      rejectUnauthorized: true,
      settings: { maxConcurrentStreams: 64 },
    },
    connectNodeAdapter({
      routes: (r) => r.service(OpenShell, handlers),
      contextValues(req) {
        const socket = req.socket,
          values = createContextValues()
        if (socket instanceof TLSSocket && socket.authorized) {
          const replica = pins.get(socket.getPeerCertificate().fingerprint256)
          if (replica) values.set(identity, replica)
        }
        return values
      },
      interceptors: [
        (next) => async (req) => {
          if (!req.contextValues.get(identity) || req.header.has('authorization'))
            fail('Use an approved peer certificate', Code.PermissionDenied)
          return next(req)
        },
      ],
      grpcWeb: false,
      connect: false,
      readMaxBytes: 8 * 1024 * 1024,
      writeMaxBytes: 8 * 1024 * 1024,
    }),
  )
  const sessions = new Set<ServerHttp2Session>()
  server.on('session', (session) => {
    sessions.add(session)
    session.once('close', () => sessions.delete(session))
  })
  const close = () => {
    const stopped = new Promise<void>((resolve) => server.close(() => resolve()))
    for (const session of sessions) session.destroy()
    return stopped
  }
  try {
    server.listen(options.port ?? 0, '127.0.0.1')
    await once(server, 'listening')
    const addr = server.address()
    if (!addr || typeof addr === 'string') throw new Error('Peer listener unavailable')
    return { url: 'https://127.0.0.1:' + addr.port, close }
  } catch (error) {
    await close()
    throw error
  }
}
