import { listenPeers, type PeerOptions } from './peers.js'
import { createServer, createSecureServer, type ServerHttp2Session } from 'node:http2'
import { randomBytes } from 'node:crypto'
import { access, constants } from 'node:fs/promises'
import { once } from 'node:events'
import { authenticator, principal } from './access.js'
import { ImageStore } from './images.js'
import { Storage } from './storage.js'
import { TLSSocket } from 'node:tls'
import type { RefreshRoute } from './oauth.js'
import type { ProviderRoute, NetworkRoute } from './egress.js'
import { Vault } from './vault.js'
import {
  Code,
  ConnectError,
  createContextKey,
  createContextValues,
  type Interceptor,
} from '@connectrpc/connect'
import { connectNodeAdapter } from '@connectrpc/connect-node'
import { OpenShell, SandboxUpdates } from './raw.js'
import { service } from './service.js'

const clientIdentity = createContextKey<string>('')
export interface CredentialAuditEvent {
  time: string
  method: string
  subject: string
  certificate?: string
  workspace?: string
  name?: string
  outcome: 'success' | 'failure'
  code?: Code
}
export interface GatewayOptions {
  /** Optional dedicated loopback listener for replica RPCs. */
  peers?: PeerOptions
  /** Independent 32-byte operator key for persistent credential storage. */
  vaultKey?: Uint8Array
  /** Explicit operator-approved HTTPS destinations for sandbox providers. */
  providerRoutes?: ProviderRoute[]
  /** Token endpoints authorized for gateway-managed OAuth refresh. */
  refreshRoutes?: RefreshRoute[]
  /** Exact HTTPS routes available for sandbox network policies. */
  networkRoutes?: NetworkRoute[]
  /** Allow directly authenticated client certificates to read secret values. */
  enableSecretReveal?: boolean
  /** Allow directly authenticated client certificates to edit allowed endpoints. */
  enableSecretEndpointUpdates?: boolean
  /** Receives value-free control plane audit events. Defaults to stderr. */
  onCredentialAudit?: (event: CredentialAuditEvent) => void
  /** Loopback port, defaults to an ephemeral port. */
  port?: number
  /** Local bearer token. Defaults to 32 random bytes, encoded as base64url. */
  token?: string
  /** Require verified client certificates instead of bearer authentication. */
  mtls?: { ca: Buffer; cert: Buffer; key: Buffer }
  /** HTTP service port. Persistent gateways reuse the previous port by default. */
  servicePort?: number
  maxSandboxes?: number
  /** Dedicated private directory for persistent resources and sandbox files. */
  stateDir?: string
  /** Private directory of approved OCI images prepared with importImage. */
  imageDir?: string
  /** Allow the local operator to stage a root filesystem archive. */
  allowRootfs?: boolean
  /** Map local subjects to distinct bearer tokens. Membership grants access. */
  users?: Record<string, string>
}
export interface Gateway extends AsyncDisposable {
  readonly url: string
  readonly peerUrl?: string
  readonly token?: string
  close(): Promise<void>
}
export async function startGateway(options: GatewayOptions = {}): Promise<Gateway> {
  if (process.platform !== 'linux' || process.getuid?.() === 0)
    throw new Error('Run the gateway as an unprivileged Linux user')
  if (options.mtls && options.token !== undefined) throw new TypeError('Choose one authentication method')
  const token = options.mtls ? undefined : (options.token ?? randomBytes(32).toString('base64url'))
  if (token !== undefined && !/^[a-zA-Z0-9._~+\/=-]{24,4096}$/.test(token))
    throw new TypeError('Use a bearer token with 24 to 4096 safe ASCII characters')
  const max = options.maxSandboxes ?? 16
  if (!Number.isSafeInteger(max) || max < 1) throw new TypeError('maxSandboxes must be a positive integer')
  for (const path of [
    '/usr/bin/bwrap',
    '/usr/bin/prlimit',
    '/usr/bin/bash',
    '/usr/bin/script',
    '/usr/bin/stty',
  ]) {
    await access(path, constants.X_OK).catch(() => {
      throw new Error('Local runtime requires an executable ' + path)
    })
  }
  let url: URL
  const authenticate = authenticator(token, options.users)
  const active = new Set<Promise<unknown>>()
  let draining = false
  const { enableSecretReveal, enableSecretEndpointUpdates } = options
  const audit =
    options.onCredentialAudit ?? ((event: CredentialAuditEvent) => console.error(JSON.stringify(event)))
  const audited = new Set([
    'AttachSandboxProvider',
    'DetachSandboxProvider',
    'ConfigureProviderRefresh',
    'RotateProviderCredential',
    'DeleteProviderRefresh',
    'InlineProviderRefreshSecrets',
    'CreateProvider',
    'UpdateProvider',
    'DeleteProvider',
    'GetProviderCredentials',
    'CreateSecret',
    'UpdateSecret',
    'DeleteSecret',
    'RevealSecret',
    'SetSecretRefreshUse',
  ])
  const guard: Interceptor = (next) => async (req) => {
    if (draining) throw new ConnectError('Gateway is closing', Code.Unavailable)
    const method = req.method.name
    const certificate = req.contextValues.get(clientIdentity) || undefined
    let subject = 'anonymous'
    let code: Code | undefined
    try {
      subject = authenticate(req.header.get('authorization'))
      req.contextValues.set(principal, subject)
      if (req.stream) return next(req)
      api.access.authorize(subject, method, req.message)
      if (
        method === 'GetProviderCredentials' ||
        method === 'RevealSecret' ||
        method === 'SetSecretRefreshUse'
      ) {
        if (!certificate || req.header.has('authorization'))
          throw new ConnectError('Direct operator mutual TLS required', Code.PermissionDenied)
        if (
          method !== 'GetProviderCredentials' &&
          !(method === 'RevealSecret' ? enableSecretReveal : enableSecretEndpointUpdates)
        )
          throw new ConnectError(
            'Enable the requested operator capability on the gateway',
            Code.FailedPrecondition,
          )
      }
      const work = next(req)
      active.add(work)
      try {
        return await work
      } finally {
        active.delete(work)
      }
    } catch (e) {
      code = ConnectError.from(e).code
      throw e
    } finally {
      if (!req.stream && audited.has(method)) {
        const fields = req.message as {
          name?: string
          provider?: string | { metadata?: { name?: string } }
          workspaceScope?: { selection: { value?: unknown } }
        }
        const ws = fields.workspaceScope?.selection.value ?? 'default'
        const safe = (s: unknown) => (typeof s === 'string' && /^[a-z0-9-]{1,63}$/.test(s) ? s : undefined)
        const event: CredentialAuditEvent = {
          time: new Date().toISOString(),
          method,
          subject,
          certificate,
          workspace: safe(ws),
          name: safe(
            fields.name ??
              (typeof fields.provider === 'string' ? fields.provider : fields.provider?.metadata?.name),
          ),
          outcome: code ? 'failure' : 'success',
          code,
        }
        try {
          await audit(event)
        } catch {
          console.error(JSON.stringify(event))
        }
      }
    }
  }
  const images = await ImageStore.open(options.imageDir)
  const storage = await Storage.open(options.stateDir)
  let vault: Vault
  try {
    vault = new Vault(storage, options.vaultKey)
  } catch (error) {
    await storage.close()
    throw error
  }
  const api = await service(
    storage,
    max,
    () => url,
    images,
    options.allowRootfs,
    vault,
    options.providerRoutes,
    options.networkRoutes,
    options.refreshRoutes,
  ).catch(async (e) => {
    vault.close()
    await storage.close()
    throw e
  })
  const adapter = connectNodeAdapter({
    contextValues(req) {
      const values = createContextValues()
      if (options.mtls && req.socket instanceof TLSSocket && req.socket.authorized) {
        values.set(clientIdentity, req.socket.getPeerCertificate().fingerprint256)
      }
      return values
    },
    routes: (router) => {
      router.service(OpenShell, api.admission.wrap(api.handlers))
      router.service(SandboxUpdates, api.admission.wrap(api.updates))
    },
    interceptors: [guard],
    readMaxBytes: 8 * 1024 * 1024,
    grpcWeb: false,
  })
  function makeServer() {
    return options.mtls
      ? createSecureServer(
          {
            ca: options.mtls.ca,
            cert: options.mtls.cert,
            key: options.mtls.key,
            requestCert: true,
            rejectUnauthorized: true,
          },
          adapter,
        )
      : createServer(adapter)
  }
  let server: ReturnType<typeof makeServer>
  try {
    server = makeServer()
  } catch (e) {
    vault.close()
    await storage.close()
    throw e
  }
  let peers: Awaited<ReturnType<typeof listenPeers>> | undefined
  const sessions = new Set<ServerHttp2Session>()
  server.on('session', (session: ServerHttp2Session) => {
    sessions.add(session)
    session.once('close', () => sessions.delete(session))
  })
  try {
    if (options.peers) peers = await listenPeers(options.peers, api.peers, options.mtls?.ca)
    await api.endpoints.listen(options, authenticate)
    server.listen(options.port ?? 0, '127.0.0.1')
    await once(server, 'listening')
    const addr = server.address()
    if (!addr || typeof addr === 'string') throw new Error('Failed to bind gateway')
    url = new URL((options.mtls ? 'https' : 'http') + '://127.0.0.1:' + addr.port)
    api.refresh.start()
  } catch (e) {
    server.close()
    await peers?.close()
    await api.endpoints.close()
    vault.close()
    await storage.close()
    throw e
  }
  let shutdown: Promise<void> | undefined
  async function stop() {
    draining = true
    const peerClosed = peers?.close()
    api.refresh.stop()
    const closed = new Promise<void>((resolve) => server.close(() => resolve()))
    for (const session of sessions) session.destroy()
    try {
      // A launch may still be unpacking or rolling back after the transport closes.
      await Promise.allSettled(active)
      await Promise.all([api.close(), api.endpoints.close(), closed, peerClosed])
    } finally {
      vault.close()
      await storage.close()
    }
  }
  const close = () => (shutdown ??= stop())
  return { url: url.origin, peerUrl: peers?.url, token, close, [Symbol.asyncDispose]: close }
}
