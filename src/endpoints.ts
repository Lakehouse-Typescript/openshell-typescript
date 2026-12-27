import { create } from '@bufbuild/protobuf'
import { Code, ConnectError } from '@connectrpc/connect'
import { createServer as httpServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { createServer as httpsServer } from 'node:https'
import { once } from 'node:events'
import { pipeline } from 'node:stream/promises'
import {
  ServiceEndpointSchema,
  ServiceAuthorizationMode as Authorization,
  ServiceBackendHttpVersion as Backend,
  SandboxPhase,
  type ServiceEndpoint,
  type SandboxServiceExposure,
  type ListServicesRequest,
} from './raw.js'
import { fail, metadata, nameOf, Pagination } from './resources.js'
import type { Storage } from './storage.js'
import type { Box } from './sandbox.js'
import type { Access } from './access.js'
import type { GatewayOptions } from './gateway.js'

function validateName(name: string) {
  if (name) nameOf(name)
  if (name.length > 19 || name.includes('--'))
    fail('Choose a service name up to 19 characters without double hyphens')
}
function validate(name: string, port: number, mode: Authorization) {
  validateName(name)
  if (port < 1 || port > 65535) fail('Choose a target port from 1 to 65535')
  if (![Authorization.UNSPECIFIED, Authorization.STRIP, Authorization.BEARER_PASSTHROUGH].includes(mode))
    fail('Unknown authorization mode')
}
export function checkServices(exposures: SandboxServiceExposure[]) {
  const names = new Set<string>()
  if (exposures.length > 1024) fail('Too many routes', Code.ResourceExhausted)
  for (const { service, targetPort, authorizationMode } of exposures) {
    validate(service, targetPort, authorizationMode)
    if (names.has(service)) fail('Duplicate service name')
    names.add(service)
  }
}
function headers(input: IncomingMessage['headers']) {
  const restricted = new Set([
    'connection',
    'proxy-connection',
    'keep-alive',
    'transfer-encoding',
    'te',
    'trailer',
    'upgrade',
    'host',
    'authorization',
    'cookie',
    'set-cookie',
    'proxy-authorization',
    'proxy-authenticate',
    'forwarded',
    'expect',
    ...(input.connection ?? '')
      .toLowerCase()
      .split(',')
      .map((x) => x.trim()),
  ])
  return Object.fromEntries(
    Object.entries(input).filter(
      ([key]) =>
        !restricted.has(key) &&
        !key.startsWith(':') &&
        !key.startsWith('x-openshell-') &&
        !key.startsWith('x-forwarded-'),
    ),
  )
}

export class Endpoints {
  private readonly records
  private readonly pages = new Pagination()
  private readonly active = new Map<string, AbortController>()
  private origin = ''
  private server?: ReturnType<typeof httpServer>
  constructor(
    private storage: Storage,
    private boxes: Map<string, Box>,
    private access: Access,
  ) {
    this.records = storage.collection('service', ServiceEndpointSchema)
    for (const [key, endpoint] of this.records) {
      if (this.owner(endpoint)?.id !== endpoint.sandboxId) this.records.delete(key)
      else this.active.set(endpoint.metadata!.id, new AbortController())
    }
  }
  private owner(endpoint: ServiceEndpoint) {
    return this.boxes.get(endpoint.metadata!.workspace + '/' + endpoint.sandbox)
  }
  find(id: string) {
    return Array.from(this.records.values()).find((e) => e.metadata!.id === id)
  }
  private key(box: Box, name: string) {
    return box.id + '/' + name
  }
  private all(box: Box) {
    return [...this.records.values()].filter((e) => e.sandboxId === box.id)
  }
  private response(endpoint: ServiceEndpoint) {
    const url = this.origin + '/services/' + endpoint.metadata!.id + '/'
    return { endpoint, url, gatewayUrl: url }
  }
  routes(box: Box) {
    return this.all(box)
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
      .map((e) => ({
        endpointId: e.metadata!.id,
        name: e.name,
        targetPort: e.targetPort,
        authorizationMode: e.authorizationMode,
        resourceVersion: e.metadata!.resourceVersion,
        backendHttpVersion: e.backendHttpVersion,
      }))
  }
  sandbox(box: Box) {
    const urls = Object.fromEntries(this.all(box).map((e) => [e.name, this.response(e).url]))
    return { sandbox: box.sandbox, serviceUrls: urls, gatewayServiceUrls: urls }
  }
  expose(
    box: Box,
    name: string,
    targetPort: number,
    mode: Authorization,
    version: Backend = Backend.UNSPECIFIED,
  ) {
    validate(name, targetPort, mode)
    if (![Backend.UNSPECIFIED, Backend.HTTP1, Backend.HTTP2].includes(version))
      fail('Unknown backend protocol')
    if ([SandboxPhase.DELETING, SandboxPhase.PROVISIONING].includes(box.phase))
      fail('Sandbox lifecycle operation in progress', Code.Aborted)
    const key = this.key(box, name)
    const old = this.records.get(key)
    if (!old && this.all(box).length >= 1024) fail('Too many routes', Code.ResourceExhausted)
    const { name: sandbox, workspace } = box.sandbox.metadata!
    const meta = old?.metadata
      ? { ...old.metadata, resourceVersion: old.metadata.resourceVersion + 1n }
      : metadata(sandbox, workspace, { sandbox })
    meta.name = name ? sandbox + '--' + name : sandbox
    const endpoint = create(ServiceEndpointSchema, {
      metadata: meta,
      sandboxId: box.id,
      sandbox,
      name,
      targetPort,
      domain: true,
      authorizationMode: mode || Authorization.STRIP,
      backendHttpVersion: version === Backend.HTTP2 ? version : Backend.UNSPECIFIED,
    })
    this.records.set(key, endpoint)
    this.active.get(meta.id)?.abort()
    this.active.set(meta.id, new AbortController())
    return this.response(endpoint)
  }
  get(box: Box, name: string) {
    validateName(name)
    return this.response(this.records.get(this.key(box, name)) ?? fail('Service not found', Code.NotFound))
  }
  list(req: ListServicesRequest) {
    if (req.sandbox) nameOf(req.sandbox)
    const entries = [...this.records.values()].filter((e) => !req.sandbox || e.sandbox === req.sandbox)
    const { page, nextPageToken } = this.pages.list('services/' + req.sandbox, entries, {
      ...req,
      labelSelector: '',
    })
    return { services: page.map((item) => this.response(item)), nextPageToken }
  }
  delete(box: Box, name: string) {
    validateName(name)
    const key = this.key(box, name)
    const existing = this.records.get(key)
    if (!existing) return false
    this.records.delete(key)
    this.active.get(existing.metadata!.id)?.abort()
    this.active.delete(existing.metadata!.id)
    return true
  }
  drop(box: Box) {
    for (const endpoint of this.all(box)) this.delete(box, endpoint.name)
  }

  async listen(options: GatewayOptions, authenticate: (header: string | null) => string) {
    const handler = (req: IncomingMessage, res: ServerResponse) => {
      void this.route(req, res, authenticate, !!options.mtls).catch((e) => {
        if (res.headersSent) {
          res.destroy()
          return
        }
        const status =
          e instanceof ConnectError
            ? e.code === Code.Unauthenticated
              ? 401
              : e.code === Code.PermissionDenied
                ? 403
                : 503
            : 502
        res.writeHead(status).end()
      })
    }
    const server = (this.server = options.mtls
      ? httpsServer(
          {
            ca: options.mtls.ca,
            key: options.mtls.key,
            cert: options.mtls.cert,
            requestCert: true,
            rejectUnauthorized: true,
          },
          handler,
        )
      : httpServer(handler))
    const saved = this.storage.entries('listener')[0]
    const previous = saved ? Buffer.from(saved.data).readUInt16BE() : 0
    server.listen(options.servicePort ?? previous, '127.0.0.1')
    await once(server, 'listening')
    const addr = server.address()
    if (!addr || typeof addr === 'string') throw new Error('Service listener failed')
    const port = Buffer.alloc(2)
    port.writeUInt16BE(addr.port)
    this.storage.put('listener', 'services', port)
    this.origin = (options.mtls ? 'https' : 'http') + '://127.0.0.1:' + addr.port
  }
  private async route(
    req: IncomingMessage,
    res: ServerResponse,
    authenticate: (header: string | null) => string,
    mtls: boolean,
  ) {
    const gatewayHeader = req.headers['x-openshell-authorization']
    const subject = authenticate(
      typeof gatewayHeader === 'string' ? gatewayHeader : (req.headers.authorization ?? null),
    )
    const match = /^\/services\/([0-9a-f-]{36})(\/.*)$/.exec(req.url ?? '')
    const endpoint = match && this.find(match[1]!)
    if (!match || !endpoint) {
      res.writeHead(404).end()
      return
    }
    const box = this.owner(endpoint)
    if (!box || box.id !== endpoint.sandboxId) {
      res.writeHead(404).end()
      return
    }
    const lifetime = this.access.lifetime(subject, endpoint.metadata!.workspace)
    if (box.phase !== SandboxPhase.READY) {
      res.writeHead(503).end()
      return
    }
    const controller = new AbortController()
    res.once('close', () => controller.abort())
    const signals = [controller.signal, this.active.get(endpoint.metadata!.id)!.signal]
    if (lifetime) signals.push(lifetime)
    const outgoing = headers(req.headers)
    const bearer = req.headers.authorization
    if (
      endpoint.authorizationMode === Authorization.BEARER_PASSTHROUGH &&
      (gatewayHeader || mtls) &&
      bearer
    ) {
      if (!/^Bearer [A-Za-z0-9._~+\/=-]+$/.test(bearer) || req.headersDistinct.authorization?.length !== 1) {
        res.writeHead(400).end()
        return
      }
      if (!mtls) {
        let gatewayCredential = true
        try {
          authenticate(bearer)
        } catch {
          gatewayCredential = false
        }
        if (gatewayCredential) {
          res.writeHead(400).end()
          return
        }
      }
      outgoing.authorization = bearer
    }
    const channel = box.running.http(
      endpoint.targetPort,
      endpoint.backendHttpVersion === Backend.HTTP2,
      req.method!,
      match[2]!,
      outgoing,
      AbortSignal.any(signals),
    )
    channel.setTimeout(30000, () => channel.destroy(new Error('Service response timed out')))
    const response = once(channel, 'response', { signal: AbortSignal.any(signals) })
    req.pipe(channel)
    const [received] = await response
    channel.setTimeout(0)
    res.writeHead(Number(received[':status']), headers(received))
    await pipeline(channel, res)
  }
  async close() {
    for (const controller of this.active.values()) controller.abort()
    const server = this.server
    if (!server?.listening) return
    const closed = new Promise<void>((resolve) => server.close(() => resolve()))
    server.closeAllConnections()
    await closed
  }
}
