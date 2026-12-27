import {
  approveGrant,
  configuredGrant,
  type GrantRoute,
  type ApprovedGrant,
  type ConfiguredGrant,
} from './grants.js'
import { request } from 'node:https'
import { toJson } from '@bufbuild/protobuf'
import { randomBytes, createHmac } from 'node:crypto'
import type { IncomingHttpHeaders, ServerHttp2Stream } from 'node:http2'
import {
  NetworkEndpointSchema,
  EndpointResult as Result,
  NetworkAccessPreset as Access,
  NetworkEnforcementMode as Enforcement,
  NetworkTlsMode as TLS,
  ProviderReadinessReason as Reason,
  type Provider,
  type ProviderProfile,
} from './raw.js'
import { nameOf } from './resources.js'

/** Operator authorization for one workspace, executable and HTTPS destination. */
export interface NetworkRoute {
  workspace: string
  origin: string
  binary: string
  paths: string[]
  methods: ('GET' | 'HEAD' | 'POST')[]
  /** Optional private CA certificate in PEM format. */
  ca?: string
}
export interface ProviderRoute extends NetworkRoute {
  grant?: GrantRoute
  provider: string
  credential: string
}
export type Destination = NetworkRoute & { destination: URL }
type Route = Omit<ProviderRoute, 'grant'> & { destination: URL; grant?: ApprovedGrant }
type Obtain = (binding: Delivery) => Promise<string>
export type Delivery = {
  dynamic?: ConfiguredGrant
  stable: boolean
  route: Route
  placeholder: string
  provider: Provider
}
export type Bridge = {
  binaries: string[]
  handle: (session: string, stream: ServerHttp2Stream, headers: IncomingHttpHeaders) => Promise<void>
}
const exactPath = (path: string) =>
  /^\/[A-Za-z0-9_./~-]*$/.test(path) &&
  !path.includes('//') &&
  !path.split('/').some((segment) => segment === '.' || segment === '..')
function destination(route: NetworkRoute) {
  const destination = new URL(route.origin)
  if (
    destination.protocol !== 'https:' ||
    destination.origin !== route.origin ||
    typeof route.binary !== 'string' ||
    !exactPath(route.binary) ||
    /^\/(?:sandbox|tmp|proc|dev)(?:\/|$)/.test(route.binary) ||
    !Array.isArray(route.paths) ||
    !route.paths.length ||
    !route.paths.every((path) => typeof path === 'string' && path.length <= 1024 && exactPath(path)) ||
    !Array.isArray(route.methods) ||
    !route.methods.length ||
    !route.methods.every((method) => ['GET', 'HEAD', 'POST'].includes(method)) ||
    (route.ca !== undefined &&
      (typeof route.ca !== 'string' || !route.ca.includes('-----BEGIN CERTIFICATE-----')))
  )
    throw new TypeError('Choose an exact HTTPS origin, executable, paths and methods')
  return { ...route, destination, paths: [...route.paths], methods: [...route.methods] }
}
export function networkRoutes(input: NetworkRoute[]) {
  if (!Array.isArray(input)) throw new TypeError('Supply an array of HTTPS routes')
  const table = new Map<string, Destination>()
  for (const route of input) {
    if (
      !route ||
      typeof route.workspace !== 'string' ||
      Object.keys(route).some((k) => !['workspace', 'origin', 'binary', 'methods', 'paths', 'ca'].includes(k))
    )
      throw new TypeError('Choose an explicit HTTPS route and workspace')
    const item = destination(route)
    const key = nameOf(route.workspace) + '/' + item.destination.host + item.binary
    if (table.has(key)) throw new TypeError('Choose one route per workspace, destination and executable')
    table.set(key, item)
  }
  return table
}
export function routes(input: ProviderRoute[]) {
  if (!Array.isArray(input)) throw new TypeError('Supply an array of provider routes')
  const table = new Map<string, Route>()
  for (const route of input) {
    if (
      !route ||
      typeof route !== 'object' ||
      typeof route.workspace !== 'string' ||
      typeof route.provider !== 'string' ||
      Object.keys(route).some(
        (key) =>
          ![
            'workspace',
            'provider',
            'credential',
            'grant',
            'origin',
            'binary',
            'methods',
            'paths',
            'ca',
          ].includes(key),
      )
    )
      throw new TypeError('Choose an explicit provider route with a workspace and a provider')
    const id = nameOf(route.workspace) + '/' + nameOf(route.provider)
    if (
      table.has(id) ||
      typeof route.credential !== 'string' ||
      !/^([A-Z_][A-Z0-9_]{0,255})$/.test(route.credential) ||
      route.credential.startsWith('OPENSHELL_')
    )
      throw new TypeError(
        'Choose one exact HTTPS origin, executable, credential, paths and methods per workspace provider',
      )
    table.set(id, {
      ...destination(route),
      grant: route.grant === undefined ? undefined : approveGrant(route.grant),
      credential: route.credential,
      provider: route.provider,
    })
  }
  return table
}
export function urlKey(name: string) {
  return 'OPENSHELL_PROVIDER_' + name.toUpperCase().replaceAll('-', '_') + '_URL'
}
export class Egress {
  private readonly key = randomBytes(32)
  private readonly calls = new Map<string, Set<AbortController>>()
  readonly binaries: string[]
  constructor(
    private table: ReturnType<typeof routes>,
    private read: (p: Provider) => Record<string, string>,
    private grantEpoch: (p: Provider, key: string) => string | undefined,
  ) {
    this.binaries = [...new Set([...table.values()].map((route) => route.binary))]
  }
  dynamicKey(p: Provider) {
    const route = this.table.get(p.metadata!.workspace + '/' + p.metadata!.name)
    return route?.grant ? [route.credential] : []
  }
  resolve(
    p: Provider,
    profile: ProviderProfile | undefined,
    session: string,
    epoch: string,
    binaries: readonly string[],
  ): Delivery | Reason {
    const meta = p.metadata!
    const route = this.table.get(meta.workspace + '/' + meta.name)
    if (
      !route ||
      !profile ||
      !binaries.includes(route.binary) ||
      !profile.binaries.some((b) => b.path === route.binary)
    )
      return Reason.LOCAL_POLICY
    const { credential, destination } = route
    const declarations = profile.credentials.filter((c) =>
      route.grant
        ? c.name === route.grant.name && c.tokenGrant
        : !c.tokenGrant && c.envVars.includes(credential),
    )
    const decl = declarations[0]
    if (
      declarations.length !== 1 ||
      !decl ||
      decl.authStyle !== 'bearer' ||
      decl.headerName.toLowerCase() !== 'authorization' ||
      decl.queryParam ||
      decl.pathTemplate ||
      decl.$unknown?.length ||
      (route.grant
        ? decl.envVars.length && !decl.envVars.includes(credential)
        : !Object.hasOwn(p.credentials, credential) || Object.keys(p.credentials).length !== 1) ||
      (p.type === 'google-vertex-ai' && credential === 'GOOGLE_SERVICE_ACCOUNT_KEY')
    )
      return Reason.CREDENTIALS_WITHHELD
    const expiration = p.credentialExpirationTimes[credential]
    if (
      expiration &&
      expiration.seconds * 1000000000n + BigInt(expiration.nanos) <= BigInt(Date.now()) * 1000000n
    )
      return Reason.CREDENTIAL_EXPIRED
    // Restrict the supported endpoint subset. Richer policies require an
    // evaluator for every constraint before the route can become usable.
    const endpoints = profile.endpoints.filter(
      (ep) =>
        ep.host.toLowerCase() === destination.hostname &&
        (ep.ports.length ? ep.ports : [ep.port]).includes(Number(destination.port || 443)),
    )
    const ep = endpoints[0]
    if (
      endpoints.length !== 1 ||
      !ep ||
      ep.protocol !== 'rest' ||
      ep.enforcement !== Enforcement.ENFORCE ||
      ![TLS.UNSPECIFIED, TLS.TERMINATE].includes(ep.tls) ||
      Object.keys(toJson(NetworkEndpointSchema, ep)!).some(
        (key) => !['host', 'port', 'ports', 'protocol', 'tls', 'enforcement', 'access'].includes(key),
      ) ||
      ep.$unknown?.length ||
      ![Access.READ_ONLY, Access.READ_WRITE, Access.FULL].includes(ep.access) ||
      (ep.access === Access.READ_ONLY && route.methods.includes('POST'))
    )
      return Reason.LOCAL_POLICY
    const dynamic =
      route.grant &&
      configuredGrant(route.grant, profile, p, decl, destination, profile.endpoints.indexOf(ep))
    if (route.grant && !dynamic) return Reason.CREDENTIALS_WITHHELD
    if (dynamic && dynamic.subjectExpires <= Date.now()) return Reason.CREDENTIAL_EXPIRED
    const grant = dynamic ? undefined : this.grantEpoch(p, credential)
    const fingerprint = JSON.stringify([
      session,
      epoch,
      meta.id,
      // A renewed grant keeps its identity until reconfiguration. Explicit
      // static placeholders follow the provider identity across value changes.
      grant ?? (decl.stablePlaceholder ? 'static' : String(meta.resourceVersion)),
      String(profile.resourceVersion),
      credential,
    ])
    const placeholder = 'openshell-' + createHmac('sha256', this.key).update(fingerprint).digest('base64url')
    return { dynamic, route, placeholder, provider: p, stable: grant !== undefined || decl.stablePlaceholder }
  }
  revoke(sandboxId: string) {
    for (const controller of this.calls.get(sandboxId) ?? []) controller.abort()
    this.calls.delete(sandboxId)
  }
  async forward(
    id: string,
    stream: ServerHttp2Stream,
    headers: IncomingHttpHeaders,
    resolve: (name: string) => Delivery | undefined,
    obtain: Obtain,
  ) {
    const target = /^\/([a-z0-9-]{1,63})(\/.*)$/.exec(String(headers[':path']))
    const name = target?.[1],
      path = target?.[2]
    const method = String(headers[':method'])
    const binding = name && resolve(name)
    if (
      !path ||
      !binding ||
      !binding.route.paths.includes(path) ||
      !binding.route.methods.some((v) => v === method) ||
      headers['x-openshell-binary'] !== binding.route.binary ||
      headers.authorization !== 'Bearer ' + binding.placeholder
    )
      return deny(stream)
    return this.proxy(
      id,
      stream,
      headers,
      path,
      binding.route,
      () => resolve(name)?.placeholder === binding.placeholder,
      binding,
      obtain,
    )
  }
  async proxy(
    id: string,
    stream: ServerHttp2Stream,
    headers: IncomingHttpHeaders,
    path: string,
    route: Destination,
    current: () => boolean,
    binding?: Delivery,
    obtain?: Obtain,
  ) {
    const method = String(headers[':method'])
    let result = Result.POLICY_DENIED
    const send = (status: number, data?: Buffer) => {
      if (stream.destroyed || stream.closed || stream.headersSent) return
      if (!stream.readableEnded) stream.resume()
      stream.respond({
        ':status': status,
        'content-type': 'application/json',
        'cache-control': 'no-store',
        'x-openshell-result': String(result),
      })
      stream.end(data)
    }
    if (
      !current() ||
      headers['x-openshell-binary'] !== route.binary ||
      !route.paths.includes(path) ||
      !route.methods.some((m) => m === method)
    )
      return send(403)
    const calls = this.calls.get(id) ?? new Set<AbortController>()
    if (calls.size >= 16) return send(429)
    const control = new AbortController()
    calls.add(control)
    this.calls.set(id, calls)
    const expiry = binding?.provider.credentialExpirationTimes[binding.route.credential]
    const remaining = expiry
      ? Number(expiry.seconds * 1000n + BigInt(Math.trunc(expiry.nanos / 1000000))) - Date.now()
      : 30000
    const signal = AbortSignal.any([
      control.signal,
      AbortSignal.timeout(Math.min(30000, Math.max(0, remaining))),
    ])
    const stop = () => {
      if (!stream.headersSent) send(504)
    }
    signal.addEventListener('abort', stop, { once: true })
    stream.once('close', () => control.abort())
    try {
      const chunks: Buffer[] = []
      let size = 0
      for await (const part of stream) {
        size += part.length
        if (size > 1024 * 1024 || method !== 'POST') return send(413)
        chunks.push(part)
      }
      const data = Buffer.concat(chunks)
      if (method === 'POST') {
        if (headers['content-type']?.split(';')[0]?.trim().toLowerCase() !== 'application/json')
          return send(415)
        try {
          JSON.parse(data.toString())
        } catch {
          return send(400)
        }
      }
      signal.throwIfAborted()
      if (!current()) return send(403)
      const value = binding?.dynamic
        ? await obtain?.(binding)
        : binding && this.read(binding.provider)[binding.route.credential]
      signal.throwIfAborted()
      if (!current()) return send(403)
      if (binding && (!value || !/^[\x21-\x7e]+$/.test(value))) return send(403)
      result = Result.TRANSPORT_FAILED
      const response = await new Promise<import('node:http').IncomingMessage>((done, reject) => {
        const req = request(
          new URL(path, route.destination),
          {
            agent: false,
            method,
            ca: route.ca,
            rejectUnauthorized: true,
            signal,
            headers: {
              ...(value ? { authorization: 'Bearer ' + value } : {}),
              accept: 'application/json',
              ...(method === 'POST'
                ? { 'content-type': 'application/json', 'content-length': data.length }
                : {}),
            },
          },
          done,
        )
        req.on('error', reject)
        req.end(data)
      })
      result = (response.statusCode ?? 502) < 400 ? Result.HTTP_RESPONSE_RECEIVED : Result.UPSTREAM_REJECTED
      const buffers: Buffer[] = []
      let received = 0
      for await (const part of response) {
        received += part.length
        if (received > 8 * 1024 * 1024) return send(502)
        buffers.push(part)
      }
      const body = Buffer.concat(buffers)
      const status = response.statusCode ?? 502
      if (signal.aborted) return
      if (!current()) return send(403)
      if (
        (status >= 300 && status < 400) ||
        response.headers['content-encoding'] ||
        (value && body.includes(value))
      )
        return send(502)
      send(status, body)
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code ?? ''
      if (
        /^(ERR_TLS_|ERR_SSL_|CERT_|DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_VERIFY_LEAF_SIGNATURE)/.test(
          code,
        )
      )
        result = Result.TLS_FAILED
      if (!stream.headersSent) send(502)
    } finally {
      signal.removeEventListener('abort', stop)
      calls.delete(control)
      if (!calls.size && this.calls.get(id) === calls) this.calls.delete(id)
    }
  }
}

export function deny(stream: ServerHttp2Stream, status = 403) {
  if (stream.closed || stream.destroyed || stream.headersSent) return
  stream.resume()
  stream.respond({ ':status': status, 'x-openshell-result': String(Result.POLICY_DENIED) })
  stream.end()
}
