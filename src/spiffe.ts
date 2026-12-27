import { createClient, type Client } from '@connectrpc/connect'
import { createGrpcTransport, Http2SessionManager } from '@connectrpc/connect-node'
import { createLocalJWKSet, jwtVerify, type JSONWebKeySet } from 'jose'
import { connect } from 'node:net'
import { isAbsolute } from 'node:path'
import { SpiffeWorkloadAPI } from './workload_pb.js'

/** Operators supply a workload identity broker, or select the local SPIFFE socket. */
export interface WorkloadIdentitySource {
  assertion(id: string, audience: string, signal: AbortSignal): Promise<string>
  bundle(trustDomain: string, signal: AbortSignal): Promise<JSONWebKeySet>
}
export function workloadApi(socket: string): WorkloadIdentitySource {
  if (!isAbsolute(socket) || socket.includes('\0'))
    throw new TypeError('Choose an absolute SPIFFE socket path')
  const baseUrl = 'http://localhost'
  const headers = { 'workload.spiffe.io': 'true' }
  async function use<T>(fn: (client: Client<typeof SpiffeWorkloadAPI>) => Promise<T>): Promise<T> {
    const sessionManager = new Http2SessionManager(
      baseUrl,
      {},
      { createConnection: () => connect({ path: socket }) },
    )
    const client = createClient(
      SpiffeWorkloadAPI,
      createGrpcTransport({ baseUrl, sessionManager, readMaxBytes: 1024 * 1024 }),
    )
    try {
      return await fn(client)
    } finally {
      sessionManager.abort()
    }
  }
  return {
    assertion(id, audience, signal) {
      return use(async (api) => {
        const { svids } = await api.fetchJWTSVID({ spiffeId: id, audience: [audience] }, { headers, signal })
        const selected = svids.filter((item) => item.spiffeId === id)
        if (selected.length !== 1) throw new Error('Expected a single workload identity')
        return selected[0]!.svid
      })
    },
    bundle(domain, signal) {
      return use(async (api) => {
        for await (const { bundles } of api.fetchJWTBundles({}, { headers, signal })) {
          const bytes = bundles['spiffe://' + domain]
          if (!bytes) break
          return JSON.parse(Buffer.from(bytes).toString('utf8')) as JSONWebKeySet
        }
        throw new Error('Workload trust bundle unavailable')
      })
    },
  }
}

export function domain(id: string) {
  const match = /^spiffe:\/\/([a-z0-9._-]{1,255})(\/[a-zA-Z0-9._-]+)+$/.exec(id)
  if (!match || id.split('/').some((p) => p === '.' || p === '..') || id.length > 2048)
    throw new TypeError('Expected a canonical SPIFFE ID')
  return match[1]!
}

export async function verifiedIdentity(
  source: WorkloadIdentitySource,
  id: string,
  audience: string,
  signal: AbortSignal,
  provided?: string,
) {
  const trust = domain(id)
  signal.throwIfAborted()
  const cancelled = Promise.withResolvers<never>()
  const abort = () => cancelled.reject(signal.reason)
  signal.addEventListener('abort', abort, { once: true })
  const [bundle, assertion] = await Promise.race([
    Promise.all([
      Promise.resolve().then(() => source.bundle(trust, signal)),
      Promise.resolve().then(() => provided ?? source.assertion(id, audience, signal)),
    ]),
    cancelled.promise,
  ]).finally(() => signal.removeEventListener('abort', abort))
  if (!assertion || assertion.length > 16384 || !Array.isArray(bundle.keys) || bundle.keys.length > 128)
    throw new Error('Invalid workload identity')
  const keys = bundle.keys
    .filter((k) => k.use === 'jwt-svid' && !!k.kid && !k.d && ['EC', 'RSA', 'OKP'].includes(k.kty ?? ''))
    .map((k) => ({ ...k, use: 'sig' }))
  const { payload, protectedHeader } = await jwtVerify(assertion, createLocalJWKSet({ keys }), {
    algorithms: ['ES256', 'ES384', 'RS256', 'RS384', 'RS512', 'EdDSA'],
    audience,
    subject: id,
    requiredClaims: ['exp', 'sub', 'aud'],
  })
  if (
    !protectedHeader.kid ||
    (protectedHeader.typ && protectedHeader.typ.toUpperCase() !== 'JWT') ||
    (payload.iat !== undefined && payload.iat > Date.now() / 1000) ||
    !Number.isSafeInteger(payload.exp)
  )
    throw new Error('Invalid workload identity')
  return { assertion, issuer: payload.iss, expires: payload.exp! * 1000 }
}
