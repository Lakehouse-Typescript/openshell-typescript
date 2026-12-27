import { create, toBinary, toJson } from '@bufbuild/protobuf'
import { timestampMs } from '@bufbuild/protobuf/wkt'
import { Code } from '@connectrpc/connect'
import { createHash } from 'node:crypto'
import { decodeJwt } from 'jose'
import { postForm } from './oauth.js'
import { fail } from './resources.js'
import { tokenEndpoint } from './secrets.js'
import { domain, verifiedIdentity, workloadApi, type WorkloadIdentitySource } from './spiffe.js'
import {
  NetworkEndpointSchema,
  NetworkPolicyRuleSchema,
  ProviderProfileCredentialSchema,
  ProviderCredentialTokenGrantType as Kind,
  type ProviderProfile,
  type ProviderProfileCredential,
  type Provider,
  type ProviderCredentialTokenGrant,
} from './raw.js'

const accessType = 'urn:ietf:params:oauth:token-type:access_token'
const assertionType = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
const exchangeType = 'urn:ietf:params:oauth:grant-type:token-exchange'
export interface GrantRoute {
  name: string
  tokenUrl: string
  ca?: string
  audience: string
  scopes: string[]
  jwtSvidAudience: string
  gatewaySpiffeId: string
  /** Must contain a literal {sandboxId} path segment. */
  sandboxSpiffeId: string
  subjectCredential?: string
  workloadSocket?: string
  identity?: WorkloadIdentitySource
}
export type ApprovedGrant = GrantRoute & { identity: WorkloadIdentitySource }
function plain(value: string) {
  return typeof value === 'string' && /^[\x21-\x7e]{1,2048}$/.test(value)
}
function scopes(values: string[]) {
  return (
    Array.isArray(values) &&
    values.length <= 64 &&
    values.every(plain) &&
    new Set(values).size === values.length
  )
}
function issuer(url: string) {
  return typeof url === 'string' && url.startsWith('https://') && tokenEndpoint(url) === url
}
export function approveGrant(input: GrantRoute): ApprovedGrant {
  if (
    !input ||
    !issuer(input.tokenUrl) ||
    !plain(input.name) ||
    !plain(input.audience) ||
    !scopes(input.scopes) ||
    !plain(input.jwtSvidAudience) ||
    !input.sandboxSpiffeId?.split('/').includes('{sandboxId}') ||
    domain(input.gatewaySpiffeId) !== domain(input.sandboxSpiffeId.replace('{sandboxId}', 'sandbox')) ||
    (input.subjectCredential !== undefined && !plain(input.subjectCredential)) ||
    (input.ca !== undefined &&
      (typeof input.ca !== 'string' || !input.ca.includes('-----BEGIN CERTIFICATE-----'))) ||
    Boolean(input.workloadSocket) === Boolean(input.identity) ||
    Object.keys(input).some(
      (k) =>
        ![
          'name',
          'tokenUrl',
          'ca',
          'audience',
          'scopes',
          'jwtSvidAudience',
          'gatewaySpiffeId',
          'sandboxSpiffeId',
          'subjectCredential',
          'workloadSocket',
          'identity',
        ].includes(k),
    )
  )
    throw new TypeError('Choose an exact issuer, scope set and workload identities for the grant')
  const identity = input.identity ?? workloadApi(input.workloadSocket!)
  if (typeof identity.assertion !== 'function' || typeof identity.bundle !== 'function')
    throw new TypeError('Invalid workload identity source')
  return { ...input, scopes: [...input.scopes], identity }
}
export function validateGrant(c: ProviderProfileCredential, profile: ProviderProfile) {
  const g = c.tokenGrant!
  if (
    !issuer(g.tokenEndpoint) ||
    c.refresh ||
    c.stablePlaceholder ||
    c.$unknown?.length ||
    g.$unknown?.length ||
    c.authStyle !== 'bearer' ||
    c.headerName.toLowerCase() !== 'authorization' ||
    c.queryParam ||
    c.pathTemplate ||
    (g.jwtSvidAudience && !plain(g.jwtSvidAudience)) ||
    (g.audience && !plain(g.audience)) ||
    !scopes(g.scopes) ||
    g.audienceOverrides.some(
      (o) => o.$unknown?.length || !plain(o.audience) || !scopes(o.scopes) || o.port > 65535 || o.path,
    ) ||
    (g.cacheTtl && (g.cacheTtl.seconds < 0n || g.cacheTtl.seconds > 3600n || g.cacheTtl.nanos !== 0)) ||
    (g.clientAssertionType &&
      ![assertionType, 'urn:ietf:params:oauth:client-assertion-type:jwt-spiffe'].includes(
        g.clientAssertionType,
      )) ||
    (g.requestedTokenType && g.requestedTokenType !== accessType)
  )
    fail('Invalid token grant')
  const s = g.subjectToken
  if (g.grantType === Kind.TOKEN_EXCHANGE) {
    const subject = profile.credentials.find((item) => item.name === s?.credential)
    if (
      !subject ||
      !s ||
      s.source !== 'provider_credential' ||
      s.$unknown?.length ||
      subject.tokenGrant ||
      subject.refresh ||
      subject.envVars.length ||
      subject.stablePlaceholder ||
      !subject.required ||
      subject.authStyle ||
      subject.headerName ||
      subject.pathTemplate ||
      subject.queryParam ||
      subject.$unknown?.length ||
      (s.subjectTokenType &&
        ![accessType, 'urn:ietf:params:oauth:token-type:jwt'].includes(s.subjectTokenType))
    )
      fail('Declare a gateway-only subject credential')
  } else if (![Kind.UNSPECIFIED, Kind.CLIENT_CREDENTIALS].includes(g.grantType) || s || g.requestedTokenType)
    fail('Unsupported grant type')
}

// Matches the upstream canonical rule encoding for the admitted REST subset.
// Each endpoint has an empty GraphQL map and no nested matcher maps.
function owner(profile: ProviderProfile, id: string, index: number) {
  const size = (n: number) => {
    const bytes = Buffer.alloc(8)
    bytes.writeBigUInt64LE(BigInt(n))
    return bytes
  }
  const field = (value: Uint8Array) => Buffer.concat([size(value.length), value])
  const rule = create(NetworkPolicyRuleSchema, { endpoints: profile.endpoints, binaries: profile.binaries })
  const bytes = Buffer.concat([
    field(toBinary(NetworkPolicyRuleSchema, rule)),
    ...rule.endpoints.flatMap((_, i) => [size(i), field(Buffer.from('graphql_persisted_queries')), size(0)]),
  ])
  return (
    'grant-owner:v1:' +
    createHash('sha256')
      .update(field(Buffer.from('openshell:provider-token-grant-owner:v1')))
      .update(field(Buffer.from(id)))
      .update(field(bytes))
      .update(size(index))
      .digest('hex')
  )
}

export interface ConfiguredGrant {
  key: string
  credential: ProviderProfileCredential
  approval: ApprovedGrant
  subjectExpires: number
}
export function configuredGrant(
  approval: ApprovedGrant,
  profile: ProviderProfile,
  provider: Provider,
  credential: ProviderProfileCredential,
  destination: URL,
  index: number,
): ConfiguredGrant | undefined {
  const g = credential.tokenGrant
  if (
    !g ||
    credential.name !== approval.name ||
    g.tokenEndpoint !== approval.tokenUrl ||
    g.subjectToken?.credential !== approval.subjectCredential ||
    profile.endpoints.some(
      (ep) =>
        ep.$unknown?.length ||
        Object.keys(toJson(NetworkEndpointSchema, ep)!).some(
          (k) => !['host', 'port', 'ports', 'protocol', 'tls', 'enforcement', 'access'].includes(k),
        ),
    )
  )
    return
  const expectedAudience =
    g.jwtSvidAudience || (/^(.*?\/realms\/[^/]+)\//.exec(g.tokenEndpoint)?.[1] ?? g.tokenEndpoint)
  if (expectedAudience !== approval.jwtSvidAudience) return
  const host = destination.hostname,
    port = Number(destination.port || 443)
  const overrides = g.audienceOverrides.filter(
    (o) => (!o.host || o.host.toLowerCase() === host) && (!o.port || o.port === port),
  )
  const audience = overrides[0]?.audience ?? g.audience
  const selected = overrides[0]?.scopes.length ? overrides[0].scopes : g.scopes
  if (
    overrides.length > 1 ||
    audience !== approval.audience ||
    selected.length !== approval.scopes.length ||
    !selected.every((s) => approval.scopes.includes(s))
  )
    return
  const key = approval.subjectCredential
  if (key && !Object.hasOwn(provider.credentials, key)) return
  const until = key ? provider.credentialExpirationTimes[key] : undefined
  const meta = provider.metadata!
  const stamp = owner(profile, meta.id, index)
  return {
    approval,
    subjectExpires: until ? timestampMs(until) : Infinity,
    key: [host, port, '', stamp, meta.name + ':' + credential.name].join('\t'),
    credential: create(ProviderProfileCredentialSchema, {
      ...credential,
      tokenGrantOwners: [stamp],
      tokenGrant: { ...g, audience, scopes: [...selected], audienceOverrides: [] },
    }),
  }
}

export type Selection = { key: string; provider?: string; svid?: string }
export type AccessToken = { accessToken: string; expiresAfter: { seconds: bigint }; tokenType: string }
export type GrantHandler = (selection: Selection, authorize: () => Promise<void>) => Promise<AccessToken>
type Token = { value: string; until: number }
function expiry(token: string) {
  // Unverified expiry can only shorten the issuer's lifetime.
  try {
    const { exp } = decodeJwt(token)
    if (typeof exp === 'number' && Number.isFinite(exp)) return exp * 1000
  } catch {
    /* Opaque bearer. */
  }
  return Infinity
}
async function requestToken(
  route: ApprovedGrant,
  g: ProviderCredentialTokenGrant,
  assertion: string,
  subject: string | undefined,
  intermediate: string | undefined,
  signal: AbortSignal,
) {
  const form = new URLSearchParams({
    grant_type: subject ? exchangeType : 'client_credentials',
    client_assertion_type: g.clientAssertionType || assertionType,
    client_assertion: assertion,
    audience: intermediate ?? route.audience,
  })
  if (subject) {
    form.set('subject_token', subject)
    form.set('subject_token_type', intermediate ? g.subjectToken?.subjectTokenType || accessType : accessType)
    form.set('requested_token_type', accessType)
  }
  if (!intermediate && route.scopes.length) form.set('scope', route.scopes.join(' '))
  const start = Date.now()
  const data = await postForm(route, form, signal)
  const value = data.access_token
  const lifetime = data.expires_in === undefined ? 300 : data.expires_in
  if (
    typeof value !== 'string' ||
    !/^[-A-Za-z0-9._~+/]+=*$/.test(value) ||
    value.length > 8192 ||
    value === subject ||
    value === assertion ||
    (data.token_type !== undefined &&
      (typeof data.token_type !== 'string' || data.token_type.toLowerCase() !== 'bearer')) ||
    !Number.isSafeInteger(lifetime) ||
    Number(lifetime) <= 0
  )
    throw new Error('Invalid grant response')
  const deadline = Math.min(start + Math.min(3600, Number(lifetime)) * 1000, expiry(value))
  return { value, until: deadline }
}

export class GrantPool {
  private entries = new Map<string, Token & { cacheUntil: number }>()
  private pending = new Map<string, Promise<Token>>()
  private lifetime = new AbortController()
  revoke() {
    this.lifetime.abort()
    this.lifetime = new AbortController()
    this.entries.clear()
    this.pending.clear()
  }
  async obtain(
    sandboxId: string,
    configured: ConfiguredGrant,
    placeholder: string,
    subject: () => string | undefined,
    authorize: () => Promise<void>,
    provided?: string,
  ): Promise<AccessToken> {
    const { approval, credential, subjectExpires } = configured
    const g = credential.tokenGrant!
    const id = approval.sandboxSpiffeId.replace('{sandboxId}', sandboxId)
    const intermediate = provided !== undefined
    const signal = AbortSignal.any([this.lifetime.signal, AbortSignal.timeout(10000)])
    const check = async () => {
      signal.throwIfAborted()
      await authorize()
      signal.throwIfAborted()
      if (Date.now() >= subjectExpires) throw new Error('Expired subject')
    }
    try {
      await check()
      if (intermediate && (!provided || !g.subjectToken)) throw new Error('Expected an exchange credential')
      // Every caller supplying an assertion is verified even on a cache hit.
      const verified = intermediate
        ? await verifiedIdentity(approval.identity, id, approval.jwtSvidAudience, signal, provided)
        : undefined
      await check()
      const cacheKey = placeholder + (intermediate ? '/intermediate' : '/access')
      const existing = this.entries.get(cacheKey)
      let token: Token | undefined =
        existing && existing.cacheUntil > Date.now() && existing.until > Date.now() + 1000
          ? existing
          : undefined
      if (!token) {
        let operation = this.pending.get(cacheKey)
        if (!operation) {
          if (this.pending.size >= 16) throw new Error('Too many pending grants')
          const acquire = async () => {
            const assertion =
              verified ?? (await verifiedIdentity(approval.identity, id, approval.jwtSvidAudience, signal))
            await check()
            let limit = Math.min(subjectExpires, assertion.expires)
            let first: Token | undefined
            if (g.subjectToken) {
              const gateway = await verifiedIdentity(
                approval.identity,
                approval.gatewaySpiffeId,
                approval.jwtSvidAudience,
                signal,
              )
              if (gateway.issuer !== assertion.issuer) throw new Error('Identity issuer mismatch')
              await check()
              const stored = subject()
              if (!stored) throw new Error('Missing subject')
              limit = Math.min(limit, expiry(stored), gateway.expires)
              if (limit <= Date.now()) throw new Error('Expired subject')
              first = await requestToken(approval, g, gateway.assertion, stored, id, signal)
              limit = Math.min(limit, first.until)
              await check()
              if (limit <= Date.now()) throw new Error('Expired intermediate')
            }
            const final = intermediate
              ? first!
              : await requestToken(approval, g, assertion.assertion, first?.value, undefined, signal)
            await check()
            const now = Date.now()
            const until = Math.min(final.until, limit)
            if (until <= now + 1000) throw new Error('Expired grant')
            const cacheUntil = g.cacheTtl
              ? Math.min(until, now + Number(g.cacheTtl.seconds) * 1000)
              : Math.max(now + 1000, until - 30000)
            const result = { value: final.value, until, cacheUntil }
            if (cacheUntil > now) {
              if (this.entries.size >= 64) this.entries.delete(this.entries.keys().next().value!)
              this.entries.set(cacheKey, result)
            }
            return result
          }
          operation = acquire().finally(() => {
            if (this.pending.get(cacheKey) === operation) this.pending.delete(cacheKey)
          })
          this.pending.set(cacheKey, operation)
        }
        token = await operation
      }
      await check()
      const seconds = Math.floor((Math.min(token.until, verified?.expires ?? Infinity) - Date.now()) / 1000)
      if (seconds < 1) throw new Error('Expired grant')
      return { accessToken: token.value, tokenType: 'Bearer', expiresAfter: { seconds: BigInt(seconds) } }
    } catch {
      fail('Provider grant unavailable', Code.FailedPrecondition)
    }
  }
}
