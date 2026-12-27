import { request } from 'node:https'

import {
  ProviderCredentialRefreshStrategy as Strategy,
  ProviderCredentialRefreshRecoveryAction as Recovery,
  type ProviderCredentialRefresh,
} from './raw.js'
import { tokenEndpoint } from './secrets.js'
import { fail, nameOf } from './resources.js'

export interface RefreshRoute {
  workspace: string
  provider: string
  credential: string
  tokenUrl: string
  /** Optional trusted issuer CA in PEM format. */
  ca?: string
}
export function approvedIssuers(input: RefreshRoute[]) {
  if (!Array.isArray(input)) throw new TypeError('Supply an array of refresh routes')
  const routes = new Map<string, RefreshRoute>()
  for (const route of input) {
    if (
      !route ||
      typeof route.tokenUrl !== 'string' ||
      !route.tokenUrl.startsWith('https://') ||
      route.tokenUrl !== tokenEndpoint(route.tokenUrl) ||
      typeof route.workspace !== 'string' ||
      typeof route.provider !== 'string' ||
      typeof route.credential !== 'string' ||
      !/^[A-Za-z_][A-Za-z0-9_]{0,255}$/.test(route.credential) ||
      Object.keys(route).some(
        (k) => !['workspace', 'provider', 'credential', 'tokenUrl', 'ca'].includes(k),
      ) ||
      (route.ca !== undefined &&
        (typeof route.ca !== 'string' || !route.ca.includes('-----BEGIN CERTIFICATE-----')))
    )
      throw new TypeError('Choose an exact HTTPS token endpoint and provider credential')
    const key = nameOf(route.workspace) + '/' + nameOf(route.provider) + '/' + route.credential
    if (routes.has(key)) throw new TypeError('Choose one token endpoint per provider credential')
    routes.set(key, { ...route })
  }
  return routes
}

const allowed = new Set([
  'client_id',
  'client_secret',
  'refresh_token',
  'token_endpoint_auth_method',
  'scope',
  'scopes',
  'resource',
  'refresh_before_seconds',
  'max_lifetime_seconds',
])
type Fields = Record<string, string>
export function oauthProfile(r: ProviderCredentialRefresh) {
  if (
    ![Strategy.OAUTH2_CLIENT_CREDENTIALS, Strategy.OAUTH2_REFRESH_TOKEN].includes(r.strategy) ||
    r.$unknown?.length ||
    r.additionalOutputs.length
  )
    fail('Choose an OAuth client credentials or refresh token grant with one output')
  if (!r.tokenUrl.startsWith('https://') || tokenEndpoint(r.tokenUrl) !== r.tokenUrl)
    fail('Choose a canonical HTTPS token URL')
  if (
    r.material.some((m) => !allowed.has(m.name) || m.$unknown?.length) ||
    new Set(r.material.map((m) => m.name)).size !== r.material.length
  )
    fail('Choose distinct OAuth material fields')
  if (r.scopes.some((s) => !s || /\s/.test(s))) fail('Choose individual OAuth scopes')
  for (const d of [r.maxLifetime, r.refreshBefore])
    if (d && (d.seconds < 0 || d.seconds > 31536000n || d.nanos < 0 || d.nanos >= 1e9 || d.nanos % 1000000))
      fail('Choose durations up to a year with millisecond precision')
  if (r.maxLifetime && !(r.maxLifetime.seconds || r.maxLifetime.nanos)) fail('Choose a positive lifetime')
}
export function parameters(r: ProviderCredentialRefresh, fields: Fields) {
  oauthProfile(r)
  if (
    Object.entries(fields).some(
      ([key, value]) =>
        !allowed.has(key) || !value.trim() || Buffer.byteLength(value) > 8192 || value.includes('\0'),
    )
  )
    fail('Use supported nonempty OAuth fields up to 8192 bytes')
  if (!fields.client_id || r.material.some((item) => item.required && !Object.hasOwn(fields, item.name)))
    fail('Supply all required OAuth material')
  if ((r.strategy === Strategy.OAUTH2_REFRESH_TOKEN) !== Boolean(fields.refresh_token))
    fail('Supply a refresh token only for a refresh token grant')
  if (r.strategy === Strategy.OAUTH2_CLIENT_CREDENTIALS && !fields.client_secret)
    fail('Client credentials require a client secret')
  const auth = fields.token_endpoint_auth_method ?? (fields.client_secret ? 'client_secret_post' : 'none')
  if (
    !['none', 'client_secret_post', 'client_secret_basic'].includes(auth) ||
    (auth === 'none') === Boolean(fields.client_secret)
  )
    fail('Choose a compatible OAuth client authentication method')
  if (fields.resource && (!URL.canParse(fields.resource) || fields.resource.includes('#')))
    fail('Use an absolute resource URI without a fragment')
  if (fields.scope && fields.scopes) fail('Specify scopes once')
  const scopes = (fields.scope ?? fields.scopes)?.split(/[ ,]+/).filter(Boolean) ?? r.scopes
  if (r.scopes.length && scopes.some((scope) => !r.scopes.includes(scope)))
    fail('Select scopes declared by the profile')
  function ms(value: string | undefined, d: typeof r.maxLifetime, fallback: number) {
    if (value === undefined) return d ? Number(d.seconds) * 1000 + d.nanos / 1e6 : fallback
    if (!/^\d{1,8}$/.test(value) || Number(value) > 31536000) fail('Choose seconds up to one year')
    return Number(value) * 1000
  }
  const before = ms(fields.refresh_before_seconds, r.refreshBefore, 300000)
  const lifetime = Math.min(
    ms(fields.max_lifetime_seconds, undefined, 31536000000),
    ms(undefined, r.maxLifetime, 3600000),
  )
  if (!lifetime) fail('Choose a positive lifetime')
  return { auth, scope: scopes.join(' '), before, lifetime }
}

// Only gateway-defined classifications enter status, logs or RPC errors.
export class IssuerError extends Error {
  constructor(
    readonly code: string,
    readonly recovery = Recovery.INVESTIGATE,
    readonly subtype = '',
  ) {
    super(code)
  }
}
function classify(status: number, data: Record<string, unknown>, rotating: boolean): never {
  if (status === 429 || status >= 500) throw new IssuerError('oauth_token_endpoint_retryable', Recovery.RETRY)
  const id = data.error
  if (id === 'invalid_grant' && rotating)
    throw new IssuerError(
      'oauth_invalid_grant',
      Recovery.REAUTHORIZE,
      data.error_subtype === 'invalid_rapt' ? 'invalid_rapt' : '',
    )
  if (
    typeof id === 'string' &&
    [
      'invalid_client',
      'unauthorized_client',
      'invalid_scope',
      'invalid_request',
      'unsupported_grant_type',
      'invalid_target',
    ].includes(id)
  )
    throw new IssuerError('oauth_' + id, Recovery.FIX_CONFIGURATION)
  throw new IssuerError('oauth_unrecognized_error_response')
}

export async function exchange(
  route: RefreshRoute,
  profile: ProviderCredentialRefresh,
  fields: Fields,
  shutdown: AbortSignal,
) {
  const { scope, auth, lifetime, before } = parameters(profile, fields)
  const rotating = profile.strategy === Strategy.OAUTH2_REFRESH_TOKEN
  const form = new URLSearchParams({ grant_type: rotating ? 'refresh_token' : 'client_credentials' })
  const headers: Fields = { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' }
  if (auth === 'client_secret_basic') {
    const encode = (s: string) => new URLSearchParams([['', s]]).toString().slice(1)
    headers.authorization =
      'Basic ' +
      Buffer.from(encode(fields.client_id!) + ':' + encode(fields.client_secret!)).toString('base64')
  } else {
    form.set('client_id', fields.client_id!)
    if (fields.client_secret) form.set('client_secret', fields.client_secret)
  }
  if (rotating) form.set('refresh_token', fields.refresh_token!)
  if (scope) form.set('scope', scope)
  if (fields.resource) form.set('resource', fields.resource)
  const start = Date.now()
  const data = await postForm(route, form, shutdown, headers, rotating)
  const access = data.access_token
  const expires =
    data.expires_in === undefined
      ? Math.ceil(lifetime / 1000)
      : typeof data.expires_in === 'string' && /^\d+$/.test(data.expires_in)
        ? Number(data.expires_in)
        : data.expires_in
  if (
    typeof access !== 'string' ||
    access === fields.client_secret ||
    access === fields.refresh_token ||
    !/^[\x21-\x7e]{1,8192}$/.test(access) ||
    (data.token_type !== undefined && String(data.token_type).toLowerCase() !== 'bearer') ||
    typeof expires !== 'number' ||
    !Number.isSafeInteger(expires) ||
    expires <= 0
  )
    throw new IssuerError('oauth_invalid_response')
  const refresh = rotating ? data.refresh_token : undefined
  if (
    refresh !== undefined &&
    (typeof refresh !== 'string' ||
      !refresh.trim() ||
      Buffer.byteLength(refresh) > 8192 ||
      refresh.includes('\0'))
  )
    throw new IssuerError('oauth_invalid_response')
  const ttl = Math.min(expires * 1000, lifetime)
  const expiry = start + ttl
  if (expiry <= Date.now()) throw new IssuerError('oauth_expired_response', Recovery.RETRY)
  return { access, refresh, expiry, next: expiry - Math.min(before, Math.floor(ttl / 2)) }
}

export async function postForm(
  route: Pick<RefreshRoute, 'tokenUrl' | 'ca'>,
  form: URLSearchParams,
  shutdown: AbortSignal,
  headers: Fields = { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
  rotating = false,
) {
  const signal = AbortSignal.any([shutdown, AbortSignal.timeout(10000)])
  const response = await new Promise<import('node:http').IncomingMessage>((done, reject) => {
    const req = request(
      route.tokenUrl,
      { method: 'POST', agent: false, ca: route.ca, rejectUnauthorized: true, headers, signal },
      done,
    )
    req.on('error', reject)
    req.end(form.toString())
  })
  const status = response.statusCode ?? 502
  const parts: Buffer[] = []
  let size = 0
  for await (const part of response) {
    size += part.length
    if (size > 65536) throw new IssuerError('oauth_response_too_large')
    parts.push(part)
  }
  let data: Record<string, unknown> = {}
  try {
    const decoded = JSON.parse(Buffer.concat(parts).toString())
    if (decoded && typeof decoded === 'object' && !Array.isArray(decoded)) data = decoded
  } catch {
    /* Classify by HTTP status below. */
  }
  if (status !== 200) classify(status, data, rotating)
  return data
}
