import { create, fromBinary, toBinary } from '@bufbuild/protobuf'
import { timestampFromMs, timestampMs, timestampNow, type Timestamp } from '@bufbuild/protobuf/wkt'
import { Code, ConnectError, type ServiceImpl } from '@connectrpc/connect'
import { randomUUID } from 'node:crypto'
import {
  DeletionOutcome,
  ProviderCredentialRefreshRecoveryAction as Recovery,
  ProviderCredentialRefreshStatusSchema as Status,
  ProviderCredentialRefreshStrategy as Strategy,
  type ProviderCredentialRefreshStatus,
  type OpenShell,
  type Provider,
} from './raw.js'
import type { providers } from './providers.js'
import type { secrets } from './secrets.js'
import { environmentKey, type Scoped } from './profiles.js'
import { fail, nameOf } from './resources.js'
import { approvedIssuers, exchange, IssuerError, parameters, type RefreshRoute } from './oauth.js'

type Fields = Record<string, string>
type Selection = Scoped & { provider: string; credentialKey: string }
export interface RefreshConfig {
  endpoint: string
  material: Fields
  secretIds: Fields
  status: string
  revision: string
}
type PublicState = { status: ProviderCredentialRefreshStatus; revision: string; secretIds: string[] }
function pack(s: ProviderCredentialRefreshStatus) {
  return Buffer.from(toBinary(Status, s)).toString('base64')
}
function unpack(c: RefreshConfig) {
  return fromBinary(Status, Buffer.from(c.status, 'base64'))
}
function stamp(t: Timestamp) {
  if (t.seconds < -62135596800n || t.seconds > 253402300799n || t.nanos < 0 || t.nanos >= 1e9)
    fail('Choose a valid expiration time')
  return timestampMs(t)
}
function failure(status: ProviderCredentialRefreshStatus, problem: IssuerError) {
  const action = problem.recovery
  return create(Status, {
    ...status,
    status:
      action === Recovery.RETRY
        ? 'error'
        : action === Recovery.REAUTHORIZE
          ? 'reauthorization_required'
          : action === Recovery.FIX_CONFIGURATION
            ? 'configuration_required'
            : 'investigation_required',
    failureCode: problem.code,
    lastError: problem.code,
    lastErrorTime: timestampNow(),
    recoveryAction: action,
    providerErrorSubtype: problem.subtype,
    nextRefreshTime: action === Recovery.RETRY ? timestampFromMs(Date.now() + 30000) : undefined,
  })
}
const ref = (p: Provider) => p.metadata!.workspace + '/' + p.metadata!.name
const id = (p: Provider, key: string) => ref(p) + '/' + key
export function providerRefresh(
  store: ReturnType<typeof providers>,
  secretsStore: ReturnType<typeof secrets>,
  input: RefreshRoute[],
) {
  const routes = approvedIssuers(input)
  const states = new Map<string, PublicState>()
  const operations = new Map<string, { key: string; work: Promise<ProviderCredentialRefreshStatus> }>()
  const closing = new AbortController()
  const get = (req: Selection) => store.get({ workspaceScope: req.workspaceScope, name: req.provider })
  function idle(p: Provider) {
    if (operations.has(ref(p))) fail('Provider refresh in progress', Code.Aborted)
  }
  function select(p: Provider, key: string) {
    if (!environmentKey(key)) fail('Choose a credential environment key')
    const credential = store
      .findProfile(p.profileWorkspace, p.type)
      ?.credentials.find((c) => c.envVars.includes(key))
    if (!credential?.refresh)
      fail('Choose a credential with a declared refresh strategy', Code.FailedPrecondition)
    return credential.refresh
  }
  function issuer(p: Provider, key: string, endpoint: string) {
    const route = routes.get(id(p, key))
    if (!route || route.tokenUrl !== endpoint || select(p, key).tokenUrl !== endpoint)
      fail('Authorize the profile token endpoint for this provider and credential', Code.FailedPrecondition)
    return route
  }
  function bound(p: Provider, name: string, endpoint: string, expected?: string) {
    const item = secretsStore.records.get(p.metadata!.workspace + '/' + nameOf(name))
    if (
      !item ||
      (expected && item.metadata!.id !== expected) ||
      !item.refreshUse?.allowedEndpoints.includes(endpoint)
    )
      fail('Choose a workspace secret approved for the token endpoint', Code.FailedPrecondition)
    return item
  }
  function resolve(p: Provider, c: RefreshConfig) {
    const fields = { ...c.material }
    for (const [key, name] of Object.entries(unpack(c).materialSecrets)) {
      const item = bound(p, name, c.endpoint, c.secretIds[key])
      const bytes = secretsStore.read(item)
      try {
        fields[key] = bytes.toString()
      } finally {
        bytes.fill(0)
      }
    }
    return fields
  }
  function save(
    p: Provider,
    key: string,
    c: RefreshConfig,
    status: ProviderCredentialRefreshStatus,
    expiry?: Timestamp,
    access?: string,
  ) {
    const data = store.payload(p)
    const revision = c.revision || randomUUID()
    data.refresh[key] = { ...c, status: pack(status), revision }
    const times = { ...p.credentialExpirationTimes }
    if (expiry) times[key] = expiry
    if (access) data.credentials[key] = access
    const current = store.publish(p, data, Boolean(expiry || access || !c.revision), times)
    states.set(id(p, key), { status, revision, secretIds: Object.values(c.secretIds) })
    return current
  }
  function configured(p: Provider, key: string) {
    select(p, key)
    const data = store.payload(p)
    if (!Object.hasOwn(data.refresh, key)) fail('Refresh configuration not found', Code.NotFound)
    return data.refresh[key]!
  }
  // An interrupted rotating grant may already have consumed its one-time token.
  // Keep that grant parked until the operator reconciles it.
  for (const p of store.records.values()) {
    for (const [key, c] of Object.entries(store.payload(p).refresh)) {
      const status = unpack(c)
      if (
        status.providerId !== p.metadata!.id ||
        key !== status.credentialKey ||
        select(p, key).strategy !== status.strategy
      )
        throw new Error('Invalid provider refresh identity')
      if (status.status === 'refresh_in_progress') {
        const action =
          status.strategy === Strategy.OAUTH2_REFRESH_TOKEN ? Recovery.INVESTIGATE : Recovery.RETRY
        save(p, key, c, failure(status, new IssuerError('refresh_interrupted', action)))
      } else states.set(id(p, key), { status, revision: c.revision, secretIds: Object.values(c.secretIds) })
    }
  }
  function list(p: Provider) {
    return [...states.values()].map((s) => s.status).filter((s) => s.providerId === p.metadata!.id)
  }
  store.hooks.epoch = (p, key) => states.get(id(p, key))?.revision
  store.hooks.managed = (p) => list(p).length > 0
  store.hooks.changing = (p, keys) => {
    idle(p)
    if (list(p).some((s) => !keys || keys.includes(s.credentialKey)))
      fail('Remove the managed refresh configuration first', Code.FailedPrecondition)
  }
  secretsStore.hooks.changing = (secretId, deleting) => {
    for (const [key, entry] of states) {
      if (!entry.secretIds.includes(secretId)) continue
      const p = store.records.get(key.slice(0, key.lastIndexOf('/')))!
      if (deleting) fail('Inline or remove the provider refresh reference first', Code.FailedPrecondition)
      idle(p)
    }
  }
  async function mint(p: Provider, key: string, c: RefreshConfig) {
    const current = unpack(c)
    const active = create(Status, { ...current, status: 'refresh_in_progress', nextRefreshTime: undefined })
    const profile = select(p, key)
    p = save(p, key, c, active)
    let token: Awaited<ReturnType<typeof exchange>>
    try {
      const route = issuer(p, key, c.endpoint)
      const fields = resolve(p, c)
      token = await exchange(route, profile, fields, closing.signal)
    } catch (error) {
      const problem =
        error instanceof IssuerError
          ? error
          : error instanceof ConnectError
            ? new IssuerError('refresh_configuration_invalid', Recovery.FIX_CONFIGURATION)
            : new IssuerError(
                'oauth_transport_error',
                current.strategy === Strategy.OAUTH2_REFRESH_TOKEN ? Recovery.INVESTIGATE : Recovery.RETRY,
              )
      save(p, key, c, failure(current, problem))
      fail(problem.code, problem.recovery === Recovery.RETRY ? Code.Unavailable : Code.FailedPrecondition)
    }
    if (token.refresh) c.material.refresh_token = token.refresh
    const status = create(Status, {
      ...current,
      status: 'refreshed',
      lastRefreshTime: timestampNow(),
      expirationTime: timestampFromMs(token.expiry),
      nextRefreshTime: timestampFromMs(token.next),
      lastError: '',
      lastErrorTime: undefined,
      failureCode: '',
      providerErrorSubtype: '',
      recoveryAction: Recovery.UNSPECIFIED,
    })
    // One authenticated vault row holds both the issuer's next refresh token
    // and the access token it produced, including their public expiry.
    try {
      save(p, key, c, status, status.expirationTime, token.access)
    } catch {
      // The durable in-progress marker also protects a restart if storage
      // remains unavailable. Expose the uncertain outcome immediately.
      const entry = states.get(id(p, key))!
      entry.status = failure(current, new IssuerError('refresh_commit_unknown'))
      fail(
        'Could not persist the issued credential. Reconcile the grant before retrying',
        Code.FailedPrecondition,
      )
    }
    return status
  }
  async function rotate(p: Provider, key: string) {
    if (closing.signal.aborted) fail('Gateway is closing', Code.Unavailable)
    const running = operations.get(ref(p))
    if (running?.key === key) return running.work
    idle(p)
    const c = configured(p, key)
    const current = states.get(id(p, key))!.status
    if (
      current.recoveryAction === Recovery.REAUTHORIZE ||
      current.recoveryAction === Recovery.INVESTIGATE ||
      current.status === 'refresh_in_progress'
    )
      fail('Reconfigure the credential after reconciling the grant', Code.FailedPrecondition)
    const work = mint(p, key, c).finally(() => operations.delete(ref(p)))
    operations.set(ref(p), { key, work })
    return work
  }
  store.hooks.renew = async (p, key, until) => {
    const s = states.get(id(p, key))?.status
    if (
      s &&
      (!s.expirationTime ||
        BigInt(stamp(s.expirationTime)) * 1000000n <= until ||
        !Object.hasOwn(p.credentials, key))
    ) {
      await rotate(p, key)
      return store.records.get(ref(p))!
    }
    return p
  }
  const handlers = {
    getProviderRefreshStatus(req) {
      const p = get(req),
        key = req.credentialKey.trim()
      if (key) select(p, key)
      return {
        credentials: list(p)
          .filter((s) => !key || s.credentialKey === key)
          .sort((a, b) => a.credentialKey.localeCompare(b.credentialKey)),
      }
    },
    configureProviderRefresh(req) {
      const p = get(req),
        key = req.credentialKey.trim()
      idle(p)
      const profile = select(p, key)
      if (profile.strategy !== req.strategy) fail('Select the refresh strategy declared by the profile')
      issuer(p, key, profile.tokenUrl)
      if (
        req.$unknown?.length ||
        Object.keys(req.material).length > 64 ||
        req.secretMaterialKeys.length > 64 ||
        Object.keys(req.materialSecrets).length > 64
      )
        fail('Choose supported refresh fields')
      const secretIds: Fields = {}
      for (const [field, name] of Object.entries(req.materialSecrets)) {
        if (
          field !== 'client_secret' ||
          Object.hasOwn(req.material, field) ||
          !req.secretMaterialKeys.includes(field)
        )
          fail('Reference a client_secret once and mark it secret')
        secretIds[field] = bound(p, name, profile.tokenUrl).metadata!.id
      }
      const material = { ...req.material, ...req.materialSecrets }
      if (req.secretMaterialKeys.some((k) => !Object.hasOwn(material, k)))
        fail('Declare each marked material key')
      const { before } = parameters(profile, material)
      const prior = states.get(id(p, key))?.status
      if (req.expirationTime && !Object.hasOwn(p.credentials, key))
        fail('Supply an existing credential before setting its expiration')
      const expirationTime = req.expirationTime ?? p.credentialExpirationTimes[key]
      const next = expirationTime ? Math.max(Date.now(), stamp(expirationTime) - before) : Date.now()
      const status = create(Status, {
        provider: p.metadata!.name,
        providerId: p.metadata!.id,
        credentialKey: key,
        strategy: req.strategy,
        status: 'configured',
        nextRefreshTime: timestampFromMs(next),
        expirationTime,
        lastRefreshTime: prior?.lastRefreshTime,
        materialSecrets: req.materialSecrets,
      })
      save(
        p,
        key,
        { material: req.material, endpoint: profile.tokenUrl, secretIds, status: '', revision: '' },
        status,
        req.expirationTime,
      )
      return { status }
    },
    async rotateProviderCredential(req) {
      return { status: await rotate(get(req), req.credentialKey.trim()) }
    },
    inlineProviderRefreshSecrets(req) {
      const p = get(req),
        key = req.credentialKey.trim()
      idle(p)
      const c = configured(p, key)
      issuer(p, key, c.endpoint)
      const status = unpack(c)
      if (status.status === 'refresh_in_progress')
        fail('Reconcile the interrupted grant first', Code.FailedPrecondition)
      if (!Object.keys(c.secretIds).length) return { status }
      c.material = resolve(p, c)
      c.secretIds = {}
      status.materialSecrets = {}
      save(p, key, c, status)
      return { status }
    },
    deleteProviderRefresh(req) {
      const p = get(req),
        key = req.credentialKey.trim()
      idle(p)
      if (!environmentKey(key)) fail('Choose a credential environment key')
      if (!states.has(id(p, key))) {
        if (req.allowMissing) return { outcome: DeletionOutcome.ALREADY_ABSENT }
        fail('Refresh configuration not found', Code.NotFound)
      }
      const data = store.payload(p)
      delete data.refresh[key]
      store.publish(p, data, true)
      states.delete(id(p, key))
      return { outcome: DeletionOutcome.COMPLETED }
    },
  } satisfies Partial<ServiceImpl<typeof OpenShell>>
  let timer: NodeJS.Timeout | undefined
  function sweep() {
    for (const [key, { status }] of states) {
      if (operations.size >= 8 || closing.signal.aborted) break
      if (!status.nextRefreshTime || timestampMs(status.nextRefreshTime) > Date.now()) continue
      const name = key.slice(0, key.lastIndexOf('/'))
      if (operations.has(name)) continue
      const p = store.records.get(name)
      if (p) void rotate(p, status.credentialKey).catch(() => {})
    }
  }
  return {
    handlers,
    lookup: (ws: string, name: string, key: string) => states.get(ws + '/' + name + '/' + key.trim()),
    start() {
      timer ??= setInterval(sweep, 1000).unref()
    },
    stop() {
      clearInterval(timer)
      closing.abort()
      return Promise.allSettled([...operations.values()].map((op) => op.work))
    },
  }
}
