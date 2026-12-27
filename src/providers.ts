import { create } from '@bufbuild/protobuf'
import { Code, type ServiceImpl } from '@connectrpc/connect'
import type { RefreshConfig } from './refresh.js'
import { randomUUID } from 'node:crypto'
import { subjectOf } from './access.js'
import { fail, metadata, nameOf, Pagination, scope } from './resources.js'
import { checkLabels } from './secrets.js'
import { credentialMismatch, environmentKey, profiles, type Scoped } from './profiles.js'
import type { Storage } from './storage.js'
import type { Vault } from './vault.js'
import {
  DeletionOutcome,
  ProviderSchema,
  type OpenShell,
  type Provider,
  type ProviderMutationReceipt,
} from './raw.js'

type Strings = Record<string, string>
type Payload = { $v: 1; credentials: Strings; refresh: Record<string, RefreshConfig> }
function merge(current: Strings, changes: Strings) {
  return Object.fromEntries(Object.entries({ ...current, ...changes }).filter(([, v]) => v !== ''))
}
function checkMap(values: Strings, limit: number) {
  if (
    Object.keys(values).length > limit ||
    Object.entries(values).some(
      ([k, v]) => !k || Buffer.byteLength(k) > 256 || Buffer.byteLength(v) > 8192 || v.includes('\0'),
    )
  )
    fail('Invalid provider field size or map length')
}
function request(item?: Provider) {
  if (!item) fail('Provide a provider')
  if (Object.keys(item.credentialHandles).length) fail('Credential handles are internal')
  return item
}
export function providers(storage: Storage, vault: Vault, group: (req: Scoped) => string) {
  const hooks: {
    changing: (p: Provider, fields?: string[]) => void
    epoch: (p: Provider, key: string) => string | undefined
    managed: (p: Provider) => boolean
    renew: (p: Provider, key: string, until: bigint) => Promise<Provider>
    refreshed: (p: Provider) => void
    validate: (p: Provider) => void
    updated: (p: Provider, id: ReturnType<typeof randomUUID>) => ProviderMutationReceipt[]
    inUse: (p: Provider) => boolean
  } = {
    changing: () => {},
    epoch: () => undefined,
    managed: () => false,
    renew: async (p) => p,
    refreshed: () => {},
    validate: () => {},
    updated: () => [],
    inUse: () => false,
  }
  const store = vault.collection('provider', ProviderSchema)
  const catalog = profiles(storage, group, store.records, (p) => hooks.inUse(p) || hooks.managed(p))
  const pages = new Pagination()
  const key = (req: Scoped & { name: string }) => group(req) + '/' + nameOf(req.name)
  const get = (req: Scoped & { name: string }) =>
    store.records.get(key(req)) ?? fail('Provider not found', Code.NotFound)
  function read(provider: Provider) {
    return payload(provider).credentials
  }
  function payload(provider: Provider): Payload {
    const bytes = store.read(provider)
    try {
      const value = JSON.parse(bytes.toString())
      // Legacy rows contain an environment map. Environment keys exclude $.
      return value.$v === 1 ? value : { $v: 1, credentials: value, refresh: {} }
    } finally {
      bytes.fill(0)
    }
  }
  function save(provider: Provider, credentials: Strings, refresh: Payload['refresh'] = {}) {
    const profile =
      catalog.find(provider.profileWorkspace, provider.type) ??
      fail('Import the requested provider profile first')
    checkMap(credentials, 32)
    checkMap(provider.config, 64)
    const mismatch = credentialMismatch(profile, credentials)
    if (mismatch) fail(mismatch)
    for (const [key, t] of Object.entries(provider.credentialExpirationTimes)) {
      if (
        !Object.hasOwn(credentials, key) ||
        t.seconds < -62135596800n ||
        t.seconds > 253402300799n ||
        t.nanos < 0 ||
        t.nanos >= 1e9
      )
        fail('Choose an existing credential and valid expiration timestamp')
    }
    const redacted = Object.fromEntries(Object.keys(credentials).map((key) => [key, 'REDACTED']))
    const item = create(ProviderSchema, { ...provider, credentials: redacted })
    hooks.validate(item)
    return write(item, { $v: 1, credentials, refresh })
  }
  function write(item: Provider, data: Payload) {
    const bytes = Buffer.from(JSON.stringify(data))
    try {
      return store.set(item, bytes)
    } finally {
      bytes.fill(0)
    }
  }
  const handlers = {
    ...catalog.handlers,
    createProvider(req) {
      const ws = group(req)
      const input = request(req.provider)
      vault.require()
      if (input.profileWorkspace && input.profileWorkspace !== ws)
        fail('Select this workspace or the platform profile')
      const name = nameOf(input.metadata?.name || 'provider-' + randomUUID())
      if (store.records.has(ws + '/' + name)) fail('Provider already exists', Code.AlreadyExists)
      const labels = input.metadata?.labels ?? {}
      checkLabels(labels)
      const provider = create(ProviderSchema, {
        metadata: metadata(name, ws, labels, input.metadata?.annotations),
        type: input.type.trim(),
        profileWorkspace: input.profileWorkspace,
        config: input.config,
        credentialExpirationTimes: input.credentialExpirationTimes,
      })
      return { provider: save(provider, input.credentials) }
    },
    getProvider(req) {
      return { provider: get(req) }
    },
    listProviders(req, ctx) {
      if (scope(req.workspaceScope, true)) group(req)
      const { page, nextPageToken } = pages.list(
        'providers',
        [...store.records.values()],
        req,
        subjectOf(ctx),
      )
      return { providers: page, nextPageToken }
    },
    updateProvider(req) {
      const input = request(req.provider)
      const current = get({ ...req, name: input.metadata?.name ?? '' })
      const meta = current.metadata!
      if (
        (input.type && input.type.trim().toLowerCase() !== current.type.toLowerCase()) ||
        (input.profileWorkspace && input.profileWorkspace !== current.profileWorkspace)
      )
        fail('Provider type and profile scope are immutable')
      if (input.metadata?.resourceVersion && input.metadata.resourceVersion !== meta.resourceVersion)
        fail('Provider resource version changed', Code.Aborted)
      const changes = { ...input.credentialExpirationTimes, ...req.credentialExpirationTimes }
      const expires = { ...current.credentialExpirationTimes, ...changes }
      for (const key of req.clearCredentialExpirationKeys) {
        if (Object.hasOwn(changes, key)) fail('Choose either setting or clearing an expiration')
        delete expires[key]
      }
      hooks.changing(current, [
        ...Object.keys(input.credentials),
        ...Object.keys(changes),
        ...req.clearCredentialExpirationKeys,
      ])
      const data = payload(current)
      const credentials = merge(data.credentials, input.credentials)
      for (const key of Object.keys(current.credentials))
        if (!Object.hasOwn(credentials, key) && !Object.hasOwn(changes, key)) delete expires[key]
      const provider = save(
        {
          ...current,
          metadata: { ...meta, resourceVersion: meta.resourceVersion + 1n },
          config: merge(current.config, input.config),
          credentialExpirationTimes: expires,
        },
        credentials,
        data.refresh,
      )
      const mutationId = randomUUID()
      return { provider, mutationId, targetReceipts: hooks.updated(provider, mutationId) }
    },
    deleteProvider(req) {
      const existing = store.records.get(key(req))
      if (existing && hooks.inUse(existing))
        fail('Detach this provider from all sandboxes before deleting it', Code.FailedPrecondition)
      if (existing) hooks.changing(existing)
      if (store.delete(key(req))) return { outcome: DeletionOutcome.COMPLETED }
      if (req.allowMissing) return { outcome: DeletionOutcome.ALREADY_ABSENT }
      fail('Provider not found', Code.NotFound)
    },
    async getProviderCredentials(req, ctx) {
      if (req.workspaceScope?.selection.case !== 'workspace') fail('Select a named workspace')
      const keys = req.credentialKeys
      if (
        !keys.length ||
        keys.length > 32 ||
        new Set(keys).size !== keys.length ||
        !keys.every(environmentKey)
      )
        fail('Choose 1 to 32 unique runtime environment keys')
      const duration = req.minimumRemainingLifetime
      const { seconds = 0n, nanos = 0 } = duration ?? {}
      const margin = seconds * 1000000000n + BigInt(nanos)
      if (seconds < 0n || nanos < 0 || nanos >= 1e9 || margin > 86400000000000n)
        fail('Choose a duration up to 24 hours')
      let provider = get(req)
      const profile = catalog.find(provider.profileWorkspace, provider.type)
      const lifetime = margin || 300000000000n
      for (const key of keys) {
        if (
          !profile?.credentials.some((c) => c.envVars.includes(key) && !c.tokenGrant) ||
          (provider.type === 'google-vertex-ai' && key === 'GOOGLE_SERVICE_ACCOUNT_KEY')
        )
          fail('Select an exportable credential', Code.FailedPrecondition)
      }
      for (const key of keys)
        provider = await hooks.renew(provider, key, BigInt(Date.now()) * 1000000n + lifetime)
      const deadline = BigInt(Date.now()) * 1000000n + lifetime
      for (const key of keys) {
        if (!Object.hasOwn(provider.credentials, key)) fail('Credential missing', Code.NotFound)
        const t = provider.credentialExpirationTimes[key]
        if (t && t.seconds * 1000000000n + BigInt(t.nanos) <= deadline)
          fail('Credential lifetime is insufficient', Code.FailedPrecondition)
      }
      const values = read(provider)
      if (keys.some((key) => !Object.hasOwn(values, key) || !values[key]))
        fail('Credential missing', Code.NotFound)
      ctx.responseHeader.set('cache-control', 'no-store')
      return {
        credentials: Object.fromEntries(
          keys.map((key) => [
            key,
            { value: values[key]!, expirationTime: provider.credentialExpirationTimes[key] },
          ]),
        ),
      }
    },
  } satisfies Partial<ServiceImpl<typeof OpenShell>>
  return {
    handlers,
    read,
    payload,
    get,
    publish(
      provider: Provider,
      data: Payload,
      changed: boolean,
      expiration = provider.credentialExpirationTimes,
    ) {
      const meta = provider.metadata!
      if (store.records.get(meta.workspace + '/' + meta.name) !== provider)
        fail('Provider changed', Code.Aborted)
      if (!changed) return write(provider, data)
      const updated = save(
        {
          ...provider,
          credentialExpirationTimes: expiration,
          metadata: { ...meta, resourceVersion: meta.resourceVersion + 1n },
        },
        data.credentials,
        data.refresh,
      )
      hooks.refreshed(updated)
      return updated
    },
    hooks,
    records: store.records,
    hasProfiles: catalog.has,
    findProfile: catalog.find,
  }
}
