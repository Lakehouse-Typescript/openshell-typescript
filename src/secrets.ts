import { create } from '@bufbuild/protobuf'
import { timestampNow } from '@bufbuild/protobuf/wkt'
import { Code, type ServiceImpl } from '@connectrpc/connect'
import {
  DeletionOutcome,
  SecretSchema,
  SecretRefreshUseSchema,
  type OpenShell,
  type SecretRefreshUse,
  type WorkspaceSelector,
} from './raw.js'
import { fail, metadata, nameOf, Pagination } from './resources.js'
import type { Vault } from './vault.js'
import { subjectOf } from './access.js'

export function checkLabels(labels: Record<string, string>) {
  const part = /^[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$/
  for (const [key, value] of Object.entries(labels)) {
    const bits = key.split('/')
    if (
      key.length > 253 ||
      bits.length > 2 ||
      !part.test(bits.at(-1)!) ||
      (value !== '' && !part.test(value))
    )
      fail('Invalid label key or value')
    if (bits.length === 2) for (const label of bits[0]!.split('.')) nameOf(label)
  }
}
function checkValue(value: string) {
  if (!value || Buffer.byteLength(value) > 8192) fail('Provide a secret value of 1 to 8192 bytes')
}
function checkDescription(value: string) {
  if (Buffer.byteLength(value) > 1024) fail('Description exceeds 1024 bytes')
}
export function tokenEndpoint(raw: string) {
  const text = raw.trim()
  const url = URL.parse(text)
  if (
    !url ||
    Buffer.byteLength(raw) > 2048 ||
    !/^https?:\/\//i.test(text) ||
    /[?#\\\r\n\t]/.test(text) ||
    url.username ||
    url.password ||
    (url.protocol === 'http:' && !['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)) ||
    (text.includes('^') && URL.parse(text.replaceAll('^', '_'))?.pathname !== url.pathname)
  )
    fail('Use an absolute HTTPS token endpoint or loopback HTTP URL with a plain path')
  return url.href
}
function refresh(use: SecretRefreshUse, clear = false) {
  const endpoints = use.allowedEndpoints
  if (endpoints.length > 16 || (!clear && !endpoints.length)) fail('Choose 1 to 16 token endpoints')
  return endpoints.length
    ? create(SecretRefreshUseSchema, { allowedEndpoints: [...new Set(endpoints.map(tokenEndpoint))].sort() })
    : undefined
}

type Scoped = { workspaceScope?: WorkspaceSelector }
export function secrets(vault: Vault, group: (req: Scoped) => string) {
  const store = vault.collection('secret', SecretSchema)
  const pages = new Pagination()
  const hooks: { changing: (id: string, deleting: boolean) => void } = { changing: () => {} }
  const key = (req: Scoped & { name: string }) => group(req) + '/' + nameOf(req.name)
  const get = (req: Scoped & { name: string }) =>
    store.records.get(key(req)) ?? fail('Secret not found', Code.NotFound)
  const handlers = {
    createSecret(req) {
      const workspace = group(req)
      const ref = key(req)
      vault.require()
      checkValue(req.value)
      checkDescription(req.description)
      checkLabels(req.labels)
      const refreshUse = req.refreshUse && refresh(req.refreshUse)
      if (store.records.has(ref)) fail('Secret already exists', Code.AlreadyExists)
      if ([...store.records.values()].filter((item) => item.metadata!.workspace === workspace).length >= 500)
        fail('Workspace secret limit reached', Code.ResourceExhausted)
      const meta = metadata(req.name, workspace, req.labels)
      const item = create(SecretSchema, {
        metadata: meta,
        description: req.description,
        refreshUse,
        valueUpdateTime: meta.createdTime,
      })
      const bytes = Buffer.from(req.value)
      try {
        return { secret: store.set(item, bytes) }
      } finally {
        bytes.fill(0)
      }
    },
    getSecret(req) {
      return { secret: get(req) }
    },
    listSecrets(req, ctx) {
      group(req)
      const { page, nextPageToken } = pages.list('secrets', [...store.records.values()], req, subjectOf(ctx))
      return { secrets: page, nextPageToken }
    },
    updateSecret(req) {
      const item = get(req),
        meta = item.metadata!
      if (req.expectedResourceVersion !== undefined && meta.resourceVersion !== req.expectedResourceVersion)
        fail('Secret resource version changed', Code.FailedPrecondition)
      if (req.description === undefined && req.value === undefined && !req.labels) return { secret: item }
      if (req.value !== undefined) {
        hooks.changing(meta.id, false)
        checkValue(req.value)
      }
      if (req.description !== undefined) checkDescription(req.description)
      if (req.labels) checkLabels(req.labels.labels)
      const updated = {
        ...item,
        metadata: {
          ...meta,
          resourceVersion: meta.resourceVersion + 1n,
          labels: req.labels?.labels ?? meta.labels,
        },
        description: req.description ?? item.description,
        valueUpdateTime: req.value !== undefined ? timestampNow() : item.valueUpdateTime,
      }
      const bytes = req.value === undefined ? undefined : Buffer.from(req.value)
      try {
        return { secret: store.set(updated, bytes) }
      } finally {
        bytes?.fill(0)
      }
    },
    deleteSecret(req) {
      const current = store.records.get(key(req))
      if (current) hooks.changing(current.metadata!.id, true)
      if (store.delete(key(req))) return { outcome: DeletionOutcome.COMPLETED }
      if (req.allowMissing) return { outcome: DeletionOutcome.ALREADY_ABSENT }
      fail('Secret not found', Code.NotFound)
    },
    revealSecret(req, ctx) {
      const item = get(req)
      ctx.responseHeader.set('cache-control', 'no-store')
      const bytes = store.read(item)
      try {
        return { value: bytes.toString(), valueUpdateTime: item.valueUpdateTime }
      } finally {
        bytes.fill(0)
      }
    },
    setSecretRefreshUse(req) {
      if (!req.expectedId || !req.expectedResourceVersion || !req.refreshUse)
        fail('Provide the secret ID, version and endpoint list')
      const item = get(req),
        meta = item.metadata!
      if (req.expectedId !== meta.id || req.expectedResourceVersion !== meta.resourceVersion)
        fail('Secret identity or resource version changed', Code.FailedPrecondition)
      hooks.changing(meta.id, false)
      const use = refresh(req.refreshUse, true)
      if (JSON.stringify(use?.allowedEndpoints) === JSON.stringify(item.refreshUse?.allowedEndpoints))
        return { secret: item }
      return {
        secret: store.set(
          create(SecretSchema, {
            ...item,
            metadata: { ...meta, resourceVersion: meta.resourceVersion + 1n },
            refreshUse: use,
          }),
        ),
      }
    },
  } satisfies Partial<ServiceImpl<typeof OpenShell>>
  return { handlers, records: store.records, read: store.read, hooks }
}
