import { create } from '@bufbuild/protobuf'
import { timestampNow, timestampMs } from '@bufbuild/protobuf/wkt'
import { Code, ConnectError } from '@connectrpc/connect'
import { randomUUID, randomBytes } from 'node:crypto'
import { ObjectMetaSchema, type ObjectMeta, type WorkspaceSelector } from './raw.js'

export function fail(message: string, code = Code.InvalidArgument): never {
  throw new ConnectError(message, code)
}
export function unsupported(what: string): never {
  fail(what + ' requires a compatible upstream gateway', Code.Unimplemented)
}
export function nameOf(name: string) {
  if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(name)) fail('Use a DNS label of up to 63 characters')
  return name
}
export function metadata(
  name: string,
  workspace: string,
  labels: Record<string, string>,
  annotations: Record<string, string> = {},
) {
  if (Object.keys(annotations).some((k) => k.startsWith('internal.openshell.ai/')))
    fail('Reserved annotation')
  return create(ObjectMetaSchema, {
    id: randomUUID(),
    name: nameOf(name),
    workspace,
    createdTime: timestampNow(),
    resourceVersion: 1n,
    labels,
    annotations,
  })
}
export function scope(selector?: WorkspaceSelector, allowAll = false) {
  if (selector?.selection.case === 'allWorkspaces') {
    if (!allowAll) fail('Select a named workspace')
    return ''
  }
  return nameOf(selector?.selection.value ?? 'default')
}

interface ListOptions {
  pageSize: number
  pageToken: string
  labelSelector: string
  workspaceScope?: WorkspaceSelector
}
export class Pagination {
  private cursors = new Map<string, { query: string; after: string }>()
  list<T extends { metadata?: ObjectMeta }>(collection: string, items: T[], req: ListOptions, subject = '') {
    if (req.pageSize < 0) fail('Page size must be positive')
    const workspace = collection === 'workspaces' ? '' : scope(req.workspaceScope, true)
    const labels = new Map<string, string>()
    for (const pair of req.labelSelector.split(',')) {
      if (!pair.trim()) continue
      const i = pair.indexOf('=')
      const name = pair.slice(0, i).trim()
      if (i < 1 || !name) fail('Use comma-separated key=value labels')
      labels.set(name, pair.slice(i + 1).trim())
    }
    const filters = [...labels].sort(([a], [b]) => (a < b ? -1 : 1))

    // Match OpenShell's ascending (created_at_ms, name, workspace, id) order.
    const key = (item: T) => {
      const meta = item.metadata!
      return [
        String(timestampMs(meta.createdTime!)).padStart(16, '0'),
        meta.name,
        meta.workspace,
        meta.id,
      ].join('\0')
    }
    const selected = items.filter(
      (item) =>
        (!workspace || item.metadata!.workspace === workspace) &&
        filters.every(([name, value]) => item.metadata!.labels[name] === value),
    )
    return this.ordered([collection, workspace, filters, subject], selected, key, req)
  }
  ordered<T>(
    identity: unknown[],
    items: T[],
    key: (item: T) => string,
    req: Pick<ListOptions, 'pageToken' | 'pageSize'>,
  ) {
    if (req.pageSize < 0) fail('Page size must be positive')
    const query = JSON.stringify(identity)
    const cursor = this.cursors.get(req.pageToken)
    if (req.pageToken && cursor?.query !== query) fail('Unknown page token or changed query')
    const sorted = items
      .filter((item) => !cursor || key(item) > cursor.after)
      .sort((a, b) => (key(a) < key(b) ? -1 : 1))
    const size = Math.min(req.pageSize || 100, 1000)
    const page = sorted.slice(0, size)
    let nextPageToken = ''
    if (sorted.length > size) {
      nextPageToken = randomBytes(24).toString('base64url')
      if (this.cursors.size >= 4096) this.cursors.delete(this.cursors.keys().next().value!)
      this.cursors.set(nextPageToken, { query, after: key(page.at(-1)!) })
    }
    return { page, nextPageToken }
  }
}
