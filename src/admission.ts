import { create, fromBinary, toBinary, toJson, type DescMessage, type Message } from '@bufbuild/protobuf'
import { Code, ConnectError, type HandlerContext } from '@connectrpc/connect'
import { createHash, createHmac, randomBytes } from 'node:crypto'
import type { DatabaseSync } from 'node:sqlite'
import {
  ErrorInfoSchema,
  ProviderProfileSchema,
  type ProviderProfile,
  type ProviderCredentialRefreshStatus,
  type ProviderMutationReceipt,
  ExecSandboxRequestSchema,
  type ExecSandboxRequest,
  type ObjectMeta,
  type WorkspaceSelector,
} from './raw.js'
import { subjectOf } from './access.js'
import { fail, scope } from './resources.js'

type Resource = Message & { metadata?: ObjectMeta }
type Kind = 'workspace' | 'member' | 'sandbox' | 'template' | 'endpoint' | 'secret' | 'provider'
type Reference = { kind: Kind; id: string; version: string }
function profileDigest(profile: ProviderProfile) {
  return createHash('sha256').update(toBinary(ProviderProfileSchema, profile)).digest('hex')
}
type Receipt = {
  refresh?: string
  profiles?: { id: string; digest: string }[]
  receiptIds?: string[]
  urls?: Record<string, unknown>
  ref?: Reference
  bytes?: string
  sandbox?: string
  stream?: true
}
type Attempt = {
  owner: string
  method: string
  workspace: string
  generation: string
  id: string
  schema: DescMessage
  message: Message
}
type RequestFields = {
  provider?: string
  credentialKey?: string
  requestId?: string
  name?: string
  workspaceScope?: WorkspaceSelector
  sandbox?: string
  global?: boolean
}
const resourceFields: Kind[] = [
  'workspace',
  'member',
  'sandbox',
  'template',
  'endpoint',
  'secret',
  'provider',
]
const refreshMutations = new Set([
  'ConfigureProviderRefresh',
  'RotateProviderCredential',
  'InlineProviderRefreshSecrets',
])
const replayable = new Set([
  ...refreshMutations,
  'DeleteProviderRefresh',
  'AttachSandboxProvider',
  'DetachSandboxProvider',
  'CreateProvider',
  'UpdateProvider',
  'DeleteProvider',
  'ImportProviderProfiles',
  'UpdateProviderProfiles',
  'DeleteProviderProfile',
  'CreateSecret',
  'UpdateSecret',
  'DeleteSecret',
  'SetSecretRefreshUse',
  'ExposeService',
  'DeleteService',
  'CreateWorkspace',
  'DeleteWorkspace',
  'AddWorkspaceMember',
  'RemoveWorkspaceMember',
  'CreateSandboxTemplate',
  'DeleteSandboxTemplate',
  'CreateSandbox',
  'StartSandbox',
  'StopSandbox',
  'DeleteSandbox',
  'UpdateSandbox',
  'ApproveDraftChunk',
  'ApproveAllDraftChunks',
  'RejectDraftChunk',
  'EditDraftChunk',
  'UndoDraftChunk',
  'ClearDraftChunks',
  'UpdateConfig',
])
function reject(reason: string): never {
  throw new ConnectError(reason, Code.FailedPrecondition, undefined, [
    { desc: ErrorInfoSchema, value: { reason, domain: 'openshell.nvidia.com' } },
  ])
}
function sorted(_key: string, value: unknown) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return value
  return Object.fromEntries(Object.entries(value).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
}

export class Admission {
  private readonly key?: Uint8Array
  private readonly pending = new Set<Promise<unknown>>()
  constructor(
    private db: DatabaseSync | undefined,
    private lookup: (kind: Kind, id: string) => Resource | undefined,
    private workspaceId: (name: string) => string,
    private sandboxId: (ws: string, name: string) => string,
    private findProfile: (workspace: string, id: string) => ProviderProfile | undefined,
    private providerReceipts: ReadonlyMap<string, ProviderMutationReceipt>,
    private refresh: (
      ws: string,
      name: string,
      key: string,
    ) => { revision: string; status: ProviderCredentialRefreshStatus } | undefined,
    private protectedKey?: Uint8Array,
  ) {
    if (!db) return
    db.exec(`
      CREATE TABLE IF NOT EXISTS admission_key(id INTEGER PRIMARY KEY CHECK(id=1),value BLOB NOT NULL) STRICT;
      CREATE TABLE IF NOT EXISTS admissions(
        identity TEXT PRIMARY KEY, owner TEXT NOT NULL, generation TEXT NOT NULL,
        fingerprint TEXT NOT NULL, receipt TEXT, expires INTEGER
      ) STRICT;
      CREATE INDEX IF NOT EXISTS admissions_owner ON admissions(owner);
      CREATE INDEX IF NOT EXISTS admissions_expiry ON admissions(expires);
    `)
    db.prepare('INSERT OR IGNORE INTO admission_key VALUES (1,?)').run(randomBytes(32))
    this.key = db.prepare('SELECT value FROM admission_key WHERE id=1').get()!.value as Uint8Array
  }
  async drain() {
    await Promise.allSettled(this.pending)
  }

  private begin(attempt: Attempt) {
    const { owner, method, workspace, generation, schema, message } = attempt
    const db = this.db
    if (!db || !this.key) fail('Durable request IDs require a state directory', Code.Unimplemented)
    const id = attempt.id.toLowerCase()
    if (!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(id) || !/[1-9a-f]/.test(id))
      fail('Provide a nonzero UUID')
    if (toBinary(schema, message).length > 4 * 1024 * 1024)
      fail('Request exceeds 4 MiB', Code.ResourceExhausted)
    const identity = JSON.stringify([owner, method, workspace, id])
    const payload = toJson(schema, message) as Record<string, unknown>
    delete payload.requestId
    const key =
      refreshMutations.has(method) ||
      method === 'DeleteProviderRefresh' ||
      method.includes('Secret') ||
      ['CreateProvider', 'UpdateProvider', 'DeleteProvider'].includes(method)
        ? this.protectedKey
        : this.key
    if (!key) fail('Configure a vault key for persistent credential storage', Code.FailedPrecondition)
    const fingerprint = createHmac('sha256', key)
      .update(method + '\0')
      .update(JSON.stringify(payload, sorted))
      .digest('hex')
    db.prepare('DELETE FROM admissions WHERE expires<=?').run(Date.now())
    const row = db
      .prepare('SELECT generation,fingerprint,receipt FROM admissions WHERE identity=?')
      .get(identity)
    if (row) {
      if (row.fingerprint !== fingerprint) reject('REQUEST_ID_PAYLOAD_MISMATCH')
      if (
        row.generation !== generation &&
        !(generation === '' && (method.startsWith('Delete') || method === 'RemoveWorkspaceMember'))
      )
        reject('REQUEST_REPLAY_UNAVAILABLE')
      if (!row.receipt) reject('REQUEST_OUTCOME_UNCERTAIN')
      return { replay: JSON.parse(row.receipt as string) as Receipt }
    }
    const count = db.prepare('SELECT count(*) AS n FROM admissions WHERE owner=?').get(owner)!.n
    if (Number(count) >= 1000 || this.pending.size >= 64)
      fail('Request admission limit reached', Code.ResourceExhausted)
    // Commit ownership before invoking a handler. Errors and interrupted writes
    // deliberately leave a permanent fence until an operator can reconcile.
    db.prepare('INSERT INTO admissions(identity,owner,generation,fingerprint) VALUES(?,?,?,?)').run(
      identity,
      owner,
      generation,
      fingerprint,
    )
    return {
      confirm: (receipt: Receipt) => {
        const json = JSON.stringify(receipt)
        if (Buffer.byteLength(json) > 65536) reject('REQUEST_OUTCOME_UNCERTAIN')
        db.prepare('UPDATE admissions SET receipt=?,expires=? WHERE identity=?').run(
          json,
          Date.now() + 86400000,
          identity,
        )
      },
    }
  }

  // Wrap handler results so Connect retains protocol-specific response
  // headers, trailers and negotiated compression on both code paths.
  wrap<T extends object>(handlers: T): T {
    const wrapped = { ...handlers }
    for (const [key, handler] of Object.entries(handlers)) {
      if (!replayable.has(key[0]!.toUpperCase() + key.slice(1))) continue
      const call = handler as (
        message: Message,
        ctx: HandlerContext,
      ) => Record<string, unknown> | Promise<Record<string, unknown>>
      Object.assign(wrapped, {
        [key]: (message: Message, ctx: HandlerContext) =>
          this.unary(message, ctx, async () => create(ctx.method.output, await call(message, ctx))),
      })
    }
    return wrapped
  }
  private async unary(request: Message, ctx: HandlerContext, next: () => Promise<Message>): Promise<Message> {
    const fields = request as RequestFields
    const owner = subjectOf(ctx)
    const method = ctx.method.name
    if (!fields.requestId) return next()
    const top = method === 'CreateWorkspace' || method === 'DeleteWorkspace'
    const workspace = top
      ? fields.name!
      : fields.global || (method.includes('ProviderProfile') && !fields.workspaceScope)
        ? ''
        : scope(fields.workspaceScope)
    const generation = top || !workspace ? '' : this.workspaceId(workspace)
    const entry = this.begin({
      owner,
      method,
      workspace,
      generation,
      id: fields.requestId,
      schema: ctx.method.input,
      message: request,
    })
    if (entry.replay) {
      const { ref, bytes, sandbox } = entry.replay
      if (sandbox && sandbox !== this.sandboxId(workspace, fields.sandbox!))
        reject('REQUEST_REPLAY_UNAVAILABLE')
      let message: Message
      if (entry.replay.refresh) {
        const current = this.refresh(workspace, fields.provider!, fields.credentialKey!)
        if (!current || current.revision !== entry.replay.refresh) reject('REQUEST_REPLAY_UNAVAILABLE')
        message = create(ctx.method.output, { status: current.status })
      } else if (entry.replay.profiles) {
        const profiles = entry.replay.profiles.map(({ id, digest }) => {
          const current = this.findProfile(workspace, id)
          if (!current || profileDigest(current) !== digest) reject('REQUEST_REPLAY_UNAVAILABLE')
          return current
        })
        message = create(
          ctx.method.output,
          method === 'ImportProviderProfiles'
            ? { profiles, imported: true }
            : { profile: profiles[0], updated: true },
        )
      } else if (ref) {
        const resource = this.lookup(ref.kind, ref.id)
        if (
          !resource ||
          (ref.kind !== 'sandbox' && String(resource.metadata!.resourceVersion) !== ref.version)
        )
          reject('REQUEST_REPLAY_UNAVAILABLE')
        const receipts = entry.replay.receiptIds?.map(
          (id) => this.providerReceipts.get(id) ?? reject('REQUEST_REPLAY_UNAVAILABLE'),
        )
        const extra = receipts
          ? ref.kind === 'sandbox'
            ? { receipt: receipts[0] }
            : { targetReceipts: receipts }
          : {}
        message = create(ctx.method.output, { ...entry.replay.urls, ...extra, [ref.kind]: resource })
      } else if (bytes !== undefined) message = fromBinary(ctx.method.output, Buffer.from(bytes, 'base64'))
      else reject('REQUEST_REPLAY_UNAVAILABLE')
      ctx.responseHeader.set('openshell-replayed', 'true')
      return message
    }
    const sandbox =
      (method === 'UpdateConfig' || method.includes('Draft')) && !fields.global
        ? this.sandboxId(workspace, fields.sandbox!)
        : undefined
    const work = next().then((result) => {
      if (refreshMutations.has(method)) {
        const current = this.refresh(workspace, fields.provider!, fields.credentialKey!)
        if (!current) reject('REQUEST_OUTCOME_UNCERTAIN')
        entry.confirm({ refresh: current.revision })
        return result
      }
      if (method === 'ImportProviderProfiles' || method === 'UpdateProviderProfiles') {
        const response = result as Message & { profiles?: ProviderProfile[]; profile?: ProviderProfile }
        const profiles = response.profiles ?? (response.profile ? [response.profile] : [])
        if (profiles.length) {
          entry.confirm({
            profiles: profiles.map((profile) => ({ id: profile.id, digest: profileDigest(profile) })),
          })
          return result
        }
      }
      const value = result as Partial<Record<Kind, Resource>>
      for (const kind of resourceFields) {
        const meta = value[kind]?.metadata
        if (meta) {
          const urls = Object.fromEntries(
            Object.entries(result).filter(([key]) =>
              /^(url|applicationUrl|gatewayUrl|serviceUrls|applicationServiceUrls|gatewayServiceUrls|mutationId|attached|detached)$/.test(
                key,
              ),
            ),
          )
          const change = result as Message & {
            receipt?: ProviderMutationReceipt
            targetReceipts?: ProviderMutationReceipt[]
          }
          const receiptIds = change.receipt
            ? [change.receipt.receiptId]
            : change.targetReceipts?.map((item) => item.receiptId)
          entry.confirm({
            urls,
            receiptIds,
            ref: { kind, id: meta.id, version: String(meta.resourceVersion) },
          })
          return result
        }
      }
      if (
        !method.startsWith('Delete') &&
        method !== 'RemoveWorkspaceMember' &&
        method !== 'UpdateConfig' &&
        !method.includes('Draft') &&
        !method.includes('ProviderProfile')
      )
        reject('REQUEST_OUTCOME_UNCERTAIN')
      entry.confirm({ bytes: Buffer.from(toBinary(ctx.method.output, result)).toString('base64'), sandbox })
      return result
    })
    this.pending.add(work)
    try {
      return await work
    } finally {
      this.pending.delete(work)
    }
  }
  exec(req: ExecSandboxRequest, owner: string, method: string, sandboxId: string) {
    if (!req.requestId) return
    const workspace = scope(req.workspaceScope)
    const entry = this.begin({
      owner,
      method,
      workspace,
      generation: sandboxId,
      id: req.requestId,
      schema: ExecSandboxRequestSchema,
      message: req,
    })
    if (entry.replay) reject('REQUEST_STREAM_UNAVAILABLE')
    return () => entry.confirm({ stream: true })
  }
}
