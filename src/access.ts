import { create, type Message } from '@bufbuild/protobuf'
import { Code, createContextKey, type HandlerContext } from '@connectrpc/connect'
import { randomUUID, timingSafeEqual } from 'node:crypto'
import { timestampNow } from '@bufbuild/protobuf/wkt'
import { WorkspaceMemberSchema, WorkspaceRole, type WorkspaceSelector } from './raw.js'
import { fail, scope } from './resources.js'
import type { Storage } from './storage.js'

export const principal = createContextKey<string>('')
export const operator = 'local'
export function subjectOf(ctx: HandlerContext) {
  return ctx.values.get(principal) || fail('Missing principal', Code.Unauthenticated)
}
export function checkSubject(subject: string) {
  if (!subject.trim() || subject.includes('\0') || subject.length > 1024) fail('Invalid principal subject')
  return subject
}
export function authenticator(adminToken: string | undefined, users?: Record<string, string>) {
  if (users !== undefined && (!users || !adminToken || typeof users !== 'object' || Array.isArray(users)))
    throw new TypeError('Workspace tokens require bearer authentication and a subject map')
  const tokens = new Map<string, string>()
  if (adminToken) tokens.set(adminToken, operator)
  for (const [subject, value] of Object.entries(users ?? {})) {
    checkSubject(subject)
    if (
      subject === operator ||
      typeof value !== 'string' ||
      !/^[a-zA-Z0-9._~+\/=-]{24,4096}$/.test(value) ||
      tokens.has(value)
    )
      throw new TypeError('Use distinct user tokens and reserve local for the operator')
    tokens.set(value, subject)
  }
  const entries = Array.from(tokens, ([token, subject]) => ({
    subject,
    expected: Buffer.from('Bearer ' + token),
  }))
  return (header: string | null) => {
    if (!adminToken) return operator // TLS requires a verified client certificate.
    const actual = Buffer.from(header ?? '')
    const identity = entries.find(
      ({ expected }) => actual.length === expected.length && timingSafeEqual(actual, expected),
    )
    return identity?.subject ?? fail('Gateway authentication required', Code.Unauthenticated)
  }
}

const userMethods = new Set([
  'ListSandboxProviders',
  'GetSandboxProviderStatus',
  'AttachSandboxProvider',
  'DetachSandboxProvider',
  'ListProviderProfiles',
  'GetProviderProfile',
  'LintProviderProfiles',
  'GetProviderRefreshStatus',
  'GetProvider',
  'ListProviders',
  'GetSecret',
  'ListSecrets',
  'GetSandbox',
  'ListSandboxes',
  'CreateSandbox',
  'StartSandbox',
  'StopSandbox',
  'DeleteSandbox',
  'UpdateSandbox',
  'GetSandboxTemplate',
  'ListSandboxTemplates',
  'ListWorkspaceMembers',
  'GetSandboxConfig',
  'GetDraftPolicy',
  'GetDraftHistory',
  'GetSandboxLogs',
  'GetSandboxPolicyStatus',
  'ListSandboxPolicies',
  'CreateSshSession',
  'ExposeService',
  'GetService',
  'ListServices',
  'DeleteService',
  'SuspendSandbox',
  'ResumeSandbox',
])
const managers = new Set([
  'ImportProviderProfiles',
  'UpdateProviderProfiles',
  'DeleteProviderProfile',
  'ConfigureProviderRefresh',
  'RotateProviderCredential',
  'DeleteProviderRefresh',
  'InlineProviderRefreshSecrets',
  'CreateProvider',
  'UpdateProvider',
  'DeleteProvider',
  'CreateSecret',
  'UpdateSecret',
  'DeleteSecret',
  'ApproveDraftChunk',
  'ApproveAllDraftChunks',
  'RejectDraftChunk',
  'EditDraftChunk',
  'UndoDraftChunk',
  'ClearDraftChunks',
  'UpdateConfig',
  'CreateSandboxTemplate',
  'DeleteSandboxTemplate',
  'AddWorkspaceMember',
  'RemoveWorkspaceMember',
])
const common = new Set([
  'Health',
  'GetCurrentUser',
  'GetGatewayInfo',
  'GetGatewayConfig',
  'ListWorkspaces',
  'RevokeSshSession',
])
type Fields = { workspaceScope?: WorkspaceSelector; name?: string; global?: boolean; role?: WorkspaceRole }
export class Access {
  readonly members
  private active = new Map<string, AbortController>()
  constructor(storage: Storage) {
    this.members = storage.collection('member', WorkspaceMemberSchema)
  }
  visible(subject: string, ws: string) {
    return subject === operator || this.members.has(ws + '/' + subject)
  }
  require(subject: string, ws: string, admin = false) {
    if (subject === operator) return
    const role = this.members.get(ws + '/' + subject)?.role
    if (!ws || !role || (admin && role !== WorkspaceRole.ADMIN))
      fail('Workspace access denied', Code.PermissionDenied)
  }
  authorize(subject: string, method: string, message: Message) {
    if (subject === operator || common.has(method)) return
    const req = message as Fields
    if (method.includes('ProviderProfile') && !req.workspaceScope) {
      if (managers.has(method)) fail('Platform administrator required', Code.PermissionDenied)
      return
    }
    if (method === 'GetWorkspace') return this.require(subject, req.name ?? '')
    if (
      req.global ||
      (method === 'AddWorkspaceMember' && req.role === WorkspaceRole.ADMIN) ||
      (!userMethods.has(method) && !managers.has(method))
    )
      fail('Platform administrator required', Code.PermissionDenied)
    this.require(subject, scope(req.workspaceScope, true), managers.has(method))
  }
  stream(ctx: HandlerContext, ws: string) {
    const subject = subjectOf(ctx)
    const lifetime = this.lifetime(subject, ws)
    return lifetime ? AbortSignal.any([ctx.signal, lifetime]) : ctx.signal
  }
  lifetime(subject: string, ws: string): AbortSignal | undefined {
    this.require(subject, ws)
    if (subject === operator) return
    const key = ws + '/' + subject
    let controller = this.active.get(key)
    if (!controller) this.active.set(key, (controller = new AbortController()))
    return controller.signal
  }
  add(ws: string, subject: string, role: WorkspaceRole) {
    checkSubject(subject)
    if (role !== WorkspaceRole.USER && role !== WorkspaceRole.ADMIN) fail('Choose user or admin')
    const key = ws + '/' + subject
    if (this.members.has(key)) fail('Workspace member exists', Code.AlreadyExists)
    if (Array.from(this.members.values()).filter((m) => m.metadata!.workspace === ws).length >= 1000)
      fail('Workspace member limit reached', Code.ResourceExhausted)
    const member = create(WorkspaceMemberSchema, {
      metadata: {
        id: randomUUID(),
        name: subject,
        workspace: ws,
        resourceVersion: 1n,
        createdTime: timestampNow(),
      },
      principalSubject: subject,
      role,
    })
    this.members.set(key, member)
    return member
  }
  remove(ws: string, subject: string) {
    const key = ws + '/' + checkSubject(subject)
    this.active.get(key)?.abort()
    this.active.delete(key)
    return this.members.delete(key)
  }
  drop(ws: string) {
    for (const member of this.members.values())
      if (member.metadata!.workspace === ws) this.remove(ws, member.principalSubject)
  }
}
