import { clone, create, equals, fromBinary, fromJson, toBinary, toJson } from '@bufbuild/protobuf'
import { timestampNow } from '@bufbuild/protobuf/wkt'
import {
  Code,
  ConnectError,
  createContextKey,
  createContextValues,
  createHandlerContext,
  type ServiceImpl,
} from '@connectrpc/connect'
import { createHash, randomUUID } from 'node:crypto'
import type { ServerHttp2Stream, IncomingHttpHeaders } from 'node:http2'
import {
  OpenShell,
  GetDraftHistoryResponseSchema,
  GetDraftPolicyResponseSchema,
  GetDraftPolicyRequestSchema,
  SubmitPolicyAnalysisResponseSchema,
  SubmitPolicyAnalysisRequestSchema,
  DraftHistoryEntrySchema,
  NetworkPolicyRuleSchema,
  PolicyChunkSchema,
  SandboxPolicySchema,
  type GetSandboxConfigResponse,
  type NetworkPolicyRule,
  type PolicyChunk,
  type SandboxPolicy,
  type WorkspaceSelector,
} from './raw.js'
import { fail, scope } from './resources.js'
import { deny, type Destination } from './egress.js'
import { policyHash } from './policy.js'
import { allows, ports, proposedRule, validateNetwork, validateNetworkRule } from './network.js'
import type { Storage } from './storage.js'
import type { Box } from './sandbox.js'

type Target = { workspaceScope?: WorkspaceSelector; sandbox: string }
const principal = createContextKey<Box | undefined>(undefined)
const prefix = '/' + OpenShell.typeName + '/'
const digest = (value: unknown) => createHash('sha256').update(JSON.stringify(value)).digest('hex')
const pending = (c: PolicyChunk) => c.status === 'pending'
const result = (box: Box) => ({ policyVersion: box.revision.version, policyHash: box.revision.policyHash })
function empty() {
  return { draft: create(GetDraftPolicyResponseSchema), history: create(GetDraftHistoryResponseSchema) }
}
type State = ReturnType<typeof empty>
function record(s: State, eventType: string, description: string, chunkId = '') {
  s.history.entries.push(
    create(DraftHistoryEntrySchema, { eventTime: timestampNow(), eventType, description, chunkId }),
  )
  s.history.entries = s.history.entries.slice(-1024)
  s.draft.rollingSummary = description
}
function find(s: State, id: string, status = 'pending') {
  const c = s.draft.chunks.find((c) => c.id === id)
  if (!c) fail('Draft chunk not found', Code.NotFound)
  if (c.status !== status) fail('Expected a ' + status + ' draft', Code.FailedPrecondition)
  return c
}
export function drafts(
  storage: Storage,
  target: (req: Target) => Box,
  config: (box: Box) => GetSandboxConfigResponse,
  routes: Map<string, Destination>,
) {
  const states = new WeakMap<Box, State>()
  function read(box: Box) {
    let state = states.get(box)
    if (!state) {
      const row = storage.entry('draft', box.id)
      state = row
        ? {
            draft: fromBinary(GetDraftPolicyResponseSchema, row.data),
            history: fromBinary(GetDraftHistoryResponseSchema, row.extra!),
          }
        : empty()
      states.set(box, state)
    }
    return state
  }
  function copy(box: Box) {
    const { draft, history } = read(box)
    return {
      draft: clone(GetDraftPolicyResponseSchema, draft),
      history: clone(GetDraftHistoryResponseSchema, history),
    }
  }
  function commit(box: Box, state: State, policy?: SandboxPolicy, added = 0) {
    const { draft, history } = state
    draft.draftVersion++
    const data = toBinary(GetDraftPolicyResponseSchema, draft)
    if (data.length > 512 * 1024) fail('Draft storage limit reached', Code.ResourceExhausted)
    const save = () => storage.put('draft', box.id, data, toBinary(GetDraftHistoryResponseSchema, history))
    if (policy) box.applyPolicy(policy, {}, save)
    else save()
    states.set(box, state)
    box.journal.draft(draft.draftVersion, added, draft.chunks.filter(pending).length, draft.rollingSummary)
  }
  // Drafts describe concrete requests. Every combination must remain within
  // the operator's route table, including when reloaded after a restart.
  function check(box: Box, key: string, rule: NetworkPolicyRule, policy?: SandboxPolicy) {
    validateNetworkRule(key, rule)
    if (rule.binaries.length !== 1 || rule.endpoints.length !== 1)
      fail('Propose one executable and one destination')
    const ep = rule.endpoints[0]!,
      binary = rule.binaries[0]!.path
    if (ports(ep).length !== 1 || !ep.rules.length || ep.denyRules.length)
      fail('Propose specific methods and paths on one port')
    const port = ports(ep)[0]
    const host = ep.host.toLowerCase() + (port === 443 ? '' : ':' + port)
    const route = routes.get(box.sandbox.metadata!.workspace + '/' + host + binary)
    if (!route) fail('Destination or binary outside operator routes', Code.FailedPrecondition)
    for (const { allow } of ep.rules) {
      const { method, path } = allow!
      if (!route.methods.some((m) => m === method) || !route.paths.includes(path))
        fail('Method or path outside operator routes', Code.FailedPrecondition)
      if (policy && !allows(policy, route.destination, binary, method, path))
        fail('Conflicts with an active deny rule', Code.FailedPrecondition)
    }
    return {
      route,
      binary,
      securityNotes: ep.rules.some((r) => r.allow!.method === 'POST') ? 'Allows a POST request' : '',
    }
  }
  function candidate(box: Box, c: PolicyChunk, base: SandboxPolicy) {
    if (box.globalPolicyActive) fail('Policy is managed globally', Code.FailedPrecondition)
    if (Object.hasOwn(base.networkPolicies, c.ruleName))
      fail('Rule name already in use', Code.FailedPrecondition)
    const next = clone(SandboxPolicySchema, base)
    next.networkPolicies[c.ruleName] = c.proposedRule!
    validateNetwork(next)
    const { route } = check(box, c.ruleName, c.proposedRule!, next)
    return { next, route }
  }
  function review(box: Box, c: PolicyChunk) {
    const row = clone(PolicyChunkSchema, c)
    if (!pending(row)) return row
    const current = config(box)
    row.currentEffectivePolicy = current.policy
    row.currentEffectivePolicyHash = current.policyHash
    try {
      const { next, route } = candidate(box, c, current.policy!)
      row.candidateEffectivePolicy = next
      row.candidateEffectivePolicyHash = policyHash(next)
      row.reviewToken = digest([
        box.id,
        box.revision.version,
        String(current.configRevision),
        String(current.providerEnvRevision),
        route,
        toJson(PolicyChunkSchema, c),
        current.policyHash,
        row.candidateEffectivePolicyHash,
      ])
      row.validationResult = 'Matches approved HTTPS routes'
    } catch (error) {
      if (!(error instanceof ConnectError)) throw error
      row.applicationError = error.rawMessage
    }
    return row
  }
  function append(
    box: Box,
    state: State,
    key: string,
    rule: NetworkPolicyRule,
    rationale: string,
    notes = '',
  ) {
    if (state.draft.chunks.filter(pending).length >= 24)
      fail('Review pending drafts first', Code.ResourceExhausted)
    if (
      rationale.length > 2048 ||
      notes.length > 2048 ||
      toBinary(NetworkPolicyRuleSchema, rule).length > 8192
    )
      fail('Proposal too large')
    const { binary, securityNotes } = check(box, key, rule)
    const now = timestampNow()
    const c = create(PolicyChunkSchema, {
      id: randomUUID(),
      ruleName: key,
      proposedRule: rule,
      status: 'pending',
      stage: 'initial',
      rationale,
      binary,
      securityNotes: [notes, securityNotes].filter(Boolean).join(' · '),
      createdTime: now,
      firstSeenTime: now,
      lastSeenTime: now,
      hitCount: 1,
    })
    state.draft.chunks.push(c)
    state.draft.lastAnalyzedTime = now
    record(state, 'proposed', 'Proposed ' + key, c.id)
    return c
  }
  function approve(state: State, c: PolicyChunk) {
    c.status = 'approved'
    c.decidedTime = timestampNow()
    record(state, 'approved', 'Approved ' + c.ruleName, c.id)
  }
  function observe(box: Box, route: Destination, method: string, path: string) {
    if (box.globalPolicyActive) return
    const rule = proposedRule(route.destination, route.binary, method, path)
    const key = 'https-' + digest([route.origin, route.binary, method, path]).slice(0, 20)
    const state = copy(box)
    const existing = state.draft.chunks.find(
      (c) => c.ruleName === key && equals(NetworkPolicyRuleSchema, c.proposedRule!, rule),
    )
    if (existing) {
      if (!pending(existing)) return
      existing.hitCount = Math.min(existing.hitCount + 1, 2147483647)
      existing.lastSeenTime = state.draft.lastAnalyzedTime = timestampNow()
      state.draft.rollingSummary = 'Repeated denial for ' + key
      return commit(box, state)
    }
    const c = append(box, state, key, rule, method + ' ' + route.destination.host + path + ' was denied')
    if (!c.securityNotes && config(box).settings.proposal_approval_mode?.value?.value.value === 'auto') {
      const reviewed = review(box, c)
      if (reviewed.reviewToken) {
        approve(state, c)
        return commit(box, state, reviewed.candidateEffectivePolicy, 1)
      }
    }
    commit(box, state, undefined, 1)
  }
  const handlers = {
    submitPolicyAnalysis(req, ctx) {
      const box = ctx.values.get(principal)
      if (!box) fail('A private sandbox connection is required', Code.Unauthenticated)
      const meta = box.sandbox.metadata!
      if (meta.name !== req.name || scope(req.workspaceScope) !== meta.workspace)
        fail('Sandbox identity mismatch', Code.PermissionDenied)
      if (config(box).settings.agent_policy_proposals_enabled?.value?.value.value !== true)
        fail('Enable sandbox policy proposals', Code.PermissionDenied)
      if (req.proposedChunks.length > 24 || !req.proposedChunks.length) fail('Submit between 1 and 24 chunks')
      const state = copy(box),
        response = create(SubmitPolicyAnalysisResponseSchema)
      for (const input of req.proposedChunks) {
        try {
          if (!input.proposedRule) fail('Provide a network rule')
          const c = append(
            box,
            state,
            input.ruleName,
            input.proposedRule,
            input.rationale,
            input.securityNotes,
          )
          response.acceptedChunkIds.push(c.id)
          response.acceptedChunks++
        } catch (e) {
          if (!(e instanceof ConnectError)) throw e
          response.rejectedChunks++
          response.rejectionReasons.push(e.rawMessage)
        }
      }
      if (response.acceptedChunks) commit(box, state, undefined, response.acceptedChunks)
      return response
    },
    getDraftPolicy(req, ctx) {
      const source = ctx.values.get(principal)
      if (
        source &&
        (source.sandbox.metadata!.name !== req.sandbox ||
          scope(req.workspaceScope) !== source.sandbox.metadata!.workspace)
      )
        fail('Sandbox identity mismatch', Code.PermissionDenied)
      const box = source ?? target(req)
      if (!['', 'pending', 'approved', 'rejected'].includes(req.statusFilter)) fail('Choose a draft status')
      const { draft } = read(box)
      return {
        ...draft,
        chunks: draft.chunks
          .filter((c) => !req.statusFilter || c.status === req.statusFilter)
          .map((c) => (source ? c : review(box, c))),
      }
    },
    getDraftHistory(req) {
      return read(target(req)).history
    },
    editDraftChunk(req) {
      const box = target(req),
        state = copy(box),
        c = find(state, req.chunkId)
      if (!req.proposedRule) fail('Provide a network rule')
      if (toBinary(NetworkPolicyRuleSchema, req.proposedRule).length > 8192) fail('Proposal too large')
      const { binary, securityNotes } = check(box, c.ruleName, req.proposedRule)
      c.proposedRule = req.proposedRule
      c.binary = binary
      c.securityNotes = securityNotes
      record(state, 'edited', 'Edited ' + c.ruleName, c.id)
      commit(box, state)
      return {}
    },
    rejectDraftChunk(req) {
      const box = target(req),
        state = copy(box),
        c = find(state, req.chunkId)
      if (req.reason.length > 2048) fail('Use up to 2048 characters')
      c.status = 'rejected'
      c.rejectionReason = req.reason
      c.decidedTime = timestampNow()
      record(state, 'rejected', 'Rejected ' + c.ruleName, c.id)
      commit(box, state)
      return {}
    },
    approveDraftChunk(req) {
      const box = target(req),
        state = copy(box),
        c = find(state, req.chunkId)
      const reviewed = review(box, c)
      if (!req.reviewToken || req.reviewToken !== reviewed.reviewToken)
        fail(
          reviewed.applicationError || 'Review the current proposal before approval',
          Code.FailedPrecondition,
        )
      approve(state, c)
      commit(box, state, reviewed.candidateEffectivePolicy)
      return result(box)
    },
    approveAllDraftChunks(req) {
      if (req.approvals.length > 128) fail('Use up to 128 approvals at once')
      const box = target(req),
        state = copy(box),
        items = state.draft.chunks.filter(pending)
      if (!items.length) fail('No pending proposals', Code.FailedPrecondition)
      let next = box.revision.policy!,
        chunksApproved = 0
      for (const token of req.approvals) {
        const c = items.find((item) => item.id === token.chunkId)
        if (
          !c ||
          !pending(c) ||
          (!req.includeSecurityFlagged && c.securityNotes) ||
          !token.reviewToken ||
          review(box, c).reviewToken !== token.reviewToken
        )
          continue
        try {
          next = candidate(box, c, next).next
        } catch (error) {
          if (error instanceof ConnectError) continue
          throw error
        }
        approve(state, c)
        chunksApproved++
      }
      if (chunksApproved) commit(box, state, next)
      return {
        ...(chunksApproved ? result(box) : {}),
        chunksApproved,
        chunksSkipped: (req.approvals.length || items.length) - chunksApproved,
      }
    },
    undoDraftChunk(req) {
      const box = target(req),
        state = copy(box),
        c = find(state, req.chunkId, 'approved')
      const next = clone(SandboxPolicySchema, box.revision.policy!)
      const old = next.networkPolicies[c.ruleName]
      if (!old || !equals(NetworkPolicyRuleSchema, old, c.proposedRule!))
        fail('Approved rule has changed', Code.FailedPrecondition)
      delete next.networkPolicies[c.ruleName]
      c.status = 'pending'
      c.decidedTime = undefined
      record(state, 'undone', 'Undid ' + c.ruleName, c.id)
      commit(box, state, next)
      return result(box)
    },
    clearDraftChunks(req) {
      const box = target(req),
        state = copy(box),
        chunksCleared = state.draft.chunks.filter(pending).length
      if (chunksCleared) {
        state.draft.chunks = state.draft.chunks.filter((c) => !pending(c))
        record(state, 'cleared', 'Cleared ' + chunksCleared + ' pending proposals')
        commit(box, state)
      }
      return { chunksCleared }
    },
  } satisfies Partial<ServiceImpl<typeof OpenShell>>
  // Only this inherited transport carries a sandbox principal. Public callers
  // cannot select one with request fields or headers.
  async function callback(
    box: Box,
    stream: ServerHttp2Stream,
    headers: IncomingHttpHeaders,
    live: () => boolean,
  ) {
    const path = headers[':path']
    const submit = path === prefix + 'SubmitPolicyAnalysis'
    if (
      !live() ||
      (!submit && path !== prefix + 'GetDraftPolicy') ||
      headers[':method'] !== 'POST' ||
      headers['content-type']?.split(';')[0] !== 'application/json'
    )
      return deny(stream)
    const chunks: Buffer[] = []
    let size = 0
    for await (const chunk of stream) {
      size += chunk.length
      if (size > 65536) return deny(stream, 413)
      chunks.push(chunk)
    }
    if (!live()) return deny(stream)
    try {
      const ctx = createHandlerContext({
        service: OpenShell,
        method: submit ? OpenShell.method.submitPolicyAnalysis : OpenShell.method.getDraftPolicy,
        protocolName: 'connect',
        requestMethod: 'POST',
        url: 'http://sandbox' + path,
        contextValues: createContextValues().set(principal, box),
      })
      const body = JSON.parse(Buffer.concat(chunks).toString())
      const data = submit
        ? toJson(
            SubmitPolicyAnalysisResponseSchema,
            handlers.submitPolicyAnalysis(fromJson(SubmitPolicyAnalysisRequestSchema, body), ctx),
          )
        : toJson(
            GetDraftPolicyResponseSchema,
            create(
              GetDraftPolicyResponseSchema,
              handlers.getDraftPolicy(fromJson(GetDraftPolicyRequestSchema, body), ctx),
            ),
          )
      stream.respond({ ':status': 200, 'content-type': 'application/json' })
      stream.end(JSON.stringify(data))
    } catch (e) {
      deny(stream, e instanceof ConnectError && e.code === Code.PermissionDenied ? 403 : 400)
    }
  }
  return { handlers, observe, callback, prefix }
}
