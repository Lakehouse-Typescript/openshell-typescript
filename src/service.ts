import { peerHandlers } from './peers.js'
import { supervisorHandlers } from './control.js'
import { create } from '@bufbuild/protobuf'
import { timestampFromMs } from '@bufbuild/protobuf/wkt'
import { Code, type ServiceImpl } from '@connectrpc/connect'
import { randomBytes } from 'node:crypto'
import {
  OpenShell,
  SandboxUpdates,
  GetSandboxConfigResponseSchema,
  WorkspaceSchema,
  WorkspacePhase,
  ServiceStatus,
  DeletionOutcome as Outcome,
  SandboxWorkloadTemplateSchema,
  SandboxPhase,
  type WorkspaceSelector,
} from './raw.js'
import type { Storage } from './storage.js'
import { Access, operator, subjectOf } from './access.js'
import { Vault } from './vault.js'
import { attachments } from './attachments.js'
import { networkRoutes as routeTable, type ProviderRoute, type NetworkRoute } from './egress.js'
import { providerRefresh } from './refresh.js'
import type { RefreshRoute } from './oauth.js'
import { drafts } from './drafts.js'
import { providers } from './providers.js'
import { secrets } from './secrets.js'
import { Admission } from './admission.js'
import { Endpoints, checkServices } from './endpoints.js'
import { Settings, configRevision } from './settings.js'
import { Staging } from './staging.js'
import { ImageStore } from './images.js'
import { Box } from './sandbox.js'
import { fail, nameOf, metadata, Pagination, scope, unsupported } from './resources.js'
import { checkEnvironment } from './runtime.js'

const version = '0.1.0'
function missing(kind: string, allow: boolean) {
  if (!allow) fail(kind + ' not found', Code.NotFound)
  return { outcome: Outcome.ALREADY_ABSENT }
}
function workspace(name: string, labels: Record<string, string> = {}) {
  return create(WorkspaceSchema, {
    metadata: metadata(name, '', labels),
    status: { phase: WorkspacePhase.ACTIVE },
  })
}
type Scoped = { workspaceScope?: WorkspaceSelector }
type Named = Scoped & { name: string }

export async function service(
  storage: Storage,
  maxSandboxes: number,
  address: () => URL,
  images = new ImageStore(),
  allowRootfs = false,
  vault = new Vault(storage),
  providerRoutes: ProviderRoute[] = [],
  networkRoutes: NetworkRoute[] = [],
  refreshRoutes: RefreshRoute[] = [],
) {
  const staging = new Staging(storage.root, allowRootfs)
  await staging.recover()
  const access = new Access(storage)
  const workspaces = storage.collection('workspace', WorkspaceSchema)
  if (!workspaces.has('default')) workspaces.set('default', workspace('default'))
  const boxes = new Map<string, Box>()
  const globals = new Settings(storage, boxes)
  const templates = storage.collection('template', SandboxWorkloadTemplateSchema)
  for (const row of storage.entries('sandbox')) {
    const item = await Box.recover(storage, globals, images, row)
    if (!item) continue
    const meta = item.sandbox.metadata!
    const k = nameOf(meta.workspace) + '/' + nameOf(meta.name)
    if (!workspaces.has(meta.workspace) || boxes.has(k)) throw new Error('Invalid stored workspace reference')
    boxes.set(k, item)
  }
  const endpoints = new Endpoints(storage, boxes, access)
  const providerStore = providers(storage, vault, group)
  const secretStore = secrets(vault, group)
  function effectiveConfig(item: Box) {
    const config = create(GetSandboxConfigResponseSchema, {
      ...globals.effective(item),
      serviceRoutes: endpoints.routes(item),
    })
    config.configRevision = configRevision(config)
    const admission = item.sandbox.status?.configurationAdmission
    config.configurationAdmitted = Boolean(
      item.sandbox.status?.configurationActivated &&
      admission &&
      admission.policyHash === config.policyHash &&
      admission.policyVersion === config.version &&
      admission.configRevision === config.configRevision &&
      admission.providerEnvRevision === config.providerEnvRevision,
    )
    config.configurationInstanceId = admission?.instanceId ?? ''
    return config
  }
  const destinations = routeTable(networkRoutes)
  const proposals = drafts(storage, target, effectiveConfig, destinations)
  const bindings = attachments(
    storage,
    boxes,
    providerStore,
    target,
    effectiveConfig,
    providerRoutes,
    destinations,
    proposals,
  )
  const refresh = providerRefresh(providerStore, secretStore, refreshRoutes)
  const admission = new Admission(
    storage.db,
    (kind, id) => {
      if (kind === 'provider')
        return [...providerStore.records.values()].find((item) => item.metadata!.id === id)
      if (kind === 'secret') return [...secretStore.records.values()].find((item) => item.metadata!.id === id)
      if (kind === 'endpoint') return endpoints.find(id)
      if (kind === 'sandbox') return Array.from(boxes.values()).find((item) => item.id === id)?.sandbox
      if (kind === 'workspace')
        return Array.from(workspaces.values()).find((item) => item.metadata!.id === id)
      if (kind === 'member')
        return Array.from(access.members.values()).find((item) => item.metadata!.id === id)
      if (kind === 'template') return Array.from(templates.values()).find((item) => item.metadata!.id === id)
      return undefined
    },
    (name) => workspaces.get(name)?.metadata!.id ?? '',
    (ws, name) => boxes.get(ws + '/' + name)?.id ?? '',
    providerStore.findProfile,
    bindings.receipts,
    refresh.lookup,
    vault.admissionKey,
  )
  const grants = new Map<string, { id: string; workspace: string; subject: string; expires: number }>()
  const pagination = new Pagination()
  let closing = false
  function group(req: Scoped) {
    const name = scope(req.workspaceScope)
    if (!workspaces.has(name)) fail('Workspace not found', Code.NotFound)
    return name
  }
  function key(req: Named) {
    return group(req) + '/' + nameOf(req.name)
  }
  function box(req: Named) {
    return boxes.get(key(req)) ?? fail('Sandbox not found', Code.NotFound)
  }
  function target(req: Scoped & { sandbox: string }) {
    return box({ workspaceScope: req.workspaceScope, name: req.sandbox })
  }
  function template(req: Named) {
    return templates.get(key(req)) ?? fail('Template not found', Code.NotFound)
  }
  function revoke(id: string) {
    for (const [token, grant] of grants)
      if (grant.id === id || grant.expires <= Date.now()) grants.delete(token)
  }
  const updates: ServiceImpl<typeof SandboxUpdates> = {
    updateSandbox(req) {
      return { sandbox: box(req).replace(req) }
    },
  }
  const peers = peerHandlers(boxes, target, bindings)
  const handlers: ServiceImpl<typeof OpenShell> = {
    ...peers,
    ...supervisorHandlers,
    ...secretStore.handlers,
    ...providerStore.handlers,
    ...refresh.handlers,
    ...bindings.handlers,
    ...proposals.handlers,
    health: () => ({ status: ServiceStatus.HEALTHY, version }),
    getGatewayInfo: () => ({
      status: ServiceStatus.HEALTHY,
      gatewayVersion: version,
      computeDrivers: [{ name: 'bubblewrap' }],
    }),
    getCurrentUser(_, ctx) {
      const subject = subjectOf(ctx)
      return {
        subject,
        displayName: subject === operator ? 'Local operator' : subject,
        roles: subject === operator ? ['operator'] : ['user'],
        identityProvider: 'local',
      }
    },
    addWorkspaceMember(req) {
      return { member: access.add(group(req), req.principalSubject, req.role) }
    },
    removeWorkspaceMember(req) {
      const ws = group(req)
      const removed = access.remove(ws, req.principalSubject)
      if (removed) {
        for (const [token, grant] of grants)
          if (grant.workspace === ws && grant.subject === req.principalSubject) grants.delete(token)
      }
      return removed ? { outcome: Outcome.COMPLETED } : missing('Workspace member', req.allowMissing)
    },
    listWorkspaceMembers(req) {
      group(req)
      const { page, nextPageToken } = pagination.list('members', [...access.members.values()], {
        ...req,
        labelSelector: '',
      })
      return { members: page, nextPageToken }
    },
    createWorkspace(req) {
      if (workspaces.has(req.name)) fail('Workspace exists', Code.AlreadyExists)
      const item = workspace(req.name, req.labels)
      workspaces.set(req.name, item)
      return { workspace: item }
    },
    getWorkspace(req) {
      return { workspace: workspaces.get(nameOf(req.name)) ?? fail('Workspace not found', Code.NotFound) }
    },
    listWorkspaces(req, ctx) {
      const subject = subjectOf(ctx)
      const visible = [...workspaces.values()].filter((w) => access.visible(subject, w.metadata!.name))
      const { page, nextPageToken } = pagination.list('workspaces', visible, req, subject)
      return { workspaces: page, nextPageToken }
    },
    deleteWorkspace(req) {
      if (
        nameOf(req.name) === 'default' ||
        providerStore.hasProfiles(req.name) ||
        [
          ...boxes.keys(),
          ...templates.keys(),
          ...providerStore.records.keys(),
          ...secretStore.records.keys(),
        ].some((k) => k.startsWith(req.name + '/'))
      )
        fail('Choose an empty, non-default workspace', Code.FailedPrecondition)
      access.drop(req.name)
      return workspaces.delete(req.name)
        ? { outcome: Outcome.COMPLETED }
        : missing('Workspace', req.allowMissing)
    },
    createSandboxTemplate(req) {
      const ws = group(req)
      const meta = req.template?.metadata
      const spec = req.template?.spec
      const workload = spec?.workload
      if (!meta || !workload) fail('Provide a name and workload')
      if (workload.resources || spec?.driverConfig || spec?.desiredServiceLevel)
        unsupported('Requested workload options')
      images.resolve(workload.image)
      checkEnvironment(workload.environment)
      const k = key({ ...req, name: meta.name })
      if (templates.has(k)) fail('Template exists', Code.AlreadyExists)
      const item = create(SandboxWorkloadTemplateSchema, {
        metadata: metadata(meta.name, ws, meta.labels, meta.annotations),
        spec,
      })
      templates.set(k, item)
      return { template: item }
    },
    getSandboxTemplate: (req) => ({ template: template(req) }),
    listSandboxTemplates(req) {
      if (scope(req.workspaceScope, true)) group(req)
      const { page, nextPageToken } = pagination.list('templates', [...templates.values()], req)
      return { templates: page, nextPageToken }
    },
    deleteSandboxTemplate(req) {
      return templates.delete(key(req))
        ? { outcome: Outcome.COMPLETED }
        : missing('Template', req.allowMissing)
    },
    beginRootfsTarStaging(req, ctx) {
      return staging.begin(req, workspaces.get(group(req))!.metadata!.id, subjectOf(ctx))
    },
    async createSandbox(req, ctx) {
      if (closing) fail('Gateway is closing', Code.Unavailable)
      const ws = group(req)
      const slot = staging.take(req, workspaces.get(ws)!.metadata!.id, subjectOf(ctx))
      try {
        if (slot && (req.workloadTemplate || req.spec?.template?.image)) fail('Choose one workload source')
        checkServices(req.serviceExposures)
        const item = new Box(
          storage,
          globals,
          images,
          ws,
          req,
          req.workloadTemplate ? template({ ...req, name: req.workloadTemplate }) : undefined,
        )
        const k = ws + '/' + item.sandbox.metadata!.name
        if (boxes.has(k)) fail('Sandbox exists', Code.AlreadyExists)
        if (boxes.size >= maxSandboxes) fail('Sandbox limit reached', Code.ResourceExhausted)
        bindings.bind(item)
        boxes.set(k, item)
        try {
          await item.start(true, slot)
          for (const e of req.serviceExposures)
            endpoints.expose(item, e.service, e.targetPort, e.authorizationMode)
        } catch (error) {
          bindings.drop(item)
          endpoints.drop(item)
          boxes.delete(k)
          await item.dispose()
          throw error
        }
        return endpoints.sandbox(item)
      } finally {
        await slot?.close()
      }
    },
    getSandbox: (req) => ({ sandbox: box(req).sandbox }),
    exposeService(req) {
      return endpoints.expose(
        target(req),
        req.name,
        req.targetPort,
        req.authorizationMode,
        req.backendHttpVersion,
      )
    },
    getService(req) {
      return endpoints.get(target(req), req.name)
    },
    listServices(req) {
      if (scope(req.workspaceScope, true)) group(req)
      return endpoints.list(req)
    },
    deleteService(req) {
      return endpoints.delete(target(req), req.name)
        ? { outcome: Outcome.COMPLETED }
        : missing('Service', req.allowMissing)
    },
    listSandboxes(req) {
      if (req.parent) unsupported('Child sandboxes')
      if (scope(req.workspaceScope, true)) group(req)
      const { page, nextPageToken } = pagination.list(
        'sandboxes',
        Array.from(boxes.values(), (b) => b.sandbox),
        req,
      )
      return { sandboxes: page, nextPageToken }
    },
    async deleteSandbox(req) {
      const k = key(req)
      const item = boxes.get(k)
      if (!item) return missing('Sandbox', req.allowMissing)
      if (
        [
          SandboxPhase.PROVISIONING,
          SandboxPhase.STARTING,
          SandboxPhase.STOPPING,
          SandboxPhase.SUSPENDING,
          SandboxPhase.DELETING,
        ].includes(item.phase) &&
        !item.restarting
      )
        fail('Lifecycle operation in progress', Code.Aborted)
      revoke(item.id)
      bindings.drop(item)
      endpoints.drop(item)
      await item.dispose()
      boxes.delete(k)
      return { outcome: Outcome.COMPLETED, sandboxId: item.id }
    },
    async suspendSandbox(req) {
      const item = box(req)
      await item.suspend()
      revoke(item.id)
      return { sandbox: item.sandbox }
    },
    async resumeSandbox(req) {
      const item = box(req)
      await item.resume()
      return { sandbox: item.sandbox }
    },
    async startSandbox(req) {
      const item = box(req)
      await item.start()
      return { sandbox: item.sandbox }
    },
    async stopSandbox(req) {
      const item = box(req)
      revoke(item.id)
      await item.stop()
      return { sandbox: item.sandbox }
    },
    execSandbox(req, ctx) {
      const signal = access.stream(ctx, scope(req.workspaceScope))
      const item = target(req)
      return item.exec(req, signal, undefined, admission.exec(req, subjectOf(ctx), ctx.method.name, item.id))
    },
    async *execSandboxInteractive(input, ctx) {
      const iterator = input[Symbol.asyncIterator]()
      const first = await iterator.next()
      if (first.done || first.value.payload.case !== 'start') fail('Send the start frame first')
      const req = first.value.payload.value
      async function* stdin() {
        while (true) {
          const next = await iterator.next()
          if (next.done) return
          const { payload } = next.value
          if (payload.case === 'resize') {
            const { cols, rows } = payload.value
            if (!req.tty || !cols || !rows || cols > 65535 || rows > 65535) fail('Invalid terminal resize')
            yield { cols, rows }
            continue
          }
          if (payload.case !== 'stdin') fail('Expected stdin')
          yield payload.value
        }
      }
      const signal = access.stream(ctx, scope(req.workspaceScope))
      const item = target(req)
      yield* item.exec(req, signal, stdin(), admission.exec(req, subjectOf(ctx), ctx.method.name, item.id))
    },
    createSshSession(req, ctx) {
      const item = target(req)
      if (item.phase !== SandboxPhase.READY) fail('Sandbox is not ready', Code.FailedPrecondition)
      revoke('')
      if (grants.size >= 4096) fail('Session limit reached', Code.ResourceExhausted)
      const token = randomBytes(32).toString('base64url')
      const expires = Date.now() + 60000
      grants.set(token, {
        id: item.id,
        workspace: item.sandbox.metadata!.workspace,
        subject: subjectOf(ctx),
        expires,
      })
      const url = address()
      return {
        sandboxId: item.id,
        token,
        gatewayHost: url.hostname,
        gatewayPort: Number(url.port),
        gatewayScheme: url.protocol.slice(0, -1),
        expirationTime: timestampFromMs(expires),
      }
    },
    revokeSshSession(req, ctx) {
      const subject = subjectOf(ctx)
      if (subject !== operator && grants.get(req.token)?.subject !== subject)
        return missing('Session', req.allowMissing)
      return grants.delete(req.token) ? { outcome: Outcome.COMPLETED } : missing('Session', req.allowMissing)
    },
    async *forwardTcp(input, ctx) {
      const iterator = input[Symbol.asyncIterator]()
      const first = await iterator.next()
      if (first.done || first.value.payload.case !== 'init') fail('Send the init frame first')
      const init = first.value.payload.value
      const signal = access.stream(ctx, init.workspace)
      const item = boxes.get(nameOf(init.workspace) + '/' + nameOf(init.sandbox))
      const grant = grants.get(init.authorizationToken)
      if (
        !item ||
        !grant ||
        grant.subject !== subjectOf(ctx) ||
        grant.id !== item.id ||
        grant.expires <= Date.now()
      )
        fail('Invalid forwarding grant', Code.PermissionDenied)
      if (init.target.case !== 'tcp') unsupported('SSH transport')
      grants.delete(init.authorizationToken)
      async function* data() {
        while (true) {
          const next = await iterator.next()
          if (next.done) return
          if (next.value.payload.case !== 'data') fail('Expected data')
          yield next.value.payload.value
        }
      }
      const { host, port } = init.target.value
      for await (const value of item.running.control.forward(host, port, data(), signal))
        yield { payload: { case: 'data' as const, value } }
    },
    getSandboxLogs(req) {
      const journal = target(req).journal
      const logs = journal.logs(req.sources, req.minLevel, req.sinceTime)
      return { logs: logs.slice(-req.lines), bufferTotal: journal.logs([], '').length }
    },
    watchSandbox(req, ctx) {
      const signal = access.stream(ctx, scope(req.workspaceScope))
      return target(req).journal.watch(req, signal)
    },
    getGatewayConfig: () => globals.gateway(),
    getSandboxConfig(req) {
      return effectiveConfig(box(req))
    },
    updateConfig: (req) => globals.update(req, req.global ? undefined : target(req)),
    getSandboxPolicyStatus(req) {
      if (req.global) {
        if (req.workspaceScope || req.sandbox) fail('Omit sandbox and workspace for global queries')
        return globals.status(req.version)
      }
      return target(req).policyStatus(req.version)
    },
    listSandboxPolicies(req) {
      if (req.global) {
        if (req.workspaceScope || req.sandbox) fail('Omit sandbox and workspace for global queries')
        return globals.list(req)
      }
      return target(req).policyList(req.pageSize, req.pageToken)
    },
  }
  return {
    handlers,
    peers,
    refresh,
    access,
    updates,
    admission,
    endpoints,
    async close() {
      closing = true
      await refresh.stop()
      await admission.drain()
      await staging.close()
      const results = await Promise.allSettled(Array.from(boxes.values(), (item) => item.shutdown()))
      for (const result of results) if (result.status === 'rejected') throw result.reason
    },
  }
}
