import { GrantPool, type GrantHandler } from './grants.js'
import { create, equals } from '@bufbuild/protobuf'
import { timestampNow } from '@bufbuild/protobuf/wkt'
import { Code, type ServiceImpl } from '@connectrpc/connect'
import { createHash, randomUUID } from 'node:crypto'
import { subjectOf } from './access.js'
import type { drafts } from './drafts.js'
import { allows } from './network.js'
import { deny, type Destination, Egress, urlKey, type ProviderRoute, routes } from './egress.js'
import { fail, nameOf, Pagination } from './resources.js'
import { type providers } from './providers.js'
import type { Box } from './sandbox.js'
import type { Storage } from './storage.js'
import {
  ProviderEnvironmentSnapshotSchema,
  ProviderEnvironmentValueSchema,
  ProviderEnvironmentValueClassification as Classification,
  ConfigUpdateOperationSchema,
  ConfigComponent,
  ConfigApplyOutcome as Outcome,
  ConfigUpdateOperationState as Operation,
  ProviderDesiredIdentitySchema,
  ProviderMutationReceiptSchema,
  ProviderMutationKind as Kind,
  ProviderReadinessState as State,
  ProviderReadinessReason as Reason,
  SandboxPhase as Phase,
  type OpenShell,
  type Provider,
  type WorkspaceSelector,
  type GetSandboxConfigResponse,
  type ProviderMutationReceipt,
  type AttachSandboxProviderRequest,
  type DetachSandboxProviderRequest,
} from './raw.js'

type ScopedSandbox = { workspaceScope?: WorkspaceSelector; sandbox: string }
type Store = ReturnType<typeof providers>
const names = (box: Box) => box.sandbox.spec!.providers
const workspace = (box: Box) => box.sandbox.metadata!.workspace
export function attachments(
  storage: Storage,
  boxes: Map<string, Box>,
  store: Store,
  target: (req: ScopedSandbox) => Box,
  config: (box: Box) => GetSandboxConfigResponse,
  approved: ProviderRoute[],
  destinations: Map<string, Destination>,
  proposals: ReturnType<typeof drafts>,
) {
  const receipts = storage.collection('providerReceipt', ProviderMutationReceiptSchema)
  const operations = storage.collection('providerOperation', ConfigUpdateOperationSchema)
  const pages = new Pagination()
  const broker = new Egress(routes(approved), store.read, (p, key) => store.hooks.epoch(p, key))
  const attached = (p: Provider) =>
    [...boxes.values()].filter(
      (box) => workspace(box) === p.metadata!.workspace && names(box).includes(p.metadata!.name),
    )
  function get(box: Box, name: string) {
    return (
      store.records.get(workspace(box) + '/' + nameOf(name)) ??
      fail('Provider not found in this workspace', Code.FailedPrecondition)
    )
  }
  function validate(box: Box, selected: string[], candidate?: Provider) {
    if (selected.length > 32) fail('Choose up to 32 providers')
    const keys = new Set<string>()
    for (const name of selected) {
      const p = candidate?.metadata?.name === name ? candidate : get(box, name)
      const declarations = store.findProfile(p.profileWorkspace, p.type)?.credentials ?? []
      const subjects = new Set(declarations.flatMap((c) => c.tokenGrant?.subjectToken?.credential ?? []))
      const renewable = declarations.flatMap((c) => (c.refresh ? c.envVars : []))
      const keysForProvider = [
        ...new Set([...Object.keys(p.credentials).filter((key) => !subjects.has(key)), ...renewable]),
        ...broker.dynamicKey(p),
        ...Object.keys(p.config),
        urlKey(name),
      ]
      for (const key of keysForProvider) {
        if (keys.has(key)) fail('Provider environment keys must be unique', Code.FailedPrecondition)
        keys.add(key)
      }
    }
  }
  function revision(box: Box) {
    if (!names(box).length) return 0n
    const refs = names(box).map((name) => {
      const p = get(box, name)
      return [
        p.metadata!.id,
        String(p.metadata!.resourceVersion),
        String(store.findProfile(p.profileWorkspace, p.type)?.resourceVersion),
      ]
    })
    return createHash('sha256')
      .update(JSON.stringify([box.id, box.sandbox.spec!.providerAttachmentEpoch, refs]))
      .digest()
      .readBigUInt64LE()
  }
  function desired(box: Box, name: string) {
    const p = names(box).includes(name) ? get(box, name) : undefined
    const c = config(box)
    return create(ProviderDesiredIdentitySchema, {
      sandboxId: box.id,
      sandbox: box.sandbox.metadata!.name,
      attachmentEpoch: box.sandbox.spec!.providerAttachmentEpoch,
      providerId: p?.metadata!.id,
      providerResourceVersion: p?.metadata!.resourceVersion,
      providerEnvRevision: revision(box),
      configRevision: c.configRevision,
      policyHash: c.policyHash,
    })
  }
  function record(box: Box, provider: string, kind: Kind, mutationId = randomUUID()) {
    const intent = desired(box, provider)
    if (kind === Kind.OBSERVE) {
      for (const previous of receipts.values())
        if (
          previous.kind === kind &&
          previous.provider === provider &&
          previous.desired &&
          equals(ProviderDesiredIdentitySchema, previous.desired, intent)
        )
          return previous
    }
    const receipt = create(ProviderMutationReceiptSchema, {
      receiptId: randomUUID(),
      mutationId,
      provider,
      workspace: workspace(box),
      kind,
      desired: intent,
      persistedTime: timestampNow(),
    })
    receipts.set(receipt.receiptId, receipt)
    return receipt
  }
  function delivery(box: Box, name: string, starting?: import('./runtime.js').Runtime) {
    if ((!starting && box.phase !== Phase.READY) || !names(box).includes(name) || box.globalPolicyActive)
      return Reason.LOCAL_POLICY
    const p = get(box, name),
      runtime = starting ?? box.running
    return broker.resolve(
      p,
      store.findProfile(p.profileWorkspace, p.type),
      runtime.sessionId,
      box.sandbox.spec!.providerAttachmentEpoch,
      runtime.binaries,
    )
  }
  function bind(box: Box) {
    validate(box, names(box))
    const network = [...destinations.values()].filter((r) => r.workspace === workspace(box))
    const binaries = [...new Set([...broker.binaries, ...network.map((r) => r.binary)])]
    const pool = new GrantPool()
    const grant: GrantHandler = async (selection, authorize) => {
      const runtime = box.running
      const matches = names(box).flatMap((name) => {
        const binding = delivery(box, name)
        if (typeof binding === 'number' || !binding.dynamic) return []
        if (
          selection.provider === undefined
            ? selection.key !== binding.dynamic.key
            : selection.provider !== name ||
              selection.key !== binding.dynamic.credential.name ||
              !selection.svid
        )
          return []
        return [{ name, binding, dynamic: binding.dynamic }]
      })
      if (matches.length !== 1) fail('Grant unavailable', Code.PermissionDenied)
      const { name, binding, dynamic } = matches[0]!
      const current = async () => {
        await authorize()
        const now = delivery(box, name)
        if (
          typeof now === 'number' ||
          box.running !== runtime ||
          now.placeholder !== binding.placeholder ||
          now.dynamic?.key !== dynamic.key
        )
          fail('Grant changed', Code.PermissionDenied)
      }
      return pool.obtain(
        box.id,
        dynamic,
        binding.placeholder,
        () => store.read(binding.provider)[dynamic.approval.subjectCredential!],
        current,
        selection.svid,
      )
    }
    box.providerBinding = {
      grant,
      revision: () => revision(box),
      revoke: () => {
        pool.revoke()
        broker.revoke(box.id)
      },
      bridge: binaries.length
        ? {
            binaries,
            handle: async (session, stream, headers) => {
              const live = () => box.phase === Phase.READY && box.running.sessionId === session
              const url = String(headers[':path']),
                binary = String(headers['x-openshell-binary'])
              if (!live()) return deny(stream)
              if (network.length && url.startsWith(proposals.prefix))
                return proposals.callback(box, stream, headers, live)
              if (url.startsWith('/_network/')) {
                const match = /^\/_network\/([^/]+)(\/.*)$/.exec(url)
                const path = match?.[2],
                  method = String(headers[':method'])
                const route = destinations.get(workspace(box) + '/' + match?.[1] + binary)
                if (
                  !path ||
                  !route ||
                  !box.running.binaries.includes(binary) ||
                  !route.paths.includes(path) ||
                  !route.methods.some((m) => m === method)
                )
                  return deny(stream)
                const current = () =>
                  live() && allows(config(box).policy!, route.destination, binary, method, path)
                if (!current()) {
                  try {
                    proposals.observe(box, route, method, path)
                  } catch {
                    box.journal.log('Could not record HTTPS proposal', 'gateway', 'WARN')
                  }
                  return deny(stream)
                }
                return broker.proxy(box.id, stream, headers, path, route, current)
              }
              return broker.forward(
                box.id,
                stream,
                headers,
                (name) => {
                  if (!live()) return
                  const result = delivery(box, name)
                  if (typeof result !== 'number') return result
                },
                async (binding) =>
                  (
                    await grant({ key: binding.dynamic!.key }, async () => {
                      if (!live() || box.running.control.active().credentials.expired)
                        fail('Inactive supervisor', Code.PermissionDenied)
                    })
                  ).accessToken,
              )
            },
          }
        : undefined,
      snapshot: (runtime) => {
        const current = config(box)
        const { providerEnvRevision, providerAttachmentEpoch, policyHash } = current
        const providers = create(ProviderEnvironmentSnapshotSchema, {
          providerEnvRevision,
          providerAttachmentEpoch,
          policyHash,
        })
        const base = 'http://127.0.0.1:' + runtime.brokerPort
        const url = (name: string, path: string) =>
          providers.values.push(
            create(ProviderEnvironmentValueSchema, {
              name,
              value: base + path,
              classification: Classification.NON_SECRET,
            }),
          )
        if (network.length) {
          url('OPENSHELL_NETWORK_URL', '/_network')
          url('OPENSHELL_POLICY_URL', proposals.prefix.slice(0, -1))
        }
        for (const name of names(box)) {
          const binding = delivery(box, name, runtime)
          if (typeof binding === 'number') {
            providers.readinessReason ||= binding
            continue
          }
          if (binding.dynamic) providers.dynamicCredentials[binding.dynamic.key] = binding.dynamic.credential
          const {
            route: { credential, destination, paths },
            placeholder,
            provider,
            stable,
          } = binding
          providers.values.push(
            create(ProviderEnvironmentValueSchema, {
              name: credential,
              value: placeholder,
              classification: Classification.STATIC_CREDENTIAL,
              expirationTime: provider.credentialExpirationTimes[credential],
              stablePlaceholder: stable,
              staticCredentialBinding: {
                credentialIdentity: provider.metadata!.id + '/' + credential,
                workloadCredentialHandle: stable ? placeholder : '',
                endpoints: paths.map((path) => ({
                  path,
                  host: destination.hostname,
                  port: Number(destination.port || 443),
                })),
              },
            }),
          )
          url(urlKey(name), '/' + name)
        }
        return { providers, config: current }
      },
    }
  }
  for (const box of boxes.values()) bind(box)
  store.hooks.validate = (p) => {
    for (const box of attached(p)) validate(box, names(box), p)
  }
  store.hooks.refreshed = (p) => {
    for (const box of attached(p)) box.providerBinding?.revoke()
  }
  store.hooks.inUse = (p) => attached(p).length > 0
  store.hooks.updated = (p, id) =>
    attached(p).map((box) => {
      box.providerBinding?.revoke()
      box.sandbox.status!.endpointStatuses = []
      return record(box, p.metadata!.name, Kind.UPDATE, id)
    })
  async function change(req: AttachSandboxProviderRequest | DetachSandboxProviderRequest, kind: Kind) {
    const box = target(req),
      provider = nameOf(req.provider),
      spec = box.sandbox.spec!
    if (![Phase.READY, Phase.STOPPED, Phase.SUSPENDED, Phase.COMPLETED, Phase.ERROR].includes(box.phase))
      fail('Lifecycle operation in progress', Code.Aborted)
    if (req.expectedResourceVersion && req.expectedResourceVersion !== box.sandbox.metadata!.resourceVersion)
      fail('Sandbox resource version changed', Code.Aborted)
    const adding = kind === Kind.ATTACH
    const changed = spec.providers.includes(provider) !== adding
    const mutationId = randomUUID()
    if (changed) {
      const items = adding ? [...spec.providers, provider] : spec.providers.filter((x) => x !== provider)
      validate(box, items)
      box.replaceProviders(items, mutationId)
      box.providerBinding?.revoke()
    }
    const receipt = record(box, provider, kind, mutationId)
    // The mutation is already durable. A disconnect leaves a pending receipt.
    if (box.phase === Phase.READY) await box.running.control.sync().catch(() => {})
    return { sandbox: box.sandbox, changed, receipt }
  }
  async function status(box: Box, receipt: ProviderMutationReceipt) {
    const current = desired(box, receipt.provider)
    const result = (state: State, reason = Reason.UNSPECIFIED) => ({
      receipt,
      state,
      reason,
      evaluatedTime: timestampNow(),
    })
    if (!receipt.desired || !equals(ProviderDesiredIdentitySchema, receipt.desired, current))
      return result(State.SUPERSEDED, Reason.DESIRED_STATE_CHANGED)
    if (box.phase !== Phase.READY) return result(State.PENDING, Reason.SUPERVISOR_DISCONNECTED)
    const rt = box.running
    const observation = await rt.control.sync().catch(() => undefined)
    if (!equals(ProviderDesiredIdentitySchema, current, desired(box, receipt.provider)))
      return result(State.SUPERSEDED, Reason.DESIRED_STATE_CHANGED)
    if (!observation || box.phase !== Phase.READY || box.running !== rt)
      return result(State.PENDING, Reason.WAITING_FOR_SUPERVISOR)
    if (current.providerId) {
      const binding = delivery(box, receipt.provider)
      if (typeof binding === 'number') return result(State.WITHHELD, binding)
    }
    return {
      ...result(current.providerId ? State.READY : State.REVOKED),
      observed: observation.value,
      observedTime: observation.time,
      networkInstanceId: rt.sessionId,
    }
  }
  // The first terminal observation is history. Live readiness is always
  // recomputed, including after the supervisor disconnects or restarts.
  function operation(receipt: ProviderMutationReceipt, state: State) {
    const id = receipt.receiptId
    if (receipts.get(id) !== receipt) fail('Provider receipt not found', Code.NotFound)
    const previous = operations.get(id)
    if (previous) return previous
    const applied = state === State.READY || state === State.REVOKED
    const stale = state === State.SUPERSEDED
    const end = applied || stale ? timestampNow() : undefined
    const value = create(ConfigUpdateOperationSchema, {
      operationId: id,
      sandboxId: receipt.desired!.sandboxId,
      component: ConfigComponent.PROVIDER_ENVIRONMENT,
      targetRevision: { component: { case: 'providerTarget', value: receipt.desired! } },
      state: applied ? Operation.APPLIED : stale ? Operation.SUPERSEDED : Operation.PENDING,
      outcome: applied ? Outcome.APPLIED : stale ? Outcome.IGNORED_STALE : Outcome.UNSPECIFIED,
      sanitizedError: stale ? 'PROVIDER_READINESS_REASON_DESIRED_STATE_CHANGED' : '',
      createdTime: receipt.persistedTime,
      updatedTime: end ?? receipt.persistedTime,
      completedTime: end,
    })
    if (end) operations.set(id, value)
    return value
  }
  const handlers = {
    listSandboxProviders(req, ctx) {
      const box = target(req)
      const { page, nextPageToken } = pages.ordered(
        ['sandbox-providers', workspace(box), box.id, subjectOf(ctx)],
        names(box).map((name) => get(box, name)),
        (p) => p.metadata!.name,
        req,
      )
      return { providers: page, nextPageToken }
    },
    async attachSandboxProvider(req) {
      const { sandbox, changed, receipt } = await change(req, Kind.ATTACH)
      return { sandbox, attached: changed, receipt }
    },
    async detachSandboxProvider(req) {
      const { sandbox, changed, receipt } = await change(req, Kind.DETACH)
      return { sandbox, detached: changed, receipt }
    },
    async getSandboxProviderStatus(req) {
      const box = target(req)
      if (!req.receiptId && !req.provider) fail('Choose a provider or receipt ID')
      if (req.receiptId && !/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(req.receiptId))
        fail('Invalid receipt ID')
      if (!req.receiptId && !store.records.has(workspace(box) + '/' + nameOf(req.provider)))
        fail('Provider not found', Code.NotFound)
      const receipt = req.receiptId ? receipts.get(req.receiptId) : record(box, req.provider, Kind.OBSERVE)
      if (
        !receipt ||
        receipt.workspace !== workspace(box) ||
        receipt.desired?.sandboxId !== box.id ||
        (req.provider && req.provider !== receipt.provider)
      )
        fail('Provider receipt not found', Code.NotFound)
      const view = await status(box, receipt)
      return { status: { ...view, operation: operation(receipt, view.state) } }
    },
  } satisfies Partial<ServiceImpl<typeof OpenShell>>
  function drop(box: Box) {
    box.providerBinding?.revoke()
    for (const [id, r] of receipts)
      if (r.desired?.sandboxId === box.id) {
        operations.delete(id)
        receipts.delete(id)
      }
  }
  return { bind, handlers, drop, receipts }
}
