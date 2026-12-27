import type { GrantHandler } from './grants.js'
import type { SandboxSession } from './sessions.js'
import { EndpointLedger } from './observations.js'
import { create, toBinary, type MessageInitShape } from '@bufbuild/protobuf'
import { timestampNow } from '@bufbuild/protobuf/wkt'
import {
  Code,
  ConnectError,
  createContextKey,
  createContextValues,
  type HandlerContext,
  type ServiceImpl,
} from '@connectrpc/connect'
import { connectNodeAdapter } from '@connectrpc/connect-node'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http2'
import type { Socket } from 'node:net'
import { PassThrough } from 'node:stream'
import { once } from 'node:events'
import { fail } from './resources.js'
import {
  OpenShell,
  ConfigApplyOutcome,
  ConfigurationAdmissionState,
  PolicyStatus,
  ProviderEnvironmentValueClassification as Classification,
  GetSandboxProviderEnvironmentResponseSchema,
  ProviderEnvironmentSnapshotSchema,
  ProviderReadinessReason as Reason,
  type ProviderEnvironmentSnapshot,
  ConfigUpdateSchema,
  type GetSandboxConfigResponse,
  type GatewayMessageSchema,
  type SupervisorMessage,
  type SandboxConfigurationAdmission,
  type ProviderReadinessObservation,
  type ConfigUpdate,
  type SandboxLogLine,
  type EndpointStatus,
  type RelayFrame,
  type ReportEndpointStatusRequest,
} from './raw.js'

type Message = MessageInitShape<typeof GatewayMessageSchema>
export interface ControlHooks {
  grant: GrantHandler
  snapshot(): { config: GetSandboxConfigResponse; providers: ProviderEnvironmentSnapshot }
  admit(admission: SandboxConfigurationAdmission): void
  log(line: SandboxLogLine): void
  exit(code: number): void
  endpoints(status: EndpointStatus[]): void
  running(): boolean
}
function snapshot(hooks: ControlHooks) {
  const { config, providers } = hooks.snapshot()
  const signature = [
    config.configRevision,
    config.settingsRevision,
    config.version,
    config.globalPolicyVersion,
    Buffer.from(toBinary(ProviderEnvironmentSnapshotSchema, providers)).toString('base64'),
  ].join('/')
  return { signature, config, providers }
}
function update({ config, providers }: ReturnType<typeof snapshot>) {
  const { $typeName, ...sandboxConfig } = config
  return create(ConfigUpdateSchema, { updateId: randomUUID(), sandboxConfig, providerEnvironment: providers })
}
function mismatch(): never {
  fail('Supervisor generation or revision mismatch', Code.FailedPrecondition)
}
const key = createContextKey<Control | undefined>(undefined)
function authorized(ctx: HandlerContext, sandboxId?: string) {
  const link = ctx.values.get(key)
  if (!link || (sandboxId !== undefined && link.id !== sandboxId))
    fail('Private supervisor connection required', Code.PermissionDenied)
  return link
}
type Ack = { id: string; time: ReturnType<typeof timestampNow>; value: ProviderReadinessObservation }
function pending(change: ConfigUpdate, signature: string) {
  return { change, signature, ...Promise.withResolvers<Ack>() }
}
function channel() {
  const data = new PassThrough()
  data.on('error', () => {})
  return data
}
class Relay {
  readonly uplink = channel()
  readonly downlink = channel()
  claimed = false
  opened = false
  private readonly timer = setTimeout(
    () => this.close(new ConnectError('Relay open timed out', Code.DeadlineExceeded)),
    5000,
  )
  ready() {
    if (this.claimed && this.opened) clearTimeout(this.timer)
  }
  close(error?: Error) {
    clearTimeout(this.timer)
    this.uplink.destroy(error)
    this.downlink.destroy(error)
  }
}

// A runtime owns exactly one connection. No user-supplied identifier selects
// another sandbox, even when the public caller has operator privileges.
export class Control {
  private readonly messages = new PassThrough({ objectMode: true, highWaterMark: 128 })
  private readonly relays = new Map<string, Relay>()
  private connected = false
  private closed = false
  private timer?: NodeJS.Timeout
  private waiting?: ReturnType<typeof pending>
  private applied?: { signature: string; ack: Ack }
  private observation?: Ack
  readonly ledger = new EndpointLedger()
  private loaded?: number
  private reported?: number
  finalized?: number
  constructor(
    readonly credentials: SandboxSession,
    readonly instanceId: string,
    readonly hooks: ControlHooks,
  ) {}
  get id() {
    return this.credentials.id
  }
  get sessionId() {
    return this.credentials.sessionId
  }
  resume() {
    if (this.credentials.expired) {
      this.credentials.resume()
      // Require a new authenticated readiness observation before READY.
      this.applied = undefined
    }
  }
  attach(socket: Socket) {
    const server = createServer(
      { settings: { maxConcurrentStreams: 48 } },
      connectNodeAdapter({
        routes: (router) => router.service(OpenShell, supervisorHandlers),
        contextValues: () => createContextValues().set(key, this),
        interceptors: [
          (next) => async (request) => {
            if (request.method.name !== 'IssueSandboxToken' && request.method.name !== 'RefreshSandboxToken')
              await this.credentials.authorize(request.header.get('authorization'))
            return next(request)
          },
        ],
        grpcWeb: false,
        connect: false,
        acceptCompression: [],
        readMaxBytes: 8388608,
        writeMaxBytes: 8388608,
      }),
    )
    server.on('sessionError', () => this.close())
    socket.once('close', () => this.close())
    server.emit('connection', socket)
    this.timer = setInterval(() => {
      if (this.connected && this.hooks.running()) {
        if (this.credentials.expired) this.close()
        else if (!this.waiting) void this.sync().catch(() => this.close())
      }
    }, 1000).unref()
  }
  close() {
    if (this.closed) return
    this.closed = true
    this.credentials.close()
    clearInterval(this.timer)
    const error = new ConnectError('Supervisor disconnected', Code.Unavailable)
    this.waiting?.reject(error)
    this.messages.end()
    for (const relay of this.relays.values()) relay.close(error)
    this.relays.clear()
  }
  active() {
    if (this.closed || !this.connected) fail('Supervisor disconnected', Code.Unavailable)
    return this
  }
  private send(payload: Message['payload']) {
    if (this.closed) return
    if (!this.messages.write({ payload })) this.close()
  }
  async sync(): Promise<Ack> {
    while (!this.closed) {
      const state = snapshot(this.hooks)
      if (!this.waiting && this.applied?.signature === state.signature) return this.applied.ack
      if (!this.waiting) {
        const change = update(state)
        const work = (this.waiting = pending(change, state.signature))
        const timer = setTimeout(() => {
          if (this.waiting === work) this.close()
        }, 5000)
        void work.promise.then(
          () => clearTimeout(timer),
          () => clearTimeout(timer),
        )
        if (this.connected) this.send({ case: 'configUpdate', value: change })
      }
      await this.waiting.promise
    }
    fail('Supervisor disconnected', Code.Unavailable)
  }
  private current() {
    this.active()
    return this.waiting?.change.sandboxConfig ?? this.hooks.snapshot().config
  }
  reportEndpoints(req: ReportEndpointStatusRequest) {
    this.active()
    if (req.supervisorSessionId !== this.sessionId) mismatch()
    const status = this.ledger.report(req, this.hooks.snapshot().config)
    if (status) this.hooks.endpoints(status)
    return {}
  }
  observe(value?: ProviderReadinessObservation) {
    const config = this.current()
    const reason = (this.waiting?.change.providerEnvironment ?? this.hooks.snapshot().providers)
      .readinessReason
    if (
      !value ||
      value.sessionId !== this.sessionId ||
      value.processInstanceId !== this.instanceId ||
      value.sequence <= (this.observation?.value.sequence ?? 0n) ||
      value.attachmentEpoch !== config.providerAttachmentEpoch ||
      value.configRevision !== config.configRevision ||
      value.providerEnvRevision !== config.providerEnvRevision ||
      value.policyHash !== config.policyHash ||
      value.credentialsInstalled !== !reason ||
      !value.policyActive ||
      !value.launchEnvironmentInstalled ||
      value.reason !== reason
    )
      mismatch()
    const id = this.waiting?.change.updateId ?? this.applied?.ack.id ?? mismatch()
    this.observation = { id, value, time: timestampNow() }
    if (this.applied?.ack.id === id) this.applied.ack = this.observation
    return { acceptedSequence: value.sequence }
  }
  policy(version: number, status: PolicyStatus) {
    if (version !== this.current().version || status !== PolicyStatus.LOADED) mismatch()
    this.loaded = version
  }
  admit(value?: SandboxConfigurationAdmission) {
    const c = this.current()
    if (
      !value ||
      value.instanceId !== this.instanceId ||
      value.state !== ConfigurationAdmissionState.ACCEPTED ||
      value.policyVersion !== c.version ||
      value.policyHash !== c.policyHash ||
      value.configRevision !== c.configRevision ||
      value.providerEnvRevision !== c.providerEnvRevision ||
      value.error ||
      this.loaded !== c.version
    )
      mismatch()
    this.hooks.admit(value)
    this.hooks.endpoints(this.ledger.install(c))
  }
  report(instance: string, code: number) {
    this.active()
    if (
      instance !== this.instanceId ||
      code < 0 ||
      code > 255 ||
      (this.reported !== undefined && this.reported !== code)
    )
      mismatch()
    if (this.reported === undefined) this.hooks.exit(code)
    this.reported = code
  }
  finalize(instance: string) {
    this.active()
    if (instance !== this.instanceId || this.reported === undefined) mismatch()
    this.finalized = this.reported
  }
  private receive({ payload }: SupervisorMessage) {
    switch (payload.case) {
      case 'heartbeat':
        this.send({ case: 'heartbeat', value: {} })
        return
      case 'configUpdateResult': {
        const result = payload.value,
          work = this.waiting,
          ack = this.observation
        if (
          !work ||
          work.change.updateId !== result.updateId ||
          ack?.id !== result.updateId ||
          result.outcome !== ConfigApplyOutcome.APPLIED ||
          result.failure
        )
          mismatch()
        if (result.policyLoad)
          this.policy(
            result.policyLoad.version,
            result.policyLoad.loaded ? PolicyStatus.LOADED : PolicyStatus.FAILED,
          )
        this.admit(result.admission)
        this.applied = { signature: work.signature, ack }
        this.waiting = undefined
        work.resolve(ack)
        return
      }
      case 'relayOpenResult': {
        const relay = this.relays.get(payload.value.channelId)
        if (!relay) return
        if (!payload.value.success)
          return relay.close(new ConnectError('Sandbox target unavailable', Code.Unavailable))
        relay.opened = true
        relay.ready()
        return
      }
      case 'relayClose':
        this.relays.get(payload.value.channelId)?.close()
        return
      default:
        fail('Unexpected supervisor message')
    }
  }
  async *connect(input: AsyncIterable<SupervisorMessage>, signal: AbortSignal): AsyncGenerator<Message> {
    const source = input[Symbol.asyncIterator]()
    const first = await source.next()
    if (first.done || first.value.payload.case !== 'hello') fail('Expected supervisor hello')
    const hello = first.value.payload.value
    if (
      this.closed ||
      this.connected ||
      hello.sandboxId !== this.id ||
      hello.instanceId !== this.instanceId ||
      hello.connectionEpoch !== 1n ||
      !hello.supportsConfigPush ||
      !hello.supportsProviderReadiness ||
      !this.waiting
    )
      mismatch()
    this.connected = true
    const close = () => this.close()
    signal.addEventListener('abort', close, { once: true })
    try {
      yield {
        payload: {
          case: 'sessionAccepted',
          value: {
            sessionId: this.sessionId,
            configPushEnabled: true,
            bootstrap: this.waiting.change,
            heartbeatInterval: { seconds: 15n },
          },
        },
      }
      void (async () => {
        while (!this.closed) {
          const next = await source.next()
          if (next.done) break
          this.receive(next.value)
        }
      })().then(close, close)
      yield* this.messages
    } finally {
      signal.removeEventListener('abort', close)
      this.close()
    }
  }
  async *forward(
    host: string,
    port: number,
    input: AsyncIterable<Uint8Array>,
    signal: AbortSignal,
    channelId: string = randomUUID(),
    serviceId = '',
  ) {
    this.active()
    if (!['localhost', '127.0.0.1', '::1'].includes(host) || port < 1 || port > 65535)
      fail('Choose a loopback target and valid port')
    if (this.relays.size >= 32) fail('Concurrent relay limit reached', Code.ResourceExhausted)
    signal.throwIfAborted()
    if (this.relays.has(channelId)) fail('Relay channel in use', Code.AlreadyExists)
    const relay = new Relay()
    this.relays.set(channelId, relay)
    const cancel = () => relay.close(new ConnectError('Relay cancelled', Code.Canceled))
    signal.addEventListener('abort', cancel, { once: true })
    this.send({
      case: 'relayOpen',
      value: { channelId, serviceId, target: { case: 'tcp', value: { host, port } } },
    })
    void pump(input, relay.uplink).catch((e) => relay.close(e))
    try {
      for await (const part of relay.downlink) yield part as Buffer
    } finally {
      signal.removeEventListener('abort', cancel)
      this.relays.delete(channelId)
      relay.close()
      this.send({ case: 'relayClose', value: { channelId } })
    }
  }
  async *relay(input: AsyncIterable<RelayFrame>) {
    this.active()
    const source = input[Symbol.asyncIterator]()
    const first = await source.next()
    if (first.done || first.value.payload.case !== 'init') fail('Expected relay init')
    const relay = this.relays.get(first.value.payload.value.channelId)
    if (!relay || relay.claimed) fail('Unknown relay', Code.PermissionDenied)
    relay.claimed = true
    relay.ready()
    async function* bytes() {
      while (true) {
        const next = await source.next()
        if (next.done) return
        if (next.value.payload.case !== 'data') fail('Expected relay data')
        yield next.value.payload.value
      }
    }
    const received = pump(bytes(), relay.downlink).catch((e) => relay.close(e))
    for await (const value of relay.uplink) yield { payload: { case: 'data' as const, value } }
    // Ending the gRPC response also closes its request. Both local peers
    // reserve an empty data frame for TCP FIN so replies can still drain.
    if (!relay.downlink.destroyed) {
      yield { payload: { case: 'data' as const, value: new Uint8Array() } }
      await received
    }
  }
}
async function pump(input: AsyncIterable<Uint8Array>, output: PassThrough) {
  for await (const part of input) {
    if (output.destroyed) return
    if (!output.write(part)) await once(output, 'drain')
  }
  output.end()
}

function requestGrant(ctx: HandlerContext, sandboxId?: string) {
  const link = authorized(ctx, sandboxId).active()
  return (selection: Parameters<GrantHandler>[0]) =>
    link.hooks.grant(selection, async () => {
      await link.credentials.authorize(ctx.requestHeader.get('authorization'))
      ctx.signal.throwIfAborted()
      if (!link.active().hooks.running()) mismatch()
    })
}

export const supervisorHandlers = {
  getSandboxProviderAccessToken(req, ctx) {
    return requestGrant(ctx)({ key: req.credentialKey })
  },
  exchangeProviderSubjectToken(req, ctx) {
    const grant = requestGrant(ctx, req.sandboxId)
    if (!req.provider || !req.credentialKey || !req.supervisorJwtSvid)
      fail('Choose a configured grant and workload identity')
    return grant({ provider: req.provider, key: req.credentialKey, svid: req.supervisorJwtSvid })
  },
  issueSandboxToken(_, ctx) {
    return authorized(ctx).credentials.issue(ctx.requestHeader.get('authorization'))
  },
  refreshSandboxToken(req, ctx) {
    return authorized(ctx).credentials.refresh(
      ctx.requestHeader.get('authorization'),
      req.extensionServiceNames,
    )
  },
  connectSupervisor(input, ctx) {
    return authorized(ctx).connect(input, ctx.signal)
  },
  relayStream(input, ctx) {
    return authorized(ctx).relay(input)
  },
  reportEndpointStatus(req, ctx) {
    return authorized(ctx, req.sandboxId).reportEndpoints(req)
  },
  reportProviderReadiness(req, ctx) {
    return authorized(ctx, req.sandboxId).observe(req.observation)
  },
  reportPolicyStatus(req, ctx) {
    authorized(ctx, req.sandboxId).policy(req.version, req.status)
    return {}
  },
  reportSandboxConfiguration(req, ctx) {
    const link = authorized(ctx, req.sandboxId)
    if (req.expectedInstanceId && req.expectedInstanceId !== link.instanceId) mismatch()
    link.admit(req.admission)
    return {}
  },
  getSandboxProviderEnvironment(req, ctx) {
    const { providers } = authorized(ctx, req.sandboxId).active().hooks.snapshot()
    const { providerAttachmentEpoch, providerEnvRevision, policyHash, readinessReason } = providers
    const result = create(GetSandboxProviderEnvironmentResponseSchema, {
      providerAttachmentEpoch,
      providerEnvRevision,
      policyHash,
      readinessReason,
      dynamicCredentials: providers.dynamicCredentials,
      supportsStablePlaceholderEnvironmentKeys: true,
    })
    for (const item of providers.values) {
      if (item.classification === Classification.NON_SECRET) result.nonSecretEnvironmentKeys.push(item.name)
      else {
        if (
          !req.supportsStaticCredentialBindings ||
          !item.staticCredentialBinding ||
          (item.stablePlaceholder && !req.supportsStablePlaceholderEnvironmentKeys)
        ) {
          result.readinessReason ||= Reason.UNSUPPORTED_SUPERVISOR
          continue
        }
        result.staticCredentialBindings[item.name] = item.staticCredentialBinding
        if (item.stablePlaceholder) result.stablePlaceholderEnvironmentKeys.push(item.name)
        if (item.expirationTime) result.credentialExpirationTimes[item.name] = item.expirationTime
      }
      result.environment[item.name] = item.value
    }
    return result
  },
  async pushSandboxLogs(input, ctx) {
    const link = authorized(ctx).active()
    for await (const { sandboxId, logs } of input) {
      if (sandboxId !== link.id || logs.length > 128) fail('Invalid sandbox log batch')
      for (const line of logs) {
        if (
          line.sandboxId !== link.id ||
          line.source !== 'sandbox' ||
          !['TRACE', 'DEBUG', 'INFO', 'WARN', 'ERROR'].includes(line.level)
        )
          fail('Invalid sandbox log attribution')
        link.active().hooks.log(line)
      }
    }
    return {}
  },
  reportMainProcessExit(req, ctx) {
    authorized(ctx, req.sandboxId).report(req.instanceId, req.exitCode)
    return {}
  },
  finalizeMainProcessExit(req, ctx) {
    authorized(ctx, req.sandboxId).finalize(req.instanceId)
    return {}
  },
} satisfies Partial<ServiceImpl<typeof OpenShell>>
