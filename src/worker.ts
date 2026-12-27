import { Renewal } from './renewal.js'
import { EndpointReporter } from './observations.js'
import { createClient } from '@connectrpc/connect'
import { createGrpcTransport } from '@connectrpc/connect-node'
import { toBinary, type MessageInitShape } from '@bufbuild/protobuf'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { connect, Socket } from 'node:net'
import { PassThrough } from 'node:stream'
import {
  OpenShell,
  ConfigApplyOutcome,
  ConfigurationAdmissionState,
  SandboxPolicySchema,
  ProviderEnvironmentValueClassification as Classification,
  type ConfigUpdate,
  type RelayOpen,
  type SupervisorMessageSchema,
  type PushSandboxLogsRequestSchema,
} from './raw.js'

export class Worker {
  private readonly socket = new Socket({ fd: 5, readable: true, writable: true })
  private readonly api = createClient(
    OpenShell,
    createGrpcTransport({
      baseUrl: 'http://gateway',
      nodeOptions: { createConnection: () => this.socket },
      interceptors: [
        (next) => async (request) => {
          if (request.method.name !== 'IssueSandboxToken' && request.method.name !== 'RefreshSandboxToken') {
            const pair = await this.renewal.current()
            request.header.set('authorization', 'Bearer ' + pair.token)
          }
          return next(request)
        },
      ],
      acceptCompression: [],
      readMaxBytes: 8388608,
      writeMaxBytes: 8388608,
    }),
  )
  private readonly renewal: Renewal = new Renewal(this.api, () => this.socket.destroy())
  private readonly messages = new PassThrough({ objectMode: true, highWaterMark: 128 })
  private readonly relays = new Map<string, Socket>()
  readonly endpoints = new EndpointReporter((req) => {
    req.sandboxId = this.sandboxId
    req.supervisorSessionId = this.sessionId
    return this.api.reportEndpointStatus(req, { timeoutMs: 3000 })
  })
  private sessionId = ''
  private sequence = 0n
  private installed = { id: '', environment: {} as Record<string, string> }
  constructor(
    private sandboxId: string,
    private instanceId: string,
  ) {}
  environment(id?: string) {
    if (!id || id !== this.installed.id) throw new Error('Stale provider environment')
    return this.installed.environment
  }
  private send(payload: MessageInitShape<typeof SupervisorMessageSchema>['payload']) {
    if (!this.messages.write({ payload })) throw new Error('Control queue full')
  }
  private async apply(change: ConfigUpdate) {
    const config = change.sandboxConfig,
      providers = change.providerEnvironment
    if (
      !change.updateId ||
      !config?.policy ||
      !providers ||
      config.providerAttachmentEpoch !== providers.providerAttachmentEpoch ||
      config.providerEnvRevision !== providers.providerEnvRevision ||
      config.policyHash !== providers.policyHash ||
      createHash('sha256').update(toBinary(SandboxPolicySchema, config.policy)).digest('hex') !==
        config.policyHash
    )
      throw new Error('Inconsistent configuration')
    const environment: Record<string, string> = Object.create(null)
    for (const item of providers.values) {
      if (
        (item.classification === Classification.STATIC_CREDENTIAL
          ? !item.staticCredentialBinding?.endpoints.length ||
            !item.staticCredentialBinding.credentialIdentity ||
            !/^openshell-[a-zA-Z0-9_-]{43}$/.test(item.value) ||
            (item.stablePlaceholder && item.staticCredentialBinding.workloadCredentialHandle !== item.value)
          : item.classification !== Classification.NON_SECRET ||
            item.staticCredentialBinding ||
            item.stablePlaceholder) ||
        !/^[A-Za-z_][A-Za-z0-9_]*$/.test(item.name) ||
        Object.hasOwn(environment, item.name) ||
        item.value.includes('\0')
      )
        throw new Error('Invalid provider binding')
      environment[item.name] = item.value
    }
    this.installed = { id: change.updateId, environment }
    this.endpoints.install(config)
    const { version, configRevision, policyHash, providerEnvRevision, providerAttachmentEpoch } = config
    const sequence = ++this.sequence
    const response = await this.api.reportProviderReadiness(
      {
        sandboxId: this.sandboxId,
        observation: {
          sessionId: this.sessionId,
          sequence,
          attachmentEpoch: providerAttachmentEpoch,
          configRevision,
          providerEnvRevision,
          policyHash,
          credentialsInstalled: !providers.readinessReason,
          reason: providers.readinessReason,
          policyActive: true,
          launchEnvironmentInstalled: true,
          processInstanceId: this.instanceId,
        },
      },
      { timeoutMs: 5000 },
    )
    if (response.acceptedSequence !== sequence) throw new Error('Readiness rejected')
    this.send({
      case: 'configUpdateResult',
      value: {
        updateId: change.updateId,
        outcome: ConfigApplyOutcome.APPLIED,
        admission: {
          instanceId: this.instanceId,
          state: ConfigurationAdmissionState.ACCEPTED,
          policyVersion: version,
          configRevision,
          policyHash,
          providerEnvRevision,
        },
        policyLoad: { version, loaded: true },
      },
    })
  }
  async run() {
    try {
      await this.connect()
    } finally {
      this.renewal.close()
    }
  }
  private async connect() {
    const pair = await this.renewal.current()
    this.send({
      case: 'hello',
      value: {
        sandboxId: this.sandboxId,
        instanceId: this.instanceId,
        connectionEpoch: 1n,
        supportsProviderReadiness: true,
        supportsConfigPush: true,
      },
    })
    for await (const { payload } of this.api.connectSupervisor(this.messages)) {
      switch (payload.case) {
        case 'sessionAccepted': {
          const { sessionId, bootstrap, configPushEnabled, heartbeatInterval } = payload.value
          if (sessionId !== pair.sessionId || !bootstrap || !configPushEnabled || this.sessionId)
            throw new Error('Missing bootstrap')
          this.sessionId = sessionId
          setInterval(
            () => this.send({ case: 'heartbeat', value: {} }),
            Number(heartbeatInterval?.seconds ?? 15n) * 1000,
          ).unref()
          await this.apply(bootstrap)
          break
        }
        case 'configUpdate':
          await this.apply(payload.value)
          break
        case 'relayOpen':
          void this.relay(payload.value)
          break
        case 'relayClose':
          this.relays.get(payload.value.channelId)?.destroy()
          break
        case 'heartbeat':
          break
        default:
          throw new Error('Unexpected gateway message')
      }
    }
  }
  private async relay({ channelId, target }: RelayOpen) {
    let opened = false
    try {
      if (
        target.case !== 'tcp' ||
        !['::1', 'localhost', '127.0.0.1'].includes(target.value.host) ||
        !target.value.port ||
        target.value.port > 65535 ||
        this.relays.has(channelId)
      )
        throw new Error('Invalid target')
      const socket = connect({
        host: target.value.host === '::1' ? '::1' : '127.0.0.1',
        port: target.value.port,
      })
      this.relays.set(channelId, socket)
      socket.on('error', () => {})
      await once(socket, 'connect')
      opened = true
      this.send({ case: 'relayOpenResult', value: { channelId, success: true } })
      async function* upload() {
        yield { payload: { case: 'init' as const, value: { channelId } } }
        for await (const bytes of socket) yield { payload: { case: 'data' as const, value: bytes } }
      }
      for await (const { payload } of this.api.relayStream(upload())) {
        if (payload.case !== 'data') throw new Error('Expected relay data')
        if (!payload.value.length) socket.end()
        else if (!socket.write(payload.value)) await once(socket, 'drain')
      }
      socket.end()
    } catch {
      if (!opened) this.send({ case: 'relayOpenResult', value: { channelId, success: false } })
      else this.send({ case: 'relayClose', value: { channelId, reason: 'Target closed' } })
    } finally {
      this.relays.get(channelId)?.destroy()
      this.relays.delete(channelId)
    }
  }
  main() {
    const { sandboxId, instanceId, api } = this
    const queue = new PassThrough({ objectMode: true })
    const delivered = api.pushSandboxLogs(queue)
    void delivered.catch(() => queue.destroy())
    return {
      async log(message: string, level: string) {
        for (let i = 0; i < message.length;) {
          let end = Math.min(i + 8192, message.length)
          // Split UTF-16 only between code points before protobuf encodes UTF-8.
          const last = message.charCodeAt(end - 1)
          if (end < message.length && last >= 0xd800 && last <= 0xdbff) end--
          const batch: MessageInitShape<typeof PushSandboxLogsRequestSchema> = {
            sandboxId,
            logs: [{ sandboxId, level, source: 'sandbox', message: message.slice(i, end) }],
          }
          i = end
          if (queue.destroyed) throw new Error('Log stream closed')
          if (!queue.write(batch)) await once(queue, 'drain')
        }
      },
      async finish(exitCode: number) {
        queue.end()
        await delivered
        await api.reportMainProcessExit({ sandboxId, instanceId, exitCode }, { timeoutMs: 5000 })
        await api.finalizeMainProcessExit({ sandboxId, instanceId }, { timeoutMs: 5000 })
      },
      close() {
        queue.destroy()
      },
    }
  }
}
