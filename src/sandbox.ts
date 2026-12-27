import { create, equals, fromBinary, toBinary } from '@bufbuild/protobuf'
import { timestampNow, timestampMs, timestampFromMs } from '@bufbuild/protobuf/wkt'
import { Code } from '@connectrpc/connect'
import { randomUUID } from 'node:crypto'
import { chmod, mkdir, readdir, rm, lstat } from 'node:fs/promises'
import { join } from 'node:path'
import {
  SandboxPhase as Phase,
  SandboxSchema,
  CreateSandboxRequestSchema,
  GetSandboxConfigResponseSchema,
  type Sandbox,
  SandboxSpecSchema,
  ExecSandboxRequestSchema,
  PolicyStatus,
  FilesystemPolicySchema,
  ListSandboxPoliciesResponseSchema,
  type SandboxPolicy,
  type SandboxPolicyRevision,
  SettingScope,
  PolicySource,
  SandboxPolicyRevisionSchema,
  type CreateSandboxRequest,
  type ExecSandboxRequest,
  type SandboxWorkloadTemplate,
  type SettingValue,
  type UpdateConfigRequest,
  type UpdateSandboxRequest,
  SandboxTemplateSchema,
  SandboxRestartPolicy as Restart,
} from './raw.js'
import { mergePolicy } from './network.js'
import { localPolicy, policyHash } from './policy.js'
import { fail, metadata, unsupported } from './resources.js'
import type { Storage, RecordData } from './storage.js'
import { settingChange, type Settings } from './settings.js'
import { Freezer } from './cgroup.js'
import type { Slot } from './staging.js'
import { loadBundle, type PreparedImage, type ImageStore } from './images.js'
import { Journal } from './journal.js'
import type { Bridge } from './egress.js'
import type { Input } from './wire.js'
import { Runtime, checkEnvironment } from './runtime.js'

const imageDigest = 'internal.openshell.ai/image-digest'

// Run after all workload processes have exited. A workspace may contain
// mode-000 directories. Dirent checks keep symlinks out of the traversal.
async function restoreAccess(directory: string | Buffer) {
  await chmod(directory, 0o700)
  for (const entry of await readdir(directory, { withFileTypes: true, encoding: 'buffer' })) {
    if (entry.isDirectory())
      await restoreAccess(Buffer.concat([Buffer.from(directory), Buffer.from('/'), entry.name]))
  }
}
async function removeWorkspace(directory: string) {
  try {
    await rm(directory, { recursive: true, force: true })
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EACCES') throw error
    await restoreAccess(directory)
    await rm(directory, { recursive: true, force: true })
  }
}
export class Box {
  readonly sandbox
  readonly directory
  readonly journal
  private versions: SandboxPolicyRevision[]
  get revision() {
    return this.versions[0]!
  }
  policyStatus(version: number) {
    const revision = version ? this.versions.find((r) => r.version === version) : this.revision
    if (!revision) fail('Policy revision not found', Code.NotFound)
    return { revision, activeVersion: this.revision.version }
  }
  policyList(size: number, token: string) {
    const cursor = (version: number) => this.id + '-' + version
    const start = token ? this.versions.findIndex((r) => cursor(r.version) === token) : 0
    if (size < 0 || start < 0) fail('Invalid policy page')
    const end = start + Math.min(size || 32, 32)
    const next = this.versions[end]
    return { revisions: this.versions.slice(start, end), nextPageToken: next ? cursor(next.version) : '' }
  }
  providerBinding?: {
    grant: import('./grants.js').GrantHandler
    bridge?: Bridge
    revision: () => bigint
    snapshot: (runtime: Runtime) => ReturnType<import('./control.js').ControlHooks['snapshot']>
    revoke: () => void
  }
  get globalPolicyActive() {
    return Boolean(this.globals.active)
  }
  replaceProviders(names: string[], epoch: string) {
    const spec = this.sandbox.spec!,
      meta = this.sandbox.metadata!
    const previous = { providers: spec.providers, providerAttachmentEpoch: spec.providerAttachmentEpoch }
    spec.providers = names
    spec.providerAttachmentEpoch = epoch
    meta.resourceVersion++
    try {
      this.save()
    } catch (e) {
      Object.assign(spec, previous)
      meta.resourceVersion--
      throw e
    }
    this.sandbox.status!.endpointStatuses = []
    this.journal.log('Provider attachments changed')
  }
  private runtime?: Runtime
  private staged?: PreparedImage
  private get bundle() {
    return join(this.storage.root, 'rootfs-' + this.id)
  }
  private starting?: Promise<void>
  private settings = new Map<string, SettingValue>()
  private settingsRevision = 0n
  private active = 0
  private disposed = false
  private disposal?: Promise<void>
  private stopping?: Promise<void>
  private restartTimer?: NodeJS.Timeout

  constructor(
    private storage: Storage,
    private globals: Settings,
    private images: ImageStore,
    workspace: string,
    req: CreateSandboxRequest,
    template?: SandboxWorkloadTemplate,
    saved?: Sandbox,
  ) {
    const spec = req.spec ?? create(SandboxSpecSchema)
    const workload = template?.spec?.workload
    if (
      req.awaitMainProcessAttachment ||
      req.parent ||
      req.$unknown?.length ||
      spec.resourceRequirements ||
      (!saved && spec.providerAttachmentEpoch) ||
      ![Restart.UNSPECIFIED, Restart.NEVER, Restart.ALWAYS, Restart.ON_FAILURE].includes(
        spec.restartPolicy,
      ) ||
      spec.$unknown?.length ||
      spec.template?.runtimeClassName ||
      spec.template?.agentSocket ||
      spec.template?.resources ||
      spec.template?.driverConfig ||
      spec.template?.userNamespaces === false ||
      spec.template?.$unknown?.length
    )
      unsupported('Requested sandbox options')
    spec.providers = [...new Set(spec.providers)]
    spec.providerAttachmentEpoch ||= randomUUID()
    const selected = saved ? undefined : images.resolve(workload?.image ?? spec.template?.image)
    if (workload && (spec.template || Object.keys(spec.environment).length))
      fail('Template supplies the workload')
    if (spec.command.some((arg) => arg.includes('\0')) || spec.command[0] === '') fail('Invalid main command')
    if (workload)
      spec.template = create(SandboxTemplateSchema, {
        image: workload.image,
        environment: workload.environment,
      })
    if (!spec.restartPolicy) spec.restartPolicy = Restart.NEVER
    if (spec.template) checkEnvironment(spec.template.environment)
    checkEnvironment(spec.environment)
    spec.policy = localPolicy(spec.policy)
    const meta =
      saved?.metadata ??
      metadata(req.name || 'box-' + randomUUID().slice(0, 12), workspace, req.labels, req.annotations)
    if (!/^[0-9a-f-]{36}$/.test(meta.id)) throw new Error('Invalid stored sandbox ID')
    if (selected) meta.annotations[imageDigest] = selected.digest
    this.directory = join(storage.root, meta.id)
    this.sandbox =
      saved ??
      create(SandboxSchema, {
        metadata: meta,
        spec,
        status: { phase: Phase.PROVISIONING, currentPolicyVersion: 1 },
        createdFromWorkloadTemplate: template
          ? { name: template.metadata!.name, resourceVersion: String(template.metadata!.resourceVersion) }
          : undefined,
      })
    this.versions = [
      create(SandboxPolicyRevisionSchema, {
        version: 1,
        policy: spec.policy,
        policyHash: policyHash(spec.policy),
        status: PolicyStatus.LOADED,
        createdTime: meta.createdTime,
        loadedTime: meta.createdTime,
      }),
    ]
    this.journal = new Journal(this.sandbox, () => this.save())
  }
  private save() {
    if (!this.storage.db) return
    const data = toBinary(SandboxSchema, this.sandbox)
    const extra = toBinary(
      GetSandboxConfigResponseSchema,
      create(GetSandboxConfigResponseSchema, this.config),
    )
    this.storage.put('sandbox', this.id, data, extra)
  }
  static async recover(storage: Storage, globals: Settings, images: ImageStore, row: RecordData) {
    const saved = fromBinary(SandboxSchema, row.data)
    const meta = saved.metadata
    if (!meta || meta.id !== row.key || !saved.status || !saved.spec?.policy || !row.extra)
      throw new Error('Invalid sandbox record')
    const item = new Box(
      storage,
      globals,
      images,
      meta.workspace,
      create(CreateSandboxRequestSchema, { name: meta.name, spec: saved.spec }),
      undefined,
      saved,
    )
    saved.status.configurationAdmission = undefined
    saved.status.configurationActivated = false
    saved.status.endpointStatuses = []
    await Freezer.reclaim(item.id)
    if ([Phase.DELETING, Phase.PROVISIONING].includes(item.phase)) {
      await item.dispose()
      return
    }
    const stat = await lstat(item.directory)
    if (!stat.isDirectory() || stat.uid !== process.getuid!())
      throw new Error('Expected a private sandbox directory')
    const config = fromBinary(GetSandboxConfigResponseSchema, row.extra)
    if (config.policyHash !== item.revision.policyHash) throw new Error('Stored policy hash mismatch')
    const history = storage.entry('policyHistory', item.id)
    if (history) {
      const { revisions } = fromBinary(ListSandboxPoliciesResponseSchema, history.data)
      if (
        revisions[0]?.policyHash !== config.policyHash ||
        revisions.some(
          (r, i) =>
            !r.policy ||
            r.version !== config.version - i ||
            r.status !== (i ? PolicyStatus.SUPERSEDED : PolicyStatus.LOADED) ||
            policyHash(localPolicy(r.policy)) !== r.policyHash,
        )
      )
        throw new Error('Invalid saved policy history')
      item.versions = revisions
    }
    if (item.revision.version !== config.version || config.version !== saved.status.currentPolicyVersion)
      throw new Error('Invalid active policy version')
    for (const [key, setting] of Object.entries(config.settings))
      if (setting.value) item.settings.set(key, setting.value)
    item.settingsRevision = config.settingsRevision
    if (![Phase.STOPPED, Phase.ERROR, Phase.COMPLETED].includes(item.phase)) {
      saved.status.nextRestartTime = undefined
      item.journal.phase(Phase.STOPPED)
    }
    item.journal.log('Recovered sandbox')
    return item
  }
  async shutdown() {
    if (!this.storage.db || this.disposal) return this.dispose()
    this.providerBinding?.revoke()
    this.cancelRestart()
    this.disposed = true
    await this.starting?.catch(() => {})
    await this.runtime?.close()
    await this.stopping
    if (![Phase.ERROR, Phase.COMPLETED, Phase.STOPPED, Phase.DELETING].includes(this.phase))
      this.journal.phase(Phase.STOPPED)
    this.journal.close()
  }
  get id() {
    return this.sandbox.metadata!.id
  }
  get phase() {
    return this.sandbox.status!.phase
  }
  get running() {
    if (this.phase !== Phase.READY || !this.runtime) fail('Sandbox is not ready', Code.FailedPrecondition)
    return this.runtime
  }
  async start(initial = false, slot?: Slot) {
    if (!initial && ![Phase.STOPPED, Phase.COMPLETED, Phase.ERROR].includes(this.phase))
      fail('Start a stopped sandbox', Code.FailedPrecondition)
    if (slot) this.sandbox.spec!.template!.image = 'rootfs:' + this.id
    this.sandbox.status!.restartCount = 0
    this.journal.phase(initial ? Phase.PROVISIONING : Phase.STARTING)
    this.starting = this.launch(initial, slot)
    await this.starting
  }
  private async launch(initial: boolean, slot?: Slot) {
    const spec = this.sandbox.spec!
    const status = this.sandbox.status!
    status.configurationAdmission = undefined
    status.configurationActivated = false
    status.endpointStatuses = []
    try {
      await this.stopping
      if (initial) await mkdir(this.directory, { mode: 0o700 })
      if (this.disposed || this.phase === Phase.STOPPING) return
      const ref = spec.template?.image
      if (slot) await slot.prepare(this.bundle, ref!)
      if (ref === 'rootfs:' + this.id) {
        this.staged = await loadBundle(this.bundle)
        if (this.staged.name !== ref) fail('Invalid rootfs identity', Code.FailedPrecondition)
      } else this.staged = undefined
      const image = this.staged ?? this.images.resolve(ref)
      const annotations = this.sandbox.metadata!.annotations
      if (slot) annotations[imageDigest] = image!.digest
      if (annotations[imageDigest] !== image?.digest)
        fail(
          'The approved image changed. Stop the sandbox and update its image to select the new digest.',
          Code.FailedPrecondition,
        )
      const credentials = this.storage.sessions.launch(this.id)
      const runtime = await Runtime.start(
        credentials,
        this.directory,
        this.globals.active?.policy ?? spec.policy!,
        () => {
          if (!this.disposed && this.phase === Phase.READY) this.journal.phase(Phase.ERROR)
        },
        image,
        this.providerBinding?.bridge,
      ).catch((error) => {
        credentials.close()
        throw error
      })
      if (this.disposed || this.sandbox.status!.phase === Phase.STOPPING) {
        await runtime.close()
        return
      }
      this.runtime = runtime
      status.mainProcessInstanceId = runtime.processInstanceId
      status.mainProcessStartedTime = timestampNow()
      status.nextRestartTime = undefined
      status.exitCode = undefined
      try {
        await runtime.activate({
          grant: this.providerBinding!.grant,
          snapshot: () => this.providerBinding!.snapshot(runtime),
          running: () => this.phase === Phase.READY && runtime === this.runtime,
          admit: (admission) => {
            if (runtime !== this.runtime || this.disposed) fail('Stale supervisor', Code.Aborted)
            status.configurationAdmission = admission
            status.configurationActivated = true
          },
          endpoints: (entries) => {
            if (runtime === this.runtime) status.endpointStatuses = entries
          },
          log: (line) => this.journal.log(line.message, line.source, line.level),
          exit: (code) => {
            if (!spec.command.length || runtime !== this.runtime || this.disposed)
              fail('No active main process', Code.FailedPrecondition)
            status.exitCode = code
            this.save()
          },
        })
      } catch (e) {
        this.runtime = undefined
        await runtime.close()
        throw e
      }
      if (this.disposed) {
        await runtime.close()
        return
      }
      this.journal.phase(Phase.READY)
      if (spec.command.length) void this.main(runtime)
    } catch (error) {
      if (!this.disposed) this.journal.phase(Phase.ERROR)
      throw error
    }
  }
  private async main(runtime: Runtime) {
    const { command, tty } = this.sandbox.spec!
    const environment = this.environment
    const req = create(ExecSandboxRequestSchema, { command, environment, tty, noLoginShell: true })
    try {
      const snapshot = (await runtime.control.sync()).id
      for await (const { payload } of runtime.exec(
        req,
        new AbortController().signal,
        undefined,
        snapshot,
        true,
      )) {
        if (runtime !== this.runtime || this.disposed) return
        if (payload.case === 'exit') {
          const code = payload.value.exitCode
          if (runtime.control.finalized !== code) fail('Unconfirmed process exit', Code.Unavailable)
          const policy = this.sandbox.spec!.restartPolicy
          this.runtime = undefined
          this.stopping = runtime.close()
          if (policy === Restart.ALWAYS || (policy === Restart.ON_FAILURE && code !== 0))
            this.scheduleRestart()
          else this.journal.phase(Phase.COMPLETED)
          await this.stopping
        }
      }
    } catch {
      if (runtime === this.runtime && !this.disposed) {
        this.journal.phase(Phase.ERROR)
        this.runtime = undefined
        await (this.stopping = runtime.close())
      }
    }
  }
  get restarting() {
    return this.phase === Phase.STARTING && !this.runtime && this.sandbox.status!.restartCount > 0
  }
  private cancelRestart() {
    clearTimeout(this.restartTimer)
    this.restartTimer = undefined
    this.sandbox.status!.nextRestartTime = undefined
  }
  private scheduleRestart() {
    const status = this.sandbox.status!
    const now = Date.now()
    const stable = status.mainProcessStartedTime && now - timestampMs(status.mainProcessStartedTime) >= 10000
    const n = (status.restartCount = stable ? 1 : status.restartCount + 1)
    const delay = n === 1 ? 0 : Math.min(180000, 1000 * 2 ** (n - 2))
    status.nextRestartTime = timestampFromMs(now + delay)
    status.mainProcessStartedTime = undefined
    status.configurationActivated = false
    status.configurationAdmission = undefined
    status.endpointStatuses = []
    this.journal.phase(Phase.STARTING)
    this.journal.log('Restart ' + n + ' scheduled in ' + delay + ' ms')
    this.restartTimer = setTimeout(() => {
      if (this.disposed || !this.restarting) return
      this.starting = this.launch(false)
      void this.starting.catch(() => this.journal.log('Automatic restart failed', 'gateway', 'ERROR'))
    }, delay)
  }
  async suspend() {
    if (this.phase === Phase.SUSPENDED) return
    const runtime = this.running
    const freezer =
      runtime.freezer ?? fail('Suspend requires a delegated cgroup v2 freezer', Code.FailedPrecondition)
    this.providerBinding?.revoke()
    this.journal.phase(Phase.SUSPENDING)
    try {
      await runtime.control.sync()
      await freezer.freeze(true)
      if (this.disposed || runtime !== this.runtime) fail('Workload exited during suspend', Code.Aborted)
      this.journal.phase(Phase.SUSPENDED)
    } catch (e) {
      if (!this.disposed && this.runtime === runtime) {
        try {
          await freezer.freeze(false)
          this.journal.phase(Phase.READY)
        } catch {
          this.runtime = undefined
          await runtime.close()
          this.journal.phase(Phase.ERROR)
        }
      }
      throw e
    }
  }
  async resume() {
    if (this.phase !== Phase.SUSPENDED || !this.runtime?.freezer)
      fail('Resume a suspended sandbox', Code.FailedPrecondition)
    const runtime = this.runtime
    this.journal.phase(Phase.STARTING)
    try {
      runtime.control.resume()
      await runtime.freezer!.freeze(false)
      await runtime.control.sync()
      if (this.disposed || runtime !== this.runtime) fail('Workload exited during resume', Code.Aborted)
      this.journal.phase(Phase.READY)
    } catch (e) {
      if (!this.disposed && runtime === this.runtime) {
        this.runtime = undefined
        await runtime.close()
        this.journal.phase(Phase.ERROR)
      }
      throw e
    }
  }
  async stop() {
    this.providerBinding?.revoke()
    if (this.phase === Phase.STOPPED) return
    if ([Phase.COMPLETED, Phase.ERROR].includes(this.phase)) {
      this.journal.phase(Phase.STOPPING)
      await this.runtime?.close()
      await this.stopping
      this.runtime = undefined
      if (!this.disposed) this.journal.phase(Phase.STOPPED)
      return
    }
    if (this.restarting) {
      this.cancelRestart()
      this.journal.phase(Phase.STOPPING)
      await this.starting?.catch(() => {})
      await this.stopping
      if (!this.disposed) this.journal.phase(Phase.STOPPED)
      return
    }
    const runtime = this.phase === Phase.SUSPENDED ? this.runtime! : this.running
    this.journal.phase(Phase.STOPPING)
    this.runtime = undefined
    await (this.stopping = runtime.close())
    if (!this.disposed) this.journal.phase(Phase.STOPPED)
  }
  dispose() {
    return (this.disposal ??= this.cleanup())
  }
  private async cleanup() {
    this.providerBinding?.revoke()
    this.cancelRestart()
    this.disposed = true
    this.journal.phase(Phase.DELETING)
    this.journal.close()
    await this.starting?.catch(() => {})
    await this.runtime?.close()
    await this.stopping
    await removeWorkspace(this.directory)
    await removeWorkspace(this.bundle)
    this.storage.transaction(() => {
      this.storage.sessions.drop(this.id)
      this.storage.remove('sandbox', this.id)
      this.storage.remove('policyHistory', this.id)
      this.storage.remove('draft', this.id)
    })
  }
  async *exec(
    req: ExecSandboxRequest,
    signal: AbortSignal,
    input?: AsyncIterable<Input>,
    confirm?: () => void,
  ) {
    const runtime = this.running
    if (this.active >= 32) fail('Concurrent exec limit reached', Code.ResourceExhausted)
    req.environment = { ...this.environment, ...req.environment }
    this.active++
    this.journal.log('Exec started')
    try {
      const snapshot = (await runtime.control.sync()).id
      for await (const event of runtime.exec(req, signal, input, snapshot)) {
        if (event.payload.case === 'exit' && !event.payload.value.timedOut) confirm?.()
        if (event.payload.case === 'exit')
          this.journal.log('Exec exited with code ' + event.payload.value.exitCode)
        yield event
      }
    } finally {
      this.active--
    }
  }
  private get environment() {
    const spec = this.sandbox.spec!
    return {
      ...(this.staged ?? this.images.resolve(spec.template?.image))?.environment,
      ...spec.template?.environment,
      ...spec.environment,
    }
  }
  replace(req: UpdateSandboxRequest) {
    const meta = this.sandbox.metadata!,
      spec = this.sandbox.spec!
    if (!req.expectedResourceVersion) fail('expected_resource_version must be nonzero')
    if (req.expectedResourceVersion !== meta.resourceVersion) fail('Resource version changed', Code.Aborted)
    if (this.phase !== Phase.STOPPED) fail('Stop the sandbox before updating it', Code.FailedPrecondition)
    if (req.image === '') fail('Provide an image name')
    const selected = this.images.resolve(req.image)
    if (!req.command && !req.environment && !req.labels && !req.annotations && !req.image)
      fail('No pending update to resume', Code.FailedPrecondition)
    if (req.command?.argv.some((s) => s.includes('\0')) || req.command?.argv[0] === '')
      fail('Invalid main command')
    if (req.environment) checkEnvironment(req.environment.values)
    const system = (k: string) =>
      k.startsWith('internal.openshell.ai/') ||
      k === 'openshell.nvidia.com/retention' ||
      /^openshell\.ai\/(managed-by|sandbox-id|sandbox-name|sandbox-namespace|sandbox-workspace|gateway-id|caller-driver-config-used|resource-admission-identities)$/.test(
        k,
      )
    for (const map of [req.labels, req.annotations])
      if (map && Object.keys(map.values).some(system)) fail('Reserved metadata key')
    for (const key of ['labels', 'annotations'] as const)
      if (req[key]) {
        const retained = Object.entries(meta[key]).filter(([k]) => system(k))
        meta[key] = { ...Object.fromEntries(retained), ...req[key].values }
      }
    if (req.command) spec.command = req.command.argv
    if (req.environment) spec.environment = req.environment.values
    if (req.image) {
      ;(spec.template ??= create(SandboxTemplateSchema)).image = req.image
      if (selected) meta.annotations[imageDigest] = selected.digest
      else delete meta.annotations[imageDigest]
    }
    meta.resourceVersion++
    this.save()
    this.journal.log('Sandbox configuration replaced')
    return this.sandbox
  }
  get config() {
    return {
      policy: this.revision.policy,
      policyHash: this.revision.policyHash,
      version: this.revision.version,
      policySource: PolicySource.SANDBOX,
      configurationAdmitted: this.sandbox.status!.configurationActivated,
      providerAttachmentEpoch: this.sandbox.spec!.providerAttachmentEpoch,
      providerEnvRevision: this.providerBinding?.revision() ?? 0n,
      policyValidationFailureMode: 'fail_closed',
      settings: Object.fromEntries(
        Array.from(this.settings, ([k, value]) => [k, { value, scope: SettingScope.SANDBOX }]),
      ),
      settingsRevision: this.settingsRevision,

      workspace: this.sandbox.metadata!.workspace,
    }
  }
  applyPolicy(policy: SandboxPolicy, annotations: Record<string, string> = {}, extra?: () => void) {
    if (this.globalPolicyActive) fail('This value is managed globally', Code.FailedPrecondition)
    const next = localPolicy(policy),
      previous = this.revision
    if (!equals(FilesystemPolicySchema, next.filesystem!, previous.policy!.filesystem!))
      fail('Filesystem policy is fixed at creation', Code.FailedPrecondition)
    const meta = this.sandbox.metadata!,
      spec = this.sandbox.spec!,
      status = this.sandbox.status!
    const oldAnnotations = meta.annotations,
      oldVersions = this.versions
    const hash = policyHash(next),
      changed = hash !== previous.policyHash
    if (!changed && !Object.entries(annotations).some(([k, v]) => oldAnnotations[k] !== v)) {
      if (extra) this.storage.transaction(extra)
      return
    }
    if (changed) {
      const now = timestampNow()
      this.versions = [
        create(SandboxPolicyRevisionSchema, {
          policy: next,
          policyHash: hash,
          version: previous.version + 1,
          provenance: { ...annotations },
          status: PolicyStatus.LOADED,
          createdTime: now,
          loadedTime: now,
        }),
        { ...previous, status: PolicyStatus.SUPERSEDED },
        ...oldVersions.slice(1, 31),
      ]
      spec.policy = next
      status.currentPolicyVersion = this.revision.version
    }
    meta.annotations = { ...oldAnnotations, ...annotations }
    meta.resourceVersion++
    try {
      this.storage.transaction(() => {
        this.save()
        if (changed && this.storage.db)
          this.storage.put(
            'policyHistory',
            this.id,
            toBinary(
              ListSandboxPoliciesResponseSchema,
              create(ListSandboxPoliciesResponseSchema, { revisions: this.versions }),
            ),
          )
        extra?.()
      })
    } catch (error) {
      this.versions = oldVersions
      spec.policy = previous.policy
      status.currentPolicyVersion = previous.version
      meta.annotations = oldAnnotations
      meta.resourceVersion--
      throw error
    }
    if (changed) {
      status.endpointStatuses = []
      this.providerBinding?.revoke()
    }
    this.journal.log('Sandbox configuration updated')
  }
  update(req: UpdateConfigRequest) {
    if (Object.keys(req.annotations).some((k) => k.startsWith('internal.openshell.ai/')))
      fail('Reserved annotation')
    const meta = this.sandbox.metadata!
    if (req.expectedResourceVersion && req.expectedResourceVersion !== meta.resourceVersion)
      fail('Resource version changed', Code.Aborted)
    let changed = false
    if (req.policy || req.mergeOperations.length) {
      if (
        req.settingKey ||
        req.settingValue ||
        req.deleteSetting ||
        (req.policy && req.mergeOperations.length)
      )
        fail('Update one field at a time')
      this.applyPolicy(req.policy ?? mergePolicy(this.revision.policy!, req.mergeOperations), req.annotations)
      return {
        version: this.revision.version,
        policyHash: this.revision.policyHash,
        settingsRevision: this.settingsRevision,
        annotations: meta.annotations,
      }
    } else {
      changed = settingChange(req, this.settings.get(req.settingKey))
      if (changed) {
        if (req.deleteSetting) this.settings.delete(req.settingKey)
        else this.settings.set(req.settingKey, req.settingValue!)
        this.settingsRevision++
      }
    }
    if (changed || Object.entries(req.annotations).some(([key, value]) => meta.annotations[key] !== value)) {
      meta.annotations = { ...meta.annotations, ...req.annotations }
      meta.resourceVersion++
      this.save()
      this.journal.log('Sandbox configuration updated')
    }
    return {
      version: 0,
      policyHash: '',
      settingsRevision: this.settingsRevision,
      deleted: changed && req.deleteSetting,
      annotations: meta.annotations,
    }
  }
}
