import { Storage } from '../dist/storage.js'
import { describeEndpoint, EndpointLedger, EndpointReporter } from '../dist/observations.js'
import { createServer, connect } from 'node:net'
import { once } from 'node:events'
import { PassThrough } from 'node:stream'
import { create } from '@bufbuild/protobuf'
import { Code, createClient } from '@connectrpc/connect'
import { createGrpcTransport } from '@connectrpc/connect-node'
import { Control } from '../dist/control.js'
import {
  ConfigurationAdmissionState as Admission,
  PolicyStatus,
  OpenShell,
  EndpointResult as Result,
  ReportEndpointStatusRequestSchema,
  GetSandboxConfigResponseSchema,
  ProviderEnvironmentSnapshotSchema,
  ProviderEnvironmentValueClassification as Classification,
  ProviderReadinessReason as Reason,
  ConfigApplyOutcome as Outcome,
} from '../dist/raw.js'

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { setTimeout as delay } from 'node:timers/promises'
import { randomBytes } from 'node:crypto'
import { startLocalSandbox } from '../dist/index.js'

async function setup(t) {
  const {
    client,
    sandbox: { name },
    close,
  } = await startLocalSandbox()
  t.after(close)
  const { raw } = client
  const box = async () => (await raw.getSandbox({ name })).sandbox
  return { raw, api: client.sandbox, name, box }
}
test('startup waits for a matching admission, live settings roll forward and restart replaces the instance', async (t) => {
  const { raw, name, box } = await setup(t)
  const before = (await box()).status
  const accepted = before.configurationAdmission
  const config = await raw.getSandboxConfig({ name })
  assert.equal(accepted.state, Admission.ACCEPTED)
  assert.equal(accepted.instanceId, before.mainProcessInstanceId)
  assert.equal(accepted.instanceId, config.configurationInstanceId)
  assert.equal(accepted.configRevision, config.configRevision)
  assert.ok(config.configurationAdmitted)
  await raw.updateConfig({
    sandbox: name,
    settingKey: 'ocsf_json_enabled',
    settingValue: { value: { case: 'boolValue', value: true } },
  })
  const updated = await raw.getSandboxConfig({ name })
  assert.notEqual(updated.configRevision, config.configRevision)
  for (
    let i = 0;
    i < 100 && (await box()).status.configurationAdmission.configRevision !== updated.configRevision;
    i++
  )
    await delay(25)
  assert.equal((await box()).status.configurationAdmission.configRevision, updated.configRevision)
  await raw.stopSandbox({ name })
  assert.equal((await raw.getSandboxConfig({ name })).configurationAdmitted, false)
  await raw.startSandbox({ name })
  assert.notEqual((await box()).status.configurationAdmission.instanceId, accepted.instanceId)
})
async function* one(value) {
  yield value
}
test('public operators cannot submit supervisor reports or read the private launch environment', async (t) => {
  const { raw, box } = await setup(t)
  const { metadata, status } = await box()
  const ids = { sandboxId: metadata.id, instanceId: status.mainProcessInstanceId }
  for (const call of [
    () => raw.reportPolicyStatus({ ...ids, status: PolicyStatus.LOADED, version: 1 }),
    () => raw.reportSandboxConfiguration({ ...ids, admission: status.configurationAdmission }),
    () => raw.issueSandboxToken({}),
    () => raw.refreshSandboxToken({}),
    () => raw.reportProviderReadiness(ids),
    () => raw.reportEndpointStatus(ids),
    () => raw.getSandboxProviderEnvironment(ids),
    () => raw.getSandboxProviderAccessToken({ credentialKey: 'key' }),
    () => raw.exchangeProviderSubjectToken(ids),
    () => raw.reportMainProcessExit({ ...ids, exitCode: 9 }),
    () => raw.finalizeMainProcessExit(ids),
    () => raw.pushSandboxLogs(one({ ...ids, logs: [] })),
    () => Array.fromAsync(raw.connectSupervisor(one({ payload: { case: 'hello', value: ids } }))),
    () =>
      Array.fromAsync(raw.relayStream(one({ payload: { case: 'init', value: { channelId: 'unknown' } } }))),
  ])
    await assert.rejects(call, { code: Code.PermissionDenied })
  assert.equal((await box()).status.exitCode, undefined)
})
test(
  'TCP relay preserves binary data across client half-close and reports unavailable ports',
  { timeout: 12000 },
  async (t) => {
    const { api, raw, name } = await setup(t)
    const session = await api.execInteractive(
      name,
      [
        'node',
        '-e',
        `
    require('net').createServer({allowHalfOpen:true},s=>{
      const chunks=[]
      s.on('data',chunk=>chunks.push(chunk))
      s.on('end',()=>s.end(Buffer.concat(chunks)))
    }).listen(33002,'127.0.0.1',()=>console.log('ready'))`,
      ],
      { tty: false, timeoutSecs: 10 },
    )
    t.after(() => session.cancel())
    assert.equal((await session.output[Symbol.asyncIterator]().next()).value.data.toString(), 'ready\n')
    async function forward(port, bytes) {
      const { token } = await raw.createSshSession({ sandbox: name })
      async function* frames() {
        yield {
          payload: {
            case: 'init',
            value: {
              sandbox: name,
              workspace: 'default',
              authorizationToken: token,
              target: { case: 'tcp', value: { host: '127.0.0.1', port } },
            },
          },
        }
        for (let offset = 0; offset < bytes.length; offset += 32768)
          yield { payload: { case: 'data', value: bytes.subarray(offset, offset + 32768) } }
      }
      const chunks = []
      for await (const { payload } of raw.forwardTcp(frames(), { timeoutMs: 4000 }))
        chunks.push(payload.value)
      return Buffer.concat(chunks)
    }
    await assert.rejects(forward(33003, Buffer.of(1)), { code: Code.Unavailable })
    await Promise.all(
      [0, 1987, 1048599, ...Array.from({ length: 29 }, (_, i) => 4096 + i)].map(async (size) => {
        const bytes = randomBytes(size)
        const result = await forward(33002, bytes)
        assert.equal(result.length, size)
        assert.ok(bytes.equals(result))
      }),
    )
  },
)

async function protocol(t) {
  const config = create(GetSandboxConfigResponseSchema, {
    version: 1,
    configRevision: 11n,
    providerEnvRevision: 12n,
    policyHash: 'initial',
    providerAttachmentEpoch: 'epoch',
  })
  const providers = create(ProviderEnvironmentSnapshotSchema, {
    policyHash: config.policyHash,
    providerEnvRevision: 12n,
    providerAttachmentEpoch: 'epoch',
    values: [
      { name: 'LOCAL_URL', value: 'http://127.0.0.1:3099', classification: Classification.NON_SECRET },
      {
        name: 'LOCAL_TOKEN',
        value: 'opaque',
        classification: Classification.STATIC_CREDENTIAL,
        stablePlaceholder: true,
        staticCredentialBinding: {
          workloadCredentialHandle: 'opaque',
          credentialIdentity: 'provider/key',
          endpoints: [{ host: 'example.org', port: 443, path: '/api' }],
        },
      },
    ],
  })
  const storage = await Storage.open()
  const sandboxId = 'box',
    instanceId = 'instance'
  const credentials = storage.sessions.launch(sandboxId)
  const { sessionId } = credentials
  const logs = [],
    admissions = [],
    exits = []
  const link = new Control(credentials, instanceId, {
    snapshot: () => ({ config, providers }),
    running: () => false,
    endpoints: () => {},
    log: (entry) => logs.push(entry),
    admit: (a) => admissions.push(a),
    exit: (code) => exits.push(code),
  })
  const server = createServer()
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const connected = once(server, 'connection')
  const socket = connect(server.address().port, '127.0.0.1')
  const [peer] = await connected
  server.close()
  const messages = new PassThrough({ objectMode: true })
  t.after(() => {
    link.close()
    messages.end()
    socket.destroy()
    peer.destroy()
    return storage.close()
  })
  const ready = link.sync()
  void ready.catch(() => {})
  link.attach(peer)
  let token
  const api = createClient(
    OpenShell,
    createGrpcTransport({
      baseUrl: 'http://gateway',
      nodeOptions: { createConnection: () => socket },
      interceptors: [
        (next) => async (req) => {
          if (token && !req.header.has('authorization')) req.header.set('authorization', 'Bearer ' + token)
          return next(req)
        },
      ],
    }),
  )
  await assert.rejects(api.getSandboxProviderEnvironment({ sandboxId }), { code: Code.Unauthenticated })
  const issued = await api.issueSandboxToken({})
  token = issued.token
  const pair = await api.refreshSandboxToken({})
  token = pair.token
  assert.equal(pair.sessionId, sessionId)
  await assert.rejects(api.issueSandboxToken({}), { code: Code.Unauthenticated })
  for (const wrong of [issued.token, pair.sandboxToken]) {
    await assert.rejects(
      api.getSandboxProviderEnvironment({ sandboxId }, { headers: { authorization: 'Bearer ' + wrong } }),
      { code: Code.Unauthenticated },
    )
  }
  const hello = {
    case: 'hello',
    value: {
      sandboxId,
      instanceId,
      connectionEpoch: 1n,
      supportsConfigPush: true,
      supportsProviderReadiness: true,
    },
  }
  messages.write({ payload: hello })
  const stream = api.connectSupervisor(messages)[Symbol.asyncIterator]()
  const accepted = (await stream.next()).value.payload
  assert.equal(accepted.case, 'sessionAccepted')
  assert.equal(accepted.value.sessionId, sessionId)
  const { bootstrap } = accepted.value
  const admission = {
    state: Admission.ACCEPTED,
    instanceId,
    policyVersion: 1,
    policyHash: 'initial',
    configRevision: 11n,
    providerEnvRevision: 12n,
  }
  const observation = {
    sessionId,
    processInstanceId: instanceId,
    sequence: 1n,
    policyHash: 'initial',
    attachmentEpoch: 'epoch',
    configRevision: 11n,
    providerEnvRevision: 12n,
    credentialsInstalled: true,
    policyActive: true,
    launchEnvironmentInstalled: true,
  }
  const acknowledge = (update, revision = 11n) =>
    messages.write({
      payload: {
        case: 'configUpdateResult',
        value: {
          updateId: update.updateId,
          outcome: Outcome.APPLIED,
          admission: { ...admission, configRevision: revision },
          policyLoad: { loaded: true, version: 1 },
        },
      },
    })
  return {
    api,
    link,
    bootstrap,
    acknowledge,
    admission,
    observation,
    config,
    stream,
    exits,
    admissions,
    logs,
    ready,
    sandboxId,
    instanceId,
    hello,
  }
}

test(
  'private RPCs validate binding capabilities, generation, report sequence and terminal delivery',
  { timeout: 5000 },
  async (t) => {
    const {
      api,
      bootstrap,
      acknowledge,
      admission,
      observation,
      ready,
      exits,
      admissions,
      logs,
      sandboxId,
      instanceId,
      hello,
    } = await protocol(t)
    const ids = { sandboxId, instanceId }
    const stale = { code: Code.FailedPrecondition }
    assert.equal(bootstrap.providerEnvironment.values[1].staticCredentialBinding.endpoints[0].path, '/api')
    await assert.rejects(api.getSandboxProviderEnvironment({ sandboxId: 'other' }), {
      code: Code.PermissionDenied,
    })
    for (const supportsStaticCredentialBindings of [false, true]) {
      const limited = await api.getSandboxProviderEnvironment({ sandboxId, supportsStaticCredentialBindings })
      assert.deepEqual(limited.environment, { LOCAL_URL: 'http://127.0.0.1:3099' })
      assert.equal(limited.readinessReason, Reason.UNSUPPORTED_SUPERVISOR)
    }
    const full = await api.getSandboxProviderEnvironment({
      sandboxId,
      supportsStaticCredentialBindings: true,
      supportsStablePlaceholderEnvironmentKeys: true,
    })
    assert.deepEqual(full.nonSecretEnvironmentKeys, ['LOCAL_URL'])
    assert.deepEqual(full.stablePlaceholderEnvironmentKeys, ['LOCAL_TOKEN'])
    assert.equal(full.environment.LOCAL_TOKEN, 'opaque')
    assert.equal(full.staticCredentialBindings.LOCAL_TOKEN.endpoints[0].port, 443)
    await assert.rejects(Array.fromAsync(api.connectSupervisor(one({ payload: hello }))), stale)
    await assert.rejects(
      Array.fromAsync(api.relayStream(one({ payload: { case: 'init', value: { channelId: 'none' } } }))),
      { code: Code.PermissionDenied },
    )
    for (const invalid of [
      { configRevision: 9n },
      { sessionId: 'old' },
      { processInstanceId: 'old' },
      { policyHash: 'old' },
      { attachmentEpoch: 'old' },
      { sequence: 0n },
    ]) {
      await assert.rejects(
        api.reportProviderReadiness({ sandboxId, observation: { ...observation, ...invalid } }),
        stale,
      )
    }
    const observed = await api.reportProviderReadiness({ sandboxId, observation })
    assert.equal(observed.acceptedSequence, 1n)
    await assert.rejects(api.reportProviderReadiness({ sandboxId, observation }), stale)
    acknowledge(bootstrap)
    assert.equal((await ready).id, bootstrap.updateId)
    assert.equal(admissions.length, 1)
    await assert.rejects(
      api.reportPolicyStatus({ sandboxId, version: 2, status: PolicyStatus.LOADED }),
      stale,
    )
    await api.reportPolicyStatus({ sandboxId, version: 1, status: PolicyStatus.LOADED })
    await assert.rejects(
      api.reportSandboxConfiguration({ sandboxId, expectedInstanceId: 'other', admission }),
      stale,
    )
    await api.reportSandboxConfiguration({ sandboxId, expectedInstanceId: instanceId, admission })
    assert.equal(admissions.length, 2)
    const line = { sandboxId, message: 'workload', level: 'INFO', source: 'sandbox' }
    await assert.rejects(api.pushSandboxLogs(one({ sandboxId, logs: [{ ...line, source: 'gateway' }] })), {
      code: Code.InvalidArgument,
    })
    await api.pushSandboxLogs(one({ sandboxId, logs: [line] }))
    assert.deepEqual(
      logs.map((l) => l.message),
      ['workload'],
    )
    await assert.rejects(api.finalizeMainProcessExit(ids), stale)
    await assert.rejects(api.reportMainProcessExit({ ...ids, exitCode: 256 }), stale)
    await api.reportMainProcessExit({ ...ids, exitCode: 17 })
    await api.reportMainProcessExit({ ...ids, exitCode: 17 })
    await assert.rejects(api.reportMainProcessExit({ ...ids, exitCode: 18 }), stale)
    await api.finalizeMainProcessExit(ids)
    assert.deepEqual(exits, [17])
  },
)

test(
  'a newer revision waits for bootstrap and concurrent callers share the same applied update',
  { timeout: 5000 },
  async (t) => {
    const { api, link, config, stream, ready, observation, acknowledge, bootstrap, sandboxId } =
      await protocol(t)
    config.configRevision = 13n
    const callers = [ready, link.sync(), link.sync()]
    await api.reportProviderReadiness({ sandboxId, observation })
    acknowledge(bootstrap)
    const { payload } = (await stream.next()).value
    assert.equal(payload.case, 'configUpdate')
    assert.equal(payload.value.sandboxConfig.configRevision, 13n)
    await api.reportProviderReadiness({
      sandboxId,
      observation: { ...observation, sequence: 2n, configRevision: 13n },
    })
    acknowledge(payload.value, 13n)
    assert.deepEqual(
      (await Promise.all(callers)).map((a) => a.id),
      Array(3).fill(payload.value.updateId),
    )
  },
)
test(
  'an unmatched configuration result closes the generation before it becomes ready',
  { timeout: 5000 },
  async (t) => {
    const { api, ready, observation, acknowledge, sandboxId, admissions } = await protocol(t)
    await api.reportProviderReadiness({ sandboxId, observation })
    acknowledge({ updateId: 'other' })
    await assert.rejects(ready, { code: Code.Unavailable })
    assert.deepEqual(admissions, [])
  },
)

test('endpoint identities match the NVIDIA reference vector and reports are atomic and retry-safe', () => {
  const endpoint = { host: 'MCP.EXAMPLE.COM', port: 443, ports: [], path: '' }
  const { endpointId } = describeEndpoint(endpoint)
  assert.equal(endpointId, 'endpoint:v1:82a2b0fc1e462408e15e5e9ad55b851e9e688cdf091da695ba177bb0403916af')
  assert.equal(
    describeEndpoint({ ...endpoint, host: 'mcp.example.com', port: 8443, ports: [443, 443], path: '/**' })
      .endpointId,
    endpointId,
  )
  const config = create(GetSandboxConfigResponseSchema, {
    policyHash: 'p',
    providerEnvRevision: 3n,
    policy: { networkPolicies: { web: { endpoints: [endpoint, endpoint] } } },
  })
  const ledger = new EndpointLedger()
  const initial = ledger.install(config)
  assert.equal(initial.length, 1)
  assert.equal(initial[0].lastResult, Result.NO_OBSERVED_EXCHANGE)
  const request = create(ReportEndpointStatusRequestSchema, {
    policyHash: 'p',
    providerEnvRevision: 3n,
    reportSequence: 1n,
    observations: [{ endpointId, result: Result.TLS_FAILED }],
    observedEndpointIds: [endpointId],
  })
  const observed = ledger.report(request, config)
  assert.ok(observed[0].lastReportedTime)
  assert.equal(ledger.report(request, config), undefined)
  assert.throws(() => ledger.report({ ...request, observedEndpointIds: [] }, config), {
    code: Code.FailedPrecondition,
  })
  assert.throws(() => ledger.report({ ...request, observations: [], reportSequence: 2n }, config), {
    code: Code.InvalidArgument,
  })
  assert.equal(ledger.install(config)[0].lastReportedTime, observed[0].lastReportedTime)
  config.providerEnvRevision++
  assert.throws(() => ledger.report(request, config), { code: Code.FailedPrecondition })
  assert.equal(ledger.install(config)[0].lastReportedTime, undefined)
})

test(
  'main process log batches preserve Unicode across frame boundaries before exit is finalized',
  { timeout: 8000 },
  async (t) => {
    const { api, raw, name: initial } = await setup(t)
    await api.delete(initial)
    const message = 'a'.repeat(8191) + '🌒' + '🌗'.repeat(70000)
    const { name } = await api.create({
      command: [
        'node',
        '-e',
        `process.stdout.write('a'.repeat(8191)+'🌒'+'🌗'.repeat(70000));process.exitCode=23`,
      ],
    })
    for (let i = 0; i < 150 && (await api.get(name)).phase !== 'completed'; i++) await delay(20)
    assert.equal((await api.get(name)).exitCode, 23)
    const { logs } = await raw.getSandboxLogs({ sandbox: name, sources: ['sandbox'] })
    assert.ok(logs.length > 16)
    assert.ok(logs.map((l) => l.message).join('') === message)
  },
)

test(
  'endpoint retries retain their sequence while newer traffic coalesces and stale completions are dropped',
  { timeout: 2500 },
  async () => {
    const reports = []
    const completed = Promise.withResolvers()
    const publisher = new EndpointReporter(async (report) => {
      reports.push(report)
      if (reports.length === 1) throw new Error('temporary interruption')
      if (reports.length === 3) completed.resolve()
    })
    const config = create(GetSandboxConfigResponseSchema, {
      policyHash: 'v1',
      policy: { networkPolicies: { web: { endpoints: [{ host: 'web.test', port: 443 }] } } },
    })
    publisher.install(config)
    const observe = publisher.begin('/_network/web.test/one', '/usr/bin/curl')
    observe(Result.TRANSPORT_FAILED)
    observe(Result.POLICY_DENIED)
    observe(Result.HTTP_RESPONSE_RECEIVED)
    await completed.promise
    assert.deepEqual(
      reports.map((r) => r.reportSequence),
      [1n, 1n, 2n],
    )
    assert.deepEqual(reports[0], reports[1])
    assert.equal(reports[2].observations[0].result, Result.HTTP_RESPONSE_RECEIVED)
    publisher.install({ ...config, policyHash: 'v2' })
    observe(Result.POLICY_DENIED)
    assert.equal(reports.length, 3)
  },
)

test('the private grant methods bind both request shapes to the active session', async (t) => {
  const { api, link, sandboxId } = await protocol(t)
  const seen = []
  link.hooks.running = () => true
  link.hooks.grant = async (selection, authorize) => {
    await authorize()
    seen.push(selection)
    return { accessToken: 'synthetic', tokenType: 'Bearer', expiresAfter: { seconds: 20n } }
  }
  const key = 'opaque'
  const request = { sandboxId, credentialKey: 'read', provider: 'sample', supervisorJwtSvid: 'proof' }
  assert.equal((await api.getSandboxProviderAccessToken({ credentialKey: key })).expiresAfter.seconds, 20n)
  assert.equal((await api.exchangeProviderSubjectToken(request)).accessToken, 'synthetic')
  assert.deepEqual(seen, [{ key }, { key: 'read', provider: 'sample', svid: 'proof' }])
  await assert.rejects(api.exchangeProviderSubjectToken({ ...request, sandboxId: 'wrong' }), {
    code: Code.PermissionDenied,
  })
  await assert.rejects(api.exchangeProviderSubjectToken({ ...request, supervisorJwtSvid: '' }), {
    code: Code.InvalidArgument,
  })
  link.hooks.running = () => false
  await assert.rejects(api.getSandboxProviderAccessToken({ credentialKey: key }), {
    code: Code.FailedPrecondition,
  })
})
