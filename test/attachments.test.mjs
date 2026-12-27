import { test } from 'node:test'
import assert from 'node:assert/strict'
import { temp, fixture } from './https-fixture.mjs'
import { randomBytes, randomUUID } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { once } from 'node:events'
import { Code } from '@connectrpc/connect'
import { OpenShellClient, startGateway } from '../dist/index.js'
import {
  ConfigUpdateOperationState as Operation,
  ProviderReadinessReason as Reason,
  ProviderReadinessState as State,
  WorkspaceRole,
} from '../dist/raw.js'

const scope = (value) => ({ selection: { case: 'workspace', value } })
const sandbox = 'work',
  provider = 'demo',
  name = provider,
  ref = { sandbox, provider }
const secret = randomUUID()
const makeProfile = (port, vars = ['EXAMPLE_TOKEN']) => ({
  id: 'example',
  displayName: 'Example',
  credentials: [
    { name: 'key', required: true, envVars: vars, authStyle: 'bearer', headerName: 'authorization' },
  ],
  endpoints: [{ host: '127.0.0.1', port, protocol: 'rest', access: 2, enforcement: 1 }],
  binaries: [{ path: '/usr/bin/curl' }],
})
async function setup(t, opts = {}) {
  const gateway = await startGateway({ onCredentialAudit: () => {}, ...opts })
  t.after(gateway.close)
  const connect = (oidcToken) => OpenShellClient.connect({ gateway: gateway.url, oidcToken })
  const client = await connect(gateway.token)
  return { gateway, api: client.sandbox, raw: client.raw, connect }
}
async function seed(raw, profile = makeProfile(443)) {
  assert.ok((await raw.importProviderProfiles({ profiles: [{ profile }] })).imported)
  await raw.createProvider({
    provider: { metadata: { name }, type: 'example', credentials: { EXAMPLE_TOKEN: secret } },
  })
}
const exec = async (api, command) => {
  const result = await api.exec(sandbox, ['sh', '-ec', command], { timeoutSecs: 6 })
  assert.equal(result.exitCode, 0, result.stderr.toString())
  return result.stdout.toString()
}
const curl = (api, path = '/ok', options = '') =>
  exec(
    api,
    'curl -sS --max-time 4 -w "%{http_code}" -H "Authorization: Bearer $EXAMPLE_TOKEN" ' +
      options +
      ' "$OPENSHELL_PROVIDER_DEMO_URL' +
      path +
      '"',
  )
test('an approved process can use a scoped bearer credential through the gateway without seeing it', async (t) => {
  const { route, port, calls, server } = await fixture(t)
  const { api, raw } = await setup(t, { providerRoutes: [route] })
  await seed(raw, makeProfile(port))
  await api.create({ name: sandbox, providers: [provider] })
  const snapshot = await raw.getSandboxProviderStatus(ref)
  assert.equal(snapshot.status.state, State.READY)
  assert.equal(snapshot.status.operation.state, Operation.APPLIED)
  assert.equal(snapshot.status.operation.operationId, snapshot.status.receipt.receiptId)
  assert.equal(
    snapshot.status.observed.processInstanceId,
    (await raw.getSandbox({ name: sandbox })).sandbox.status.mainProcessInstanceId,
  )
  assert.ok(snapshot.status.observed.launchEnvironmentInstalled)
  const token = await exec(api, 'printf %s "$EXAMPLE_TOKEN"')
  assert.match(token, /^openshell-/)
  assert.equal((await exec(api, 'env')).includes(secret), false)
  assert.equal(await curl(api), '{"ok":true}200')
  assert.equal(calls[0].auth, 'Bearer ' + secret)
  assert.equal(
    await curl(api, '/ok', `-H 'Cookie: session=test' -H 'Content-Type: application/json' -d '{"x":1}'`),
    '{"ok":true}200',
  )
  assert.equal(calls[1].headers.cookie, undefined)
  assert.equal(calls[1].body, '{"x":1}')
  assert.equal(await curl(api, '/other'), '403')
  assert.equal(await curl(api, '/ok?other'), '403')
  assert.equal(await curl(api, '/redirect'), '502')
  assert.equal(await curl(api, '/echo'), '502')
  assert.equal(
    await exec(
      api,
      `node -e 'fetch(process.env.OPENSHELL_PROVIDER_DEMO_URL+"/ok",{headers:{authorization:"Bearer "+process.env.EXAMPLE_TOKEN}}).then(r=>process.stdout.write(String(r.status)))'`,
    ),
    '403',
  )
  assert.equal(calls.length, 4)
  const next = randomUUID()
  const rotation = await raw.updateProvider({
    provider: { metadata: { name }, credentials: { EXAMPLE_TOKEN: next } },
  })
  assert.equal(rotation.targetReceipts.length, 1)
  assert.equal(
    (await raw.getSandboxProviderStatus({ ...ref, receiptId: snapshot.status.receipt.receiptId })).status
      .state,
    State.SUPERSEDED,
  )
  assert.equal(
    await exec(
      api,
      `curl -sS -w "%{http_code}" -H "Authorization: Bearer ${token}" "$OPENSHELL_PROVIDER_DEMO_URL/ok"`,
    ),
    '403',
  )
  assert.equal(await curl(api), '{"ok":true}200')
  assert.equal(calls.at(-1).auth, 'Bearer ' + next)
  const wait = once(server, 'waiting', { signal: AbortSignal.timeout(3000) })
  const pending = curl(api, '/hang')
  await wait
  const detached = await raw.detachSandboxProvider(ref)
  assert.equal(
    (await raw.getSandboxProviderStatus({ ...ref, receiptId: detached.receipt.receiptId })).status.state,
    State.REVOKED,
  )
  assert.equal(await pending, '504')
  assert.equal(await exec(api, 'printf %s "$EXAMPLE_TOKEN$OPENSHELL_PROVIDER_DEMO_URL"'), '')
})
test('workspace roles, ordering, optimistic attachment and absence of operator approval', async (t) => {
  const users = { peer: randomUUID(), outsider: randomUUID() }
  const { raw, api, connect } = await setup(t, { users })
  await seed(raw, makeProfile(443, ['EXAMPLE_TOKEN', 'SECOND']))
  await raw.createProvider({
    provider: { metadata: { name: 'another' }, type: 'example', credentials: { SECOND: randomUUID() } },
  })
  await raw.createProvider({
    provider: {
      metadata: { name: 'overlap' },
      type: 'example',
      credentials: { EXAMPLE_TOKEN: randomUUID() },
    },
  })
  await raw.addWorkspaceMember({ principalSubject: 'peer', role: WorkspaceRole.USER })
  const peer = await connect(users.peer),
    outsider = await connect(users.outsider)
  const initial = await api.create({ name: sandbox })
  await assert.rejects(outsider.raw.attachSandboxProvider(ref), { code: Code.PermissionDenied })
  await assert.rejects(raw.attachSandboxProvider({ ...ref, provider: 'missing' }), {
    code: Code.FailedPrecondition,
  })
  const change = await peer.sandbox.attachProvider(sandbox, name, {
    expectedResourceVersion: initial.resourceVersion,
  })
  assert.equal(change.changed, true)
  assert.equal((await peer.sandbox.attachProvider(sandbox, name)).changed, false)
  await assert.rejects(
    raw.detachSandboxProvider({ ...ref, expectedResourceVersion: BigInt(initial.resourceVersion) }),
    { code: Code.Aborted },
  )
  await assert.rejects(raw.attachSandboxProvider({ ...ref, provider: 'overlap' }), {
    code: Code.FailedPrecondition,
  })
  await assert.rejects(raw.deleteProvider({ name }), { code: Code.FailedPrecondition })
  const config = await raw.getSandboxConfig({ name: sandbox })
  assert.ok(config.providerAttachmentEpoch)
  assert.ok(config.providerEnvRevision)
  const status = (await peer.raw.getSandboxProviderStatus(ref)).status
  assert.equal(status.state, State.WITHHELD)
  assert.equal(status.reason, Reason.LOCAL_POLICY)
  assert.equal(status.operation.state, Operation.PENDING)
  assert.equal(await exec(api, 'printf %s "$EXAMPLE_TOKEN"'), '')
  await peer.sandbox.attachProvider(sandbox, 'another')
  const listed = await peer.sandbox.listAllProviders(sandbox, { pageSize: 1 })
  assert.deepEqual(
    listed.map((p) => p.name),
    ['another', 'demo'],
  )
  const page = await peer.raw.listSandboxProviders({ sandbox, pageSize: 1 })
  assert.equal(page.providers[0].credentials.SECOND, 'REDACTED')
  await assert.rejects(raw.listSandboxProviders({ sandbox, pageToken: page.nextPageToken }), {
    code: Code.InvalidArgument,
  })
  await assert.rejects(
    raw.updateProvider({ provider: { metadata: { name }, credentials: { SECOND: randomUUID() } } }),
    { code: Code.FailedPrecondition },
  )
  assert.deepEqual((await raw.getProvider({ name })).provider.credentials, { EXAMPLE_TOKEN: 'REDACTED' })
  await api.create({ name: 'other' })
  await assert.rejects(
    raw.getSandboxProviderStatus({ sandbox: 'other', receiptId: status.receipt.receiptId }),
    { code: Code.NotFound },
  )
  await assert.rejects(raw.getSandboxProviderStatus({ ...ref, receiptId: 'bad' }), {
    code: Code.InvalidArgument,
  })
  await raw.removeWorkspaceMember({ principalSubject: 'peer' })
  await assert.rejects(peer.raw.getSandboxProviderStatus(ref), { code: Code.PermissionDenied })
  assert.equal((await api.detachProvider(sandbox, name)).changed, true)
  assert.equal((await api.detachProvider(sandbox, name)).changed, false)
  await raw.deleteProvider({ name })
})
test('durable retries keep attachment outcomes, scope, rotation targets and historical supersession', async (t) => {
  const options = { stateDir: await temp(t), vaultKey: randomBytes(32) }
  const first = await setup(t, options)
  await seed(first.raw)
  await first.api.create({ name: sandbox })
  const attach = { ...ref, requestId: randomUUID() }
  const result = await first.raw.attachSandboxProvider(attach)
  const replay = await first.raw.attachSandboxProvider(attach)
  assert.ok(replay.attached)
  assert.deepEqual(replay.receipt, result.receipt)
  const change = {
    provider: { metadata: { name }, credentials: { EXAMPLE_TOKEN: randomUUID() } },
    requestId: randomUUID(),
  }
  const rotation = await first.raw.updateProvider(change)
  await first.gateway.close()
  const { api, raw } = await setup(t, options)
  assert.equal((await api.listAllProviders(sandbox)).length, 1)
  assert.deepEqual((await raw.attachSandboxProvider(attach)).receipt, result.receipt)
  assert.deepEqual(await raw.updateProvider(change), rotation)
  const state = async (receipt) =>
    (await raw.getSandboxProviderStatus({ sandbox, receiptId: receipt.receiptId })).status.state
  assert.equal(await state(result.receipt), State.SUPERSEDED)
  assert.equal(await state(rotation.targetReceipts[0]), State.PENDING)
  await raw.startSandbox({ name: sandbox })
  assert.equal(await state(rotation.targetReceipts[0]), State.WITHHELD)
  const detach = { ...ref, requestId: randomUUID() }
  const removal = await raw.detachSandboxProvider(detach)
  assert.equal(await state(removal.receipt), State.REVOKED)
  assert.deepEqual(await raw.detachSandboxProvider(detach), removal)
  await raw.deleteProvider({ name })
  assert.equal(await state(removal.receipt), State.REVOKED)
  await api.delete(sandbox)
  await api.create({ name: sandbox })
  await assert.rejects(raw.attachSandboxProvider(attach), /REQUEST_REPLAY_UNAVAILABLE/)
  await assert.rejects(state(removal.receipt), { code: Code.NotFound })
})
test('operator route validation, TLS trust, profile constraints and expired credentials fail closed', async (t) => {
  const { route, port, calls } = await fixture(t)
  for (const change of [
    { origin: 'http://example.org' },
    { origin: 'https://test.invalid/path' },
    { paths: ['/ok/../other'] },
    { methods: ['CONNECT'] },
    { paths: ['//test.invalid'] },
    { paths: ['/ok?x'] },
  ]) {
    await assert.rejects(startGateway({ providerRoutes: [{ ...route, ...change }] }), /exact HTTPS/)
  }
  const { api, raw } = await setup(t, { providerRoutes: [{ ...route, ca: undefined }] })
  await seed(raw, makeProfile(port))
  await api.create({ name: sandbox, providers: [name] })
  assert.equal(await curl(api), '502')
  assert.deepEqual(calls, [])
  await raw.updateProvider({
    provider: { metadata: { name } },
    credentialExpirationTimes: { EXAMPLE_TOKEN: { seconds: 1n } },
  })
  const expired = (await raw.getSandboxProviderStatus(ref)).status
  assert.equal(expired.state, State.WITHHELD)
  assert.equal(expired.reason, Reason.CREDENTIAL_EXPIRED)
  assert.equal(await exec(api, 'printf %s "$EXAMPLE_TOKEN"'), '')
  const limited = await setup(t, { providerRoutes: [route] })
  const profile = makeProfile(port)
  profile.endpoints[0].access = 1
  await seed(limited.raw, profile)
  await limited.api.create({ name: sandbox, providers: [name] })
  assert.equal((await limited.raw.getSandboxProviderStatus(ref)).status.state, State.WITHHELD)
  assert.deepEqual(calls, [])
})

test('applied receipts remain historical through shutdown, recovery and authority changes', async (t) => {
  const { route, port } = await fixture(t)
  const options = { stateDir: await temp(t), vaultKey: randomBytes(32), providerRoutes: [route] }
  const initial = await setup(t, options)
  await seed(initial.raw, makeProfile(port))
  await initial.api.create({ name: sandbox })
  const { receipt } = await initial.raw.attachSandboxProvider(ref)
  const check = async (raw) =>
    (await raw.getSandboxProviderStatus({ sandbox, receiptId: receipt.receiptId })).status
  const before = await check(initial.raw)
  assert.equal(before.operation.state, Operation.APPLIED)
  const token = await exec(initial.api, 'printf %s "$EXAMPLE_TOKEN"')
  await initial.gateway.close()
  const db = await readFile(join(options.stateDir, 'gateway.sqlite'))
  assert.ok(!db.includes(token) && !db.includes(secret))
  const { raw, api } = await setup(t, options)
  const stopped = await check(raw)
  assert.deepEqual(stopped.operation, before.operation)
  assert.equal(stopped.state, State.PENDING)
  assert.equal(stopped.observed, undefined)
  await raw.startSandbox({ name: sandbox })
  const ready = await check(raw)
  assert.equal(ready.state, State.READY)
  assert.notEqual(ready.observed.sessionId, before.observed.sessionId)
  assert.notEqual(await exec(api, 'printf %s "$EXAMPLE_TOKEN"'), token)
  assert.equal(await curl(api), '{"ok":true}200')
  await raw.detachSandboxProvider(ref)
  const changed = await check(raw)
  assert.equal(changed.state, State.SUPERSEDED)
  assert.deepEqual(changed.operation, before.operation)
})
test('an opt-in static placeholder follows a value change and ends at detachment', async (t) => {
  const { route, port, calls } = await fixture(t)
  const { api, raw } = await setup(t, { providerRoutes: [route] })
  const profile = makeProfile(port)
  profile.credentials[0].stablePlaceholder = true
  const lint = await raw.lintProviderProfiles({ profiles: [{ profile }] })
  assert.ok(lint.valid && lint.supportsStablePlaceholder)
  await seed(raw, profile)
  await api.create({ name: sandbox, providers: [provider] })
  const token = () => exec(api, 'printf %s "$EXAMPLE_TOKEN"')
  const before = await token()
  const changed = randomUUID()
  await raw.updateProvider({ provider: { metadata: { name }, credentials: { EXAMPLE_TOKEN: changed } } })
  assert.equal(await token(), before)
  assert.equal(await curl(api), '{"ok":true}200')
  assert.equal(calls[0].auth, 'Bearer ' + changed)
  await raw.detachSandboxProvider(ref)
  await raw.attachSandboxProvider(ref)
  assert.notEqual(await token(), before)
})
