import { test } from 'node:test'
import assert from 'node:assert/strict'
import { X509Certificate, randomUUID, randomBytes } from 'node:crypto'
import { Code } from '@connectrpc/connect'
import { OpenShellClient, startGateway, localPolicy } from '../dist/index.js'
import { OpenShell, EndpointResult as Result } from '../dist/raw.js'
import { fixture } from './https-fixture.mjs'
import { Storage } from '../dist/storage.js'
import { service } from '../dist/service.js'

const name = 'target'
const denied = { code: Code.PermissionDenied }
const scope = { selection: { case: 'workspace', value: 'default' } }
const ref = { workspaceScope: scope, sandbox: name, provider: 'demo' }
function peerClient(gateway, mtls) {
  return OpenShellClient.connect({
    gateway: gateway.peerUrl,
    caCert: mtls.ca,
    clientCert: mtls.cert,
    clientKey: mtls.key,
  })
}
async function setup(t, known = true) {
  const { mtls } = await fixture(t)
  const hash = new X509Certificate(mtls.cert).fingerprint256
  const peers = { ...mtls, replicas: { first: known ? hash : '00:'.repeat(31) + '00' } }
  const gateway = await startGateway({ peers, onCredentialAudit: () => {} })
  t.after(gateway.close)
  const { raw, sandbox } = await OpenShellClient.connect({ gateway: gateway.url, oidcToken: gateway.token })
  const { raw: remote } = await peerClient(gateway, mtls)
  return { gateway, raw, sandbox, remote, peers }
}
async function* frames(id, bytes = Buffer.from('data'), replica = 'first', host = '127.0.0.1') {
  const relayOpen = { channelId: randomUUID(), target: { case: 'tcp', value: { host, port: 33002 } } }
  yield { payload: { case: 'init', value: { sandboxId: id, relayOpen, requesterReplicaId: replica } } }
  for (let i = 0; i < bytes.length; i += 16384)
    yield { payload: { case: 'data', value: bytes.subarray(i, i + 16384) } }
}
const all = { scope: { case: 'allConnected', value: true } }
test('the gateway implements every method in the installed protocol descriptor', async (t) => {
  const storage = await Storage.open()
  const api = await service(storage, 16, () => new URL('http://127.0.0.1'))
  t.after(async () => {
    await api.close()
    await storage.close()
  })
  assert.deepEqual(
    Object.keys(api.handlers).sort(),
    OpenShell.methods.map((method) => method.localName).sort(),
  )
  assert.deepEqual(
    Object.keys(api.peers).sort(),
    OpenShell.methods
      .filter((m) => m.name.startsWith('Peer'))
      .map((m) => m.localName)
      .sort(),
  )
})
test('peer and operator ports have independent authentication and methods', async (t) => {
  const { raw, remote, gateway } = await setup(t)
  assert.notEqual(gateway.url, gateway.peerUrl)
  for (const call of [
    () => raw.peerNotifyConfigUpdate(all),
    () => raw.peerReportEndpointStatus({}),
    () => raw.peerReportProviderReadiness({}),
    () => raw.peerGetSandboxProviderStatus(ref),
    () => Array.fromAsync(raw.peerRelay(frames(randomUUID()))),
    () => remote.peerNotifyConfigUpdate(all, { headers: { authorization: 'Bearer ' + gateway.token } }),
  ])
    await assert.rejects(call, denied)
  await assert.rejects(remote.listSandboxes({}), { code: Code.Unimplemented })
  await remote.peerNotifyConfigUpdate(all)
})
test('a CA-trusted certificate also needs an explicit replica pin', async (t) => {
  const { remote, peers } = await setup(t, false)
  await assert.rejects(remote.peerNotifyConfigUpdate(all), denied)
  await assert.rejects(startGateway({ peers: { ...peers, replicas: {} } }), /at least one replica/)
  await assert.rejects(
    startGateway({ peers: { ...peers, replicas: { ...peers.replicas, second: peers.replicas.first } } }),
    /distinct/,
  )
  await assert.rejects(startGateway({ peers, mtls: peers }), /separate peer/)
})
test('peer notifications and observations follow the owning supervisor and reject stale state', async (t) => {
  const { raw, remote, sandbox } = await setup(t)
  const endpoint = { host: 'example.org', port: 443, protocol: 'rest', access: 1, enforcement: 1 }
  const rule = { endpoints: [endpoint], binaries: [{ path: '/usr/bin/curl' }] }
  const profile = {
    id: 'api',
    displayName: 'Example',
    credentials: [{ name: 'key', envVars: ['DEMO'] }],
    ...rule,
  }
  assert.ok((await raw.importProviderProfiles({ profiles: [{ profile }] })).imported)
  await raw.createProvider({ provider: { metadata: { name: 'demo' }, type: 'api' } })
  await sandbox.create({ name, policy: localPolicy({ ...localPolicy(), networkPolicies: { web: rule } }) })
  const box = async () => (await raw.getSandbox({ name })).sandbox
  const { metadata, status } = await box()
  const sandboxId = metadata.id
  const {
    status: { observed },
  } = await remote.peerGetSandboxProviderStatus(ref)
  const { sessionId, policyHash, providerEnvRevision } = observed
  const notify = (id) =>
    remote.peerNotifyConfigUpdate({ scope: { case: 'sandbox', value: { sandboxId, sessionId: id } } })
  assert.equal((await notify(sessionId)).staleOwner, false)
  assert.equal((await notify('previous')).staleOwner, true)
  for (const [key, value] of [
    ['workspace', 'default'],
    ['provider', { name: 'demo', workspace: 'default' }],
    ['discovery', scope],
    ['discovery', { selection: { case: 'allWorkspaces', value: {} } }],
  ]) {
    await remote.peerNotifyConfigUpdate({ scope: { case: key, value } })
  }
  await assert.rejects(remote.peerNotifyConfigUpdate({}), { code: Code.InvalidArgument })
  await assert.rejects(remote.peerNotifyConfigUpdate({ scope: { case: 'allConnected', value: false } }), {
    code: Code.InvalidArgument,
  })
  const observation = { ...observed, sequence: observed.sequence + 1n }
  assert.equal(
    (await remote.peerReportProviderReadiness({ sandboxId, observation })).acceptedSequence,
    observation.sequence,
  )
  assert.equal((await raw.getSandboxProviderStatus(ref)).status.observed.sequence, observation.sequence)
  const expired = { code: Code.FailedPrecondition }
  await assert.rejects(remote.peerReportProviderReadiness({ sandboxId, observation }), expired)
  const endpointId = status.endpointStatuses[0].endpointId
  const report = {
    sandboxId,
    policyHash,
    providerEnvRevision,
    supervisorSessionId: sessionId,
    reportSequence: 1n,
    observations: [{ endpointId, result: Result.HTTP_RESPONSE_RECEIVED }],
    observedEndpointIds: [endpointId],
  }
  await remote.peerReportEndpointStatus(report)
  assert.equal((await box()).status.endpointStatuses[0].lastResult, Result.HTTP_RESPONSE_RECEIVED)
  await raw.stopSandbox({ name })
  await assert.rejects(remote.peerGetSandboxProviderStatus(ref), expired)
  await raw.startSandbox({ name })
  assert.equal((await notify(sessionId)).staleOwner, true)
  await assert.rejects(remote.peerReportEndpointStatus(report), expired)
  await assert.rejects(remote.peerReportProviderReadiness({ sandboxId, observation }), expired)
})
test(
  'an authenticated peer relays binary loopback traffic and preserves half-close',
  { timeout: 12000 },
  async (t) => {
    const { raw, remote, sandbox } = await setup(t)
    await sandbox.create({ name })
    const id = (await raw.getSandbox({ name })).sandbox.metadata.id
    const session = await sandbox.execInteractive(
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
    const relay = (...args) => Array.fromAsync(remote.peerRelay(frames(id, ...args), { timeoutMs: 4000 }))
    await assert.rejects(relay(undefined, 'other'), denied)
    await assert.rejects(relay(undefined, 'first', 'example.org'), { code: Code.InvalidArgument })
    const data = randomBytes(256 * 1024)
    assert.deepEqual(Buffer.concat((await relay(data)).map((f) => f.payload.value)), data)
  },
)
