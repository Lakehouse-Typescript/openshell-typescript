import { test } from 'node:test'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { randomUUID } from 'node:crypto'
import { Code } from '@connectrpc/connect'
import { OpenShellClient, startGateway, parsePolicy, localPolicy, runLocal } from '../dist/index.js'
import { WorkspaceRole, PolicyStatus, EndpointResult as Result } from '../dist/raw.js'
import { temp, fixture } from './https-fixture.mjs'
const sandbox = 'work',
  name = sandbox,
  ref = { sandbox }
async function connect(options) {
  const gateway = await startGateway(options)
  const client = await OpenShellClient.connect({ gateway: gateway.url, oidcToken: gateway.token })
  return { gateway, api: client.sandbox, raw: client.raw }
}
async function setup(t, opts = {}) {
  const {
    route: { credential, provider, ...route },
    server,
    port,
    calls,
  } = await fixture(t)
  const options = { networkRoutes: [route], ...opts }
  const client = await connect(options)
  t.after(client.gateway.close)
  await client.api.create({ name })
  const request = (path = '/ok', options = '') =>
    execute(
      client.api,
      'curl -sS --max-time 4 -w "%{http_code}" ' +
        options +
        ' "$OPENSHELL_NETWORK_URL/127.0.0.1:' +
        port +
        path +
        '"',
    )
  return { ...client, server, port, calls, options, request }
}
async function execute(api, command) {
  const res = await api.exec(name, ['sh', '-ec', command], { timeoutSecs: 6 })
  assert.equal(res.exitCode, 0, res.stderr.toString())
  return res.stdout.toString()
}
const token = (c) => ({ chunkId: c.id, reviewToken: c.reviewToken })
const op = (key, value) => ({ operation: { case: key, value } })
const get = async (raw) => (await raw.getDraftPolicy(ref)).chunks
function rule(port, path = '/ok', method = 'GET') {
  return {
    binaries: [{ path: '/usr/bin/curl' }],
    endpoints: [
      { host: '127.0.0.1', port, protocol: 'rest', enforcement: 1, rules: [{ allow: { method, path } }] },
    ],
  }
}
test('review changes live HTTPS access, strips user headers and persists history with retries', async (t) => {
  const { raw, request, gateway, options, calls } = await setup(t, { stateDir: await temp(t) })
  assert.equal(await request('/outside'), '403')
  assert.equal(await request('/ok?query'), '403')
  assert.equal((await get(raw)).length, 0)
  assert.equal(await request(), '403')
  assert.equal(await request(), '403')
  const [c] = await get(raw)
  assert.equal(c.hitCount, 2)
  assert.ok(c.reviewToken)
  assert.equal(c.binary, '/usr/bin/curl')
  assert.deepEqual(c.candidateEffectivePolicy.networkPolicies[c.ruleName], c.proposedRule)
  assert.equal(c.currentEffectivePolicyHash, (await raw.getSandboxConfig({ name })).policyHash)
  assert.equal(calls.length, 0)
  const approval = { sandbox, ...token(c), requestId: randomUUID() }
  const accepted = await raw.approveDraftChunk(approval)
  assert.equal(accepted.policyVersion, 2)
  assert.equal(accepted.policyHash, c.candidateEffectivePolicyHash)
  assert.deepEqual(await raw.approveDraftChunk(approval), accepted)
  assert.equal(
    await request('/ok', '-H "Authorization: Bearer ignored" -H "Cookie: ignored"'),
    '{"ok":true}200',
  )
  assert.equal(calls[0].auth, undefined)
  assert.equal(calls[0].headers.cookie, undefined)
  const page = await raw.listSandboxPolicies({ sandbox, pageSize: 1 })
  assert.equal(page.revisions[0].version, 2)
  const old = await raw.listSandboxPolicies({ sandbox, pageToken: page.nextPageToken })
  assert.equal(old.revisions[0].status, PolicyStatus.SUPERSEDED)
  assert.equal((await raw.getSandboxPolicyStatus({ sandbox, version: 1 })).activeVersion, 2)
  const events = []
  for await (const msg of raw.watchSandbox({
    sandbox,
    followEvents: true,
    eventTail: 8,
    stopOnTerminal: true,
  }))
    events.push(msg.payload)
  assert.ok(events.some((e) => e.case === 'draftPolicyUpdate' && e.value.newChunks === 1))
  await gateway.close()
  const second = await connect(options)
  t.after(second.gateway.close)
  assert.deepEqual(await second.raw.approveDraftChunk(approval), accepted)
  assert.equal((await second.raw.getSandboxConfig({ name })).version, 2)
  assert.equal((await second.raw.listSandboxPolicies(ref)).revisions.length, 2)
  await second.raw.startSandbox({ name })
  assert.equal((await second.raw.undoDraftChunk({ sandbox, chunkId: c.id })).policyVersion, 3)
  const [again] = await get(second.raw)
  assert.notEqual(again.reviewToken, c.reviewToken)
  assert.deepEqual(
    (await second.raw.getDraftHistory(ref)).entries.map((e) => e.eventType),
    ['proposed', 'approved', 'undone'],
  )
  await second.raw.deleteSandbox({ name })
  await second.api.create({ name })
  await assert.rejects(second.raw.approveDraftChunk(approval), /REQUEST_REPLAY_UNAVAILABLE/)
  assert.deepEqual(await get(second.raw), [])
})
test('sandbox-only submissions, workspace review, edit, stale tokens, rejection and bulk decisions', async (t) => {
  const users = { peer: randomUUID(), reviewer: randomUUID(), outsider: randomUUID() }
  const { raw, gateway, port, api, request } = await setup(t, { users })
  const account = async (who) =>
    (await OpenShellClient.connect({ gateway: gateway.url, oidcToken: users[who] })).raw
  await raw.addWorkspaceMember({ principalSubject: 'peer', role: WorkspaceRole.USER })
  await raw.addWorkspaceMember({ principalSubject: 'reviewer', role: WorkspaceRole.ADMIN })
  const peer = await account('peer'),
    admin = await account('reviewer')
  await assert.rejects((await account('outsider')).getDraftPolicy(ref), { code: Code.PermissionDenied })
  const submit = {
    name,
    proposedChunks: [
      { ruleName: 'custom', proposedRule: rule(port), rationale: 'Read status' },
      { ruleName: 'missing', proposedRule: rule(port, '/other') },
    ],
  }
  await assert.rejects(raw.submitPolicyAnalysis(submit), { code: Code.Unauthenticated })
  const call = (method, data) =>
    execute(
      api,
      `curl -sS -w "%{http_code}" -H 'Content-Type: application/json' -d '${JSON.stringify(data)}' "$OPENSHELL_POLICY_URL/${method}"`,
    )
  assert.equal(await call('SubmitPolicyAnalysis', submit), '403')
  await raw.updateConfig({
    sandbox,
    settingKey: 'agent_policy_proposals_enabled',
    settingValue: { value: { case: 'boolValue', value: true } },
  })
  assert.equal(await call('SubmitPolicyAnalysis', { ...submit, name: 'other' }), '403')
  const response = JSON.parse((await call('SubmitPolicyAnalysis', submit)).slice(0, -3))
  assert.equal(response.acceptedChunks, 1)
  assert.equal(response.rejectedChunks, 1)
  const [c] = await get(peer)
  assert.equal(c.id, response.acceptedChunkIds[0])
  await assert.rejects(peer.approveDraftChunk({ sandbox, ...token(c) }), { code: Code.PermissionDenied })
  await admin.editDraftChunk({ sandbox, chunkId: c.id, proposedRule: rule(port, '/redirect') })
  await assert.rejects(admin.approveDraftChunk({ sandbox, ...token(c) }), { code: Code.FailedPrecondition })
  await admin.rejectDraftChunk({ sandbox, chunkId: c.id, reason: 'Use the status route' })
  assert.match(await call('GetDraftPolicy', { sandbox, statusFilter: 'rejected' }), /Use the status route/)
  assert.equal(await request(), '403')
  assert.equal(await request('/redirect'), '403')
  assert.equal(await request('/ok', "-H 'Content-Type: application/json' -d '{}'"), '403')
  const list = async () => (await raw.getDraftPolicy({ sandbox, statusFilter: 'pending' })).chunks
  const first = await list()
  await raw.updateConfig({
    sandbox,
    settingKey: 'ocsf_json_enabled',
    settingValue: { value: { case: 'boolValue', value: true } },
  })
  const stale = await admin.approveAllDraftChunks({ sandbox, approvals: first.map(token) })
  assert.equal(stale.chunksSkipped, 3)
  assert.equal(stale.policyVersion, 0)
  const batch = await admin.approveAllDraftChunks({ sandbox, approvals: (await list()).map(token) })
  assert.equal(batch.chunksApproved, 2)
  assert.equal(batch.chunksSkipped, 1)
  assert.equal(batch.policyVersion, 2)
  assert.equal(await request('/redirect'), '502')
  assert.equal((await admin.clearDraftChunks(ref)).chunksCleared, 1)
  assert.equal((await get(raw)).length, 3)
})
test('atomic merge, deny precedence and cancellation during policy revocation', async (t) => {
  const { raw, request, port, server } = await setup(t)
  const update = (...mergeOperations) => raw.updateConfig({ sandbox, mergeOperations })
  const add = op('addRule', { ruleName: 'web', rule: rule(port) })
  const target = { ruleName: 'web', host: '127.0.0.1', ports: [port], binaries: [{ path: '/usr/bin/curl' }] }
  await assert.rejects(update(add, op('removeRule', { ruleName: 'absent' })), { code: Code.NotFound })
  assert.equal((await raw.getSandboxConfig({ name })).version, 1)
  assert.equal((await update(add)).version, 2)
  assert.equal((await update(add)).version, 2)
  assert.equal(await request(), '{"ok":true}200')
  await update(op('addAllowRules', { target, rules: [{ allow: { method: 'GET', path: '/hang' } }] }))
  const wait = once(server, 'waiting', { signal: AbortSignal.timeout(3000) })
  const inFlight = request('/hang')
  await wait
  await update(op('addDenyRules', { target, denyRules: [{ method: 'GET', path: '/**' }] }))
  assert.equal(await inFlight, '504')
  assert.equal(await request(), '403')
  const [blocked] = await get(raw)
  assert.match(blocked.applicationError, /deny/)
  assert.equal(blocked.reviewToken, '')
  await update(op('removeEndpoint', { ruleName: 'web', host: target.host, port }))
  await update(add, op('removeBinary', { ruleName: 'web', binaryPath: '/usr/bin/curl' }))
  assert.deepEqual((await raw.getSandboxConfig({ name })).policy.networkPolicies, {})
  await update(add, op('removeRule', { ruleName: 'web' }))
})
test('automatic review is opt-in, applies only exact reads and respects undo', async (t) => {
  const { raw, request } = await setup(t)
  await raw.updateConfig({
    sandbox,
    settingKey: 'proposal_approval_mode',
    settingValue: { value: { case: 'stringValue', value: 'auto' } },
  })
  assert.equal(await request(), '403')
  assert.equal(await request(), '{"ok":true}200')
  const [approved] = await get(raw)
  assert.equal(approved.status, 'approved')
  await raw.undoDraftChunk({ sandbox, chunkId: approved.id })
  assert.equal(await request(), '403')
  assert.equal(await request('/ok', "-H 'Content-Type: application/json' -d '{}'"), '403')
  assert.deepEqual(
    (await get(raw)).map((c) => c.status),
    ['pending', 'pending'],
  )
})
test('policy and decision both roll back on storage failure before retry', async (t) => {
  const { Storage } = await import('../dist/storage.js')
  const { raw, request, gateway, options } = await setup(t, { stateDir: await temp(t) })
  assert.equal(await request(), '403')
  const [before] = await get(raw)
  const original = Storage.prototype.put
  const patch = t.mock.method(Storage.prototype, 'put', function (bucket, ...args) {
    if (bucket === 'draft') throw new Error('simulated storage failure')
    return original.call(this, bucket, ...args)
  })
  await assert.rejects(raw.approveDraftChunk({ sandbox, ...token(before) }))
  patch.mock.restore()
  assert.equal((await raw.getSandboxConfig({ name })).version, 1)
  assert.equal((await get(raw))[0].reviewToken, before.reviewToken)
  await gateway.close()
  const second = await connect(options)
  t.after(second.gateway.close)
  assert.equal((await second.raw.getSandboxConfig({ name })).version, 1)
  assert.equal((await second.raw.approveDraftChunk({ sandbox, ...token(before) })).policyVersion, 2)
})
test('live policy replacement preserves revision provenance and the initial mount layout', async (t) => {
  const { raw, request, port } = await setup(t)
  const policy = localPolicy()
  const initial = (await raw.getSandbox({ name })).sandbox.metadata.resourceVersion
  const update = async (networkPolicies, extra = {}) =>
    raw.updateConfig({ sandbox, policy: localPolicy({ ...policy, networkPolicies }), ...extra })
  const first = { web: rule(port) }
  const applied = await update(first, { annotations: { author: 'test' }, expectedResourceVersion: initial })
  assert.equal(applied.version, 2)
  assert.equal(await request(), '{"ok":true}200')
  await assert.rejects(update({}, { expectedResourceVersion: initial }), { code: Code.Aborted })
  await update({}, { annotations: { author: 'second' } })
  assert.equal(await request(), '403')
  assert.deepEqual((await raw.getSandboxPolicyStatus({ sandbox, version: 2 })).revision.provenance, {
    author: 'test',
  })
  await raw.stopSandbox({ name })
  await raw.updateConfig({ global: true, policy })
  await assert.rejects(
    raw.updateConfig({ sandbox, mergeOperations: [op('addRule', { ruleName: 'web', rule: first.web })] }),
    { code: Code.FailedPrecondition },
  )
  const [locked] = await get(raw)
  assert.match(locked.applicationError, /globally/)
  assert.equal(locked.reviewToken, '')
})
test('authored YAML and a disposable sandbox enforce method, binary, host and path scopes', async (t) => {
  const {
    route: { provider, credential, ...route },
    port,
    calls,
  } = await fixture(t)
  const doc = `version: 1
filesystem_policy:
  read_write: [/sandbox, /tmp]
network_policies:
  read:
    binaries: [{path: /usr/bin/curl}]
    endpoints:
      - host: "*.0.0.1"
        ports: [443, ${port}]
        protocol: rest
        enforcement: enforce
        access: read-only
        deny_rules: [{method: GET, path: /echo}]
`
  const policy = parsePolicy(doc)
  const result = await runLocal(
    [
      'sh',
      '-ec',
      `url="$OPENSHELL_NETWORK_URL/127.0.0.1:${port}"
 curl -sS -w "%{http_code}" "$url/ok"
 curl -sS -w "%{http_code}" "$url/echo"
 curl -sS -w "%{http_code}" -H "Content-Type: application/json" -d '{}' "$url/ok"
 node -e 'fetch(process.env.OPENSHELL_NETWORK_URL+"/127.0.0.1:${port}/ok").then(r=>process.stdout.write(String(r.status)))'`,
    ],
    { policy, networkRoutes: [route] },
  )
  assert.equal(result.exitCode, 0, result.stderr.toString())
  assert.equal(result.stdout.toString(), '{"ok":true}200403403403')
  assert.equal(calls.length, 1)
  assert.throws(() => parsePolicy(doc + 'filesystem: {}'), /one filesystem/)
  assert.throws(() => localPolicy(parsePolicy(doc.replace('enforce\n', 'audit\n'))), /enforcement/)
  assert.throws(() => localPolicy(parsePolicy(doc.replace('path: /echo', 'path: /../echo'))), /absolute path/)
  for (const change of [
    { paths: ['/a/../b'] },
    { binary: '/sandbox/curl' },
    { origin: 'http://example.org' },
    { credential: 'ENV' },
  ])
    await assert.rejects(startGateway({ networkRoutes: [{ ...route, ...change }] }))
})

test('sandbox status records only the configured destination and redacted HTTPS result', async (t) => {
  const { raw, request, port } = await setup(t)
  const add = op('addRule', { ruleName: 'web', rule: rule(port) })
  await raw.updateConfig({ sandbox, mergeOperations: [add] })
  const statuses = async () => (await raw.getSandbox({ name })).sandbox.status.endpointStatuses
  async function reported(result) {
    for (let i = 0; i < 100; i++) {
      const entries = await statuses()
      if (entries.length === 1 && entries[0].lastResult === result) return entries[0]
      await new Promise((resolve) => setTimeout(resolve, 20))
    }
    assert.fail('Missing endpoint result ' + result)
  }
  assert.equal(await request(), '{"ok":true}200')
  const status = await reported(Result.HTTP_RESPONSE_RECEIVED)
  assert.deepEqual(status.ports, [port])
  assert.equal(status.host, '127.0.0.1')
  assert.match(status.endpointId, /^endpoint:v1:[a-f0-9]{64}$/)
  assert.equal(status.path, '/**')
  assert.ok(status.lastReportedTime)
  assert.equal(await request('/echo'), '403')
  const denial = await reported(Result.POLICY_DENIED)
  assert.equal(denial.endpointId, status.endpointId)
  assert.equal(denial.lastFailure, undefined)
  await raw.stopSandbox({ name })
  assert.deepEqual(await statuses(), [])
  await raw.startSandbox({ name })
  assert.equal((await reported(Result.NO_OBSERVED_EXCHANGE)).lastReportedTime, undefined)
  await raw.updateConfig({ sandbox, mergeOperations: [op('removeRule', { ruleName: 'web' })] })
  assert.deepEqual(await statuses(), [])
})
