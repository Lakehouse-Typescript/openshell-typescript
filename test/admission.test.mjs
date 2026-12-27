import { test } from 'node:test'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Code } from '@connectrpc/connect'
import { ErrorInfoSchema } from '../dist/raw.js'
import { startGateway, OpenShellClient } from '../dist/index.js'

const reason = (expected) => (error) => {
  assert.equal(error.code, Code.FailedPrecondition)
  const [info] = error.findDetails(ErrorInfoSchema)
  assert.equal(info?.reason, expected)
  assert.equal(info.domain, 'openshell.nvidia.com')
  return true
}
async function setup(t) {
  const stateDir = await mkdtemp(join(tmpdir(), 'osts-replay-'))
  t.after(() => rm(stateDir, { recursive: true, force: true }))
  return async () => {
    const gateway = await startGateway({ stateDir })
    t.after(gateway.close)
    const client = await OpenShellClient.connect({ gateway: gateway.url, oidcToken: gateway.token })
    return { gateway, api: client.sandbox, raw: client.raw }
  }
}
test('receipt replays current sandbox by immutable ID, survives restart and protects replacements', async (t) => {
  const open = await setup(t)
  const first = await open()
  const req = { name: 'sample', requestId: randomUUID(), labels: { app: 'foo', group: 'one' } }
  const created = await first.raw.createSandbox(req)
  const id = created.sandbox.metadata.id
  const replay = { ...req, requestId: req.requestId.toUpperCase(), labels: { group: 'one', app: 'foo' } }
  let header
  const again = await first.raw.createSandbox(replay, { onHeader: (h) => (header = h) })
  assert.equal(again.sandbox.metadata.id, id)
  assert.equal(header.get('openshell-replayed'), 'true')
  await assert.rejects(
    first.raw.createSandbox({ ...req, name: 'other' }),
    reason('REQUEST_ID_PAYLOAD_MISMATCH'),
  )
  await first.gateway.close()
  const second = await open()
  const result = await second.raw.createSandbox(req)
  assert.equal(result.sandbox.metadata.id, id)
  assert.equal((await second.api.get('sample')).phase, 'stopped')
  const deletion = { name: 'sample', requestId: randomUUID() }
  await second.raw.deleteSandbox(deletion)
  const other = await second.api.create({ name: 'sample' })
  assert.notEqual(other.id, id)
  assert.equal((await second.raw.deleteSandbox(deletion)).sandboxId, id)
  assert.equal((await second.api.get('sample')).id, other.id)
  await assert.rejects(second.raw.createSandbox(req), reason('REQUEST_REPLAY_UNAVAILABLE'))
})
test('request admission leaves uncertain outcomes fenced and compares optional field presence', async (t) => {
  const open = await setup(t)
  const { raw } = await open()
  const same = { name: 'default', requestId: randomUUID() }
  await assert.rejects(raw.createWorkspace(same), { code: Code.AlreadyExists })
  await assert.rejects(raw.createWorkspace(same), reason('REQUEST_OUTCOME_UNCERTAIN'))
  await raw.createWorkspace({ ...same, name: 'other' })
  const empty = { name: 'a', requestId: randomUUID() }
  await raw.createSandbox(empty)
  await assert.rejects(raw.createSandbox({ ...empty, spec: {} }), reason('REQUEST_ID_PAYLOAD_MISMATCH'))
  await assert.rejects(raw.createSandbox({ requestId: '00000000-0000-0000-0000-000000000000' }), {
    code: Code.InvalidArgument,
  })
})
test('one owner executes each mutation even with concurrent retries', async (t) => {
  const open = await setup(t)
  const { raw, api } = await open()
  const req = { requestId: randomUUID() }
  const attempts = await Promise.allSettled(Array.from({ length: 6 }, () => raw.createSandbox(req)))
  const resources = await api.listAll()
  assert.equal(resources.length, 1)
  for (const item of attempts) {
    if (item.status === 'fulfilled') assert.equal(item.value.sandbox.metadata.id, resources[0].id)
    else reason('REQUEST_OUTCOME_UNCERTAIN')(item.reason)
  }
})
test('exec IDs fence output and input replay after a confirmed exit, timeout or replacement', async (t) => {
  const open = await setup(t)
  const { raw, api } = await open()
  const { name } = await api.create({})
  const req = {
    requestId: randomUUID(),
    sandbox: name,
    command: ['sh', '-ec', 'echo once >> note; exit 124'],
  }
  const exec = (opts) => Array.fromAsync(raw.execSandbox(opts))
  assert.equal((await exec(req)).at(-1).payload.value.exitCode, 124)
  await assert.rejects(exec(req), reason('REQUEST_STREAM_UNAVAILABLE'))
  await assert.rejects(exec({ ...req, command: ['true'] }), reason('REQUEST_ID_PAYLOAD_MISMATCH'))
  assert.equal((await api.exec(name, ['cat', 'note'])).stdout.toString(), 'once\n')
  const timed = {
    ...req,
    requestId: randomUUID(),
    command: ['sleep', '3'],
    executionTimeout: { nanos: 50000000 },
  }
  assert.equal((await exec(timed)).at(-1).payload.value.timedOut, true)
  await assert.rejects(exec(timed), reason('REQUEST_OUTCOME_UNCERTAIN'))
  await api.delete(name)
  await api.create({ name })
  await assert.rejects(exec(req), reason('REQUEST_REPLAY_UNAVAILABLE'))
})
test('service receipts preserve original addresses across restart and subsequent route changes', async (t) => {
  const open = await setup(t)
  const first = await open()
  const req = { name: 'site', requestId: randomUUID(), serviceExposures: [{ targetPort: 8000 }] }
  const named = { sandbox: 'site', name: 'web', requestId: randomUUID(), targetPort: 8181 }
  const item = await first.raw.createSandbox(req)
  const route = await first.raw.exposeService(named)
  await first.gateway.close()
  const second = await open()
  const replay = await second.raw.createSandbox(req)
  const service = await second.raw.exposeService(named)
  assert.equal(replay.sandbox.metadata.id, item.sandbox.metadata.id)
  assert.equal(service.endpoint.metadata.id, route.endpoint.metadata.id)
  assert.deepEqual(replay.serviceUrls, item.serviceUrls)
  assert.equal(service.url, route.url)
  assert.deepEqual((await second.raw.getSandbox({ name: req.name })).serviceUrls, {})
  assert.equal(service.url, (await second.raw.getService(named)).url)
  assert.equal(replay.serviceUrls[''], (await second.raw.getService({ sandbox: 'site' })).url)
  const headers = { authorization: 'Bearer ' + second.gateway.token }
  assert.equal((await fetch(service.url, { headers })).status, 503)
  await second.raw.startSandbox({ name: 'site' })
  assert.equal((await fetch(service.url, { headers })).status, 502)
  await second.raw.deleteService({ sandbox: 'site', name: 'web' })
  assert.equal((await second.raw.createSandbox(req)).serviceUrls.web, undefined)
  await assert.rejects(second.raw.exposeService(named), reason('REQUEST_REPLAY_UNAVAILABLE'))
})
