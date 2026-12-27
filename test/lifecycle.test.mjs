import { test } from 'node:test'
import assert from 'node:assert/strict'
import { setTimeout as delay } from 'node:timers/promises'
import { createClient, Code } from '@connectrpc/connect'
import { startGateway, OpenShellClient } from '../dist/index.js'
import { SandboxUpdates } from '../dist/raw.js'

async function setup(t) {
  const server = await startGateway()
  t.after(server.close)
  const client = await OpenShellClient.connect({ gateway: server.url, oidcToken: server.token })
  return {
    api: client.sandbox,
    templates: client.sandboxTemplates,
    raw: client.raw,
    updates: createClient(SandboxUpdates, client.transport),
  }
}
async function until(fn) {
  for (let i = 0; i < 100; i++) {
    const found = await fn()
    if (found) return found
    await delay(20)
  }
  assert.fail('Expected lifecycle phase')
}
test('only stopped resources at the expected version accept workload replacements', async (t) => {
  const { api, raw, templates, updates } = await setup(t)
  await templates.create({
    metadata: { name: 'base' },
    spec: { workload: { environment: { COLOR: 'blue' } } },
  })
  const created = await api.createFromTemplate({ workloadTemplate: 'base', labels: { a: '1' } })
  const { name } = created
  const req = {
    name,
    labels: { values: { b: '2' } },
    environment: { values: { COLOR: 'red' } },
    expectedResourceVersion: BigInt(created.resourceVersion),
  }
  await assert.rejects(updates.updateSandbox(req), { code: Code.FailedPrecondition })
  await raw.stopSandbox({ name })
  await assert.rejects(updates.updateSandbox(req), { code: Code.Aborted })
  req.expectedResourceVersion = BigInt((await api.get(name)).resourceVersion)
  await assert.rejects(
    updates.updateSandbox({ ...req, annotations: { values: { 'openshell.ai/sandbox-id': 'reserved' } } }),
    { code: Code.InvalidArgument },
  )
  const { sandbox } = await updates.updateSandbox(req)
  assert.deepEqual(sandbox.metadata.labels, { b: '2' })
  assert.equal(sandbox.metadata.resourceVersion, req.expectedResourceVersion + 1n)
  await raw.startSandbox({ name })
  assert.equal((await api.exec(name, ['printenv', 'COLOR'])).stdout.toString(), 'red\n')
  const stopped = await raw.stopSandbox({ name })
  await updates.updateSandbox({
    name,
    expectedResourceVersion: stopped.sandbox.metadata.resourceVersion,
    environment: { values: {} },
    labels: { values: {} },
  })
  await raw.startSandbox({ name })
  assert.equal((await api.exec(name, ['printenv', 'COLOR'])).stdout.toString(), 'blue\n')
  assert.deepEqual((await api.get(name)).labels, {})
})
test('on-failure restarts once and retains workspace state after a successful retry', async (t) => {
  const { api, raw } = await setup(t)
  const { name } = await api.create({
    command: ['sh', '-c', 'if ! test -e retried; then touch retried; exit 17; fi; exit 0'],
    restartPolicy: 'on-failure',
  })
  await until(async () => (await api.get(name)).phase === 'completed')
  const { sandbox } = await raw.getSandbox({ name })
  assert.equal(sandbox.status.restartCount, 1)
  assert.equal(sandbox.status.exitCode, 0)
  assert.equal(sandbox.status.nextRestartTime, undefined)
})
test('operator stop and delete cancel pending automatic restarts', async (t) => {
  const { api, raw } = await setup(t)
  const first = await api.create({ command: ['true'], restartPolicy: 'always' })
  const second = await api.create({ command: ['false'], restartPolicy: 'on-failure' })
  for (const { name } of [first, second]) {
    await until(async () => {
      const status = (await raw.getSandbox({ name })).sandbox.status
      return status.restartCount === 2 && status.nextRestartTime
    })
  }
  await raw.stopSandbox({ name: first.name })
  await api.delete(second.name)
  await delay(1150)
  assert.equal((await api.get(first.name)).phase, 'stopped')
  await assert.rejects(api.get(second.name), { code: 'not_found' })
})
test(
  'suspend freezes the whole workload, preserves memory and permits stop while frozen',
  { timeout: 12000 },
  async (t) => {
    const { raw, api } = await setup(t)
    const name = 'counter'
    const code =
      "const fs=require('fs');const id=require('crypto').randomUUID();let n=0;setInterval(()=>{fs.writeFileSync('next',id+' '+(++n));fs.renameSync('next','counter')},15)"
    await api.create({ name, command: ['node', '-e', code] })
    await until(async () => !(await api.exec(name, ['test', '-f', 'counter'])).exitCode)
    const { sandbox } = await raw.getSandbox({ name })
    const instance = sandbox.status.mainProcessInstanceId
    const poll = await api.execInteractive(name, ['sh', '-c', 'echo watching; read x; cat counter'], {
      tty: false,
    })
    const output = poll.output[Symbol.asyncIterator]()
    assert.equal((await output.next()).value.data.toString(), 'watching\n')
    try {
      await raw.suspendSandbox({ name })
    } catch (error) {
      if (!error.message.includes('delegated cgroup')) throw error
      poll.cancel()
      await poll.done.catch(() => {})
      t.skip('Requires delegated cgroup v2 freezer')
      return
    }
    await raw.suspendSandbox({ name })
    assert.equal((await api.get(name)).phase, 'suspended')
    await assert.rejects(raw.startSandbox({ name }), { code: Code.FailedPrecondition })
    await assert.rejects(api.exec(name, ['true']), { connectCode: Code.FailedPrecondition })
    poll.write(Buffer.from('resume\n'))
    const reply = output.next()
    assert.equal(await Promise.race([reply, delay(250, 'frozen')]), 'frozen')
    await raw.resumeSandbox({ name })
    const [id, n] = (await reply).value.data.toString().split(' ')
    await poll.done
    assert.equal((await raw.getSandbox({ name })).sandbox.status.mainProcessInstanceId, instance)
    await delay(100)
    const [same, m] = (await api.exec(name, ['cat', 'counter'])).stdout.toString().split(' ')
    assert.equal(same, id)
    assert.ok(Number(m) > Number(n))
    await raw.suspendSandbox({ name })
    await raw.stopSandbox({ name })
    assert.equal((await api.get(name)).phase, 'stopped')
    await raw.startSandbox({ name })
    await raw.suspendSandbox({ name })
    await raw.deleteSandbox({ name })
    assert.deepEqual(await api.listAll(), [])
  },
)
