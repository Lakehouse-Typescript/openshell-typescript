import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm, chmod, symlink, writeFile, readFile, readdir } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { once } from 'node:events'
import { spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { startGateway, OpenShellClient } from '../dist/index.js'
import { Code } from '@connectrpc/connect'

async function directory(t) {
  const path = await mkdtemp(join(tmpdir(), 'osts-state-'))
  t.after(() => rm(path, { recursive: true, force: true }))
  return path
}
async function setup(t, stateDir, options = {}) {
  const gateway = await startGateway({ stateDir, ...options })
  t.after(gateway.close)
  const client = await OpenShellClient.connect({ gateway: gateway.url, oidcToken: gateway.token })
  return { gateway, client, api: client.sandbox, raw: client.raw }
}
test('durable gateway holds a single writer and restores metadata, workspace files, settings and templates', async (t) => {
  const dir = await directory(t)
  const first = await setup(t, dir)
  await assert.rejects(startGateway({ stateDir: dir }), /already in use/)
  const ws = { workspace: 'team' }
  const { workspace } = await first.raw.createWorkspace({ name: 'team', labels: { app: 'core' } })
  await first.client.sandboxTemplates.create(
    { metadata: { name: 'job' }, spec: { workload: { environment: { GREETING: 'hello' } } } },
    ws,
  )
  const item = await first.api.createFromTemplate({ ...ws, name: 'sample', workloadTemplate: 'job' })
  await first.api.setSetting(
    item.name,
    'key',
    { value: { case: 'intValue', value: 987654321012345678n } },
    ws,
  )
  await first.api.exec(item.name, ['sh', '-ec', 'echo content > note; touch /tmp/transient'], ws)
  let cursor
  for await (const event of first.api.watchLogs(item.name, {
    ...ws,
    logTailLines: 1,
    signal: AbortSignal.timeout(3000),
  })) {
    cursor = event.cursor
    break
  }
  await first.gateway.close()
  const second = await setup(t, dir)
  assert.equal((await second.raw.getWorkspace({ name: 'team' })).workspace.metadata.id, workspace.metadata.id)
  assert.equal((await second.client.sandboxTemplates.get('job', ws)).metadata.name, 'job')
  const recovered = await second.api.get(item.name, ws)
  assert.equal(recovered.id, item.id)
  assert.equal(recovered.phase, 'stopped')
  assert.equal(recovered.createdFromWorkloadTemplate.name, 'job')
  assert.equal(
    (await second.api.getConfig(item.name, ws)).settings.key.value.value.value,
    987654321012345678n,
  )
  await assert.rejects(
    second.api
      .watchLogs(item.name, { ...ws, resumeAfterCursor: cursor, signal: AbortSignal.timeout(2000) })
      .next(),
    { connectCode: Code.OutOfRange },
  )
  await second.raw.startSandbox({
    name: item.name,
    workspaceScope: { selection: { case: 'workspace', value: 'team' } },
  })
  const result = await second.api.exec(
    item.name,
    ['sh', '-ec', 'test ! -f /tmp/transient; echo "$GREETING"; cat note'],
    ws,
  )
  assert.equal(result.stdout.toString(), 'hello\ncontent\n')
  await second.api.delete(item.name, ws)
  await second.client.sandboxTemplates.delete('job', ws)
  await second.raw.deleteWorkspace({ name: 'team' })
  await second.gateway.close()
  const third = await setup(t, dir)
  assert.deepEqual(
    (await third.raw.listWorkspaces({})).workspaces.map((w) => w.metadata.name),
    ['default'],
  )
  assert.deepEqual(await readdir(join(dir, 'sandboxes')), [])
})
test(
  'recovery after SIGKILL keeps the workspace and never reruns commands',
  { timeout: 15000 },
  async (t) => {
    const stateDir = await directory(t)
    const token = randomBytes(32).toString('hex')
    const child = spawn(
      process.execPath,
      ['dist/cli.js', 'gateway', 'start', '--port', '0', '--state-dir', stateDir],
      { env: { ...process.env, OPENSHELL_TOKEN: token }, stdio: ['ignore', 'pipe', 'inherit'] },
    )
    const end = once(child, 'exit')
    t.after(async () => {
      child.kill('SIGKILL')
      await end
    })
    const [url] = await once(child.stdout, 'data', { signal: AbortSignal.timeout(5000) })
    const client = await OpenShellClient.connect({ gateway: url.toString().trim(), oidcToken: token })
    const item = await client.sandbox.create({ command: ['sh', '-ec', 'echo launched >> count; sleep 120'] })
    assert.equal(
      (
        await client.sandbox.exec(item.name, ['sh', '-c', 'until test -s count; do sleep .02; done'], {
          timeoutSecs: 3,
        })
      ).exitCode,
      0,
    )
    child.kill('SIGKILL')
    await end
    const second = await setup(t, stateDir)
    assert.equal((await second.api.get(item.name)).phase, 'stopped')
    assert.equal(await readFile(join(stateDir, 'sandboxes', item.id, 'count'), 'utf8'), 'launched\n')
  },
)
test('private directory guard preserves unrelated data and refuses symlinks', async (t) => {
  const dir = await directory(t)
  await chmod(dir, 0o755)
  await assert.rejects(startGateway({ stateDir: dir }), /private/)
  await chmod(dir, 0o700)
  await writeFile(join(dir, 'file'), 'untouched')
  await assert.rejects(startGateway({ stateDir: dir }), /dedicated/)
  assert.equal(await readFile(join(dir, 'file'), 'utf8'), 'untouched')
  const dir2 = await directory(t)
  await symlink(dir, join(dir2, 'sandboxes'))
  await assert.rejects(startGateway({ stateDir: dir2 }), /dedicated/)
})
