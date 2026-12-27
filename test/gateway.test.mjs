import test from 'node:test'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { setTimeout as delay } from 'node:timers/promises'
import { OpenShellClient } from '@ai-openshell/sdk'
import { Code } from '@connectrpc/connect'
import { startGateway, runLocal, parsePolicy, localPolicy } from '../dist/index.js'
import { SandboxPhase } from '../dist/raw.js'

async function setup(t, options) {
  const gateway = await startGateway(options)
  t.after(gateway.close)
  const client = await OpenShellClient.connect({ gateway: gateway.url, oidcToken: gateway.token })
  return { gateway, client, api: client.sandbox, raw: client.raw }
}
const named = (name = 'default') => ({ selection: { case: 'workspace', value: name } })
async function until(check) {
  for (let i = 0; i < 100; i++) {
    if (await check()) return
    await delay(15)
  }
  assert.fail('Condition did not settle')
}

test('only authenticated callers reach the gateway', async (t) => {
  const { gateway, client, raw } = await setup(t)
  for (const oidcToken of [undefined, 'invalid']) {
    const other = await OpenShellClient.connect({ gateway: gateway.url, oidcToken })
    await assert.rejects(other.health(), { connectCode: Code.Unauthenticated })
    await assert.rejects(other.sandbox.create({ name: 'other' }), { connectCode: Code.Unauthenticated })
  }
  assert.equal((await client.health()).status, 'healthy')
  assert.equal((await raw.getGatewayInfo({})).computeDrivers[0].name, 'bubblewrap')
  await assert.rejects(raw.createWorkspace({ name: 'ops', requestId: 'x' }), { code: Code.Unimplemented })
  assert.deepEqual(await client.sandbox.listAll(), [])
  await Promise.all([gateway.close(), gateway.close()])
})
test('duplicate creates are atomic, limits apply before provisioning and deleted names get new IDs', async (t) => {
  const { api } = await setup(t, { maxSandboxes: 1 })
  const result = await Promise.allSettled([api.create({ name: 'one' }), api.create({ name: 'one' })])
  assert.deepEqual(result.map((r) => r.status).sort(), ['fulfilled', 'rejected'])
  assert.equal(result.find((r) => r.status === 'rejected').reason.code, 'already_exists')
  const item = await api.waitReady('one', 1)
  await assert.rejects(api.create({ name: 'two' }), { connectCode: Code.ResourceExhausted })
  const deletion = await api.delete('one')
  assert.equal(deletion.sandboxId, item.id)
  assert.equal((await api.delete('one', { allowMissing: true })).outcome, 'already_absent')
  assert.notEqual((await api.create({ name: 'one' })).id, item.id)
  await api.waitDeleted('one', 1, { expectedSandboxId: item.id })
})
test('workspace scoping, page query binding, stable traversal and label filters', async (t) => {
  const { api, raw } = await setup(t)
  await raw.createWorkspace({ name: 'qa', labels: { region: 'eu' } })
  assert.equal((await raw.listWorkspaces({ labelSelector: 'region=eu' })).workspaces[0].metadata.name, 'qa')
  const a = await api.create({ name: 'alpha', labels: { app: 'web' } })
  const b = await api.create({ name: 'alpha', workspace: 'qa', labels: { app: 'web', tier: 'qa' } })
  assert.notEqual(a.id, b.id)
  await api.create({ name: 'beta', workspace: 'qa', labels: { app: 'jobs' } })
  assert.deepEqual(
    (await api.listAll({ allWorkspaces: true, labelSelector: 'app=web', pageSize: 1 })).map((r) => r.id),
    [a.id, b.id],
  )
  const { nextPageToken } = await raw.listSandboxes({ workspaceScope: named('qa'), pageSize: 1 })
  assert.ok(nextPageToken)
  await assert.rejects(raw.listSandboxes({ workspaceScope: named(), pageToken: nextPageToken }), {
    code: Code.InvalidArgument,
  })
  await assert.rejects(raw.deleteWorkspace({ name: 'qa' }), { code: Code.FailedPrecondition })
  await api.delete('alpha', { workspace: 'qa' })
  const page = await raw.listSandboxes({ workspaceScope: named('qa'), pageToken: nextPageToken })
  assert.equal(page.sandboxes[0].metadata.name, 'beta')
  await api.delete('beta', { workspace: 'qa' })
  await raw.deleteWorkspace({ name: 'qa' })
  await assert.rejects(api.listAll({ workspace: 'qa' }), { code: 'not_found' })
  assert.equal((await api.get('alpha')).id, a.id)
})
test('templates retain provenance and supply environment defaults', async (t) => {
  const { api, client } = await setup(t)
  const templates = client.sandboxTemplates
  await templates.create({
    metadata: { name: 'worker', labels: { x: 'yes' } },
    spec: { workload: { image: 'local', environment: { MESSAGE: 'hello' } } },
  })
  assert.equal((await templates.listAll({ labelSelector: 'x=yes' })).length, 1)
  const item = await api.createFromTemplate({ workloadTemplate: 'worker' })
  await templates.delete('worker')
  assert.equal(item.createdFromWorkloadTemplate.name, 'worker')
  const result = await api.exec(item.name, ['printenv', 'MESSAGE'])
  assert.equal(result.stdout.toString(), 'hello\n')
  assert.equal(
    (
      await api.exec(item.name, ['printenv', 'MESSAGE'], { environment: { MESSAGE: 'override' } })
    ).stdout.toString(),
    'override\n',
  )
})
test('raw stop and start preserve workspace files and reset private tmpfs', async (t) => {
  const { api, raw } = await setup(t)
  const item = await api.create({ name: 'cycle' })
  const target = { name: item.name, workspaceScope: named() }
  assert.equal((await api.exec(item.name, ['sh', '-c', 'echo ok > here; touch /tmp/value'])).exitCode, 0)
  assert.equal((await raw.stopSandbox(target)).sandbox.status.phase, SandboxPhase.STOPPED)
  await assert.rejects(api.exec(item.name, ['true']), { connectCode: Code.FailedPrecondition })
  assert.equal((await raw.startSandbox(target)).sandbox.status.phase, SandboxPhase.READY)
  const result = await api.exec(item.name, ['sh', '-c', 'cat here && test ! -e /tmp/value'])
  assert.equal(result.exitCode, 0)
  assert.equal(result.stdout.toString(), 'ok\n')
  await api.delete(item.name)
  const other = await api.create({ name: 'cycle' })
  assert.equal((await api.exec(other.name, ['test', '!', '-e', 'here'])).exitCode, 0)
})
test('large binary stdin round trips, stderr stays separate, argv remains literal', async (t) => {
  const { api } = await setup(t)
  const { name } = await api.create({})
  const stdin = randomBytes(1024 * 1024 + 7)
  const result = await api.exec(name, ['sh', '-c', 'cat; printf %s "$1" >&2; exit 37', 'sh', "a ' $HOME *"], {
    stdin,
  })
  assert.equal(result.exitCode, 37)
  assert.deepEqual(result.stdout, stdin)
  assert.equal(result.stderr.toString(), "a ' $HOME *")
  assert.equal((await api.exec(name, ['no-such-tool'])).exitCode, 127)
  assert.equal((await api.exec(name, ['true'], { stdin })).exitCode, 0)
})
test('interactive stdin EOF drains output and allocates a terminal on request', async (t) => {
  const { api } = await setup(t)
  const { name } = await api.create({})
  for (const tty of [false, true]) {
    const s = await api.execInteractive(name, tty ? ['stty', 'size'] : ['cat'], {
      tty,
      rows: 41,
      cols: 81,
      timeoutSecs: 3,
    })
    if (!tty) s.write(Buffer.from('hello'))
    s.closeInput()
    const chunks = []
    for await (const e of s.output) if (!('type' in e)) chunks.push(e.data)
    assert.equal(await s.done, 0)
    assert.equal(Buffer.concat(chunks).toString().trim(), tty ? '41 81' : 'hello')
  }
})
test('timeout and cancellation terminate commands and leave the sandbox ready', async (t) => {
  const { api, raw } = await setup(t)
  const { name } = await api.create({})
  const events = await Array.fromAsync(
    raw.execSandbox({
      sandbox: name,
      workspaceScope: named(),
      command: ['sh', '-c', 'sleep .4; touch expired'],
      executionTimeout: { nanos: 50000000 },
    }),
  )
  assert.equal(events.at(-1).payload.value.timedOut, true)
  assert.equal(events.at(-1).payload.value.exitCode, 124)
  const session = await api.execInteractive(name, ['sh', '-c', 'echo start; sleep .4; touch cancelled'], {
    tty: false,
  })
  for await (const event of session.output) {
    assert.equal(event.data.toString(), 'start\n')
    session.cancel()
    break
  }
  await assert.rejects(session.done)
  await delay(520)
  assert.equal((await api.exec(name, ['sh', '-c', 'test ! -e expired && test ! -e cancelled'])).exitCode, 0)
})
test('main process captures exit status and log levels, then can be restarted', async (t) => {
  const { api, raw } = await setup(t)
  const { name } = await api.create({ command: ['sh', '-c', 'echo note; echo oops >&2; exit 13'] })
  await until(async () => (await api.get(name)).phase === 'completed')
  assert.equal((await api.get(name)).exitCode, 13)
  const logs = await raw.getSandboxLogs({
    workspaceScope: named(),
    sandbox: name,
    sources: ['sandbox'],
    minLevel: 'ERROR',
  })
  assert.deepEqual(
    logs.logs.map((l) => l.message),
    ['oops\n'],
  )
  await raw.startSandbox({ workspaceScope: named(), name })
  await until(async () => (await api.get(name)).phase === 'completed')
  assert.equal((await raw.getSandboxLogs({ sandbox: name, sources: ['sandbox'] })).logs.length, 4)
})
test('watch cursors replay newer records and reject another sandbox generation', async (t) => {
  const { api } = await setup(t)
  const { name } = await api.create({})
  async function next(opts) {
    for await (const e of api.watchLogs(name, { signal: AbortSignal.timeout(2000), ...opts })) return e
  }
  const first = await next({ logTailLines: 1 })
  assert.equal(first.line.message, 'Sandbox ready')
  await api.exec(name, ['true'])
  const event = await next({ resumeAfterCursor: first.cursor })
  assert.equal(event.line.message, 'Exec started')
  assert.ok(event.cursor > first.cursor)
  await api.delete(name)
  await api.create({ name })
  await assert.rejects(next({ resumeAfterCursor: first.cursor }), { connectCode: Code.OutOfRange })
})
test('settings and policy revisions expose optimistic concurrency', async (t) => {
  const { api, raw } = await setup(t)
  const item = await api.create({})
  const { name } = item
  const config = await api.getConfig(name)
  assert.match(config.policyHash, /^[a-f0-9]{64}$/)
  await api.setSetting(name, 'ocsf_json_enabled', { value: { case: 'boolValue', value: true } })
  assert.equal((await api.getConfig(name)).settings.ocsf_json_enabled.value.value.value, true)
  await assert.rejects(
    api.setPolicy(name, localPolicy(), { expectedResourceVersion: item.resourceVersion }),
    { code: 'aborted' },
  )
  assert.equal((await api.setPolicy(name, localPolicy(), { wait: true })).policyHash, config.policyHash)
  await assert.rejects(api.setPolicy(name, { version: 1, filesystem: { readOnly: ['/sandbox'] } }), {
    connectCode: Code.FailedPrecondition,
  })
  assert.equal((await raw.listSandboxPolicies({ sandbox: name })).revisions[0].policyHash, config.policyHash)
})
test('local policy rejects unsupported capabilities and malformed requests before creating state', async (t) => {
  const { api } = await setup(t)
  for (const options of [
    { name: '../bad' },
    { image: 'ubuntu' },
    { gpu: true },
    { providers: ['provider'] },
    { policy: { version: 1, filesystem: { readWrite: ['/etc'] } } },
    { policy: { version: 1, filesystem: {}, networkPolicies: { web: {} } } },
    { policy: { version: 1, filesystem: {}, landlock: { compatibility: 'hard_requirement' } } },
  ]) {
    await assert.rejects(api.create(options))
  }
  assert.throws(() => parsePolicy('version: 1\nunknown_key: hi'))
  assert.throws(() =>
    localPolicy(parsePolicy('version: 1\nfilesystem: { read_only: [/sandbox], read_write: [/sandbox] }')),
  )
  assert.equal((await api.listAll()).length, 0)
})
test('namespace boundaries, environment, tmpfs and read-only workspace policy', async () => {
  const policy = parsePolicy('version: 1\nfilesystem:\n  read_only: [/sandbox]\n  read_write: [/tmp]')
  process.env.SANDBOX_TEST_SENTINEL = 'host-only'
  try {
    const result = await runLocal(
      [
        'sh',
        '-ec',
        [
          'test "$(pwd)" = /sandbox',
          'test -z "$SANDBOX_TEST_SENTINEL"',
          'test ! -e /home',
          'test ! -e /etc',
          'test ! -e /run',
          'test ! -w /sandbox',
          'test ! -w /usr/bin',
          'touch /tmp/scratch',
          'grep -q "lo:" /proc/net/dev',
          'test "$(grep -c : /proc/net/dev)" -eq 1',
          'grep -Eq "^CapEff:[[:space:]]*0+$" /proc/self/status',
          'printf ok',
        ].join('\n'),
      ],
      { policy },
    )
    assert.equal(result.exitCode, 0, result.stderr.toString())
    assert.equal(result.stdout.toString(), 'ok')
  } finally {
    delete process.env.SANDBOX_TEST_SENTINEL
  }
})
test('login shell runs the workspace profile only when requested', async (t) => {
  const { api } = await setup(t)
  const { name } = await api.create({})
  await api.exec(name, ['sh', '-c', 'echo "export READ_PROFILE=yes" > .bash_profile'])
  const cmd = ['printenv', 'READ_PROFILE']
  assert.equal((await api.exec(name, cmd)).stdout.toString(), 'yes\n')
  assert.equal((await api.exec(name, cmd, { noLoginShell: true })).exitCode, 1)
})
test('terminal resize is applied before the next input record', async (t) => {
  const { api } = await setup(t)
  const { name } = await api.create({})
  const session = await api.execInteractive(name, ['sh', '-c', 'echo ready; read answer; stty size'], {
    tty: true,
    timeoutSecs: 3,
  })
  let text = '',
    sent = false
  for await (const e of session.output) {
    if ('type' in e) continue
    text += e.data.toString()
    if (!sent && text.includes('ready')) {
      sent = true
      session.resize(92, 37)
      session.write(Buffer.from('ok\n'))
      session.closeInput()
    }
  }
  assert.equal(await session.done, 0)
  assert.match(text, /37 92/)
})
test('deletion reclaims directories with restrictive permissions and ignores symbolic links', async (t) => {
  const { api } = await setup(t)
  const { name } = await api.create({})
  const result = await api.exec(name, [
    'sh',
    '-ec',
    'mkdir -p a/b; touch a/b/file; ln -s /tmp a/b/link; chmod 000 a/b a',
  ])
  assert.equal(result.exitCode, 0)
  assert.equal((await api.delete(name)).outcome, 'completed')
})
test('pagination follows creation order and normalizes upstream equality filters', async (t) => {
  const { api, raw } = await setup(t)
  for (const name of ['z-last', 'a-first']) await api.create({ name, labels: { empty: '', app: 'x=y' } })
  const page = await raw.listSandboxes({ labelSelector: 'empty=, app = x=y,', pageSize: 1 })
  assert.equal(page.sandboxes[0].metadata.name, 'z-last')
  const next = await raw.listSandboxes({ labelSelector: 'app=x=y,empty=', pageToken: page.nextPageToken })
  assert.equal(next.sandboxes[0].metadata.name, 'a-first')
})
