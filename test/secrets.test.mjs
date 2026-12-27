import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { randomUUID, randomBytes } from 'node:crypto'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { Code } from '@connectrpc/connect'
import { startGateway, OpenShellClient } from '../dist/index.js'
import { WorkspaceRole, DeletionOutcome } from '../dist/raw.js'

const scope = (name) => ({ selection: { case: 'workspace', value: name } })
const name = 'test-secret'
const value = 'fixture-' + randomUUID() + '\n'
const text = (item) => JSON.stringify(item, (_, v) => (typeof v === 'bigint' ? String(v) : v))
async function durable(t) {
  const dir = await mkdtemp(join(tmpdir(), 'osts-vault-'))
  t.after(() => rm(dir, { recursive: true, force: true }))
  return { stateDir: dir, vaultKey: randomBytes(32) }
}
async function setup(t, options = {}) {
  const events = []
  const users = { writer: randomBytes(32).toString('hex'), reader: randomBytes(32).toString('hex') }
  const gateway = await startGateway({ users, onCredentialAudit: (event) => events.push(event), ...options })
  t.after(gateway.close)
  const connect = (oidcToken) => OpenShellClient.connect({ gateway: gateway.url, oidcToken })
  const client = await connect(gateway.token)
  return {
    gateway,
    client,
    raw: client.raw,
    writer: (await connect(users.writer)).raw,
    reader: (await connect(users.reader)).raw,
    events,
  }
}
test('secret metadata remains workspace-scoped and separate from workloads, values and audit events', async (t) => {
  const { raw, client, writer, reader, events } = await setup(t, {
    enableSecretReveal: true,
    enableSecretEndpointUpdates: true,
  })
  await raw.addWorkspaceMember({ principalSubject: 'writer', role: WorkspaceRole.ADMIN })
  await raw.addWorkspaceMember({ principalSubject: 'reader', role: WorkspaceRole.USER })
  const create = {
    name,
    value,
    description: 'test metadata',
    labels: { 'app.dev/key': 'yes' },
    refreshUse: {
      allowedEndpoints: ['https://AUTH.example:443', 'http://[::1]:9000/token', 'https://auth.example/'],
    },
  }
  await assert.rejects(reader.createSecret(create), { code: Code.PermissionDenied })
  const { secret } = await writer.createSecret(create)
  assert.deepEqual(secret.refreshUse.allowedEndpoints, ['http://[::1]:9000/token', 'https://auth.example/'])
  const { secrets } = await reader.listSecrets({ labelSelector: 'app.dev/key=yes' })
  assert.deepEqual(secrets, [secret])
  assert.deepEqual((await reader.getSecret({ name })).secret, secret)
  assert.equal(text(secret).includes(value.trim()), false)
  await assert.rejects(reader.updateSecret({ name, description: 'test' }), { code: Code.PermissionDenied })
  await assert.rejects(reader.deleteSecret({ name }), { code: Code.PermissionDenied })
  await assert.rejects(raw.revealSecret({ name }), { code: Code.PermissionDenied })
  await assert.rejects(writer.revealSecret({ name }), { code: Code.PermissionDenied })
  await assert.rejects(
    raw.setSecretRefreshUse({
      name,
      refreshUse: {},
      expectedId: secret.metadata.id,
      expectedResourceVersion: 1n,
    }),
    { code: Code.PermissionDenied },
  )
  await raw.createWorkspace({ name: 'shared' })
  const workspaceScope = scope('shared')
  await raw.createSecret({ name, value: 'other', workspaceScope })
  await assert.rejects(reader.getSecret({ name, workspaceScope }), { code: Code.PermissionDenied })
  await assert.rejects(raw.deleteWorkspace({ name: 'shared' }), { code: Code.FailedPrecondition })
  await raw.deleteSecret({ name, workspaceScope })
  await raw.deleteWorkspace({ name: 'shared' })
  const box = await client.sandbox.create({})
  const env = await client.sandbox.exec(box.name, ['env'])
  assert.equal(env.stdout.toString().includes(value.trim()), false)
  assert.equal(text(events).includes(value.trim()), false)
  assert.ok(events.some((e) => e.method === 'RevealSecret' && e.outcome === 'failure'))
  assert.ok(
    events.some((e) => e.method === 'CreateSecret' && e.subject === 'writer' && e.outcome === 'success'),
  )
})
test('secret field presence, optimistic updates, pagination and deletion outcomes', async (t) => {
  const { raw } = await setup(t)
  const { secret } = await raw.createSecret({ name, value, description: 'first', labels: { key: 'v' } })
  await assert.rejects(raw.createSecret({ name, value }), { code: Code.AlreadyExists })
  assert.deepEqual((await raw.updateSecret({ name })).secret, secret)
  const updated = (await raw.updateSecret({ name, description: '', labels: {}, expectedResourceVersion: 1n }))
    .secret
  assert.equal(updated.description, '')
  assert.deepEqual(updated.metadata.labels, {})
  assert.deepEqual(updated.valueUpdateTime, secret.valueUpdateTime)
  assert.equal(updated.metadata.resourceVersion, 2n)
  await assert.rejects(raw.updateSecret({ name, value: 'stale', expectedResourceVersion: 1n }), {
    code: Code.FailedPrecondition,
  })
  await assert.rejects(raw.updateSecret({ name, description: 'stale', expectedResourceVersion: 0n }), {
    code: Code.FailedPrecondition,
  })
  await assert.rejects(raw.updateSecret({ name, value: '' }), { code: Code.InvalidArgument })
  await raw.createSecret({ name: 'second', value })
  const page = await raw.listSecrets({ pageSize: 1 })
  assert.ok(page.nextPageToken)
  const after = await raw.listSecrets({ pageToken: page.nextPageToken })
  assert.deepEqual([...page.secrets, ...after.secrets].map((s) => s.metadata.name).sort(), ['second', name])
  await assert.rejects(
    raw.listSecrets({ workspaceScope: { selection: { case: 'allWorkspaces', value: {} } } }),
    { code: Code.InvalidArgument },
  )
  assert.equal((await raw.deleteSecret({ name })).outcome, DeletionOutcome.COMPLETED)
  assert.equal((await raw.deleteSecret({ name, allowMissing: true })).outcome, DeletionOutcome.ALREADY_ABSENT)
  await assert.rejects(raw.getSecret({ name }), { code: Code.NotFound })
})
test('validation rejects malformed or oversized fields before publishing a secret', async (t) => {
  const { raw } = await setup(t)
  for (const fields of [
    { name: 'bad name' },
    { value: '' },
    { value: 'x'.repeat(8193) },
    { description: 'ä'.repeat(513) },
    { labels: { key: '@' } },
    ...[
      [],
      ['http://example.org'],
      ['https://example.com?'],
      ['https://user:pw@example.org'],
      ['https://example.org/#frag'],
      ['https://example.org/a^b'],
      Array(17).fill('https://test.local'),
    ].map((allowedEndpoints) => ({ refreshUse: { allowedEndpoints } })),
  ])
    await assert.rejects(raw.createSecret({ name, value, ...fields }), { code: Code.InvalidArgument })
  assert.deepEqual((await raw.listSecrets({})).secrets, [])
})
test('protected state requires an independent key, survives restarts and detects changed records', async (t) => {
  const options = await durable(t)
  const first = await setup(t, { stateDir: options.stateDir })
  await assert.rejects(first.raw.createSecret({ name, value }), { code: Code.FailedPrecondition })
  await first.gateway.close()
  const second = await setup(t, options)
  const req = { name, value, requestId: randomUUID() }
  const { secret } = await second.raw.createSecret(req)
  await second.gateway.close()
  const path = join(options.stateDir, 'gateway.sqlite')
  const data = await readFile(path)
  assert.equal(data.includes(value.trim()), false)
  assert.equal(data.includes(options.vaultKey), false)
  await assert.rejects(startGateway({ stateDir: options.stateDir }), /vault key/)
  await assert.rejects(startGateway({ ...options, vaultKey: randomBytes(32) }), /vault key/)
  const third = await setup(t, options)
  let headers
  assert.deepEqual((await third.raw.createSecret(req, { onHeader: (h) => (headers = h) })).secret, secret)
  assert.equal(headers.get('openshell-replayed'), 'true')
  await assert.rejects(third.raw.createSecret({ ...req, value: 'changed' }), /REQUEST_ID_PAYLOAD_MISMATCH/)
  const update = { name, value: 'rotated-' + randomUUID(), requestId: randomUUID() }
  const result = await third.raw.updateSecret(update)
  assert.equal(result.secret.metadata.resourceVersion, 2n)
  assert.deepEqual(await third.raw.updateSecret(update), result)
  await assert.rejects(third.raw.createSecret(req), /REQUEST_REPLAY_UNAVAILABLE/)
  await third.gateway.close()
  assert.equal((await readFile(path)).includes(update.value), false)
  const db = new DatabaseSync(path)
  try {
    const record = db.prepare("SELECT extra FROM resources WHERE bucket='secret'").get().extra
    record[record.length - 1] ^= 1
    db.prepare("UPDATE resources SET extra=? WHERE bucket='secret'").run(record)
  } finally {
    db.close()
  }
  await assert.rejects(startGateway(options), /integrity check/)
})
