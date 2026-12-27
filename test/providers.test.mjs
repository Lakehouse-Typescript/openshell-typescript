import { test } from 'node:test'
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { chmod, link, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Code } from '@connectrpc/connect'
import { OpenShellClient, startGateway } from '../dist/index.js'
import { readVaultKey } from '../dist/credential-cli.js'
import { WorkspaceRole } from '../dist/raw.js'

const scope = (value) => ({ selection: { case: 'workspace', value } })
const workspaceScope = scope('default')
const name = 'demo'
const profile = {
  id: 'example',
  displayName: 'Example',
  credentials: [{ name: 'token', envVars: ['TOKEN', 'ALIAS'], required: true }],
  endpoints: [{ host: 'example.org', port: 443 }],
  binaries: [{ path: '/usr/bin/curl' }],
}
const value = randomUUID()
const provider = {
  metadata: { name, labels: { purpose: 'test' } },
  type: profile.id,
  credentials: { TOKEN: value },
  config: { MODE: 'demo' },
}
const select = { workspaceScope, name, credentialKeys: ['TOKEN'] }
async function temp(t) {
  const dir = await mkdtemp(join(tmpdir(), 'osts-provider-'))
  t.after(() => rm(dir, { force: true, recursive: true }))
  return dir
}
async function setup(t, options = {}) {
  const events = []
  const server = await startGateway({ ...options, onCredentialAudit: (e) => events.push(e) })
  t.after(server.close)
  const connect = async (oidcToken) =>
    (
      await OpenShellClient.connect({
        gateway: server.url,
        oidcToken,
        ...(options.mtls
          ? { caCert: options.mtls.ca, clientCert: options.mtls.cert, clientKey: options.mtls.key }
          : {}),
      })
    ).raw
  return { server, events, raw: await connect(server.token), connect }
}
test('vault key files require private ownership and separate storage', async (t) => {
  const dir = await temp(t),
    file = join(dir, 'key'),
    key = randomBytes(32)
  await writeFile(file, key, { mode: 0o600 })
  assert.deepEqual(await readVaultKey(file), key)
  await assert.rejects(readVaultKey(file, dir), /separately/)
  await chmod(file, 0o644)
  await assert.rejects(readVaultKey(file), /private/)
  await chmod(file, 0o600)
  const alias = join(dir, 'alias')
  await symlink(file, alias)
  await assert.rejects(readVaultKey(alias), { code: 'ELOOP' })
  await link(file, join(dir, 'second'))
  await assert.rejects(readVaultKey(file), /singly linked/)
  await assert.rejects(startGateway({ vaultKey: randomBytes(31) }), /32-byte/)
})
test('provider profiles lint and import atomically, page both scopes and require versioned changes', async (t) => {
  const { raw } = await setup(t)
  assert.equal((await raw.lintProviderProfiles({ profiles: [{ profile }] })).valid, true)
  const malformed = { profile: { ...profile, id: 'bad', binaries: [] } }
  const mixed = { profiles: [{ profile }, malformed] }
  assert.equal((await raw.importProviderProfiles(mixed)).imported, false)
  assert.equal((await raw.listProviderProfiles({})).profiles.length, 0)
  assert.equal((await raw.importProviderProfiles({ profiles: [{ profile }, { profile }] })).imported, false)
  assert.equal((await raw.importProviderProfiles({ profiles: [{ profile }] })).imported, true)
  const req = { profiles: [{ profile: { ...profile, displayName: 'Workspace' } }], workspaceScope }
  assert.equal((await raw.importProviderProfiles(req)).imported, true)
  assert.equal((await raw.importProviderProfiles(req)).imported, false)
  const first = await raw.listProviderProfiles({ workspaceScope, pageSize: 1 })
  assert.equal(first.profiles[0].scope, 'platform')
  await assert.rejects(raw.listProviderProfiles({ pageToken: first.nextPageToken }), {
    code: Code.InvalidArgument,
  })
  const second = await raw.listProviderProfiles({ workspaceScope, pageToken: first.nextPageToken })
  assert.equal(second.profiles[0].scope, 'workspace')
  const ref = { id: profile.id, workspaceScope }
  assert.equal((await raw.getProviderProfile(ref)).profile.displayName, 'Workspace')
  assert.equal((await raw.updateProviderProfiles({ ...ref, profile: { profile } })).updated, false)
  const update = { ...ref, profile: { profile }, expectedResourceVersion: 1n }
  assert.equal((await raw.updateProviderProfiles(update)).profile.resourceVersion, 2n)
  await assert.rejects(raw.updateProviderProfiles(update), { code: Code.Aborted })
  await raw.deleteProviderProfile(ref)
  assert.equal((await raw.getProviderProfile(ref)).profile.scope, 'platform')
})
test('workspace roles protect provider data and global profile writes', async (t) => {
  const users = { admin: randomUUID(), reader: randomUUID() }
  const { raw, connect, events } = await setup(t, { users })
  await raw.addWorkspaceMember({ principalSubject: 'admin', role: WorkspaceRole.ADMIN })
  await raw.addWorkspaceMember({ principalSubject: 'reader', role: WorkspaceRole.USER })
  const admin = await connect(users.admin),
    reader = await connect(users.reader)
  await assert.rejects(admin.importProviderProfiles({ profiles: [{ profile }] }), {
    code: Code.PermissionDenied,
  })
  await admin.importProviderProfiles({ workspaceScope, profiles: [{ profile }] })
  const req = { workspaceScope, provider: { ...provider, profileWorkspace: 'default' } }
  await assert.rejects(reader.createProvider(req), { code: Code.PermissionDenied })
  await assert.rejects(admin.createProvider({ provider }), { code: Code.InvalidArgument })
  const result = await admin.createProvider(req)
  assert.deepEqual(result.provider.credentials, { TOKEN: 'REDACTED' })
  assert.deepEqual((await reader.listProviders({ labelSelector: 'purpose=test' })).providers, [
    result.provider,
  ])
  await assert.rejects(reader.deleteProvider({ name }), { code: Code.PermissionDenied })
  await assert.rejects(raw.getProviderCredentials(select), { code: Code.PermissionDenied })
  await assert.rejects(admin.deleteProviderProfile({ workspaceScope, id: profile.id }), {
    code: Code.FailedPrecondition,
  })
  await raw.createWorkspace({ name: 'elsewhere' })
  await assert.rejects(raw.createProvider({ ...req, workspaceScope: scope('elsewhere') }), {
    code: Code.InvalidArgument,
  })
  await assert.rejects(reader.getProvider({ name, workspaceScope: scope('elsewhere') }), {
    code: Code.PermissionDenied,
  })
  await raw.removeWorkspaceMember({ principalSubject: 'reader' })
  await assert.rejects(reader.getProvider({ name }), { code: Code.PermissionDenied })
  assert.equal(JSON.stringify(events).includes(value), false)
})
test('static providers enforce declared keys, aliases, expiry and immutable type', async (t) => {
  const { raw } = await setup(t)
  await raw.importProviderProfiles({ profiles: [{ profile }] })
  for (const fields of [
    { credentials: {} },
    { credentials: { OTHER: value } },
    { credentials: { TOKEN: 'a'.repeat(8193) } },
    { credentialHandles: { TOKEN: {} } },
    { credentialExpirationTimes: { TOKEN: { seconds: 999999999999n } } },
  ])
    await assert.rejects(raw.createProvider({ provider: { ...provider, ...fields } }), {
      code: Code.InvalidArgument,
    })
  await raw.createProvider({ provider })
  const change = (patch, extra) =>
    raw.updateProvider({ provider: { metadata: { name }, ...patch }, ...extra })
  await assert.rejects(change({ type: 'other' }), { code: Code.InvalidArgument })
  await assert.rejects(change({ credentials: { TOKEN: '' } }), { code: Code.InvalidArgument })
  const expires = { ALIAS: { seconds: 2000000000n } }
  const switched = await change(
    { credentials: { TOKEN: '', ALIAS: value }, config: { MODE: '', PUBLIC: 'on' } },
    { credentialExpirationTimes: expires },
  )
  assert.deepEqual(switched.provider.config, { PUBLIC: 'on' })
  assert.deepEqual(switched.provider.credentials, { ALIAS: 'REDACTED' })
  assert.equal(switched.provider.credentialExpirationTimes.ALIAS.seconds, 2000000000n)
  await assert.rejects(change({ metadata: { name, resourceVersion: 1n } }), { code: Code.Aborted })
  await assert.rejects(
    change({}, { credentialExpirationTimes: expires, clearCredentialExpirationKeys: ['ALIAS'] }),
    { code: Code.InvalidArgument },
  )
  assert.deepEqual(
    (await change({}, { clearCredentialExpirationKeys: ['ALIAS'] })).provider.credentialExpirationTimes,
    {},
  )
})
test('operator mTLS reads only selected usable keys, restores encrypted values and rechecks capabilities on replay', async (t) => {
  const dir = await temp(t)
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-nodes',
      '-days',
      '1',
      '-subj',
      '/CN=localhost',
      '-addext',
      'subjectAltName=IP:127.0.0.1',
      '-out',
      'cert',
      '-keyout',
      'key',
    ],
    { cwd: dir, stdio: 'ignore' },
  )
  const cert = await readFile(join(dir, 'cert'))
  const options = {
    mtls: { ca: cert, cert, key: await readFile(join(dir, 'key')) },
    stateDir: join(dir, 'state'),
    vaultKey: randomBytes(32),
  }
  const { raw, server } = await setup(t, {
    ...options,
    enableSecretReveal: true,
    enableSecretEndpointUpdates: true,
  })
  const profileReq = { profiles: [{ profile }], requestId: randomUUID() }
  await raw.importProviderProfiles(profileReq)
  const req = { provider, requestId: randomUUID() }
  const initial = await raw.createProvider(req)
  assert.deepEqual(await raw.createProvider(req), initial)
  const secret = (await raw.createSecret({ name, value })).secret
  const edit = {
    name,
    expectedId: secret.metadata.id,
    expectedResourceVersion: 1n,
    refreshUse: { allowedEndpoints: ['https://example.org'] },
    requestId: randomUUID(),
  }
  const changed = await raw.setSecretRefreshUse(edit)
  assert.equal(changed.secret.metadata.resourceVersion, 2n)
  assert.deepEqual(
    await raw.setSecretRefreshUse({ ...edit, requestId: '', expectedResourceVersion: 2n }),
    changed,
  )
  await assert.rejects(
    raw.setSecretRefreshUse({
      ...edit,
      requestId: '',
      expectedResourceVersion: 2n,
      expectedId: randomUUID(),
    }),
    { code: Code.FailedPrecondition },
  )
  assert.equal((await raw.revealSecret({ name })).value, value)
  await assert.rejects(raw.revealSecret({ name }, { headers: { authorization: 'Bearer synthetic' } }), {
    code: Code.PermissionDenied,
  })
  const rotated = randomUUID()
  const update = {
    provider: { metadata: { name }, credentials: { TOKEN: rotated } },
    requestId: randomUUID(),
  }
  const result = await raw.updateProvider(update)
  assert.ok(result.mutationId)
  await server.close()
  const data = await readFile(join(options.stateDir, 'gateway.sqlite'))
  assert.equal(data.includes(value), false)
  assert.equal(data.includes(rotated), false)
  const next = (await setup(t, options)).raw
  await assert.rejects(next.revealSecret({ name }), { code: Code.FailedPrecondition })
  await assert.rejects(next.setSecretRefreshUse(edit), { code: Code.FailedPrecondition })
  assert.deepEqual(await next.updateProvider(update), result)
  await assert.rejects(next.createProvider(req), /REQUEST_REPLAY_UNAVAILABLE/)
  const read = async (patch) => next.getProviderCredentials({ ...select, ...patch })
  assert.equal((await read()).credentials.TOKEN.value, rotated)
  for (const patch of [
    { workspaceScope: undefined },
    { credentialKeys: [] },
    { credentialKeys: ['TOKEN', 'TOKEN'] },
    { minimumRemainingLifetime: { seconds: 86401n } },
  ])
    await assert.rejects(read(patch), { code: Code.InvalidArgument })
  await assert.rejects(read({ credentialKeys: ['TOKEN', 'ALIAS'] }), { code: Code.NotFound })
  await assert.rejects(read({ credentialKeys: ['TOKEN', 'OTHER'] }), { code: Code.FailedPrecondition })
  const time = BigInt(Math.floor(Date.now() / 1000) + 120)
  await next.updateProvider({
    provider: { metadata: { name } },
    credentialExpirationTimes: { TOKEN: { seconds: time } },
  })
  await assert.rejects(read(), { code: Code.FailedPrecondition })
  assert.equal(
    (await read({ minimumRemainingLifetime: { seconds: 30n } })).credentials.TOKEN.expirationTime.seconds,
    time,
  )
})

test('large profile request receipts survive restart and follow current profile revisions', async (t) => {
  const stateDir = await temp(t)
  const { raw, server } = await setup(t, { stateDir })
  const profiles = Array.from({ length: 70 }, (_, index) => ({
    profile: { ...profile, id: 'large-' + index, description: 'x'.repeat(1000) },
  }))
  const request = { profiles, requestId: randomUUID(), workspaceScope }
  const result = await raw.importProviderProfiles(request)
  assert.equal(result.profiles.length, 70)
  await server.close()
  const next = (await setup(t, { stateDir })).raw
  assert.deepEqual(await next.importProviderProfiles(request), result)
  const change = {
    workspaceScope,
    id: 'large-0',
    profile: profiles[0],
    expectedResourceVersion: 1n,
    requestId: randomUUID(),
  }
  const updated = await next.updateProviderProfiles(change)
  assert.equal(updated.profile.resourceVersion, 2n)
  assert.deepEqual(await next.updateProviderProfiles(change), updated)
  await assert.rejects(next.importProviderProfiles(request), /REQUEST_REPLAY_UNAVAILABLE/)
  await next.deleteProviderProfile({ workspaceScope, id: change.id })
  await assert.rejects(next.updateProviderProfiles(change), /REQUEST_REPLAY_UNAVAILABLE/)
})
