import { test } from 'node:test'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Code } from '@connectrpc/connect'
import { OpenShellClient, startGateway } from '../dist/index.js'
import { WorkspaceRole } from '../dist/raw.js'

const scope = (value = 'research') => ({ selection: { case: 'workspace', value } })
const workspaceScope = scope()
const ws = { workspace: 'research' }
const token = () => randomBytes(32).toString('base64url')
const denied = { code: Code.PermissionDenied }
async function setup(t, opts = {}) {
  const users = { alice: token(), 'bob@example.com': token(), ...opts.users }
  const server = await startGateway({ ...opts, users })
  t.after(server.close)
  const connect = (oidcToken) => OpenShellClient.connect({ gateway: server.url, oidcToken })
  const root = await connect(server.token),
    alice = await connect(users.alice),
    bob = await connect(users['bob@example.com'])
  return { root, alice, bob, server }
}
test('platform, workspace administrator and workspace user have distinct permissions', async (t) => {
  const { root, alice, bob } = await setup(t)
  await root.raw.createWorkspace({ name: 'research' })
  const admin = { workspaceScope, principalSubject: 'alice', role: WorkspaceRole.ADMIN }
  const user = { workspaceScope, principalSubject: 'bob@example.com', role: WorkspaceRole.USER }
  assert.equal((await alice.raw.getCurrentUser({})).subject, 'alice')
  await assert.rejects(alice.raw.createWorkspace({ name: 'other' }), denied)
  await assert.rejects(alice.raw.getWorkspace({ name: 'research' }), denied)
  await root.raw.addWorkspaceMember(admin)
  await assert.rejects(root.raw.addWorkspaceMember(admin), { code: Code.AlreadyExists })
  await assert.rejects(alice.raw.addWorkspaceMember({ ...user, role: WorkspaceRole.ADMIN }), denied)
  await alice.raw.addWorkspaceMember(user)
  assert.deepEqual(
    (await bob.raw.listWorkspaces({})).workspaces.map((w) => w.metadata.name),
    ['research'],
  )
  const page = await bob.raw.listWorkspaceMembers({ workspaceScope, pageSize: 1 })
  assert.ok(page.nextPageToken)
  const second = await bob.raw.listWorkspaceMembers({ workspaceScope, pageToken: page.nextPageToken })
  assert.deepEqual([page.members[0].principalSubject, second.members[0].principalSubject].sort(), [
    'alice',
    'bob@example.com',
  ])
  await assert.rejects(bob.raw.removeWorkspaceMember(user), denied)
  await assert.rejects(bob.raw.createSandboxTemplate({ workspaceScope }), denied)
  await assert.rejects(
    alice.raw.listSandboxes({ workspaceScope: { selection: { case: 'allWorkspaces', value: {} } } }),
    denied,
  )
  const { name } = await bob.sandbox.create({ ...ws, name: 'job' })
  assert.equal((await alice.sandbox.exec(name, ['echo', 'ok'], ws)).stdout.toString(), 'ok\n')
  await assert.rejects(
    bob.raw.updateConfig({
      workspaceScope,
      sandbox: name,
      settingKey: 'key',
      settingValue: { value: { case: 'boolValue', value: true } },
    }),
    denied,
  )
  await alice.sandbox.setSetting(name, 'key', { value: { case: 'boolValue', value: true } }, ws)
  await bob.sandbox.delete(name, ws)
  await root.raw.deleteWorkspace({ name: 'research' })
  await root.raw.createWorkspace({ name: 'research' })
  assert.deepEqual((await root.raw.listWorkspaceMembers({ workspaceScope })).members, [])
  await assert.rejects(bob.raw.getWorkspace({ name: 'research' }), denied)
})
test('access decisions cover live streams and removal ends an active exec', { timeout: 8000 }, async (t) => {
  const { root, alice } = await setup(t)
  await root.raw.createWorkspace({ name: 'research' })
  const { name } = await root.sandbox.create({ ...ws, name: 'job' })
  const request = { workspaceScope, sandbox: name, command: ['true'] }
  await assert.rejects(Array.fromAsync(alice.raw.execSandbox(request)), denied)
  await assert.rejects(
    Array.fromAsync(
      alice.raw.watchSandbox({ workspaceScope, sandbox: name, followStatus: true, stopOnTerminal: true }),
    ),
    denied,
  )
  async function* start() {
    yield { payload: { case: 'start', value: request } }
  }
  await assert.rejects(Array.fromAsync(alice.raw.execSandboxInteractive(start())), denied)
  const member = { workspaceScope, principalSubject: 'alice', role: WorkspaceRole.USER }
  await root.raw.addWorkspaceMember(member)
  const session = await alice.sandbox.execInteractive(name, ['sh', '-c', 'echo ready; sleep 30'], {
    ...ws,
    tty: false,
  })
  const output = session.output[Symbol.asyncIterator]()
  assert.equal((await output.next()).value.data.toString(), 'ready\n')
  await root.raw.removeWorkspaceMember(member)
  await assert.rejects(session.done)
  await assert.rejects(alice.raw.getSandbox({ name, workspaceScope }), denied)
})
test('stored membership accepts a fresh token for the same subject after restart', async (t) => {
  const stateDir = await mkdtemp(join(tmpdir(), 'osts-roles-'))
  t.after(() => rm(stateDir, { recursive: true, force: true }))
  const first = await setup(t, { stateDir })
  await first.root.raw.createWorkspace({ name: 'research' })
  await first.root.raw.addWorkspaceMember({
    workspaceScope,
    principalSubject: 'alice',
    role: WorkspaceRole.USER,
  })
  await first.server.close()
  const second = await setup(t, { stateDir })
  assert.equal(
    (await second.alice.raw.getWorkspace({ name: 'research' })).workspace.metadata.name,
    'research',
  )
  await assert.rejects(second.bob.raw.getWorkspace({ name: 'research' }), denied)
})
test('user configuration rejects ambiguous subjects and duplicate tokens', async () => {
  const value = token()
  await assert.rejects(startGateway({ token: value, users: { alice: value } }), /distinct/)
  await assert.rejects(startGateway({ users: { local: value } }), /reserve/)
})
