import { test } from 'node:test'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { access, mkdtemp, rm, symlink, writeFile, readFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Code } from '@connectrpc/connect'
import { startGateway, OpenShellClient } from '../dist/index.js'
import { WorkspaceRole } from '../dist/raw.js'

async function setup(t, allowRootfs = true) {
  const token = randomBytes(32).toString('hex')
  const gateway = await startGateway({ allowRootfs, users: { alice: token } })
  t.after(gateway.close)
  const connect = async (oidcToken) =>
    (await OpenShellClient.connect({ gateway: gateway.url, oidcToken })).raw
  return { gateway, raw: await connect(gateway.token), user: await connect(token) }
}
const slot = { fileName: 'demo.tar', sizeBytes: 1024n }
const create = (s, fields = {}) => ({
  name: 'demo',
  spec: { template: { driverConfig: { vm: { rootfs_tar_staging_token: s.stagingToken } } } },
  ...fields,
})
test('staging is opt-in, operator-controlled and validates size and base names', async (t) => {
  const disabled = await setup(t, false)
  await assert.rejects(disabled.raw.beginRootfsTarStaging(slot), { code: Code.FailedPrecondition })
  const { raw, user } = await setup(t)
  await raw.addWorkspaceMember({ principalSubject: 'alice', role: WorkspaceRole.ADMIN })
  await assert.rejects(user.beginRootfsTarStaging(slot), { code: Code.PermissionDenied })
  for (const fileName of ['../app.tar', '/tmp/file.tar', './file.tar', 'file.zip', 'x\\file.tar', ''])
    await assert.rejects(raw.beginRootfsTarStaging({ ...slot, fileName }), { code: Code.InvalidArgument })
  await assert.rejects(raw.beginRootfsTarStaging({ ...slot, sizeBytes: 0n }), { code: Code.InvalidArgument })
  await assert.rejects(raw.beginRootfsTarStaging({ ...slot, sizeBytes: 2n ** 32n }), {
    code: Code.ResourceExhausted,
  })
  const reserved = await raw.beginRootfsTarStaging(slot)
  await assert.rejects(user.createSandbox(create(reserved)), { code: Code.PermissionDenied })
  await writeFile(reserved.uploadPath, 'short')
  await assert.rejects(raw.createSandbox(create(reserved)), { code: Code.InvalidArgument })
  await assert.rejects(raw.createSandbox(create(reserved)), { code: Code.PermissionDenied })
  assert.equal((await raw.listSandboxes({})).sandboxes.length, 0)
  await assert.rejects(access(reserved.uploadPath), { code: 'ENOENT' })
})
test('staging binds workspace identity and cleans up pending uploads at close', async (t) => {
  const { raw, gateway } = await setup(t)
  const workspaceScope = { selection: { case: 'workspace', value: 'test' } }
  await raw.createWorkspace({ name: 'test' })
  const reserved = await raw.beginRootfsTarStaging({ ...slot, workspaceScope })
  await writeFile(reserved.uploadPath, 'test')
  await assert.rejects(raw.createSandbox(create(reserved)), { code: Code.PermissionDenied })
  await raw.deleteWorkspace({ name: 'test' })
  await raw.createWorkspace({ name: 'test' })
  await assert.rejects(raw.createSandbox(create(reserved, { workspaceScope })), {
    code: Code.PermissionDenied,
  })
  await gateway.close()
  await assert.rejects(access(reserved.uploadPath), { code: 'ENOENT' })
})
test('staging rejects a symbolic link and consumes the slot on failure', async (t) => {
  const { raw } = await setup(t)
  const path = await mkdtemp(join(tmpdir(), 'osts-test-'))
  t.after(() => rm(path, { recursive: true, force: true }))
  const target = join(path, 'fixture')
  await writeFile(target, 'untouched')
  const reserved = await raw.beginRootfsTarStaging({ ...slot, sizeBytes: 9n })
  await symlink(target, reserved.uploadPath)
  await assert.rejects(raw.createSandbox(create(reserved)), { code: Code.InvalidArgument })
  await assert.rejects(raw.createSandbox(create(reserved)), { code: Code.PermissionDenied })
  assert.equal(await readFile(target, 'utf8'), 'untouched')
})
