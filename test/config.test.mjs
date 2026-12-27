import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { randomBytes } from 'node:crypto'
import { Code } from '@connectrpc/connect'
import { startGateway, OpenShellClient, localPolicy } from '../dist/index.js'
import { PolicySource, PolicyStatus, SettingScope, WorkspaceRole } from '../dist/raw.js'

async function durable(t) {
  const stateDir = await mkdtemp(join(tmpdir(), 'osts-config-'))
  t.after(() => rm(stateDir, { recursive: true, force: true }))
  const token = randomBytes(32).toString('hex')
  return async () => {
    const gateway = await startGateway({ stateDir, users: { reviewer: token } })
    t.after(gateway.close)
    const client = await OpenShellClient.connect({ gateway: gateway.url, oidcToken: gateway.token })
    const user = await OpenShellClient.connect({ gateway: gateway.url, oidcToken: token })
    return { gateway, raw: client.raw, api: client.sandbox, user: user.raw }
  }
}
const settingKey = 'ocsf_json_enabled'
const flag = (value) => ({ value: { case: 'boolValue', value } })
test('global settings shadow local values, block conflicting writes and preserve dormant settings', async (t) => {
  const open = await durable(t)
  const first = await open()
  const { name } = await first.api.create({ name: 'one' })
  const local = { sandbox: name, settingKey }
  const global = { global: true, settingKey }
  const initial = await first.user.getGatewayConfig({})
  assert.equal(initial.settings[settingKey].value.case, undefined)
  assert.equal(
    (await first.raw.getSandboxConfig({ name })).settings[settingKey].scope,
    SettingScope.UNSPECIFIED,
  )
  const updated = await first.raw.updateConfig({
    ...local,
    settingValue: flag(false),
    annotations: { ticket: 'test' },
  })
  assert.equal(updated.annotations.ticket, 'test')
  await first.raw.addWorkspaceMember({ principalSubject: 'reviewer', role: WorkspaceRole.ADMIN })
  await assert.rejects(first.user.updateConfig({ ...global, settingValue: flag(true) }), {
    code: Code.PermissionDenied,
  })
  const before = await first.raw.getSandboxConfig({ name })
  const result = await first.raw.updateConfig({ ...global, settingValue: flag(true) })
  assert.equal(result.settingsRevision, 1n)
  assert.equal((await first.raw.updateConfig({ ...global, settingValue: flag(true) })).settingsRevision, 1n)
  const after = await first.user.getSandboxConfig({ name })
  assert.notEqual(after.configRevision, before.configRevision)
  assert.equal(after.settings[settingKey].scope, SettingScope.GLOBAL)
  assert.equal(after.settings[settingKey].value.value.value, true)
  await assert.rejects(first.raw.updateConfig({ ...local, deleteSetting: true }), {
    code: Code.FailedPrecondition,
  })
  await first.gateway.close()
  const { raw } = await open()
  assert.equal((await raw.getGatewayConfig({})).settings[settingKey].value.value, true)
  assert.equal((await raw.updateConfig({ ...global, deleteSetting: true })).deleted, true)
  assert.equal((await raw.updateConfig({ ...global, deleteSetting: true })).deleted, false)
  const restored = await raw.getSandboxConfig({ name })
  assert.equal(restored.configRevision, before.configRevision)
  assert.equal(restored.settings[settingKey].scope, SettingScope.SANDBOX)
  assert.equal(restored.settings[settingKey].value.value.value, false)
  assert.equal((await raw.updateConfig({ ...local, deleteSetting: true })).deleted, true)
  assert.equal((await raw.getSandboxConfig({ name })).settings[settingKey].scope, SettingScope.UNSPECIFIED)
})
test('invalid settings and global scopes fail before changing state', async (t) => {
  const { raw } = await (await durable(t))()
  for (const fields of [
    { settingValue: flag(true), sandbox: 'demo' },
    { settingValue: flag(true), workspaceScope: {} },
    { settingValue: { value: { case: 'stringValue', value: 'true' } } },
    { deleteSetting: true, settingValue: flag(false) },
    {
      settingKey: 'proposal_approval_mode',
      settingValue: { value: { case: 'stringValue', value: 'maybe' } },
    },
    { settingKey: 'unknown', settingValue: flag(false) },
    { policy: localPolicy() },
  ])
    await assert.rejects(raw.updateConfig({ global: true, settingKey, ...fields }), {
      code: Code.InvalidArgument,
    })
  assert.equal((await raw.getGatewayConfig({})).settingsRevision, 0n)
})
test('global mount policy is enforced at launch, survives restart and restores sandbox policy on deletion', async (t) => {
  const open = await durable(t)
  const first = await open()
  const { name } = await first.api.create({ name: 'existing' })
  const global = { global: true }
  const readonly = {
    ...global,
    policy: { version: 1, filesystem: { readOnly: ['/sandbox'], readWrite: ['/tmp'] } },
  }
  await assert.rejects(first.raw.updateConfig(readonly), { code: Code.FailedPrecondition })
  await first.raw.stopSandbox({ name })
  const set = await first.raw.updateConfig(readonly)
  assert.equal(set.version, 1)
  assert.equal((await first.raw.updateConfig(readonly)).version, 1)
  await first.gateway.close()
  const { api, raw } = await open()
  await raw.startSandbox({ name })
  await api.create({ name: 'new' })
  for (const target of [name, 'new']) {
    const config = await raw.getSandboxConfig({ name: target })
    assert.equal(config.policySource, PolicySource.GLOBAL)
    assert.equal(config.policyHash, set.policyHash)
    assert.equal((await api.exec(target, ['touch', '/sandbox/file'])).exitCode, 1)
    assert.equal((await api.exec(target, ['touch', '/tmp/file'])).exitCode, 0)
    await raw.stopSandbox({ name: target })
  }
  await raw.updateConfig({ ...global, policy: localPolicy() })
  const page = await raw.listSandboxPolicies({ ...global, pageSize: 1 })
  assert.equal(page.revisions[0].version, 2)
  const next = await raw.listSandboxPolicies({ ...global, pageToken: page.nextPageToken })
  assert.equal(next.revisions[0].status, PolicyStatus.SUPERSEDED)
  assert.equal((await raw.getSandboxPolicyStatus({ ...global, version: 1 })).activeVersion, 2)
  assert.equal(
    (await raw.updateConfig({ ...global, settingKey: 'policy', deleteSetting: true })).deleted,
    true,
  )
  assert.equal((await raw.getSandboxPolicyStatus(global)).activeVersion, 0)
  assert.equal((await raw.getSandboxConfig({ name })).policySource, PolicySource.SANDBOX)
  await raw.startSandbox({ name })
  assert.equal((await api.exec(name, ['touch', '/sandbox/file'])).exitCode, 0)
})
