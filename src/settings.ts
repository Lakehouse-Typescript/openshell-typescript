import { create, equals, fromBinary, toBinary } from '@bufbuild/protobuf'
import { createHash } from 'node:crypto'
import { BinaryWriter } from '@bufbuild/protobuf/wire'
import { timestampNow } from '@bufbuild/protobuf/wkt'
import { Code } from '@connectrpc/connect'
import {
  GetGatewayConfigResponseSchema,
  SandboxServiceRouteSchema,
  type GetSandboxConfigResponse,
  ListSandboxPoliciesResponseSchema,
  SandboxPolicyRevisionSchema,
  SettingScope,
  SettingValueSchema,
  PolicyStatus,
  PolicySource,
  SandboxPhase,
  type UpdateConfigRequest,
  type SettingValue,
  type ListSandboxPoliciesRequest,
} from './raw.js'
import { fail } from './resources.js'
import { localPolicy, policyHash } from './policy.js'
import type { Box } from './sandbox.js'
import type { Storage } from './storage.js'

// Match the gateway's effective configuration fingerprint. Only a change in
// the delivered settings, policy or service routes needs a new snapshot.
export function configRevision(config: GetSandboxConfigResponse) {
  const hash = createHash('sha256')
  function int(value: number) {
    const bytes = Buffer.alloc(4)
    bytes.writeInt32LE(value)
    hash.update(bytes)
  }
  int(config.policySource)
  hash.update(config.policyValidationFailureMode)
  hash.update(Buffer.of(Number(config.extensionAuthenticationEnabled)))
  hash.update(config.policyHash)
  for (const key of Object.keys(config.settings).sort()) {
    const setting = config.settings[key]!
    hash.update(key)
    int(setting.scope)
    const value = setting.value?.value
    switch (value?.case) {
      case 'stringValue':
        hash.update(Buffer.of(0)).update(value.value)
        break
      case 'boolValue':
        hash.update(Buffer.of(1, Number(value.value)))
        break
      case 'intValue': {
        const bytes = Buffer.alloc(9)
        bytes[0] = 2
        bytes.writeBigInt64LE(value.value, 1)
        hash.update(bytes)
        break
      }
      case 'bytesValue':
        hash.update(Buffer.of(3)).update(value.value)
        break
    }
  }
  const digest = hash.digest()
  if (!config.serviceRoutes.length) return digest.readBigUInt64LE()
  const routes = createHash('sha256').update(digest.subarray(0, 8))
  for (const route of config.serviceRoutes)
    routes.update(new BinaryWriter().bytes(toBinary(SandboxServiceRouteSchema, route)).finish())
  return routes.digest().readBigUInt64LE()
}

const registry = new Map([
  ['ocsf_json_enabled', 'boolValue'],
  ['ocsf_schema_version', 'stringValue'],
  ['agent_policy_proposals_enabled', 'boolValue'],
  ['proposal_approval_mode', 'stringValue'],
])
export function settingChange(req: UpdateConfigRequest, old?: SettingValue) {
  const key = req.settingKey
  if (!/^[a-zA-Z0-9_.-]{1,128}$/.test(key) || key === 'policy' || key === '__proto__')
    fail('Provide a setting key')
  const kind = registry.get(key)
  if (req.global && !kind) fail('Choose a registered gateway setting')
  if (req.deleteSetting) {
    if (req.settingValue) fail('Omit the value when deleting a setting')
    return old !== undefined
  }
  const value = req.settingValue?.value
  if (!value?.case || (kind && kind !== value.case)) fail('Provide a setting value of the registered type')
  if (key === 'proposal_approval_mode' && value.value !== 'manual' && value.value !== 'auto')
    fail('Choose manual or auto')
  return !old || !equals(SettingValueSchema, old, req.settingValue!)
}

export class Settings {
  private state = create(GetGatewayConfigResponseSchema)
  private history = create(ListSandboxPoliciesResponseSchema)
  constructor(
    private storage: Storage,
    private boxes: Map<string, Box>,
  ) {
    const saved = storage.entries('global').find((r) => r.key === 'config')
    if (saved) {
      this.state = fromBinary(GetGatewayConfigResponseSchema, saved.data)
      this.history = fromBinary(ListSandboxPoliciesResponseSchema, saved.extra!)
      if (
        this.active &&
        (!this.active.policy || policyHash(localPolicy(this.active.policy)) !== this.active.policyHash)
      )
        throw new Error('Invalid stored global policy')
    }
  }
  get active() {
    const latest = this.history.revisions[0]
    return latest?.status === PolicyStatus.LOADED ? latest : undefined
  }
  gateway() {
    return {
      ...this.state,
      settings: {
        ...Object.fromEntries([...registry.keys()].map((key) => [key, create(SettingValueSchema)])),
        ...this.state.settings,
      },
    }
  }
  effective(box: Box) {
    const base = box.config
    const global = this.active
    const settings = {
      ...Object.fromEntries([...registry.keys()].map((key) => [key, { scope: SettingScope.UNSPECIFIED }])),
      ...base.settings,
    }
    for (const [key, value] of Object.entries(this.state.settings))
      settings[key] = { value, scope: SettingScope.GLOBAL }
    return {
      ...base,
      settings,

      ...(global
        ? {
            policy: global.policy,
            policyHash: global.policyHash,
            policySource: PolicySource.GLOBAL,
            globalPolicyVersion: global.version,
          }
        : {}),
    }
  }
  status(version: number) {
    const revision = version
      ? this.history.revisions.find((r) => r.version === version)
      : this.history.revisions[0]
    if (!revision) fail('Policy revision not found', Code.NotFound)
    return { revision, activeVersion: this.active?.version ?? 0 }
  }
  list(req: ListSandboxPoliciesRequest) {
    const { pageToken, pageSize } = req
    if (pageSize < 0 || (pageToken && !/^global-[1-9][0-9]*$/.test(pageToken))) fail('Invalid policy page')
    const start = pageToken
      ? this.history.revisions.findIndex((r) => r.version === Number(pageToken.slice(7)))
      : 0
    if (start < 0) fail('Unknown policy version')
    const end = start + Math.min(pageSize || 100, 1000)
    const next = this.history.revisions[end]
    return {
      revisions: this.history.revisions.slice(start, end),
      nextPageToken: next ? 'global-' + next.version : '',
    }
  }
  update(req: UpdateConfigRequest, box?: Box) {
    req.settingKey = req.settingKey.trim()
    if (box) {
      if (
        ((req.policy || req.mergeOperations.length) && this.active) ||
        Object.hasOwn(this.state.settings, req.settingKey)
      )
        fail('This value is managed globally', Code.FailedPrecondition)
      return box.update(req)
    }
    if (
      !req.global ||
      req.workspaceScope ||
      req.sandbox ||
      req.mergeOperations.length ||
      Object.keys(req.annotations).length
    )
      fail('Global updates apply to the whole gateway')
    const state = create(GetGatewayConfigResponseSchema, {
      settings: { ...this.state.settings },
      settingsRevision: this.state.settingsRevision,
    })
    const history = create(ListSandboxPoliciesResponseSchema, { revisions: [...this.history.revisions] })
    let changed = false
    if (req.policy || req.settingKey === 'policy') {
      if (req.settingValue || (req.policy ? req.deleteSetting || req.settingKey : !req.deleteSetting))
        fail('Use a single policy update or deletion')
      const policy = req.policy && localPolicy(req.policy)
      const hash = policy && policyHash(policy)
      changed = this.active?.policyHash !== hash
      if (changed) {
        for (const box of this.boxes.values()) {
          if (![SandboxPhase.STOPPED, SandboxPhase.ERROR, SandboxPhase.COMPLETED].includes(box.phase))
            fail('Stop all sandboxes before changing global filesystem mounts', Code.FailedPrecondition)
        }
        if (this.active) history.revisions[0] = { ...this.active, status: PolicyStatus.SUPERSEDED }
        if (policy) {
          const now = timestampNow()
          history.revisions.unshift(
            create(SandboxPolicyRevisionSchema, {
              version: (history.revisions[0]?.version ?? 0) + 1,
              policy,
              policyHash: hash,
              status: PolicyStatus.LOADED,
              createdTime: now,
              loadedTime: now,
            }),
          )
        }
      }
    } else {
      const key = req.settingKey
      changed = settingChange(req, Object.hasOwn(state.settings, key) ? state.settings[key] : undefined)
      if (req.deleteSetting) delete state.settings[key]
      else state.settings[key] = req.settingValue!
    }
    if (changed) {
      state.settingsRevision++
      this.storage.put(
        'global',
        'config',
        toBinary(GetGatewayConfigResponseSchema, state),
        toBinary(ListSandboxPoliciesResponseSchema, history),
      )
      this.state = state
      this.history = history
    }
    return {
      version: req.policy ? this.active!.version : 0,
      policyHash: req.policy ? this.active!.policyHash : '',
      deleted: req.deleteSetting && changed,
      settingsRevision: state.settingsRevision,
    }
  }
}
