import { create, fromJson, toBinary, type MessageInitShape } from '@bufbuild/protobuf'
import { SandboxPolicySchema, type SandboxPolicy } from './raw.js'
import { Code, ConnectError } from '@connectrpc/connect'
import { validateNetwork } from './network.js'
import { parse } from 'yaml'
import { createHash } from 'node:crypto'

/** Parse an OpenShell YAML or JSON policy using the upstream protobuf schema. */
export function parsePolicy(source: string): SandboxPolicy {
  if (!source.trim()) throw new TypeError('Provide a policy document')
  const doc = parse(source, { maxAliasCount: 32, stringKeys: true })
  if (doc && typeof doc === 'object' && Object.hasOwn(doc, 'filesystem_policy')) {
    if (Object.hasOwn(doc, 'filesystem')) throw new TypeError('Choose one filesystem section')
    doc.filesystem = doc.filesystem_policy
    delete doc.filesystem_policy
  }
  for (const rule of Object.values(doc?.network_policies ?? doc?.networkPolicies ?? {}) as {
    endpoints?: unknown[]
  }[])
    normalizeEndpoints(rule?.endpoints)
  return fromJson(SandboxPolicySchema, doc)
}

/** Compile the two configurable mount points. System binaries stay read-only. */
export function localPolicy(input?: MessageInitShape<typeof SandboxPolicySchema>): SandboxPolicy {
  // Spreading a policy before replacing its rules preserves the protobuf
  // type marker. Rebuild the initializer so new nested rules get defaults.
  if (input && '$typeName' in input) {
    const { $typeName, $unknown, ...fields } = input as SandboxPolicy
    if ($unknown?.length) throw new ConnectError('Unknown policy fields', Code.Unimplemented)
    input = fields
  }
  const policy = create(
    SandboxPolicySchema,
    input ?? {
      version: 1,
      filesystem: { readWrite: ['/sandbox', '/tmp'] },
    },
  )
  if (policy.version !== 1 || !policy.filesystem)
    throw new ConnectError('Local policies require version 1 and a filesystem section', Code.InvalidArgument)
  if (
    policy.process ||
    policy.landlock ||
    policy.cedarPolicy ||
    policy.endpointSettings.length ||
    Object.keys(policy.networkMiddlewares).length ||
    Object.keys(policy.providerCredentialRules).length ||
    policy.$unknown?.length ||
    policy.filesystem.$unknown?.length
  )
    throw new ConnectError('Use filesystem policy and supported HTTPS network rules', Code.Unimplemented)
  validateNetwork(policy)
  const { readOnly, readWrite, includeWorkdir } = policy.filesystem
  const paths = [...readOnly, ...readWrite]
  if (
    paths.some((p) => p !== '/sandbox' && p !== '/tmp') ||
    new Set(paths).size !== paths.length ||
    (includeWorkdir && readOnly.includes('/sandbox'))
  )
    throw new ConnectError(
      'Use unique /sandbox and /tmp paths with consistent workdir access',
      Code.InvalidArgument,
    )
  return policy
}

export function policyHash(policy: SandboxPolicy) {
  return createHash('sha256').update(toBinary(SandboxPolicySchema, policy)).digest('hex')
}

export function normalizeEndpoints(endpoints: unknown) {
  if (Array.isArray(endpoints))
    for (const endpoint of endpoints) {
      for (const [key, prefix] of Object.entries({
        access: 'NETWORK_ACCESS_PRESET_',
        enforcement: 'NETWORK_ENFORCEMENT_MODE_',
        tls: 'NETWORK_TLS_MODE_',
      })) {
        const value = endpoint?.[key]
        if (typeof value === 'string' && !value.startsWith(prefix))
          endpoint[key] = prefix + value.toUpperCase().replaceAll('-', '_')
      }
    }
}
