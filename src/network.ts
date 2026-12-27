import { clone, create, equals, toBinary, toJson } from '@bufbuild/protobuf'
import { Code } from '@connectrpc/connect'
import { fail, unsupported } from './resources.js'
import {
  NetworkAccessPreset as Access,
  NetworkEnforcementMode as Enforcement,
  NetworkTlsMode as TLS,
  SandboxPolicySchema,
  NetworkPolicyRuleSchema,
  NetworkEndpointSchema,
  type NetworkPolicyRule,
  type NetworkEndpoint,
  type PolicyMergeOperation,
  type SandboxPolicy,
  type L7Allow,
  type L7DenyRule,
} from './raw.js'

export function ports(ep: NetworkEndpoint) {
  return ep.ports.length ? ep.ports : [ep.port]
}
function unique(values: (number | string)[]) {
  return new Set(values).size === values.length
}
function same(a: (number | string)[], b: (number | string)[]) {
  return a.length === b.length && unique(b) && b.every((x) => a.includes(x))
}
function ruleName(name: string) {
  if (
    !/^[a-zA-Z0-9_][A-Za-z0-9_.-]{0,127}$/.test(name) ||
    ['__proto__', 'constructor', 'prototype'].includes(name)
  )
    fail('Invalid network rule name')
  return name
}
function validateMatcher(rule?: L7Allow | L7DenyRule) {
  if (
    !rule ||
    rule.$unknown?.length ||
    rule.command ||
    rule.operationName ||
    rule.operationType ||
    rule.fields.length ||
    Object.keys(rule.query).length ||
    Object.keys(rule.params).length
  )
    unsupported('Only HTTP method and path matchers')
  if (!/^(GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE|\*)$/.test(rule.method)) fail('Choose an HTTP method or *')
  if (
    rule.path !== '**' &&
    (!/^\/[a-zA-Z0-9_./*~-]*$/.test(rule.path) ||
      rule.path.includes('//') ||
      rule.path
        .split('/')
        .some((p) => p === '..' || p === '.' || (p.includes('*') && p !== '*' && p !== '**')))
  )
    fail('Use an absolute path with literal, * or ** segments')
  if (rule.path.length > 1024) fail('Path matcher exceeds 1024 characters')
}
const endpointKeys = new Set([
  'host',
  'port',
  'ports',
  'protocol',
  'tls',
  'enforcement',
  'access',
  'rules',
  'denyRules',
  'advisorProposed',
])
export function validateNetworkRule(name: string, rule: NetworkPolicyRule) {
  ruleName(name)
  if (!rule.endpoints.length || rule.$unknown?.length) fail('Choose at least one endpoint')
  if (
    !unique(rule.binaries.map((b) => b.path)) ||
    rule.binaries.some(
      (b) => b.$unknown?.length || !/^\/[A-Za-z0-9_./+-]+$/.test(b.path) || b.path.split('/').includes('..'),
    )
  )
    fail('Choose unique absolute binary paths')
  for (const ep of rule.endpoints) {
    if (
      ep.$unknown?.length ||
      Object.keys(toJson(NetworkEndpointSchema, ep)!).some((key) => !endpointKeys.has(key))
    )
      unsupported('Advanced endpoint options')
    const parts = ep.host.toLowerCase().split('.')
    if (ep.host.length > 253 || parts.some((s) => !/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?|\*\*?)$/.test(s)))
      fail('Provide a valid endpoint host')
    if (!unique(ports(ep)) || ports(ep).some((port) => port < 1 || port > 65535))
      fail('Choose valid endpoint ports')
    if (ep.protocol !== 'rest' || ep.enforcement !== Enforcement.ENFORCE || ep.tls !== TLS.UNSPECIFIED)
      unsupported('Local HTTPS rules require REST enforcement')
    if (
      ep.rules.length > 0 === Boolean(ep.access) ||
      ![Access.UNSPECIFIED, Access.READ_ONLY, Access.READ_WRITE, Access.FULL].includes(ep.access)
    )
      fail('Choose an access preset or explicit allow rules')
    for (const entry of ep.rules) {
      if (entry.$unknown?.length) fail('Unknown allow rule field')
      validateMatcher(entry.allow)
    }
    for (const entry of ep.denyRules) validateMatcher(entry)
  }
}
export function validateNetwork(policy: SandboxPolicy) {
  if (
    Object.keys(policy.networkPolicies).length > 128 ||
    toBinary(SandboxPolicySchema, policy).length > 65536
  )
    fail('Local policies support 128 rules and 64 KiB')
  for (const [name, rule] of Object.entries(policy.networkPolicies)) validateNetworkRule(name, rule)
}
// Segment matching keeps * within a single path component or DNS label.
// Dynamic programming bounds the work even for consecutive recursive globs.
export function matches(pattern: string, value: string, separator: string) {
  if (!pattern.includes('*')) return pattern === value
  if (pattern === '**') return true
  const parts = value.split(separator)
  const row = Array<boolean>(parts.length + 1).fill(false)
  row[0] = true
  for (const segment of pattern.split(separator)) {
    if (segment === '**') {
      for (let j = 1; j < row.length; j++) row[j] = row[j] || row[j - 1]!
    } else {
      for (let j = parts.length; j > 0; j--)
        row[j] = row[j - 1]! && (segment === '*' ? !!parts[j - 1] : segment === parts[j - 1])
      row[0] = false
    }
  }
  return row[parts.length]!
}
export function allows(policy: SandboxPolicy, origin: URL, binary: string, method: string, path: string) {
  let accepted = false
  const action = (r: L7Allow | L7DenyRule) =>
    (r.method === '*' || r.method === method) && matches(r.path, path, '/')
  for (const rule of Object.values(policy.networkPolicies)) {
    if (rule.binaries.length && !rule.binaries.some((b) => b.path === binary)) continue
    for (const ep of rule.endpoints) {
      if (
        !ports(ep).includes(Number(origin.port || 443)) ||
        !matches(ep.host.toLowerCase(), origin.hostname, '.')
      )
        continue
      if (ep.denyRules.some(action)) return false
      if (
        ep.access === Access.READ_ONLY
          ? ['GET', 'HEAD', 'OPTIONS'].includes(method)
          : ep.access !== Access.UNSPECIFIED || ep.rules.some((rule) => action(rule.allow!))
      )
        accepted = true
    }
  }
  return accepted
}
export function addRule(policy: SandboxPolicy, key: string, rule: NetworkPolicyRule) {
  validateNetworkRule(key, rule)
  const old = Object.hasOwn(policy.networkPolicies, key) ? policy.networkPolicies[key] : undefined
  if (old) {
    if (equals(NetworkPolicyRuleSchema, old, rule)) return
    if (
      !same(
        old.binaries.map((b) => b.path),
        rule.binaries.map((b) => b.path),
      )
    )
      fail('Rule binary scope changed', Code.FailedPrecondition)
    for (const ep of rule.endpoints) {
      if (old.endpoints.some((p) => equals(NetworkEndpointSchema, p, ep))) continue
      if (
        old.endpoints.some(
          (p) =>
            p.host.toLowerCase() === ep.host.toLowerCase() &&
            ports(p).some((port) => ports(ep).includes(port)),
        )
      )
        fail('Endpoint already has a different policy', Code.FailedPrecondition)
      old.endpoints.push(clone(NetworkEndpointSchema, ep))
    }
  } else policy.networkPolicies[key] = clone(NetworkPolicyRuleSchema, rule)
}
export function mergePolicy(base: SandboxPolicy, operations: PolicyMergeOperation[]) {
  if (operations.length > 256) fail('Use up to 256 merge operations at once')
  const next = clone(SandboxPolicySchema, base)
  const rules = next.networkPolicies
  function get(name: string) {
    if (!Object.hasOwn(rules, ruleName(name))) fail('Network rule not found', Code.NotFound)
    return rules[name]!
  }
  for (const { operation: op } of operations) {
    switch (op.case) {
      case 'addRule': {
        if (!op.value.rule) fail('Supply a network rule')
        addRule(next, op.value.ruleName, op.value.rule)
        break
      }
      case 'removeRule':
        get(op.value.ruleName)
        delete rules[op.value.ruleName]
        break
      case 'removeBinary': {
        const { ruleName: key, binaryPath } = op.value
        const rule = get(key)
        if (!rule.binaries.some((b) => b.path === binaryPath)) fail('Binary not found', Code.NotFound)
        rule.binaries = rule.binaries.filter((b) => b.path !== binaryPath)
        if (!rule.binaries.length) delete rules[key]
        break
      }
      case 'removeEndpoint': {
        const { host, port, ruleName: key } = op.value
        const keys = key ? [key] : Object.keys(rules)
        let found = false
        for (const name of keys) {
          const rule = get(name)
          rule.endpoints = rule.endpoints.filter((ep) => {
            if (ep.host.toLowerCase() !== host.toLowerCase() || !ports(ep).includes(port)) return true
            found = true
            ep.ports = ports(ep).filter((p) => p !== port)
            ep.port = 0
            return ep.ports.length > 0
          })
          if (!rule.endpoints.length) delete rules[name]
        }
        if (!found) fail('Endpoint not found', Code.NotFound)
        break
      }
      case 'addAllowRules':
      case 'addDenyRules': {
        const t = op.value.target
        if (!t || !t.ports.length || Boolean(t.binaries.length) === t.anyBinary)
          fail('Specify full endpoint and binary scope')
        const rule = get(t.ruleName)
        const matches = rule.endpoints.filter(
          (ep) =>
            ep.host.toLowerCase() === t.host.toLowerCase() &&
            same(ports(ep), t.ports) &&
            (t.path === undefined || t.path === ep.path),
        )
        if (
          matches.length !== 1 ||
          !same(
            rule.binaries.map((b) => b.path),
            t.binaries.map((b) => b.path),
          )
        )
          fail('L7 scope changed', Code.FailedPrecondition)
        const ep = matches[0]!
        if (op.case === 'addAllowRules') {
          if (!op.value.rules.length || ep.access) fail('Append allow rules to an explicit allow list')
          ep.rules.push(...op.value.rules)
        } else {
          if (!op.value.denyRules.length) fail('Provide deny rules')
          ep.denyRules.push(...op.value.denyRules)
        }
        break
      }
      default:
        fail('Choose a network policy operation')
    }
  }
  validateNetwork(next)
  return next
}
export function proposedRule(origin: URL, binary: string, method: string, path: string) {
  return create(NetworkPolicyRuleSchema, {
    name: 'Reviewed HTTPS request',
    binaries: [{ path: binary }],
    endpoints: [
      {
        host: origin.hostname,
        port: Number(origin.port || 443),
        protocol: 'rest',
        enforcement: Enforcement.ENFORCE,
        rules: [{ allow: { method, path } }],
      },
    ],
  })
}
