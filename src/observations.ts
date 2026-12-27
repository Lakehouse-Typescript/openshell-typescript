import { createHash } from 'node:crypto'
import { create, equals } from '@bufbuild/protobuf'
import { timestampNow } from '@bufbuild/protobuf/wkt'
import { Code } from '@connectrpc/connect'
import { fail } from './resources.js'
import { matches } from './network.js'
import {
  EndpointStatusSchema,
  EndpointResult as Result,
  ReportEndpointStatusRequestSchema,
  type NetworkEndpoint,
  type SandboxPolicy,
  type EndpointStatus,
  type ReportEndpointStatusRequest,
  type SandboxConfigSnapshot,
  type GetSandboxConfigResponse,
} from './raw.js'

// NVIDIA's endpoint:v1 identity covers only the configured selectors.
export function describeEndpoint(ep: NetworkEndpoint) {
  const host = ep.host.toLowerCase()
  const path = !ep.path || ep.path === '**' ? '/**' : ep.path
  const ports = [...new Set(ep.ports.length ? ep.ports : ep.port ? [ep.port] : [])].sort((a, b) => a - b)
  const digest = createHash('sha256').update('openshell:endpoint:v1')
  function u64(value: number) {
    const data = Buffer.alloc(8)
    data.writeBigUInt64BE(BigInt(value))
    return data
  }
  function field(value: Buffer) {
    digest.update(u64(value.length)).update(value)
  }
  field(Buffer.from(host))
  field(Buffer.from(path))
  field(u64(ports.length))
  for (const port of ports) {
    const bytes = Buffer.alloc(4)
    bytes.writeUInt32BE(port)
    field(bytes)
  }
  return create(EndpointStatusSchema, {
    endpointId: 'endpoint:v1:' + digest.digest('hex'),
    host,
    path,
    ports,
    lastResult: Result.NO_OBSERVED_EXCHANGE,
  })
}
function inventory(policy?: SandboxPolicy) {
  const entries = new Map<string, EndpointStatus>()
  for (const rule of Object.values(policy?.networkPolicies ?? {}))
    for (const ep of rule.endpoints) {
      const entry = describeEndpoint(ep)
      entries.set(entry.endpointId, entry)
    }
  return new Map([...entries].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
}
function generation(config: { policyHash: string; providerEnvRevision: bigint }) {
  return config.policyHash + '/' + config.providerEnvRevision
}
export class EndpointLedger {
  private current = ''
  private entries = new Map<string, EndpointStatus>()
  private previous?: ReportEndpointStatusRequest
  install(config: GetSandboxConfigResponse | SandboxConfigSnapshot) {
    if (this.current !== generation(config)) {
      this.entries = inventory(config.policy)
      this.current = generation(config)
    }
    return [...this.entries.values()]
  }
  report(req: ReportEndpointStatusRequest, config: GetSandboxConfigResponse) {
    if (
      this.current !== generation(req) ||
      this.current !== generation(config) ||
      !req.reportSequence ||
      req.tokenGrantStatus
    )
      fail('Unexpected endpoint report generation', Code.FailedPrecondition)
    if (this.previous && req.reportSequence <= this.previous.reportSequence) {
      if (equals(ReportEndpointStatusRequestSchema, req, this.previous)) return
      fail('Endpoint report sequence expired', Code.FailedPrecondition)
    }
    const observed = new Set(req.observedEndpointIds)
    if (req.observations.length !== this.entries.size || observed.size !== req.observedEndpointIds.length)
      fail('Expected a complete endpoint report')
    const next = new Map<string, EndpointStatus>()
    const now = timestampNow()
    for (const { endpointId, result, failure } of req.observations) {
      const entry = this.entries.get(endpointId)
      if (!entry || next.has(endpointId) || failure || !Result[result] || result === Result.UNSPECIFIED)
        fail('Invalid endpoint observation')
      if (observed.delete(endpointId)) {
        if (result === Result.NO_OBSERVED_EXCHANGE) fail('Expected an exchange result')
        next.set(endpointId, { ...entry, lastResult: result, lastReportedTime: now })
      } else {
        if (result !== entry.lastResult) fail('Unreported endpoint change')
        next.set(endpointId, entry)
      }
    }
    if (observed.size) fail('Unknown endpoint')
    this.previous = req
    for (const [id, entry] of next) this.entries.set(id, entry)
    return [...this.entries.values()]
  }
}

// Coalesce observations by endpoint while one report is in flight. Neither
// a slow gateway nor a failed report should delay a workload's HTTP response.
export class EndpointReporter {
  private sequence = 0n
  private pending = false
  private current?: {
    config: SandboxConfigSnapshot
    entries: Map<string, EndpointStatus>
    changed: Set<string>
  }
  constructor(private deliver: (message: ReportEndpointStatusRequest) => Promise<unknown>) {}
  install(config: SandboxConfigSnapshot) {
    if (!this.current || generation(config) !== generation(this.current.config))
      this.current = { config, entries: inventory(config.policy), changed: new Set() }
  }
  begin(path: string, binary: string) {
    const state = this.current
    const authority = /^\/_network\/([^/]+)\//.exec(path)?.[1]
    if (!state || !authority || !state.entries.size) return
    const [host, port = '443'] = authority.split(':')
    if (!host) return
    const ids = new Set<string>()
    for (const rule of Object.values(state.config.policy!.networkPolicies)) {
      if (rule.binaries.length && !rule.binaries.some((b) => b.path === binary)) continue
      for (const ep of rule.endpoints) {
        if (!matches(ep.host.toLowerCase(), host, '.')) continue
        const entry = describeEndpoint(ep)
        if (entry.ports.includes(Number(port))) ids.add(entry.endpointId)
      }
    }
    return (result: Result) => {
      if (this.current !== state || !ids.size || !Result[result] || result <= Result.NO_OBSERVED_EXCHANGE)
        return
      for (const id of ids) {
        state.entries.get(id)!.lastResult = result
        state.changed.add(id)
      }
      if (!this.pending) void this.flush()
    }
  }
  private async flush() {
    this.pending = true
    try {
      while (this.current?.changed.size) {
        const state = this.current
        const { policyHash, providerEnvRevision } = state.config
        const observedEndpointIds = [...state.changed]
        state.changed.clear()
        const request = create(ReportEndpointStatusRequestSchema, {
          policyHash,
          providerEnvRevision,
          reportSequence: ++this.sequence,
          observedEndpointIds,
          observations: [...state.entries.values()].map(({ endpointId, lastResult }) => ({
            endpointId,
            result: lastResult,
          })),
        })
        for (let attempt = 0; attempt < 3 && state === this.current; attempt++) {
          try {
            await this.deliver(request)
            break
          } catch {
            // Retry the identical report, including its sequence and timestamps.
            if (attempt !== 2) await new Promise((resolve) => setTimeout(resolve, 100 * (attempt + 1)))
            else if (state === this.current) {
              for (const id of observedEndpointIds) state.changed.add(id)
              return
            }
          }
        }
      }
    } finally {
      this.pending = false
    }
  }
}
