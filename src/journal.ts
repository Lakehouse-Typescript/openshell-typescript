import { randomUUID } from 'node:crypto'
import { create } from '@bufbuild/protobuf'
import { timestampNow, type Timestamp } from '@bufbuild/protobuf/wkt'
import { Code, ConnectError } from '@connectrpc/connect'
import {
  SandboxStreamEventSchema,
  SandboxPhase,
  type SandboxStreamEvent,
  type Sandbox,
  type WatchSandboxRequest,
} from './raw.js'

const levels = ['TRACE', 'DEBUG', 'INFO', 'WARN', 'ERROR']
function logFilter(sources: string[], minLevel: string, since?: Timestamp) {
  const level = levels.indexOf(minLevel.toUpperCase())
  if (minLevel && level < 0) throw new ConnectError('Unknown minimum log level', Code.InvalidArgument)
  return (event: SandboxStreamEvent) => {
    if (event.payload.case !== 'log') return false
    const line = event.payload.value
    return (
      (!sources.length || sources.includes(line.source)) &&
      levels.indexOf(line.level) >= level &&
      (!since ||
        line.eventTime!.seconds > since.seconds ||
        (line.eventTime!.seconds === since.seconds && line.eventTime!.nanos >= since.nanos))
    )
  }
}

export class Journal {
  private readonly generation = randomUUID()
  private seq = 0
  private history: SandboxStreamEvent[] = []
  private listeners = new Set<() => void>()
  private closed = false
  constructor(
    private sandbox: Sandbox,
    private save: () => void,
  ) {}
  private emit() {
    for (const notify of this.listeners) notify()
  }
  close() {
    this.closed = true
    this.emit()
  }
  private cursor(n: number) {
    return this.generation + ':' + String(n).padStart(16, '0')
  }
  private append(payload: SandboxStreamEvent['payload']) {
    this.history.push(create(SandboxStreamEventSchema, { payload, cursor: this.cursor(++this.seq) }))
    if (this.history.length > 1024) this.history.shift()
    this.emit()
  }
  log(message: string, source = 'gateway', level = 'INFO') {
    this.append(
      create(SandboxStreamEventSchema, {
        payload: {
          case: 'log',
          value: {
            sandboxId: this.sandbox.metadata!.id,
            source,
            level,
            message: message.slice(0, 8192),
            eventTime: timestampNow(),
          },
        },
      }).payload,
    )
  }
  draft(draftVersion: bigint, newChunks: number, totalPending: number, summary: string) {
    this.append(
      create(SandboxStreamEventSchema, {
        payload: { case: 'draftPolicyUpdate', value: { draftVersion, newChunks, totalPending, summary } },
      }).payload,
    )
  }
  phase(phase: SandboxPhase) {
    if (
      [
        SandboxPhase.STOPPING,
        SandboxPhase.STOPPED,
        SandboxPhase.ERROR,
        SandboxPhase.DELETING,
        SandboxPhase.COMPLETED,
      ].includes(phase)
    ) {
      this.sandbox.status!.configurationAdmission = undefined
      this.sandbox.status!.configurationActivated = false
      this.sandbox.status!.endpointStatuses = []
    }
    this.sandbox.status!.phase = phase
    this.sandbox.metadata!.resourceVersion++
    this.save()
    const reason = SandboxPhase[phase]!
    const message = 'Sandbox ' + reason.toLowerCase()
    this.append(
      create(SandboxStreamEventSchema, {
        payload: {
          case: 'event',
          value: {
            source: 'gateway',
            type: phase === SandboxPhase.ERROR ? 'Warning' : 'Normal',
            reason,
            message,
            eventTime: timestampNow(),
          },
        },
      }).payload,
    )
    this.log(message)
  }
  logs(sources: string[], level: string, since?: Timestamp) {
    return this.history
      .filter(logFilter(sources, level, since))
      .flatMap((e) => (e.payload.case === 'log' ? [e.payload.value] : []))
  }
  private resume(token: string) {
    const match = /^([0-9a-f-]{36}):(\d{16})$/.exec(token)
    if (!match) throw new ConnectError('Invalid resume cursor', Code.InvalidArgument)
    const n = Number(match[2])
    if (match[1] !== this.generation || n <= this.seq - this.history.length)
      throw new ConnectError('Resume cursor expired', Code.OutOfRange)
    if (n > this.seq) throw new ConnectError('Cursor is ahead of this sandbox', Code.InvalidArgument)
    return n
  }
  async *watch(req: WatchSandboxRequest, signal: AbortSignal) {
    const match = logFilter(req.logSources, req.logMinLevel, req.sinceTime)
    const select = (e: SandboxStreamEvent) =>
      e.payload.case !== 'log' ? req.followEvents : req.followLogs && match(e)
    let next = req.resumeAfterCursor ? this.resume(req.resumeAfterCursor) : this.seq
    let version = 0n
    if (!req.resumeAfterCursor) {
      let logs = req.followLogs ? req.logTailLines : 0
      let events = req.followEvents ? req.eventTail : 0
      const tail: SandboxStreamEvent[] = []
      // Snapshot the tail before yielding. New records can arrive while a reader is paused.
      for (let i = this.history.length - 1; i >= 0 && (logs || events); i--) {
        const entry = this.history[i]!
        if (entry.payload.case === 'log') {
          if (!logs || !match(entry)) continue
          logs--
        } else {
          if (!events) continue
          events--
        }
        tail.push(entry)
      }
      for (let i = tail.length - 1; i >= 0; i--) {
        if (signal.aborted) return
        yield tail[i]!
      }
    }
    while (!signal.aborted) {
      if (next < this.seq - this.history.length)
        throw new ConnectError('Watch buffer expired', Code.OutOfRange)
      const pending = this.history.slice(next - this.seq + this.history.length).filter(select)
      next = this.seq
      for (const event of pending) {
        if (signal.aborted) return
        yield event
      }
      if (signal.aborted) return
      if (req.followStatus && version !== this.sandbox.metadata!.resourceVersion) {
        version = this.sandbox.metadata!.resourceVersion
        yield create(SandboxStreamEventSchema, { payload: { case: 'sandbox', value: this.sandbox } })
      }
      if (next !== this.seq || signal.aborted) continue
      if (
        this.closed ||
        (req.stopOnTerminal &&
          [SandboxPhase.READY, SandboxPhase.STOPPED, SandboxPhase.COMPLETED, SandboxPhase.ERROR].includes(
            this.sandbox.status!.phase,
          ))
      )
        return
      await new Promise<void>((resolve) => {
        const done = () => {
          signal.removeEventListener('abort', done)
          this.listeners.delete(done)
          resolve()
        }
        signal.addEventListener('abort', done, { once: true })
        this.listeners.add(done)
      })
    }
  }
}
