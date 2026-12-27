import assert from 'node:assert/strict'
import test from 'node:test'
import { create } from '@bufbuild/protobuf'
import { Journal } from '../dist/journal.js'
import { WatchSandboxRequestSchema } from '../dist/raw.js'

function journal() {
  return new Journal({ metadata: { id: 'demo', resourceVersion: 1n } }, () => {})
}

function watch(log, options, signal = AbortSignal.timeout(2000)) {
  return log.watch(create(WatchSandboxRequestSchema, { followLogs: true, ...options }), signal)
}

test('sinceTime includes the boundary and distinguishes nanoseconds', () => {
  const log = journal()
  log.log('first')
  const [line] = log.logs([], '')
  assert.deepEqual(log.logs([], '', line.eventTime), [line])
  const after = { ...line.eventTime, nanos: line.eventTime.nanos + 1 }
  assert.deepEqual(log.logs([], '', after), [])
})

test('tail selects each kind independently and returns the matching records in cursor order', async () => {
  const log = journal()
  log.log('older')
  log.draft(1n, 1, 1, 'before')
  log.log('include')
  log.draft(2n, 1, 2, 'after')
  log.log('filtered', 'other')
  log.close()
  const events = await Array.fromAsync(
    watch(log, {
      logSources: ['gateway'],
      followEvents: true,
      logTailLines: 1,
      eventTail: 2,
    }),
  )
  assert.deepEqual(
    events.map(({ payload: { value } }) => value.message ?? value.summary),
    ['before', 'include', 'after'],
  )
})

test('closing a journal drains the records appended during delivery', async () => {
  const log = journal()
  const events = watch(log, {})
  const first = events.next()
  log.log('start')
  assert.equal((await first).value.payload.value.message, 'start')
  log.log('finish')
  log.close()
  const rest = await Array.fromAsync(events)
  assert.deepEqual(
    rest.map((event) => event.payload.value.message),
    ['finish'],
  )
})

test('cancelling a watch stops a tail already in progress', async () => {
  const log = journal()
  log.log('first')
  log.log('second')
  const controller = new AbortController()
  const events = watch(log, { logTailLines: 2 }, controller.signal)
  assert.equal((await events.next()).value.payload.value.message, 'first')
  controller.abort()
  assert.equal((await events.next()).done, true)
})
