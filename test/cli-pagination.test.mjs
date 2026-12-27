import test from 'node:test'
import assert from 'node:assert/strict'
import { Command } from 'commander'
import { policyCommands } from '../dist/policy-cli.js'

function listing(tokens) {
  const calls = []
  const output = []
  const raw = {
    async listSandboxPolicies({ pageToken }) {
      calls.push(pageToken)
      return { revisions: [{ version: calls.length, policy: {} }], nextPageToken: tokens.shift() ?? '' }
    },
  }
  const command = new Command()
  policyCommands(command, async () => ({ raw }), () => 'local', (rows) => output.push(rows))
  return { calls, output, run: () => command.parseAsync(['list', 'demo'], { from: 'user' }) }
}

test('listing revisions keeps every page in order and omits policy details', async () => {
  const { calls, output, run } = listing(['a', 'b'])
  await run()
  assert.deepEqual(calls, ['', 'a', 'b'])
  assert.deepEqual(output, [[{ version: 1 }, { version: 2 }, { version: 3 }]])
})

test('listing stops at a repeated page token before printing duplicate rows', async () => {
  const { calls, output, run } = listing(['a', 'b', 'a'])
  await assert.rejects(run(), /repeated page token/i)
  assert.deepEqual(calls, ['', 'a', 'b'])
  assert.deepEqual(output, [])
})
