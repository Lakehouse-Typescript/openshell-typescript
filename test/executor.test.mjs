import test from 'node:test'
import assert from 'node:assert/strict'
import { createOpenShellExecutor, SandboxClient } from '../dist/index.js'

function request(options = {}) {
  return {
    command: 'check',
    timeoutMs: 1001,
    signal: new AbortController().signal,
    readFile() {
      assert.fail('unexpected workspace read')
    },
    ...options,
  }
}

// Exercise the real SDK's buffered exec for staging and streamed exec for
// output, substituting the sandbox operations that need Linux namespaces.
function fixture(t, stream) {
  let count = 0
  t.mock.method(SandboxClient.prototype, 'create', async () => ({ name: 'test-' + ++count }))
  t.mock.method(SandboxClient.prototype, 'execStream', stream)
}

test('executor stages only selected files and rereads them in fresh sandboxes', async (t) => {
  const path = 'src/a note.txt'
  const files = [path, path]
  const executor = createOpenShellExecutor({ files })
  files.push('unselected')
  const seen = []
  fixture(t, async function* (name, argv, options) {
    seen.push({ name, argv, options })
    if (!options.stdin) yield { stream: 'stdout', data: Buffer.from('checked') }
    yield { type: 'exit', exitCode: 0 }
  })
  for (const [index, text] of ['hello', 'updated 🌲'].entries()) {
    const req = request({
      readFile(file) {
        assert.equal(file, path)
        return { text, mode: index === 0 ? 0o644 : 0o755 }
      },
    })
    assert.deepEqual(await executor.execute(req), { exit_code: 0, aggregated_output: 'checked' })
    const [stage, run] = seen.splice(0)
    assert.equal(stage.name, 'test-' + (index + 1))
    assert.equal(run.name, stage.name)
    assert.deepEqual(stage.argv.slice(4), [
      '/sandbox/src',
      '/sandbox/' + path,
      String(Buffer.byteLength(text)),
      index === 0 ? '600' : '700',
    ])
    assert.deepEqual(stage.options.stdin, Buffer.from(text))
    assert.deepEqual(run.argv, ['/bin/sh', '-c', req.command])
    assert.deepEqual(run.options, { noLoginShell: true, timeoutSecs: 2, signal: req.signal })
    assert.equal(stage.options.signal, req.signal)
  }
})

test('exec preserves split UTF-8 and nonzero exit codes and drains large streams', async (t) => {
  const emoji = Buffer.from('🌲')
  let drained = 0
  fixture(t, async function* (_, argv) {
    yield { stream: 'stdout', data: emoji.subarray(0, 2) }
    yield { stream: 'stdout', data: emoji.subarray(2) }
    yield { stream: 'stderr', data: Buffer.from('failure') }
    if (argv[2] === 'large') {
      for (let i = 0; i < 64; i++) {
        yield { stream: 'stdout', data: Buffer.alloc(16384, 97) }
        drained++
      }
    }
    yield { type: 'exit', exitCode: 13 }
  })
  const executor = createOpenShellExecutor()
  assert.deepEqual(await executor.execute(request()), { exit_code: 13, aggregated_output: '🌲failure' })
  const large = await executor.execute(request({ command: 'large' }))
  assert.equal(large.exit_code, 13)
  assert.equal(
    large.aggregated_output,
    '🌲failure' + 'a'.repeat(32768 - '🌲failure'.length) + '\n[truncated]',
  )
  assert.equal(drained, 64)
})

test('incomplete streams, failed staging and unreadable inputs fail the command', async (t) => {
  let runs = 0
  fixture(t, async function* (_, argv, options) {
    if (options.stdin) yield { type: 'exit', exitCode: 1 }
    else runs++
  })
  const executor = createOpenShellExecutor({ files: ['note'] })
  await assert.rejects(
    executor.execute(
      request({
        readFile() {
          throw new Error('ignored')
        },
      }),
    ),
    /ignored/,
  )
  await assert.rejects(executor.execute(request({ readFile: () => ({ text: '', mode: 0o644 }) })), /stage/)
  assert.equal(runs, 0)
  await assert.rejects(createOpenShellExecutor().execute(request()), /without an exit/)
  assert.equal(runs, 1)
})

test('invalid paths and cancelled staging never dispatch the command', async (t) => {
  assert.throws(() => createOpenShellExecutor({ files: 'note' }), /array/)
  for (const path of ['', '/absolute', 'a/../b', 'a//b', 'a/./b', 'a\\b', 'bad\0name'])
    assert.throws(() => createOpenShellExecutor({ files: [path] }), /relative/)
  const controller = new AbortController()
  let calls = 0
  fixture(t, async function* () {
    calls++
    controller.abort()
    yield { type: 'exit', exitCode: 0 }
  })
  const executor = createOpenShellExecutor({ files: ['note'] })
  const req = request({ signal: controller.signal, readFile: () => ({ text: 'ok', mode: 0o644 }) })
  await assert.rejects(executor.execute(req), { name: 'AbortError' })
  await assert.rejects(executor.execute(req), { name: 'AbortError' })
  assert.equal(calls, 1)
})
