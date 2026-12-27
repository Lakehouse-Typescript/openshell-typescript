import { test } from 'node:test'
import { strict as assert } from 'node:assert'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises'
import { spawnSync } from 'node:child_process'
import { Code } from '@connectrpc/connect'
import { gatewayProfile, startLocalSandbox, startGateway, runLocal } from '../dist/index.js'
import { records, frame } from '../dist/wire.js'

test('profile selection checks protocol, name and authentication mode', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'openshell-profile-'))
  t.after(() => rm(dir, { recursive: true, force: true }))
  const root = join(dir, 'openshell', 'gateways', 'dev')
  await mkdir(root, { recursive: true })
  const profile = (auth_mode, gateway_endpoint) =>
    writeFile(join(root, 'metadata.json'), JSON.stringify({ auth_mode, gateway_endpoint }))
  assert.throws(() => gatewayProfile('../dev', dir), /profile name/)
  await profile('plaintext', 'http://127.0.0.1:1234')
  assert.deepEqual(gatewayProfile('dev', dir), { gateway: 'http://127.0.0.1:1234' })
  await profile('mtls', 'http://127.0.0.1:1234')
  assert.throws(() => gatewayProfile('dev', dir), /HTTPS/)
  await profile('oidc', 'https://example.org')
  assert.throws(() => gatewayProfile('dev', dir), /explicit authentication/)
  await profile('plaintext', 'file:///tmp')
  assert.throws(() => gatewayProfile('dev', dir), /gateway URL/)
})

test('invalid configuration and busy ports fail before serving', async (t) => {
  await assert.rejects(startGateway({ token: '' }), /bearer token/)
  await assert.rejects(startGateway({ maxSandboxes: 0 }), /positive integer/)
  await assert.rejects(startGateway({ mtls: {}, token: 'abc' }), /authentication method/)
  const server = await startGateway()
  t.after(server.close)
  await assert.rejects(startGateway({ port: Number(new URL(server.url).port) }), { code: 'EADDRINUSE' })
  await assert.rejects(runLocal(['true'], { signal: AbortSignal.abort() }), { name: 'AbortError' })
})
test('frame parser handles empty, split and coalesced records and rejects incomplete data', async () => {
  const bytes = Buffer.concat([frame(3, ''), frame(4, 'one'), frame(4, 'two')])
  for (let size = 1; size <= bytes.length; size++) {
    async function* split() {
      for (let i = 0; i < bytes.length; i += size) yield bytes.subarray(i, i + size)
    }
    const result = await Array.fromAsync(records(split()))
    assert.deepEqual(
      result.map((i) => [i.tag, i.data.toString()]),
      [
        [3, ''],
        [4, 'one'],
        [4, 'two'],
      ],
    )
  }
  async function* broken() {
    yield bytes.subarray(0, -1)
  }
  await assert.rejects(Array.fromAsync(records(broken())), /Truncated/)
})
test(
  'forwarding reaches a process in the private network and tears down cleanly',
  { timeout: 8000 },
  async (t) => {
    const {
      client,
      sandbox: { name },
      close,
    } = await startLocalSandbox()
    t.after(close)
    const session = await client.sandbox.execInteractive(
      name,
      [
        'node',
        '-e',
        "require('http').createServer((q,r)=>r.end('inside')).listen(33001,'127.0.0.1',()=>console.log('ready'))",
      ],
      { tty: false, timeoutSecs: 5 },
    )
    const output = session.output[Symbol.asyncIterator]()
    assert.equal((await output.next()).value.data.toString(), 'ready\n')
    const errors = []
    const handle = await client.sandbox.forward(name, {
      targetPort: 33001,
      onConnectionError: (e) => errors.push(e),
    })
    try {
      const response = await fetch('http://' + handle.localHost + ':' + handle.localPort, {
        headers: { connection: 'close' },
      })
      assert.equal(await response.text(), 'inside')
      assert.deepEqual(errors, [])
    } finally {
      await handle.close()
      await handle.closed
      session.cancel()
    }
  },
)
test('malformed interactive streams and invalid working directories are rejected', async (t) => {
  const {
    client,
    sandbox: { name },
    close,
  } = await startLocalSandbox()
  t.after(close)
  async function* empty() {}
  await assert.rejects(Array.fromAsync(client.raw.execSandboxInteractive(empty())), {
    code: Code.InvalidArgument,
  })
  await assert.rejects(client.sandbox.exec(name, ['true'], { workdir: 'relative' }), {
    connectCode: Code.InvalidArgument,
  })
  await assert.rejects(client.sandbox.exec(name, [], {}), { connectCode: Code.InvalidArgument })
  const status = await Array.fromAsync(
    client.raw.watchSandbox({ sandbox: name, followStatus: true, stopOnTerminal: true }),
  )
  assert.equal(status[0].payload.value.metadata.name, name)
})
test('CLI forwards argv, stdin and status codes', () => {
  const child = spawnSync(
    process.execPath,
    ['dist/cli.js', 'run', '-i', '-e', 'ITEM=a=b', '--', 'sh', '-c', 'printf %s "$ITEM"; cat; exit 23'],
    { input: 'ok', encoding: 'utf8', timeout: 5000 },
  )
  assert.equal(child.status, 23, child.stderr)
  assert.equal(child.stdout, 'a=bok')
})
