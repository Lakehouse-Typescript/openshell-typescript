import { execFileSync, spawnSync, spawn } from 'node:child_process'
import { once } from 'node:events'
import { randomBytes, X509Certificate } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import assert from 'node:assert/strict'

const cwd = mkdtempSync(join(tmpdir(), 'openshell-package-'))
try {
  const [{ filename }] = JSON.parse(
    execFileSync('npm', ['pack', '--json', '--ignore-scripts', '--pack-destination', cwd], {
      encoding: 'utf8',
    }),
  )
  writeFileSync(join(cwd, 'package.json'), JSON.stringify({ private: true, type: 'module' }))
  execFileSync('npm', ['install', '--no-audit', '--no-fund', '--ignore-scripts', join(cwd, filename)], {
    cwd,
  })
  const bin = join(cwd, 'node_modules/.bin/openshell-ts')
  const env = { ...process.env, OPENSHELL_TOKEN: randomBytes(32).toString('hex') }
  for (const key of [
    'OPENSHELL_CA',
    'OPENSHELL_KEY',
    'OPENSHELL_CERT',
    'OPENSHELL_WORKSPACE',
    'OPENSHELL_GATEWAY_ENDPOINT',
    'OPENSHELL_GATEWAY',
  ])
    delete env[key]
  const opts = { cwd, env, encoding: 'utf8', timeout: 10000 }
  const command = (...args) => execFileSync(bin, args, opts).trim()
  const result = spawnSync(bin, ['run', '-i', '--', 'sh', '-c', 'cat; echo oops >&2; exit 19'], {
    ...opts,
    input: 'stdin',
  })
  assert.equal(result.status, 19, result.stderr)
  assert.equal(result.stdout, 'stdin')
  assert.equal(result.stderr, 'oops\n')
  writeFileSync(
    join(cwd, 'consumer.ts'),
    [
      "import {runLocal,workloadApi,type GatewayOptions} from 'openshell-typescript'",
      "const workload = workloadApi('/run/spiffe/workload.sock')",
      'const options:GatewayOptions={providerRoutes:[]}',
      "import {OpenShell} from 'openshell-typescript/raw'",
      "const result=await runLocal(['printf','installed'])",
      "if (result.stdout.toString()!=='installed'||!OpenShell.methods.length) throw Error('unexpected result')",
    ].join('\n'),
  )
  execFileSync(
    resolve('node_modules/.bin/tsc'),
    [
      '--module',
      'nodenext',
      '--target',
      'es2023',
      '--strict',
      '--types',
      'node',
      '--typeRoots',
      resolve('node_modules/@types'),
      'consumer.ts',
    ],
    { cwd, stdio: 'inherit' },
  )
  execFileSync(process.execPath, ['consumer.js'], opts)
  const keyFile = join(cwd, 'private-key')
  writeFileSync(keyFile, randomBytes(32), { mode: 0o600 })
  const combined = join(cwd, 'routes.json')
  const routes = ['provider-routes', 'workload-routes'].flatMap((name) =>
    JSON.parse(
      readFileSync(join(cwd, 'node_modules/openshell-typescript/examples/' + name + '.json'), 'utf8'),
    ),
  )
  writeFileSync(combined, JSON.stringify(routes))
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-nodes',
      '-days',
      '1',
      '-subj',
      '/CN=localhost',
      '-addext',
      'subjectAltName=IP:127.0.0.1',
      '-out',
      'peer.crt',
      '-keyout',
      'peer.key',
    ],
    { cwd, stdio: 'ignore' },
  )
  const pin = new X509Certificate(readFileSync(join(cwd, 'peer.crt'))).fingerprint256
  writeFileSync(join(cwd, 'replicas.json'), JSON.stringify({ first: pin }))
  const server = spawn(
    bin,
    [
      'gateway',
      'start',
      '--port',
      '0',
      '--peer-port',
      '0',
      '--peer-cert',
      'peer.crt',
      '--peer-key',
      'peer.key',
      '--peer-ca',
      'peer.crt',
      '--peer-replicas',
      'replicas.json',
      '--state-dir',
      join(cwd, 'state'),
      '--refresh-routes',
      join(cwd, 'node_modules/openshell-typescript/examples/refresh-routes.json'),
      '--network-routes',
      join(cwd, 'node_modules/openshell-typescript/examples/network-routes.json'),
      '--provider-routes',
      combined,
      '--vault-key-file',
      keyFile,
      '--service-port',
      '0',
    ],
    {
      cwd,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  )
  const exit = once(server, 'exit')
  try {
    const signal = AbortSignal.timeout(5000)
    const [[address], [info]] = await Promise.all([
      once(server.stdout, 'data', { signal }),
      once(server.stderr, 'data', { signal }),
    ])
    server.stderr.resume()
    const peerUrl = info
      .toString()
      .trim()
      .match(/^Peer listener (https:\/\/127\.0\.0\.1:\d+)$/)?.[1]
    assert.ok(peerUrl, info.toString())
    writeFileSync(
      join(cwd, 'peer.mjs'),
      [
        "import {OpenShellClient} from 'openshell-typescript'",
        "import {readFileSync} from 'node:fs'",
        "const cert=readFileSync('peer.crt')",
        "const client=await OpenShellClient.connect({gateway:process.argv[2],caCert:cert,clientCert:cert,clientKey:readFileSync('peer.key')})",
        "await client.raw.peerNotifyConfigUpdate({scope:{case:'allConnected',value:true}},{timeoutMs:3000})",
      ].join('\n'),
    )
    execFileSync(process.execPath, ['peer.mjs', peerUrl], opts)
    env.OPENSHELL_GATEWAY_ENDPOINT = address.toString().trim()
    assert.equal(JSON.parse(command('health')).status, 'healthy')
    assert.equal(
      JSON.parse(command('sandbox', 'create', '--name', 'smoke', '--expose', '8080')).phase,
      'ready',
    )
    assert.equal(command('sandbox', 'exec', 'smoke', '--', 'pwd'), '/sandbox')
    const json = (...args) => JSON.parse(command(...args))
    const status = json('sandbox', 'status', 'smoke')
    assert.equal(status.configurationActivated, true)
    assert.equal(status.configurationAdmission.instanceId, status.mainProcessInstanceId)
    const policy = (...args) => json('policy', ...args)
    const draft = (verb, ...args) => policy('draft', verb, 'smoke', ...args)
    const file = join(cwd, 'review.json')
    assert.equal(
      command(
        'sandbox',
        'exec',
        'smoke',
        '--',
        'sh',
        '-ec',
        'curl -sS -w "%{http_code}" "$OPENSHELL_NETWORK_URL/example.org/"',
      ),
      '403',
    )
    const review = draft('list', '--status', 'pending')
    const chunk = review.chunks[0]
    assert.equal(draft('approve', chunk.id, '--token', chunk.reviewToken).policyVersion, 2)
    assert.equal(draft('undo', chunk.id).policyVersion, 3)
    writeFileSync(file, JSON.stringify(chunk.proposedRule))
    assert.equal(draft('edit', chunk.id, file).edited, chunk.id)
    writeFileSync(file, JSON.stringify(draft('list')))
    assert.equal(draft('approve-all', file).chunksApproved, 1)
    assert.equal(draft('undo', chunk.id).policyVersion, 5)
    assert.equal(draft('reject', chunk.id, '--reason', 'finished').rejected, chunk.id)
    assert.equal(draft('clear').chunksCleared, 0)
    assert.equal(draft('history').entries.at(-1).eventType, 'rejected')
    assert.equal(
      policy('set', 'smoke', join(cwd, 'node_modules/openshell-typescript/examples/network.yaml')).version,
      6,
    )
    writeFileSync(file, JSON.stringify([{ removeRule: { ruleName: 'homepage' } }]))
    assert.equal(policy('update', 'smoke', file).version, 7)
    assert.equal(policy('list', 'smoke').length, 7)
    const fixture = randomBytes(32).toString('hex')
    env.TEST_VALUE = fixture
    const secret = json('secret', 'create', 'example', '--value-env', 'TEST_VALUE', '--label', 'use=test')
    assert.equal(JSON.stringify(secret).includes(fixture), false)
    assert.deepEqual(json('secret', 'list', '--selector', 'use=test'), [secret])
    assert.deepEqual(json('secret', 'get', 'example'), secret)
    const update = spawnSync(bin, ['secret', 'update', 'example', '--value-file', '-', '--clear-labels'], {
      ...opts,
      input: fixture + '-new',
    })
    assert.equal(update.status, 0, update.stderr)
    assert.equal(update.stdout.includes(fixture), false)
    assert.deepEqual(JSON.parse(update.stdout).metadata.labels, {})
    json('secret', 'delete', 'example')
    delete env.TEST_VALUE
    const profile = join(cwd, 'node_modules/openshell-typescript/examples/static-provider.yaml')
    assert.ok(json('provider', 'profile', 'lint', '-f', profile).valid)
    assert.ok(json('provider', 'profile', 'import', '-f', profile).imported)
    assert.equal(json('provider', 'profile', 'list').length, 1)
    assert.equal(json('provider', 'profile', 'describe', 'sample-api').scope, 'workspace')
    assert.ok(
      json('provider', 'profile', 'update', 'sample-api', '-f', profile, '--version-pin', '1').updated,
    )
    env.SAMPLE_API_KEY = fixture
    const provider = json(
      'provider',
      'create',
      'demo',
      '--type',
      'sample-api',
      '--credential',
      'SAMPLE_API_KEY',
    )
    assert.equal(provider.credentials.SAMPLE_API_KEY, 'REDACTED')
    assert.equal(JSON.stringify(provider).includes(fixture), false)
    assert.deepEqual(json('provider', 'list'), [provider])
    assert.deepEqual(json('provider', 'get', 'demo'), provider)
    assert.equal(json('provider', 'update', 'demo', '--config', 'MODE=test').config.MODE, 'test')
    const attached = json('sandbox', 'provider', 'attach', 'smoke', 'demo', '--wait')
    assert.equal(attached.changed, true)
    assert.equal(json('sandbox', 'provider', 'list', 'smoke').length, 1)
    assert.equal(
      json('sandbox', 'provider', 'status', 'smoke', 'demo', '--receipt', attached.receipt.receiptId).state,
      'READY',
    )
    assert.equal(attached.status.state, 'READY')
    assert.match(command('sandbox', 'exec', 'smoke', '--', 'printenv', 'SAMPLE_API_KEY'), /^openshell-/)
    assert.equal(json('sandbox', 'provider', 'detach', 'smoke', 'demo', '--wait').status.state, 'REVOKED')
    json('provider', 'delete', 'demo')
    json('provider', 'profile', 'delete', 'sample-api')
    delete env.SAMPLE_API_KEY
    const workload = join(cwd, 'node_modules/openshell-typescript/examples/workload-provider.yaml')
    assert.ok(json('provider', 'profile', 'import', '-f', workload).imported)
    json('provider', 'create', 'workload', '--type', 'workload-api')
    assert.equal(json('sandbox', 'provider', 'attach', 'smoke', 'workload', '--wait').status.state, 'READY')
    assert.match(
      command('sandbox', 'exec', 'smoke', '--', 'printenv', 'SAMPLE_WORKLOAD_TOKEN'),
      /^openshell-/,
    )
    json('sandbox', 'provider', 'detach', 'smoke', 'workload', '--wait')
    json('provider', 'delete', 'workload')
    json('provider', 'profile', 'delete', 'workload-api')
    const oauth = join(cwd, 'node_modules/openshell-typescript/examples/oauth-provider.yaml')
    assert.ok(json('provider', 'profile', 'import', '-f', oauth).imported)
    env.SAMPLE_ACCESS_TOKEN = randomBytes(32).toString('hex')
    env.CLIENT_SECRET = randomBytes(32).toString('hex')
    json('provider', 'create', 'renewable', '--type', 'renewable-api', '--credential', 'SAMPLE_ACCESS_TOKEN')
    const renew = (op, ...args) =>
      json('provider', 'refresh', op, 'renewable', '--credential-key', 'SAMPLE_ACCESS_TOKEN', ...args)
    const configured = renew(
      'configure',
      '--strategy',
      'oauth2-client-credentials',
      '--material',
      'client_id=sample',
      '--secret-material-env',
      'client_secret=CLIENT_SECRET',
      '--credential-expires-at',
      String(Date.now() + 3600000),
    )
    assert.equal(configured.status, 'configured')
    assert.equal(JSON.stringify(configured).includes(env.CLIENT_SECRET), false)
    assert.deepEqual(renew('status'), [configured])
    renew('delete')
    json('provider', 'delete', 'renewable')
    json('provider', 'profile', 'delete', 'renewable-api')
    delete env.SAMPLE_ACCESS_TOKEN
    delete env.CLIENT_SECRET
    assert.equal(json('whoami').subject, 'local')
    assert.equal(json('workspace', 'member', 'add', 'alice', '--role', 'user').principalSubject, 'alice')
    assert.equal(json('workspace', 'member', 'list').length, 1)
    json('workspace', 'member', 'remove', 'alice')
    const route = json('service', 'expose', 'smoke', '8081', 'web')
    assert.equal(json('service', 'get', 'smoke', 'web').url, route.url)
    assert.equal(json('service', 'list', 'smoke').length, 2)
    assert.equal(json('service', 'get', 'smoke').endpoint.targetPort, 8080)
    json('service', 'delete', 'smoke', 'web')
    const key = 'ocsf_json_enabled'
    json('settings', 'set', '--global', '--key', key, '--value', 'yes')
    assert.equal(json('settings', 'get', 'smoke').settings[key].value.value.value, true)
    assert.equal(json('settings', 'delete', '--global', '--key', key).deleted, true)
    json('sandbox', 'stop', 'smoke')
    json('policy', 'set-global', join(cwd, 'node_modules/openshell-typescript/examples/readonly.yaml'))
    assert.equal(json('policy', 'clear-global').deleted, true)
    json('sandbox', 'update', 'smoke', '--env', 'GREETING=installed')
    json('sandbox', 'start', 'smoke')
    assert.equal(command('sandbox', 'exec', 'smoke', '--', 'printenv', 'GREETING'), 'installed')
    assert.equal(JSON.parse(command('sandbox', 'delete', 'smoke')).outcome, 'completed')
  } finally {
    server.kill('SIGTERM')
    await exit
  }
  console.log('Verified installation, declarations, SDK, CLI and local gateway')
} finally {
  rmSync(cwd, { recursive: true, force: true })
}
