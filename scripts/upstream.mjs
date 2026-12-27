import { execFileSync, execFile, spawn } from 'node:child_process'
import { readFileSync, mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { tmpdir } from 'node:os'
import { promisify } from 'node:util'
import assert from 'node:assert/strict'
import { createServer as createIssuer, get as httpsGet } from 'node:https'
import { randomBytes, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { startGateway, gatewayProfile, OpenShellClient } from '../dist/index.js'

if (!process.argv[2]) throw new Error('Pass the path of the upstream sdk-typescript checkout after npm ci')
const checkout = resolve(process.argv[2])
const config = mkdtempSync(join(tmpdir(), 'openshell-interop-'))
const root = join(config, 'openshell/gateways/interop')
const cwd = join(root, 'mtls')
mkdirSync(cwd, { recursive: true })
const openssl = (...args) => execFileSync('openssl', args, { cwd, stdio: ['ignore', 'ignore', 'pipe'] })
const read = (file) => readFileSync(join(cwd, file))
try {
  openssl(
    'req',
    '-x509',
    '-newkey',
    'rsa:2048',
    '-nodes',
    '-keyout',
    'ca.key',
    '-out',
    'ca.crt',
    '-days',
    '1',
    '-subj',
    '/CN=Local test CA',
  )
  for (const name of ['server', 'tls']) {
    openssl(
      'req',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      name + '.key',
      '-out',
      name + '.csr',
      '-subj',
      '/CN=' + name,
    )
    writeFileSync(
      join(cwd, 'config'),
      name === 'server'
        ? 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth'
        : 'extendedKeyUsage=clientAuth',
    )
    openssl(
      'x509',
      '-req',
      '-in',
      name + '.csr',
      '-CA',
      'ca.crt',
      '-CAkey',
      'ca.key',
      '-CAcreateserial',
      '-days',
      '1',
      '-out',
      name + '.crt',
      '-extfile',
      'config',
    )
  }
  const applicationSecret = randomUUID(),
    renewedToken = randomUUID()
  let rotations = 0
  const issuer = createIssuer({ cert: read('server.crt'), key: read('server.key') }, async (req, res) => {
    let body = ''
    for await (const chunk of req) body += chunk
    const form = new URLSearchParams(body)
    if (
      req.url !== '/token' ||
      req.method !== 'POST' ||
      form.get('client_secret') !== applicationSecret ||
      form.get('client_id') !== 'demo' ||
      form.get('grant_type') !== 'client_credentials'
    ) {
      res.writeHead(400)
      res.end()
      return
    }
    rotations++
    res.setHeader('content-type', 'application/json')
    res.end(JSON.stringify({ access_token: renewedToken, expires_in: 3600, token_type: 'Bearer' }))
  })
  issuer.listen(0, '127.0.0.1')
  await once(issuer, 'listening')
  issuer.unref()
  const tokenUrl = 'https://127.0.0.1:' + issuer.address().port + '/token'
  const events = []
  const gateway = await startGateway({
    refreshRoutes: [
      {
        workspace: 'default',
        provider: 'renewable',
        credential: 'SAMPLE_ACCESS_TOKEN',
        tokenUrl,
        ca: read('ca.crt').toString(),
      },
    ],
    providerRoutes: [
      {
        workspace: 'default',
        provider: 'nvidia-example',
        credential: 'NVIDIA_API_KEY',
        binary: '/usr/bin/curl',
        origin: 'https://integrate.api.nvidia.com',
        paths: ['/v1/models'],
        methods: ['GET'],
      },
      {
        workspace: 'default',
        provider: 'sample',
        credential: 'SAMPLE_API_KEY',
        binary: '/usr/bin/curl',
        origin: 'https://inference.example.org',
        paths: ['/v1/models'],
        methods: ['GET'],
      },
    ],
    vaultKey: randomBytes(32),
    enableSecretReveal: true,
    enableSecretEndpointUpdates: true,
    onCredentialAudit: (event) => events.push(event),
    stateDir: join(config, 'state'),
    imageDir: process.env.OPENSHELL_TEST_IMAGE_DIR,
    allowRootfs: !!process.env.OPENSHELL_TEST_ROOTFS,
    mtls: { ca: read('ca.crt'), cert: read('server.crt'), key: read('server.key') },
  })
  try {
    writeFileSync(
      join(root, 'metadata.json'),
      JSON.stringify({
        name: 'interop',
        gateway_endpoint: gateway.url,
        is_remote: false,
        gateway_port: Number(new URL(gateway.url).port),
        auth_mode: 'mtls',
      }),
    )
    const env = { ...process.env, OPENSHELL_GATEWAY: 'interop', XDG_CONFIG_HOME: config }
    const client = await OpenShellClient.connect(gatewayProfile('interop', config))
    assert.equal((await client.health()).status, 'healthy')
    const secretName = 'roundtrip'
    const fixture = randomUUID() + '\n'
    const secret = (await client.raw.createSecret({ name: secretName, value: fixture })).secret
    const replace = {
      name: secretName,
      expectedId: secret.metadata.id,
      expectedResourceVersion: secret.metadata.resourceVersion,
      refreshUse: { allowedEndpoints: ['https://Example.org:443/token', 'https://example.org/token'] },
    }
    const edit = (await client.raw.setSecretRefreshUse(replace)).secret
    assert.deepEqual(edit.refreshUse.allowedEndpoints, ['https://example.org/token'])
    assert.deepEqual(edit.valueUpdateTime, secret.valueUpdateTime)
    await assert.rejects(client.raw.setSecretRefreshUse(replace), /version changed/)
    assert.equal((await client.raw.revealSecret({ name: secretName })).value, fixture)
    await client.raw.deleteSecret({ name: secretName })
    assert.ok(events.some((e) => e.certificate && e.method === 'RevealSecret' && e.outcome === 'success'))
    assert.equal(JSON.stringify(events).includes(fixture.trim()), false)
    console.log('✓ audited mutual TLS secret operations')
    if (process.argv[3]) {
      const cli = async (...args) => {
        const child = promisify(execFile)(resolve(process.argv[3]), args, {
          env,
          timeout: 10000,
        })
        child.child.stdin.end()
        const result = await child
        console.log('✓ openshell', args[0], args[1])
        return result.stdout
      }
      const run = (...args) => cli('sandbox', ...args)
      const profilePath = resolve('examples/static-provider.yaml')
      const profile = (...args) => cli('provider', 'profile', ...args)
      await profile('lint', '-f', profilePath)
      await profile('import', '-f', profilePath)
      assert.match(await profile('list'), /sample-api/)
      assert.match(await profile('describe', 'sample-api'), /SAMPLE_API_KEY/)
      const provider = (...args) => cli('provider', ...args)
      env.SAMPLE_API_KEY = randomUUID()
      const added = await provider(
        'create',
        '--name',
        'sample',
        '--type',
        'sample-api',
        '--credential',
        'SAMPLE_API_KEY',
      )
      assert.equal(added.includes(env.SAMPLE_API_KEY), false)
      assert.match(await provider('list'), /sample/)
      assert.equal((await provider('get', 'sample')).includes(env.SAMPLE_API_KEY), false)
      const select = {
        name: 'sample',
        workspaceScope: { selection: { case: 'workspace', value: 'default' } },
        credentialKeys: ['SAMPLE_API_KEY'],
      }
      const readKey = async () =>
        (await client.raw.getProviderCredentials(select)).credentials.SAMPLE_API_KEY.value
      assert.equal(await readKey(), env.SAMPLE_API_KEY)
      await assert.rejects(
        client.raw.getProviderCredentials({ ...select, credentialKeys: ['SAMPLE_API_KEY', 'OTHER'] }),
        /exportable/,
      )
      await assert.rejects(
        client.raw.getProviderCredentials(select, { headers: { authorization: 'Bearer test' } }),
        /mutual TLS/,
      )
      await run('create', '--name', 'linked', '--detach')
      const link = (...args) => run('provider', ...args)
      await link('attach', 'linked', 'sample', '--wait', '--timeout', '4')
      assert.match(await link('list', 'linked'), /sample/)
      assert.match(await link('status', 'linked', 'sample', '-o', 'json'), /ready/i)
      const placeholder = await run('exec', 'linked', '--', 'printenv', 'SAMPLE_API_KEY')
      assert.match(placeholder, /^openshell-/)
      assert.equal(placeholder.includes(env.SAMPLE_API_KEY), false)
      env.SAMPLE_API_KEY = randomUUID()
      await provider('update', 'sample', '--credential', 'SAMPLE_API_KEY', '--wait', '--timeout', '4')
      assert.notEqual(await run('exec', 'linked', '--', 'printenv', 'SAMPLE_API_KEY'), placeholder)
      await link('detach', 'linked', 'sample', '--wait', '--timeout', '4')
      await run('delete', 'linked')
      assert.equal(await readKey(), env.SAMPLE_API_KEY)
      assert.ok(
        events.some((e) => e.method === 'GetProviderCredentials' && e.certificate && e.outcome === 'success'),
      )
      assert.equal(JSON.stringify(events).includes(env.SAMPLE_API_KEY), false)
      delete env.SAMPLE_API_KEY
      await provider('delete', 'sample')
      await profile('delete', 'sample-api')
      const renewable = join(config, 'oauth-provider.yaml')
      writeFileSync(
        renewable,
        readFileSync(resolve('examples/oauth-provider.yaml'), 'utf8').replace(
          'https://auth.example.org/token',
          tokenUrl,
        ),
      )
      await profile('lint', '-f', renewable)
      await profile('import', '-f', renewable)
      env.SAMPLE_ACCESS_TOKEN = randomUUID()
      await provider(
        'create',
        '--name',
        'renewable',
        '--type',
        'renewable-api',
        '--credential',
        'SAMPLE_ACCESS_TOKEN',
      )
      delete env.SAMPLE_ACCESS_TOKEN
      await client.raw.createSecret({
        name: 'app-secret',
        value: applicationSecret,
        refreshUse: { allowedEndpoints: [tokenUrl] },
      })
      const renewal = (op, ...args) =>
        provider('refresh', op, 'renewable', '--credential-key', 'SAMPLE_ACCESS_TOKEN', ...args)
      await renewal(
        'configure',
        '--strategy',
        'oauth2-client-credentials',
        '--material',
        'client_id=demo',
        '--material-secret',
        'client_secret=app-secret',
        '--credential-expires-at',
        String(Date.now() + 3600000),
      )
      assert.match(await renewal('status'), /configured/i)
      await renewal('rotate')
      assert.equal(rotations, 1)
      const issued = await client.raw.getProviderCredentials({
        ...select,
        name: 'renewable',
        credentialKeys: ['SAMPLE_ACCESS_TOKEN'],
      })
      assert.equal(issued.credentials.SAMPLE_ACCESS_TOKEN.value, renewedToken)
      await renewal('inline-secrets')
      await client.raw.deleteSecret({ name: 'app-secret' })
      await renewal('rotate')
      assert.equal(rotations, 2)
      await renewal('delete')
      await provider('delete', 'renewable')
      await profile('delete', 'renewable-api')
      assert.ok(![applicationSecret, renewedToken].some((s) => JSON.stringify(events).includes(s)))
      if (process.env.OPENSHELL_TEST_NVIDIA_PROFILE) {
        await profile('import', '--global', '-f', resolve(process.env.OPENSHELL_TEST_NVIDIA_PROFILE))
        assert.equal(
          (await client.raw.getProviderProfile({ id: 'nvidia' })).profile.credentials[0].envVars[0],
          'NVIDIA_API_KEY',
        )
        env.NVIDIA_API_KEY = randomUUID()
        await provider(
          'create',
          '--name',
          'nvidia-example',
          '--type',
          'nvidia',
          '--global-profile',
          '--credential',
          'NVIDIA_API_KEY',
        )
        await run('create', '--name', 'nvidia-test', '--provider', 'nvidia-example', '--detach')
        assert.match(
          await link('status', 'nvidia-test', 'nvidia-example', '--wait', '--timeout', '4', '-o', 'json'),
          /ready/i,
        )
        const installed = await run('exec', 'nvidia-test', '--', 'printenv', 'NVIDIA_API_KEY')
        assert.match(installed, /^openshell-/)
        assert.ok(
          !installed.includes(env.NVIDIA_API_KEY) && !JSON.stringify(events).includes(env.NVIDIA_API_KEY),
        )
        delete env.NVIDIA_API_KEY
        await run('delete', 'nvidia-test')
        await provider('delete', 'nvidia-example')
        await profile('delete', '--global', 'nvidia')
      }

      const file = join(config, 'sample-value')
      writeFileSync(file, fixture, { mode: 0o600 })
      const created = await cli(
        'secret',
        'create',
        'native-key',
        '--value-file',
        file,
        '--label',
        'app=demo',
        '--output',
        'json',
      )
      assert.equal(created.includes(fixture.trim()), false)
      assert.match(await cli('secret', 'get', 'native-key'), /native-key/)
      assert.match(await cli('secret', 'list'), /native-key/)
      await cli('secret', 'update', 'native-key', '--description', 'updated')
      await cli('secret', 'update-endpoints', 'native-key', '--add', 'https://example.org/token')
      const stored = (await client.raw.getSecret({ name: 'native-key' })).secret
      assert.deepEqual(stored.refreshUse.allowedEndpoints, ['https://example.org/token'])
      assert.equal(stored.description, 'updated')
      assert.equal((await client.raw.revealSecret({ name: 'native-key' })).value, fixture)
      await cli('secret', 'delete', 'native-key')
      await cli(
        'workspace',
        'member',
        'add',
        '--workspace',
        'default',
        '--subject',
        'reviewer',
        '--role',
        'user',
      )
      assert.match(await cli('workspace', 'member', 'list', '--workspace', 'default'), /reviewer/)
      await cli('workspace', 'member', 'remove', '--workspace', 'default', '--subject', 'reviewer')
      for (const source of [process.env.OPENSHELL_TEST_IMAGE, process.env.OPENSHELL_TEST_ROOTFS]) {
        if (!source) continue
        await run('create', '--name', 'portable', '--from', source, '--detach')
        assert.equal(
          await run('exec', 'portable', '--', 'sh', '-ec', 'test -f /etc/alpine-release && printf image-ok'),
          'image-ok',
        )
        await run('delete', 'portable')
      }
      await run('create', '--name', 'native', '--detach')
      assert.match(await run('list', '--names'), /native/)
      assert.match(await run('get', 'native'), /native/)
      assert.equal(await run('exec', 'native', '--', 'printf', 'interop'), 'interop')
      const policy = (...args) => cli('policy', ...args)
      const editPolicy = (...args) => policy('update', 'native', '--wait', '--timeout', '4', ...args)
      await editPolicy(
        '--add-endpoint',
        'example.org:443:read-only:rest:enforce',
        '--binary',
        '/usr/bin/curl',
        '--rule-name',
        'sample',
      )
      assert.match(await policy('get', 'native', '--full'), /example.org/)
      await editPolicy(
        '--add-deny',
        'example.org:443:GET:/private/**',
        '--binary',
        '/usr/bin/curl',
        '--rule-name',
        'sample',
      )
      assert.equal(
        (await client.raw.getSandboxConfig({ name: 'native' })).policy.networkPolicies.sample.endpoints[0]
          .denyRules[0].path,
        '/private/**',
      )
      await editPolicy('--remove-rule', 'sample')
      assert.equal((await client.raw.getSandboxConfig({ name: 'native' })).version, 4)
      await policy('list', 'native')
      await policy('set', 'native', '--policy', resolve('examples/network.yaml'), '--wait', '--timeout', '4')
      assert.match(await policy('get', 'native', '--rev', '5', '--base'), /homepage/)
      await cli('service', 'expose', 'native', '8888', 'web')
      assert.match(await cli('service', 'get', 'native', 'web'), /8888/)
      assert.match(await cli('service', 'list', 'native'), /web/)
      await cli('service', 'delete', 'native', 'web')
      const key = 'ocsf_json_enabled'
      await cli('settings', 'set', '--global', '--key', key, '--value', 'true', '--yes')
      assert.match(await cli('settings', 'get', '--global'), /ocsf_json_enabled/)
      assert.equal(
        (await client.raw.getSandboxConfig({ name: 'native' })).settings[key].value.value.value,
        true,
      )
      await cli('settings', 'delete', '--global', '--key', key, '--yes')
      if (process.env.OPENSHELL_TEST_FREEZER === '1') {
        await run('suspend', 'native')
        assert.equal((await client.sandbox.get('native')).phase, 'suspended')
        await run('resume', 'native')
        assert.equal((await client.sandbox.get('native')).phase, 'ready')
      }
      await run('stop', 'native')
      await run('start', 'native')
      await run('delete', 'native')
    }
    const web = await client.sandbox.create({
      name: 'web-test',
      serviceExposures: [{ targetPort: 8181 }],
      command: [
        'node',
        '-e',
        "require('http').createServer((q,r)=>r.end('verified')).listen(8181,'127.0.0.1',()=>console.log('ready'))",
      ],
    })
    try {
      for await (const event of client.sandbox.watchLogs(web.name, {
        logTailLines: 10,
        signal: AbortSignal.timeout(5000),
      })) {
        if (event.kind === 'log' && event.line.source === 'sandbox' && event.line.message.includes('ready'))
          break
      }
      const result = await new Promise((resolve, reject) => {
        httpsGet(
          web.serviceUrls[''],
          { ca: read('ca.crt'), cert: read('tls.crt'), key: read('tls.key'), agent: false },
          (response) => {
            let text = ''
            response.on('data', (chunk) => (text += chunk))
            response.once('end', () => resolve(text))
            response.once('error', reject)
          },
        ).once('error', reject)
      })
      assert.equal(result, 'verified')
      console.log('✓ mutual TLS service routing')
    } finally {
      await client.sandbox.delete(web.name)
    }
    const child = spawn(
      join(checkout, 'node_modules/.bin/vitest'),
      ['run', '--config', 'vitest.e2e.config.ts', '--reporter=verbose', '--testTimeout=15000'],
      {
        cwd: checkout,
        stdio: 'inherit',
        env,
      },
    )
    const [code] = await once(child, 'close')
    process.exitCode = code ?? 1
  } finally {
    issuer.close()
    await gateway.close()
  }
} finally {
  rmSync(config, { recursive: true, force: true })
}
