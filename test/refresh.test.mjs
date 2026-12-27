import { test } from 'node:test'
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { timestampFromMs, timestampMs } from '@bufbuild/protobuf/wkt'
import { Code } from '@connectrpc/connect'
import { OpenShellClient, startGateway } from '../dist/index.js'
import {
  ProviderCredentialRefreshStrategy as Strategy,
  ProviderCredentialRefreshRecoveryAction as Recovery,
  WorkspaceRole,
  DeletionOutcome,
} from '../dist/raw.js'
import { fixture, temp } from './https-fixture.mjs'
const workspaceScope = { selection: { case: 'workspace', value: 'default' } }
const name = 'demo',
  key = 'EXAMPLE_TOKEN',
  select = { provider: name, credentialKey: key }
const clientGrant = Strategy.OAUTH2_CLIENT_CREDENTIALS,
  userGrant = Strategy.OAUTH2_REFRESH_TOKEN
const secretName = 'shared'
const status = async (raw) => (await raw.getProviderRefreshStatus(select)).credentials[0]
const grant = (extra = {}) => ({
  ...select,
  strategy: clientGrant,
  material: { client_id: 'demo' },
  materialSecrets: { client_secret: secretName },
  secretMaterialKeys: ['client_secret'],
  ...extra,
})
const response = (res, token, extra = {}) => {
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify({ access_token: token, token_type: 'Bearer', expires_in: 3600, ...extra }))
}
async function open(t, options) {
  const audit = []
  const gateway = await startGateway({ ...options, onCredentialAudit: (e) => audit.push(e) })
  t.after(gateway.close)
  const connect = (oidcToken) =>
    OpenShellClient.connect({
      gateway: gateway.url,
      oidcToken,
      ...(options.mtls
        ? { caCert: options.mtls.ca, clientCert: options.mtls.cert, clientKey: options.mtls.key }
        : {}),
    })
  const client = await connect(gateway.token)
  return { raw: client.raw, api: client.sandbox, connect, gateway, audit }
}
async function setup(t, { strategy = clientGrant, initial, mtls = false, options = {}, issuer = true } = {}) {
  const { route, server, port, calls, mtls: tls } = await fixture(t)
  const tokenUrl = route.origin + '/token'
  const refreshRoute = { workspace: 'default', provider: name, credential: key, tokenUrl, ca: route.ca }
  const opts = {
    providerRoutes: [{ ...route, methods: ['GET'] }],
    refreshRoutes: issuer ? [refreshRoute] : [],
    ...(mtls ? { mtls: tls, enableSecretEndpointUpdates: true } : {}),
    ...options,
  }
  const client = await open(t, opts)
  const { raw } = client
  const profile = {
    id: 'oauth',
    displayName: 'Example',
    credentials: [
      {
        name: 'access_token',
        envVars: [key],
        required: true,
        headerName: 'authorization',
        authStyle: 'bearer',
        refresh: {
          strategy,
          tokenUrl,
          scopes: ['read'],
          refreshBefore: { seconds: 60n },
          maxLifetime: { seconds: 1800n },
          material: [
            { name: 'client_id', required: true },
            { name: 'client_secret', secret: true, required: true },
          ],
        },
      },
    ],
    endpoints: [{ host: '127.0.0.1', port, protocol: 'rest', access: 1, enforcement: 1 }],
    binaries: [{ path: route.binary }],
  }
  const result = await raw.importProviderProfiles({ profiles: [{ profile }] })
  assert.ok(result.imported, JSON.stringify(result.diagnostics))
  await raw.createProvider({
    provider: { metadata: { name }, type: 'oauth', credentials: initial ? { [key]: initial } : {} },
  })
  const value = randomUUID()
  const { secret } = await raw.createSecret({
    name: secretName,
    value,
    refreshUse: { allowedEndpoints: [tokenUrl] },
  })
  return { ...client, opts, secret, value, route, server, calls, profile, tokenUrl }
}
test('client credentials refresh resolves current workspace values, pins endpoints and supports inlining', async (t) => {
  const { raw, value, secret, tokenUrl, server, calls, api, audit } = await setup(t, { mtls: true })
  const minted = [randomUUID(), randomUUID(), randomUUID()]
  let count = 0
  server.on('token', (call, res) => response(res, minted[count++]))
  const start = await raw.configureProviderRefresh(grant())
  assert.equal(start.status.status, 'configured')
  assert.deepEqual(start.status.materialSecrets, { client_secret: secretName })
  await assert.rejects(raw.deleteSecret({ name: secretName }), { code: Code.FailedPrecondition })
  const credentials = async () =>
    (await raw.getProviderCredentials({ workspaceScope, name, credentialKeys: [key] })).credentials[key]
  const result = await credentials()
  assert.equal(result.value, minted[0])
  assert.ok(timestampMs(result.expirationTime) <= Date.now() + 1800000)
  assert.equal((await credentials()).value, minted[0])
  assert.deepEqual(Object.fromEntries(new URLSearchParams(calls[0].body)), {
    grant_type: 'client_credentials',
    client_id: 'demo',
    client_secret: value,
    scope: 'read',
  })
  await api.create({ name: 'service', providers: [name] })
  const curl = async () => {
    const res = await api.exec('service', [
      'sh',
      '-ec',
      'curl -fsS -H "Authorization: Bearer $EXAMPLE_TOKEN" "$OPENSHELL_PROVIDER_DEMO_URL/ok"',
    ])
    assert.equal(res.exitCode, 0, res.stderr.toString())
    assert.equal(res.stdout.toString(), '{"ok":true}')
  }
  await curl()
  assert.equal(calls.at(-1).auth, 'Bearer ' + minted[0])
  const updated = randomUUID()
  await raw.updateSecret({ name: secretName, value: updated })
  await raw.rotateProviderCredential(select)
  assert.equal(new URLSearchParams(calls.at(-1).body).get('client_secret'), updated)
  await curl()
  assert.equal(calls.at(-1).auth, 'Bearer ' + minted[1])
  const edit = (version, url) =>
    raw.setSecretRefreshUse({
      name: secretName,
      expectedId: secret.metadata.id,
      expectedResourceVersion: version,
      refreshUse: { allowedEndpoints: [url] },
    })
  await edit(2n, tokenUrl + '-other')
  await assert.rejects(raw.rotateProviderCredential(select), { code: Code.FailedPrecondition })
  assert.equal((await status(raw)).recoveryAction, Recovery.FIX_CONFIGURATION)
  await assert.rejects(raw.inlineProviderRefreshSecrets(select), { code: Code.FailedPrecondition })
  assert.equal(count, 2)
  await edit(3n, tokenUrl)
  const inlined = await raw.inlineProviderRefreshSecrets(select)
  assert.deepEqual(inlined.status.materialSecrets, {})
  await raw.deleteSecret({ name: secretName })
  await raw.rotateProviderCredential(select)
  assert.equal(new URLSearchParams(calls.at(-1).body).get('client_secret'), updated)
  assert.equal((await credentials()).value, minted[2])
  assert.equal((await status(raw)).lastError, '')
  const visible = JSON.stringify([audit, await raw.getProvider({ name }), await status(raw)], (_, v) =>
    typeof v === 'bigint' ? String(v) : v,
  )
  for (const sensitive of [...minted, value, updated]) assert.ok(!visible.includes(sensitive))
  assert.equal((await raw.deleteProviderRefresh(select)).outcome, DeletionOutcome.COMPLETED)
  assert.equal(
    (await raw.deleteProviderRefresh({ ...select, allowMissing: true })).outcome,
    DeletionOutcome.ALREADY_ABSENT,
  )
  assert.equal((await raw.getProviderRefreshStatus({ provider: name })).credentials.length, 0)
})
test('rotating grant persists one encrypted generation across restart and request retries', async (t) => {
  const stateDir = await temp(t)
  const { raw, opts, gateway, server, calls, value } = await setup(t, {
    strategy: userGrant,
    options: { stateDir, vaultKey: randomBytes(32) },
  })
  const initial = randomUUID(),
    rotated = randomUUID(),
    access = randomUUID()
  const configure = grant({
    requestId: randomUUID(),
    strategy: userGrant,
    material: {
      client_id: 'demo :client',
      refresh_token: initial,
      token_endpoint_auth_method: 'client_secret_basic',
    },
  })
  const rotate = { ...select, requestId: randomUUID() }
  server.on('token', (_, res) => response(res, access, { refresh_token: rotated }))
  await raw.configureProviderRefresh(configure)
  const minted = await raw.rotateProviderCredential(rotate)
  assert.equal(minted.status.status, 'refreshed')
  assert.equal(new URLSearchParams(calls[0].body).get('refresh_token'), initial)
  assert.equal(calls[0].auth, 'Basic ' + Buffer.from('demo+%3Aclient:' + value).toString('base64'))
  assert.equal(new URLSearchParams(calls[0].body).has('client_secret'), false)
  await raw.inlineProviderRefreshSecrets({ ...select, requestId: randomUUID() })
  await gateway.close()
  const data = await readFile(join(stateDir, 'gateway.sqlite'))
  for (const sensitive of [initial, rotated, access, value]) assert.equal(data.includes(sensitive), false)
  const second = await open(t, opts)
  assert.equal((await second.raw.configureProviderRefresh(configure)).status.status, 'refreshed')
  assert.deepEqual((await second.raw.rotateProviderCredential(rotate)).status.materialSecrets, {})
  assert.equal(calls.length, 1)
  await second.raw.rotateProviderCredential(select)
  assert.equal(new URLSearchParams(calls[1].body).get('refresh_token'), rotated)
  await second.raw.deleteProviderRefresh(select)
  await assert.rejects(second.raw.rotateProviderCredential(rotate), /REQUEST_REPLAY_UNAVAILABLE/)
  assert.equal(calls.length, 2)
})
test('scheduler renews before expiry, serializes rotations and blocks conflicting writes', async (t) => {
  const { raw, server, calls } = await setup(t, { initial: randomUUID() })
  const waiting = Promise.withResolvers()
  server.on('token', (_, res) => waiting.resolve(res))
  const expirationTime = timestampFromMs(Date.now() + 10000)
  await raw.configureProviderRefresh(grant({ expirationTime }))
  const res = await Promise.race([waiting.promise, delay(4000, undefined, { ref: false })])
  assert.ok(res)
  assert.equal((await status(raw)).status, 'refresh_in_progress')
  const concurrent = raw.rotateProviderCredential(select)
  await assert.rejects(raw.updateSecret({ name: secretName, value: randomUUID() }), { code: Code.Aborted })
  await assert.rejects(raw.deleteProviderRefresh(select), { code: Code.Aborted })
  await assert.rejects(raw.inlineProviderRefreshSecrets(select), { code: Code.Aborted })
  response(res, randomUUID())
  const { status: renewed } = await concurrent
  assert.equal(renewed.status, 'refreshed')
  assert.equal(timestampMs(renewed.expirationTime) - timestampMs(renewed.nextRefreshTime), 60000)
  assert.equal(calls.length, 1)
})
test('issuer diagnostics redact untrusted content, honor retry and park invalid grants', async (t) => {
  const { raw, server, calls } = await setup(t, { strategy: userGrant })
  const sensitive = randomUUID()
  let transient = true
  server.on('token', (_, res) => {
    res.writeHead(transient ? 503 : 400)
    res.end(
      JSON.stringify({ error: 'invalid_grant', error_subtype: 'invalid_rapt', error_description: sensitive }),
    )
  })
  await raw.configureProviderRefresh(
    grant({ strategy: userGrant, material: { client_id: 'demo', refresh_token: randomUUID() } }),
  )
  await assert.rejects(raw.rotateProviderCredential(select), { code: Code.Unavailable })
  const first = await status(raw)
  assert.equal(first.recoveryAction, Recovery.RETRY)
  assert.ok(first.nextRefreshTime)
  transient = false
  await assert.rejects(raw.rotateProviderCredential(select), /oauth_invalid_grant/)
  const last = await status(raw)
  assert.equal(last.status, 'reauthorization_required')
  assert.equal(last.providerErrorSubtype, 'invalid_rapt')
  assert.ok(!last.lastError.includes(sensitive))
  assert.equal(last.nextRefreshTime, undefined)
  await assert.rejects(raw.rotateProviderCredential(select), { code: Code.FailedPrecondition })
  assert.equal(calls.length, 2)
})
test('access, operator endpoint constraints and refresh material validation precede issuer traffic', async (t) => {
  const users = { alice: randomUUID(), bob: randomUUID(), eve: randomUUID() }
  const { raw, connect, calls, profile } = await setup(t, { options: { users } })
  await raw.addWorkspaceMember({ principalSubject: 'alice', role: WorkspaceRole.USER })
  await raw.addWorkspaceMember({ principalSubject: 'bob', role: WorkspaceRole.ADMIN })
  const alice = (await connect(users.alice)).raw,
    bob = (await connect(users.bob)).raw,
    eve = (await connect(users.eve)).raw
  await assert.rejects(alice.configureProviderRefresh(grant()), { code: Code.PermissionDenied })
  await assert.rejects(eve.getProviderRefreshStatus(select), { code: Code.PermissionDenied })
  for (const change of [
    { secretMaterialKeys: [] },
    { strategy: userGrant },
    { material: { client_id: 'c', token_url: 'https://example.org/token' } },
    { material: { client_id: 'c', client_secret: 'duplicate' } },
    { material: { client_id: 'c', scope: 'write' } },
    { materialSecrets: { refresh_token: 'shared' }, secretMaterialKeys: ['refresh_token'] },
  ])
    await assert.rejects(bob.configureProviderRefresh(grant(change)), { code: Code.InvalidArgument })
  await bob.configureProviderRefresh(grant())
  assert.equal((await status(alice)).status, 'configured')
  await assert.rejects(alice.rotateProviderCredential(select), { code: Code.PermissionDenied })
  await assert.rejects(
    bob.updateProvider({ provider: { metadata: { name }, credentials: { [key]: 'conflict' } } }),
    { code: Code.FailedPrecondition },
  )
  assert.equal(
    (await raw.updateProviderProfiles({ profile: { profile }, id: profile.id, expectedResourceVersion: 1n }))
      .updated,
    false,
  )
  await assert.rejects(bob.deleteProvider({ name }), { code: Code.FailedPrecondition })
  await bob.deleteProviderRefresh(select)
  assert.equal(calls.length, 0)
  const blocked = await setup(t, { issuer: false })
  await assert.rejects(blocked.raw.configureProviderRefresh(grant()), { code: Code.FailedPrecondition })
  assert.equal(blocked.calls.length, 0)
})
test('running processes keep their grant across renewal and lose it on reconfiguration', async (t) => {
  const { api, raw, calls, server } = await setup(t)
  const minted = [randomUUID(), randomUUID()]
  let i = 0
  server.on('token', (_, res) => response(res, minted[i++]))
  await raw.configureProviderRefresh(grant())
  await raw.rotateProviderCredential(select)
  await api.create({ name: 'service', providers: [name] })
  const run = async (command) => {
    const res = await api.exec('service', ['sh', '-ec', command])
    assert.equal(res.exitCode, 0, res.stderr.toString())
    return res.stdout.toString()
  }
  await run('printf %s "$EXAMPLE_TOKEN" > prior')
  const prior = () =>
    run(
      'curl -sS -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $(cat prior)" "$OPENSHELL_PROVIDER_DEMO_URL/ok"',
    )
  assert.equal(await prior(), '200')
  assert.equal(calls.at(-1).auth, 'Bearer ' + minted[0])
  await raw.rotateProviderCredential(select)
  assert.equal(await prior(), '200')
  assert.equal(calls.at(-1).auth, 'Bearer ' + minted[1])
  await raw.configureProviderRefresh(grant())
  assert.equal(await prior(), '403')
  assert.equal(i, 2)
})
test('an interrupted rotating grant stays parked on recovery until reconfiguration', async (t) => {
  const { Storage } = await import('../dist/storage.js')
  const { opts, gateway, raw, server, calls } = await setup(t, {
    strategy: userGrant,
    options: { stateDir: await temp(t), vaultKey: randomBytes(32) },
  })
  const configure = grant({
    strategy: userGrant,
    material: { client_id: 'demo', refresh_token: randomUUID() },
  })
  await raw.configureProviderRefresh(configure)
  const original = Storage.prototype.put
  let pending = false
  server.on('token', (_, res) => {
    pending = true
    response(res, randomUUID(), { refresh_token: randomUUID() })
  })
  const patch = t.mock.method(Storage.prototype, 'put', function (bucket, ...args) {
    if (bucket === 'provider' && pending) throw Error('simulated write interruption')
    return original.call(this, bucket, ...args)
  })
  await assert.rejects(raw.rotateProviderCredential(select))
  patch.mock.restore()
  assert.equal((await status(raw)).failureCode, 'refresh_commit_unknown')
  await assert.rejects(raw.rotateProviderCredential(select), { code: Code.FailedPrecondition })
  await gateway.close()
  const second = await open(t, opts)
  const parked = await status(second.raw)
  assert.equal(parked.recoveryAction, Recovery.INVESTIGATE)
  assert.equal(parked.failureCode, 'refresh_interrupted')
  assert.equal(parked.nextRefreshTime, undefined)
  await assert.rejects(second.raw.rotateProviderCredential(select), { code: Code.FailedPrecondition })
  assert.equal(calls.length, 1)
  await second.raw.configureProviderRefresh({
    ...configure,
    material: { client_id: 'demo', refresh_token: randomUUID() },
  })
  assert.equal((await second.raw.rotateProviderCredential(select)).status.status, 'refreshed')
  assert.equal(calls.length, 2)
})
test('a token endpoint redirect is never followed and the gateway publishes no credential', async (t) => {
  const { raw, server, calls, tokenUrl } = await setup(t)
  server.on('token', (_, res) => {
    res.writeHead(307, { location: tokenUrl + '-redirected' })
    res.end()
  })
  await raw.configureProviderRefresh(grant())
  await assert.rejects(raw.rotateProviderCredential(select), { code: Code.FailedPrecondition })
  assert.equal((await status(raw)).recoveryAction, Recovery.INVESTIGATE)
  assert.equal(calls.length, 1)
  assert.deepEqual((await raw.getProvider({ name })).provider.credentials, {})
})
test('CLI imports authored OAuth profiles and performs the complete renewal workflow', async (t) => {
  const { promisify } = await import('node:util')
  const { execFile } = await import('node:child_process')
  const { writeFile } = await import('node:fs/promises')
  const { route, server, calls } = await fixture(t)
  const tokenUrl = route.origin + '/token'
  const { gateway, raw } = await open(t, {
    refreshRoutes: [
      {
        workspace: 'default',
        provider: 'renewable',
        credential: 'SAMPLE_ACCESS_TOKEN',
        tokenUrl,
        ca: route.ca,
      },
    ],
  })
  const value = randomUUID(),
    access = randomUUID()
  server.on('token', (_, res) => response(res, access))
  const profile = join(await temp(t), 'oauth.yaml')
  await writeFile(
    profile,
    (await readFile('examples/oauth-provider.yaml', 'utf8')).replace(
      'https://auth.example.org/token',
      tokenUrl,
    ),
  )
  const cli = async (...args) => {
    const env = {
      PATH: process.env.PATH,
      HOME: process.env.HOME,
      OPENSHELL_GATEWAY_ENDPOINT: gateway.url,
      OPENSHELL_TOKEN: gateway.token,
      APP_SECRET: value,
    }
    const { stdout, stderr } = await promisify(execFile)(process.execPath, ['dist/cli.js', ...args], {
      env,
      timeout: 8000,
    })
    for (const s of [value, access]) assert.ok(!stdout.includes(s) && !stderr.includes(s))
    return JSON.parse(stdout)
  }
  const action = (op, ...args) =>
    cli('provider', 'refresh', op, 'renewable', '--credential-key', 'SAMPLE_ACCESS_TOKEN', ...args)
  assert.ok((await cli('provider', 'profile', 'import', '-f', profile)).imported)
  await cli('provider', 'create', 'renewable', '--type', 'renewable-api')
  await cli('secret', 'create', 'app-secret', '--value-env', 'APP_SECRET', '--allowed-endpoint', tokenUrl)
  const params = ['--strategy', 'oauth2-client-credentials', '--material', 'client_id=demo']
  assert.equal(
    (await action('configure', ...params, '--material-secret', 'client_secret=app-secret')).status,
    'configured',
  )
  assert.equal((await action('rotate')).status, 'refreshed')
  assert.equal((await action('status'))[0].materialSecrets.client_secret, 'app-secret')
  assert.equal((await action('inline-secrets')).materialSecrets, undefined)
  await raw.deleteSecret({ name: 'app-secret' })
  await action(
    'configure',
    ...params,
    '--secret-material-env',
    'client_secret=APP_SECRET',
    '--credential-expires-at',
    String(Date.now() + 3600000),
  )
  await action('rotate')
  assert.ok(calls.length >= 2)
  for (const c of calls) assert.equal(new URLSearchParams(c.body).get('client_secret'), value)
  assert.equal((await action('delete')).outcome, DeletionOutcome.COMPLETED)
})
