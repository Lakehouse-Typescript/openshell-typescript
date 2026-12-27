import { create } from '@bufbuild/protobuf'
import { Code } from '@connectrpc/connect'
import { ProviderProfileSchema, ProviderSchema } from '../dist/raw.js'
import { approveGrant, configuredGrant, GrantPool } from '../dist/grants.js'
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http2'
import { join } from 'node:path'
import { once } from 'node:events'
import { randomUUID } from 'node:crypto'
import { connectNodeAdapter } from '@connectrpc/connect-node'
import { generateKeyPair, exportJWK, SignJWT, decodeJwt } from 'jose'
import { OpenShellClient, startGateway, workloadApi } from '../dist/index.js'
import { ProviderReadinessState as State } from '../dist/raw.js'
import { verifiedIdentity } from '../dist/spiffe.js'
import { SpiffeWorkloadAPI } from '../dist/workload_pb.js'
import { fixture, temp } from './https-fixture.mjs'

async function source() {
  const { privateKey, publicKey } = await generateKeyPair('ES256')
  const key = { ...(await exportJWK(publicKey)), kid: 'dev', use: 'jwt-svid' }
  return {
    async bundle(domain) {
      assert.equal(domain, 'example.org')
      return { keys: [key] }
    },
    assertion(id, audience) {
      return new SignJWT({})
        .setProtectedHeader({ alg: 'ES256', kid: key.kid })
        .setSubject(id)
        .setAudience(audience)
        .setIssuedAt()
        .setExpirationTime('5m')
        .sign(privateKey)
    },
  }
}
test('SPIFFE Workload API fetches a signed identity and the matching JWT bundle over a Unix socket', async (t) => {
  const identity = await source()
  const socket = join(await temp(t), 'spiffe.sock')
  const server = createServer(
    connectNodeAdapter({
      routes: (r) =>
        r.service(SpiffeWorkloadAPI, {
          async fetchJWTSVID(req, ctx) {
            assert.equal(ctx.requestHeader.get('workload.spiffe.io'), 'true')
            return {
              svids: [{ spiffeId: req.spiffeId, svid: await identity.assertion(req.spiffeId, req.audience) }],
            }
          },
          async *fetchJWTBundles(_, ctx) {
            assert.equal(ctx.requestHeader.get('workload.spiffe.io'), 'true')
            yield {
              bundles: {
                'spiffe://example.org': Buffer.from(JSON.stringify(await identity.bundle('example.org'))),
              },
            }
          },
        }),
    }),
  )
  server.listen(socket)
  await once(server, 'listening')
  t.after(() => server.close())
  const api = workloadApi(socket)
  const id = 'spiffe://example.org/gateway',
    signal = AbortSignal.timeout(4000)
  const { assertion } = await verifiedIdentity(api, id, 'auth', signal)
  await assert.rejects(verifiedIdentity(api, id, 'other', signal, assertion))
  await assert.rejects(verifiedIdentity(api, id + '/other', 'auth', signal, assertion))
  await assert.rejects(
    verifiedIdentity(api, id, 'auth', signal, await (await source()).assertion(id, 'auth')),
  )
})
const sandbox = 'work',
  provider = 'demo',
  name = 'access_token',
  ref = { sandbox, provider }
async function setup(t, { exchange = false, mismatch = false, cacheTtl, identity } = {}) {
  const base = await fixture(t)
  const { route, port, server, calls } = base
  const subject = randomUUID()
  const grant = {
    name,
    tokenUrl: route.origin + '/token',
    ca: route.ca,
    scopes: ['read'],
    audience: 'api',
    jwtSvidAudience: 'auth',
    gatewaySpiffeId: 'spiffe://example.org/gateway',
    sandboxSpiffeId: 'spiffe://example.org/sandbox/{sandboxId}',
    identity: identity ?? (await source()),
    subjectCredential: exchange ? 'subject_token' : undefined,
  }
  const gateway = await startGateway({
    mtls: base.mtls,
    providerRoutes: [{ ...route, grant }],
    onCredentialAudit: () => {},
  })
  t.after(gateway.close)
  const { raw, sandbox: api } = await OpenShellClient.connect({
    gateway: gateway.url,
    caCert: base.mtls.ca,
    clientCert: base.mtls.cert,
    clientKey: base.mtls.key,
  })
  const tokenGrant = {
    tokenEndpoint: grant.tokenUrl,
    cacheTtl,
    grantType: exchange ? 2 : 1,
    subjectToken: exchange ? { source: 'provider_credential', credential: 'subject_token' } : undefined,
    scopes: mismatch ? ['other'] : grant.scopes,
    audience: grant.audience,
    jwtSvidAudience: 'auth',
  }
  const profile = {
    id: 'workload',
    displayName: 'Workload',
    credentials: [
      { name, authStyle: 'bearer', headerName: 'Authorization', tokenGrant },
      ...(exchange ? [{ name: 'subject_token', required: true }] : []),
    ],
    endpoints: [{ host: '127.0.0.1', port, protocol: 'rest', access: 2, enforcement: 1 }],
    binaries: [{ path: '/usr/bin/curl' }],
  }
  const imported = await raw.importProviderProfiles({ profiles: [{ profile }] })
  assert.ok(imported.imported, JSON.stringify(imported.diagnostics))
  await raw.createProvider({
    provider: {
      metadata: { name: provider },
      type: profile.id,
      credentials: exchange ? { subject_token: subject } : {},
    },
  })
  await api.create({ name: sandbox, providers: [provider] })
  const id = (await raw.getSandbox({ name: sandbox })).sandbox.metadata.id
  const exec = async (command) => {
    const result = await api.exec(sandbox, ['sh', '-ec', command], { timeoutSecs: 8 })
    assert.equal(result.exitCode, 0, result.stderr.toString())
    return result.stdout.toString()
  }
  const curl = (path = '/ok') =>
    exec(
      'curl -sS --max-time 6 -w "%{http_code}" -H "Authorization: Bearer $EXAMPLE_TOKEN" "$OPENSHELL_PROVIDER_DEMO_URL' +
        path +
        '"',
    )
  return { raw, id, exec, curl, calls, server, grant, subject, profile }
}
function reply(res, value) {
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify({ token_type: 'Bearer', access_token: value, expires_in: 90 }))
}
for (const exchange of [false, true])
  test(
    'approved workload ' +
      (exchange ? 'subject exchange' : 'client credentials') +
      ' stays in the gateway and coalesces concurrent requests',
    async (t) => {
      const { raw, id, exec, curl, calls, server, grant, subject } = await setup(t, { exchange })
      const access = randomUUID(),
        intermediate = randomUUID(),
        forms = []
      server.on('token', ({ body }, res) => {
        const form = Object.fromEntries(new URLSearchParams(body))
        forms.push(form)
        setTimeout(() => reply(res, form.subject_token === subject ? intermediate : access), 50)
      })
      assert.equal((await raw.getSandboxProviderStatus(ref)).status.state, State.READY)
      assert.match(await exec('printf %s "$EXAMPLE_TOKEN"'), /^openshell-/)
      assert.equal(await curl('/bad'), '403')
      assert.equal(calls.length, 0)
      assert.deepEqual(await Promise.all([curl(), curl()]), ['{"ok":true}200', '{"ok":true}200'])
      assert.equal(await curl('/echo'), '502')
      assert.equal(forms.length, exchange ? 2 : 1)
      const last = forms.at(-1)
      assert.equal(last.audience, 'api')
      assert.equal(last.scope, 'read')
      assert.equal(
        last.grant_type,
        exchange ? 'urn:ietf:params:oauth:grant-type:token-exchange' : 'client_credentials',
      )
      assert.equal(decodeJwt(last.client_assertion).sub, 'spiffe://example.org/sandbox/' + id)
      assert.equal(decodeJwt(last.client_assertion).aud, 'auth')
      if (exchange) {
        assert.equal(forms[0].subject_token, subject)
        assert.equal(forms[0].audience, 'spiffe://example.org/sandbox/' + id)
        assert.equal(forms[0].scope, undefined)
        assert.equal(decodeJwt(forms[0].client_assertion).sub, grant.gatewaySpiffeId)
        assert.equal(last.subject_token, intermediate)
        await assert.rejects(
          raw.getProviderCredentials({
            name: provider,
            workspaceScope: { selection: { case: 'workspace', value: 'default' } },
            credentialKeys: ['subject_token'],
          }),
          { code: Code.FailedPrecondition },
        )
      }
      assert.equal(calls.at(-1).auth, 'Bearer ' + access)
      const env = await exec('env')
      for (const value of [subject, intermediate, access, last.client_assertion])
        assert.ok(!env.includes(value))
      await raw.detachSandboxProvider(ref)
      await raw.attachSandboxProvider(ref)
      assert.equal(await curl(), '{"ok":true}200')
      assert.equal(forms.length, exchange ? 4 : 2)
    },
  )
test('an unapproved scope withholds the binding before any issuer contact', async (t) => {
  const { raw, calls, exec } = await setup(t, { mismatch: true })
  assert.equal((await raw.getSandboxProviderStatus(ref)).status.state, State.WITHHELD)
  assert.equal(await exec('printf %s "$EXAMPLE_TOKEN"'), '')
  assert.equal(calls.length, 0)
})
test('a bad workload signature blocks the request before HTTPS', async (t) => {
  const { curl, calls } = await setup(t, {
    identity: { ...(await source()), assertion: (await source()).assertion },
  })
  assert.match(await curl(), /^5\d\d$/)
  assert.equal(calls.length, 0)
})
test(
  'detaching an attachment cancels a pending token request and discards its result',
  { timeout: 10000 },
  async (t) => {
    const { raw, curl, calls, server } = await setup(t)
    const start = once(server, 'token')
    const result = curl()
    const [, response] = await start
    const closed = once(response, 'close')
    await raw.detachSandboxProvider(ref)
    await closed
    assert.equal(await result, '504')
    assert.equal(calls.length, 1)
  },
)

test('a submitted assertion is verified on every intermediate grant, including cache hits', async (t) => {
  const { grant, id, profile, subject, server, calls } = await setup(t, { exchange: true })
  const spec = create(ProviderProfileSchema, profile)
  const item = create(ProviderSchema, {
    metadata: { name: provider, id: randomUUID() },
    credentials: { subject_token: 'REDACTED' },
  })
  const configured = configuredGrant(
    approveGrant(grant),
    spec,
    item,
    spec.credentials[0],
    new URL(grant.tokenUrl),
    0,
  )
  assert.match(configured.key, /grant-owner:v1:[a-f0-9]{64}\tdemo:access_token$/)
  const pool = new GrantPool()
  const intermediate = randomUUID()
  server.on('token', (_, res) => reply(res, intermediate))
  const active = async () => {}
  const request = (svid) => pool.obtain(id, configured, 'handle', () => subject, active, svid)
  const expected = 'spiffe://example.org/sandbox/' + id
  const proof = await grant.identity.assertion(expected, 'auth')
  assert.equal((await request(proof)).accessToken, intermediate)
  assert.equal((await request(proof)).accessToken, intermediate)
  await assert.rejects(request(await grant.identity.assertion(expected + '/other', 'auth')), {
    code: Code.FailedPrecondition,
  })
  assert.equal(calls.length, 1)
  assert.equal(new URLSearchParams(calls[0].body).get('audience'), expected)
})
test('profiles keep subject credentials private and reserve ownership metadata for the gateway', async (t) => {
  const { raw, profile } = await setup(t, { exchange: true })
  const invalid = async (change) => {
    const copy = structuredClone(profile)
    change(copy.credentials)
    assert.equal((await raw.lintProviderProfiles({ profiles: [{ profile: copy }] })).valid, false)
  }
  await raw.detachSandboxProvider(ref)
  const replacement = { ...profile, credentials: [{ name: 'static', envVars: ['subject_token'] }] }
  const update = await raw.updateProviderProfiles({
    id: profile.id,
    profile: { profile: replacement },
    expectedResourceVersion: 1n,
  })
  assert.equal(update.updated, false)
  assert.match(update.diagnostics[0].message, /gateway-only/)
  await invalid((items) => (items[1].envVars = ['SUBJECT']))
  await invalid((items) => (items[0].envVars = ['subject_token']))
  await invalid((items) => (items[0].tokenGrantOwners = ['forged']))
  await invalid((items) => (items[0].tokenGrant.tokenEndpoint = 'http://localhost/token'))
  await invalid((items) => (items[0].tokenGrant.scopes = ['read write']))
})

test('an explicit zero cache lifetime forces the next request to acquire a new token', async (t) => {
  const { curl, server, calls } = await setup(t, { cacheTtl: { seconds: 0n } })
  server.on('token', (_, res) => reply(res, randomUUID()))
  assert.equal(await curl(), '{"ok":true}200')
  assert.equal(await curl(), '{"ok":true}200')
  assert.equal(calls.filter((c) => c.url === '/token').length, 2)
  assert.notEqual(calls[1].auth, calls[3].auth)
})

test('an issuer error or an expired token leaves the cache empty and the sandbox receives only a status', async (t) => {
  const { server, curl, calls } = await setup(t)
  server.once('token', (_, res) => {
    res.writeHead(400)
    res.end(JSON.stringify({ error: 'invalid_grant', error_description: randomUUID() }))
  })
  assert.equal(await curl(), '502')
  server.once('token', (_, res) =>
    res.end(JSON.stringify({ token_type: 'Bearer', access_token: randomUUID(), expires_in: 0 })),
  )
  assert.equal(await curl(), '502')
  server.once('token', (_, res) => reply(res, randomUUID()))
  assert.equal(await curl(), '{"ok":true}200')
  assert.deepEqual(
    calls.map((c) => c.url),
    ['/token', '/token', '/token', '/ok'],
  )
})
test(
  'revocation cancels an identity source that has yet to return an assertion',
  { timeout: 8000 },
  async (t) => {
    const pending = Promise.withResolvers()
    const identity = {
      ...(await source()),
      assertion(id, audience, signal) {
        pending.resolve(signal)
        return new Promise(() => {})
      },
    }
    const { raw, curl, calls } = await setup(t, { identity })
    const result = curl()
    const signal = await pending.promise
    await raw.detachSandboxProvider(ref)
    assert.equal(signal.aborted, true)
    assert.equal(await result, '504')
    assert.equal(calls.length, 0)
  },
)
