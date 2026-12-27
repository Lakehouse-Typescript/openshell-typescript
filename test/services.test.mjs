import { test } from 'node:test'
import assert from 'node:assert/strict'
import { setTimeout as delay } from 'node:timers/promises'
import { randomBytes } from 'node:crypto'
import { Code } from '@connectrpc/connect'
import { startGateway, OpenShellClient } from '../dist/index.js'
import { WorkspaceRole, ServiceAuthorizationMode, ServiceBackendHttpVersion } from '../dist/raw.js'

const app = `const handler=(q,r)=>{const chunks=[];q.on('data',d=>chunks.push(d));q.on('end',()=>{
 if(q.url==='/stream'){r.write('started');return}
 r.setHeader('x-from','inside');r.writeHead(201);r.end(JSON.stringify({path:q.url,method:q.method,bytes:Buffer.concat(chunks).length,auth:q.headers.authorization,cookie:q.headers.cookie,private:q.headers['x-openshell-authorization']}))
})}; require('http').createServer(handler).listen(8181,'127.0.0.1');require('http2').createServer(handler).listen(8282,'127.0.0.1',()=>console.log('ready'))`
async function setup(t) {
  const token = randomBytes(32).toString('hex')
  const gateway = await startGateway({ users: { user: token } })
  t.after(gateway.close)
  const client = await OpenShellClient.connect({ gateway: gateway.url, oidcToken: gateway.token })
  const headers = { authorization: 'Bearer ' + gateway.token }
  const item = await client.sandbox.create({
    name: 'sample',
    command: ['node', '-e', app],
    serviceExposures: [{ targetPort: 8181 }, { service: 'web', targetPort: 8181 }],
  })
  for (let i = 0; i < 80; i++) {
    const { logs } = await client.raw.getSandboxLogs({ sandbox: item.name })
    if (logs.some((l) => l.source === 'sandbox' && l.message.includes('ready')))
      return { gateway, item, raw: client.raw, headers, user: 'Bearer ' + token }
    await delay(25)
  }
  assert.fail('app did not start')
}
test(
  'named and unnamed routes relay HTTP, preserve paths, strip credentials and enforce workspace access',
  { timeout: 10000 },
  async (t) => {
    const { raw, item, headers, user } = await setup(t)
    assert.ok(item.serviceUrls[''])
    const url = item.serviceUrls.web
    assert.equal((await fetch(url)).status, 401)
    assert.equal((await fetch(url, { headers: { authorization: user } })).status, 403)
    const response = await fetch(url + 'some/path?x=1', {
      method: 'POST',
      headers: { ...headers, cookie: 'x=1' },
      body: Buffer.alloc(192 * 1024),
    })
    assert.equal(response.status, 201)
    assert.equal(response.headers.get('x-from'), 'inside')
    assert.deepEqual(await response.json(), { method: 'POST', path: '/some/path?x=1', bytes: 192 * 1024 })
    const page = await raw.listServices({ sandbox: item.name, pageSize: 1 })
    assert.equal(page.services.length, 1)
    assert.ok(page.nextPageToken)
    const second = await raw.listServices({ sandbox: item.name, pageToken: page.nextPageToken })
    assert.equal(second.services.length, 1)
    await raw.stopSandbox({ name: item.name })
    assert.equal((await fetch(url, { headers })).status, 503)
    await raw.deleteSandbox({ name: item.name })
    assert.equal((await fetch(url, { headers })).status, 404)
    assert.deepEqual((await raw.listServices({})).services, [])
  },
)
test(
  'updating service targets supports HTTP/2 and explicit application credentials',
  { timeout: 10000 },
  async (t) => {
    const { raw, item, headers, user } = await setup(t)
    const req = { sandbox: item.name, name: 'web' }
    const before = await raw.getService(req)
    const after = await raw.exposeService({
      ...req,
      targetPort: 8282,
      backendHttpVersion: ServiceBackendHttpVersion.HTTP2,
      authorizationMode: ServiceAuthorizationMode.BEARER_PASSTHROUGH,
    })
    assert.equal(before.endpoint.metadata.id, after.endpoint.metadata.id)
    assert.equal(after.endpoint.metadata.resourceVersion, before.endpoint.metadata.resourceVersion + 1n)
    const auth = { 'x-openshell-authorization': headers.authorization, authorization: 'Bearer application' }
    const response = await fetch(after.url, { headers: auth })
    assert.equal(response.status, 201)
    assert.deepEqual(await response.json(), {
      method: 'GET',
      path: '/',
      bytes: 0,
      auth: 'Bearer application',
    })
    assert.equal((await fetch(after.url, { headers: { ...auth, authorization: user } })).status, 400)
    await raw.deleteService(req)
    await assert.rejects(raw.getService(req), { code: Code.NotFound })
    assert.equal((await fetch(after.url, { headers })).status, 404)
  },
)
test('invalid service declarations are rejected before launch', async (t) => {
  const gateway = await startGateway()
  t.after(gateway.close)
  const client = await OpenShellClient.connect({ gateway: gateway.url, oidcToken: gateway.token })
  for (const serviceExposures of [
    [{ targetPort: 0 }],
    [{ targetPort: 9000 }, { targetPort: 3333 }],
    [{ service: 'bad--name', targetPort: 82 }],
  ])
    await assert.rejects(client.sandbox.create({ serviceExposures }), { connectCode: Code.InvalidArgument })
  assert.deepEqual(await client.sandbox.listAll(), [])
})

test(
  'service changes update configuration identity and user revocation cuts live responses',
  { timeout: 8000 },
  async (t) => {
    const { raw, item, user } = await setup(t)
    const member = { principalSubject: 'user', role: WorkspaceRole.USER }
    await raw.addWorkspaceMember(member)
    const config = () => raw.getSandboxConfig({ name: item.name })
    const before = await config()
    assert.deepEqual(
      before.serviceRoutes.map((route) => route.name),
      ['', 'web'],
    )
    const req = { sandbox: item.name, name: 'test' }
    await raw.exposeService({ ...req, targetPort: 8181 })
    assert.notEqual((await config()).configRevision, before.configRevision)
    await raw.deleteService(req)
    assert.equal((await config()).configRevision, before.configRevision)
    const headers = { authorization: user }
    const response = await fetch(item.serviceUrls.web + 'stream', { headers })
    const reader = response.body.getReader()
    assert.equal(new TextDecoder().decode((await reader.read()).value), 'started')
    const finished = assert.rejects(reader.read())
    await raw.removeWorkspaceMember(member)
    await finished
    assert.equal((await fetch(item.serviceUrls.web, { headers })).status, 403)
  },
)
