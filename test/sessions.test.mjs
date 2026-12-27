import { test } from 'node:test'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { jwtVerify } from 'jose'
import { Code, ConnectError } from '@connectrpc/connect'
import { Storage } from '../dist/storage.js'
import { SandboxSessions } from '../dist/sessions.js'
import { Renewal } from '../dist/renewal.js'
import { OpenShellClient, startGateway } from '../dist/index.js'

const denied = { code: Code.Unauthenticated }
const bearer = (token) => 'Bearer ' + token
async function directory(t) {
  const dir = await mkdtemp(join(tmpdir(), 'osts-sessions-'))
  t.after(() => rm(dir, { force: true, recursive: true }))
  return dir
}
async function setup(t, persistent = false) {
  const dir = persistent ? await directory(t) : undefined
  const storage = await Storage.open(dir)
  const clock = { seconds: Math.floor(Date.now() / 1000) }
  const authority = new SandboxSessions(storage, () => clock.seconds)
  t.after(async () => {
    authority.close()
    await storage.close()
  })
  const id = randomUUID()
  const session = authority.launch(id)
  return { storage, authority, id, clock, session, dir }
}

test('launch and rotation use distinct Ed25519 profiles with one authenticated generation', async (t) => {
  const { authority, id, session, clock } = await setup(t)
  const issued = await session.issue(null)
  await assert.rejects(session.issue(null), denied)
  await session.authorize(bearer(issued.token))
  const pair = await session.refresh(bearer(issued.token), [])
  assert.equal(pair.sessionId, session.sessionId)
  assert.equal(pair.credentialEpoch, 1n)
  const claims = async (token, typ, audience) => {
    const verified = await jwtVerify(token, authority.publicKey, {
      issuer: authority.issuer,
      audience,
      algorithms: ['EdDSA'],
      typ,
      subject: 'spiffe://openshell/sandbox/' + id,
    })
    assert.equal(verified.protectedHeader.kid, authority.keyId)
    const { payload } = verified
    assert.equal(payload.sandbox_id, id)
    assert.equal(payload.auth_epoch, 1)
    assert.equal(payload.component, 'openshell-supervisor')
    assert.equal(payload.iat, clock.seconds)
    assert.equal(payload.exp, clock.seconds + 3600)
    assert.equal(BigInt(payload.exp), pair.expirationTime.seconds)
    return payload
  }
  const a = await claims(pair.token, 'openshell-gateway-session+jwt', authority.issuer)
  const b = await claims(pair.sandboxToken, 'openshell-sandbox-session+jwt', 'openshell-sandbox')
  assert.notEqual(a.jti, b.jti)
  assert.equal(a.runtime_generation, b.runtime_generation)
  assert.equal(pair.sandboxExpirationTime.seconds, pair.expirationTime.seconds)
  await assert.rejects(session.authorize(bearer(pair.sandboxToken)), denied)
  await assert.rejects(authority.launch(randomUUID()).authorize(bearer(pair.token)), denied)
  await session.authorize(bearer(pair.token))
  const replacement = authority.launch(id)
  assert.notEqual(replacement.sessionId, pair.sessionId)
  await assert.rejects(session.authorize(bearer(pair.token)), denied)
  await assert.rejects(replacement.authorize(bearer(pair.token)), denied)
})

test('a refresh is atomic, idempotent for 30 seconds and immediately supersedes ordinary authorization', async (t) => {
  const { session, clock } = await setup(t)
  const original = bearer((await session.issue(null)).token)
  await assert.rejects(session.refresh(original, ['unregistered']), { code: Code.PermissionDenied })
  await session.authorize(original)
  const pairs = await Promise.all(Array.from({ length: 12 }, () => session.refresh(original, [])))
  assert.ok(pairs.every((p) => p.token === pairs[0].token && p.sandboxToken === pairs[0].sandboxToken))
  await assert.rejects(session.authorize(original), denied)
  await assert.rejects(session.refresh(original, ['unregistered']), denied)
  clock.seconds += 29
  assert.ok((await session.refresh(original, [])).token === pairs[0].token)
  clock.seconds++
  await assert.rejects(session.refresh(original, []), denied)
  const current = bearer(pairs[0].token)
  const second = await session.refresh(current, [])
  const third = await session.refresh(bearer(second.token), [])
  await assert.rejects(session.refresh(current, []), denied)
  await session.authorize(bearer(third.token))
})

test('rotation fails atomically when durable state cannot commit and leaves no bearer in storage', async (t) => {
  const { session, storage, dir, id } = await setup(t, true)
  const original = await session.issue(null)
  const before = storage.entry('runtime', id).data
  storage.db.exec(
    "CREATE TEMP TRIGGER interrupt_rotation BEFORE INSERT ON resources WHEN NEW.bucket='runtime' BEGIN SELECT RAISE(ABORT, 'interrupted'); END",
  )
  await assert.rejects(session.refresh(bearer(original.token), []), /interrupted/)
  assert.deepEqual(storage.entry('runtime', id).data, before)
  await session.authorize(bearer(original.token))
  storage.db.exec('DROP TRIGGER interrupt_rotation')
  const pair = await session.refresh(bearer(original.token), [])
  const data = await readFile(join(dir, 'gateway.sqlite'))
  for (const token of [original.token, pair.token, pair.sandboxToken])
    assert.equal(data.includes(token), false)
  assert.equal(data.includes('PRIVATE KEY'), false)
  assert.notDeepEqual(storage.entry('runtime', id).data, before)
})

test('automatic renewal recovers a lost response and a long freeze with a single rotation per caller group', async (t) => {
  const { session, clock } = await setup(t)
  let boots = 0,
    refreshes = 0,
    stopped = false
  const api = {
    issueSandboxToken: () => {
      boots++
      return session.issue(null)
    },
    async refreshSandboxToken(_, options) {
      const result = await session.refresh(options.headers.authorization, [])
      if (++refreshes === 1) throw new ConnectError('interrupted', Code.Unavailable)
      return result
    },
  }
  const renewal = new Renewal(
    api,
    () => {
      stopped = true
    },
    () => clock.seconds * 1000,
  )
  t.after(() => renewal.close())
  const first = await Promise.all(Array.from({ length: 10 }, () => renewal.current()))
  assert.equal(boots, 1)
  assert.equal(refreshes, 2)
  assert.ok(first.every((pair) => pair.token === first[0].token))
  const next = await Promise.all(Array.from({ length: 10 }, () => renewal.renew()))
  assert.equal(refreshes, 3)
  assert.ok(next[0].token !== first[0].token)
  await assert.rejects(session.authorize(bearer(first[0].token)), denied)
  clock.seconds += 3600
  await assert.rejects(session.authorize(bearer(next[0].token)), denied)
  await assert.rejects(session.refresh(bearer(next[0].token), []), denied)
  await assert.rejects(session.issue(null), denied)
  session.resume()
  const restored = await renewal.current()
  assert.equal(boots, 2)
  assert.equal(restored.sessionId, first[0].sessionId)
  await session.authorize(bearer(restored.token))
  assert.equal(stopped, false)
  renewal.close()
  await assert.rejects(renewal.current(), /dropped/)
})

test('the local driver replaces durable launch identity on restart and removes it upon deletion', async (t) => {
  const stateDir = await directory(t)
  const name = 'generation'
  async function start() {
    const gateway = await startGateway({ stateDir })
    t.after(gateway.close)
    const client = await OpenShellClient.connect({ gateway: gateway.url, oidcToken: gateway.token })
    return { gateway, client }
  }
  async function record(id) {
    const storage = await Storage.open(stateDir)
    try {
      const row = storage.entry('runtime', id)
      return row && JSON.parse(Buffer.from(row.data).toString())
    } finally {
      await storage.close()
    }
  }
  const first = await start()
  const { id } = await first.client.sandbox.create({ name })
  const result = await first.client.sandbox.exec(name, ['env'])
  assert.equal(result.exitCode, 0)
  assert.doesNotMatch(result.stdout.toString(), /Bearer |eyJ[A-Za-z0-9_-]+\./)
  await first.gateway.close()
  const before = await record(id)
  assert.equal(before.epoch, 1)
  assert.ok(before.renewal)
  const second = await start()
  await second.client.raw.startSandbox({ name })
  await second.gateway.close()
  const after = await record(id)
  assert.equal(after.epoch, 2)
  assert.notEqual(before.generation, after.generation)
  assert.notEqual(before.current, after.current)
  const third = await start()
  await third.client.sandbox.delete(name)
  await third.gateway.close()
  assert.equal(await record(id), undefined)
})
