import { timestampFromMs } from '@bufbuild/protobuf/wkt'
import { Code } from '@connectrpc/connect'
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto'
import { SignJWT, jwtVerify } from 'jose'
import { fail } from './resources.js'
import type { Storage } from './storage.js'

const gatewayType = 'openshell-gateway-session+jwt'
const sandboxType = 'openshell-sandbox-session+jwt'
const component = 'openshell-supervisor'
const ttl = 3600
const replaySeconds = 30
const nowSeconds = () => Math.floor(Date.now() / 1000)
function denied(): never {
  fail('A current supervisor credential is required', Code.Unauthenticated)
}
function uuid(bytes: Buffer) {
  const hex = bytes.subarray(0, 16).toString('hex')
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join('-')
}
function tokenId(rotation: string, profile: 'gateway' | 'sandbox') {
  return uuid(
    createHash('sha256')
      .update('openshell-refresh-token-v1\0')
      .update(Buffer.from(rotation.replaceAll('-', ''), 'hex'))
      .update(profile)
      .digest(),
  )
}
type Lineage = {
  generation: string
  epoch: number
  current: string
  issued: number
  renewal?: { previous: string; rotation: string; until: number }
}

// Each local gateway has an exclusive database lease. Its workers die with
// the gateway, so signing keys can be process-local even in persistent mode.
export class SandboxSessions {
  readonly issuer = 'openshell-gateway:' + randomUUID()
  readonly keyId = randomUUID()
  readonly #keys = generateKeyPairSync('ed25519')
  readonly #live = new Map<string, SandboxSession>()
  constructor(
    private readonly storage: Storage,
    readonly now = nowSeconds,
  ) {}
  get publicKey() {
    return this.#keys.publicKey
  }
  launch(id: string) {
    const row = this.storage.entry('runtime', id)
    const epoch = row ? JSON.parse(Buffer.from(row.data).toString()).epoch + 1 : 1
    if (!Number.isSafeInteger(epoch) || epoch < 1) fail('Invalid runtime epoch', Code.Internal)
    const state: Lineage = { generation: randomUUID(), epoch, current: randomUUID(), issued: this.now() }
    const persist = (value: Lineage) => this.storage.put('runtime', id, Buffer.from(JSON.stringify(value)))
    persist(state)
    this.#live.get(id)?.close()
    const session = new SandboxSession(
      this,
      id,
      state,
      async (type, jti, issued) => {
        const payload = {
          sandbox_id: id,
          runtime_generation: state.generation,
          auth_epoch: state.epoch,
          component,
        }
        return new SignJWT(payload)
          .setProtectedHeader({ alg: 'EdDSA', typ: type, kid: this.keyId })
          .setIssuer(this.issuer)
          .setSubject('spiffe://openshell/sandbox/' + id)
          .setAudience(type === gatewayType ? this.issuer : 'openshell-sandbox')
          .setIssuedAt(issued)
          .setExpirationTime(issued + ttl)
          .setJti(jti)
          .sign(this.#keys.privateKey)
      },
      persist,
      () => this.#live.delete(id),
    )
    this.#live.set(id, session)
    return session
  }
  drop(id: string) {
    this.#live.get(id)?.close()
    this.storage.remove('runtime', id)
  }
  close() {
    for (const session of this.#live.values()) session.close()
  }
}

export class SandboxSession {
  readonly sessionId: string
  private closed = false
  private bootstrap = true
  private queue = Promise.resolve()
  constructor(
    private authority: SandboxSessions,
    readonly id: string,
    private state: Lineage,
    private sign: (type: string, tokenId: string, issued: number) => Promise<string>,
    private persist: (value: Lineage) => void,
    private release: () => void,
  ) {
    this.sessionId = uuid(
      createHash('sha256')
        .update('openshell-launch-session-v1\0')
        .update(id)
        .update('\0')
        .update(state.generation)
        .digest(),
    )
  }
  private active() {
    if (this.closed) denied()
  }
  close() {
    if (this.closed) return
    this.closed = true
    this.release()
  }
  get expired() {
    return this.authority.now() >= this.state.issued + ttl
  }
  // A frozen supervisor cannot run its renewal timer. Only the owning
  // runtime can reopen bootstrap, immediately before thawing that process.
  resume() {
    this.active()
    if (this.expired) this.bootstrap = true
  }
  private serialized<T>(fn: () => Promise<T>) {
    const work = this.queue.then(fn)
    this.queue = work.then(
      () => {},
      () => {},
    )
    return work
  }
  issue(header: string | null) {
    return this.serialized(async () => {
      this.active()
      if (header !== null || !this.bootstrap) denied()
      const next = { ...this.state, current: randomUUID(), issued: this.authority.now(), renewal: undefined }
      const token = await this.sign(gatewayType, next.current, next.issued)
      this.active()
      this.persist(next)
      this.state = next
      this.bootstrap = false
      return { token, expirationTime: timestampFromMs((next.issued + ttl) * 1000) }
    })
  }
  private async identity(header: string | null) {
    this.active()
    if (!header || header.length > 4096 || !/^Bearer [\w.-]+$/i.test(header)) denied()
    const now = this.authority.now()
    const { payload, protectedHeader } = await jwtVerify(header.slice(7), this.authority.publicKey, {
      algorithms: ['EdDSA'],
      typ: gatewayType,
      issuer: this.authority.issuer,
      audience: this.authority.issuer,
      subject: 'spiffe://openshell/sandbox/' + this.id,
      requiredClaims: ['exp', 'iat', 'jti'],
      currentDate: new Date(now * 1000),
    }).catch(denied)
    this.active()
    if (
      protectedHeader.kid !== this.authority.keyId ||
      protectedHeader.typ !== gatewayType ||
      payload.aud !== this.authority.issuer ||
      payload.sandbox_id !== this.id ||
      payload.runtime_generation !== this.state.generation ||
      payload.auth_epoch !== this.state.epoch ||
      payload.component !== component ||
      typeof payload.jti !== 'string' ||
      typeof payload.iat !== 'number' ||
      payload.iat > now ||
      payload.exp !== payload.iat + ttl ||
      payload.exp <= this.authority.now()
    )
      denied()
    return payload.jti
  }
  async authorize(header: string | null) {
    const id = await this.identity(header)
    if (id !== this.state.current) denied()
  }
  refresh(header: string | null, extensions: readonly string[]) {
    return this.serialized(async () => {
      const predecessor = await this.identity(header)
      const now = this.authority.now()
      const old = this.state
      const replay = predecessor !== old.current
      if (
        replay &&
        (!old.renewal ||
          old.renewal.previous !== predecessor ||
          now >= old.renewal.until ||
          extensions.length)
      )
        denied()
      // No local extension registrations exist. Fail before advancing the lineage.
      if (extensions.length) fail('Extension service is not authorized', Code.PermissionDenied)
      const rotation = replay ? old.renewal!.rotation : randomUUID()
      const next: Lineage = replay
        ? old
        : {
            ...old,
            current: tokenId(rotation, 'gateway'),
            issued: now,
            renewal: { previous: predecessor, rotation, until: now + replaySeconds },
          }
      const [token, sandboxToken] = await Promise.all([
        this.sign(gatewayType, next.current, next.issued),
        this.sign(sandboxType, tokenId(rotation, 'sandbox'), next.issued),
      ])
      this.active()
      if (!replay) {
        this.persist(next)
        this.state = next
      }
      const expirationTime = timestampFromMs((next.issued + ttl) * 1000)
      return {
        token,
        sandboxToken,
        expirationTime,
        sandboxExpirationTime: expirationTime,
        sessionId: this.sessionId,
        credentialEpoch: BigInt(next.epoch),
      }
    })
  }
}
