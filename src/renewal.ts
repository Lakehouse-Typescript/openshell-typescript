import { Code, ConnectError, type Client } from '@connectrpc/connect'
import { timestampMs } from '@bufbuild/protobuf/wkt'
import { setTimeout as delay } from 'node:timers/promises'
import type { OpenShell, RefreshSandboxTokenResponse } from './raw.js'

type Issuer = Pick<Client<typeof OpenShell>, 'issueSandboxToken' | 'refreshSandboxToken'>
// A frozen process can wake after the token's deadline. Only a gateway
// that has explicitly rearmed its private launch socket will accept bootstrap.
export class Renewal {
  #pair?: RefreshSandboxTokenResponse
  #pending?: Promise<RefreshSandboxTokenResponse>
  #timer?: NodeJS.Timeout
  #closed = false
  constructor(
    private api: Issuer,
    private stop: () => void,
    private now = Date.now,
  ) {}
  async current() {
    if (this.#closed) throw new Error('Supervisor credentials dropped')
    if (this.#pending) return this.#pending
    if (!this.#pair || timestampMs(this.#pair.expirationTime!) <= this.now()) return this.renew()
    return this.#pair
  }
  renew() {
    if (this.#closed) return Promise.reject(new Error('Supervisor credentials dropped'))
    return (this.#pending ??= this.rotate().finally(() => {
      this.#pending = undefined
    }))
  }
  private async rotate() {
    const previous = this.#pair
    const active = previous && timestampMs(previous.expirationTime!) > this.now()
    const source = active ? previous : await this.api.issueSandboxToken({}, { timeoutMs: 5000 })
    if (!source.token || !source.expirationTime || timestampMs(source.expirationTime) <= this.now())
      throw new Error('Invalid launch credential')
    const options = { headers: { authorization: 'Bearer ' + source.token }, timeoutMs: 5000 }
    for (let attempt = 0; ; attempt++) {
      if (this.#closed) throw new Error('Supervisor credentials dropped')
      let pair: RefreshSandboxTokenResponse
      try {
        pair = await this.api.refreshSandboxToken({}, options)
      } catch (e) {
        if (
          attempt >= 2 ||
          !(e instanceof ConnectError) ||
          ![Code.DeadlineExceeded, Code.Unavailable].includes(e.code)
        )
          throw e
        await delay(100 * (attempt + 1))
        continue
      }
      if (
        this.#closed ||
        !pair.token ||
        !pair.sandboxToken ||
        !pair.sessionId ||
        !pair.credentialEpoch ||
        !pair.expirationTime ||
        !pair.sandboxExpirationTime ||
        (previous &&
          (previous.sessionId !== pair.sessionId || previous.credentialEpoch !== pair.credentialEpoch))
      )
        throw new Error('Invalid supervisor credential pair')
      const remaining =
        Math.min(timestampMs(pair.expirationTime), timestampMs(pair.sandboxExpirationTime)) - this.now()
      if (remaining <= 0) throw new Error('Supervisor credentials already expired')
      this.#pair = pair
      clearTimeout(this.#timer)
      this.#timer = setTimeout(
        () => {
          void this.renew().catch(() => this.stop())
        },
        Math.max(1, Math.floor(remaining * 0.8)),
      ).unref()
      return pair
    }
  }
  close() {
    this.#closed = true
    clearTimeout(this.#timer)
    this.#pair = undefined
  }
}
