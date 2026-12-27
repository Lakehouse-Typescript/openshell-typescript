import { randomBytes } from 'node:crypto'
import { constants, createWriteStream } from 'node:fs'
import { mkdtemp, open, rm, readdir, rename } from 'node:fs/promises'
import { join } from 'node:path'
import { pipeline } from 'node:stream/promises'
import { PassThrough } from 'node:stream'
import { createGunzip } from 'node:zlib'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { timestampFromMs } from '@bufbuild/protobuf/wkt'
import { Code, ConnectError } from '@connectrpc/connect'
import { fail } from './resources.js'
import { unpack } from './images.js'
import type { BeginRootfsTarStagingRequest, CreateSandboxRequest } from './raw.js'

const execute = promisify(execFile)
const maxBytes = 512n * 1024n * 1024n
const lifetime = 300000

export class Slot {
  readonly expires = Date.now() + lifetime
  readonly token = randomBytes(32).toString('base64url')
  readonly uploadPath: string
  timer?: NodeJS.Timeout
  constructor(
    readonly directory: string,
    readonly workspaceId: string,
    readonly owner: string,
    readonly request: BeginRootfsTarStagingRequest,
  ) {
    this.uploadPath = join(directory, request.fileName)
  }
  async close() {
    clearTimeout(this.timer)
    await rm(this.directory, { recursive: true, force: true })
  }
  async prepare(destination: string, name: string) {
    try {
      const input = await open(
        this.uploadPath,
        constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
      )
      const tar = join(this.directory, '.layer')
      try {
        const info = await input.stat({ bigint: true })
        if (
          !info.isFile() ||
          info.nlink !== 1n ||
          info.size !== this.request.sizeBytes ||
          info.uid !== BigInt(process.getuid!())
        )
          fail('Upload a complete regular archive of the declared size')
        const limit = Number(maxBytes)
        const compressed = /\.(tgz|gz)$/i.test(this.request.fileName)
        await pipeline(
          input.createReadStream({ end: Number(info.size) - 1 }),
          compressed ? createGunzip() : new PassThrough(),
          async function* (source: AsyncIterable<Buffer>) {
            let size = 0
            for await (const data of source) {
              size += data.length
              if (size > limit) fail('Expanded archive exceeds the staging limit', Code.ResourceExhausted)
              yield data
            }
          },
          createWriteStream(tar, { flags: 'wx', mode: 0o600 }),
        )
      } finally {
        await input.close()
      }
      const layout = join(this.directory, '.layout')
      const image = layout + ':latest'
      for (const args of [
        ['init', '--layout', layout],
        ['new', '--image', image],
        ['raw', 'add-layer', '--image', image, tar],
      ])
        await execute('umoci', args, { timeout: 120000 })
      await unpack(layout, this.directory, name)
      await rename(join(this.directory, 'bundle'), destination)
    } catch (e) {
      if (e instanceof ConnectError) throw e
      if ((e as NodeJS.ErrnoException).code === 'ENOENT')
        fail('Provide the staged file and install umoci on the gateway', Code.FailedPrecondition)
      fail('Could not unpack the staged Linux filesystem')
    }
  }
}

export class Staging {
  private slots = new Map<string, Slot>()
  private closed = false
  constructor(
    private root: string,
    private enabled: boolean,
  ) {}
  async recover() {
    for (const name of await readdir(this.root)) {
      if (/^\.upload-[a-zA-Z0-9]{6}$/.test(name))
        await rm(join(this.root, name), { recursive: true, force: true })
    }
  }
  async begin(req: BeginRootfsTarStagingRequest, workspaceId: string, owner: string) {
    if (!this.enabled) fail('Enable local rootfs staging on the gateway', Code.FailedPrecondition)
    if (!/^[A-Za-z0-9][A-Za-z0-9._ -]{0,180}\.(tar|tgz|tar\.gz)$/i.test(req.fileName))
      fail('Provide an archive file name')
    if (req.sizeBytes < 1n) fail('Provide a nonempty tar archive')
    if (req.sizeBytes > maxBytes) fail('Archive exceeds 512 MiB', Code.ResourceExhausted)
    const slot = new Slot(await mkdtemp(join(this.root, '.upload-')), workspaceId, owner, req)
    if (this.closed || this.slots.size >= 16) {
      await slot.close()
      fail('Rootfs staging is unavailable', Code.ResourceExhausted)
    }
    this.slots.set(slot.token, slot)
    slot.timer = setTimeout(() => {
      this.slots.delete(slot.token)
      void slot.close().catch(() => {})
    }, lifetime).unref()
    return {
      stagingToken: slot.token,
      uploadPath: slot.uploadPath,
      maxBytes,
      expirationTime: timestampFromMs(slot.expires),
    }
  }
  take(req: CreateSandboxRequest, workspaceId: string, owner: string) {
    const template = req.spec?.template
    const config = template?.driverConfig
    if (!template || !config) return
    const driver = config.bubblewrap ?? config.vm
    if (
      typeof driver !== 'object' ||
      !driver ||
      Array.isArray(driver) ||
      Object.keys(config).length !== 1 ||
      Object.keys(driver).length !== 1
    )
      fail('Choose a single local rootfs staging token')
    const token = driver.rootfs_tar_staging_token
    if (typeof token !== 'string') fail('Expected a rootfs staging token')
    const slot = this.slots.get(token)
    if (!slot || slot.owner !== owner || workspaceId !== slot.workspaceId || slot.expires <= Date.now())
      fail('Invalid or expired rootfs staging token', Code.PermissionDenied)
    this.slots.delete(token)
    clearTimeout(slot.timer)
    template.driverConfig = undefined
    return slot
  }
  async close() {
    this.closed = true
    await Promise.all([...this.slots.values()].map((slot) => slot.close()))
    this.slots.clear()
  }
}
