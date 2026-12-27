import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto'
import { fromBinary, toBinary, type DescMessage, type MessageShape } from '@bufbuild/protobuf'
import { Code } from '@connectrpc/connect'
import { fail } from './resources.js'
import type { Storage } from './storage.js'
import type { ObjectMeta } from './raw.js'

type Kind = 'secret' | 'provider'
type RecordWithMeta = { metadata?: ObjectMeta }
function identity(bucket: Kind, meta: ObjectMeta) {
  return JSON.stringify([bucket, meta.workspace, meta.name, meta.id])
}

// Each SQLite row atomically commits public protobuf metadata and a sealed
// value. Metadata-only edits authenticate the new row without opening the value.
export class Vault {
  private encryption?: Buffer
  private integrity?: Buffer
  readonly admissionKey?: Buffer
  constructor(
    private storage: Storage,
    provided?: Uint8Array,
  ) {
    if (provided !== undefined && (!(provided instanceof Uint8Array) || provided.byteLength !== 32))
      throw new TypeError('Provide a 32-byte vault key')
    const key = provided ?? (storage.db ? undefined : randomBytes(32))
    const markers = storage.entries('vault')
    const check = markers[0]
    if (markers.length > 1 || (check && check.key !== 'v1')) throw new Error('Unknown vault metadata')
    if (!check && (storage.entries('secret').length || storage.entries('provider').length))
      throw new Error('Missing vault metadata')
    if (!key) {
      if (check) throw new Error('A vault key is required to open this gateway')
      return
    }
    const salt = check?.data ?? randomBytes(32)
    const derive = (purpose: string) =>
      Buffer.from(hkdfSync('sha256', key, salt, 'openshell-typescript/v1/' + purpose, 32))
    this.encryption = derive('values')
    this.integrity = derive('metadata')
    this.admissionKey = derive('admission')
    const verifier = derive('check')
    if (check) {
      if (
        !check.extra ||
        check.extra.length !== 32 ||
        salt.length !== 32 ||
        !timingSafeEqual(check.extra, verifier)
      )
        throw new Error('The vault key does not match this gateway')
    } else {
      storage.put('vault', 'v1', salt, verifier)
    }
  }
  close() {
    this.encryption?.fill(0)
    this.integrity?.fill(0)
    this.admissionKey?.fill(0)
  }
  require() {
    if (!this.encryption)
      fail('Configure a vault key for persistent credential storage', Code.FailedPrecondition)
    return this.encryption
  }
  private seal(aad: string, value: Uint8Array) {
    const iv = randomBytes(12)
    const cipher = createCipheriv('aes-256-gcm', this.require(), iv)
    cipher.setAAD(Buffer.from(aad))
    const encrypted = Buffer.concat([cipher.update(value), cipher.final()])
    return Buffer.concat([iv, cipher.getAuthTag(), encrypted])
  }
  private open(aad: string, value: Buffer) {
    const decipher = createDecipheriv('aes-256-gcm', this.require(), value.subarray(0, 12))
    decipher.setAAD(Buffer.from(aad))
    decipher.setAuthTag(value.subarray(12, 28))
    return Buffer.concat([decipher.update(value.subarray(28)), decipher.final()])
  }
  private sign(bucket: Kind, key: string, metadata: Uint8Array, sealed: Uint8Array) {
    this.require()
    return createHmac('sha256', this.integrity!)
      .update(JSON.stringify([bucket, key, metadata.length]))
      .update(metadata)
      .update(sealed)
      .digest()
  }
  collection<D extends DescMessage>(bucket: Kind, schema: D) {
    type Resource = MessageShape<D> & RecordWithMeta
    const records = new Map<string, Resource>()
    const values = new Map<string, Buffer>()
    for (const { key, data, extra } of this.storage.entries(bucket)) {
      if (!extra || extra.length < 60) throw new Error('Invalid protected record')
      const sealed = Buffer.from(extra.subarray(32))
      if (!timingSafeEqual(extra.subarray(0, 32), this.sign(bucket, key, data, sealed)))
        throw new Error('Protected record integrity check failed')
      const item = fromBinary(schema, data) as Resource
      if (!item.metadata?.id || item.metadata.workspace + '/' + item.metadata.name !== key)
        throw new Error('Invalid protected resource identity')
      records.set(key, item)
      values.set(key, sealed)
    }
    return {
      records: records as ReadonlyMap<string, Resource>,
      set: (item: Resource, value?: Uint8Array) => {
        const meta = item.metadata!
        const key = meta.workspace + '/' + meta.name
        const data = toBinary(schema, item)
        const sealed = value === undefined ? values.get(key) : this.seal(identity(bucket, meta), value)
        if (!sealed || (!value && records.get(key)?.metadata?.id !== meta.id))
          throw new Error('Missing protected value')
        this.storage.put(bucket, key, data, Buffer.concat([this.sign(bucket, key, data, sealed), sealed]))
        records.set(key, item)
        values.set(key, sealed)
        return item
      },
      read: (item: Resource) => {
        const meta = item.metadata!
        const key = meta.workspace + '/' + meta.name
        if (records.get(key) !== item) fail('Resource changed', Code.Aborted)
        return this.open(identity(bucket, meta), values.get(key)!)
      },
      delete: (key: string) => {
        this.storage.remove(bucket, key)
        values.delete(key)
        return records.delete(key)
      },
    }
  }
}
