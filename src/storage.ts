import { SandboxSessions } from './sessions.js'
import type { DatabaseSync } from 'node:sqlite'
import { lstat, mkdir, mkdtemp, readdir, rm } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { tmpdir } from 'node:os'
import { fromBinary, toBinary, type DescMessage, type MessageShape } from '@bufbuild/protobuf'

type Bucket =
  | 'workspace'
  | 'member'
  | 'template'
  | 'sandbox'
  | 'runtime'
  | 'policyHistory'
  | 'draft'
  | 'global'
  | 'service'
  | 'listener'
  | 'vault'
  | 'secret'
  | 'provider'
  | 'profiles'
  | 'providerReceipt'
  | 'providerOperation'
export interface RecordData {
  key: string
  data: Uint8Array
  extra: Uint8Array | null
}
export class Storage {
  readonly sessions = new SandboxSessions(this)
  private constructor(
    readonly root: string,
    readonly db?: DatabaseSync,
  ) {}

  static async open(path?: string) {
    if (path === undefined) return new Storage(await mkdtemp(join(tmpdir(), 'openshell-ts-')))
    if (!path.trim()) throw new TypeError('Specify a private state directory')
    const base = resolve(path)
    await mkdir(base, { recursive: true, mode: 0o700 })
    const stat = await lstat(base)
    if (!stat.isDirectory() || stat.uid !== process.getuid!() || stat.mode & 0o077)
      throw new Error('Use a private state directory owned by the gateway user (mode 0700)')
    const files = await readdir(base, { withFileTypes: true })
    if (
      files.some(
        (f) =>
          f.isSymbolicLink() ||
          (f.name === 'sandboxes'
            ? !f.isDirectory()
            : !/^gateway\.sqlite(-journal)?$/.test(f.name) || !f.isFile()),
      )
    )
      throw new Error('Select a dedicated gateway state directory')
    for (const file of files) {
      const info = await lstat(join(base, file.name))
      if (info.uid !== stat.uid || (info.isFile() && info.nlink !== 1))
        throw new Error('Expected privately owned gateway state')
    }
    const { DatabaseSync } = await import('node:sqlite')
    const db = new DatabaseSync(join(base, 'gateway.sqlite'))
    const root = join(base, 'sandboxes')
    try {
      // Hold the SQLite exclusive lock across transactions for the lifetime of
      // this process. The OS releases it on an unclean shutdown as well.
      db.exec('PRAGMA locking_mode=EXCLUSIVE; PRAGMA synchronous=FULL; BEGIN EXCLUSIVE')
      const version = db.prepare('PRAGMA user_version').get()!.user_version
      if (version !== 0 && version !== 1) throw new Error('Unsupported gateway database version')
      const objects = db.prepare("SELECT name FROM sqlite_schema WHERE type='table'").all()
      if (
        (version === 0 && objects.length) ||
        (version === 1 && !objects.some((o) => o.name === 'resources'))
      )
        throw new Error('Expected a gateway database')
      db.exec(`
        CREATE TABLE IF NOT EXISTS resources (
          bucket TEXT NOT NULL, key TEXT NOT NULL, data BLOB NOT NULL, extra BLOB,
          PRIMARY KEY(bucket,key)
        ) STRICT;
        PRAGMA user_version=1;
        COMMIT
      `)
      await mkdir(root, { recursive: true, mode: 0o700 })
      return new Storage(root, db)
    } catch (e) {
      db.close()
      if ((e as { errcode?: number }).errcode === 5)
        throw new Error('Gateway state directory is already in use', { cause: e })
      throw e
    }
  }
  transaction(write: () => void) {
    if (!this.db) return write()
    this.db.exec('BEGIN IMMEDIATE')
    try {
      write()
      this.db.exec('COMMIT')
    } catch (error) {
      if (this.db.isTransaction) this.db.exec('ROLLBACK')
      throw error
    }
  }
  entry(bucket: Bucket, key: string) {
    return this.db
      ?.prepare('SELECT key,data,extra FROM resources WHERE bucket=? AND key=?')
      .get(bucket, key) as unknown as RecordData | undefined
  }
  entries(bucket: Bucket): RecordData[] {
    return (this.db?.prepare('SELECT key,data,extra FROM resources WHERE bucket=?').all(bucket) ??
      []) as unknown as RecordData[]
  }
  put(bucket: Bucket, key: string, data: Uint8Array, extra: Uint8Array | null = null) {
    this.db
      ?.prepare('INSERT OR REPLACE INTO resources (bucket,key,data,extra) VALUES (?,?,?,?)')
      .run(bucket, key, data, extra)
  }
  remove(bucket: Bucket, key: string) {
    this.db?.prepare('DELETE FROM resources WHERE bucket=? AND key=?').run(bucket, key)
  }
  collection<D extends DescMessage>(bucket: Bucket, schema: D) {
    const state = this
    class Collection extends Map<string, MessageShape<D>> {
      constructor() {
        super()
        for (const row of state.entries(bucket)) super.set(row.key, fromBinary(schema, row.data))
      }
      override set(key: string, value: MessageShape<D>) {
        if (state.db) state.put(bucket, key, toBinary(schema, value))
        return super.set(key, value)
      }
      override delete(key: string) {
        state.remove(bucket, key)
        return super.delete(key)
      }
    }
    return new Collection()
  }
  async close() {
    this.sessions.close()
    if (this.db) this.db.close()
    else await rm(this.root, { recursive: true, force: true })
  }
}
