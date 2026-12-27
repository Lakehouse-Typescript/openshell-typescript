import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { createHash } from 'node:crypto'
import { lstat, mkdir, mkdtemp, readFile, readdir, rename, rm, writeFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { Code } from '@connectrpc/connect'
import { fail } from './resources.js'
import { checkEnvironment } from './runtime.js'

const execute = promisify(execFile)
const hash = (value: string | Buffer) => createHash('sha256').update(value).digest('hex')
const mountPoints = ['dev', 'proc', 'sandbox', 'tmp', '.openshell', 'usr', 'usr/share', 'usr/share/nodejs']
export interface ImageInfo {
  name: string
  digest: string
  architecture: string
  os: string
}
export interface PreparedImage extends ImageInfo {
  root: string
  environment: Record<string, string>
}
export interface ImportImageOptions {
  imageDir: string
  name: string
  /** An OCI layout, OCI archive or Docker archive. Omit to pull the named registry image. */
  source?: string
  /** Optional containers/image signature policy for Skopeo. */
  policy?: string
  signal?: AbortSignal
}
const architecture = (
  {
    x64: 'amd64',
    arm64: 'arm64',
    arm: 'arm',
    ppc64: 'ppc64le',
    s390x: 's390x',
    riscv64: 'riscv64',
  } as Record<string, string>
)[process.arch]
function checkName(name: string) {
  if (
    name === 'local' ||
    name.startsWith('rootfs:') ||
    !/^[a-zA-Z0-9][a-zA-Z0-9._/@:-]{0,510}$/.test(name) ||
    name.includes('//') ||
    name.includes('..')
  )
    fail('Choose an image name or registry reference')
}
async function privateDirectory(dir: string) {
  if (!dir.trim()) fail('Choose a private image directory')
  const path = resolve(dir)
  await mkdir(path, { recursive: true, mode: 0o700 })
  const stat = await lstat(path)
  if (!stat.isDirectory() || stat.uid !== process.getuid?.() || stat.mode & 0o077)
    throw new Error('Use an image directory owned by the gateway user with mode 0700')
  return path
}
async function checkDirectory(path: string, create = false) {
  if (create) await mkdir(path, { recursive: true })
  if (!(await lstat(path)).isDirectory()) throw new Error('Expected an image directory at ' + path)
}
async function validateMounts(root: string, create = false) {
  await checkDirectory(root)
  for (const point of mountPoints) await checkDirectory(join(root, point), create)
  const etc = join(root, 'etc')
  try {
    await checkDirectory(etc)
    await lstat(join(etc, 'ld.so.preload'))
    throw new Error('Choose an image without a system-wide loader preload')
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e
  }
}
async function blob(layout: string, digest: string) {
  if (!/^sha256:[0-9a-f]{64}$/.test(digest)) throw new Error('Expected a SHA-256 OCI descriptor')
  const data = await readFile(join(layout, 'blobs', 'sha256', digest.slice(7)))
  if ('sha256:' + hash(data) !== digest) throw new Error('OCI descriptor digest mismatch')
  return JSON.parse(data.toString())
}
export async function unpack(layout: string, stage: string, name: string, signal?: AbortSignal) {
  const index = JSON.parse(await readFile(join(layout, 'index.json'), 'utf8'))
  const digest = index.manifests.find(
    (m: { annotations?: Record<string, string> }) =>
      m.annotations?.['org.opencontainers.image.ref.name'] === 'latest',
  )?.digest
  const manifest = await blob(layout, digest)
  const config = await blob(layout, manifest.config.digest)
  if (!architecture || config.architecture !== architecture || config.os !== 'linux')
    fail('Choose a native Linux image')
  const env = new Map<string, string>()
  for (const pair of config.config?.Env ?? []) {
    if (typeof pair !== 'string' || pair.indexOf('=') < 1) fail('Invalid image environment')
    const i = pair.indexOf('=')
    env.set(pair.slice(0, i), pair.slice(i + 1))
  }
  const environment = Object.fromEntries(env)
  checkEnvironment(environment)
  const info: ImageInfo = { name, digest, architecture, os: 'linux' }
  const bundle = join(stage, 'bundle')
  await execute('umoci', ['unpack', '--rootless', '--image', layout + ':latest', bundle], {
    signal,
    timeout: 300000,
    maxBuffer: 16 * 1024 * 1024,
  })
  await validateMounts(join(bundle, 'rootfs'), true)
  await writeFile(join(bundle, 'image.json'), JSON.stringify({ ...info, environment }), {
    mode: 0o600,
    flag: 'wx',
  })
  return info
}

/** Prepare an approved image once, before starting the gateway. */
export async function importImage(options: ImportImageOptions): Promise<ImageInfo> {
  const { source, policy, name, signal } = options
  checkName(name)
  if (source !== undefined && !/^(oci|oci-archive|docker-archive):.+/.test(source))
    fail('Choose an OCI layout or archive')
  const directory = await privateDirectory(options.imageDir)
  const destination = join(directory, hash(name))
  if ((await readdir(directory)).includes(hash(name)))
    fail('Use a new name for a different image', Code.AlreadyExists)
  const stage = await mkdtemp(join(directory, '.import-'))
  try {
    const layout = join(stage, 'layout')
    const args = policy ? ['--policy', resolve(policy)] : []
    await execute('skopeo', [...args, 'copy', source ?? 'docker://' + name, 'oci:' + layout + ':latest'], {
      signal,
      timeout: 300000,
    })
    const info = await unpack(layout, stage, name, signal)
    await rename(join(stage, 'bundle'), destination)
    return info
  } finally {
    await rm(stage, { recursive: true, force: true })
  }
}

export async function loadBundle(bundle: string): Promise<PreparedImage> {
  await checkDirectory(bundle)
  const image = JSON.parse(await readFile(join(bundle, 'image.json'), 'utf8'))
  if (
    image.architecture !== architecture ||
    image.os !== 'linux' ||
    !/^sha256:[0-9a-f]{64}$/.test(image.digest)
  )
    throw new Error('Invalid image record')
  checkEnvironment(image.environment)
  const root = join(bundle, 'rootfs')
  await validateMounts(root)
  return { ...image, root }
}

export class ImageStore {
  private images = new Map<string, PreparedImage>()
  static async open(imageDir?: string) {
    const store = new ImageStore()
    if (imageDir === undefined) return store
    const directory = await privateDirectory(imageDir)
    for (const entry of await readdir(directory)) {
      if (!/^[a-f0-9]{64}$/.test(entry)) continue
      const bundle = join(directory, entry)
      const image = await loadBundle(bundle)
      checkName(image.name)
      if (hash(image.name) !== entry) throw new Error('Invalid image record')
      store.images.set(image.name, image)
    }
    return store
  }
  list(): ImageInfo[] {
    return [...this.images.values()].map(({ name, digest, architecture, os }) => ({
      name,
      digest,
      architecture,
      os,
    }))
  }
  resolve(name?: string) {
    if (!name || name === 'local') return
    return this.images.get(name) ?? fail('Image is not in the approved local store', Code.NotFound)
  }
}

export async function listImages(imageDir: string) {
  return (await ImageStore.open(imageDir)).list()
}
