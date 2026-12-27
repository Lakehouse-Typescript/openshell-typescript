import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { basename } from 'node:path'
import { fileURLToPath } from 'node:url'

// Resolve the trusted supervisor's dynamic dependencies on the host. Workload
// executables and their interpreters come from the selected image.
async function supportFiles() {
  const files = new Map<string, string>([
    ['node', process.execPath],
    ['script', '/usr/bin/script'],
  ])
  const libs = new Map<string, string>()
  for (const program of files.values()) {
    const { stdout } = await promisify(execFile)('/usr/bin/ldd', [program], {
      env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' },
    })
    for (const line of stdout.split('\n')) {
      const match = /^\s*(?:(\S+) => )?(\/\S+) \(0x/.exec(line)
      if (!match) continue
      const path = match[2]!
      const name = match[1] ?? basename(path)
      if (!match[1] && /^ld[-.]/.test(name)) libs.set('ld.so', path)
      else libs.set(name, path)
    }
  }
  if (!libs.has('ld.so')) throw new Error('OCI execution requires a glibc host loader')
  files.set('supervisor.mjs', fileURLToPath(new URL('./supervisor.js', import.meta.url)))
  const args = ['--tmpfs', '/.openshell']
  for (const [name, path] of [...files, ...libs]) args.push('--ro-bind', path, '/.openshell/' + name)
  args.push('--remount-ro', '/.openshell')
  // Debian's shared Node builds load these built-ins by absolute path.
  if ([...libs.keys()].some((k) => k.startsWith('libnode.so'))) {
    const base = '/usr/share/nodejs'
    args.push('--tmpfs', base)
    for (const name of [
      'acorn/dist/acorn.js',
      'acorn-walk/dist/walk.js',
      'minimatch/dist/cjs/index.bundle.js',
      'cjs-module-lexer/lexer.js',
      'cjs-module-lexer/dist/lexer.js',
      'undici/undici-fetch.js',
    ]) {
      args.push('--ro-bind-try', base + '/' + name, base + '/' + name)
    }
    args.push('--remount-ro', base)
  }
  return args
}
let support: Promise<string[]> | undefined
export async function imageMounts(root: string) {
  return ['--ro-bind', root, '/', ...(await (support ??= supportFiles()))]
}
export const imageSupervisor = [
  '/.openshell/ld.so',
  '--inhibit-cache',
  '--library-path',
  '/.openshell',
  '/.openshell/node',
  '/.openshell/supervisor.mjs',
  '--image',
]
