import { posix } from 'node:path'
import { StringDecoder } from 'node:string_decoder'
import { startLocalSandbox, type LocalSandboxOptions } from './client.js'
import type { ExecStreamEvent } from '@ai-openshell/sdk'

export interface OpenShellExecutorOptions extends LocalSandboxOptions {
  /** Exact workspace-relative text files to copy for each command. Defaults to none. */
  files?: readonly string[]
}

// Structurally compatible with codex-typescript, without a runtime dependency.
interface Request {
  command: string
  timeoutMs: number
  signal: AbortSignal
  readFile(path: string): { text: string; mode: number }
}

// Supply names as arguments and contents on stdin. Create files only in the
// new sandbox, before starting the approved command.
const stage = [
  'set -euC',
  'umask 077',
  'mkdir -p -- "$1"',
  'cat > "$2"',
  'test "$(wc -c < "$2")" = "$3"',
  'chmod "$4" "$2"',
].join('\n')

async function collect(stream: AsyncIterable<ExecStreamEvent>) {
  const decoders = { stdout: new StringDecoder(), stderr: new StringDecoder() }
  // Bound buffering here even for consumers without Codex's 24k output cap.
  const limit = 32 * 1024
  let output = ''
  let code: number | undefined
  for await (const event of stream) {
    if ('type' in event) code = event.exitCode
    else if (output.length <= limit) output += decoders[event.stream].write(event.data)
  }
  if (code === undefined) throw new Error('Command stream ended without an exit status')
  output += decoders.stdout.end() + decoders.stderr.end()
  if (output.length > limit) {
    const end = (output.codePointAt(limit - 1) ?? 0) > 0xffff ? limit - 1 : limit
    output = output.slice(0, end) + '\n[truncated]'
  }
  return { exit_code: code, aggregated_output: output }
}

/** Execute each reviewed command in a fresh local sandbox with selected inputs. */
export function createOpenShellExecutor({ files = [], ...options }: OpenShellExecutorOptions = {}) {
  if (!Array.isArray(files)) throw new TypeError('Supply an array of workspace file paths')
  const paths = [...new Set(files)]
  for (const path of paths) {
    if (
      typeof path !== 'string' ||
      /[\\\x00-\x1f\x7f]/u.test(path) ||
      path.split('/').some((part) => !part || part === '.' || part === '..')
    )
      throw new TypeError('Use relative workspace file paths')
  }
  return {
    async execute({ command, timeoutMs, signal, readFile }: Request) {
      signal.throwIfAborted()
      const local = await startLocalSandbox(options)
      try {
        signal.throwIfAborted()
        const api = local.client.sandbox
        const name = local.sandbox.name
        // The signal enforces the exact deadline, including setup. Use whole
        // seconds for the gateway backstop so protobuf nanos stay integral.
        const timeoutSecs = Math.min(Math.ceil(timeoutMs / 1000), Math.floor(2147483647 / 1000))
        const exec = { noLoginShell: true, timeoutSecs, signal }
        for (const path of paths) {
          signal.throwIfAborted()
          const { text, mode } = readFile(path)
          const stdin = Buffer.from(text)
          const target = '/sandbox/' + path
          const args = [posix.dirname(target), target, String(stdin.length), mode & 0o111 ? '700' : '600']
          const result = await api.exec(name, ['/bin/sh', '-c', stage, 'stage', ...args], { ...exec, stdin })
          if (result.exitCode !== 0) throw new Error('Could not stage workspace file')
        }
        signal.throwIfAborted()
        return await collect(api.execStream(name, ['/bin/sh', '-c', command], exec))
      } finally {
        await local.close()
      }
    },
  }
}
