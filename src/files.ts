import { link, open, unlink } from 'node:fs/promises'
import { randomUUID } from 'node:crypto'
import { dirname, join } from 'node:path'
import type { OpenShellClient } from '@ai-openshell/sdk'
import type { MessageInitShape } from '@bufbuild/protobuf'
import type { ExecSandboxInputSchema } from './raw.js'

export interface TransferOptions {
  workspace?: string
  signal?: AbortSignal
}
function checkPath(path: string) {
  if (!path.startsWith('/') || path.endsWith('/') || path.includes('\0'))
    throw new TypeError('Provide an absolute sandbox file path')
}

// Keep paths in positional arguments. Publish only a complete file, with
// create-only semantics even when a second writer races this upload.
const uploadScript = [
  'set -eu',
  'temp=$(mktemp -- "$1.XXXXXXXX")',
  'trap \'rm -f -- "$temp"\' EXIT',
  'cat > "$temp"',
  'test "$(wc -c < "$temp")" = "$2"',
  'ln -T -- "$temp" "$1"',
].join('\n')

/** Copy a regular file into a new path using a backpressured exec stream. */
export async function uploadFile(
  client: OpenShellClient,
  name: string,
  local: string,
  remote: string,
  options: TransferOptions = {},
) {
  checkPath(remote)
  options.signal?.throwIfAborted()
  const file = await open(local, 'r')
  try {
    const stat = await file.stat()
    if (!stat.isFile()) throw new TypeError('Upload a regular file')
    const input = file.createReadStream({ autoClose: false, signal: options.signal })
    async function* frames(): AsyncGenerator<MessageInitShape<typeof ExecSandboxInputSchema>> {
      yield {
        payload: {
          case: 'start',
          value: {
            sandbox: name,
            workspaceScope: { selection: { case: 'workspace', value: options.workspace ?? 'default' } },
            command: ['/bin/sh', '-c', uploadScript, 'upload', remote, String(stat.size)],
            noLoginShell: true,
          },
        },
      }
      for await (const data of input) yield { payload: { case: 'stdin', value: data } }
    }
    let code: number | undefined
    let error = ''
    try {
      for await (const { payload } of client.raw.execSandboxInteractive(frames(), {
        signal: options.signal,
      })) {
        if (payload.case === 'exit') code = payload.value.exitCode
        else if (payload.case === 'stderr' && error.length < 1024)
          error += Buffer.from(payload.value.data).toString()
      }
    } finally {
      input.destroy()
    }
    if (code !== 0) throw new Error('Upload failed: ' + (error.trim() || 'incomplete file'))
    return stat.size
  } finally {
    await file.close()
  }
}

/** Download a single file and atomically publish it at an unused local path. */
export async function downloadFile(
  client: OpenShellClient,
  name: string,
  remote: string,
  local: string,
  options: TransferOptions = {},
) {
  checkPath(remote)
  options.signal?.throwIfAborted()
  const temp = join(dirname(local), '.openshell-' + randomUUID())
  const file = await open(temp, 'wx', 0o600)
  let bytes = 0
  try {
    let code: number | undefined
    let error = ''
    const command = ['/bin/sh', '-c', 'test -f "$1" && cat -- "$1"', 'download', remote]
    for await (const event of client.sandbox.execStream(name, command, { ...options, noLoginShell: true })) {
      if ('type' in event) code = event.exitCode
      else if (event.stream === 'stdout') {
        await file.writeFile(event.data)
        bytes += event.data.length
      } else if (error.length < 1024) error += event.data.toString()
    }
    if (code !== 0) throw new Error('Download failed: ' + (error.trim() || 'expected a regular file'))
    await file.close()
    await link(temp, local)
    return bytes
  } finally {
    await file.close()
    await unlink(temp)
  }
}
