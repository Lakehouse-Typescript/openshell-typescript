import { constants, readFileSync } from 'node:fs'
import { open, realpath } from 'node:fs/promises'
import { resolve, sep } from 'node:path'
import type { Command } from 'commander'
import type { OpenShellClient } from '@ai-openshell/sdk'
import { tokenEndpoint } from './secrets.js'

export async function readVaultKey(file: string, ...stores: (string | undefined)[]) {
  const handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    const info = await handle.stat()
    if (
      !info.isFile() ||
      info.nlink !== 1 ||
      info.uid !== process.getuid?.() ||
      info.mode & 0o077 ||
      info.size !== 32
    )
      throw new Error('Choose a private, singly linked, 32-byte vault key owned by this user (mode 0600)')
    const path = await realpath('/proc/self/fd/' + handle.fd)
    for (const store of stores) {
      if (!store) continue
      const root = await realpath(store).catch((e: NodeJS.ErrnoException) => {
        if (e.code !== 'ENOENT') throw e
        return resolve(store)
      })
      if (path === root || path.startsWith(root + sep))
        throw new Error('Store the vault key separately from gateway state and images')
    }
    return await handle.readFile()
  } finally {
    await handle.close()
  }
}
function valueSource(
  cmd: Command,
  pairs: (text: string, prev?: Record<string, string>) => Record<string, string>,
) {
  return cmd
    .option('--value-file <file>', 'read exact UTF-8 contents, or - for stdin')
    .option('--value-env <variable>', 'read an environment variable')
    .option('--description <description>')
    .option('--label <key=value>', 'resource label (repeatable)', pairs)
}
function readValue(options: { valueFile?: string; valueEnv?: string }, required = false) {
  const { valueFile, valueEnv } = options
  if (valueFile !== undefined && valueEnv !== undefined) throw new Error('Choose one value source')
  if (valueFile !== undefined) {
    const bytes = readFileSync(valueFile === '-' ? 0 : valueFile)
    try {
      return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)
    } finally {
      bytes.fill(0)
    }
  }
  if (valueEnv !== undefined) {
    const value = process.env[valueEnv]
    if (value === undefined) throw new Error('The selected environment variable is unset')
    return value
  }
  if (required) throw new Error('Choose --value-file or --value-env')
}
function append(text: string, values: string[] = []) {
  return [...values, text]
}
export function credentialCommands(
  program: Command,
  connect: () => Promise<OpenShellClient>,
  print: (data: unknown) => void,
  pairs: (text: string, prev?: Record<string, string>) => Record<string, string>,
) {
  const scope = () => ({ selection: { case: 'workspace' as const, value: String(program.opts().workspace) } })
  const secret = program.command('secret').description('Manage workspace secrets and view metadata')
  valueSource(secret.command('create <name>'), pairs)
    .option('--allowed-endpoint <url>', 'permitted token endpoint (repeatable)', append)
    .action(async (name, opts) => {
      const value = readValue(opts, true)
      const result = await (
        await connect()
      ).raw.createSecret({
        workspaceScope: scope(),
        name,
        value,
        description: opts.description,
        labels: opts.label,
        refreshUse: opts.allowedEndpoint && { allowedEndpoints: opts.allowedEndpoint },
      })
      print(result.secret)
    })
  secret
    .command('get <name>')
    .action(async (name) =>
      print((await (await connect()).raw.getSecret({ name, workspaceScope: scope() })).secret),
    )
  secret
    .command('list')
    .option('-l, --selector <filter>')
    .action(async (opts) => {
      const { raw } = await connect()
      let pageToken = ''
      const items = []
      do {
        const page = await raw.listSecrets({
          workspaceScope: scope(),
          labelSelector: opts.selector,
          pageToken,
        })
        items.push(...page.secrets)
        pageToken = page.nextPageToken
      } while (pageToken)
      print(items)
    })
  valueSource(secret.command('update <name>'), pairs)
    .option('--clear-labels')
    .option('--version-pin <version>')
    .action(async (name, opts) => {
      if (opts.label && opts.clearLabels) throw new Error('Choose --label or --clear-labels')
      const value = readValue(opts)
      const labels = opts.clearLabels || opts.label ? { labels: opts.label ?? {} } : undefined
      if (value === undefined && !labels && opts.description === undefined)
        throw new Error('Choose a field to update')
      const { raw } = await connect()
      const ref = { name, workspaceScope: scope() }
      const version =
        opts.versionPin === undefined
          ? (await raw.getSecret(ref)).secret!.metadata!.resourceVersion
          : BigInt(opts.versionPin)
      print(
        (
          await raw.updateSecret({
            ...ref,
            expectedResourceVersion: version,
            value,
            description: opts.description,
            labels,
          })
        ).secret,
      )
    })
  secret
    .command('delete <name>')
    .option('--allow-missing')
    .action(async (name, opts) =>
      print(
        await (
          await connect()
        ).raw.deleteSecret({ name, workspaceScope: scope(), allowMissing: opts.allowMissing }),
      ),
    )
  secret
    .command('update-endpoints <name>')
    .option('--add <url>', 'allow an endpoint', append)
    .option('--remove <url>', 'remove an endpoint', append)
    .option('--clear')
    .action(async (name, opts) => {
      if (Boolean(opts.clear) === Boolean(opts.add || opts.remove))
        throw new Error('Choose --clear or endpoint edits')
      const { raw } = await connect()
      const ref = { name, workspaceScope: scope() }
      const current = (await raw.getSecret(ref)).secret!
      const allowed = new Set<string>(opts.clear ? [] : current.refreshUse?.allowedEndpoints)
      for (const url of opts.remove ?? []) allowed.delete(tokenEndpoint(url))
      for (const url of opts.add ?? []) allowed.add(tokenEndpoint(url))
      print(
        (
          await raw.setSecretRefreshUse({
            ...ref,
            expectedId: current.metadata!.id,
            expectedResourceVersion: current.metadata!.resourceVersion,
            refreshUse: { allowedEndpoints: [...allowed] },
          })
        ).secret,
      )
    })
}
