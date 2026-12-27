import { normalizeEndpoints } from './policy.js'
import { timestampFromMs } from '@bufbuild/protobuf/wkt'
import { fromJson, toJson } from '@bufbuild/protobuf'
import { readFileSync } from 'node:fs'
import type { Command } from 'commander'
import { parse } from 'yaml'
import type { OpenShellClient } from '@ai-openshell/sdk'
import {
  ProviderCredentialRefreshStrategy as Strategy,
  ProviderCredentialRefreshStatusSchema as Status,
  ProviderProfileSchema,
  type Provider,
} from './raw.js'
import { environmentKey } from './profiles.js'

function loadProfile(source: string) {
  const doc = parse(readFileSync(source, 'utf8'), { maxAliasCount: 32, stringKeys: true })
  if (!doc || typeof doc !== 'object' || Array.isArray(doc))
    throw new Error('Choose a YAML or JSON provider profile')
  if (typeof doc.category === 'string' && !doc.category.startsWith('PROVIDER_PROFILE_CATEGORY_'))
    doc.category = 'PROVIDER_PROFILE_CATEGORY_' + doc.category.toUpperCase()
  if (Array.isArray(doc.credentials))
    for (const item of doc.credentials) {
      const grant = item?.token_grant
      const prefix = 'PROVIDER_CREDENTIAL_TOKEN_GRANT_TYPE_'
      if (typeof grant?.grant_type === 'string' && !grant.grant_type.startsWith(prefix))
        grant.grant_type = prefix + grant.grant_type.toUpperCase().replaceAll('-', '_')
      if (grant && Object.hasOwn(grant, 'cache_ttl_seconds')) {
        if (
          !Number.isSafeInteger(grant.cache_ttl_seconds) ||
          grant.cache_ttl_seconds < 0 ||
          Object.hasOwn(grant, 'cache_ttl')
        )
          throw new Error('Specify a single cache duration in whole seconds')
        grant.cache_ttl = String(grant.cache_ttl_seconds) + 's'
        delete grant.cache_ttl_seconds
      }
      const r = item?.refresh
      if (!r) continue
      if (typeof r.strategy === 'string' && !r.strategy.startsWith('PROVIDER_CREDENTIAL_REFRESH_STRATEGY_'))
        r.strategy = 'PROVIDER_CREDENTIAL_REFRESH_STRATEGY_' + r.strategy.toUpperCase().replaceAll('-', '_')
      for (const field of ['max_lifetime', 'refresh_before']) {
        const seconds = field + '_seconds'
        if (Object.hasOwn(r, seconds)) {
          if (!Number.isSafeInteger(r[seconds]) || r[seconds] < 0 || Object.hasOwn(r, field))
            throw new Error('Specify a single duration in whole seconds')
          r[field] = String(r[seconds]) + 's'
          delete r[seconds]
        }
      }
    }
  normalizeEndpoints(doc.endpoints)
  if (Array.isArray(doc.binaries))
    doc.binaries = doc.binaries.map((path: unknown) => (typeof path === 'string' ? { path } : path))
  return { source, profile: fromJson(ProviderProfileSchema, doc) }
}
function redacted(item?: Provider) {
  if (!item) throw new Error('Gateway omitted the provider')
  return {
    ...item,
    credentialHandles: {},
    credentials: Object.fromEntries(Object.keys(item.credentials).map((key) => [key, 'REDACTED'])),
  }
}
function credential(key: string, values: Record<string, string> = {}) {
  if (!environmentKey(key)) throw new Error('Use an environment variable name for --credential')
  const value = process.env[key]
  if (!value) throw new Error('Set the selected environment variable before continuing')
  return { ...values, [key]: value }
}
export function providerCommands(
  program: Command,
  connect: () => Promise<OpenShellClient>,
  print: (data: unknown) => void,
  pairs: (text: string, prev?: Record<string, string>) => Record<string, string>,
) {
  const scope = (global?: boolean) =>
    global
      ? undefined
      : { selection: { case: 'workspace' as const, value: String(program.opts().workspace) } }
  const provider = program.command('provider').description('Manage workspace providers')
  const profile = provider.command('profile').description('Manage provider profiles')
  function scoped(command: Command) {
    return command.option('--global', 'select platform profiles')
  }
  for (const op of ['lint', 'import'] as const)
    scoped(profile.command(op))
      .requiredOption('-f, --file <file>')
      .action(async (opts) => {
        const { raw } = await connect()
        const req = { workspaceScope: scope(opts.global), profiles: [loadProfile(opts.file)] }
        const result =
          op === 'lint' ? await raw.lintProviderProfiles(req) : await raw.importProviderProfiles(req)
        print(result)
        if (!('valid' in result ? result.valid : result.imported)) process.exitCode = 1
      })
  scoped(profile.command('update <id>'))
    .requiredOption('-f, --file <file>')
    .option('--version-pin <version>')
    .action(async (id, opts) => {
      const result = await (
        await connect()
      ).raw.updateProviderProfiles({
        id,
        profile: loadProfile(opts.file),
        workspaceScope: scope(opts.global),
        expectedResourceVersion: opts.versionPin ? BigInt(opts.versionPin) : 0n,
      })
      print(result)
      if (!result.updated) process.exitCode = 1
    })
  scoped(profile.command('describe <id>')).action(async (id, opts) =>
    print(
      (await (await connect()).raw.getProviderProfile({ id, workspaceScope: scope(opts.global) })).profile,
    ),
  )
  scoped(profile.command('delete <id>'))
    .option('--allow-missing')
    .action(async (id, opts) =>
      print(
        await (
          await connect()
        ).raw.deleteProviderProfile({
          id,
          workspaceScope: scope(opts.global),
          allowMissing: opts.allowMissing,
        }),
      ),
    )
  scoped(profile.command('list')).action(async (opts) => {
    const { raw } = await connect()
    let pageToken = ''
    const items = []
    do {
      const page = await raw.listProviderProfiles({ workspaceScope: scope(opts.global), pageToken })
      items.push(...page.profiles)
      pageToken = page.nextPageToken
    } while (pageToken)
    print(items)
  })
  const refresh = provider.command('refresh').description('Manage OAuth credential renewal')
  const target = (provider: string, credentialKey: string) => ({
    provider,
    credentialKey,
    workspaceScope: scope(),
  })
  const change = (verb: string) =>
    refresh.command(verb + ' <name>').requiredOption('--credential-key <key>', 'runtime credential key')
  refresh
    .command('status <name>')
    .option('--credential-key <key>')
    .action(async (name, opts) => {
      const statuses = await (await connect()).raw.getProviderRefreshStatus(target(name, opts.credentialKey))
      print(statuses.credentials.map((s) => toJson(Status, s)))
    })
  function variable(input: string, previous: Record<string, string> = {}) {
    const fields = pairs(input.includes('=') ? input : input + '=' + input)
    const [key, env] = Object.entries(fields)[0]!
    if (!environmentKey(env) || !process.env[env])
      throw new Error('Choose a populated environment variable for refresh material')
    return { ...previous, [key]: process.env[env]! }
  }
  change('configure')
    .requiredOption('--strategy <grant>', 'oauth2-client-credentials or oauth2-refresh-token')
    .option('--material <key=value>', 'public OAuth field (repeatable)', pairs)
    .option('--material-secret <key=secret>', 'workspace secret reference', pairs)
    .option(
      '--secret-material-env <key=variable>',
      'load private material from an environment variable',
      variable,
    )
    .option('--credential-expires-at <timestamp>', 'existing token expiry in ISO 8601 or epoch milliseconds')
    .action(async (name, opts) => {
      const strategy =
        opts.strategy === 'oauth2-client-credentials'
          ? Strategy.OAUTH2_CLIENT_CREDENTIALS
          : opts.strategy === 'oauth2-refresh-token'
            ? Strategy.OAUTH2_REFRESH_TOKEN
            : undefined
      if (!strategy) throw new Error('Choose oauth2-client-credentials or oauth2-refresh-token')
      if (opts.material?.client_secret || opts.material?.refresh_token)
        throw new Error('Use --secret-material-env or --material-secret for private fields')
      if (Object.keys(opts.secretMaterialEnv ?? {}).some((k) => Object.hasOwn(opts.material ?? {}, k)))
        throw new Error('Supply each OAuth field once')
      const input = opts.credentialExpiresAt
      const ms = input && (/^\d+$/.test(input) ? Number(input) : Date.parse(input))
      if (input !== undefined && !Number.isSafeInteger(ms))
        throw new Error('Choose a valid credential expiration')
      const response = await (
        await connect()
      ).raw.configureProviderRefresh({
        ...target(name, opts.credentialKey),
        strategy,
        material: { ...opts.material, ...opts.secretMaterialEnv },
        materialSecrets: opts.materialSecret,
        secretMaterialKeys: [
          ...Object.keys(opts.secretMaterialEnv ?? {}),
          ...Object.keys(opts.materialSecret ?? {}),
        ],
        expirationTime: input === undefined ? undefined : timestampFromMs(ms),
      })
      print(toJson(Status, response.status!))
    })
  change('rotate').action(async (name, opts) =>
    print(
      toJson(
        Status,
        (await (await connect()).raw.rotateProviderCredential(target(name, opts.credentialKey))).status!,
      ),
    ),
  )
  change('inline-secrets').action(async (name, opts) =>
    print(
      toJson(
        Status,
        (await (await connect()).raw.inlineProviderRefreshSecrets(target(name, opts.credentialKey))).status!,
      ),
    ),
  )
  change('delete')
    .option('--allow-missing')
    .action(async (name, opts) =>
      print(
        await (
          await connect()
        ).raw.deleteProviderRefresh({ ...target(name, opts.credentialKey), allowMissing: opts.allowMissing }),
      ),
    )
  const fields = (cmd: Command) =>
    cmd
      .option('--credential <variable>', 'read a credential from the named environment variable', credential)
      .option('--config <key=value>', 'public configuration (repeatable)', pairs)
  fields(provider.command('create <name>'))
    .requiredOption('--type <id>')
    .option('--global-profile')
    .option('--label <key=value>', 'resource label', pairs)
    .action(async (name, opts) => {
      const workspaceScope = scope()!
      const response = await (
        await connect()
      ).raw.createProvider({
        workspaceScope,
        provider: {
          metadata: { name, labels: opts.label },
          type: opts.type,
          profileWorkspace: opts.globalProfile ? '' : workspaceScope.selection.value,
          credentials: opts.credential,
          config: opts.config,
        },
      })
      print(redacted(response.provider))
    })
  fields(provider.command('update <name>'))
    .option('--version-pin <version>')
    .action(async (name, opts) => {
      if (!opts.credential && !opts.config) throw new Error('Choose --credential or --config')
      const { raw } = await connect()
      const workspaceScope = scope()
      const resourceVersion = opts.versionPin
        ? BigInt(opts.versionPin)
        : (await raw.getProvider({ workspaceScope, name })).provider!.metadata!.resourceVersion
      if (resourceVersion <= 0n) throw new Error('Choose a positive resource version')
      const result = await raw.updateProvider({
        workspaceScope,
        provider: { metadata: { name, resourceVersion }, credentials: opts.credential, config: opts.config },
      })
      print(redacted(result.provider))
    })
  provider
    .command('get <name>')
    .action(async (name) =>
      print(redacted((await (await connect()).raw.getProvider({ name, workspaceScope: scope() })).provider)),
    )
  provider
    .command('list')
    .option('-l, --selector <filter>')
    .option('--all-workspaces')
    .action(async (opts) => {
      const { raw } = await connect()
      let pageToken = ''
      const items = []
      do {
        const page = await raw.listProviders({
          workspaceScope: opts.allWorkspaces ? { selection: { case: 'allWorkspaces', value: {} } } : scope(),
          labelSelector: opts.selector,
          pageToken,
        })
        items.push(...page.providers.map(redacted))
        pageToken = page.nextPageToken
      } while (pageToken)
      print(items)
    })
  provider
    .command('delete <name>')
    .option('--allow-missing')
    .action(async (name, opts) =>
      print(
        await (
          await connect()
        ).raw.deleteProvider({ name, workspaceScope: scope(), allowMissing: opts.allowMissing }),
      ),
    )
}
