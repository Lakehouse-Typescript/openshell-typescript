#!/usr/bin/env node
import { createRequire } from 'node:module'
import { collectPages } from './pagination.js'
import { policyCommands } from './policy-cli.js'
import { providerCommands } from './provider-cli.js'
import { credentialCommands, readVaultKey } from './credential-cli.js'
import { cliConnection } from './profile.js'
import { createClient } from '@connectrpc/connect'
import { Command, InvalidArgumentError } from 'commander'
import { copyFile, lstat, realpath } from 'node:fs/promises'
import { basename, dirname, isAbsolute } from 'node:path'
import { constants, readFileSync } from 'node:fs'
import { once } from 'node:events'
import { toJson } from '@bufbuild/protobuf'
import {
  importImage,
  listImages,
  uploadFile,
  downloadFile,
  OpenShellClient,
  parsePolicy,
  localPolicy,
  startGateway,
  startLocalSandbox,
} from './index.js'
import {
  SandboxRestartPolicy,
  ProviderReadinessState,
  ProviderReadinessReason,
  ServiceAuthorizationMode,
  ServiceBackendHttpVersion,
  SandboxUpdates,
  SandboxPolicySchema,
  SandboxStatusSchema,
  WorkspaceRole,
} from './raw.js'

const invokedName = process.argv[1]?.split(/[\\/]/).pop()
const cliName = invokedName === 'openshell-typescript' ? invokedName : 'openshell-ts'

const program = new Command()
  .name(cliName)
  .version(createRequire(import.meta.url)('../package.json').version)
  .description('Run local Linux sandboxes or control an OpenShell gateway.')
  .option(
    '-g, --gateway <target>',
    'OpenShell profile name or URL',
    process.env.OPENSHELL_GATEWAY_ENDPOINT || process.env.OPENSHELL_GATEWAY || 'http://127.0.0.1:8080',
  )
  .option('-w, --workspace <name>', 'workspace', process.env.OPENSHELL_WORKSPACE || 'default')
  .addHelpText('after', `\nExample:\n  ${cliName} image list`)
  .showHelpAfterError(`Run ${cliName} --help for usage.`)
function port(text: string) {
  if (!/^\d+$/.test(text) || Number(text) > 65535)
    throw new InvalidArgumentError('Use a port from 0 to 65535')
  return Number(text)
}
function positive(text: string) {
  if (!/^\d+$/.test(text) || +text < 1 || +text > 2147483647)
    throw new InvalidArgumentError('Provide a positive integer')
  return +text
}
function pairs(text: string, prev: Record<string, string> = {}) {
  const i = text.indexOf('=')
  if (i < 1) throw new InvalidArgumentError('Use KEY=VALUE')
  return { ...prev, [text.slice(0, i)]: text.slice(i + 1) }
}
function print(data: unknown) {
  console.log(
    JSON.stringify(
      data,
      (key, value) => (key === '$typeName' ? undefined : typeof value === 'bigint' ? String(value) : value),
      2,
    ),
  )
}
const workspace = (): string => program.opts().workspace
const workspaceScope = () => ({ selection: { case: 'workspace' as const, value: workspace() } })
const policyFile = (path?: string) => (path ? parsePolicy(readFileSync(path, 'utf8')) : undefined)
function connect() {
  return OpenShellClient.connect(cliConnection(program.opts().gateway))
}
function waitForStop() {
  return new Promise<void>((resolve) => {
    const stop = () => {
      process.off('SIGTERM', stop)
      process.off('SIGINT', stop)
      resolve()
    }
    process.on('SIGTERM', stop)
    process.on('SIGINT', stop)
  })
}
const images = program.command('image').description('Prepare approved Linux images on this host')
images
  .command('import <name>')
  .requiredOption('--image-dir <directory>')
  .option('--source <transport>', 'oci:PATH:TAG, oci-archive:PATH or docker-archive:PATH')
  .option('--policy <path>', 'Skopeo signature policy')
  .action(async (name, opts) => print(await importImage({ ...opts, name })))
images
  .command('list')
  .requiredOption('--image-dir <directory>')
  .action(async (opts) => print(await listImages(opts.imageDir)))
program
  .command('gateway')
  .description('Manage the local gateway')
  .command('start')
  .description('Serve on loopback with OPENSHELL_TOKEN or mutual TLS')
  .option('--ca <file>', 'trusted client CA')
  .option('--cert <file>', 'gateway certificate')
  .option('--key <file>', 'gateway private key')
  .option('-p, --port <number>', 'local port', port, 8080)
  .option('--service-port <number>', 'HTTP service listener port', port)
  .option('--peer-port <number>', 'dedicated loopback port for replica requests', port)
  .option('--peer-ca <file>', 'trusted peer CA')
  .option('--peer-cert <file>', 'peer listener certificate')
  .option('--peer-key <file>', 'peer listener key')
  .option('--peer-replicas <file>', 'JSON map of replica IDs to SHA-256 client certificate fingerprints')
  .option('--users <file>', 'JSON object mapping subjects to bearer tokens')
  .option('--image-dir <directory>', 'directory of approved OCI images')
  .option('--allow-rootfs', 'enable operator uploads of local filesystem archives')
  .option('--state-dir <directory>', 'persist gateway resources and sandbox files')
  .option('--network-routes <file>', 'JSON array of operator-approved HTTPS routes')
  .option('--refresh-routes <file>', 'JSON array of approved OAuth token endpoints')
  .option('--provider-routes <file>', 'JSON array of operator-approved provider HTTPS routes')
  .option('--vault-key-file <file>', 'private 32-byte key for persistent credentials')
  .option('--enable-secret-reveal', 'allow operator reads over mutual TLS')
  .option('--enable-secret-endpoint-updates', 'allow endpoint edits over mutual TLS')
  .option('--max-sandboxes <count>', 'sandbox limit', positive, 16)
  .action(async (opts) => {
    const tls = opts.ca || opts.cert || opts.key
    if (tls && !(opts.ca && opts.cert && opts.key)) throw new Error('Provide --ca, --cert and --key together')
    if (!tls && !process.env.OPENSHELL_TOKEN)
      throw new Error('Set OPENSHELL_TOKEN to a random token of at least 24 characters')
    if (!tls && (opts.enableSecretReveal || opts.enableSecretEndpointUpdates))
      throw new Error('Secret reveal and endpoint changes require mutual TLS')
    const peering =
      opts.peerPort !== undefined || opts.peerCa || opts.peerCert || opts.peerKey || opts.peerReplicas
    if (peering && !(opts.peerCa && opts.peerCert && opts.peerKey && opts.peerReplicas))
      throw new Error('Provide --peer-ca, --peer-cert, --peer-key and --peer-replicas together')
    const vaultKey = opts.vaultKeyFile
      ? await readVaultKey(opts.vaultKeyFile, opts.stateDir, opts.imageDir)
      : undefined
    const server = await startGateway({
      vaultKey,
      peers: peering
        ? {
            port: opts.peerPort,
            ca: readFileSync(opts.peerCa),
            cert: readFileSync(opts.peerCert),
            key: readFileSync(opts.peerKey),
            replicas: JSON.parse(readFileSync(opts.peerReplicas, 'utf8')),
          }
        : undefined,
      networkRoutes: opts.networkRoutes ? JSON.parse(readFileSync(opts.networkRoutes, 'utf8')) : undefined,
      refreshRoutes: opts.refreshRoutes ? JSON.parse(readFileSync(opts.refreshRoutes, 'utf8')) : undefined,
      providerRoutes: opts.providerRoutes ? JSON.parse(readFileSync(opts.providerRoutes, 'utf8')) : undefined,
      enableSecretReveal: opts.enableSecretReveal,
      enableSecretEndpointUpdates: opts.enableSecretEndpointUpdates,
      port: opts.port,
      servicePort: opts.servicePort,
      maxSandboxes: opts.maxSandboxes,
      stateDir: opts.stateDir,
      imageDir: opts.imageDir,
      allowRootfs: opts.allowRootfs,
      users: opts.users ? JSON.parse(readFileSync(opts.users, 'utf8')) : undefined,
      ...(tls
        ? { mtls: { ca: readFileSync(opts.ca), cert: readFileSync(opts.cert), key: readFileSync(opts.key) } }
        : { token: process.env.OPENSHELL_TOKEN }),
    }).finally(() => vaultKey?.fill(0))
    try {
      console.log(server.url)
      if (server.peerUrl) console.error('Peer listener ' + server.peerUrl)
      await waitForStop()
    } finally {
      await server.close()
    }
  })
program
  .command('health')
  .description('Check gateway health')
  .action(async () => print(await (await connect()).health()))

type Options = {
  loginShell: boolean
  tty?: boolean
  stdin?: boolean
  env?: Record<string, string>
  workdir?: string
  timeout?: number
  policy?: string
}
function execution(command: Command) {
  return command
    .argument('<argv...>', 'command and arguments after --')
    .option('-i, --stdin', 'stream standard input')
    .option('-t, --tty', 'allocate a terminal and stream standard input')
    .option('--no-login-shell', 'skip shell startup files')
    .option('--workdir <path>', 'absolute sandbox working directory')
    .option('--timeout <seconds>', 'execution deadline', positive)
    .option('-e, --env <key=value>', 'set an environment variable', pairs)
}
async function execute(client: OpenShellClient, ws: string, name: string, argv: string[], opts: Options) {
  const abort = new AbortController()
  const cancel = () => abort.abort()
  process.once('SIGINT', cancel)
  process.once('SIGTERM', cancel)
  const options = {
    workspace: ws,
    noLoginShell: !opts.loginShell,
    workdir: opts.workdir,
    environment: opts.env,
    timeoutSecs: opts.timeout,
    signal: abort.signal,
  }
  const input = process.stdin
  const raw = input.isTTY && opts.tty
  const previous = input.isRaw
  let session: Awaited<ReturnType<typeof client.sandbox.execInteractive>> | undefined
  const send = (data: Buffer) => {
    if (session?.exitCode === undefined && !abort.signal.aborted) session?.write(data)
  }
  const eof = () => session?.closeInput()
  const resize = () => {
    if (session?.exitCode === undefined && !input.readableEnded && !abort.signal.aborted)
      session?.resize(process.stdout.columns, process.stdout.rows)
  }
  try {
    if (opts.stdin || opts.tty) {
      session = await client.sandbox.execInteractive(name, argv, {
        ...options,
        tty: !!opts.tty,
        cols: process.stdout.columns,
        rows: process.stdout.rows,
      })
      if (raw) {
        input.setRawMode(true)
        process.stdout.on('resize', resize)
      }
      input.on('data', send).once('end', eof)
      if (input.readableEnded) eof()
    }
    const events = session?.output ?? client.sandbox.execStream(name, argv, options)
    for await (const event of events) {
      if ('type' in event) process.exitCode = event.exitCode
      else if (!process[event.stream].write(event.data)) await once(process[event.stream], 'drain')
    }
    if (session) await session.done
  } finally {
    if (session) {
      input.off('data', send).off('end', eof).pause()
      if (raw) {
        input.setRawMode(previous)
        process.stdout.off('resize', resize)
      }
      session.cancel()
    }
    process.off('SIGINT', cancel)
    process.off('SIGTERM', cancel)
  }
}
execution(program.command('run').description('Run one command in a disposable local sandbox'))
  .option('--policy <file>', 'local filesystem and HTTPS policy')
  .option('--network-routes <file>', 'JSON array of approved HTTPS routes')
  .option('--image <name>', 'workload image')
  .option('--image-dir <directory>', 'directory of approved OCI images')
  .action(async (argv, opts) => {
    const local = await startLocalSandbox({
      networkRoutes: opts.networkRoutes ? JSON.parse(readFileSync(opts.networkRoutes, 'utf8')) : undefined,
      policy: policyFile(opts.policy),
      imageDir: opts.imageDir,
      image: opts.image,
    })
    try {
      await execute(local.client, 'default', local.sandbox.name, argv, opts)
    } finally {
      await local.close()
    }
  })
const sandbox = program.command('sandbox').description('Manage sandbox lifecycles and processes')
sandbox
  .command('create')
  .option('--name <name>')
  .option('--image <image>')
  .option(
    '--provider <name>',
    'attach a workspace provider (repeatable)',
    (name: string, prev: string[] = []) => [...prev, name],
  )
  .option('--rootfs <archive>', 'stage a local root filesystem tar on a loopback gateway')
  .option(
    '--expose <[name=]port>',
    'expose an HTTP service (repeatable)',
    (text, previous: { service: string; targetPort: number }[] = []) => {
      const parts = text.split('=')
      const targetPort = port(parts.pop()!)
      if (!targetPort || parts.length > 1 || parts[0] === '')
        throw new InvalidArgumentError('Use PORT or NAME=PORT')
      return [...previous, { service: parts[0] ?? '', targetPort }]
    },
  )
  .option('--restart-policy <policy>', 'never, on-failure or always', 'never')
  .option('--template <name>')
  .option('--policy <file>')
  .option('-l, --label <key=value>', 'set a label', pairs)
  .option('-e, --env <key=value>', 'set a variable', pairs)
  .argument('[argv...]')
  .action(async (command, opts) => {
    const client = await connect()
    const api = client.sandbox
    if (!['never', 'on-failure', 'always'].includes(opts.restartPolicy))
      throw new Error('Choose never, on-failure or always')
    const common = {
      restartPolicy: opts.restartPolicy,
      providers: opts.provider,
      serviceExposures: opts.expose,
      workspace: workspace(),
      name: opts.name,
      labels: opts.label,
      command,
      policy: policyFile(opts.policy),
    }
    if (opts.rootfs) {
      if (opts.image || opts.template) throw new Error('Choose a single workload source')
      const endpoint = cliConnection(program.opts().gateway).gateway
      if (!endpoint || !['127.0.0.1', '[::1]'].includes(new URL(endpoint).hostname))
        throw new Error('Root filesystem staging requires a local gateway')
      const fileName = basename(opts.rootfs),
        file = await lstat(opts.rootfs, { bigint: true })
      if (!file.isFile()) throw new Error('Choose a regular archive')
      const slot = await client.raw.beginRootfsTarStaging({
        workspaceScope: workspaceScope(),
        fileName,
        sizeBytes: file.size,
      })
      const dir = dirname(slot.uploadPath)
      const owner = await lstat(dir)
      if (
        !isAbsolute(dir) ||
        (await realpath(dir)) !== dir ||
        !/^\.upload-[A-Za-z0-9]{6}$/.test(basename(dir)) ||
        owner.uid !== process.getuid?.() ||
        owner.mode & 0o077 ||
        basename(slot.uploadPath) !== fileName ||
        file.size > slot.maxBytes
      )
        throw new Error('Expected a private local staging slot')
      await copyFile(opts.rootfs, slot.uploadPath, constants.COPYFILE_EXCL)
      const result = await client.raw.createSandbox({
        workspaceScope: workspaceScope(),
        name: opts.name,
        labels: opts.label,
        serviceExposures: opts.expose,
        spec: {
          template: { driverConfig: { bubblewrap: { rootfs_tar_staging_token: slot.stagingToken } } },
          environment: opts.env,
          providers: opts.provider,
          command,
          policy: common.policy,
          restartPolicy:
            opts.restartPolicy === 'always'
              ? SandboxRestartPolicy.ALWAYS
              : opts.restartPolicy === 'on-failure'
                ? SandboxRestartPolicy.ON_FAILURE
                : SandboxRestartPolicy.NEVER,
        },
      })
      const box = await api.get(result.sandbox!.metadata!.name, { workspace: workspace() })
      print({ ...box, serviceUrls: result.serviceUrls, gatewayServiceUrls: result.gatewayServiceUrls })
      return
    }
    if (opts.template && (opts.env || opts.image)) throw new Error('Choose template or image and environment')
    print(
      opts.template
        ? await api.createFromTemplate({ ...common, workloadTemplate: opts.template })
        : await api.create({ ...common, image: opts.image, environment: opts.env }),
    )
  })
sandbox
  .command('update <name> [argv...]')
  .description('Replace selected fields on a stopped sandbox')
  .option('-e, --env <key=value>', 'replace environment overrides', pairs)
  .option('-l, --label <key=value>', 'replace labels', pairs)
  .option('--image <name>', 'replace the workload image')
  .option('--clear-command')
  .option('--clear-env')
  .option('--clear-labels')
  .option('--version-pin <version>', 'expected resource version')
  .action(async (name, argv, opts) => {
    if ((opts.env && opts.clearEnv) || (opts.label && opts.clearLabels) || (argv.length && opts.clearCommand))
      throw new Error('Choose either replacement or clearing per field')
    const api = await connect()
    const version =
      opts.versionPin ?? (await api.sandbox.get(name, { workspace: workspace() })).resourceVersion
    await createClient(SandboxUpdates, api.transport).updateSandbox({
      name,
      workspaceScope: workspaceScope(),
      expectedResourceVersion: BigInt(version),
      image: opts.image,
      command: argv.length || opts.clearCommand ? { argv } : undefined,
      environment: opts.env || opts.clearEnv ? { values: opts.env ?? {} } : undefined,
      labels: opts.label || opts.clearLabels ? { values: opts.label ?? {} } : undefined,
    })
    print(await api.sandbox.get(name, { workspace: workspace() }))
  })
sandbox
  .command('list')
  .option('-l, --selector <filter>')
  .option('--all-workspaces')
  .action(async (opts) => {
    const scope = opts.allWorkspaces ? { allWorkspaces: true as const } : { workspace: workspace() }
    print(await (await connect()).sandbox.listAll({ ...scope, labelSelector: opts.selector }))
  })
sandbox
  .command('get <name>')
  .action(async (name) => print(await (await connect()).sandbox.get(name, { workspace: workspace() })))
sandbox
  .command('status <name>')
  .description('Show process state, configuration admission and endpoint results')
  .action(async (name) => {
    const { sandbox } = await (await connect()).raw.getSandbox({ name, workspaceScope: workspaceScope() })
    if (!sandbox?.status) throw new Error('Gateway omitted sandbox status')
    print(toJson(SandboxStatusSchema, sandbox.status))
  })
sandbox
  .command('delete <name>')
  .option('--allow-missing')
  .action(async (name, opts) =>
    print(
      await (
        await connect()
      ).sandbox.delete(name, { workspace: workspace(), allowMissing: opts.allowMissing }),
    ),
  )
for (const action of ['stop', 'start', 'suspend', 'resume'] as const)
  sandbox.command(action + ' <name>').action(async (name) => {
    const api = await connect()
    await api.raw[`${action}Sandbox` as const]({
      workspaceScope: workspaceScope(),
      name,
    })
    print(await api.sandbox.get(name, { workspace: workspace() }))
  })
execution(sandbox.command('exec <name>')).action(async (name, argv, opts) =>
  execute(await connect(), workspace(), name, argv, opts),
)
sandbox
  .command('logs <name>')
  .option('-f, --follow')
  .option('--tail <count>', 'lines', positive, 50)
  .option('--level <level>')
  .action(async (name, opts) => {
    const api = await connect()
    if (opts.follow) {
      for await (const e of api.sandbox.watchLogs(name, {
        workspace: workspace(),
        logTailLines: opts.tail,
        logMinLevel: opts.level,
      })) {
        if (e.kind === 'log') console.log(e.line.message)
        if (e.kind === 'warning') console.error(e.message)
      }
    } else {
      const { logs } = await api.raw.getSandboxLogs({
        workspaceScope: workspaceScope(),
        sandbox: name,
        lines: opts.tail,
        minLevel: opts.level,
      })
      for (const line of logs) console.log(line.message)
    }
  })
sandbox
  .command('upload <name> <local> <remote>')
  .description('Upload to a new sandbox file')
  .action(async (name, local, remote) =>
    print({ bytes: await uploadFile(await connect(), name, local, remote, { workspace: workspace() }) }),
  )
sandbox
  .command('download <name> <remote> <local>')
  .description('Download to a new local file')
  .action(async (name, remote, local) =>
    print({ bytes: await downloadFile(await connect(), name, remote, local, { workspace: workspace() }) }),
  )
sandbox
  .command('forward <name> <port>')
  .option('--local-port <number>', 'local port', port, 0)
  .action(async (name, target, opts) => {
    if (!port(target)) throw new Error('Provide a nonzero target port')
    const handle = await (
      await connect()
    ).sandbox.forward(name, {
      workspace: workspace(),
      targetPort: port(target),
      localPort: opts.localPort,
      onConnectionError: (e) => console.error(e.message),
    })
    try {
      console.log(handle.localHost + ':' + handle.localPort)
      await waitForStop()
    } finally {
      await handle.close()
    }
  })
function waiting(command: Command) {
  return command
    .option('--wait', 'wait for supervisor confirmation')
    .option('--timeout <seconds>', 'maximum wait for confirmation', positive, 30)
}
async function providerStatus(
  raw: OpenShellClient['raw'],
  sandbox: string,
  provider: string,
  opts: { wait?: boolean; timeout: number },
  receiptId?: string,
) {
  const deadline = Date.now() + opts.timeout * 1000
  for (;;) {
    const { status } = await raw.getSandboxProviderStatus(
      { sandbox, provider, workspaceScope: workspaceScope(), receiptId },
      opts.wait ? { timeoutMs: Math.max(1, deadline - Date.now()) } : undefined,
    )
    if (!status) throw new Error('Gateway omitted provider status')
    const { state } = status
    if (
      !opts.wait ||
      ![ProviderReadinessState.PENDING, ProviderReadinessState.PERSISTED].includes(state) ||
      Date.now() >= deadline
    ) {
      if (opts.wait && ![ProviderReadinessState.READY, ProviderReadinessState.REVOKED].includes(state))
        process.exitCode = 1
      return {
        ...status,
        state: ProviderReadinessState[state],
        reason: ProviderReadinessReason[status.reason],
      }
    }
    receiptId ??= status.receipt?.receiptId
    await new Promise((resolve) => setTimeout(resolve, Math.min(200, Math.max(0, deadline - Date.now()))))
  }
}
const attachment = sandbox.command('provider').description('Manage sandbox provider attachments')
attachment
  .command('list <sandbox>')
  .action(async (name) =>
    print(await (await connect()).sandbox.listAllProviders(name, { workspace: workspace() })),
  )
for (const op of ['attach', 'detach'] as const)
  waiting(attachment.command(op + ' <sandbox> <provider>'))
    .option('--version-pin <version>')
    .action(async (sandbox, provider, opts) => {
      const { raw } = await connect()
      const selection = workspaceScope()
      const version = opts.versionPin
        ? BigInt(opts.versionPin)
        : (await raw.getSandbox({ name: sandbox, workspaceScope: selection })).sandbox!.metadata!
            .resourceVersion
      if (version <= 0n) throw new Error('Choose a positive resource version')
      const result = await raw[op === 'attach' ? 'attachSandboxProvider' : 'detachSandboxProvider']({
        sandbox,
        provider,
        workspaceScope: selection,
        expectedResourceVersion: version,
      })
      const status = opts.wait
        ? await providerStatus(raw, sandbox, provider, opts, result.receipt?.receiptId)
        : undefined
      print({
        changed: 'attached' in result ? result.attached : result.detached,
        receipt: result.receipt,
        status,
      })
    })
waiting(attachment.command('status <sandbox> <provider>'))
  .option('--receipt <id>')
  .action(async (sandbox, provider, opts) =>
    print(await providerStatus((await connect()).raw, sandbox, provider, opts, opts.receipt)),
  )
credentialCommands(program, connect, print, pairs)
providerCommands(program, connect, print, pairs)
const services = program.command('service').description('Manage sandbox HTTP services')
services
  .command('expose <sandbox> <port> [service]')
  .option('--authorization-mode <mode>', 'strip or bearer-passthrough', 'strip')
  .option('--backend-http-version <version>', '1.1 or 2', '1.1')
  .action(async (sandbox, target, name, opts) => {
    if (
      !['strip', 'bearer-passthrough'].includes(opts.authorizationMode) ||
      !['1.1', '2'].includes(opts.backendHttpVersion)
    )
      throw new Error('Choose an authorization mode and HTTP version')
    print(
      await (
        await connect()
      ).raw.exposeService({
        workspaceScope: workspaceScope(),
        sandbox,
        name,
        targetPort: port(target),
        authorizationMode:
          opts.authorizationMode === 'strip'
            ? ServiceAuthorizationMode.STRIP
            : ServiceAuthorizationMode.BEARER_PASSTHROUGH,
        backendHttpVersion:
          opts.backendHttpVersion === '2' ? ServiceBackendHttpVersion.HTTP2 : ServiceBackendHttpVersion.HTTP1,
      }),
    )
  })
services
  .command('get <sandbox> [service]')
  .action(async (sandbox, name) =>
    print(await (await connect()).raw.getService({ workspaceScope: workspaceScope(), sandbox, name })),
  )
services
  .command('delete <sandbox> [service]')
  .option('--allow-missing')
  .action(async (sandbox, name, opts) =>
    print(
      await (
        await connect()
      ).raw.deleteService({
        workspaceScope: workspaceScope(),
        sandbox,
        name,
        allowMissing: opts.allowMissing,
      }),
    ),
  )
services
  .command('list [sandbox]')
  .option('--all-workspaces')
  .action(async (sandbox, opts) => {
    const api = await connect()
    const entries = await collectPages(
      (pageToken) => api.raw.listServices({
        workspaceScope: opts.allWorkspaces
          ? { selection: { case: 'allWorkspaces', value: {} } }
          : workspaceScope(),
        sandbox,
        pageToken,
      }),
      (page) => page.services,
    )
    print(entries)
  })
const settings = program.command('settings').description('Manage settings at sandbox or gateway scope')
function settingScope(name: string | undefined, global?: boolean) {
  if (Boolean(global) === Boolean(name)) throw new Error('Choose a sandbox name or --global')
  return global ? { global: true } : { sandbox: name!, workspaceScope: workspaceScope() }
}
settings
  .command('get [name]')
  .option('--global')
  .action(async (name, opts) => {
    const scope = settingScope(name, opts.global)
    const api = (await connect()).raw
    const result = scope.global
      ? await api.getGatewayConfig({})
      : await api.getSandboxConfig({ name, workspaceScope: workspaceScope() })
    print({ settings: result.settings, settingsRevision: result.settingsRevision })
  })
settings
  .command('set [name]')
  .option('--global')
  .requiredOption('--key <key>')
  .requiredOption('--value <value>')
  .action(async (name, opts) => {
    const scope = settingScope(name, opts.global)
    const bool = ['ocsf_json_enabled', 'agent_policy_proposals_enabled'].includes(opts.key)
    if (bool && !/^(true|false|yes|no|1|0)$/i.test(opts.value)) throw new Error('Provide a boolean value')
    print(
      await (
        await connect()
      ).raw.updateConfig({
        ...scope,
        settingKey: opts.key,
        settingValue: {
          value: bool
            ? { case: 'boolValue', value: /^(true|yes|1)$/i.test(opts.value) }
            : { case: 'stringValue', value: opts.value },
        },
      }),
    )
  })
settings
  .command('delete [name]')
  .option('--global')
  .requiredOption('--key <key>')
  .action(async (name, opts) => {
    print(
      await (
        await connect()
      ).raw.updateConfig({ ...settingScope(name, opts.global), settingKey: opts.key, deleteSetting: true }),
    )
  })
const policy = program.command('policy').description('Manage policies and review network proposals')
policyCommands(policy, connect, workspace, print)
policy
  .command('validate <file>')
  .description('Check local enforcement support')
  .action((path) => print(toJson(SandboxPolicySchema, localPolicy(policyFile(path)))))
policy
  .command('set-global <file>')
  .description('Apply a gateway filesystem policy with all sandboxes stopped')
  .action(async (file) =>
    print(await (await connect()).raw.updateConfig({ global: true, policy: policyFile(file) })),
  )
policy
  .command('clear-global')
  .description('Restore per-sandbox policies')
  .action(async () =>
    print(
      await (await connect()).raw.updateConfig({ global: true, settingKey: 'policy', deleteSetting: true }),
    ),
  )
policy.command('get <name>').action(async (name) => {
  const config = await (await connect()).raw.getSandboxConfig({ name, workspaceScope: workspaceScope() })
  print(config.policy && toJson(SandboxPolicySchema, config.policy, { useProtoFieldName: true }))
})
program
  .command('whoami')
  .description('Show the current gateway identity')
  .action(async () => print(await (await connect()).raw.getCurrentUser({})))
const ws = program.command('workspace').description('Manage workspaces')
const member = ws.command('member').description('Manage workspace membership')
member
  .command('add <subject>')
  .requiredOption('--role <role>', 'user or admin')
  .action(async (subject, opts) => {
    if (!['user', 'admin'].includes(opts.role)) throw new Error('Choose user or admin')
    print(
      (
        await (
          await connect()
        ).raw.addWorkspaceMember({
          workspaceScope: workspaceScope(),
          principalSubject: subject,
          role: opts.role === 'admin' ? WorkspaceRole.ADMIN : WorkspaceRole.USER,
        })
      ).member,
    )
  })
member
  .command('remove <subject>')
  .option('--allow-missing')
  .action(async (subject, opts) =>
    print(
      await (
        await connect()
      ).raw.removeWorkspaceMember({
        workspaceScope: workspaceScope(),
        principalSubject: subject,
        allowMissing: opts.allowMissing,
      }),
    ),
  )
member.command('list').action(async () => {
  const api = await connect()
  const members = await collectPages(
    (pageToken) => api.raw.listWorkspaceMembers({ workspaceScope: workspaceScope(), pageToken }),
    (page) => page.members,
  )
  print(members)
})
ws.command('create <name>').action(async (name) =>
  print((await (await connect()).raw.createWorkspace({ name })).workspace),
)
ws.command('get <name>').action(async (name) =>
  print((await (await connect()).raw.getWorkspace({ name })).workspace),
)
ws.command('delete <name>').action(async (name) =>
  print(await (await connect()).raw.deleteWorkspace({ name })),
)
ws.command('list').action(async () => {
  const api = await connect()
  const items = await collectPages(
    (pageToken) => api.raw.listWorkspaces({ pageToken }),
    (page) => page.workspaces,
  )
  print(items)
})

try {
  await program.parseAsync()
} catch (e) {
  console.error(e instanceof Error ? e.message : String(e))
  process.exitCode = 1
}
