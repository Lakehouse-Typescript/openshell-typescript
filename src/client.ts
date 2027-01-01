import { OpenShellClient, type ExecOptions, type ExecResult } from '@ai-openshell/sdk'
import type { NetworkRoute } from './egress.js'
import { startGateway } from './gateway.js'
import { localPolicy } from './policy.js'
type SandboxPolicy = Parameters<typeof localPolicy>[0]

export interface LocalSandboxOptions {
  policy?: SandboxPolicy
  name?: string
  networkRoutes?: NetworkRoute[]
  imageDir?: string
  image?: string
}
export async function startLocalSandbox(options: LocalSandboxOptions = {}) {
  const policy = localPolicy(options.policy)
  const gateway = await startGateway({
    maxSandboxes: 1,
    networkRoutes: options.networkRoutes,
    imageDir: options.imageDir,
  })
  try {
    const client = await OpenShellClient.connect({ gateway: gateway.url, oidcToken: gateway.token })
    const sandbox = await client.sandbox.create({ name: options.name, image: options.image, policy })
    return { client, sandbox, close: gateway.close, [Symbol.asyncDispose]: gateway.close }
  } catch (error) {
    await gateway.close()
    throw error
  }
}

/** Run one command in a disposable local sandbox and collect its output. */
export async function runLocal(
  command: string[],
  options: Omit<ExecOptions, 'workspace'> & Omit<LocalSandboxOptions, 'name'> = {},
): Promise<ExecResult> {
  options.signal?.throwIfAborted()
  const { image, imageDir, networkRoutes, policy, ...exec } = options
  const local = await startLocalSandbox({ policy, image, imageDir, networkRoutes })
  try {
    return await local.client.sandbox.exec(local.sandbox.name, command, exec)
  } finally {
    await local.close()
  }
}

export type LocalSandbox = Awaited<ReturnType<typeof startLocalSandbox>>
