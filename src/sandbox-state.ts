import { create } from '@bufbuild/protobuf'
import { GetSandboxConfigResponseSchema, WorkspaceSchema, WorkspacePhase } from './raw.js'
import { metadata, nameOf } from './resources.js'
import type { Storage } from './storage.js'
import type { ImageStore } from './images.js'
import type { Endpoints } from './endpoints.js'
import { Box } from './sandbox.js'
import { Settings, configRevision } from './settings.js'

export function workspace(name: string, labels: Record<string, string> = {}) {
  return create(WorkspaceSchema, {
    metadata: metadata(name, '', labels),
    status: { phase: WorkspacePhase.ACTIVE },
  })
}

export async function recoverSandboxes(storage: Storage, images: ImageStore) {
  const workspaces = storage.collection('workspace', WorkspaceSchema)
  if (!workspaces.has('default')) workspaces.set('default', workspace('default'))
  const boxes = new Map<string, Box>()
  const globals = new Settings(storage, boxes)
  for (const row of storage.entries('sandbox')) {
    const item = await Box.recover(storage, globals, images, row)
    if (!item) continue
    const meta = item.sandbox.metadata!
    const k = nameOf(meta.workspace) + '/' + nameOf(meta.name)
    if (!workspaces.has(meta.workspace) || boxes.has(k)) throw new Error('Invalid stored workspace reference')
    boxes.set(k, item)
  }
  return { workspaces, boxes, globals }
}

export function sandboxConfig(item: Box, globals: Settings, endpoints: Pick<Endpoints, 'routes'>) {
  const config = create(GetSandboxConfigResponseSchema, {
    ...globals.effective(item),
    serviceRoutes: endpoints.routes(item),
  })
  config.configRevision = configRevision(config)
  const admission = item.sandbox.status?.configurationAdmission
  config.configurationAdmitted = Boolean(
    item.sandbox.status?.configurationActivated &&
    admission &&
    admission.policyHash === config.policyHash &&
    admission.policyVersion === config.version &&
    admission.configRevision === config.configRevision &&
    admission.providerEnvRevision === config.providerEnvRevision,
  )
  config.configurationInstanceId = admission?.instanceId ?? ''
  return config
}
