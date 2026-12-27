import { create, toBinary } from '@bufbuild/protobuf'
import { Code, type ServiceImpl } from '@connectrpc/connect'
import { validateGrant } from './grants.js'
import { oauthProfile } from './oauth.js'
import { subjectOf } from './access.js'
import { fail, Pagination } from './resources.js'
import type { Storage } from './storage.js'
import {
  DeletionOutcome,
  ListProviderProfilesResponseSchema,
  ProviderProfileSchema,
  type ProviderProfile,
  type ProviderProfileImportItem,
  type OpenShell,
  type WorkspaceSelector,
  type Provider,
} from './raw.js'

export type Scoped = { workspaceScope?: WorkspaceSelector }
export const environmentKey = (key: string) =>
  /^[A-Za-z_][A-Za-z0-9_]{0,255}$/.test(key) && key !== '__proto__'
const profileId = /^[a-z0-9][a-z0-9_-]{0,63}$/
export function credentialMismatch(profile: ProviderProfile, credentials: Record<string, string>) {
  const storedKeys = (c: ProviderProfile['credentials'][number]) =>
    c.tokenGrant ? [] : c.envVars.length ? c.envVars : [c.name]
  const allowed = new Set(profile.credentials.flatMap(storedKeys))
  if (Object.keys(credentials).some((key) => !allowed.has(key)))
    return 'Choose credential keys declared by the profile'
  if (
    profile.credentials.some(
      (c) =>
        c.required &&
        !c.refresh &&
        !c.tokenGrant &&
        !storedKeys(c).some((key) => Object.hasOwn(credentials, key) && credentials[key]!.trim()),
    )
  )
    return 'Provide each required credential'
}

function lint(items: ProviderProfileImportItem[]) {
  const diagnostics: {
    source: string
    profileId: string
    field: string
    message: string
    severity: string
  }[] = []
  const seen = new Set<string>()
  if (!items.length || items.length > 100)
    return [
      {
        source: '',
        profileId: '',
        field: 'profiles',
        message: 'Supply 1 to 100 profiles',
        severity: 'error',
      },
    ]
  for (const { profile: p, source } of items) {
    const report = (field: string, message: string) =>
      diagnostics.push({ source, profileId: p?.id ?? '', field, message, severity: 'error' })
    if (!p) {
      report('profile', 'Supply a profile')
      continue
    }
    if (!profileId.test(p.id) || seen.has(p.id)) report('id', 'Choose a unique lowercase profile ID')
    seen.add(p.id)
    if (!p.displayName.trim()) report('display_name', 'Specify a display name')
    if (toBinary(ProviderProfileSchema, p).length > 65536) report('profile', 'Keep profiles within 64 KiB')
    if (p.files.length) report('files', 'Managed files require the upstream runtime')
    if (p.credentials.length > 32) report('credentials', 'Use up to 32 credentials')
    const names = new Set<string>(),
      keys = new Set<string>()
    for (const c of p.credentials) {
      if (!profileId.test(c.name) || names.has(c.name))
        report('credentials.name', 'Choose a unique credential name')
      names.add(c.name)
      const subject = p.credentials.some((item) => item.tokenGrant?.subjectToken?.credential === c.name)
      if (subject && (!environmentKey(c.name) || p.credentials.some((item) => item.envVars.includes(c.name))))
        report('credentials.name', 'Use a distinct gateway-only subject name')
      if (!c.envVars.length && !subject && !c.tokenGrant)
        report('credentials.env_vars', 'Specify at least one environment key')
      if (c.tokenGrant) {
        try {
          validateGrant(c, p)
        } catch {
          report('credentials.token_grant', 'Choose a supported workload grant with an exact HTTPS issuer')
        }
      }
      for (const key of c.envVars) {
        if (!environmentKey(key) || keys.has(key))
          report('credentials.env_vars', 'Use distinct environment keys')
        keys.add(key)
      }
      if (c.refresh) {
        try {
          oauthProfile(c.refresh)
        } catch {
          report('credentials.refresh', 'Use a supported OAuth grant and an exact HTTPS token URL')
        }
      }
      if (c.tokenGrantOwners.length || (c.stablePlaceholder && c.refresh))
        report(
          'credentials',
          'Reserve grant owners for the gateway and use stable placeholders with static credentials',
        )
    }
    if (p.discovery?.credentials.some((name) => !names.has(name)))
      report('discovery.credentials', 'Choose a declared credential')
    if (!p.endpoints.length) report('endpoints', 'Specify an endpoint')
    for (const ep of p.endpoints) {
      const ports = [...ep.ports, ...(ep.port ? [ep.port] : [])]
      if (
        !ep.host ||
        /[\s\\/\0@?#]/.test(ep.host) ||
        !ports.length ||
        ports.some((port) => port < 1 || port > 65535)
      )
        report('endpoints', 'Provide a hostname and valid ports')
    }
    if (
      !p.binaries.length ||
      p.binaries.some(
        (b) => !b.path.startsWith('/') || b.path.includes('\0') || b.path.split('/').includes('..'),
      )
    )
      report('binaries', 'Provide absolute binary paths')
  }
  return diagnostics
}

export function profiles(
  storage: Storage,
  group: (req: Scoped) => string,
  providers: ReadonlyMap<string, Provider>,
  attached: (p: Provider) => boolean,
) {
  const catalogs = storage.collection('profiles', ListProviderProfilesResponseSchema)
  const pages = new Pagination()
  const workspace = (req: Scoped) => (req.workspaceScope ? group(req) : '')
  const list = (ws: string) => catalogs.get(ws)?.profiles ?? []
  const find = (ws: string, id: string) => list(ws).find((item) => item.id === id)
  const users = (ws: string, id: string) =>
    [...providers.values()].filter((p) => p.profileWorkspace === ws && p.type === id)
  function save(ws: string, items: ProviderProfile[]) {
    if (!items.length) {
      catalogs.delete(ws)
      return
    }
    const catalog = create(ListProviderProfilesResponseSchema, { profiles: items })
    if (toBinary(ListProviderProfilesResponseSchema, catalog).length > 3 * 1024 * 1024)
      fail('Profile catalog exceeds 3 MiB', Code.ResourceExhausted)
    catalogs.set(ws, catalog)
  }
  function stored(ws: string, item: ProviderProfile, version = 1n) {
    return create(ProviderProfileSchema, {
      ...item,
      resourceVersion: version,
      source: 'user',
      scope: ws ? 'workspace' : 'platform',
    })
  }
  const handlers = {
    getProviderProfile(req) {
      const ws = workspace(req)
      return {
        profile: find(ws, req.id) ?? find('', req.id) ?? fail('Provider profile not found', Code.NotFound),
      }
    },
    listProviderProfiles(req, ctx) {
      const ws = workspace(req)
      const items = ws ? [...list(ws), ...list('')] : [...list('')]
      const key = (p: ProviderProfile) => p.id + '\0' + p.scope
      const { page, nextPageToken } = pages.ordered(['profiles', ws, subjectOf(ctx)], items, key, req)
      return { profiles: page, nextPageToken }
    },
    lintProviderProfiles(req) {
      workspace(req)
      const diagnostics = lint(req.profiles)
      return { valid: !diagnostics.length, diagnostics, supportsStablePlaceholder: true }
    },
    importProviderProfiles(req) {
      const ws = workspace(req),
        diagnostics = lint(req.profiles)
      for (const { source, profile } of req.profiles)
        if (profile && find(ws, profile.id))
          diagnostics.push({
            source,
            profileId: profile.id,
            field: 'id',
            severity: 'error',
            message: 'Profile already exists',
          })
      if (diagnostics.length) return { imported: false, diagnostics }
      const profiles = req.profiles.map((item) => stored(ws, item.profile!))
      save(ws, [...list(ws), ...profiles])
      return { profiles, imported: true }
    },
    updateProviderProfiles(req) {
      const ws = workspace(req),
        item = req.profile?.profile
      const diagnostics = lint(req.profile ? [req.profile] : [])
      const report = (field: string, message: string) =>
        diagnostics.push({
          field,
          message,
          profileId: req.id,
          source: req.profile?.source ?? '',
          severity: 'error',
        })
      const existing = find(ws, req.id)
      const version = req.expectedResourceVersion || item?.resourceVersion
      if (!existing) report('id', 'Profile not found')
      if (item?.id !== req.id) report('id', 'Keep the existing profile ID')
      if (!version) report('resource_version', 'Specify a non-zero resource_version')
      if (users(ws, req.id).some(attached))
        report(
          'id',
          'Detach providers and remove refresh configurations before changing their active profile',
        )
      if (item && users(ws, req.id).some((p) => credentialMismatch(item, p.credentials)))
        report('credentials', 'Preserve credentials used by existing providers')
      if (existing && item && users(ws, req.id).length) {
        const previousSubjects = existing.credentials.flatMap(
          (c) => c.tokenGrant?.subjectToken?.credential ?? [],
        )
        if (item.credentials.some((c) => c.envVars.some((key) => previousSubjects.includes(key))))
          report('credentials', 'Keep gateway-only subjects private while the profile has providers')
      }
      if (diagnostics.length || !existing || !item) return { updated: false, diagnostics }
      if (version !== existing.resourceVersion) fail('Profile resource_version changed', Code.Aborted)
      const profile = stored(ws, item, version + 1n)
      save(
        ws,
        list(ws).map((p) => (p === existing ? profile : p)),
      )
      return { profile, updated: true }
    },
    deleteProviderProfile(req) {
      const ws = workspace(req)
      if (!find(ws, req.id)) {
        if (req.allowMissing) return { outcome: DeletionOutcome.ALREADY_ABSENT }
        fail('Provider profile not found', Code.NotFound)
      }
      if (users(ws, req.id).length) fail('Provider profile is in use', Code.FailedPrecondition)
      save(
        ws,
        list(ws).filter((p) => p.id !== req.id),
      )
      return { outcome: DeletionOutcome.COMPLETED }
    },
  } satisfies Partial<ServiceImpl<typeof OpenShell>>
  return { handlers, find, has: (ws: string) => catalogs.has(ws) }
}
