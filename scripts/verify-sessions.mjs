import { create } from '@bufbuild/protobuf'
import { ProviderProfileSchema, ProviderSchema } from '../dist/raw.js'
import { approveGrant, configuredGrant } from '../dist/grants.js'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdtemp, copyFile, writeFile, rm, realpath } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Storage } from '../dist/storage.js'

const source = process.argv[2]
if (!source) throw new Error('Supply an OpenShell checkout')
const core = await realpath(join(source, 'crates', 'openshell-core'))
const cwd = await mkdtemp(join(tmpdir(), 'openshell-verify-'))
const storage = await Storage.open()
try {
  await copyFile(new URL('./session-check/main.rs', import.meta.url), join(cwd, 'main.rs'))
  await copyFile(join(source, 'Cargo.lock'), join(cwd, 'Cargo.lock'))
  await writeFile(
    join(cwd, 'Cargo.toml'),
    `[package]
name = "session-check"
version = "0.1.0"
edition = "2024"
[[bin]]
name = "session-check"
path = "main.rs"
[dependencies]
openshell-core = { path = ${JSON.stringify(core)}, default-features = false, features = ["jwt"] }
[profile.dev]
debug = 0
`,
  )
  // Finish building before minting. Only the verifier receives the test pair.
  execFileSync('cargo', ['build', '--jobs', '6'], { cwd, stdio: 'inherit' })
  const authority = storage.sessions
  const id = randomUUID()
  const launch = authority.launch(id)
  const issued = await launch.issue(null)
  const pair = await launch.refresh('Bearer ' + issued.token, [])
  const pem = authority.publicKey.export({ type: 'spki', format: 'pem' })
  const approval = approveGrant({
    name: 'access_token',
    tokenUrl: 'https://auth.example.org/token',
    scopes: ['read'],
    audience: 'api',
    jwtSvidAudience: 'auth',
    gatewaySpiffeId: 'spiffe://example.org/gateway',
    sandboxSpiffeId: 'spiffe://example.org/sandbox/{sandboxId}',
    workloadSocket: '/run/spiffe.sock',
  })
  const profile = create(ProviderProfileSchema, {
    credentials: [
      {
        name: approval.name,
        authStyle: 'bearer',
        headerName: 'authorization',
        tokenGrant: {
          tokenEndpoint: approval.tokenUrl,
          scopes: approval.scopes,
          audience: 'api',
          jwtSvidAudience: 'auth',
        },
      },
    ],
    endpoints: [{ host: 'api.example.org', port: 443, protocol: 'rest', enforcement: 1, access: 2 }],
    binaries: [{ path: '/usr/bin/curl' }],
  })
  const provider = create(ProviderSchema, { metadata: { name: 'demo', id: 'test-id' } })
  const binding = configuredGrant(
    approval,
    profile,
    provider,
    profile.credentials[0],
    new URL('https://api.example.org'),
    0,
  )
  const input = [
    authority.issuer.slice('openshell-gateway:'.length),
    authority.keyId,
    id,
    pair.token,
    pair.sandboxToken,
    binding.key,
    pem,
  ].join('\n')
  execFileSync('cargo', ['run', '--quiet', '--locked'], { cwd, input, stdio: ['pipe', 'inherit', 'inherit'] })
} finally {
  await storage.close()
  await rm(cwd, { recursive: true, force: true })
}
