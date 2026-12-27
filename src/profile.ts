import { readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import type { ConnectOptions } from '@ai-openshell/sdk'

function validateUrl(value: string) {
  const url = new URL(value)
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.hash || url.search)
    throw new TypeError('Use an HTTP or HTTPS gateway URL')
  return value
}

/** Resolve a named gateway in the upstream per-user registry. */
export function gatewayProfile(
  name: string,
  configHome = process.env.XDG_CONFIG_HOME || join(homedir(), '.config'),
): ConnectOptions {
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(name)) throw new TypeError('Invalid gateway profile name')
  const root = join(configHome, 'openshell', 'gateways', name)
  const metadata = JSON.parse(readFileSync(join(root, 'metadata.json'), 'utf8'))
  const gateway = validateUrl(metadata.gateway_endpoint)
  if (metadata.auth_mode === 'plaintext') return { gateway }
  if (metadata.auth_mode && metadata.auth_mode !== 'mtls')
    throw new Error('Use a gateway endpoint and explicit authentication for this profile type')
  if (new URL(gateway).protocol !== 'https:') throw new Error('Mutual TLS requires an HTTPS gateway')
  const read = (file: string) => readFileSync(join(root, 'mtls', file))
  return { gateway, caCert: read('ca.crt'), clientCert: read('tls.crt'), clientKey: read('tls.key') }
}

export function cliConnection(target: string): ConnectOptions {
  if (!target.includes('://')) return gatewayProfile(target)
  const gateway = validateUrl(target)
  const read = (file?: string) => (file ? readFileSync(file) : undefined)
  const { OPENSHELL_TOKEN, OPENSHELL_CA, OPENSHELL_CERT, OPENSHELL_KEY } = process.env
  if (new URL(gateway).protocol === 'http:' && (OPENSHELL_CA || OPENSHELL_CERT || OPENSHELL_KEY))
    throw new Error('Use HTTPS when specifying TLS credentials')
  return {
    gateway,
    oidcToken: OPENSHELL_TOKEN,
    caCert: read(OPENSHELL_CA),
    clientCert: read(OPENSHELL_CERT),
    clientKey: read(OPENSHELL_KEY),
  }
}
