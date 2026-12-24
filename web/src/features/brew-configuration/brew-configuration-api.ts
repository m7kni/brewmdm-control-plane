import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export interface BrewConfigurationSetting {
  readonly name: string
  readonly value: boolean | number
}
export const proxyKeys = [
  'https_proxy',
  'http_proxy',
  'all_proxy',
  'no_proxy',
] as const
export type BrewProxy = Partial<Record<(typeof proxyKeys)[number], string>>
export interface BrewConfigurationDocument {
  readonly proxy?: BrewProxy
  readonly hashRevision: string
  readonly revision: number
  readonly issuedAt: string
  readonly settings: readonly BrewConfigurationSetting[]
}
export interface BrewConfigurationTargetGroup {
  readonly groupId: string
  readonly revision: number
}
export interface BrewConfigurationEndpointState {
  readonly endpointId: string
  readonly intended: BrewConfigurationDocument | null
  readonly acknowledgedRevision: number | null
  readonly acknowledgedAt: string | null
  readonly effective: BrewConfigurationDocument | null
  readonly effectiveAt: string | null
  readonly drifted: boolean
  /** Configuration of HOMEBREW_VERIFY_ATTESTATIONS only, never a verification. */
  readonly attestations: 'configured' | 'not configured' | 'unknown'
}
export interface BrewConfigurationSet {
  readonly id: string
  readonly revision: number
  readonly targetGroup: BrewConfigurationTargetGroup | null
  readonly document: BrewConfigurationDocument
  readonly createdAt: string
}

function csrf(): string {
  const value = readCSRFCookie(document.cookie)
  if (!value) throw ConsoleAPIError.fromHTTPStatus(401)
  return value
}
async function request(path: string, init?: RequestInit): Promise<Response> {
  const response = await fetch(path, {
    credentials: 'same-origin',
    ...init,
    headers: {
      Accept: 'application/json',
      'X-CSRF-Token': csrf(),
      ...init?.headers,
    },
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  return response
}
export async function listBrewConfiguration(): Promise<
  readonly BrewConfigurationSet[]
> {
  const value: unknown = await (
    await request('/api/v1/brew-configuration')
  ).json()
  if (
    !value ||
    typeof value !== 'object' ||
    Array.isArray(value) ||
    !Array.isArray((value as { items?: unknown }).items)
  )
    throw ConsoleAPIError.invalidResponse()
  return (value as { items: BrewConfigurationSet[] }).items
}
export async function listBrewConfigurationEndpointStates(): Promise<
  readonly BrewConfigurationEndpointState[]
> {
  const value: unknown = await (
    await request('/api/v1/brew-configuration/effective')
  ).json()
  if (
    !value ||
    typeof value !== 'object' ||
    Array.isArray(value) ||
    !Array.isArray((value as { items?: unknown }).items)
  )
    throw ConsoleAPIError.invalidResponse()
  return (value as { items: BrewConfigurationEndpointState[] }).items
}
export async function createBrewConfiguration(
  targetGroup: BrewConfigurationSet['targetGroup'],
  settings: readonly BrewConfigurationSetting[],
  proxy?: BrewProxy,
): Promise<BrewConfigurationSet> {
  return (await (
    await request('/api/v1/brew-configuration', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ targetGroup, settings, proxy }),
    })
  ).json()) as BrewConfigurationSet
}
