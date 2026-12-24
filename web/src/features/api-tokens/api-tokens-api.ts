import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export type ReadAPITokenScope =
  'fleet:read' | 'vulnerabilities:read' | 'policy:read'

export type APITokenScope =
  | ReadAPITokenScope
  | 'fleet-config:export'
  | 'fleet-config:plan'
  | 'fleet-config:apply'
  | 'agent:operations'
  | 'agent:enrolment-profiles'
  | 'agent:device-secrets'
  | 'agent:enrolment-preauthorizations'

export type EndpointUpdateVariant = 'production' | 'test'

export type APITokenPreauthorizationGrant = {
  readonly targetGroupId: string
  readonly endpointUpdateVariant: EndpointUpdateVariant
  readonly placement: string | null
  readonly maximumLifetimeSeconds: number
}

export type APIToken = {
  readonly id: string
  readonly name: string
  readonly scopes: readonly APITokenScope[]
  readonly createdByUserId: string
  readonly createdAt: string
  readonly expiresAt: string
  readonly lastUsedAt: string | null
  readonly revokedAt: string | null
  // Null while active, and for a token a SCIM credential revoked.
  readonly revokedByUserId?: string | null
  readonly revokedByName?: string
  readonly canRotate: boolean
  readonly preauthorizationGrant?: APITokenPreauthorizationGrant
}

export type IssuedAPIToken = {
  readonly token: APIToken
  readonly secret: string
}

export type APITokenApiClient = {
  list(): Promise<readonly APIToken[]>
  mint(input: {
    readonly name: string
    readonly scopes: readonly APITokenScope[]
    readonly expiresAt: string
    readonly preauthorizationGrant?: APITokenPreauthorizationGrant
  }): Promise<IssuedAPIToken>
  rotate(
    tokenId: string,
  ): Promise<IssuedAPIToken & { readonly previousExpiresAt: string }>
  revoke(tokenId: string): Promise<void>
}

export function createAPITokenApiClient(
  options: {
    readonly fetch?: typeof fetch
    readonly cookies?: () => string
  } = {},
): APITokenApiClient {
  const requestFetch = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)
  const csrf = () => {
    const value = readCSRFCookie(cookies())
    if (!value) throw ConsoleAPIError.fromHTTPStatus(401)
    return value
  }
  const request = async (path: string, init: RequestInit = {}) => {
    let response: Response
    try {
      response = await requestFetch(path, {
        credentials: 'same-origin',
        redirect: 'error',
        ...init,
        headers: { 'X-CSRF-Token': csrf(), ...init.headers },
      })
    } catch (error) {
      const apiError = ConsoleAPIError.fromTransportFailure(error)
      if (apiError) throw apiError
      throw error
    }
    if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
    return response
  }
  return {
    async list() {
      const response = await request('/api/v1/access/api-tokens')
      const body: unknown = await response.json()
      if (
        body === null ||
        typeof body !== 'object' ||
        !Array.isArray((body as { items?: unknown }).items)
      )
        throw ConsoleAPIError.invalidResponse()
      const items = (body as { items: APIToken[] }).items
      return items
    },
    async mint(input) {
      const response = await request('/api/v1/access/api-tokens', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(input),
      })
      return issuedToken(await response.json())
    },
    async rotate(tokenId) {
      const response = await request(
        `/api/v1/access/api-tokens/${encodeURIComponent(tokenId)}/rotate`,
        { method: 'POST' },
      )
      const body: unknown = await response.json()
      const issued = issuedToken(body)
      const { previousExpiresAt } = body as { previousExpiresAt?: unknown }
      if (
        typeof previousExpiresAt !== 'string' ||
        !Number.isFinite(Date.parse(previousExpiresAt))
      )
        throw ConsoleAPIError.invalidResponse()
      return { ...issued, previousExpiresAt }
    },
    async revoke(tokenId) {
      await request(
        `/api/v1/access/api-tokens/${encodeURIComponent(tokenId)}`,
        {
          method: 'DELETE',
        },
      )
    },
  }
}

function issuedToken(value: unknown): IssuedAPIToken {
  const body = value as Partial<IssuedAPIToken> | null
  if (!body?.token || typeof body.secret !== 'string' || body.secret === '')
    throw ConsoleAPIError.invalidResponse()
  return { token: body.token, secret: body.secret }
}
