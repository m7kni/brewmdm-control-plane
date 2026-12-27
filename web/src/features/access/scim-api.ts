import {
  humanRoles,
  isRoleChoice,
  type AssignmentScope,
  type RoleAssignment,
} from '../../auth-client'
import { distinctRoles } from './access-api'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/session-elevation'

// Keep this wire subset explicit; the session vocabulary also includes Owner.
export const scimRoles = [
  humanRoles.Auditor,
  humanRoles.Operator,
  humanRoles.Admin,
] as const
export const defaultSCIMRole = humanRoles.Auditor
export type SCIMRole = (typeof scimRoles)[number]

export type SCIMGroup = SCIMMapping & {
  readonly displayName: string | null
  readonly memberCount: number
  readonly lastPushedAt: string | null
}

type SCIMRequest = {
  readonly at: string
  readonly method: string
  readonly resource: string
  readonly status: number
}

export type SCIMStatus = {
  readonly baseUrl: string
  readonly connectionConfigured: boolean
  readonly bearerCreatedAt: string | null
  readonly lastRequestAt: string | null
  readonly lastUnverifiedAt: string | null
  readonly observedAt: string
  readonly groups: readonly SCIMGroup[]
  readonly requests: readonly SCIMRequest[]
}

export type SCIMChoice = { readonly scope: AssignmentScope } & (
  | { readonly role: SCIMRole; readonly customRoleId?: never }
  | { readonly role?: never; readonly customRoleId: string }
)
export type SCIMMapping = SCIMChoice & { readonly externalGroupId: string }

export type MappingAssignment = SCIMChoice & {
  readonly source: Exclude<RoleAssignment['source'], 'emergency'>
}

function validPreviewAssignments(value: unknown): value is MappingAssignment[] {
  return (
    Array.isArray(value) &&
    value.every((entry) => {
      if (!entry || typeof entry !== 'object') return false
      const { source, ...choice } = entry
      return (
        (source === null ||
          source === 'local' ||
          source === 'scim' ||
          source === 'jit') &&
        isRoleChoice(choice) &&
        (choice.role === undefined || isSCIMRole(choice.role))
      )
    }) &&
    distinctRoles(value) &&
    (!value.some((a) => a.source === 'scim') ||
      value.every((a) => a.source === 'scim'))
  )
}

export type SCIMPreview = {
  readonly version: string
  readonly observedAt: string
  readonly changes: readonly {
    readonly userId: string
    readonly userName: string
    readonly displayName: string | null
    readonly active: boolean
    readonly currentAssignments: readonly MappingAssignment[]
    readonly nextAssignments: readonly MappingAssignment[]
  }[]
}

export function validSCIMGroupId(value: string): boolean {
  // A browser normalises these path segments before the request reaches SCIM.
  return value.trim() !== '' && value !== '.' && value !== '..'
}

export function isSCIMRole(value: unknown): value is SCIMRole {
  return scimRoles.some((role) => role === value)
}

function validMapping(mapping: SCIMMapping) {
  if (
    !mapping ||
    typeof mapping.externalGroupId !== 'string' ||
    !validSCIMGroupId(mapping.externalGroupId)
  )
    return false
  const { role, customRoleId, scope } = mapping
  return 'role' in mapping
    ? !('customRoleId' in mapping) &&
        isSCIMRole(role) &&
        isRoleChoice({ role, scope })
    : isRoleChoice({ customRoleId, scope })
}

export function createSCIMClient(
  fetcher: typeof fetch = (input, init) => window.fetch(input, init),
  cookies = () => document.cookie,
) {
  const call = async (suffix: string, init?: RequestInit) => {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
    let response: Response
    try {
      response = await fetcher(`/api/v1/scim/${suffix}`, {
        ...init,
        credentials: 'same-origin',
        redirect: 'error',
        cache: 'no-store',
        headers: { 'X-CSRF-Token': csrf, ...init?.headers },
      })
    } catch (error) {
      throw ConsoleAPIError.fromTransportFailure(error) ?? error
    }
    if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
    return response
  }
  const mappingOptions = (
    method: 'POST' | 'PUT',
    body: SCIMMapping | (SCIMChoice & { expectedVersion: string }),
  ) => ({
    method,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  return {
    async status(signal?: AbortSignal): Promise<SCIMStatus> {
      const body = (await (
        await call('status', { signal })
      ).json()) as SCIMStatus
      if (
        !body ||
        typeof body.baseUrl !== 'string' ||
        typeof body.connectionConfigured !== 'boolean' ||
        !Array.isArray(body.groups) ||
        !body.groups.every(validMapping) ||
        !Array.isArray(body.requests)
      )
        throw ConsoleAPIError.invalidResponse()
      return body
    },
    async rotate(): Promise<string> {
      const body = (await (
        await call('credentials/rotate', { method: 'POST' })
      ).json()) as { token?: unknown } | null
      if (typeof body?.token !== 'string' || body.token === '')
        throw ConsoleAPIError.invalidResponse()
      return body.token
    },
    async preview(mapping: SCIMMapping): Promise<SCIMPreview> {
      if (!validMapping(mapping)) throw ConsoleAPIError.fromHTTPStatus(400)
      const body = (await (
        await call('group-mappings/preview', mappingOptions('POST', mapping))
      ).json()) as SCIMPreview
      if (
        !body ||
        typeof body.version !== 'string' ||
        !/^[a-f0-9]{64}$/u.test(body.version) ||
        !Array.isArray(body.changes) ||
        !body.changes.every(
          (person) =>
            typeof person.active === 'boolean' &&
            typeof person.userId === 'string' &&
            typeof person.userName === 'string' &&
            validPreviewAssignments(person.currentAssignments) &&
            validPreviewAssignments(person.nextAssignments) &&
            person.nextAssignments.every(
              (a: MappingAssignment) => a.source === 'scim',
            ),
        ) ||
        typeof body.observedAt !== 'string'
      )
        throw ConsoleAPIError.invalidResponse()
      return body
    },
    async save(mapping: SCIMMapping, expectedVersion: string) {
      if (!validMapping(mapping) || !/^[a-f0-9]{64}$/u.test(expectedVersion))
        throw ConsoleAPIError.fromHTTPStatus(400)
      await call(
        `group-mappings/${encodeURIComponent(mapping.externalGroupId)}`,
        mappingOptions('PUT', {
          ...(mapping.role
            ? { role: mapping.role }
            : { customRoleId: mapping.customRoleId }),
          scope: mapping.scope,
          expectedVersion,
        }),
      )
    },
  }
}
