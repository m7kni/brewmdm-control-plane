import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'
import {
  parseSkippedTargets,
  type SkippedTarget,
} from '../../lib/skipped-targets'

export interface EndpointSecretTargets {
  readonly endpointIds: readonly string[]
  readonly groupIds: readonly string[]
}
export interface EndpointSecretView {
  readonly id: string
  readonly revisionId: string | null
  readonly displayName: string
  readonly environmentVariableName: string
  readonly targets: EndpointSecretTargets
  readonly createdAt: string
  readonly rotatedAt: string | null
  readonly deletedAt: string | null
  readonly skippedTargets?: readonly SkippedTarget[]
}
export interface SetEndpointSecretInput {
  readonly displayName: string
  readonly environmentVariableName: string
  readonly value: string
  readonly targets: EndpointSecretTargets
}

function csrf(): string {
  const value = readCSRFCookie(document.cookie)
  if (!value) throw ConsoleAPIError.fromHTTPStatus(401)
  return value
}

async function request(
  path: string,
  init: RequestInit = {},
): Promise<Response> {
  const headers = new Headers(init.headers)
  headers.set('Accept', 'application/json')
  headers.set('X-CSRF-Token', csrf())
  const response = await fetch(path, {
    credentials: 'same-origin',
    redirect: 'error',
    ...init,
    headers,
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  return response
}

function record(
  value: unknown,
  fields: readonly string[],
): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const object = value as Record<string, unknown>
  if (
    Object.keys(object).length !== fields.length ||
    fields.some((field) => !(field in object))
  )
    throw ConsoleAPIError.invalidResponse()
  // A future server projection must fail closed if it accidentally grows a
  // material-bearing property.
  for (const forbidden of [
    'value',
    'wrappedValue',
    'ciphertext',
    'nonce',
    'tag',
    'digest',
  ]) {
    if (forbidden in object) throw ConsoleAPIError.invalidResponse()
  }
  return object
}

function parseView(value: unknown): EndpointSecretView {
  // The server leaves `skippedTargets` out when no group member is skipped.
  const sparse = typeof value === 'object' && value !== null
  const object = record(value, [
    ...(sparse && 'skippedTargets' in value ? ['skippedTargets'] : []),
    'id',
    'revisionId',
    'displayName',
    'environmentVariableName',
    'targets',
    'createdAt',
    'rotatedAt',
    'deletedAt',
  ])
  const targets = record(object.targets, ['endpointIds', 'groupIds'])
  parseSkippedTargets(object.skippedTargets)
  if (
    typeof object.id !== 'string' ||
    (object.revisionId !== null && typeof object.revisionId !== 'string') ||
    typeof object.displayName !== 'string' ||
    typeof object.environmentVariableName !== 'string' ||
    !Array.isArray(targets.endpointIds) ||
    !targets.endpointIds.every((item) => typeof item === 'string') ||
    !Array.isArray(targets.groupIds) ||
    !targets.groupIds.every((item) => typeof item === 'string') ||
    typeof object.createdAt !== 'string' ||
    (object.rotatedAt !== null && typeof object.rotatedAt !== 'string') ||
    (object.deletedAt !== null && typeof object.deletedAt !== 'string')
  )
    throw ConsoleAPIError.invalidResponse()
  return object as unknown as EndpointSecretView
}

export async function listEndpointSecrets(): Promise<
  readonly EndpointSecretView[]
> {
  const envelope = record(
    await (await request('/api/v1/endpoint-secrets')).json(),
    ['items'],
  )
  if (!Array.isArray(envelope.items)) throw ConsoleAPIError.invalidResponse()
  return envelope.items.map(parseView)
}

export async function setEndpointSecret(
  input: SetEndpointSecretInput,
): Promise<EndpointSecretView> {
  const response = await request('/api/v1/endpoint-secrets', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input),
  })
  return parseView(await response.json())
}

export async function rotateEndpointSecret(
  id: string,
  value: string,
): Promise<EndpointSecretView> {
  const response = await request(
    `/api/v1/endpoint-secrets/${encodeURIComponent(id)}/rotate`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ value }),
    },
  )
  return parseView(await response.json())
}

export async function deleteEndpointSecret(id: string): Promise<void> {
  await request(`/api/v1/endpoint-secrets/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  })
}
