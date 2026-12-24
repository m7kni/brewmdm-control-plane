import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'
import {
  parseSkippedTargets,
  type SkippedTarget,
} from '../../lib/skipped-targets'
import type { ScriptRunAs } from '../managed-scripts/managed-scripts-api'
export type CustomAttributeType = 'string' | 'integer' | 'boolean' | 'date-time'
export type CustomAttributeInterpreter = 'zsh' | 'bash' | 'python3'
// Publishing signs the script for every Mac that can run scripts. The server
// assigns a new revision when any field changes. A script from before the choice
// of user has no runAs, and no Mac runs it until someone chooses.
export interface CustomAttributeScript {
  readonly runAs?: ScriptRunAs
  readonly interpreter: CustomAttributeInterpreter
  readonly body: string
  readonly intervalSeconds?: number
  readonly revision?: number
}
export interface CustomAttributeDefinition {
  readonly definitionId: string
  readonly name: string
  readonly valueType: CustomAttributeType
  readonly adminSet?: boolean
  readonly readOnly?: boolean
  readonly script?: CustomAttributeScript
}
export interface CustomAttributeDefinitions {
  readonly revision: number
  readonly issuedAt: string
  readonly definitions: readonly CustomAttributeDefinition[]
}
export type CustomAttributeSubject = 'endpoint' | 'enrolment'
export interface CustomAttributeValue {
  readonly deviceId: string
  readonly definitionId: string
  readonly valueType: CustomAttributeType
  readonly value: string | number | boolean | null
  readonly collectedAt: string
  readonly source: 'agent' | 'script'
  // A stale value is historical: the latest valid agent report does not
  // confirm it, or the stored script observation is stale.
  readonly stale: boolean
  readonly scriptRevision?: number
  readonly lastAttemptAt?: string
  readonly lastError?: string
}

export async function writeCustomAttributeValue(change: {
  readonly subjectKind: CustomAttributeSubject
  readonly deviceId: string
  readonly definitionId: string
  readonly value: CustomAttributeValue['value']
}): Promise<void> {
  await request('/api/v1/custom-attributes/values', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(change),
  })
}

export async function importCustomAttributeValues(csv: string): Promise<void> {
  await request('/api/v1/custom-attributes/values/import', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ csv }),
  })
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
export function listCustomAttributes() {
  return readCustomAttributes('/api/v1/custom-attributes')
}

// A filtered response is not an editable definition set. Expose only the
// display names and observations, and reject a mismatched response as a whole.
export async function deviceAttributeObservations(
  deviceId: string,
  signal: AbortSignal,
) {
  const { definitions, values } = await readCustomAttributes(
    `/api/v1/custom-attributes?deviceId=${encodeURIComponent(deviceId)}`,
    { signal },
  )
  if (
    !Array.isArray(definitions?.definitions) ||
    values.some((value) => value?.deviceId !== deviceId)
  )
    throw ConsoleAPIError.invalidResponse()
  const names = new Map<string, string>()
  for (const definition of definitions.definitions) {
    if (definition.script !== undefined) throw ConsoleAPIError.invalidResponse()
    names.set(definition.definitionId, definition.name)
  }
  return { names, values }
}

async function readCustomAttributes(path: string, init?: RequestInit) {
  const value: unknown = await (await request(path, init)).json()
  if (
    !value ||
    typeof value !== 'object' ||
    Array.isArray(value) ||
    !('definitions' in value) ||
    !('values' in value) ||
    !Array.isArray((value as { values: unknown }).values)
  )
    throw ConsoleAPIError.invalidResponse()
  parseSkippedTargets((value as { skippedTargets?: unknown }).skippedTargets)
  return value as {
    definitions: CustomAttributeDefinitions
    values: readonly CustomAttributeValue[]
    skippedTargets?: readonly SkippedTarget[]
  }
}
// Publishing replaces the whole set, so the request names the revision it was
// built from. The server refuses it with 409 when the set has moved on.
export async function createCustomAttributes(
  expectedRevision: number,
  definitions: readonly CustomAttributeDefinition[],
): Promise<CustomAttributeDefinitions> {
  const value: unknown = await (
    await request('/api/v1/custom-attributes', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        expectedRevision,
        definitions: definitions.map((definition) => ({
          ...definition,
          readOnly: undefined,
        })),
      }),
    })
  ).json()
  if (
    !value ||
    typeof value !== 'object' ||
    typeof (value as { revision?: unknown }).revision !== 'number'
  )
    throw ConsoleAPIError.invalidResponse()
  return value as CustomAttributeDefinitions
}
