import type { PolicyDocument } from '../../admin-api'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export interface PolicyRevisionPage {
  readonly items: readonly PolicyRevision[]
  readonly nextCursor: string | null
}

export interface PolicyValueChange {
  readonly from: string
  readonly to: string
}

export interface PolicySetChange {
  readonly added: readonly string[]
  readonly removed: readonly string[]
}

export interface PolicySectionChanges {
  readonly admission: PolicyValueChange | null
  readonly allowed: PolicySetChange
  readonly required: PolicySetChange
  readonly prohibited: PolicySetChange
}

export interface PolicyChanges {
  readonly formulae: PolicySectionChanges
  readonly casks: PolicySectionChanges
}

// This is calculated from canonical persisted baselines by policyread. It is
// deliberately distinct from the local authoring comparison shown before an
// activation request is sent.
export interface PolicyRevision extends Omit<
  PolicyDocument,
  'administratorContact'
> {
  readonly comparedToRevision: number
  readonly changes: PolicyChanges
}

export interface PolicyHistoryApiClient {
  listRevisions(query?: PolicyRevisionListQuery): Promise<PolicyRevisionPage>
  getRevision(revision: number): Promise<PolicyRevision>
}

export type PolicyRevisionSort = 'revision' | 'activatedAt'
export type PolicyRevisionDirection = 'asc' | 'desc'

export interface PolicyRevisionListQuery {
  readonly formulaeAdmission?: 'open' | 'allowlist'
  readonly casksAdmission?: 'open' | 'allowlist'
  readonly search?: string
  readonly sort?: PolicyRevisionSort
  readonly direction?: PolicyRevisionDirection
  readonly cursor?: string
}

export function policyRevisionFiltersFromSearchParams(
  parameters: URLSearchParams,
): PolicyRevisionListQuery {
  const formulaeAdmission = parameters.get('formulaeAdmission')
  const casksAdmission = parameters.get('casksAdmission')
  const sort = parameters.get('sort')
  const direction = parameters.get('direction')
  const search = parameters.get('search')
  return {
    ...(formulaeAdmission === 'open' || formulaeAdmission === 'allowlist'
      ? { formulaeAdmission }
      : {}),
    ...(casksAdmission === 'open' || casksAdmission === 'allowlist'
      ? { casksAdmission }
      : {}),
    ...(search !== null && search !== '' ? { search } : {}),
    sort: sort === 'revision' || sort === 'activatedAt' ? sort : 'revision',
    direction: direction === 'asc' || direction === 'desc' ? direction : 'desc',
  }
}

export function policyRevisionFiltersToSearchParams(
  filters: PolicyRevisionListQuery,
): URLSearchParams {
  const parameters = new URLSearchParams()
  const entries: readonly (readonly [string, string | undefined])[] = [
    ['formulaeAdmission', filters.formulaeAdmission],
    ['casksAdmission', filters.casksAdmission],
    ['search', filters.search],
    ['sort', filters.sort],
    ['direction', filters.direction],
  ]
  for (const [key, value] of entries)
    if (value !== undefined && value !== '') parameters.set(key, value)
  return parameters
}

type FetchFunction = typeof fetch

export interface PolicyHistoryApiOptions {
  readonly fetch?: FetchFunction
  readonly cookies?: () => string
}

// History is intentionally feature-local until the shared API surface needs a
// stable consumer beyond the policy console.
export function createPolicyHistoryApiClient(
  options: PolicyHistoryApiOptions = {},
): PolicyHistoryApiClient {
  const requestFetch = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)

  async function request(path: string): Promise<unknown> {
    const csrfToken = readCSRFCookie(cookies())
    if (csrfToken === null) throw ConsoleAPIError.fromHTTPStatus(401)

    let response: Response
    try {
      response = await requestFetch(path, {
        method: 'GET',
        headers: new Headers({ 'X-CSRF-Token': csrfToken }),
        credentials: 'same-origin',
        redirect: 'error',
      })
    } catch (error) {
      const apiError = ConsoleAPIError.fromTransportFailure(error)
      if (apiError === null) throw error
      throw apiError
    }
    if (response.status !== 200)
      throw await ConsoleAPIError.fromHTTPResponse(response)
    try {
      return await response.json()
    } catch {
      throw ConsoleAPIError.invalidResponse()
    }
  }

  return {
    listRevisions(query = {}) {
      return request(withQuery('/api/v1/policy/revisions', query)).then(
        parsePolicyRevisionPage,
      )
    },
    async getRevision(revision) {
      if (!Number.isSafeInteger(revision) || revision <= 0)
        throw ConsoleAPIError.invalidResponse()
      const parsed = parsePolicyRevision(
        await request(`/api/v1/policy/revisions/${revision}`),
      )
      if (parsed.revision !== revision) throw ConsoleAPIError.invalidResponse()
      return parsed
    },
  }
}

function parsePolicyRevisionPage(value: unknown): PolicyRevisionPage {
  const page = closedRecord(value, ['items', 'nextCursor'])
  if (
    !page ||
    !Array.isArray(page.items) ||
    (page.nextCursor !== null && typeof page.nextCursor !== 'string')
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    items: page.items.map(parsePolicyRevision),
    nextCursor: page.nextCursor,
  }
}

function parsePolicyRevision(value: unknown): PolicyRevision {
  const revision = closedRecord(value, [
    'id',
    'revision',
    'activatedAt',
    'activatedByOwnerUserId',
    'formulae',
    'casks',
    'comparedToRevision',
    'changes',
  ])
  if (
    !revision ||
    !nullableString(revision.id) ||
    !positiveInteger(revision.revision) ||
    !nullableString(revision.activatedAt) ||
    !nullableString(revision.activatedByOwnerUserId) ||
    !nonNegativeInteger(revision.comparedToRevision)
  )
    throw ConsoleAPIError.invalidResponse()
  const formulae = parsePolicySection(revision.formulae)
  const casks = parsePolicySection(revision.casks)
  const changes = closedRecord(revision.changes, ['formulae', 'casks'])
  if (!formulae || !casks || !changes) throw ConsoleAPIError.invalidResponse()
  return {
    id: revision.id,
    revision: revision.revision,
    activatedAt: revision.activatedAt,
    activatedByOwnerUserId: revision.activatedByOwnerUserId,
    formulae,
    casks,
    comparedToRevision: revision.comparedToRevision,
    changes: {
      formulae: parseSectionChanges(changes.formulae),
      casks: parseSectionChanges(changes.casks),
    },
  }
}

function parsePolicySection(value: unknown): PolicyRevision['formulae'] | null {
  const section = closedRecord(value, [
    'admission',
    'allowed',
    'required',
    'prohibited',
  ])
  if (
    !section ||
    (section.admission !== 'open' && section.admission !== 'allowlist') ||
    !stringArray(section.allowed) ||
    !stringArray(section.required) ||
    !stringArray(section.prohibited)
  )
    return null
  return {
    admission: section.admission,
    allowed: section.allowed,
    required: section.required,
    prohibited: section.prohibited,
  }
}

function parseSectionChanges(value: unknown): PolicySectionChanges {
  const section = closedRecord(value, [
    'admission',
    'allowed',
    'required',
    'prohibited',
  ])
  if (!section) throw ConsoleAPIError.invalidResponse()
  let admission: PolicyValueChange | null = null
  if (section.admission !== null) {
    const change = closedRecord(section.admission, ['from', 'to'])
    if (!change || !policyAdmission(change.from) || !policyAdmission(change.to))
      throw ConsoleAPIError.invalidResponse()
    admission = { from: change.from, to: change.to }
  }
  return {
    admission,
    allowed: parseSetChange(section.allowed),
    required: parseSetChange(section.required),
    prohibited: parseSetChange(section.prohibited),
  }
}

function parseSetChange(value: unknown): PolicySetChange {
  const change = closedRecord(value, ['added', 'removed'])
  if (!change || !stringArray(change.added) || !stringArray(change.removed))
    throw ConsoleAPIError.invalidResponse()
  return { added: change.added, removed: change.removed }
}

function closedRecord(
  value: unknown,
  keys: readonly string[],
): Record<string, unknown> | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    return null
  const record = value as Record<string, unknown>
  const actual = Object.keys(record).sort()
  const expected = [...keys].sort()
  return actual.length === expected.length &&
    actual.every((key, index) => key === expected[index])
    ? record
    : null
}

function stringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === 'string')
}

function nullableString(value: unknown): value is string | null {
  return value === null || typeof value === 'string'
}

function positiveInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0
}

function nonNegativeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}

function policyAdmission(value: unknown): value is 'open' | 'allowlist' {
  return value === 'open' || value === 'allowlist'
}

function withQuery(path: string, query: PolicyRevisionListQuery): string {
  const parameters = new URLSearchParams()
  if (query.formulaeAdmission !== undefined)
    parameters.set('formulaeAdmission', query.formulaeAdmission)
  if (query.casksAdmission !== undefined)
    parameters.set('casksAdmission', query.casksAdmission)
  if (query.search !== undefined) parameters.set('search', query.search)
  if (query.sort !== undefined) parameters.set('sort', query.sort)
  if (query.direction !== undefined)
    parameters.set('direction', query.direction)
  if (query.cursor !== undefined) parameters.set('cursor', query.cursor)
  return parameters.size === 0 ? path : `${path}?${parameters}`
}
