import { validMDMPlatformPair, type MDMFleetEnrolment } from '../../admin-api'
import {
  parseOwnership,
  type CodeOwnership,
} from '../code-ownership/ownership-model.ts'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

// Stop long directory reads at a bounded number of pages. Callers must
// distinguish a partial directory from a complete list of group names.
export const groupDirectoryPageLimit = 20

export type DeviceGroup = {
  readonly ownership: CodeOwnership | null
  readonly id: string
  readonly name: string
  readonly description: string | null
  readonly kind: 'static' | 'dynamic'
  readonly currentRevision: number
  readonly memberCount: number
  readonly endpointCount: number
  readonly deviceReportedMembership?: boolean
  readonly createdAt: string
  readonly updatedAt: string
}

export type DeviceGroupPage = {
  readonly items: readonly DeviceGroup[]
  readonly nextCursor: string | null
}

export type DeviceGroupRevision = {
  readonly groupId: string
  readonly revision: number
  readonly name: string
  readonly description: string | null
  readonly membershipDigest: string
  readonly endpointIds: readonly string[]
  readonly mdmMembers: readonly {
    readonly enrolmentId: string
    readonly source: 'mdm'
  }[]
  readonly createdByUserId: string
  readonly createdAt: string
}

export type DeviceGroupMutationResult = {
  readonly group: DeviceGroup
  readonly revision: DeviceGroupRevision
  readonly replayed: boolean
}
export type GroupEndpointMember = {
  readonly deviceName?: string
  readonly logicalName?: string
  readonly modelName?: string
  readonly endpointId: string
  readonly name: string
  readonly platform: string
  readonly liveness: 'never-seen' | 'current' | 'stale' | null
}
export const assignedDirectoryGroupFact = 'assigned_directory_group'
export type DirectoryTermEvidence = {
  readonly fact: string
  readonly op: string
  readonly expected: string
  readonly value: string | null
  readonly observedAt: string | null
  readonly verdict: 'true' | 'false' | 'unknown'
}
export type DirectoryMemberEvidence = {
  readonly id: string
  readonly kind: 'endpoint' | 'mdm'
  readonly terms: readonly DirectoryTermEvidence[]
}
type MDMMemberDisplay = Record<
  'deviceName' | 'logicalName' | 'modelName' | 'serialNumber',
  string | null
> &
  Pick<MDMFleetEnrolment, 'platform' | 'modelFamily'>
export type DeviceGroupDetail = DeviceGroupMutationResult & {
  readonly mdmDisplay?: ReadonlyMap<string, MDMMemberDisplay>
  readonly endpointMembers?: readonly GroupEndpointMember[]
  readonly endpointMembersIncomplete: boolean
  readonly directoryMembers?: readonly DirectoryMemberEvidence[]
  readonly directoryMembersIncomplete?: boolean
}
export type DeviceGroupQuery = {
  readonly search?: string
  readonly cursor?: string
}
export type DeviceGroupMutation = {
  readonly name: string
  readonly description?: string
  readonly endpointIds: readonly string[]
  readonly enrolmentIds?: readonly string[]
}
// expectedRevision is the revision this edit was built on. The server refuses
// the save with stale-group-revision when the group has moved on.
export type DeviceGroupRevisionMutation = DeviceGroupMutation & {
  readonly expectedRevision?: number
}
export type DynamicPredicate = {
  readonly fact: string
  readonly op: string
  readonly value: string
  readonly package?: string
}
export type DynamicRule =
  | { readonly predicate: DynamicPredicate }
  | { readonly all: readonly DynamicRule[] }
  | { readonly any: readonly DynamicRule[] }
  | { readonly not: DynamicRule }
export type DynamicPredicateChoice = {
  readonly value: string
  readonly label: string
}
// The editor metadata is optional so a bare fact and operator list still
// renders; the server always sends every field.
export type DynamicPredicateOption = {
  readonly fact: string
  readonly operators: readonly string[]
  readonly label?: string
  readonly category?: string
  readonly valueKind?: string
  readonly choices?: readonly DynamicPredicateChoice[]
  readonly valuelessOperators?: readonly string[]
  readonly parameter?: {
    readonly label: string
    readonly operators: readonly string[]
    readonly choices: readonly DynamicPredicateChoice[]
  } | null
  readonly unit?: string
  readonly source?: string
}
// Counts cover every subject the rule is evaluated over, agentless MDM
// enrolments included. Unknown subjects could not be decided and never match.
export type DynamicRulePreview = {
  readonly endpointIds: readonly string[]
  readonly counts: {
    readonly matching: number
    readonly notMatching: number
    readonly unknown: number
  }
  readonly unknownReasons?: {
    readonly missingOrInvalid: number
    readonly stale: number
    readonly unsupported: number
  }
}

// setInGit means the priority can only be changed in Git.
export type GroupLayerPriority = {
  readonly priorityRevision: number
  readonly priority: number | null
  readonly setInGit: boolean
}

/** A group edit that has not been saved: a new rule, or the members. */
export type GroupEdit =
  | { readonly rule: DynamicRule }
  | Pick<DeviceGroupMutation, 'endpointIds' | 'enrolmentIds'>

/** The apps that a group edit would take off devices. */
export type GroupAppRemovals = {
  readonly profiles?: readonly {
    readonly identifier: string
    readonly name: string
    readonly deviceCount: number
  }[]
  readonly apps: readonly {
    readonly bundleIdentifier: string
    /** Git keeps an assignment that gives the group this app. */
    readonly setInGit: boolean
    readonly deviceCount: number
    /** The first devices. Empty for someone who may not read the fleet. */
    readonly devices: readonly (MDMMemberDisplay & {
      readonly enrolmentId: string
    })[]
  }[]
  /** The server stopped counting, so every count is a minimum. */
  readonly atLeast: boolean
}

export type DeviceGroupsAPI = {
  appRemovals(groupId: string, edit: GroupEdit): Promise<GroupAppRemovals>
  readLayerPriority(groupId: string): Promise<GroupLayerPriority>
  setLayerPriority(
    groupId: string,
    priority: number,
    expectedPriorityRevision: number,
    key: string,
  ): Promise<GroupLayerPriority>
  list(query?: DeviceGroupQuery): Promise<DeviceGroupPage>
  read(groupId: string): Promise<DeviceGroupDetail>
  readRevision(groupId: string, revision: number): Promise<DeviceGroupRevision>
  create(
    input: DeviceGroupMutation,
    idempotencyKey: string,
  ): Promise<DeviceGroupMutationResult>
  revise(
    groupId: string,
    input: DeviceGroupRevisionMutation,
    idempotencyKey: string,
  ): Promise<DeviceGroupMutationResult>
  ruleOptions(): Promise<readonly DynamicPredicateOption[]>
  readRule(groupId: string): Promise<DynamicRule>
  setRule(groupId: string, rule: DynamicRule): Promise<void>
  previewRule?(rule: DynamicRule): Promise<DynamicRulePreview>
  evaluateRule(groupId: string): Promise<{
    readonly revision: DeviceGroupRevision
    readonly changed: boolean
  }>
}

const endpointMembersIncompleteHeader = 'BrewMDM-Endpoint-Members-Incomplete'
const directoryMembersIncompleteHeader = 'BrewMDM-Directory-Members-Incomplete'

export function createDeviceGroupsAPI(
  options: {
    readonly fetch?: typeof fetch
    readonly cookies?: () => string
  } = {},
): DeviceGroupsAPI {
  const requestFetch = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)
  async function requestWithHeaders(
    path: string,
    init?: RequestInit,
  ): Promise<{ body: unknown; headers: Headers }> {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
    let response: Response
    try {
      const headers = new Headers(init?.headers)
      headers.set('X-CSRF-Token', csrf)
      response = await requestFetch(path, {
        ...init,
        credentials: 'same-origin',
        redirect: 'error',
        headers,
      })
    } catch (error) {
      const apiError = ConsoleAPIError.fromTransportFailure(error)
      if (apiError !== null) throw apiError
      throw error
    }
    if (!response.headers.get('Content-Type')?.startsWith('application/json'))
      throw ConsoleAPIError.invalidResponse()
    if (response.status < 200 || response.status >= 300)
      throw await ConsoleAPIError.fromHTTPResponse(response)
    try {
      return { body: await response.json(), headers: response.headers }
    } catch {
      throw ConsoleAPIError.invalidResponse()
    }
  }
  async function request(path: string, init?: RequestInit): Promise<unknown> {
    return (await requestWithHeaders(path, init)).body
  }
  return {
    async list(query = {}) {
      return parsePage(await request(queryPath('/api/v1/device-groups', query)))
    },
    async read(groupId) {
      const { body, headers } = await requestWithHeaders(
        `/api/v1/device-groups/${encodeURIComponent(groupId)}`,
      )
      const incomplete = headers.get(endpointMembersIncompleteHeader)
      const directoryIncomplete = headers.get(directoryMembersIncompleteHeader)
      if (
        [incomplete, directoryIncomplete].some(
          (value) => value !== null && value !== 'true',
        )
      )
        throw ConsoleAPIError.invalidResponse()
      return parseDetail(
        body,
        groupId,
        incomplete === 'true',
        directoryIncomplete === 'true',
      )
    },
    async readRevision(groupId, revision) {
      const outer = exact(
        await request(
          `/api/v1/device-groups/${encodeURIComponent(groupId)}/revisions/${revision}`,
          { headers: sameOriginReadHeaders() },
        ),
        ['revision'],
      )
      const parsed = parseRevision(outer.revision)
      if (parsed.groupId !== groupId || parsed.revision !== revision)
        throw ConsoleAPIError.invalidResponse()
      return parsed
    },
    async readLayerPriority(groupId) {
      const value = exact(
        await request(
          `/api/v1/mdm/device-groups/${encodeURIComponent(groupId)}/layer-priority`,
          { headers: sameOriginReadHeaders() },
        ),
        ['groupId', 'priority', 'priorityRevision', 'setInGit'],
      )
      const { priority, priorityRevision, setInGit } = value
      if (
        value.groupId !== groupId ||
        typeof priorityRevision !== 'number' ||
        !Number.isSafeInteger(priorityRevision) ||
        priorityRevision < 0 ||
        (priority === null) !== (priorityRevision === 0) ||
        (priority !== null &&
          (typeof priority !== 'number' || !Number.isSafeInteger(priority))) ||
        typeof setInGit !== 'boolean'
      )
        throw ConsoleAPIError.invalidResponse()
      return { priority, priorityRevision, setInGit }
    },
    async setLayerPriority(groupId, priority, expectedPriorityRevision, key) {
      const receipt = exact(
        await request(
          `/api/v1/mdm/device-groups/${encodeURIComponent(groupId)}/layer-priority`,
          {
            method: 'PUT',
            headers: mutationHeaders(key),
            body: JSON.stringify({ priority, expectedPriorityRevision }),
          },
        ),
        ['groupId', 'priority', 'priorityRevision'],
      )
      if (
        receipt.groupId !== groupId ||
        receipt.priority !== priority ||
        receipt.priorityRevision !== expectedPriorityRevision + 1
      )
        throw ConsoleAPIError.invalidResponse()
      return {
        priority,
        priorityRevision: receipt.priorityRevision,
        setInGit: false,
      }
    },
    async create(input, idempotencyKey) {
      return parseResult(
        await request('/api/v1/device-groups', {
          method: 'POST',
          headers: mutationHeaders(idempotencyKey),
          body: JSON.stringify(input),
        }),
      )
    },
    async revise(groupId, input, idempotencyKey) {
      return parseResult(
        await request(
          `/api/v1/device-groups/${encodeURIComponent(groupId)}/revisions`,
          {
            method: 'POST',
            headers: mutationHeaders(idempotencyKey),
            body: JSON.stringify(input),
          },
        ),
        groupId,
      )
    },
    async appRemovals(groupId, edit) {
      return parseAppRemovals(
        await request(
          `/api/v1/device-groups/${encodeURIComponent(groupId)}/app-removals`,
          {
            method: 'POST',
            headers: sameOriginHeaders(),
            body: JSON.stringify(edit),
          },
        ),
      )
    },
    async ruleOptions() {
      return parsePredicateOptions(
        await request('/api/v1/device-groups/rule/options', {
          headers: sameOriginReadHeaders(),
        }),
      )
    },
    async readRule(groupId) {
      const outer = exact(
        await request(
          `/api/v1/device-groups/${encodeURIComponent(groupId)}/rule`,
          { headers: sameOriginReadHeaders() },
        ),
        ['rule'],
      )
      return parseDynamicRule(outer.rule)
    },
    async setRule(groupId, rule) {
      const result = exact(
        await request(
          `/api/v1/device-groups/${encodeURIComponent(groupId)}/rule`,
          {
            method: 'POST',
            headers: sameOriginHeaders(),
            body: JSON.stringify(rule),
          },
        ),
        ['saved'],
      )
      if (result.saved !== true) throw ConsoleAPIError.invalidResponse()
    },
    async previewRule(rule) {
      return parseRulePreview(
        await request('/api/v1/device-groups/rule/preview', {
          method: 'POST',
          headers: sameOriginHeaders(),
          body: JSON.stringify(rule),
        }),
      )
    },
    async evaluateRule(groupId) {
      const result = exact(
        await request(
          `/api/v1/device-groups/${encodeURIComponent(groupId)}/rule/evaluate`,
          { method: 'POST', headers: sameOriginHeaders(), body: '{}' },
        ),
        ['revision', 'changed'],
      )
      const revision = parseRevision(result.revision)
      if (typeof result.changed !== 'boolean' || revision.groupId !== groupId)
        throw ConsoleAPIError.invalidResponse()
      return { revision, changed: result.changed }
    },
  }
}

// These are the bounds enforced by internal/groups/dynamic.go, not protocol limits.
export const dynamicRuleMaximumDepth = 8
export const dynamicRuleMaximumTerms = 32

export function parseDynamicRule(value: unknown): DynamicRule {
  let terms = 0
  const text = (input: unknown): input is string =>
    typeof input === 'string' &&
    input !== '' &&
    new TextEncoder().encode(input).length <= 256 &&
    !input.includes('\u0000')
  function parse(input: unknown, depth: number): DynamicRule {
    if (
      depth > dynamicRuleMaximumDepth ||
      input === null ||
      typeof input !== 'object' ||
      Array.isArray(input)
    )
      throw ConsoleAPIError.invalidResponse()
    const keys = Object.keys(input)
    if (keys.length !== 1) throw ConsoleAPIError.invalidResponse()
    const record = input as Record<string, unknown>
    if (keys[0] === 'predicate') {
      const predicate = record.predicate
      if (
        predicate === null ||
        typeof predicate !== 'object' ||
        Array.isArray(predicate)
      )
        throw ConsoleAPIError.invalidResponse()
      const fields = Object.keys(predicate)
      const p = predicate as Record<string, unknown>
      if (
        ++terms > dynamicRuleMaximumTerms ||
        !fields.every((field) =>
          ['fact', 'op', 'value', 'package'].includes(field),
        ) ||
        !text(p.fact) ||
        !text(p.op) ||
        !(text(p.value) || valuelessPredicate(p.fact, p.op, p.value)) ||
        ('package' in p && !text(p.package))
      )
        throw ConsoleAPIError.invalidResponse()
      return {
        predicate: {
          fact: p.fact,
          op: p.op,
          value: p.value as string,
          ...('package' in p ? { package: p.package as string } : {}),
        },
      }
    }
    if (keys[0] === 'not') return { not: parse(record.not, depth + 1) }
    if (
      (keys[0] !== 'all' && keys[0] !== 'any') ||
      !Array.isArray(record[keys[0]]) ||
      (record[keys[0]] as unknown[]).length === 0
    )
      throw ConsoleAPIError.invalidResponse()
    const children = (record[keys[0]] as unknown[]).map((child) =>
      parse(child, depth + 1),
    )
    return keys[0] === 'all' ? { all: children } : { any: children }
  }
  return parse(value, 1)
}

function mutationHeaders(idempotencyKey: string): HeadersInit {
  return {
    'Content-Type': 'application/json',
    'Idempotency-Key': idempotencyKey,
    'Sec-Fetch-Site': 'same-origin',
    'Sec-Fetch-Mode': 'cors',
  }
}
function sameOriginHeaders(): HeadersInit {
  return {
    'Content-Type': 'application/json',
    'Sec-Fetch-Site': 'same-origin',
    'Sec-Fetch-Mode': 'cors',
  }
}
function sameOriginReadHeaders(): HeadersInit {
  return {
    'Sec-Fetch-Site': 'same-origin',
    'Sec-Fetch-Mode': 'cors',
  }
}
function queryPath(path: string, query: DeviceGroupQuery): string {
  const parameters = new URLSearchParams()
  if (query.search) parameters.set('search', query.search)
  if (query.cursor) parameters.set('cursor', query.cursor)
  return parameters.size === 0 ? path : `${path}?${parameters}`
}
function exact(
  value: unknown,
  fields: readonly string[],
  optional: readonly string[] = [],
): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const record = value as Record<string, unknown>
  if (
    Object.keys(record).some(
      (key) => !fields.includes(key) && !optional.includes(key),
    ) ||
    fields.some((field) => !(field in record))
  )
    throw ConsoleAPIError.invalidResponse()
  return record
}
function isUUID(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(
      value,
    )
  )
}
function isTime(value: unknown): value is string {
  return typeof value === 'string' && Number.isFinite(Date.parse(value))
}
const serverAuthoredRuleFacts = new Set([
  'platform',
  'ring',
  'liveness',
  'last_seen_age',
  'enrolment_age',
  'custodian',
  'asset_tag',
  'department',
  'location',
  'notes',
  'operator.tags',
  'operator.purchase_date',
  'operator.supplier',
  'operator.order_number',
  'operator.warranty_end',
  'operator.lease_end',
  'operator.price',
  'external_group',
  'device_group',
  'assigned_directory_group',
  'assigned_directory_department',
  'assigned_directory_title',
  'enrolment_type',
  'ade_enrolled',
  'agent_present',
])

export function factUsesDeviceReportedData(
  fact: string,
  options?: readonly DynamicPredicateOption[],
): boolean {
  if (serverAuthoredRuleFacts.has(fact)) return false
  if (fact.startsWith('custom_attribute.')) {
    const option = options?.find((item) => item.fact === fact)
    if (option?.source === 'The value an admin set for this device.')
      return false
  }
  return true
}

export function ruleUsesDeviceReportedFacts(
  rule: DynamicRule,
  options?: readonly DynamicPredicateOption[],
  groups?: readonly DeviceGroup[],
): boolean {
  if ('predicate' in rule) {
    if (rule.predicate.fact === 'device_group') {
      const target = groups?.find((group) => group.id === rule.predicate.value)
      return target?.deviceReportedMembership === true
    }
    return factUsesDeviceReportedData(rule.predicate.fact, options)
  }
  if ('not' in rule) {
    return ruleUsesDeviceReportedFacts(rule.not, options, groups)
  }
  if ('all' in rule) {
    return rule.all.some((child) =>
      ruleUsesDeviceReportedFacts(child, options, groups),
    )
  }
  return rule.any.some((child) =>
    ruleUsesDeviceReportedFacts(child, options, groups),
  )
}

function parseGroup(value: unknown): DeviceGroup {
  const record = exact(
    value,
    [
      'ownership',
      'id',
      'name',
      'description',
      'kind',
      'currentRevision',
      'memberCount',
      'endpointCount',
      'createdAt',
      'updatedAt',
    ],
    ['deviceReportedMembership'],
  )
  if (
    !isUUID(record.id) ||
    typeof record.name !== 'string' ||
    !(record.description === null || typeof record.description === 'string') ||
    !Number.isSafeInteger(record.currentRevision) ||
    (record.currentRevision as number) < 1 ||
    (record.kind !== 'static' && record.kind !== 'dynamic') ||
    !Number.isSafeInteger(record.memberCount) ||
    (record.memberCount as number) < 0 ||
    !Number.isSafeInteger(record.endpointCount) ||
    (record.endpointCount as number) < 0 ||
    (record.endpointCount as number) > (record.memberCount as number) ||
    !(
      record.deviceReportedMembership === undefined ||
      typeof record.deviceReportedMembership === 'boolean'
    ) ||
    !isTime(record.createdAt) ||
    !isTime(record.updatedAt)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    ...record,
    ownership: parseOwnership(record.ownership),
  } as DeviceGroup
}
function parseRevision(value: unknown): DeviceGroupRevision {
  const record = exact(value, [
    'groupId',
    'revision',
    'name',
    'description',
    'membershipDigest',
    'endpointIds',
    'mdmMembers',
    'createdByUserId',
    'createdAt',
  ])
  if (
    !isUUID(record.groupId) ||
    !Number.isSafeInteger(record.revision) ||
    (record.revision as number) < 1 ||
    typeof record.name !== 'string' ||
    !(record.description === null || typeof record.description === 'string') ||
    typeof record.membershipDigest !== 'string' ||
    !/^[A-Za-z0-9_-]{43}$/u.test(record.membershipDigest) ||
    !Array.isArray(record.endpointIds) ||
    !record.endpointIds.every(isUUID) ||
    new Set(record.endpointIds).size !== record.endpointIds.length ||
    !Array.isArray(record.mdmMembers) ||
    !isUUID(record.createdByUserId) ||
    !isTime(record.createdAt)
  )
    throw ConsoleAPIError.invalidResponse()
  const mdmMembers = record.mdmMembers.map((value) => {
    const member = exact(value, ['enrolmentId', 'source'])
    if (!isUUID(member.enrolmentId) || member.source !== 'mdm')
      throw ConsoleAPIError.invalidResponse()
    return { enrolmentId: member.enrolmentId, source: member.source } as const
  })
  if (
    new Set(mdmMembers.map((member) => member.enrolmentId)).size !==
    mdmMembers.length
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    groupId: record.groupId,
    revision: record.revision as number,
    name: record.name,
    description: record.description,
    membershipDigest: record.membershipDigest,
    endpointIds: record.endpointIds,
    mdmMembers,
    createdByUserId: record.createdByUserId,
    createdAt: record.createdAt,
  }
}
function parsePage(value: unknown): DeviceGroupPage {
  const record = exact(value, ['items', 'nextCursor'])
  if (
    !Array.isArray(record.items) ||
    !(record.nextCursor === null || typeof record.nextCursor === 'string')
  )
    throw ConsoleAPIError.invalidResponse()
  return { items: record.items.map(parseGroup), nextCursor: record.nextCursor }
}
// A custom attribute's presence test carries no value; every other predicate
// value is non-empty (internal/groups validPredicate).
function valuelessPredicate(fact: unknown, op: unknown, value: unknown) {
  return (
    value === '' &&
    typeof fact === 'string' &&
    fact.startsWith('custom_attribute.') &&
    (op === 'present' || op === 'absent')
  )
}
function stringList(value: unknown, nonEmpty = false): readonly string[] {
  if (
    !Array.isArray(value) ||
    (nonEmpty && value.length === 0) ||
    !value.every((item) => typeof item === 'string' && item !== '')
  )
    throw ConsoleAPIError.invalidResponse()
  return value as readonly string[]
}
function choiceList(value: unknown): readonly DynamicPredicateChoice[] {
  if (!Array.isArray(value)) throw ConsoleAPIError.invalidResponse()
  return value.map((item) => {
    const choice = exact(item, ['value', 'label'])
    if (
      typeof choice.value !== 'string' ||
      choice.value === '' ||
      typeof choice.label !== 'string' ||
      choice.label === ''
    )
      throw ConsoleAPIError.invalidResponse()
    return { value: choice.value, label: choice.label }
  })
}
function parsePredicateOptions(
  value: unknown,
): readonly DynamicPredicateOption[] {
  const outer = exact(value, ['options'])
  if (!Array.isArray(outer.options)) throw ConsoleAPIError.invalidResponse()
  return outer.options.map((option) => {
    const record = exact(option, [
      'fact',
      'operators',
      'label',
      'category',
      'valueKind',
      'choices',
      'valuelessOperators',
      'parameter',
      'unit',
      'source',
    ])
    if (
      typeof record.fact !== 'string' ||
      record.fact === '' ||
      typeof record.label !== 'string' ||
      record.label === '' ||
      typeof record.category !== 'string' ||
      record.category === '' ||
      typeof record.valueKind !== 'string' ||
      record.valueKind === '' ||
      typeof record.unit !== 'string' ||
      typeof record.source !== 'string'
    )
      throw ConsoleAPIError.invalidResponse()
    let parameter: DynamicPredicateOption['parameter'] = null
    if (record.parameter !== null) {
      const raw = exact(record.parameter, ['label', 'operators', 'choices'])
      if (typeof raw.label !== 'string' || raw.label === '')
        throw ConsoleAPIError.invalidResponse()
      parameter = {
        label: raw.label,
        operators: stringList(raw.operators, true),
        choices: choiceList(raw.choices),
      }
    }
    return {
      fact: record.fact,
      operators: stringList(record.operators, true),
      label: record.label,
      category: record.category,
      valueKind: record.valueKind,
      choices: choiceList(record.choices),
      valuelessOperators: stringList(record.valuelessOperators),
      parameter,
      unit: record.unit,
      source: record.source,
    }
  })
}
function parseRulePreview(value: unknown): DynamicRulePreview {
  const outer = exact(value, ['preview'])
  const preview = exact(
    outer.preview,
    ['endpointIds', 'counts'],
    ['unknownReasons'],
  )
  const counts = exact(preview.counts, ['matching', 'notMatching', 'unknown'])
  const count = (input: unknown): input is number =>
    typeof input === 'number' && Number.isSafeInteger(input) && input >= 0
  if (
    !Array.isArray(preview.endpointIds) ||
    !preview.endpointIds.every((id) => typeof id === 'string') ||
    !count(counts.matching) ||
    !count(counts.notMatching) ||
    !count(counts.unknown) ||
    counts.matching < preview.endpointIds.length
  )
    throw ConsoleAPIError.invalidResponse()
  const reasons =
    preview.unknownReasons === undefined
      ? null
      : exact(preview.unknownReasons, [
          'missingOrInvalid',
          'stale',
          'unsupported',
        ])
  let unknownReasons: DynamicRulePreview['unknownReasons']
  if (reasons !== null) {
    const { missingOrInvalid, stale, unsupported } = reasons
    if (
      !count(missingOrInvalid) ||
      !count(stale) ||
      !count(unsupported) ||
      Math.max(missingOrInvalid, stale, unsupported) > counts.unknown ||
      missingOrInvalid + stale + unsupported < counts.unknown
    )
      throw ConsoleAPIError.invalidResponse()
    unknownReasons = { missingOrInvalid, stale, unsupported }
  }
  return {
    ...(unknownReasons === undefined ? {} : { unknownReasons }),
    endpointIds: preview.endpointIds as readonly string[],
    counts: {
      matching: counts.matching,
      notMatching: counts.notMatching,
      unknown: counts.unknown,
    },
  }
}
function parseResult(
  value: unknown,
  expectedGroupId?: string,
): DeviceGroupMutationResult {
  const outer = exact(value, ['result'])
  return parseResultFields(
    exact(outer.result, ['group', 'revision', 'replayed']),
    expectedGroupId,
  )
}

function parseDetail(
  value: unknown,
  groupId: string,
  endpointMembersIncomplete: boolean,
  directoryMembersIncomplete: boolean,
): DeviceGroupDetail {
  const outer = exact(value, ['result'])
  const fields = ['group', 'revision', 'replayed']
  if (outer.result !== null && typeof outer.result === 'object') {
    if ('mdmDisplay' in outer.result) fields.push('mdmDisplay')
    if ('endpointMembers' in outer.result) fields.push('endpointMembers')
    if ('directoryMembers' in outer.result) fields.push('directoryMembers')
  }
  const record = exact(outer.result, fields)
  const result = parseResultFields(record, groupId)
  const { group, revision } = result
  if (
    revision.revision !== group.currentRevision ||
    group.endpointCount !== revision.endpointIds.length ||
    group.memberCount !==
      revision.endpointIds.length + revision.mdmMembers.length
  )
    throw ConsoleAPIError.invalidResponse()
  const mdmDisplay = new Map<string, MDMMemberDisplay>()
  if ('mdmDisplay' in record) {
    if (
      record.mdmDisplay === null ||
      typeof record.mdmDisplay !== 'object' ||
      Array.isArray(record.mdmDisplay)
    )
      throw ConsoleAPIError.invalidResponse()
    const members = new Set(revision.mdmMembers.map((item) => item.enrolmentId))
    for (const [id, value] of Object.entries(record.mdmDisplay)) {
      if (!members.has(id)) throw ConsoleAPIError.invalidResponse()
      mdmDisplay.set(id, parseMemberDisplay(value))
    }
  }
  const detail = {
    ...result,
    ...(mdmDisplay.size ? { mdmDisplay } : {}),
    endpointMembersIncomplete,
    ...('directoryMembers' in record
      ? {
          directoryMembers: parseDirectoryMembers(
            record.directoryMembers,
            revision,
          ),
        }
      : {}),
    ...(directoryMembersIncomplete ? { directoryMembersIncomplete } : {}),
  }
  if (!('endpointMembers' in record)) return detail
  if (!Array.isArray(record.endpointMembers))
    throw ConsoleAPIError.invalidResponse()
  const ids = new Set(revision.endpointIds)
  const endpointMembers = record.endpointMembers.map(
    (value): GroupEndpointMember => {
      const names: Record<string, string> = {}
      for (const key of ['deviceName', 'logicalName', 'modelName']) {
        if (value && typeof value === 'object' && key in value) {
          const text = (value as Record<string, unknown>)[key]
          if (typeof text !== 'string') throw ConsoleAPIError.invalidResponse()
          names[key] = text
        }
      }
      const { endpointId, name, platform, liveness } = exact(value, [
        ...Object.keys(names),
        'endpointId',
        'name',
        'platform',
        'liveness',
      ])
      if (
        typeof endpointId !== 'string' ||
        !ids.delete(endpointId) ||
        typeof name !== 'string' ||
        typeof platform !== 'string' ||
        (liveness !== null &&
          liveness !== 'never-seen' &&
          liveness !== 'current' &&
          liveness !== 'stale')
      )
        throw ConsoleAPIError.invalidResponse()
      return { endpointId, name, platform, liveness, ...names }
    },
  )
  return { ...detail, endpointMembers }
}

function parseMemberDisplay(value: unknown): MDMMemberDisplay {
  const display = exact(value, [
    'deviceName',
    'logicalName',
    'modelName',
    'serialNumber',
    'platform',
    'modelFamily',
  ])
  if (
    !validMDMPlatformPair(display.platform, display.modelFamily) ||
    Object.values(display).some(
      (field) => field !== null && typeof field !== 'string',
    )
  )
    throw ConsoleAPIError.invalidResponse()
  return display as MDMMemberDisplay
}

function parseAppRemovals(value: unknown): GroupAppRemovals {
  const { apps, atLeast, profiles } = exact(
    value,
    ['apps', 'atLeast'],
    ['profiles'],
  )
  if (
    !Array.isArray(apps) ||
    typeof atLeast !== 'boolean' ||
    (profiles !== undefined && !Array.isArray(profiles))
  )
    throw ConsoleAPIError.invalidResponse()
  const removedProfiles = profiles?.map((entry: unknown) => {
    const { identifier, name, deviceCount } = exact(entry, [
      'identifier',
      'name',
      'deviceCount',
    ])
    if (
      typeof identifier !== 'string' ||
      identifier === '' ||
      typeof name !== 'string' ||
      name === '' ||
      typeof deviceCount !== 'number' ||
      !Number.isSafeInteger(deviceCount) ||
      deviceCount < 1
    )
      throw ConsoleAPIError.invalidResponse()
    return { identifier, name, deviceCount }
  })
  return {
    atLeast,
    ...(removedProfiles ? { profiles: removedProfiles } : {}),
    apps: apps.map((entry) => {
      const { bundleIdentifier, setInGit, deviceCount, devices } = exact(
        entry,
        ['bundleIdentifier', 'setInGit', 'deviceCount', 'devices'],
      )
      if (
        typeof bundleIdentifier !== 'string' ||
        bundleIdentifier === '' ||
        typeof setInGit !== 'boolean' ||
        typeof deviceCount !== 'number' ||
        !Number.isSafeInteger(deviceCount) ||
        !Array.isArray(devices) ||
        deviceCount < Math.max(1, devices.length)
      )
        throw ConsoleAPIError.invalidResponse()
      return {
        bundleIdentifier,
        setInGit,
        deviceCount,
        devices: devices.map((device: unknown) => {
          if (device === null || typeof device !== 'object')
            throw ConsoleAPIError.invalidResponse()
          const { enrolmentId, ...display } = device as Record<string, unknown>
          if (!isUUID(enrolmentId)) throw ConsoleAPIError.invalidResponse()
          return { enrolmentId, ...parseMemberDisplay(display) }
        }),
      }
    }),
  }
}

function parseDirectoryMembers(
  value: unknown,
  revision: DeviceGroupRevision,
): DirectoryMemberEvidence[] {
  if (!Array.isArray(value)) throw ConsoleAPIError.invalidResponse()
  const endpoints = new Set(revision.endpointIds)
  const enrolments = new Set(
    revision.mdmMembers.map((member) => member.enrolmentId),
  )
  return value.map((entry): DirectoryMemberEvidence => {
    const { id, kind, terms } = exact(entry, ['id', 'kind', 'terms'])
    if (
      typeof id !== 'string' ||
      (kind !== 'endpoint' && kind !== 'mdm') ||
      !(kind === 'endpoint' ? endpoints : enrolments).delete(id) ||
      !Array.isArray(terms) ||
      terms.length === 0
    )
      throw ConsoleAPIError.invalidResponse()
    return {
      id,
      kind,
      terms: terms.map((raw): DirectoryTermEvidence => {
        const { fact, op, expected, value, observedAt, verdict } = exact(raw, [
          'fact',
          'op',
          'expected',
          'value',
          'observedAt',
          'verdict',
        ])
        if (
          typeof fact !== 'string' ||
          typeof op !== 'string' ||
          typeof expected !== 'string' ||
          (value !== null && typeof value !== 'string') ||
          (observedAt !== null && !isTime(observedAt)) ||
          (verdict !== 'true' && verdict !== 'false' && verdict !== 'unknown')
        )
          throw ConsoleAPIError.invalidResponse()
        return { fact, op, expected, value, observedAt, verdict }
      }),
    }
  })
}

function parseResultFields(
  result: Record<string, unknown>,
  expectedGroupId?: string,
): DeviceGroupMutationResult {
  if (typeof result.replayed !== 'boolean')
    throw ConsoleAPIError.invalidResponse()
  const group = parseGroup(result.group)
  const revision = parseRevision(result.revision)
  if (
    group.id !== revision.groupId ||
    (expectedGroupId !== undefined && group.id !== expectedGroupId)
  )
    throw ConsoleAPIError.invalidResponse()
  return { group, revision, replayed: result.replayed }
}
