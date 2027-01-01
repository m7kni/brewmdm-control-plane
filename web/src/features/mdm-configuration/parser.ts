// The Owner client loads this wire parser directly as well as through Vite.
// Keep it free of editor and transport dependencies.
export interface ProfileDeliveryIssue {
  readonly actionId: string
  readonly profileIdentifier: string
  readonly action: string
  readonly state: 'parked' | 'failed' | 'pending' | 'resolved'
  readonly failedCommandUuid: string
  readonly status: 'Error' | 'CommandFormatError'
  readonly observedAt: string
  readonly errorCode?: number
}

export function parseProfileDeliveryIssue(
  value: unknown,
): ProfileDeliveryIssue {
  const issue = object(
    value,
    [
      'actionId',
      'profileIdentifier',
      'action',
      'state',
      'failedCommandUuid',
      'status',
      'observedAt',
    ],
    ['errorCode'],
  )
  if (
    !isNonzeroUUID(issue.actionId) ||
    !isNonzeroUUID(issue.failedCommandUuid) ||
    typeof issue.profileIdentifier !== 'string' ||
    typeof issue.action !== 'string' ||
    (issue.state !== 'parked' &&
      issue.state !== 'failed' &&
      issue.state !== 'pending' &&
      issue.state !== 'resolved') ||
    (issue.status !== 'Error' && issue.status !== 'CommandFormatError') ||
    typeof issue.observedAt !== 'string' ||
    !Number.isFinite(Date.parse(issue.observedAt)) ||
    (issue.errorCode !== undefined &&
      (typeof issue.errorCode !== 'number' ||
        !Number.isSafeInteger(issue.errorCode)))
  )
    invalid()
  return {
    actionId: issue.actionId,
    profileIdentifier: issue.profileIdentifier,
    action: issue.action,
    state: issue.state,
    failedCommandUuid: issue.failedCommandUuid,
    status: issue.status,
    observedAt: issue.observedAt,
    ...(issue.errorCode === undefined ? {} : { errorCode: issue.errorCode }),
  }
}

function profileWorkflow(value: unknown) {
  const delivery = object(value, ['desiredRoute', 'transitionState'], ['issue'])
  return {
    desiredRoute: text(delivery.desiredRoute),
    transitionState: text(delivery.transitionState),
    ...(delivery.issue === undefined
      ? {}
      : { issue: parseProfileDeliveryIssue(delivery.issue) }),
  }
}

function invalid(): never {
  throw new Error('Invalid MDM configuration response')
}
function object(value: unknown, required: string[], optional: string[] = []) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) invalid()
  const record = value as Record<string, unknown>
  if (
    required.some((key) => !Object.hasOwn(record, key)) ||
    Object.keys(record).some(
      (key) => !required.includes(key) && !optional.includes(key),
    )
  )
    invalid()
  return record
}
function text(value: unknown): string {
  if (typeof value !== 'string' || !value.trim()) invalid()
  return value
}
const uuidPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u
function isNonzeroUUID(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    uuidPattern.test(value) &&
    value !== '00000000-0000-0000-0000-000000000000'
  )
}
function uuid(value: unknown): string {
  const result = text(value)
  if (!uuidPattern.test(result)) invalid()
  return result
}
function integer(value: unknown, minimum = 0): number {
  if (
    typeof value !== 'number' ||
    !Number.isSafeInteger(value) ||
    value < minimum
  )
    invalid()
  return value
}
function boolean(value: unknown): boolean {
  if (typeof value !== 'boolean') invalid()
  return value
}
function code<T extends string>(value: unknown, allowed: readonly T[]): T {
  if (!allowed.includes(value as T)) invalid()
  return value as T
}
function array<T>(value: unknown, parse: (item: unknown) => T): T[] {
  if (!Array.isArray(value)) invalid()
  return value.map(parse)
}
function timestamp(value: unknown): string {
  const result = text(value)
  if (
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(
      result,
    ) ||
    !Number.isFinite(Date.parse(result))
  )
    invalid()
  return result
}
function source(value: unknown) {
  const v = object(
    value,
    [
      'assignmentId',
      'revision',
      'authoringKind',
      'selectorKind',
      'selectorId',
      'selectorRevision',
      'groupPriority',
    ],
    ['groupPriorityRevision'],
  )
  return {
    assignmentId: text(v.assignmentId),
    revision: integer(v.revision),
    authoringKind: text(v.authoringKind),
    selectorKind: code(v.selectorKind, [
      'device',
      'group',
      'all-devices',
    ] as const),
    selectorId: text(v.selectorId),
    selectorRevision:
      v.selectorRevision === null ? null : integer(v.selectorRevision),
    groupPriority:
      v.groupPriority === null
        ? null
        : integer(v.groupPriority, Number.MIN_SAFE_INTEGER),
    ...(Object.hasOwn(v, 'groupPriorityRevision')
      ? { groupPriorityRevision: integer(v.groupPriorityRevision) }
      : {}),
  }
}
export type ConfigurationSource = ReturnType<typeof source>
export function parseMDMConfiguration(value: unknown) {
  const v = object(value, [
    'enrolmentId',
    'status',
    'acceptedGeneration',
    'pending',
    'evaluation',
    'entries',
    'intents',
    'withheld',
    'conflicts',
    'settingOverlaps',
    'settingOverlapsTruncated',
    'singleCopyClashes',
  ])
  return {
    enrolmentId: text(v.enrolmentId),
    status: code(v.status, ['unavailable', 'pending', 'evaluated'] as const),
    acceptedGeneration: integer(v.acceptedGeneration),
    pending: boolean(v.pending),
    evaluation:
      v.evaluation === null
        ? null
        : (() => {
            const e = object(v.evaluation, [
              'id',
              'status',
              'targeting',
              'evaluatedAt',
            ])
            return {
              id: text(e.id),
              status: text(e.status),
              targeting: code(e.targeting, [
                'live',
                'carried-forward',
                'none',
              ] as const),
              evaluatedAt: timestamp(e.evaluatedAt),
            }
          })(),
    entries: array(v.entries, (item) => {
      const e = object(
        item,
        [
          'sourceKind',
          'key',
          'name',
          'desired',
          'targeting',
          'source',
          'suppressedSources',
          'delivery',
          'observation',
        ],
        ['selectorName'],
      )
      const observation = object(e.observation, ['status', 'reason'])
      return {
        sourceKind: code(e.sourceKind, [
          'layer',
          'cohort',
          'all-devices',
          'standing-all-devices',
        ] as const),
        key: text(e.key),
        name: text(e.name),
        desired: code(e.desired, ['present', 'absent'] as const),
        targeting: code(e.targeting, ['live', 'carried-forward'] as const),
        source: source(e.source),
        ...(e.selectorName === undefined
          ? {}
          : { selectorName: text(e.selectorName) }),
        suppressedSources: array(e.suppressedSources, source),
        delivery: e.delivery === null ? null : profileWorkflow(e.delivery),
        observation: {
          status: code(observation.status, ['unavailable'] as const),
          reason: code(observation.reason, [
            'authentication-bound-profile-evidence-unavailable',
          ] as const),
        },
      }
    }),
    intents: array(v.intents, (item) => {
      const i = object(item, [
        'kind',
        'sourceKind',
        'id',
        'identifier',
        'name',
        'class',
        'desired',
        'state',
        'delivery',
        'revisionId',
        'type',
        'payloadTypes',
      ])
      return {
        kind: code(i.kind, ['profile', 'declaration'] as const),
        sourceKind: code(i.sourceKind, [
          'direct',
          'cohort',
          'all-devices',
        ] as const),
        id: text(i.id),
        identifier: text(i.identifier),
        name: i.name === null ? null : text(i.name),
        class:
          i.class === null
            ? null
            : code(i.class, [
                'configuration',
                'activation',
                'asset',
                'management',
              ] as const),
        desired: code(i.desired, ['present', 'absent'] as const),
        revisionId: i.revisionId === null ? null : uuid(i.revisionId),
        type: i.type === null ? null : text(i.type),
        payloadTypes: array(i.payloadTypes, text),
        state:
          i.state === null
            ? null
            : code(i.state, ['OK', 'WARN', 'FAIL'] as const),
        delivery: i.delivery === null ? null : profileWorkflow(i.delivery),
      }
    }),
    withheld: array(v.withheld, (item) => {
      const w = object(
        item,
        ['key', 'kind', 'withheldSince'],
        ['acceptedSource', 'candidateSource'],
      )
      return {
        key: text(w.key),
        kind: code(w.kind, ['grant', 'revocation', 'change'] as const),
        withheldSince: timestamp(w.withheldSince),
        ...(Object.hasOwn(w, 'acceptedSource')
          ? { acceptedSource: source(w.acceptedSource) }
          : {}),
        ...(Object.hasOwn(w, 'candidateSource')
          ? { candidateSource: source(w.candidateSource) }
          : {}),
      }
    }),
    conflicts: array(v.conflicts, (item) => {
      const c = object(item, ['key', 'claimants'])
      return { key: text(c.key), claimants: array(c.claimants, source) }
    }),
    settingOverlaps: array(v.settingOverlaps, overlap),
    settingOverlapsTruncated: boolean(v.settingOverlapsTruncated),
    singleCopyClashes: array(v.singleCopyClashes, clash),
  }
}
// One payload type that Apple allows only once on the device and that two or
// more assigned profiles carry.
function clash(item: unknown) {
  const c = object(item, ['payloadType', 'sources'])
  const sources = array(c.sources, (value) => {
    const s = object(value, ['kind', 'id', 'identifier', 'name'])
    return {
      kind: code(s.kind, ['profile'] as const),
      id: uuid(s.id),
      identifier: text(s.identifier),
      name: s.name === null ? null : text(s.name),
    }
  })
  if (sources.length < 2) invalid()
  return { payloadType: text(c.payloadType), sources }
}
function overlap(item: unknown) {
  const o = object(item, ['setting', 'sources'])
  const sources = array(o.sources, overlapSource)
  if (sources.length < 2) invalid()
  return { setting: text(o.setting), sources }
}
function overlapSource(value: unknown) {
  const s = object(value, ['kind', 'id', 'identifier', 'name', 'type', 'key'])
  return {
    kind: code(s.kind, ['profile', 'declaration'] as const),
    id: uuid(s.id),
    identifier: text(s.identifier),
    name: s.name === null ? null : text(s.name),
    type: text(s.type),
    key: text(s.key),
  }
}
export type SettingOverlapSource = ReturnType<typeof overlapSource>
export type SingleCopyClash = ReturnType<typeof clash>
export type SingleCopyClashSource = SingleCopyClash['sources'][number]
export type MDMConfigurationData = ReturnType<typeof parseMDMConfiguration>

// The warning for a payload being assigned to groups: the members whose
// assigned payloads already set a setting it sets, and how complete the
// comparison is. Key names only, never a value.
export function parseGroupSettingOverlaps(value: unknown) {
  const v = object(
    value,
    [
      'payload',
      'comparison',
      'members',
      'checked',
      'unmatched',
      'agentless',
      'held',
      'uncomparable',
      'truncated',
      'pending',
      'affected',
    ],
    ['layerIdentityOverlaps', 'fleetClaims'],
  )
  const p = object(v.payload, ['kind', 'id', 'identifier', 'name'])
  return {
    payload: {
      kind: code(p.kind, ['profile', 'declaration'] as const),
      id: uuid(p.id),
      identifier: text(p.identifier),
      name: p.name === null ? null : text(p.name),
    },
    comparison: code(v.comparison, ['full', 'partial', 'none'] as const),
    members: integer(v.members),
    checked: integer(v.checked),
    unmatched: integer(v.unmatched),
    agentless: integer(v.agentless),
    held: integer(v.held),
    uncomparable: integer(v.uncomparable),
    truncated: boolean(v.truncated),
    pending: boolean(v.pending),
    ...(Object.hasOwn(v, 'layerIdentityOverlaps')
      ? {
          layerIdentityOverlaps: array(v.layerIdentityOverlaps, (item) => {
            const row = object(item, [
              'enrolmentId',
              'key',
              'assignmentId',
              'assignmentRevision',
              'otherAssignmentId',
              'otherRevision',
              'otherSelector',
              'outcome',
            ])
            return {
              enrolmentId: uuid(row.enrolmentId),
              key: text(row.key),
              assignmentId: uuid(row.assignmentId),
              assignmentRevision: integer(row.assignmentRevision, 1),
              otherAssignmentId: uuid(row.otherAssignmentId),
              otherRevision: integer(row.otherRevision, 1),
              otherSelector: code(row.otherSelector, [
                'device',
                'group',
                'all-devices',
              ] as const),
              outcome: code(row.outcome, [
                'selected',
                'suppressed',
                'conflict',
              ] as const),
            }
          }),
        }
      : {}),
    ...(Object.hasOwn(v, 'fleetClaims')
      ? {
          fleetClaims: array(v.fleetClaims, (item) => {
            const row = object(item, [
              'enrolmentId',
              'key',
              'assignmentId',
              'revision',
            ])
            return {
              enrolmentId: uuid(row.enrolmentId),
              key: text(row.key),
              assignmentId: uuid(row.assignmentId),
              revision: integer(row.revision, 1),
            }
          }),
        }
      : {}),
    affected: array(v.affected, (item) => {
      const a = object(item, ['enrolmentId', 'overlaps', 'singleCopyClashes'])
      return {
        enrolmentId: uuid(a.enrolmentId),
        overlaps: array(a.overlaps, overlap),
        singleCopyClashes: array(a.singleCopyClashes, clash),
      }
    }),
  }
}
export type GroupSettingOverlaps = ReturnType<typeof parseGroupSettingOverlaps>
