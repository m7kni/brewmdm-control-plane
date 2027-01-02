import limits from '../../../../api/cohort-limits.v1.json' with { type: 'json' }
import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

// An include-only target returned by the cohort choices read, not a group UUID.
export const allMacOSDevices = 'all-macos-devices'

export type Kind = 'profile' | 'declaration' | 'app' | 'update-policy'
export interface Workload {
  id: string
  kind: Kind
  revision: string
  sourceId: string
  roles: string[]
  includeGroups: string[]
  excludeGroups: string[]
  exceptions: Record<string, boolean>
}
export interface Choices {
  sources: {
    id: string
    kind: Kind
    name: string
    revisionId?: string
    updatedAt?: string
  }[]
  devices: {
    id: string
    name: string
    profile: { issuanceId: string; role: string; current: boolean }
  }[]
  groups: { id: string; name: string; memberCount: number | null }[]
  workloads: Workload[]
  complete: boolean
  asOf: string
}
export interface Counts {
  included: number
  excluded: number
  unknown: number
  conflicting: number
  add: number
  change: number
  withdraw: number
  unchanged: number
}
export interface Preview {
  sourceRevisionId?: string
  id: string
  asOf: string
  expiresAt: string
  total: number
  counts: Counts
  publishable: boolean
}
export interface DeadlineExtension {
  enrolmentId: string
  version: string
  beforeDeadline: string
  afterDeadline: string
}
export interface DeadlineAcknowledgement extends DeadlineExtension {
  reason: string
  mutationFingerprint: string
}
export interface Decision {
  deviceId: string
  enrolmentId: string
  authenticationGeneration: string
  workloadId: string
  kind: Kind
  class: 'included' | 'excluded' | 'unknown' | 'conflicting'
  delta: 'add' | 'change' | 'withdraw' | 'unchanged'
  previousRevision: string
  desiredRevision: string
  reasons: {
    code: string
    sourceId: string
    revision: string
    detail: string
  }[]
  sources: {
    kind: string
    id: string
    revision: string
    collectedAt: string
    acceptedAt: string
    freshness: string
  }[]
  observationReason?: string
  observationReportId?: string
  materialisationState?: string
  nativeId?: string
  delivery?: string
  observation: string
  withdrawalMeaning: string
  effectiveRevisionId?: string
  authorityId?: string
  authorityGeneration?: string
  authorityCurrent: boolean
  previousEffectiveRevisionId?: string
  previousAuthorityId?: string
  layer?: unknown
}
export interface Page {
  items: Decision[]
  nextCursor: string
  total: number
  asOf: string
  complete: boolean
}
export interface Publication {
  id: string
  previewId: string
  acceptedAt: string
  status: string
  asOf: string
  complete: boolean
  total: number
  materialised: number
  blocked: number
  superseded: number
  pending: number
  unchanged: number
  queued: number
  delivered: number
  deliveryUnknown: number
  deliveryFailed: number
  reconciledAt: string | null
  converged: number
  observed: number
  observationUnknown: number
}
const kinds: readonly string[] = [
  'profile',
  'declaration',
  'app',
  'update-policy',
]
const classes: readonly string[] = [
  'included',
  'excluded',
  'unknown',
  'conflicting',
]
const deltas: readonly string[] = ['add', 'change', 'withdraw', 'unchanged']
function object(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  return value as Record<string, unknown>
}
function text(value: unknown): value is string {
  return typeof value === 'string' && value.length <= limits.reasonUtf8Bytes
}
function timestamp(value: unknown): value is string {
  return typeof value === 'string' && Number.isFinite(Date.parse(value))
}
function count(value: unknown): value is number {
  return (
    Number.isSafeInteger(value) &&
    (value as number) >= 0 &&
    (value as number) <= limits.targets * limits.workloads
  )
}
function list(value: unknown, bound: number): value is unknown[] {
  return Array.isArray(value) && value.length <= bound
}
function fail(): never {
  throw ConsoleAPIError.invalidResponse()
}
export function parsePreview(value: unknown): Preview {
  const p = object(value),
    c = object(p.counts)
  if (
    !text(p.id) ||
    (p.sourceRevisionId !== undefined && !text(p.sourceRevisionId)) ||
    !timestamp(p.asOf) ||
    !timestamp(p.expiresAt) ||
    Date.parse(p.expiresAt) <= Date.parse(p.asOf) ||
    !count(p.total) ||
    typeof p.publishable !== 'boolean'
  )
    return fail()
  for (const key of [...classes, ...deltas]) if (!count(c[key])) return fail()
  if (
    classes.reduce((sum, key) => sum + (c[key] as number), 0) !== p.total ||
    deltas.reduce((sum, key) => sum + (c[key] as number), 0) !== p.total ||
    p.publishable !== (c.unknown === 0 && c.conflicting === 0)
  )
    return fail()
  return p as unknown as Preview
}
export function parseChoices(value: unknown): Choices {
  const p = object(value)
  if (
    !timestamp(p.asOf) ||
    typeof p.complete !== 'boolean' ||
    !list(p.sources, limits.pageItems) ||
    !list(p.devices, limits.pageItems) ||
    !list(p.groups, limits.pageItems) ||
    !list(p.workloads, limits.workloads)
  )
    return fail()
  for (const v of p.sources) {
    const s = object(v)
    if (
      !text(s.id) ||
      !text(s.name) ||
      !kinds.includes(s.kind as string) ||
      (s.revisionId !== undefined && !text(s.revisionId)) ||
      (s.updatedAt !== undefined && !timestamp(s.updatedAt))
    )
      return fail()
  }
  for (const v of p.devices) {
    const d = object(v),
      role = object(d.profile)
    if (
      !text(d.id) ||
      !text(d.name) ||
      !text(role.issuanceId) ||
      !text(role.role) ||
      typeof role.current !== 'boolean'
    )
      return fail()
  }
  for (const v of p.groups) {
    const g = object(v)
    if (
      !text(g.id) ||
      !text(g.name) ||
      !(
        g.memberCount === null ||
        (typeof g.memberCount === 'number' &&
          Number.isSafeInteger(g.memberCount) &&
          g.memberCount >= 0)
      )
    )
      return fail()
  }
  return p as unknown as Choices
}
export function parsePage(value: unknown): Page {
  const p = object(value)
  if (
    !list(p.items, limits.pageItems) ||
    !text(p.nextCursor) ||
    p.nextCursor.length > limits.cursorUtf8Bytes ||
    !count(p.total) ||
    !timestamp(p.asOf) ||
    typeof p.complete !== 'boolean' ||
    p.complete !== (p.nextCursor === '')
  )
    return fail()
  for (const v of p.items) {
    const d = object(v)
    for (const key of [
      'deviceId',
      'enrolmentId',
      'authenticationGeneration',
      'workloadId',
      'previousRevision',
      'desiredRevision',
      'observation',
      'withdrawalMeaning',
    ])
      if (!text(d[key])) return fail()
    for (const key of [
      'effectiveRevisionId',
      'authorityId',
      'authorityGeneration',
      'previousEffectiveRevisionId',
      'previousAuthorityId',
    ])
      if (d[key] !== undefined && !text(d[key])) return fail()
    if (typeof d.authorityCurrent !== 'boolean') return fail()
    if (
      !classes.includes(d.class as string) ||
      !deltas.includes(d.delta as string) ||
      !kinds.includes(d.kind as string) ||
      !list(d.reasons, limits.responseBytes) ||
      !list(d.sources, limits.rules)
    )
      return fail()
    for (const reason of d.reasons) {
      const r = object(reason)
      for (const key of ['code', 'sourceId', 'revision', 'detail'])
        if (!text(r[key])) return fail()
    }
    for (const source of d.sources) {
      const s = object(source)
      if (
        !text(s.kind) ||
        !text(s.id) ||
        !text(s.revision) ||
        !timestamp(s.collectedAt) ||
        !timestamp(s.acceptedAt) ||
        !['current', 'unknown'].includes(s.freshness as string)
      )
        return fail()
    }
  }
  return p as unknown as Page
}
export function parsePublication(value: unknown): Publication {
  const p = object(value)
  if (
    !text(p.id) ||
    !text(p.previewId) ||
    !timestamp(p.acceptedAt) ||
    !text(p.status) ||
    !timestamp(p.asOf) ||
    typeof p.complete !== 'boolean'
  )
    return fail()
  for (const key of [
    'total',
    'materialised',
    'blocked',
    'superseded',
    'pending',
    'unchanged',
    'observed',
    'converged',
    'queued',
    'delivered',
    'deliveryUnknown',
    'deliveryFailed',
    'observationUnknown',
  ])
    if (!count(p[key])) return fail()
  if ((p.observed as number) + (p.observationUnknown as number) !== p.total)
    return fail()
  return p as unknown as Publication
}
async function request<T>(
  path: string,
  parse: (value: unknown) => T,
  body?: unknown,
  method = 'POST',
  resource = 'cohorts/',
): Promise<T> {
  const csrf = readCSRFCookie(document.cookie)
  if (!csrf) throw ConsoleAPIError.fromHTTPStatus(401)
  const response = await fetch(`/api/v1/mdm/${resource}${path}`, {
    method: body === undefined ? 'GET' : method,
    credentials: 'same-origin',
    redirect: 'error',
    cache: 'no-store',
    headers: {
      'X-CSRF-Token': csrf,
      ...(body === undefined
        ? {}
        : {
            'Content-Type': 'application/json',
            'Idempotency-Key': crypto.randomUUID(),
          }),
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  const raw = await response.text()
  if (new TextEncoder().encode(raw).length > limits.responseBytes) return fail()
  return parse(JSON.parse(raw) as unknown)
}
export const loadChoices = () => request('sources', parseChoices)
export const preview = (workloads: Workload[]) =>
  request('previews', parsePreview, { workloads })
export const previewPage = (id: string, cursor = '') =>
  request(
    `previews/${encodeURIComponent(id)}${cursor ? `?cursor=${encodeURIComponent(cursor)}` : ''}`,
    parsePage,
  )
export const publish = (id: string, overrideReason: string) =>
  request(`previews/${encodeURIComponent(id)}/publish`, parsePublication, {
    overrideReason,
  })
export function publishAcknowledged(
  id: string,
  deadlineAcknowledgements: readonly DeadlineAcknowledgement[],
) {
  const body = { overrideReason: '', deadlineAcknowledgements }
  if (
    new TextEncoder().encode(JSON.stringify(body)).length > limits.requestBytes
  )
    throw ConsoleAPIError.fromHTTPStatus(413)
  return request(
    `previews/${encodeURIComponent(id)}/publish`,
    parsePublication,
    body,
  )
}
export const publication = (id: string) =>
  request(`publications/${encodeURIComponent(id)}`, parsePublication)
export const reconcile = (id: string) =>
  request(
    `publications/${encodeURIComponent(id)}/reconcile`,
    parsePublication,
    {},
  )
export const annotate = (id: string, role: string) =>
  request(
    `profile-roles/${encodeURIComponent(id)}`,
    (value) => {
      if (object(value).status !== 'annotated') return fail()
      return true
    },
    { role },
    'PUT',
  )

export const publicationPage = (id: string, cursor = '') =>
  request(
    `publications/${encodeURIComponent(id)}/targets${cursor ? `?cursor=${encodeURIComponent(cursor)}` : ''}`,
    parsePage,
  )

export interface DraftImpact {
  targets: {
    id: string
    delta: Decision['delta']
    reason: string
    overlaps: string[]
  }[]
  partial: boolean
}

export function draftImpact(
  workload: Workload,
  draft: {
    identifier: string
    payloadType: string
    keys: string[]
    changed: boolean
  },
) {
  return request(
    'previews',
    (value): DraftImpact => {
      const result = object(value)
      if (
        !list(result.targets, limits.targets) ||
        typeof result.partial !== 'boolean'
      )
        return fail()
      const seen = new Set<string>()
      for (const target of result.targets) {
        const row = object(target)
        if (
          !text(row.id) ||
          !row.id ||
          seen.has(row.id) ||
          !text(row.delta) ||
          !deltas.includes(row.delta) ||
          !text(row.reason) ||
          !list(row.overlaps, limits.targets) ||
          !row.overlaps.every(text)
        )
          return fail()
        seen.add(row.id)
      }
      return result as unknown as DraftImpact
    },
    { workloads: [workload], draft },
  )
}

export type RolloutProgression = 'approval' | 'scheduled'
export interface Rollout {
  id: string
  configurationId: string
  configurationName: string
  kind: 'profile' | 'declaration'
  status: 'monitoring' | 'approval-needed' | 'halted' | 'expanded'
  progression: RolloutProgression
  advanceAfter: string
  pilotPublicationId: string
  finalPublicationId?: string
  haltReason?: 'failure-rate' | 'scope-changed' | 'authority-lost'
}

export interface RolloutTarget {
  deviceId: string
  enrolmentId: string
  name: string
  stage: 'canary' | 'expansion'
  status: 'waiting' | 'applied' | 'failed'
}

export interface RolloutRequest {
  pilotPreviewId: string
  finalPreviewId: string
  waitMinutes: number
  maximumFailurePercent: number
  progression: RolloutProgression
}

function parseRollout(value: unknown): Rollout {
  const item = object(value)
  if (
    !text(item.id) ||
    !text(item.configurationId) ||
    !text(item.configurationName) ||
    !text(item.pilotPublicationId) ||
    !timestamp(item.advanceAfter) ||
    (item.kind !== 'profile' && item.kind !== 'declaration') ||
    (item.progression !== 'approval' && item.progression !== 'scheduled') ||
    !['monitoring', 'approval-needed', 'halted', 'expanded'].some(
      (status) => status === item.status,
    ) ||
    (item.finalPublicationId !== undefined && !text(item.finalPublicationId)) ||
    (item.haltReason !== undefined &&
      !['failure-rate', 'scope-changed', 'authority-lost'].some(
        (reason) => reason === item.haltReason,
      ))
  )
    return fail()
  return item as unknown as Rollout
}

function parseRolloutPage(value: unknown) {
  const page = object(value)
  if (
    !list(page.items, limits.pageItems) ||
    !Number.isSafeInteger(page.haltedCount) ||
    (page.haltedCount as number) < 0 ||
    typeof page.truncated !== 'boolean'
  )
    return fail()
  return {
    items: page.items.map(parseRollout),
    haltedCount: page.haltedCount as number,
    truncated: page.truncated,
  }
}

function parseRolloutView(
  value: unknown,
): Rollout & { targets: RolloutTarget[] } {
  const view = object(value)
  const rollout = parseRollout(view)
  if (!list(view.targets, limits.targets * 2)) return fail()
  const targets = view.targets.map((entry) => {
    const item = object(entry)
    if (
      !text(item.deviceId) ||
      !text(item.enrolmentId) ||
      !text(item.name) ||
      (item.stage !== 'canary' && item.stage !== 'expansion') ||
      (item.status !== 'waiting' &&
        item.status !== 'applied' &&
        item.status !== 'failed')
    )
      return fail()
    return item as unknown as RolloutTarget
  })
  return { ...rollout, targets }
}

const rolloutResource = 'configuration-rollouts'
export const listRollouts = (halted: boolean) =>
  request(
    halted ? '?status=halted' : '',
    parseRolloutPage,
    undefined,
    'GET',
    rolloutResource,
  )
export const readRollout = (id: string) =>
  request(
    `/${encodeURIComponent(id)}`,
    parseRolloutView,
    undefined,
    'GET',
    rolloutResource,
  )
export const startRollout = (input: RolloutRequest) =>
  request('', parseRollout, input, 'POST', rolloutResource)
export const approveRollout = (id: string) =>
  request(
    `/${encodeURIComponent(id)}/approve`,
    parseRollout,
    {},
    'POST',
    rolloutResource,
  )
