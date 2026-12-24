import cohortLimits from '../../../../api/cohort-limits.v1.json' with { type: 'json' }
import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/session-elevation'
import {
  preview as previewCohort,
  type DeadlineAcknowledgement,
  type DeadlineExtension,
} from '../mdm-cohorts/cohort-api'
import type { LibraryItem } from './builder-client'
import { cohortKind } from './library-presentation'

const path = '/api/v1/mdm/configuration-withdrawals'
const targetKinds = ['direct', 'layer', 'cohort'] as const
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u

type TargetKind = (typeof targetKinds)[number]
export type WithdrawalCounts = Readonly<Record<TargetKind, number>>

type ConfigurationReference =
  { readonly declarationId: string } | { readonly payloadIdentifier: string }

export type PreparedWithdrawal = {
  readonly reference: ConfigurationReference
  readonly devices: number
  readonly targets: WithdrawalCounts
} & (
  | { readonly kind: 'empty' }
  | {
      readonly kind: 'ready'
      readonly previewId: string
      readonly setToken: string
      readonly idempotencyKey: string
      readonly deadlines: {
        readonly extensions: readonly DeadlineExtension[]
        readonly fingerprint: string
      } | null
    }
)

export type WithdrawalSubmission = {
  readonly prepared: Extract<PreparedWithdrawal, { kind: 'ready' }>
  readonly deadlineAcknowledgements: readonly DeadlineAcknowledgement[]
}

export type WithdrawalTarget = {
  readonly kind: TargetKind
  readonly targetId: string
  readonly workloadId?: string
}

export type WithdrawalReceipt = {
  readonly devices: number
  readonly counts: WithdrawalCounts
  readonly targets: readonly WithdrawalTarget[] | null
  readonly withdrawnAt: string
}

function invalid(): never {
  throw ConsoleAPIError.invalidResponse()
}

function record(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    return invalid()
  return value as Record<string, unknown>
}

function count(value: unknown): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0)
    return invalid()
  return value
}

function counts(value: unknown): WithdrawalCounts {
  const r = record(value)
  return {
    direct: count(r.direct),
    layer: count(r.layer),
    cohort: count(r.cohort),
  }
}

function checkReference(
  r: Record<string, unknown>,
  reference: ConfigurationReference,
) {
  if ('declarationId' in reference) {
    if (
      r.configurationKind !== 'declaration' ||
      r.configuration !== reference.declarationId
    )
      invalid()
  } else if (
    r.configurationKind !== 'profile' ||
    r.configuration !== reference.payloadIdentifier
  ) {
    invalid()
  }
}

function targetRows(
  value: unknown,
  expected: WithdrawalCounts,
): WithdrawalTarget[] | null {
  if (value === undefined) return null
  if (!Array.isArray(value)) return invalid()
  const rows: WithdrawalTarget[] = []
  const actual = { direct: 0, layer: 0, cohort: 0 }
  const seen = new Set<string>()
  for (const raw of value) {
    const r = record(raw)
    const { kind, targetId, workloadId } = r
    if (kind !== 'direct' && kind !== 'layer' && kind !== 'cohort')
      return invalid()
    if (typeof targetId !== 'string' || !uuid.test(targetId)) return invalid()
    if (kind === 'cohort') {
      if (typeof workloadId !== 'string' || !uuid.test(workloadId))
        return invalid()
    } else if (workloadId !== undefined) return invalid()
    const key = `${kind}/${targetId}/${workloadId ?? ''}`
    if (seen.has(key)) return invalid()
    seen.add(key)
    actual[kind] += 1
    rows.push({
      kind,
      targetId,
      ...(typeof workloadId === 'string' ? { workloadId } : {}),
    })
  }
  if (targetKinds.some((kind) => actual[kind] !== expected[kind]))
    return invalid()
  return rows
}

function localDeadline(value: unknown): value is string {
  if (
    typeof value !== 'string' ||
    !/^(?!0000)\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/u.test(value)
  )
    return false
  const utc = new Date(`${value}Z`)
  return Number.isFinite(utc.valueOf()) && utc.toISOString() === `${value}.000Z`
}

function parseExtensions(value: unknown): DeadlineExtension[] {
  if (
    !Array.isArray(value) ||
    value.length > cohortLimits.targets * cohortLimits.workloads
  )
    return invalid()
  const seen = new Set<string>()
  return value.map((raw: unknown) => {
    const r = record(raw)
    const { enrolmentId, version, beforeDeadline, afterDeadline } = r
    if (
      Object.keys(r).length !== 4 ||
      typeof enrolmentId !== 'string' ||
      !uuid.test(enrolmentId) ||
      enrolmentId === '00000000-0000-0000-0000-000000000000' ||
      typeof version !== 'string' ||
      !/^(0|[1-9]\d*)(\.(0|[1-9]\d*))*$/u.test(version) ||
      version.endsWith('.0') ||
      !localDeadline(beforeDeadline) ||
      !localDeadline(afterDeadline) ||
      afterDeadline <= beforeDeadline
    )
      return invalid()
    const key = `${enrolmentId}/${version}`
    if (seen.has(key)) return invalid()
    seen.add(key)
    return { enrolmentId, version, beforeDeadline, afterDeadline }
  })
}

async function deadlineFingerprint(
  declarationId: string,
  previewId: string,
  setToken: string,
) {
  // Match cohort.WithdrawalDeadlineFingerprint. Every value here is ASCII:
  // only declarations carry deadlines, and the IDs and token are validated.
  // Bind the approval before showing Confirm, without a speculative POST.
  const body = JSON.stringify({
    Operation: 'configuration-withdrawal',
    Kind: 'declaration',
    Reference: declarationId,
    PreviewID: previewId,
    SetToken: setToken,
  })
  const bytes = new TextEncoder().encode(
    `brewmdm.update-deadline-mutation/v1\0${body}`,
  )
  const hash = await crypto.subtle.digest('SHA-256', bytes)
  return Array.from(new Uint8Array(hash), (byte) =>
    byte.toString(16).padStart(2, '0'),
  ).join('')
}

async function request(url: string, mutation?: { body: unknown; key: string }) {
  const csrf = readCSRFCookie(document.cookie)
  if (!csrf) throw ConsoleAPIError.fromHTTPStatus(401)
  const response = await fetch(url, {
    method: mutation ? 'POST' : 'GET',
    credentials: 'same-origin',
    redirect: 'error',
    cache: 'no-store',
    headers: {
      'X-CSRF-Token': csrf,
      ...(mutation
        ? {
            'Content-Type': 'application/json',
            'Idempotency-Key': mutation.key,
          }
        : {}),
    },
    ...(mutation ? { body: JSON.stringify(mutation.body) } : {}),
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  return record(await response.json())
}

export async function prepareWithdrawal(
  item: LibraryItem,
): Promise<PreparedWithdrawal> {
  const reference: ConfigurationReference =
    item.kind === 'declaration'
      ? { declarationId: item.id }
      : { payloadIdentifier: item.identifier }
  const query = new URLSearchParams(Object.entries(reference))
  const r = await request(`${path}/preview?${query.toString()}`)
  checkReference(r, reference)
  const devices = count(r.devices)
  const targets = counts(r.targets)
  const { setToken } = r
  if (typeof setToken !== 'string' || !/^[0-9a-f]{64}$/u.test(setToken))
    return invalid()
  const extensions = parseExtensions(r.updateDeadlines)
  const empty = targetKinds.every((kind) => targets[kind] === 0)
  const declarationId =
    'declarationId' in reference ? reference.declarationId : ''
  if (extensions.length > 0 && (empty || !uuid.test(declarationId)))
    return invalid()
  if (empty) return { kind: 'empty', reference, devices, targets }

  // A single role is an admitted cohort selector without a group. This
  // preview only supplies the source snapshot: never publish it or use its
  // proposed targets. Withdrawal uses the exact set token from the read above.
  const bound = await previewCohort([
    {
      id: crypto.randomUUID(),
      sourceId: item.id,
      kind: cohortKind(item.kind, item.type ?? ''),
      revision: '',
      roles: ['server'],
      includeGroups: [],
      excludeGroups: [],
      exceptions: {},
    },
  ])
  if (!uuid.test(bound.id)) return invalid()
  return {
    kind: 'ready',
    reference,
    devices,
    targets,
    setToken,
    previewId: bound.id,
    idempotencyKey: crypto.randomUUID(),
    deadlines:
      extensions.length === 0
        ? null
        : {
            extensions,
            fingerprint: await deadlineFingerprint(
              declarationId,
              bound.id,
              setToken,
            ),
          },
  }
}

export async function confirmWithdrawal({
  prepared,
  deadlineAcknowledgements,
}: WithdrawalSubmission): Promise<WithdrawalReceipt> {
  const r = await request(path, {
    key: prepared.idempotencyKey,
    body: {
      ...prepared.reference,
      previewId: prepared.previewId,
      setToken: prepared.setToken,
      ...(deadlineAcknowledgements.length === 0
        ? {}
        : { deadlineAcknowledgements }),
    },
  })
  checkReference(r, prepared.reference)
  const devices = count(r.previewedDevices)
  const withdrawn = counts(r.withdrawn)
  if (
    r.previewId !== prepared.previewId ||
    devices !== prepared.devices ||
    targetKinds.some((kind) => withdrawn[kind] !== prepared.targets[kind]) ||
    typeof r.withdrawnAt !== 'string' ||
    !Number.isFinite(Date.parse(r.withdrawnAt))
  )
    return invalid()
  return {
    devices,
    counts: withdrawn,
    targets: targetRows(r.targetOutcomes, withdrawn),
    withdrawnAt: r.withdrawnAt,
  }
}
