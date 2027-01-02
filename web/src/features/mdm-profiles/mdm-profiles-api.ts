import {
  consolePollHeaders,
  type ConsoleReadOptions,
} from '../../lib/console-poll.ts'
import adminLimits from '../../../../api/admin-api-limits.v1.json' with { type: 'json' }
import { ConsoleAPIError } from '../../lib/console-api-error'
import { parseOwnership, type CodeOwnership } from '../code-ownership/ownership'
import {
  parseProfileDeliveryIssue as decodeProfileDeliveryIssue,
  type ProfileDeliveryIssue,
} from '../mdm-configuration/parser'
import {
  baselineDescriptors,
  type BaselineKind,
  type BaselinePayload,
} from './baseline-form'
import {
  customPreferenceValues,
  type CustomPreferenceIdentity,
  type CustomPreferenceValueTypes,
} from './custom-preference-form'
import {
  profileBaselineBytes,
  profileBaselineDescriptors,
  type ProfileBaselineIdentity,
  type ProfileBaselineKind,
} from './profile-baseline-form'
import {
  isProfileRejectionReason,
  type ProfileRejectionReason,
} from './profile-refusal'
import type {
  SystemExtensionsEditorDocument,
  SystemExtensionsEditorSaveRequest,
} from './SystemExtensionsEditor'
import {
  systemExtensionsPayloadType,
  type SystemExtensionsEditorSchema,
  type SystemExtensionsEditorField,
} from './sysext-form'
import {
  fileVaultEditableFields,
  type FileVaultEditorSchema,
  type FileVaultEditorField,
  type FileVaultInputKey,
} from './filevault-form'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export interface MDMProfileDelivery {
  readonly id: string | null
  readonly profileId: string | null
  readonly profileIdentifier: string
  readonly profileUuid: string | null
  readonly displayName: string
  readonly payloadTypes: readonly string[]
  readonly commandUuid: string | null
  readonly source:
    | 'raw_upload'
    | 'editor_pppc'
    | 'editor_filevault'
    | 'editor_sysext'
    | 'layer_compiled'
    | 'patcher_publication'
  readonly requestedAt: string
  readonly state?: string
  readonly status?: string
  readonly sentAt?: string
  readonly downloadAvailable?: true
  readonly downloadEvidence?: 'declarative-fetch'
  readonly resultReceivedAt?: string
  readonly assignmentId?: string
  readonly generation?: number
  readonly selectedRoute?: 'imperative' | 'declarative'
  readonly transitionState?: string
  readonly declarationId?: string
  readonly effectiveProfileId?: string
  readonly effectiveRoute?: 'imperative' | 'declarative'
  readonly documentId?: string
  readonly layerAssignmentId?: string
  readonly layerRevision?: number
  readonly layerConflict?: MDMProfileLayerConflict
  readonly rejectionReason?: ProfileRejectionReason
}

export interface MDMProfileLayerConflict {
  readonly key: string
  readonly claimants: readonly ReturnType<typeof parseLayerClaimant>[]
}

function csrf(): string {
  const value = readCSRFCookie(document.cookie)
  if (!value) throw ConsoleAPIError.fromHTTPStatus(401)
  return value
}

function mutationHeaders(key: string): Record<string, string> {
  return {
    'Content-Type': 'application/json',
    'X-CSRF-Token': csrf(),
    Origin: window.location.origin,
    'Sec-Fetch-Site': 'same-origin',
    'Sec-Fetch-Mode': 'cors',
    'Idempotency-Key': key,
  }
}

function readHeaders(): Record<string, string> {
  return {
    'X-CSRF-Token': csrf(),
    'Sec-Fetch-Site': 'same-origin',
    'Sec-Fetch-Mode': 'cors',
  }
}

function layerInteger(value: unknown, minimum = 1): number {
  if (
    typeof value !== 'number' ||
    !Number.isSafeInteger(value) ||
    value < minimum
  )
    throw ConsoleAPIError.invalidResponse()
  return value
}

function parseLayerClaimant(value: unknown) {
  const claimant = object(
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
  const { assignmentId, authoringKind, selectorKind, selectorId } = claimant
  if (
    !isUUID(assignmentId) ||
    typeof authoringKind !== 'string' ||
    !authoringKind.trim() ||
    (selectorKind !== 'device' &&
      selectorKind !== 'group' &&
      selectorKind !== 'all-devices') ||
    !isUUID(selectorId)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    assignmentId,
    revision: layerInteger(claimant.revision),
    authoringKind,
    selectorKind,
    selectorId,
    selectorRevision:
      claimant.selectorRevision === null
        ? null
        : layerInteger(claimant.selectorRevision),
    groupPriority:
      claimant.groupPriority === null
        ? null
        : layerInteger(claimant.groupPriority, Number.MIN_SAFE_INTEGER),
    ...(Object.hasOwn(claimant, 'groupPriorityRevision')
      ? { groupPriorityRevision: layerInteger(claimant.groupPriorityRevision) }
      : {}),
  }
}

function parseLayerConflict(value: unknown): MDMProfileLayerConflict {
  const { key, claimants } = object(value, ['key', 'claimants'])
  if (typeof key !== 'string' || !key.trim() || !Array.isArray(claimants))
    throw ConsoleAPIError.invalidResponse()
  return { key, claimants: claimants.map(parseLayerClaimant) }
}

function isDeliveryTimestamp(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^\d{4}-\d\d-\d\dT/u.test(value) &&
    Number.isFinite(Date.parse(value))
  )
}

function parseRejectionReason(state: unknown, reason: unknown) {
  if (state === 'rejected' && isProfileRejectionReason(reason)) return reason
  if (state !== 'rejected' && reason === undefined) return undefined
  throw ConsoleAPIError.invalidResponse()
}

function parseDelivery(value: unknown): MDMProfileDelivery {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const record = value as Record<string, unknown>
  const absentFileVault =
    record.source === 'editor_filevault' &&
    record.profileId === null &&
    record.profileUuid === null &&
    isUUID(record.documentId) &&
    isUUID(record.layerAssignmentId) &&
    Number.isSafeInteger(record.layerRevision) &&
    Number(record.layerRevision) > 0 &&
    record.id === null &&
    record.commandUuid === null &&
    Array.isArray(record.payloadTypes) &&
    record.payloadTypes.length === 0
  const required = [
    'id',
    'profileId',
    'profileIdentifier',
    'profileUuid',
    'displayName',
    'commandUuid',
    'source',
    'requestedAt',
  ]
  if (
    Object.keys(record).some(
      (key) =>
        ![
          ...required,
          'payloadTypes',
          'state',
          'status',
          'sentAt',
          'downloadAvailable',
          'downloadEvidence',
          'resultReceivedAt',
          'assignmentId',
          'generation',
          'selectedRoute',
          'transitionState',
          'declarationId',
          'effectiveProfileId',
          'effectiveRoute',
          'documentId',
          'layerAssignmentId',
          'layerRevision',
          'layerConflict',
          'rejectionReason',
        ].includes(key),
    ) ||
    required.some(
      (key) =>
        ![
          'id',
          'commandUuid',
          ...(absentFileVault ? ['profileId', 'profileUuid'] : []),
        ].includes(key) && typeof record[key] !== 'string',
    ) ||
    (record.id !== null && !isUUID(record.id)) ||
    (record.commandUuid !== null && !isUUID(record.commandUuid)) ||
    (!absentFileVault &&
      (!isUUID(record.profileId) || !isUUID(record.profileUuid))) ||
    (record.layerAssignmentId !== undefined &&
      !isUUID(record.layerAssignmentId)) ||
    (record.layerRevision !== undefined &&
      (!Number.isSafeInteger(record.layerRevision) ||
        Number(record.layerRevision) < 1)) ||
    (record.source !== 'raw_upload' &&
      record.source !== 'editor_pppc' &&
      record.source !== 'editor_filevault' &&
      record.source !== 'editor_sysext' &&
      record.source !== 'layer_compiled' &&
      record.source !== 'patcher_publication') ||
    !Array.isArray(record.payloadTypes) ||
    !record.payloadTypes.every((item) => typeof item === 'string') ||
    (record.state !== undefined && typeof record.state !== 'string') ||
    (record.status !== undefined && typeof record.status !== 'string') ||
    (record.sentAt !== undefined && !isDeliveryTimestamp(record.sentAt)) ||
    (record.downloadEvidence !== undefined &&
      (record.downloadEvidence !== 'declarative-fetch' ||
        record.downloadAvailable !== true ||
        !isNonzeroUUID(record.profileId) ||
        !isNonzeroUUID(record.profileUuid))) ||
    (record.downloadAvailable !== undefined &&
      (record.downloadAvailable !== true ||
        (record.sentAt === undefined &&
          record.downloadEvidence !== 'declarative-fetch') ||
        !isNonzeroUUID(record.id))) ||
    (record.resultReceivedAt !== undefined &&
      (!isDeliveryTimestamp(record.resultReceivedAt) ||
        record.status === undefined)) ||
    (record.assignmentId !== undefined && !isUUID(record.assignmentId)) ||
    (record.generation !== undefined &&
      (!Number.isSafeInteger(record.generation) ||
        Number(record.generation) < 1)) ||
    (record.documentId !== undefined && !isUUID(record.documentId)) ||
    (record.selectedRoute !== undefined &&
      record.selectedRoute !== 'imperative' &&
      record.selectedRoute !== 'declarative') ||
    (record.transitionState !== undefined &&
      typeof record.transitionState !== 'string') ||
    (record.declarationId !== undefined && !isUUID(record.declarationId)) ||
    (record.effectiveProfileId !== undefined &&
      !isUUID(record.effectiveProfileId)) ||
    (record.effectiveRoute !== undefined &&
      record.effectiveRoute !== 'imperative' &&
      record.effectiveRoute !== 'declarative')
  )
    throw ConsoleAPIError.invalidResponse()
  const rejectionReason = parseRejectionReason(
    record.state,
    record.rejectionReason,
  )
  return {
    ...(rejectionReason === undefined ? {} : { rejectionReason }),
    id: record.id as string | null,
    profileId: record.profileId as string | null,
    profileIdentifier: record.profileIdentifier as string,
    profileUuid: record.profileUuid as string | null,
    displayName: record.displayName as string,
    payloadTypes: record.payloadTypes as string[],
    commandUuid: record.commandUuid as string | null,
    source: record.source as MDMProfileDelivery['source'],
    requestedAt: record.requestedAt as string,
    state: record.state as string | undefined,
    status: record.status as string | undefined,
    ...(record.sentAt === undefined ? {} : { sentAt: record.sentAt }),
    ...(record.downloadAvailable === true ? { downloadAvailable: true } : {}),
    ...(record.downloadEvidence === 'declarative-fetch'
      ? { downloadEvidence: 'declarative-fetch' }
      : {}),
    ...(record.resultReceivedAt === undefined
      ? {}
      : { resultReceivedAt: record.resultReceivedAt }),
    assignmentId: record.assignmentId as string | undefined,
    generation: record.generation as number | undefined,
    selectedRoute: record.selectedRoute as
      'imperative' | 'declarative' | undefined,
    transitionState: record.transitionState as string | undefined,
    declarationId: record.declarationId as string | undefined,
    effectiveProfileId: record.effectiveProfileId as string | undefined,
    effectiveRoute: record.effectiveRoute as
      'imperative' | 'declarative' | undefined,
    documentId: record.documentId as string | undefined,
    layerAssignmentId: record.layerAssignmentId as string | undefined,
    layerRevision: record.layerRevision as number | undefined,
    ...(Object.hasOwn(record, 'layerConflict')
      ? { layerConflict: parseLayerConflict(record.layerConflict) }
      : {}),
  }
}

export interface FileVaultAnomalies {
  readonly deviceChannelId: string
  readonly heldCount: number
  readonly anomalyAuditIds: readonly string[]
}
export async function getFileVaultAnomalies(
  enrolmentId: string,
): Promise<FileVaultAnomalies> {
  const response = await fetch(
    `/api/v1/mdm/filevault/enrolments/${encodeURIComponent(enrolmentId)}/anomalies`,
    { headers: readHeaders(), credentials: 'same-origin', redirect: 'error' },
  )
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 200) throw ConsoleAPIError.invalidResponse()
  const data: unknown = await response.json()
  if (data === null || typeof data !== 'object' || Array.isArray(data))
    throw ConsoleAPIError.invalidResponse()
  const item = data as Record<string, unknown>
  if (
    typeof item.deviceChannelId !== 'string' ||
    item.deviceChannelId.length === 0 ||
    !Number.isSafeInteger(item.heldCount) ||
    Number(item.heldCount) < 0 ||
    !Array.isArray(item.anomalyAuditIds) ||
    !item.anomalyAuditIds.every(isUUID)
  )
    throw ConsoleAPIError.invalidResponse()
  return item as unknown as FileVaultAnomalies
}
// Anomaly resolution has a held-count precondition, not an idempotency-key
// receipt. Do not imply retries are replay-safe by sending an ignored key.
function resolutionHeaders(): Record<string, string> {
  return {
    'Content-Type': 'application/json',
    'X-CSRF-Token': csrf(),
    Origin: window.location.origin,
    'Sec-Fetch-Site': 'same-origin',
    'Sec-Fetch-Mode': 'cors',
  }
}
export async function resolveFileVaultAnomaly(
  deviceChannelId: string,
  anomalyAuditId: string,
  heldCount: number,
): Promise<void> {
  const response = await fetch(
    `/api/v1/mdm/filevault/devices/${encodeURIComponent(deviceChannelId)}/anomalies/${encodeURIComponent(anomalyAuditId)}/resolve`,
    {
      method: 'POST',
      headers: resolutionHeaders(),
      credentials: 'same-origin',
      redirect: 'error',
      body: JSON.stringify({ heldCount }),
    },
  )
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 200) throw ConsoleAPIError.invalidResponse()
  const data: unknown = await response.json()
  if (data === null || typeof data !== 'object' || Array.isArray(data))
    throw ConsoleAPIError.invalidResponse()
  const item = data as Record<string, unknown>
  if (
    !Number.isSafeInteger(item.heldCount) ||
    !Number.isSafeInteger(item.openCount) ||
    !Number.isSafeInteger(item.shredded)
  )
    throw ConsoleAPIError.invalidResponse()
}
export interface FileVaultEditorDocument {
  readonly id: string
  readonly revisionId: string
  readonly profileId: string | null
  readonly enrolmentId: string
  readonly displayName: string
  readonly profileIdentifier: string
  readonly profileUuid: string
  readonly escrowUuid: string
  readonly certificateUuid: string | null
  readonly enableUuid?: string
  readonly escrowEpoch: number | null
  readonly payload: FileVaultEditorPayload
  /** Scheduled personal recovery key rotation interval; null is none. */
  readonly rotationIntervalMonths: number | null
}
export interface FileVaultEditorPayload {
  readonly mode: 'enforce' | 'escrow_only' | 'exclude'
  readonly location: string
  readonly deferForceAtUserLoginMaxBypassAttempts?: number
  readonly deferDontAskAtUserLogout?: boolean
  readonly showRecoveryKey?: boolean
}
export interface EditorCopy<T> {
  readonly name: string
  readonly identifier: string
  readonly payload: T
}

function fileVaultDocument(value: unknown): FileVaultEditorDocument {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const item = value as Record<string, unknown>
  const allowed = [
    'id',
    'revisionId',
    'profileId',
    'enrolmentId',
    'displayName',
    'profileIdentifier',
    'profileUuid',
    'escrowUuid',
    'certificateUuid',
    'enableUuid',
    'escrowEpoch',
    'payload',
    'rotationIntervalMonths',
  ]
  if (
    Object.keys(item).some((key) => !allowed.includes(key)) ||
    !Object.hasOwn(item, 'rotationIntervalMonths') ||
    (item.rotationIntervalMonths !== null &&
      !validFileVaultRotationInterval(item.rotationIntervalMonths))
  )
    throw ConsoleAPIError.invalidResponse()
  const input = parseFileVaultPayload(item.payload)
  if (
    (item.enableUuid !== undefined && !isUUID(item.enableUuid)) ||
    !isUUID(item.id) ||
    !isUUID(item.revisionId) ||
    (input.mode === 'exclude'
      ? item.profileId !== null ||
        item.certificateUuid !== null ||
        item.escrowEpoch !== null ||
        item.enableUuid !== undefined
      : !isUUID(item.profileId) ||
        !isUUID(item.certificateUuid) ||
        !Number.isSafeInteger(item.escrowEpoch) ||
        Number(item.escrowEpoch) < 1) ||
    !isUUID(item.enrolmentId) ||
    !isUUID(item.profileUuid) ||
    !isUUID(item.escrowUuid) ||
    typeof item.displayName !== 'string' ||
    typeof item.profileIdentifier !== 'string'
  )
    throw ConsoleAPIError.invalidResponse()
  return item as unknown as FileVaultEditorDocument
}

export function parseFileVaultPayload(
  payload: unknown,
): FileVaultEditorPayload {
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload))
    throw ConsoleAPIError.invalidResponse()
  const input = payload as Record<string, unknown>
  if (
    Object.keys(input).some(
      (key) =>
        ![
          'mode',
          'location',
          'deferForceAtUserLoginMaxBypassAttempts',
          'deferDontAskAtUserLogout',
          'showRecoveryKey',
        ].includes(key),
    ) ||
    (input.mode !== 'enforce' &&
      input.mode !== 'escrow_only' &&
      input.mode !== 'exclude') ||
    typeof input.location !== 'string' ||
    input.location.trim() === '' ||
    input.location.length > 256 ||
    (input.deferForceAtUserLoginMaxBypassAttempts !== undefined &&
      (!Number.isInteger(input.deferForceAtUserLoginMaxBypassAttempts) ||
        Number(input.deferForceAtUserLoginMaxBypassAttempts) < -1 ||
        Number(input.deferForceAtUserLoginMaxBypassAttempts) > 9999))
  )
    throw ConsoleAPIError.invalidResponse()
  if (
    (input.deferDontAskAtUserLogout !== undefined &&
      typeof input.deferDontAskAtUserLogout !== 'boolean') ||
    (input.showRecoveryKey !== undefined &&
      typeof input.showRecoveryKey !== 'boolean') ||
    (input.mode !== 'enforce' &&
      (input.deferForceAtUserLoginMaxBypassAttempts !== undefined ||
        input.deferDontAskAtUserLogout === true ||
        input.showRecoveryKey === true))
  )
    throw ConsoleAPIError.invalidResponse()
  return input as unknown as FileVaultEditorPayload
}
/** The interval bounds come from api/admin-api-limits.v1.json only. */
export const fileVaultRotationIntervalBounds = {
  minimum: adminLimits.fileVaultRotationIntervalMinimumMonths,
  maximum: adminLimits.fileVaultRotationIntervalMaximumMonths,
} as const

function validFileVaultRotationInterval(value: unknown): value is number {
  return (
    Number.isSafeInteger(value) &&
    Number(value) >= fileVaultRotationIntervalBounds.minimum &&
    Number(value) <= fileVaultRotationIntervalBounds.maximum
  )
}

export interface FileVaultRotationSchedule {
  readonly documentId: string
  readonly intervalMonths: number | null
}

// Setting the schedule is a plain PUT of the desired interval: it takes no
// Idempotency-Key (the route refuses one) because repeating it changes nothing.
export async function setFileVaultRotationSchedule(
  documentId: string,
  intervalMonths: number | null,
): Promise<FileVaultRotationSchedule> {
  if (
    intervalMonths !== null &&
    !validFileVaultRotationInterval(intervalMonths)
  )
    throw ConsoleAPIError.invalidResponse()
  const response = await fetch(
    `/api/v1/mdm/profile-editors/filevault/${encodeURIComponent(documentId)}/rotation-schedule`,
    {
      method: 'PUT',
      headers: resolutionHeaders(),
      credentials: 'same-origin',
      redirect: 'error',
      body: JSON.stringify(intervalMonths === null ? {} : { intervalMonths }),
    },
  )
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 200) throw ConsoleAPIError.invalidResponse()
  const data = object(await response.json(), ['documentId', 'intervalMonths'])
  if (data.documentId !== documentId || data.intervalMonths !== intervalMonths)
    throw ConsoleAPIError.invalidResponse()
  return data as unknown as FileVaultRotationSchedule
}

export async function getFileVaultEditorSchema(
  enrolmentId?: string,
): Promise<FileVaultEditorSchema> {
  const query =
    enrolmentId && enrolmentId.trim() !== ''
      ? `?enrolmentId=${encodeURIComponent(enrolmentId.trim())}`
      : ''
  const response = await fetch(
    `/api/v1/mdm/profile-editors/filevault/schema${query}`,
    { headers: readHeaders(), credentials: 'same-origin', redirect: 'error' },
  )
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 200) throw ConsoleAPIError.invalidResponse()
  return parseFileVaultEditorSchema(await response.json())
}

export function parseFileVaultEditorSchema(
  value: unknown,
): FileVaultEditorSchema {
  const record = object(
    value,
    ['appleRevision', 'payloadTypes', 'mode', 'fields'],
    ['target'],
  )
  const target =
    record.target === undefined
      ? undefined
      : object(record.target, [
          'OS',
          'OSVersion',
          'Channel',
          'Enrollment',
          'Scope',
        ])
  const payloadTypes = [
    'com.apple.security.pkcs1',
    'com.apple.security.FDERecoveryKeyEscrow',
    'com.apple.MCX.FileVault2',
  ]
  if (
    typeof record.appleRevision !== 'string' ||
    !/^[0-9a-f]{40}$/u.test(record.appleRevision) ||
    (target !== undefined &&
      (Object.values(target).some(
        (entry) => typeof entry !== 'string' || entry === '',
      ) ||
        target.OS !== 'macOS' ||
        target.Channel !== 'device' ||
        target.Scope !== 'system' ||
        target.Enrollment === 'user')) ||
    !strings(record.payloadTypes) ||
    record.payloadTypes.length !== payloadTypes.length ||
    !payloadTypes.every((name) =>
      (record.payloadTypes as string[]).includes(name),
    ) ||
    !strings(record.mode) ||
    record.mode.length !== 3 ||
    !['enforce', 'escrow_only', 'exclude'].every((mode) =>
      (record.mode as string[]).includes(mode),
    ) ||
    !Array.isArray(record.fields) ||
    record.fields.length !== Object.keys(fileVaultEditableFields).length
  )
    throw ConsoleAPIError.invalidResponse()
  const keys = new Set<string>()
  const fields = record.fields.map((value) => {
    const field = object(
      value,
      [
        'inputKey',
        'payloadType',
        'path',
        'wireKey',
        'title',
        'help',
        'valueType',
        'required',
        'support',
        'available',
      ],
      ['default', 'minimum', 'maximum', 'range', 'reason'],
    )
    if (
      typeof field.inputKey !== 'string' ||
      !Object.hasOwn(fileVaultEditableFields, field.inputKey) ||
      keys.has(field.inputKey)
    )
      throw ConsoleAPIError.invalidResponse()
    const expected =
      fileVaultEditableFields[field.inputKey as FileVaultInputKey]
    if (
      field.payloadType !== expected[0] ||
      field.path !== expected[1] ||
      field.wireKey !== expected[1] ||
      field.valueType !== expected[2] ||
      typeof field.title !== 'string' ||
      field.title.trim() === '' ||
      typeof field.help !== 'string' ||
      typeof field.required !== 'boolean' ||
      typeof field.available !== 'boolean' ||
      !Array.isArray(field.support) ||
      field.support.length === 0 ||
      ['default', 'minimum', 'maximum', 'reason'].some(
        (key) => field[key] !== undefined && typeof field[key] !== 'string',
      ) ||
      (!field.available &&
        (typeof field.reason !== 'string' || field.reason.trim() === '')) ||
      (field.range !== undefined &&
        (!strings(field.range) || field.range.length === 0)) ||
      ['minimum', 'maximum'].some(
        (key) =>
          field[key] !== undefined &&
          (field.valueType !== 'integer' ||
            !/^-?\d+$/u.test(field[key] as string) ||
            !Number.isSafeInteger(Number(field[key]))),
      ) ||
      (field.minimum !== undefined &&
        field.maximum !== undefined &&
        Number(field.minimum) > Number(field.maximum)) ||
      (field.default !== undefined &&
        ((field.valueType === 'boolean' &&
          !['true', 'false'].includes(field.default as string)) ||
          (field.valueType === 'integer' &&
            !Number.isSafeInteger(Number(field.default)))))
    )
      throw ConsoleAPIError.invalidResponse()
    keys.add(field.inputKey)
    return {
      ...field,
      support: field.support.map(parseSupport),
    } as unknown as FileVaultEditorField
  })
  return {
    ...record,
    ...(target === undefined ? {} : { target }),
    fields,
  } as unknown as FileVaultEditorSchema
}
export async function getFileVaultEditorDocument(
  id: string,
): Promise<FileVaultEditorDocument> {
  const response = await fetch(
    `/api/v1/mdm/profile-editors/filevault/${encodeURIComponent(id)}`,
    { headers: readHeaders(), credentials: 'same-origin', redirect: 'error' },
  )
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 200) throw ConsoleAPIError.invalidResponse()
  const data = object(await response.json(), ['document'])
  const document = fileVaultDocument(data.document)
  if (document.id !== id) throw ConsoleAPIError.invalidResponse()
  return document
}
export async function saveFileVaultEditor(
  input: {
    readonly documentId?: string
    readonly enrolmentId: string
    readonly displayName: string
    readonly profileIdentifier: string
    readonly payload: FileVaultEditorPayload
  },
  key: string,
): Promise<FileVaultEditorDocument> {
  const response = await fetch('/api/v1/mdm/profile-editors/filevault', {
    method: 'POST',
    headers: mutationHeaders(key),
    credentials: 'same-origin',
    redirect: 'error',
    body: JSON.stringify(input),
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 202) throw ConsoleAPIError.invalidResponse()
  const data = object(await response.json(), ['document', 'assignment'])
  const doc = fileVaultDocument(data.document)
  const assignment = parseDelivery(data.assignment)
  if (
    assignment.documentId !== doc.id ||
    assignment.profileId !== doc.profileId ||
    assignment.profileIdentifier !== doc.profileIdentifier ||
    assignment.source !== 'editor_filevault' ||
    doc.enrolmentId !== input.enrolmentId ||
    doc.profileIdentifier !== input.profileIdentifier ||
    doc.displayName !== input.displayName ||
    (input.documentId !== undefined && doc.id !== input.documentId) ||
    doc.payload.mode !== input.payload.mode ||
    doc.payload.location !== input.payload.location ||
    doc.payload.deferForceAtUserLoginMaxBypassAttempts !==
      input.payload.deferForceAtUserLoginMaxBypassAttempts ||
    (doc.payload.deferDontAskAtUserLogout ?? false) !==
      (input.payload.deferDontAskAtUserLogout ?? false) ||
    (doc.payload.showRecoveryKey ?? false) !==
      (input.payload.showRecoveryKey ?? false) ||
    (doc.payload.mode === 'exclude' && assignment.profileUuid !== null)
  )
    throw ConsoleAPIError.invalidResponse()
  return doc
}

// These parsers enforce the transport envelope and JSON shapes only. Target
// availability, allowed values and save authorization remain server-owned.
export function parseSystemExtensionsEditorSchema(
  value: unknown,
): SystemExtensionsEditorSchema {
  const record = object(
    value,
    ['appleRevision', 'payloadType', 'fields'],
    ['target'],
  )
  const target =
    record.target === undefined
      ? undefined
      : object(record.target, [
          'OS',
          'OSVersion',
          'Channel',
          'Enrollment',
          'Scope',
        ])
  if (
    typeof record.appleRevision !== 'string' ||
    !/^[0-9a-f]{40}$/u.test(record.appleRevision) ||
    record.payloadType !== systemExtensionsPayloadType ||
    (target !== undefined &&
      Object.values(target).some(
        (value) => typeof value !== 'string' || value === '',
      )) ||
    !Array.isArray(record.fields) ||
    record.fields.length === 0
  )
    throw ConsoleAPIError.invalidResponse()
  const paths = new Set<string>()
  const fields = record.fields.map((value) => {
    const field = object(
      value,
      [
        'path',
        'wireKey',
        'title',
        'help',
        'valueType',
        'required',
        'support',
        'available',
      ],
      ['default', 'range', 'arrayItem', 'reason'],
    )
    if (
      ['path', 'wireKey', 'title', 'help', 'valueType'].some(
        (key) => typeof field[key] !== 'string',
      ) ||
      !field.path ||
      !field.wireKey ||
      !['boolean', 'string', 'array', 'dictionary'].includes(
        field.valueType as string,
      ) ||
      typeof field.required !== 'boolean' ||
      typeof field.available !== 'boolean' ||
      !Array.isArray(field.support) ||
      ['default', 'arrayItem', 'reason'].some(
        (key) => field[key] !== undefined && typeof field[key] !== 'string',
      ) ||
      (field.range !== undefined && !strings(field.range)) ||
      (!field.available && !field.reason) ||
      paths.has(field.path as string)
    )
      throw ConsoleAPIError.invalidResponse()
    paths.add(field.path as string)
    return {
      ...field,
      support: field.support.map(parseSupport),
    } as unknown as SystemExtensionsEditorField
  })
  return {
    appleRevision: record.appleRevision,
    payloadType: record.payloadType,
    ...(target === undefined
      ? {}
      : {
          target: target as unknown as NonNullable<
            SystemExtensionsEditorSchema['target']
          >,
        }),
    fields,
  }
}

function parseSystemExtensionsDocument(
  value: unknown,
): SystemExtensionsEditorDocument {
  const record = object(
    value,
    [
      'id',
      'revisionId',
      'profileId',
      'enrolmentId',
      'profileIdentifier',
      'profileUuid',
      'payloadUuid',
      'displayName',
      'payload',
    ],
    ['revisions'],
  )
  if (
    [
      'id',
      'revisionId',
      'profileId',
      'enrolmentId',
      'profileUuid',
      'payloadUuid',
    ].some((key) => !isUUID(record[key])) ||
    ['profileIdentifier', 'displayName'].some(
      (key) => typeof record[key] !== 'string' || record[key] === '',
    )
  )
    throw ConsoleAPIError.invalidResponse()
  parseSystemExtensionsPayload(record.payload)
  if (record.revisions !== undefined) {
    if (!Array.isArray(record.revisions))
      throw ConsoleAPIError.invalidResponse()
    const ids = new Set<string>()
    for (const value of record.revisions) {
      const revision = object(value, [
        'id',
        'profileId',
        'displayName',
        'createdAt',
      ])
      if (
        !isUUID(revision.id) ||
        !isUUID(revision.profileId) ||
        typeof revision.displayName !== 'string' ||
        typeof revision.createdAt !== 'string' ||
        !Number.isFinite(Date.parse(revision.createdAt)) ||
        ids.has(revision.id)
      )
        throw ConsoleAPIError.invalidResponse()
      ids.add(revision.id)
    }
  }
  return record as unknown as SystemExtensionsEditorDocument
}

export function parseSystemExtensionsPayload(
  payload: unknown,
): SystemExtensionsEditorDocument['payload'] {
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload))
    throw ConsoleAPIError.invalidResponse()
  for (const value of Object.values(payload)) {
    if (typeof value === 'boolean' || strings(value)) continue
    if (
      value === null ||
      typeof value !== 'object' ||
      Array.isArray(value) ||
      !Object.values(value).every(strings)
    )
      throw ConsoleAPIError.invalidResponse()
  }
  return payload as SystemExtensionsEditorDocument['payload']
}

export async function getSystemExtensionsEditorSchema(
  enrolmentId?: string,
): Promise<SystemExtensionsEditorSchema> {
  const query =
    enrolmentId && enrolmentId.trim() !== ''
      ? `?enrolmentId=${encodeURIComponent(enrolmentId.trim())}`
      : ''
  const response = await fetch(
    `/api/v1/mdm/profile-editors/sysext/schema${query}`,
    { credentials: 'same-origin', redirect: 'error', headers: readHeaders() },
  )
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 200) throw ConsoleAPIError.invalidResponse()
  return parseSystemExtensionsEditorSchema(await response.json())
}

export async function getSystemExtensionsEditorDocument(
  documentId: string,
): Promise<SystemExtensionsEditorDocument> {
  const response = await fetch(
    `/api/v1/mdm/profile-editors/sysext/${encodeURIComponent(documentId)}`,
    { credentials: 'same-origin', redirect: 'error', headers: readHeaders() },
  )
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 200) throw ConsoleAPIError.invalidResponse()
  const value = object(await response.json(), ['document'])
  const document = parseSystemExtensionsDocument(value.document)
  if (document.id !== documentId) throw ConsoleAPIError.invalidResponse()
  return document
}

// Bind an accepted response to the submitted JSON intent, without interpreting
// policy semantics or depending on the server's dictionary serialization order.
function sameSystemExtensionsValue(left: unknown, right: unknown): boolean {
  if (left === right) return true
  if (Array.isArray(left) && Array.isArray(right))
    return (
      left.length === right.length &&
      left.every((value, index) =>
        sameSystemExtensionsValue(value, right[index]),
      )
    )
  if (
    left === null ||
    right === null ||
    typeof left !== 'object' ||
    typeof right !== 'object' ||
    Array.isArray(left) ||
    Array.isArray(right)
  )
    return false
  const keys = Object.keys(left)
  const a = left as Record<string, unknown>,
    b = right as Record<string, unknown>
  return (
    keys.length === Object.keys(right).length &&
    keys.every(
      (key) =>
        Object.hasOwn(b, key) && sameSystemExtensionsValue(a[key], b[key]),
    )
  )
}

export async function saveSystemExtensionsEditor(
  input: SystemExtensionsEditorSaveRequest,
  key: string,
): Promise<{
  readonly document: SystemExtensionsEditorDocument
  readonly assignment: MDMProfileDelivery
}> {
  const response = await fetch('/api/v1/mdm/profile-editors/sysext', {
    method: 'POST',
    credentials: 'same-origin',
    redirect: 'error',
    headers: mutationHeaders(key),
    body: JSON.stringify(input),
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 202) throw ConsoleAPIError.invalidResponse()
  const value = object(await response.json(), ['document', 'assignment'])
  const document = parseSystemExtensionsDocument(value.document)
  const assignment = parseDelivery(value.assignment)
  if (
    document.enrolmentId !== input.enrolmentId ||
    document.profileIdentifier !== input.profileIdentifier ||
    document.displayName !== input.displayName ||
    !sameSystemExtensionsValue(document.payload, input.payload) ||
    (input.documentId !== undefined && document.id !== input.documentId) ||
    assignment.documentId !== document.id ||
    assignment.profileId !== document.profileId ||
    assignment.profileIdentifier !== document.profileIdentifier ||
    assignment.profileUuid !== document.profileUuid ||
    assignment.displayName !== document.displayName ||
    assignment.source !== 'editor_sysext' ||
    assignment.payloadTypes.length !== 1 ||
    assignment.payloadTypes[0] !== systemExtensionsPayloadType
  )
    throw ConsoleAPIError.invalidResponse()
  return { document, assignment }
}

export interface PPPCEditorField {
  readonly path: string
  readonly wireKey: string
  readonly title: string
  readonly help: string
  readonly valueType: string
  readonly required: boolean
  readonly default?: string
  readonly range?: readonly string[]
  readonly arrayItem?: string
  readonly available: boolean
  readonly reason?: string
  readonly support: readonly PPPCSupport[]
}

export interface PPPCSupport {
  readonly OS: string
  readonly Introduced: string
  readonly Deprecated: string
  readonly Removed: string
  readonly DeviceChannel: boolean | null
  readonly UserChannel: boolean | null
  readonly UserEnrollmentMode: string
  readonly AllowedEnrollments: readonly string[] | null
  readonly AllowedScopes: readonly string[] | null
  readonly AccessRight: string
  readonly Supervised: boolean | null
  readonly RequiresADE: boolean | null
  readonly SharedIPadMode: string
  readonly SharedIPadDeviceChannel: boolean | null
  readonly SharedIPadUserChannel: boolean | null
  readonly SharedIPadAllowedScopes: readonly string[] | null
}

export interface PPPCEditorSchema {
  readonly appleRevision: string
  readonly payloadType: string
  readonly fields: readonly PPPCEditorField[]
  readonly target?: {
    readonly OS: string
    readonly OSVersion: string
    readonly Channel: string
    readonly Enrollment: string
    readonly Scope: string
  }
}

export type PPPCEntry = Readonly<Record<string, string | boolean>>
export interface PPPCPayload {
  readonly Services: Readonly<Record<string, readonly PPPCEntry[]>>
}
export interface PPPCEditorDocument {
  readonly id: string
  readonly revisionId: string
  readonly profileId: string
  readonly enrolmentId: string
  readonly profileIdentifier: string
  readonly profileUuid: string
  readonly payloadUuid: string
  readonly displayName: string
  readonly payload: PPPCPayload
  readonly revisions?: readonly {
    readonly id: string
    readonly profileId: string
    readonly displayName: string
    readonly createdAt: string
  }[]
}

export interface PPPCEditorSave {
  readonly document: PPPCEditorDocument
  readonly assignment: MDMProfileDelivery
}

function object(
  value: unknown,
  required: readonly string[],
  optional: readonly string[] = [],
): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const record = value as Record<string, unknown>
  if (
    required.some((key) => !Object.hasOwn(record, key)) ||
    Object.keys(record).some(
      (key) => !required.includes(key) && !optional.includes(key),
    )
  )
    throw ConsoleAPIError.invalidResponse()
  return record
}

function isUUID(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u.test(
      value,
    )
  )
}

function strings(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === 'string')
}

function parseSupport(value: unknown): PPPCSupport {
  const record = object(value, [
    'OS',
    'Introduced',
    'Deprecated',
    'Removed',
    'DeviceChannel',
    'UserChannel',
    'UserEnrollmentMode',
    'AllowedEnrollments',
    'AllowedScopes',
    'AccessRight',
    'Supervised',
    'RequiresADE',
    'SharedIPadMode',
    'SharedIPadDeviceChannel',
    'SharedIPadUserChannel',
    'SharedIPadAllowedScopes',
  ])
  if (
    [
      'OS',
      'Introduced',
      'Deprecated',
      'Removed',
      'UserEnrollmentMode',
      'AccessRight',
      'SharedIPadMode',
    ].some((key) => typeof record[key] !== 'string') ||
    [
      'DeviceChannel',
      'UserChannel',
      'Supervised',
      'RequiresADE',
      'SharedIPadDeviceChannel',
      'SharedIPadUserChannel',
    ].some((key) => record[key] !== null && typeof record[key] !== 'boolean') ||
    ['AllowedEnrollments', 'AllowedScopes', 'SharedIPadAllowedScopes'].some(
      (key) => record[key] !== null && !strings(record[key]),
    )
  )
    throw ConsoleAPIError.invalidResponse()
  return record as unknown as PPPCSupport
}

export function parsePPPCEditorSchema(value: unknown): PPPCEditorSchema {
  const record = object(
    value,
    ['appleRevision', 'payloadType', 'fields'],
    ['target'],
  )
  const target =
    record.target === undefined
      ? undefined
      : object(record.target, [
          'OS',
          'OSVersion',
          'Channel',
          'Enrollment',
          'Scope',
        ])
  if (
    typeof record.appleRevision !== 'string' ||
    !/^[0-9a-f]{40}$/u.test(record.appleRevision) ||
    record.payloadType !== 'com.apple.TCC.configuration-profile-policy' ||
    (target !== undefined &&
      Object.values(target).some(
        (value) => typeof value !== 'string' || value === '',
      )) ||
    !Array.isArray(record.fields) ||
    record.fields.length === 0
  )
    throw ConsoleAPIError.invalidResponse()
  const paths = new Set<string>()
  const fields = record.fields.map((value) => {
    const field = object(
      value,
      [
        'path',
        'wireKey',
        'title',
        'help',
        'valueType',
        'required',
        'support',
        'available',
      ],
      ['default', 'range', 'arrayItem', 'reason'],
    )
    if (
      ['path', 'wireKey', 'title', 'help', 'valueType'].some(
        (key) => typeof field[key] !== 'string',
      ) ||
      typeof field.required !== 'boolean' ||
      typeof field.available !== 'boolean' ||
      !Array.isArray(field.support) ||
      ['default', 'arrayItem', 'reason'].some(
        (key) => field[key] !== undefined && typeof field[key] !== 'string',
      ) ||
      (field.range !== undefined && !strings(field.range)) ||
      (!field.available && !field.reason) ||
      paths.has(field.path as string)
    )
      throw ConsoleAPIError.invalidResponse()
    paths.add(field.path as string)
    return {
      ...field,
      support: field.support.map(parseSupport),
    } as unknown as PPPCEditorField
  })
  return {
    appleRevision: record.appleRevision,
    payloadType: record.payloadType,
    ...(target === undefined
      ? {}
      : {
          target: target as unknown as NonNullable<PPPCEditorSchema['target']>,
        }),
    fields,
  }
}

function parseDocument(value: unknown): PPPCEditorDocument {
  const record = object(
    value,
    [
      'id',
      'revisionId',
      'profileId',
      'enrolmentId',
      'profileIdentifier',
      'profileUuid',
      'payloadUuid',
      'displayName',
      'payload',
    ],
    ['revisions'],
  )
  if (
    [
      'id',
      'revisionId',
      'profileId',
      'enrolmentId',
      'profileUuid',
      'payloadUuid',
    ].some((key) => !isUUID(record[key])) ||
    ['profileIdentifier', 'displayName'].some(
      (key) => typeof record[key] !== 'string' || record[key] === '',
    )
  )
    throw ConsoleAPIError.invalidResponse()
  parsePPPCPayload(record.payload)
  if (record.revisions !== undefined) {
    if (!Array.isArray(record.revisions))
      throw ConsoleAPIError.invalidResponse()
    const ids = new Set<string>()
    for (const value of record.revisions) {
      const revision = object(value, [
        'id',
        'profileId',
        'displayName',
        'createdAt',
      ])
      if (
        !isUUID(revision.id) ||
        !isUUID(revision.profileId) ||
        typeof revision.displayName !== 'string' ||
        typeof revision.createdAt !== 'string' ||
        !Number.isFinite(Date.parse(revision.createdAt)) ||
        ids.has(revision.id)
      )
        throw ConsoleAPIError.invalidResponse()
      ids.add(revision.id)
    }
  }
  return record as unknown as PPPCEditorDocument
}

export function parsePPPCPayload(value: unknown): PPPCPayload {
  const payload = object(value, ['Services'])
  if (
    payload.Services === null ||
    typeof payload.Services !== 'object' ||
    Array.isArray(payload.Services) ||
    Object.keys(payload.Services).length === 0
  )
    throw ConsoleAPIError.invalidResponse()
  for (const entries of Object.values(payload.Services)) {
    if (
      !Array.isArray(entries) ||
      entries.length === 0 ||
      entries.some(
        (entry) =>
          entry === null ||
          typeof entry !== 'object' ||
          Array.isArray(entry) ||
          Object.values(entry).some(
            (value) => typeof value !== 'string' && typeof value !== 'boolean',
          ),
      )
    )
      throw ConsoleAPIError.invalidResponse()
  }
  return payload as unknown as PPPCPayload
}

export async function getPPPCEditorDocument(
  documentId: string,
): Promise<PPPCEditorDocument> {
  const response = await fetch(
    `/api/v1/mdm/profile-editors/pppc/${encodeURIComponent(documentId)}`,
    { credentials: 'same-origin', redirect: 'error', headers: readHeaders() },
  )
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 200) throw ConsoleAPIError.invalidResponse()
  const value = object(await response.json(), ['document'])
  const document = parseDocument(value.document)
  if (document.id !== documentId) throw ConsoleAPIError.invalidResponse()
  return document
}

export async function getPPPCEditorSchema(
  enrolmentId?: string,
): Promise<PPPCEditorSchema> {
  const query =
    enrolmentId && enrolmentId.trim() !== ''
      ? `?enrolmentId=${encodeURIComponent(enrolmentId.trim())}`
      : ''
  const response = await fetch(
    `/api/v1/mdm/profile-editors/pppc/schema${query}`,
    { credentials: 'same-origin', redirect: 'error', headers: readHeaders() },
  )
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 200) throw ConsoleAPIError.invalidResponse()
  return parsePPPCEditorSchema(await response.json())
}

export async function savePPPCEditor(
  input: {
    documentId?: string
    enrolmentId: string
    displayName: string
    profileIdentifier: string
    payload: Record<string, unknown>
  },
  idempotencyKey: string,
): Promise<PPPCEditorSave> {
  const response = await fetch('/api/v1/mdm/profile-editors/pppc', {
    method: 'POST',
    credentials: 'same-origin',
    redirect: 'error',
    headers: mutationHeaders(idempotencyKey),
    body: JSON.stringify(input),
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 202) throw ConsoleAPIError.invalidResponse()
  const value = object(await response.json(), ['document', 'assignment'])
  const document = parseDocument(value.document)
  const assignment = parseDelivery(value.assignment)
  if (
    document.enrolmentId !== input.enrolmentId ||
    document.profileIdentifier !== input.profileIdentifier ||
    (input.documentId !== undefined && document.id !== input.documentId) ||
    assignment.documentId !== document.id ||
    assignment.profileId !== document.profileId ||
    assignment.profileIdentifier !== document.profileIdentifier ||
    assignment.profileUuid !== document.profileUuid ||
    assignment.source !== 'editor_pppc'
  )
    throw ConsoleAPIError.invalidResponse()
  return { document, assignment }
}

export async function uploadMDMProfile(
  enrolmentId: string,
  profile: Uint8Array,
  idempotencyKey: string,
  visibleName?: string,
): Promise<MDMProfileDelivery> {
  const response = await fetch('/api/v1/mdm/profiles', {
    method: 'POST',
    credentials: 'same-origin',
    redirect: 'error',
    headers: mutationHeaders(idempotencyKey),
    body: JSON.stringify({
      enrolmentId,
      profile: toBase64(profile),
      ...(visibleName === undefined
        ? {}
        : { presentation: 'interactive', visibleName }),
    }),
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 202) throw ConsoleAPIError.invalidResponse()
  return parseDelivery(await response.json())
}

// A library import stores a profile but does not create delivery intent.
export async function importMDMProfile(
  profile: Uint8Array,
  idempotencyKey: string,
): Promise<string> {
  const response = await fetch('/api/v1/mdm/profiles', {
    method: 'POST',
    credentials: 'same-origin',
    redirect: 'error',
    headers: mutationHeaders(idempotencyKey),
    body: JSON.stringify({ profile: toBase64(profile) }),
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 201) throw ConsoleAPIError.invalidResponse()
  const value = object(await response.json().catch(() => null), ['profileId'])
  if (!isNonzeroUUID(value.profileId)) throw ConsoleAPIError.invalidResponse()
  return value.profileId
}

// A library replacement stores a new revision of the same library profile.
// The console republishes each listed workload with the new revision. A
// standing pin is a floor: it already serves later revisions to newly enrolled
// devices without a re-pin, and reinstall moves existing standing devices up;
// the console also advances the pin on reinstall. To roll back, upload a new
// revision.
export interface LibraryReplacement {
  readonly profileId: string
  readonly revision: number
  readonly previousProfileId: string
  readonly reinstall: boolean
  readonly workloads: readonly string[]
  readonly standingAssignments: readonly string[]
}

export function parseLibraryReplacement(value: unknown): LibraryReplacement {
  const v = object(value, [
    'profileId',
    'revision',
    'previousProfileId',
    'reinstall',
    'workloads',
    'standingAssignments',
  ])
  const ids = (list: unknown): readonly string[] => {
    if (!Array.isArray(list) || !list.every(isNonzeroUUID))
      throw ConsoleAPIError.invalidResponse()
    return list
  }
  if (
    !isNonzeroUUID(v.profileId) ||
    !isNonzeroUUID(v.previousProfileId) ||
    v.profileId === v.previousProfileId ||
    typeof v.revision !== 'number' ||
    !Number.isSafeInteger(v.revision) ||
    v.revision < 2 ||
    typeof v.reinstall !== 'boolean'
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    profileId: v.profileId,
    revision: v.revision,
    previousProfileId: v.previousProfileId,
    reinstall: v.reinstall,
    workloads: ids(v.workloads),
    standingAssignments: ids(v.standingAssignments),
  }
}

export async function replaceLibraryProfile(
  libraryProfileId: string,
  profile: Uint8Array,
  expectedRevision: number,
  reinstall: boolean,
  idempotencyKey: string,
): Promise<LibraryReplacement> {
  const response = await fetch(
    `/api/v1/mdm/profiles/library/${encodeURIComponent(libraryProfileId)}/revisions`,
    {
      method: 'POST',
      credentials: 'same-origin',
      redirect: 'error',
      headers: mutationHeaders(idempotencyKey),
      body: JSON.stringify({
        profile: toBase64(profile),
        expectedRevision,
        reinstall,
      }),
    },
  )
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 201) throw ConsoleAPIError.invalidResponse()
  return parseLibraryReplacement(await response.json().catch(() => null))
}

// Advances a standing all-devices assignment's floor pin to another revision
// of its library profile. Pinning an earlier revision does not roll devices
// back; upload a new revision to roll back. The earlier assignment revision
// stays in its history.
export async function repinStandingProfileAssignment(
  assignmentId: string,
  libraryProfileId: string,
  idempotencyKey: string,
): Promise<number> {
  const response = await fetch(
    `/api/v1/mdm/layer-assignments/${encodeURIComponent(assignmentId)}/revisions`,
    {
      method: 'POST',
      credentials: 'same-origin',
      redirect: 'error',
      headers: mutationHeaders(idempotencyKey),
      body: JSON.stringify({ claim: { libraryProfileId } }),
    },
  )
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 202) throw ConsoleAPIError.invalidResponse()
  const receipt = object(await response.json().catch(() => null), [
    'assignmentId',
    'revision',
    'state',
  ])
  if (
    receipt.assignmentId !== assignmentId ||
    typeof receipt.revision !== 'number' ||
    !Number.isSafeInteger(receipt.revision) ||
    receipt.revision < 2
  )
    throw ConsoleAPIError.invalidResponse()
  return receipt.revision
}

// The revision shown for this one group is checked again in the write transaction.
export async function retractStandingGroupAssignment(
  assignmentId: string,
  expectedRevision: number,
  idempotencyKey: string,
): Promise<void> {
  if (!isNonzeroUUID(assignmentId)) throw ConsoleAPIError.invalidResponse()
  const response = await fetch(
    `/api/v1/mdm/layer-assignments/${assignmentId}/revisions`,
    {
      method: 'POST',
      credentials: 'same-origin',
      redirect: 'error',
      headers: mutationHeaders(idempotencyKey),
      body: JSON.stringify({ state: 'retracted', expectedRevision }),
    },
  )
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 202) throw ConsoleAPIError.invalidResponse()
  const receipt = object(await response.json().catch(() => null), [
    'assignmentId',
    'revision',
    'state',
  ])
  if (
    receipt.assignmentId !== assignmentId ||
    receipt.state !== 'evaluation_pending' ||
    layerInteger(receipt.revision) !== expectedRevision + 1
  )
    throw ConsoleAPIError.invalidResponse()
}

// A group import creates standing intent. The receipt does not report delivery.
export async function createGroupProfileAssignment(
  groupId: string,
  displayName: string,
  profile: Uint8Array,
  idempotencyKey: string,
): Promise<string> {
  const receipt = await createProfileLayerAssignment(
    { kind: 'group', groupId },
    displayName,
    { profile: { rawBase64: toBase64(profile) } },
    idempotencyKey,
  )
  return receipt.assignmentId
}

export interface GroupProfilePreview {
  readonly macos: number
  readonly iphone: number
  readonly ipad: number
  readonly ineligible: number
  readonly unlinked: number
}
export async function previewGroupProfile(
  libraryProfileId: string,
  groupId: string,
): Promise<GroupProfilePreview> {
  const response = await fetch('/api/v1/mdm/layer-assignments/group-preview', {
    method: 'POST',
    credentials: 'same-origin',
    redirect: 'error',
    headers: mutationHeaders(crypto.randomUUID()),
    body: JSON.stringify({ libraryProfileId, groupId }),
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 200) throw ConsoleAPIError.invalidResponse()
  const counts = object(await response.json().catch(() => null), [
    'macos',
    'iphone',
    'ipad',
    'ineligible',
    'unlinked',
  ])
  const read = (value: unknown) => {
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0)
      throw ConsoleAPIError.invalidResponse()
    return value
  }
  return {
    macos: read(counts.macos),
    iphone: read(counts.iphone),
    ipad: read(counts.ipad),
    ineligible: read(counts.ineligible),
    unlinked: read(counts.unlinked),
  }
}
export function assignStoredProfileToGroup(
  libraryProfileId: string,
  groupId: string,
  displayName: string,
  key: string,
) {
  return createProfileLayerAssignment(
    { kind: 'group', groupId },
    displayName,
    { libraryProfileId },
    key,
  )
}

export type StandingProfilePlatform = 'macos' | 'ios'
type StandingDeclarationPlatform =
  StandingProfilePlatform | 'tvos' | 'watchos' | 'visionos'

export interface StandingMobileProfilePreview {
  readonly eligible: number
  readonly excluded: number
}

export async function previewStandingMobileProfile(
  libraryProfileId: string,
  excludeGroupIds: readonly string[],
): Promise<StandingMobileProfilePreview> {
  const response = await fetch('/api/v1/mdm/layer-assignments/mobile-preview', {
    method: 'POST',
    credentials: 'same-origin',
    redirect: 'error',
    headers: mutationHeaders(crypto.randomUUID()),
    body: JSON.stringify({ libraryProfileId, excludeGroupIds }),
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 200) throw ConsoleAPIError.invalidResponse()
  const { eligible, excluded } = object(
    await response.json().catch(() => null),
    ['eligible', 'excluded'],
  )
  if (
    typeof eligible !== 'number' ||
    !Number.isSafeInteger(eligible) ||
    eligible < 0 ||
    typeof excluded !== 'number' ||
    !Number.isSafeInteger(excluded) ||
    excluded < 0
  )
    throw ConsoleAPIError.invalidResponse()
  return { eligible, excluded }
}

export async function createStandingProfileAssignment(
  libraryProfileId: string,
  displayName: string,
  platform: StandingProfilePlatform | undefined,
  idempotencyKey: string,
  excludeGroupIds: readonly string[] = [],
): Promise<{ readonly assignmentId: string; readonly revision: number }> {
  return createProfileLayerAssignment(
    platform === undefined
      ? { kind: 'all-devices' }
      : {
          kind: 'all-devices',
          platform,
          ...(platform === 'ios' && excludeGroupIds.length > 0
            ? { excludeGroupIds }
            : {}),
        },
    displayName,
    { libraryProfileId },
    idempotencyKey,
  )
}

export async function createStandingDeclarationAssignment(
  declarationId: string,
  displayName: string,
  platform: StandingDeclarationPlatform | undefined,
  idempotencyKey: string,
  excludeGroupIds: readonly string[] = [],
): Promise<{ readonly assignmentId: string; readonly revision: number }> {
  return createProfileLayerAssignment(
    {
      kind: 'all-devices',
      ...(platform === undefined ? {} : { platform }),
      ...(excludeGroupIds.length > 0 ? { excludeGroupIds } : {}),
    },
    displayName,
    { declarationId },
    idempotencyKey,
    'native-declaration',
  )
}

async function createProfileLayerAssignment(
  selector:
    | { readonly kind: 'group'; readonly groupId: string }
    | {
        readonly kind: 'all-devices'
        readonly platform?: StandingDeclarationPlatform
        readonly excludeGroupIds?: readonly string[]
      },
  displayName: string,
  claim:
    | { readonly profile: { readonly rawBase64: string } }
    | { readonly libraryProfileId: string }
    | { readonly declarationId: string },
  idempotencyKey: string,
  authoringKind: 'profile' | 'native-declaration' = 'profile',
) {
  const response = await fetch('/api/v1/mdm/layer-assignments', {
    method: 'POST',
    credentials: 'same-origin',
    redirect: 'error',
    headers: mutationHeaders(idempotencyKey),
    body: JSON.stringify({
      authoringKind,
      selector,
      displayName,
      claim,
    }),
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 201) throw ConsoleAPIError.invalidResponse()
  const receipt = object(await response.json().catch(() => null), [
    'assignmentId',
    'revision',
    'state',
  ])
  if (
    !isNonzeroUUID(receipt.assignmentId) ||
    typeof receipt.revision !== 'number' ||
    !Number.isSafeInteger(receipt.revision) ||
    receipt.revision < 1 ||
    receipt.state !== 'evaluation_pending'
  )
    throw ConsoleAPIError.invalidResponse()
  return { assignmentId: receipt.assignmentId, revision: receipt.revision }
}

export interface GroupAssignmentSummary {
  readonly assignmentId: string
  readonly groupId: string
  readonly groupName: string
  readonly displayName: string
  readonly currentRevision: number
  readonly profileId: string | undefined
  readonly published: boolean | undefined
  readonly ownership: CodeOwnership | null
}

export interface GroupAssignmentSummaryPage {
  readonly items: readonly GroupAssignmentSummary[]
  readonly nextCursor: string | null
}

// One bounded page of the standing group profile assignments.
export async function listGroupAssignments(
  cursor: string | null,
  assignmentId: string | null = null,
): Promise<GroupAssignmentSummaryPage> {
  if (
    assignmentId !== null &&
    (!isNonzeroUUID(assignmentId) || cursor !== null)
  )
    throw ConsoleAPIError.invalidResponse()
  const query =
    assignmentId !== null
      ? `?assignmentId=${assignmentId}`
      : cursor === null
        ? ''
        : `?cursor=${encodeURIComponent(cursor)}`
  const response = await fetch(`/api/v1/mdm/layer-assignments${query}`, {
    credentials: 'same-origin',
    redirect: 'error',
    headers: readHeaders(),
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  const value = object(await response.json().catch(() => null), [
    'items',
    'nextCursor',
  ])
  if (
    !Array.isArray(value.items) ||
    (value.nextCursor !== null && typeof value.nextCursor !== 'string')
  )
    throw ConsoleAPIError.invalidResponse()
  const items = value.items.map((entry: unknown): GroupAssignmentSummary => {
    const item = object(
      entry,
      [
        'assignmentId',
        'groupId',
        'groupName',
        'displayName',
        'currentRevision',
        'ownership',
      ],
      ['profileId', 'published'],
    )
    if (
      !isNonzeroUUID(item.assignmentId) ||
      !isNonzeroUUID(item.groupId) ||
      typeof item.groupName !== 'string' ||
      typeof item.displayName !== 'string' ||
      (item.profileId !== undefined && !isNonzeroUUID(item.profileId)) ||
      (item.published !== undefined && typeof item.published !== 'boolean')
    )
      throw ConsoleAPIError.invalidResponse()
    return {
      assignmentId: item.assignmentId,
      groupId: item.groupId,
      groupName: item.groupName,
      displayName: item.displayName,
      currentRevision: layerInteger(item.currentRevision),
      profileId: item.profileId,
      published: item.published,
      ownership: parseOwnership(item.ownership),
    }
  })
  if (
    assignmentId !== null &&
    (items.length > 1 ||
      value.nextCursor !== null ||
      items.some((item) => item.assignmentId !== assignmentId))
  )
    throw ConsoleAPIError.invalidResponse()
  return { items, nextCursor: value.nextCursor }
}

export type { ProfileDeliveryIssue }

export function parseProfileDeliveryIssue(
  value: unknown,
): ProfileDeliveryIssue {
  try {
    return decodeProfileDeliveryIssue(value)
  } catch {
    throw ConsoleAPIError.invalidResponse()
  }
}

function deliveryIssuesPath(enrolmentId: string): string {
  if (!isNonzeroUUID(enrolmentId)) throw ConsoleAPIError.invalidResponse()
  return `/api/v1/mdm/profiles/enrolments/${enrolmentId}/delivery-actions`
}

export async function listProfileDeliveryIssues(
  enrolmentId: string,
  options?: ConsoleReadOptions,
): Promise<readonly ProfileDeliveryIssue[]> {
  const response = await fetch(deliveryIssuesPath(enrolmentId), {
    credentials: 'same-origin',
    redirect: 'error',
    headers: { ...readHeaders(), ...consolePollHeaders(options?.background) },
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  const value = object(await response.json().catch(() => null), ['issues'])
  if (!Array.isArray(value.issues)) throw ConsoleAPIError.invalidResponse()
  return value.issues.map(parseProfileDeliveryIssue)
}

export async function retryProfileDelivery(
  enrolmentId: string,
  issue: ProfileDeliveryIssue,
): Promise<void> {
  if (
    !canRetryProfileDelivery(issue) ||
    !isNonzeroUUID(issue.actionId) ||
    !isNonzeroUUID(issue.failedCommandUuid)
  )
    throw ConsoleAPIError.invalidResponse()
  const response = await fetch(
    `${deliveryIssuesPath(enrolmentId)}/${issue.actionId}/retry`,
    {
      method: 'POST',
      credentials: 'same-origin',
      redirect: 'error',
      headers: {
        ...readHeaders(),
        'Content-Type': 'application/json',
        Origin: window.location.origin,
      },
      body: JSON.stringify({ failedCommandUuid: issue.failedCommandUuid }),
    },
  )
  if (response.status !== 202) {
    if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
    throw ConsoleAPIError.invalidResponse()
  }
}

export function canRetryProfileDelivery(issue: ProfileDeliveryIssue): boolean {
  return issue.state === 'parked' || issue.state === 'failed'
}

export interface GroupAssignmentMember {
  readonly enrolmentId: string
  readonly deviceName: string | null
  readonly membership: 'member' | 'removed'
  readonly state: string
  readonly selectedRoute: string | null
  readonly updatedAt: string | null
  readonly issue?: ProfileDeliveryIssue
  readonly rejectionReason?: ProfileRejectionReason
}

export interface GroupAssignmentMemberPage {
  readonly items: readonly GroupAssignmentMember[]
  readonly nextCursor: string | null
}

// One bounded page of a standing group assignment's current members and the
// devices it has stopped reaching, each with its latest delivery state.
export async function listGroupAssignmentMembers(
  assignmentId: string,
  cursor: string | null,
): Promise<GroupAssignmentMemberPage> {
  if (!isNonzeroUUID(assignmentId)) throw ConsoleAPIError.invalidResponse()
  const query = cursor === null ? '' : `?cursor=${encodeURIComponent(cursor)}`
  const response = await fetch(
    `/api/v1/mdm/layer-assignments/${assignmentId}/members${query}`,
    { credentials: 'same-origin', redirect: 'error', headers: readHeaders() },
  )
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  const value = object(await response.json().catch(() => null), [
    'assignmentId',
    'items',
    'nextCursor',
  ])
  if (
    value.assignmentId !== assignmentId ||
    !Array.isArray(value.items) ||
    (value.nextCursor !== null && typeof value.nextCursor !== 'string')
  )
    throw ConsoleAPIError.invalidResponse()
  const nullableString = (field: unknown): string | null => {
    if (field !== null && typeof field !== 'string')
      throw ConsoleAPIError.invalidResponse()
    return field
  }
  const items = value.items.map((entry: unknown): GroupAssignmentMember => {
    const item = object(
      entry,
      [
        'enrolmentId',
        'deviceName',
        'membership',
        'state',
        'selectedRoute',
        'updatedAt',
      ],
      ['issue', 'rejectionReason'],
    )
    if (
      !isNonzeroUUID(item.enrolmentId) ||
      (item.membership !== 'member' && item.membership !== 'removed') ||
      typeof item.state !== 'string'
    )
      throw ConsoleAPIError.invalidResponse()
    const rejectionReason = parseRejectionReason(
      item.state,
      item.rejectionReason,
    )
    return {
      ...(rejectionReason === undefined ? {} : { rejectionReason }),
      enrolmentId: item.enrolmentId,
      deviceName: nullableString(item.deviceName),
      membership: item.membership,
      state: item.state,
      selectedRoute: nullableString(item.selectedRoute),
      updatedAt: nullableString(item.updatedAt),
      ...(item.issue === undefined
        ? {}
        : { issue: parseProfileDeliveryIssue(item.issue) }),
    }
  })
  return { items, nextCursor: value.nextCursor }
}

// The existing unsigned-profile route saves immutable bytes and assigns them
// atomically. Reusing the same profile identity updates the existing intent;
// retries retain the same body and idempotency key, not a new profile UUID.
export async function saveProfileBaseline(
  input: {
    readonly kind: ProfileBaselineKind
    readonly enrolmentId: string
    readonly payload: BaselinePayload
    readonly identity: ProfileBaselineIdentity
  },
  key: string,
): Promise<MDMProfileDelivery> {
  const result = await uploadMDMProfile(
    input.enrolmentId,
    profileBaselineBytes(input.kind, input.payload, input.identity),
    key,
  )
  if (
    result.profileIdentifier !== input.identity.identifier ||
    result.profileUuid !== input.identity.profileUuid ||
    result.displayName !== input.identity.displayName ||
    result.source !== 'raw_upload' ||
    result.payloadTypes.length !== 1 ||
    result.payloadTypes[0] !==
      profileBaselineDescriptors[input.kind].payloadType
  )
    throw ConsoleAPIError.invalidResponse()
  return result
}

// The authoring route validates the domain and typed dictionary on the server,
// serialises an unsigned profile typed by the domain and queues it through the
// profile intent route. The values travel as the operator's own JSON text so a
// real such as 1.0 is not collapsed to an integer. Retries reuse the key.
export async function saveCustomPreference(
  input: {
    readonly enrolmentId: string
    readonly identity: CustomPreferenceIdentity
    readonly valuesText: string
    readonly valueTypes?: CustomPreferenceValueTypes
  },
  key: string,
): Promise<{
  readonly domain: string
  readonly assignment: MDMProfileDelivery
}> {
  const values = customPreferenceValues(input.valuesText)
  if (!values.ok) throw new Error(values.error)
  const annotations = input.valueTypes
    ? `,"valueTypes":${JSON.stringify(input.valueTypes)}`
    : ''
  const response = await fetch(
    '/api/v1/mdm/profile-editors/custom-preferences',
    {
      method: 'POST',
      credentials: 'same-origin',
      redirect: 'error',
      headers: mutationHeaders(key),
      body: `{"enrolmentId":${JSON.stringify(input.enrolmentId)},"displayName":${JSON.stringify(input.identity.displayName)},"profileIdentifier":${JSON.stringify(input.identity.identifier)},"domain":${JSON.stringify(input.identity.domain)},"values":${values.text}${annotations}}`,
    },
  )
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 202) throw ConsoleAPIError.invalidResponse()
  const value: unknown = await response.json()
  if (
    value === null ||
    typeof value !== 'object' ||
    Object.keys(value).sort().join() !== 'assignment,domain'
  )
    throw ConsoleAPIError.invalidResponse()
  const record = value as { domain: unknown; assignment: unknown }
  const assignment = parseDelivery(record.assignment)
  if (
    record.domain !== input.identity.domain ||
    assignment.profileIdentifier !== input.identity.identifier ||
    assignment.displayName !== input.identity.displayName ||
    assignment.source !== 'raw_upload' ||
    assignment.payloadTypes.length !== 1 ||
    assignment.payloadTypes[0] !== input.identity.domain
  )
    throw ConsoleAPIError.invalidResponse()
  return { domain: record.domain, assignment }
}

export interface MDMAssignmentProfileDownload {
  readonly assignmentId: string
  readonly revision: number
  readonly profileId: string
  readonly displayName: string
}

export interface MDMProfileDeliveryHistory {
  readonly deliveries: readonly MDMProfileDelivery[]
  readonly assignmentDownloads: readonly MDMAssignmentProfileDownload[]
}

function parseAssignmentDownload(value: unknown): MDMAssignmentProfileDownload {
  const { assignmentId, revision, profileId, displayName } = object(value, [
    'assignmentId',
    'revision',
    'profileId',
    'displayName',
  ])
  if (
    !isNonzeroUUID(assignmentId) ||
    !isNonzeroUUID(profileId) ||
    typeof displayName !== 'string'
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    assignmentId,
    revision: layerInteger(revision),
    profileId,
    displayName,
  }
}

export async function listMDMProfileDeliveries(
  enrolmentId: string,
): Promise<readonly MDMProfileDelivery[]> {
  return (await listMDMProfileDeliveryHistory(enrolmentId)).deliveries
}

export async function listMDMProfileDeliveryHistory(
  enrolmentId: string,
): Promise<MDMProfileDeliveryHistory> {
  const response = await fetch(
    `/api/v1/mdm/profiles/enrolments/${encodeURIComponent(enrolmentId)}`,
    { credentials: 'same-origin', redirect: 'error', headers: readHeaders() },
  )
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  const { deliveries, assignmentDownloads } = object(
    await response.json(),
    ['deliveries'],
    ['assignmentDownloads'],
  )
  if (
    !Array.isArray(deliveries) ||
    (assignmentDownloads !== undefined && !Array.isArray(assignmentDownloads))
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    deliveries: deliveries.map(parseDelivery),
    assignmentDownloads:
      assignmentDownloads?.map(parseAssignmentDownload) ?? [],
  }
}

export async function downloadMDMAssignmentProfile(
  enrolmentId: string,
  { assignmentId, revision, profileId }: MDMAssignmentProfileDownload,
  signal?: AbortSignal,
): Promise<{ readonly bytes: Blob; readonly filename: string }> {
  if (
    !isNonzeroUUID(enrolmentId) ||
    !isNonzeroUUID(assignmentId) ||
    !isNonzeroUUID(profileId)
  )
    throw ConsoleAPIError.invalidResponse()
  return downloadProfileAttachment(
    `/api/v1/mdm/profiles/enrolments/${enrolmentId}/assignments/${assignmentId}/revisions/${layerInteger(revision)}/profiles/${profileId}/mobileconfig`,
    signal,
  )
}

export async function downloadMDMProfileDelivery(
  enrolmentId: string,
  deliveryId: string,
  signal?: AbortSignal,
): Promise<{ readonly bytes: Blob; readonly filename: string }> {
  if (!isNonzeroUUID(enrolmentId) || !isNonzeroUUID(deliveryId))
    throw ConsoleAPIError.invalidResponse()
  return downloadProfileAttachment(
    `/api/v1/mdm/profiles/enrolments/${enrolmentId}/deliveries/${deliveryId}/mobileconfig`,
    signal,
  )
}

export async function downloadMDMSavedProfile(
  profileId: string,
  signal?: AbortSignal,
): Promise<{ readonly bytes: Blob; readonly filename: string }> {
  if (!isNonzeroUUID(profileId)) throw ConsoleAPIError.invalidResponse()
  return downloadProfileAttachment(
    `/api/v1/mdm/profiles/revisions/${profileId}/mobileconfig`,
    signal,
  )
}

export type DownloadableProfileEditor = 'pppc' | 'sysext' | 'filevault'

export async function downloadMDMEditorRevision(
  editor: DownloadableProfileEditor,
  documentId: string,
  revisionId: string,
  signal?: AbortSignal,
): Promise<{ readonly bytes: Blob; readonly filename: string }> {
  if (!isNonzeroUUID(documentId) || !isNonzeroUUID(revisionId))
    throw ConsoleAPIError.invalidResponse()
  return downloadProfileAttachment(
    `/api/v1/mdm/profile-editors/${editor}/${documentId}/revisions/${revisionId}/mobileconfig`,
    signal,
  )
}

async function downloadProfileAttachment(path: string, signal?: AbortSignal) {
  const response = await fetch(path, {
    credentials: 'same-origin',
    redirect: 'error',
    headers: readHeaders(),
    ...(signal === undefined ? {} : { signal }),
  })
  if (!response.ok) throw ConsoleAPIError.fromHTTPStatus(response.status)
  const filename = profileAttachmentFilename(
    response.headers.get('Content-Disposition') ?? '',
  )
  if (
    response.status !== 200 ||
    response.headers.get('Content-Type') !==
      'application/x-apple-aspen-config' ||
    !filename
  )
    throw ConsoleAPIError.invalidResponse()
  const bytes = await response.blob()
  if (bytes.size === 0) throw ConsoleAPIError.invalidResponse()
  return { bytes, filename }
}

function profileAttachmentFilename(disposition: string): string | undefined {
  const match =
    /^attachment; filename="(profile(?:-[A-Za-z0-9-]{1,64})?\.mobileconfig)"(?:; filename\*=UTF-8''((?:[A-Za-z0-9.-]|%[0-9A-F]{2})+))?$/.exec(
      disposition,
    )
  if (!match) return undefined
  if (!match[2]) return match[1]
  // Validate after decoding so encoded separators and control characters are
  // refused too. Check the same byte limit on the stem as the server.
  try {
    const filename = decodeURIComponent(match[2])
    const stem = /^profile-([\p{L}\p{N}\p{M}-]{1,64})\.mobileconfig$/u.exec(
      filename,
    )?.[1]
    if (stem && new TextEncoder().encode(stem).length <= 64) return filename
  } catch {
    // Invalid UTF-8 is not an attachment filename.
  }
  return undefined
}

// Existing declaration authoring routes; no profile-editor or schema route is
// invented for these declarative controls. A create saves and assigns atomically.
export async function saveBaselineDeclaration(
  input: {
    readonly kind: BaselineKind
    readonly declarationId?: string
    readonly identifier: string
    readonly payload: BaselinePayload
    readonly enrolmentId: string
  },
  key: string,
): Promise<{ readonly declarationId: string; readonly state: 'saved' }> {
  const response = await fetch('/api/v1/mdm/declarations', {
    method: 'POST',
    credentials: 'same-origin',
    redirect: 'error',
    headers: mutationHeaders(key),
    body: JSON.stringify({
      ...(input.declarationId ? { declarationId: input.declarationId } : {}),
      class: 'configuration',
      type: baselineDescriptors[input.kind].payloadType,
      identifier: input.identifier,
      payload: toBase64(
        new TextEncoder().encode(JSON.stringify(input.payload)),
      ),
      enrolmentIds: [input.enrolmentId],
    }),
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 200) throw ConsoleAPIError.invalidResponse()
  const value = object(await response.json(), ['declarationId', 'state'])
  if (
    !isNonzeroUUID(value.declarationId) ||
    value.state !== 'saved' ||
    (input.declarationId !== undefined &&
      value.declarationId !== input.declarationId)
  )
    throw ConsoleAPIError.invalidResponse()
  return value as { declarationId: string; state: 'saved' }
}

export async function assignBaselineDeclaration(
  declarationId: string,
  enrolmentId: string,
  key: string,
): Promise<void> {
  const response = await fetch('/api/v1/mdm/declarations/assignments', {
    method: 'POST',
    credentials: 'same-origin',
    redirect: 'error',
    headers: mutationHeaders(key),
    body: JSON.stringify({ declarationId, enrolmentId }),
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 200) throw ConsoleAPIError.invalidResponse()
  const value = object(await response.json(), [
    'declarationId',
    'enrolmentId',
    'state',
  ])
  if (
    !isNonzeroUUID(value.declarationId) ||
    !isNonzeroUUID(value.enrolmentId) ||
    value.declarationId !== declarationId ||
    value.enrolmentId !== enrolmentId ||
    value.state !== 'assigned'
  )
    throw ConsoleAPIError.invalidResponse()
}
// Withdraws one direct assignment (POST /api/v1/mdm/declarations/unassignments,
// the same body and mutation headers as the assignment route).
export async function unassignBaselineDeclaration(
  declarationId: string,
  enrolmentId: string,
  key: string,
): Promise<void> {
  const response = await fetch('/api/v1/mdm/declarations/unassignments', {
    method: 'POST',
    credentials: 'same-origin',
    redirect: 'error',
    headers: mutationHeaders(key),
    body: JSON.stringify({ declarationId, enrolmentId }),
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 200) throw ConsoleAPIError.invalidResponse()
  const value = object(await response.json(), [
    'declarationId',
    'enrolmentId',
    'state',
  ])
  if (
    !isNonzeroUUID(value.declarationId) ||
    !isNonzeroUUID(value.enrolmentId) ||
    value.declarationId !== declarationId ||
    value.enrolmentId !== enrolmentId ||
    value.state !== 'unassigned'
  )
    throw ConsoleAPIError.invalidResponse()
}
function isNonzeroUUID(value: unknown): value is string {
  return isUUID(value) && value !== '00000000-0000-0000-0000-000000000000'
}

function toBase64(value: Uint8Array): string {
  let result = ''
  for (const byte of value) result += String.fromCharCode(byte)
  return btoa(result)
}

export interface ProfileTarget {
  readonly enrolmentId: string
  readonly platform: string | null
  readonly modelFamily: string | null
  readonly deviceName: string | null
  readonly deliveryId: string
  readonly revisionId: string
  readonly requestedAt: string
  readonly queueState: string | null
  readonly sentAt: string | null
  readonly resultStatus: string | null
  readonly resultReceivedAt: string | null
  readonly transitionState: string | null
}

export interface CurrentProfileTarget {
  readonly enrolmentId: string
  readonly deviceName: string | null
  readonly state: 'pending' | 'deployed' | 'failed' | 'withdrawing'
}

export type ProfileTargetFilter = 'all' | CurrentProfileTarget['state']

export interface ProfileTargetsPage<Row = ProfileTarget> {
  readonly profileId: string
  readonly profileIdentifier: string
  readonly readAt: string
  readonly items: readonly Row[]
  readonly nextCursor: string | null
}

function nullableText(value: unknown): string | null {
  if (value === null) return null
  if (typeof value !== 'string' || value === '')
    throw ConsoleAPIError.invalidResponse()
  return value
}

function parseProfileTarget(value: unknown): ProfileTarget {
  const record = object(value, [
    'enrolmentId',
    'platform',
    'modelFamily',
    'deviceName',
    'deliveryId',
    'revisionId',
    'requestedAt',
    'queueState',
    'sentAt',
    'resultStatus',
    'resultReceivedAt',
    'transitionState',
  ])
  const requestedAt = nullableText(record.requestedAt)
  if (
    !isUUID(record.enrolmentId) ||
    !isUUID(record.deliveryId) ||
    !isUUID(record.revisionId) ||
    requestedAt === null
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    enrolmentId: record.enrolmentId,
    platform: nullableText(record.platform),
    modelFamily: nullableText(record.modelFamily),
    deviceName: nullableText(record.deviceName),
    deliveryId: record.deliveryId,
    revisionId: record.revisionId,
    requestedAt,
    queueState: nullableText(record.queueState),
    sentAt: nullableText(record.sentAt),
    resultStatus: nullableText(record.resultStatus),
    resultReceivedAt: nullableText(record.resultReceivedAt),
    transitionState: nullableText(record.transitionState),
  }
}

export function readCurrentProfileTargets(
  profileId: string,
  cursor: string | null,
  signal: AbortSignal,
  filter: ProfileTargetFilter,
): Promise<ProfileTargetsPage<CurrentProfileTarget>> {
  return readTargetPage<CurrentProfileTarget>(
    profileId,
    cursor,
    signal,
    filter,
    (value) => {
      const { enrolmentId, deviceName, state } = object(value, [
        'enrolmentId',
        'deviceName',
        'state',
      ])
      if (
        !isNonzeroUUID(enrolmentId) ||
        (state !== 'pending' &&
          state !== 'deployed' &&
          state !== 'failed' &&
          state !== 'withdrawing') ||
        (filter !== 'all' && filter !== state)
      )
        throw ConsoleAPIError.invalidResponse()
      return { enrolmentId, deviceName: nullableText(deviceName), state }
    },
  )
}

// With no state filter the server returns historical deliveries.
export function readProfileTargets(
  profileId: string,
  cursor: string | null,
  signal?: AbortSignal,
): Promise<ProfileTargetsPage> {
  return readTargetPage(profileId, cursor, signal, null, parseProfileTarget)
}

async function readTargetPage<Row extends { readonly enrolmentId: string }>(
  profileId: string,
  cursor: string | null,
  signal: AbortSignal | undefined,
  filter: ProfileTargetFilter | null,
  parse: (value: unknown) => Row,
): Promise<ProfileTargetsPage<Row>> {
  if (!isUUID(profileId) || (cursor !== null && !isUUID(cursor)))
    throw ConsoleAPIError.invalidResponse()
  const query = new URLSearchParams()
  if (filter !== null) query.set('state', filter)
  if (cursor !== null) query.set('cursor', cursor)
  const response = await fetch(
    `/api/v1/mdm/profile-targets/${profileId}${query.size === 0 ? '' : `?${query}`}`,
    {
      credentials: 'same-origin',
      redirect: 'error',
      cache: 'no-store',
      headers: readHeaders(),
      ...(signal === undefined ? {} : { signal }),
    },
  )
  if (!response.ok) throw ConsoleAPIError.fromHTTPStatus(response.status)
  let page: ProfileTargetsPage<Row>
  try {
    const record = object(await response.json(), [
      'profileId',
      'profileIdentifier',
      'readAt',
      'items',
      'nextCursor',
    ])
    const readAt = nullableText(record.readAt)
    const identifier = nullableText(record.profileIdentifier)
    const nextCursor = nullableText(record.nextCursor)
    if (
      record.profileId !== profileId ||
      readAt === null ||
      identifier === null ||
      !Array.isArray(record.items) ||
      (nextCursor !== null && !isUUID(nextCursor))
    )
      throw ConsoleAPIError.invalidResponse()
    const items = record.items.map(parse)
    if (
      items.some((item, index) =>
        index === 0
          ? cursor !== null && item.enrolmentId <= cursor
          : items[index - 1]!.enrolmentId >= item.enrolmentId,
      ) ||
      (nextCursor !== null &&
        items[items.length - 1]?.enrolmentId !== nextCursor)
    )
      throw ConsoleAPIError.invalidResponse()
    page = {
      profileId,
      profileIdentifier: identifier,
      readAt,
      items,
      nextCursor,
    }
  } catch {
    throw ConsoleAPIError.invalidResponse()
  }
  return page
}

export interface LibraryProfileFormRevisionRequest {
  readonly expectedRevision: number
  readonly settings: {
    readonly displayName: string
    readonly payloadType: string
    readonly payloadScope?: 'System' | 'User'
    readonly payload: Readonly<Record<string, unknown>>
  }
  readonly reinstall: boolean
  readonly groupIds: readonly string[]
  readonly copy: boolean
}

export interface LibraryProfileFormRevisionResult {
  readonly profileId: string
  readonly revision: number
  readonly profileIdentifier: string
  readonly reinstall: boolean
  readonly assignmentIds: readonly string[]
}

export async function saveLibraryProfileFormRevision(
  profileId: string,
  input: LibraryProfileFormRevisionRequest,
  idempotencyKey: string,
): Promise<LibraryProfileFormRevisionResult> {
  if (!isUUID(profileId)) throw ConsoleAPIError.fromHTTPStatus(400)
  const response = await fetch(
    `/api/v1/mdm/profiles/library/${encodeURIComponent(profileId)}/form-revisions`,
    {
      method: 'POST',
      credentials: 'same-origin',
      redirect: 'error',
      headers: mutationHeaders(idempotencyKey),
      body: JSON.stringify(input),
    },
  )
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 201) throw ConsoleAPIError.invalidResponse()
  const record = object(await response.json(), [
    'profileId',
    'revision',
    'profileIdentifier',
    'reinstall',
    'assignmentIds',
  ])
  if (
    !isUUID(record.profileId) ||
    typeof record.revision !== 'number' ||
    !Number.isSafeInteger(record.revision) ||
    record.revision < 1 ||
    typeof record.profileIdentifier !== 'string' ||
    record.profileIdentifier === '' ||
    typeof record.reinstall !== 'boolean' ||
    !Array.isArray(record.assignmentIds) ||
    !record.assignmentIds.every((id) => isUUID(id))
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    profileId: record.profileId,
    revision: record.revision,
    profileIdentifier: record.profileIdentifier,
    reinstall: record.reinstall,
    assignmentIds: record.assignmentIds as string[],
  }
}

export async function restoreLibraryProfile(
  profileId: string,
  restoreProfileId: string,
  expectedRevision: number,
  key: string,
) {
  const response = await fetch(
    `/api/v1/mdm/profiles/library/${encodeURIComponent(profileId)}/revisions`,
    {
      method: 'POST',
      credentials: 'same-origin',
      redirect: 'error',
      headers: mutationHeaders(key),
      body: JSON.stringify({
        restoreProfileId,
        expectedRevision,
        reinstall: false,
      }),
    },
  )
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 201) throw ConsoleAPIError.invalidResponse()
  return parseLibraryReplacement(await response.json().catch(() => null))
}
