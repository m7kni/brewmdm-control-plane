import { ConsoleAPIError } from '../../lib/console-api-error'
import { readOnlyFieldKeys } from './device-details-api'
import type {
  DirectoryAssignment,
  DirectoryChange,
  DirectoryView,
} from './device-directory-presentation'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export interface DeviceCustodian {
  readonly id: string
  readonly deviceId: string
  readonly label: string
  readonly effectiveFrom: string
  readonly effectiveUntil: string | null
  readonly assignedByUserId: string
  readonly recordedAt: string
}

export interface DeviceCustodianPage {
  readonly readOnlyFields?: readonly string[]
  readonly deviceId: string
  readonly items: readonly DeviceCustodian[]
  readonly nextCursor: string | null
  readonly directory: DirectoryView
}

export interface DeviceNote {
  readonly id: string
  readonly deviceId: string
  readonly createdByUserId: string
  readonly createdAt: string
  readonly redacted: boolean
  readonly redactedAt: string | null
  readonly redactedByUserId: string | null
  readonly body: string | null
  readonly currentRevision: {
    readonly id: string
    readonly revisionNumber: number
    readonly action: 'create' | 'supersede' | 'redact'
    readonly actedByUserId: string
    readonly actedAt: string
  }
}

export interface DeviceNotePage {
  readonly deviceId: string
  readonly items: readonly DeviceNote[]
  readonly nextCursor: string | null
}

export interface DeviceMetadataReceipt {
  readonly action: string
  readonly deviceId: string
  readonly subjectId: string
  readonly recordedAt: string
  readonly replayed: boolean
}

export interface ExternalMetadataProviderSummary {
  readonly id: string
  readonly providerKind: 'microsoft_intune_graph'
  readonly enabled: boolean
  readonly secretReferenceConfigured: boolean
}

export interface ExternalMetadataProviderStatus {
  readonly providerConfigurationId: string
  readonly providerKind: 'microsoft_intune_graph'
  readonly state: 'never_configured' | 'current' | 'stale' | 'failed'
  readonly lastSuccessfulAt: string | null
  readonly lastAttemptAt: string | null
  readonly failureClass: string | null
}

export interface ExternalDeviceMetadata {
  readonly provider: ExternalMetadataProviderStatus
  readonly imported: {
    readonly complianceState: string | null
    readonly lastCheckInAt: string | null
    readonly observedAt: string | null
    readonly publishedAt: string | null
  } | null
}

export const nativeDetailKeys = ['assetTag', 'department', 'location'] as const
export type NativeDetailKey = (typeof nativeDetailKeys)[number]
export type NativeDetailChange = Partial<
  Record<NativeDetailKey | 'logicalName', string | null>
>
export interface NativeDetail {
  readonly value: string | null
  readonly editedByUserId: string | null
  readonly editedAt: string | null
}
export interface NativeDeviceMetadata {
  readonly readOnlyFields?: readonly string[]
  readonly directory: DirectoryView
  readonly details: Readonly<Record<NativeDetailKey, NativeDetail>>
}

export interface DeviceMetadataClient {
  readNativeMetadata(enrolmentId: string): Promise<NativeDeviceMetadata>
  setNativeDirectory(
    enrolmentId: string,
    change: DirectoryChange,
  ): Promise<DeviceMetadataReceipt>
  setNativeDetails(
    enrolmentId: string,
    change: NativeDetailChange,
  ): Promise<DeviceMetadataReceipt>
  listExternalMetadataProviders(): Promise<
    readonly ExternalMetadataProviderSummary[]
  >
  getExternalDeviceMetadata(
    deviceId: string,
    providerConfigurationId: string,
  ): Promise<ExternalDeviceMetadata>
  listCustodians(
    deviceId: string,
    cursor?: string,
  ): Promise<DeviceCustodianPage>
  assignCustodian(
    deviceId: string,
    label: string,
  ): Promise<DeviceMetadataReceipt>
  setDirectoryAssignment(
    deviceId: string,
    change: DirectoryChange,
  ): Promise<DeviceMetadataReceipt>
  listNotes(
    deviceId: string,
    query?: { readonly search?: string; readonly cursor?: string },
  ): Promise<DeviceNotePage>
  createNote(deviceId: string, body: string): Promise<DeviceMetadataReceipt>
  supersedeNote(
    deviceId: string,
    noteId: string,
    body: string,
  ): Promise<DeviceMetadataReceipt>
  redactNote(deviceId: string, noteId: string): Promise<DeviceMetadataReceipt>
}

type FetchFunction = typeof fetch

export function createDeviceMetadataClient(
  options: {
    readonly fetch?: FetchFunction
    readonly cookies?: () => string
  } = {},
): DeviceMetadataClient {
  const requestFetch = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)
  async function request<T>(
    path: string,
    method: 'GET' | 'POST',
    body: unknown,
    parse: (value: unknown) => T,
    idempotent = false,
  ): Promise<T> {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
    const headers = new Headers({ 'X-CSRF-Token': csrf })
    if (method === 'POST') {
      if (body !== undefined) headers.set('Content-Type', 'application/json')
      if (idempotent) headers.set('Idempotency-Key', crypto.randomUUID())
    }
    let response: Response
    try {
      response = await requestFetch(path, {
        method,
        credentials: 'same-origin',
        redirect: 'error',
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
      })
    } catch {
      throw (
        ConsoleAPIError.fromTransportFailure(new DOMException('failed')) ??
        ConsoleAPIError.invalidResponse()
      )
    }
    if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
    try {
      return parse((await response.json()) as unknown)
    } catch {
      throw ConsoleAPIError.invalidResponse()
    }
  }
  const base = (deviceId: string) =>
    `/api/v1/devices/${encodeURIComponent(deviceId)}`
  const native = (id: string) =>
    `/api/v1/mdm/enrolments/${encodeURIComponent(id)}/operator-metadata`
  return {
    readNativeMetadata(id) {
      return request(native(id), 'GET', undefined, (value) =>
        parseNativeMetadata(value, id),
      )
    },
    setNativeDirectory(id, change) {
      const action =
        change.action === 'clear'
          ? 'mdm.directory.clear'
          : 'mdm.directory.assign'
      return request(
        `${native(id)}/directory`,
        'POST',
        change,
        (value) => parseReceipt(value, id, action),
        true,
      )
    },
    setNativeDetails(id, change) {
      return request(
        `${native(id)}/details`,
        'POST',
        change,
        (value) => parseReceipt(value, id, 'mdm.details.set'),
        true,
      )
    },
    listExternalMetadataProviders() {
      return request(
        '/api/v1/external-device-metadata/providers',
        'GET',
        undefined,
        parseExternalMetadataProviders,
      )
    },
    getExternalDeviceMetadata(deviceId, providerConfigurationId) {
      return request(
        `${base(deviceId)}/external-device-metadata?providerConfigurationId=${encodeURIComponent(providerConfigurationId)}`,
        'GET',
        undefined,
        (value) =>
          parseExternalDeviceMetadata(value, deviceId, providerConfigurationId),
      )
    },
    listCustodians(deviceId, cursor) {
      return request(
        `${base(deviceId)}/custodians${cursor === undefined ? '' : `?cursor=${encodeURIComponent(cursor)}`}`,
        'GET',
        undefined,
        (value) => parseCustodianPage(value, deviceId),
      )
    },
    assignCustodian(deviceId, label) {
      return request(
        `${base(deviceId)}/custodians`,
        'POST',
        { label },
        (value) => parseReceipt(value, deviceId, 'custodian.assign'),
        true,
      )
    },
    setDirectoryAssignment(deviceId, change) {
      return request(
        `${base(deviceId)}/directory`,
        'POST',
        change.action === 'assign'
          ? { action: change.action, userName: change.userName }
          : { action: change.action },
        (value) =>
          parseReceipt(
            value,
            deviceId,
            change.action === 'clear' ? 'directory.clear' : 'directory.assign',
          ),
        true,
      )
    },
    listNotes(deviceId, query = {}) {
      if (query.search !== undefined)
        return request(
          `${base(deviceId)}/notes/search`,
          'POST',
          {
            search: query.search,
            ...(query.cursor === undefined ? {} : { cursor: query.cursor }),
          },
          (value) => parseNotePage(value, deviceId),
        )
      return request(
        `${base(deviceId)}/notes${query.cursor === undefined ? '' : `?cursor=${encodeURIComponent(query.cursor)}`}`,
        'GET',
        undefined,
        (value) => parseNotePage(value, deviceId),
      )
    },
    createNote(deviceId, body) {
      return request(
        `${base(deviceId)}/notes`,
        'POST',
        { body },
        (value) => parseReceipt(value, deviceId, 'note.create'),
        true,
      )
    },
    supersedeNote(deviceId, noteId, body) {
      return request(
        `${base(deviceId)}/notes/${encodeURIComponent(noteId)}/supersede`,
        'POST',
        { body },
        (value) => parseReceipt(value, deviceId, 'note.supersede'),
        true,
      )
    },
    redactNote(deviceId, noteId) {
      return request(
        `${base(deviceId)}/notes/${encodeURIComponent(noteId)}/redact`,
        'POST',
        undefined,
        (value) => parseReceipt(value, deviceId, 'note.redact'),
        true,
      )
    },
  }
}

function parseExternalMetadataProviders(
  value: unknown,
): readonly ExternalMetadataProviderSummary[] {
  const record = exactRecord(value, ['providers'])
  if (!Array.isArray(record.providers)) throw ConsoleAPIError.invalidResponse()
  return record.providers.map((entry) => {
    const provider = exactRecord(entry, [
      'id',
      'providerKind',
      'enabled',
      'secretReferenceConfigured',
    ])
    if (
      !uuid(provider.id) ||
      provider.providerKind !== 'microsoft_intune_graph' ||
      typeof provider.enabled !== 'boolean' ||
      typeof provider.secretReferenceConfigured !== 'boolean'
    )
      throw ConsoleAPIError.invalidResponse()
    return provider as unknown as ExternalMetadataProviderSummary
  })
}

function parseExternalDeviceMetadata(
  value: unknown,
  deviceId: string,
  providerConfigurationId: string,
): ExternalDeviceMetadata {
  const record = exactRecord(value, [
    'endpointId',
    'agentObserved',
    'external',
    'correlation',
    'provider',
  ])
  if (
    record.endpointId !== deviceId ||
    !nullableObject(record.agentObserved) ||
    !nullableObject(record.correlation)
  )
    throw ConsoleAPIError.invalidResponse()
  const provider = exactRecord(record.provider, [
    'providerConfigurationId',
    'providerKind',
    'state',
    'lastSuccessfulAt',
    'lastAttemptAt',
    'failureClass',
  ])
  if (
    provider.providerConfigurationId !== providerConfigurationId ||
    provider.providerKind !== 'microsoft_intune_graph' ||
    (provider.state !== 'never_configured' &&
      provider.state !== 'current' &&
      provider.state !== 'stale' &&
      provider.state !== 'failed') ||
    !nullableTimestamp(provider.lastSuccessfulAt) ||
    !nullableTimestamp(provider.lastAttemptAt) ||
    !nullableString(provider.failureClass)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    provider: provider as unknown as ExternalMetadataProviderStatus,
    imported: parseImportedIntuneMetadata(record.external),
  }
}

function parseImportedIntuneMetadata(
  value: unknown,
): ExternalDeviceMetadata['imported'] {
  if (value === null) return null
  if (!nullableObject(value)) throw ConsoleAPIError.invalidResponse()
  const external = value as Record<string, unknown>
  if (
    external.source !== 'microsoft_intune_graph' ||
    !nullableObject(external.record) ||
    external.record === null
  )
    throw ConsoleAPIError.invalidResponse()
  const record = external.record as Record<string, unknown>
  const state = record.complianceState ?? null
  const checkIn = record.lastCheckInAt ?? null
  const observed = external.observedAt ?? null
  const imported = external.publishedAt ?? null
  if (
    !nullableString(state) ||
    !nullableTimestamp(checkIn) ||
    !nullableTimestamp(observed) ||
    !nullableTimestamp(imported)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    complianceState: state,
    lastCheckInAt: checkIn,
    observedAt: observed,
    publishedAt: imported,
  }
}

function parseCustodianPage(
  value: unknown,
  deviceId: string,
): DeviceCustodianPage {
  const record = exactRecord(value, [
    'deviceId',
    'items',
    'nextCursor',
    'directory',
    ...readOnlyFieldKeys(value),
  ])
  if (
    record.deviceId !== deviceId ||
    !Array.isArray(record.items) ||
    !nullableString(record.nextCursor)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    deviceId,
    items: record.items.map((entry) => parseCustodian(entry, deviceId)),
    nextCursor: record.nextCursor,
    ...(record.readOnlyFields === undefined
      ? {}
      : { readOnlyFields: record.readOnlyFields as string[] }),
    directory: parseDirectoryView(record.directory, deviceId),
  }
}

function parseNativeMetadata(value: unknown, id: string): NativeDeviceMetadata {
  const root = exactRecord(value, [
    'directory',
    'details',
    ...readOnlyFieldKeys(value),
  ])
  const details = exactRecord(root.details, nativeDetailKeys)
  const field = (key: NativeDetailKey): NativeDetail => {
    const item = exactRecord(details[key], [
      'value',
      'editedByUserId',
      'editedAt',
    ])
    if (
      !nullableString(item.value) ||
      !(item.editedByUserId === null || uuid(item.editedByUserId)) ||
      !(item.editedAt === null || timestamp(item.editedAt)) ||
      (item.editedAt === null) !== (item.editedByUserId === null) ||
      (item.editedAt === null && item.value !== null)
    ) {
      throw ConsoleAPIError.invalidResponse()
    }
    return {
      value: item.value,
      editedByUserId: item.editedByUserId,
      editedAt: item.editedAt,
    }
  }
  return {
    ...(root.readOnlyFields === undefined
      ? {}
      : { readOnlyFields: root.readOnlyFields as string[] }),
    directory: parseDirectoryView(root.directory, id),
    details: {
      assetTag: field('assetTag'),
      department: field('department'),
      location: field('location'),
    },
  }
}

function parseDirectoryView(value: unknown, deviceId: string): DirectoryView {
  const record = exactRecord(value, ['holder', 'current', 'history'])
  if (
    !['user', 'shared', 'label', 'unassigned'].includes(
      record.holder as string,
    ) ||
    !Array.isArray(record.history) ||
    (record.current === null) !== (record.holder === 'unassigned')
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    holder: record.holder as DirectoryView['holder'],
    current:
      record.current === null
        ? null
        : parseDirectoryAssignment(record.current, deviceId),
    history: record.history.map((entry) =>
      parseDirectoryAssignment(entry, deviceId),
    ),
  }
}

function parseDirectoryAssignment(
  value: unknown,
  deviceId: string,
): DirectoryAssignment {
  const record = exactRecord(value, [
    'id',
    'deviceId',
    'kind',
    'provider',
    'subjectId',
    'userName',
    'displayName',
    'directoryUserId',
    'label',
    'source',
    'verified',
    'startedAt',
    'endedAt',
    'endReason',
  ])
  if (
    !uuid(record.id) ||
    record.deviceId !== deviceId ||
    !['user', 'shared', 'label'].includes(record.kind as string) ||
    !nullableString(record.provider) ||
    !nullableString(record.subjectId) ||
    !nullableString(record.userName) ||
    !nullableString(record.displayName) ||
    !nullableUUID(record.directoryUserId) ||
    !nullableString(record.label) ||
    !['enrolment', 'manual', 'import'].includes(record.source as string) ||
    typeof record.verified !== 'boolean' ||
    !timestamp(record.startedAt) ||
    !nullableTimestamp(record.endedAt) ||
    (record.endedAt === null) !== (record.endReason === null) ||
    (record.endReason !== null &&
      record.endReason !== 'reassigned' &&
      record.endReason !== 'retired' &&
      record.endReason !== 'cleared')
  )
    throw ConsoleAPIError.invalidResponse()
  return record as unknown as DirectoryAssignment
}

function parseCustodian(value: unknown, deviceId: string): DeviceCustodian {
  const record = exactRecord(value, [
    'id',
    'deviceId',
    'label',
    'effectiveFrom',
    'effectiveUntil',
    'assignedByUserId',
    'recordedAt',
  ])
  if (
    !uuid(record.id) ||
    record.deviceId !== deviceId ||
    typeof record.label !== 'string' ||
    !timestamp(record.effectiveFrom) ||
    !nullableTimestamp(record.effectiveUntil) ||
    !uuid(record.assignedByUserId) ||
    !timestamp(record.recordedAt)
  )
    throw ConsoleAPIError.invalidResponse()
  return record as unknown as DeviceCustodian
}

function parseNotePage(value: unknown, deviceId: string): DeviceNotePage {
  const record = exactRecord(value, ['deviceId', 'items', 'nextCursor'])
  if (
    record.deviceId !== deviceId ||
    !Array.isArray(record.items) ||
    !nullableString(record.nextCursor)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    deviceId,
    items: record.items.map((entry) => parseNote(entry, deviceId)),
    nextCursor: record.nextCursor,
  }
}

function parseNote(value: unknown, deviceId: string): DeviceNote {
  const record = exactRecord(value, [
    'id',
    'deviceId',
    'createdByUserId',
    'createdAt',
    'redacted',
    'redactedAt',
    'redactedByUserId',
    'body',
    'currentRevision',
  ])
  const revision = exactRecord(record.currentRevision, [
    'id',
    'revisionNumber',
    'action',
    'actedByUserId',
    'actedAt',
  ])
  const revisionNumber = revision.revisionNumber
  if (
    !uuid(record.id) ||
    record.deviceId !== deviceId ||
    !uuid(record.createdByUserId) ||
    !timestamp(record.createdAt) ||
    typeof record.redacted !== 'boolean' ||
    !nullableTimestamp(record.redactedAt) ||
    !nullableUUID(record.redactedByUserId) ||
    !nullableString(record.body) ||
    !uuid(revision.id) ||
    typeof revisionNumber !== 'number' ||
    !Number.isSafeInteger(revisionNumber) ||
    revisionNumber < 1 ||
    (revision.action !== 'create' &&
      revision.action !== 'supersede' &&
      revision.action !== 'redact') ||
    !uuid(revision.actedByUserId) ||
    !timestamp(revision.actedAt) ||
    (record.redacted
      ? record.body !== null ||
        record.redactedAt === null ||
        record.redactedByUserId === null ||
        revision.action !== 'redact'
      : record.body === null ||
        record.redactedAt !== null ||
        record.redactedByUserId !== null ||
        revision.action === 'redact')
  )
    throw ConsoleAPIError.invalidResponse()
  return record as unknown as DeviceNote
}

function parseReceipt(
  value: unknown,
  deviceId: string,
  action: DeviceMetadataReceipt['action'],
): DeviceMetadataReceipt {
  const record = exactRecord(value, [
    'action',
    'deviceId',
    'subjectId',
    'recordedAt',
    'replayed',
  ])
  if (
    record.action !== action ||
    record.deviceId !== deviceId ||
    !uuid(record.subjectId) ||
    !timestamp(record.recordedAt) ||
    typeof record.replayed !== 'boolean'
  )
    throw ConsoleAPIError.invalidResponse()
  return record as unknown as DeviceMetadataReceipt
}

function exactRecord(
  value: unknown,
  keys: readonly string[],
): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const record = value as Record<string, unknown>
  if (
    Object.keys(record).length !== keys.length ||
    keys.some((key) => !(key in record))
  )
    throw ConsoleAPIError.invalidResponse()
  return record
}

function uuid(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(
      value,
    )
  )
}
function nullableUUID(value: unknown): boolean {
  return value === null || uuid(value)
}
function nullableString(value: unknown): value is string | null {
  return value === null || typeof value === 'string'
}
function nullableObject(value: unknown): boolean {
  return value === null || (typeof value === 'object' && !Array.isArray(value))
}
function timestamp(value: unknown): value is string {
  return typeof value === 'string' && Number.isFinite(Date.parse(value))
}
function nullableTimestamp(value: unknown): value is string | null {
  return value === null || timestamp(value)
}
