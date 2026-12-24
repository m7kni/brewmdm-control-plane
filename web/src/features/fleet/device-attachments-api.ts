import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export interface DeviceAttachment {
  readonly id: string
  readonly deviceId: string
  readonly fileName: string
  readonly mediaType: string
  readonly byteSize: number
  readonly sha256: string
  readonly uploadedByUserId: string
  readonly uploadedAt: string
}

export interface DeviceAttachmentList {
  readonly deviceId: string
  readonly items: readonly DeviceAttachment[]
  readonly maximumAttachmentBytes: number
  readonly maximumAttachmentsPerDevice: number
}

export interface DeviceAttachmentsClient {
  list(deviceId: string): Promise<DeviceAttachmentList>
  upload(deviceId: string, file: File): Promise<DeviceAttachment>
  download(deviceId: string, attachmentId: string): Promise<Blob>
  remove(deviceId: string, attachmentId: string): Promise<void>
}

export function createDeviceAttachmentsClient(
  options: {
    readonly fetch?: typeof fetch
    readonly cookies?: () => string
  } = {},
): DeviceAttachmentsClient {
  const requestFetch =
    options.fetch ?? ((input, init) => globalThis.fetch(input, init))
  const cookies = options.cookies ?? (() => document.cookie)

  async function send(
    path: string,
    init: {
      readonly method: 'GET' | 'POST' | 'DELETE'
      readonly body?: FormData
    },
  ): Promise<Response> {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
    let response: Response
    try {
      response = await requestFetch(path, {
        method: init.method,
        credentials: 'same-origin',
        redirect: 'error',
        headers: new Headers({ 'X-CSRF-Token': csrf }),
        body: init.body,
      })
    } catch {
      throw (
        ConsoleAPIError.fromTransportFailure(new DOMException('failed')) ??
        ConsoleAPIError.invalidResponse()
      )
    }
    if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
    return response
  }

  const base = (deviceId: string) =>
    `/api/v1/devices/${encodeURIComponent(deviceId)}/attachments`

  return {
    async list(deviceId) {
      const response = await send(base(deviceId), { method: 'GET' })
      return parseAttachmentList(await readJSON(response), deviceId)
    },
    async upload(deviceId, file) {
      const form = new FormData()
      form.append('file', file)
      const response = await send(base(deviceId), {
        method: 'POST',
        body: form,
      })
      return parseAttachment(await readJSON(response), deviceId)
    },
    async download(deviceId, attachmentId) {
      const response = await send(
        `${base(deviceId)}/${encodeURIComponent(attachmentId)}/content`,
        { method: 'GET' },
      )
      return response.blob()
    },
    async remove(deviceId, attachmentId) {
      await send(`${base(deviceId)}/${encodeURIComponent(attachmentId)}`, {
        method: 'DELETE',
      })
    },
  }
}

async function readJSON(response: Response): Promise<unknown> {
  try {
    return (await response.json()) as unknown
  } catch {
    throw ConsoleAPIError.invalidResponse()
  }
}

function parseAttachmentList(
  value: unknown,
  deviceId: string,
): DeviceAttachmentList {
  const record = exactRecord(value, [
    'deviceId',
    'items',
    'maximumAttachmentBytes',
    'maximumAttachmentsPerDevice',
  ])
  if (
    record.deviceId !== deviceId ||
    !Array.isArray(record.items) ||
    !nonNegativeInt(record.maximumAttachmentBytes) ||
    !nonNegativeInt(record.maximumAttachmentsPerDevice)
  ) {
    throw ConsoleAPIError.invalidResponse()
  }
  return {
    deviceId,
    items: record.items.map((item) => parseAttachment(item, deviceId)),
    maximumAttachmentBytes: record.maximumAttachmentBytes,
    maximumAttachmentsPerDevice: record.maximumAttachmentsPerDevice,
  }
}

function parseAttachment(value: unknown, deviceId: string): DeviceAttachment {
  const record = exactRecord(value, [
    'id',
    'deviceId',
    'fileName',
    'mediaType',
    'byteSize',
    'sha256',
    'uploadedByUserId',
    'uploadedAt',
  ])
  if (
    typeof record.id !== 'string' ||
    record.deviceId !== deviceId ||
    typeof record.fileName !== 'string' ||
    typeof record.mediaType !== 'string' ||
    !positiveInt(record.byteSize) ||
    typeof record.sha256 !== 'string' ||
    typeof record.uploadedByUserId !== 'string' ||
    typeof record.uploadedAt !== 'string' ||
    !Number.isFinite(Date.parse(record.uploadedAt))
  ) {
    throw ConsoleAPIError.invalidResponse()
  }
  return value as DeviceAttachment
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

function nonNegativeInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}

function positiveInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0
}
