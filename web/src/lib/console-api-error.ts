export type ConsoleAPIErrorCause =
  | {
      readonly kind: 'http-status'
      readonly status: number
      readonly code: string | null
      readonly detail: string | null
      readonly reason?: string
      readonly retryable: boolean
      readonly requestId: string | null
      readonly parameter: string | null
      // The profile routes name a refused key beyond `parameter`: the payload
      // type that carries it, the declaration that replaces a removed key, and
      // the key path itself when it is longer than `parameter` keeps (display
      // text only, at most parameterTextLimit characters).
      readonly payloadType: string | null
      readonly replacement: string | null
      readonly parameterText: string | null
      // Set when the refused payload is already stored (payloadRefusalText).
      readonly declarationIdentifier?: string
    }
  | {
      readonly kind: 'transport-failure'
      readonly retryable: true
      readonly requestId: null
      readonly parameter: null
    }
  | {
      readonly kind: 'invalid-response'
      readonly retryable: true
      readonly requestId: string | null
      readonly parameter: null
    }

const safeValue = /^[A-Za-z][A-Za-z0-9._-]{0,127}$/u
const safeRequestId = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u
const safeText = /^[A-Za-z][A-Za-z0-9._-]*$/u
const parameterTextLimit = 1024

function validStatus(status: number): boolean {
  return Number.isInteger(status) && status >= 100 && status <= 599
}

function defaultRetryable(status: number): boolean {
  return status === 408 || status === 425 || status === 429 || status >= 500
}

function validString(
  value: unknown,
  pattern: RegExp,
  maximum: number,
): string | null {
  return typeof value === 'string' &&
    value.length > 0 &&
    value.length <= maximum &&
    pattern.test(value)
    ? value
    : null
}

function validDetail(value: unknown): string | null {
  return typeof value === 'string' &&
    value.length > 0 &&
    value.length <= 240 &&
    !value.includes('\u0000') &&
    !value.includes('\r') &&
    !value.includes('\n')
    ? value
    : null
}

function responseFailure(value: unknown): {
  readonly code: string | null
  readonly detail: string | null
  readonly reason?: string
  readonly retryable: boolean | null
  readonly requestId: string | null
  readonly parameter: string | null
  readonly payloadType: string | null
  readonly replacement: string | null
  readonly parameterText: string | null
  readonly declarationIdentifier?: string | null
} {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return {
      code: null,
      detail: null,
      retryable: null,
      requestId: null,
      parameter: null,
      payloadType: null,
      replacement: null,
      parameterText: null,
    }
  }
  const record = value as Record<string, unknown>
  const reason = validString(record.reason, safeValue, 128)
  return {
    code: validString(record.error, safeValue, 128),
    detail: validDetail(record.cause),
    ...(reason === null ? {} : { reason }),
    retryable: typeof record.retryable === 'boolean' ? record.retryable : null,
    requestId: validString(record.requestId, safeRequestId, 128),
    parameter: validString(record.parameter, safeValue, 128),
    payloadType: validString(record.payloadType, safeValue, 128),
    replacement: validString(record.replacement, safeValue, 128),
    parameterText: validString(record.parameter, safeText, parameterTextLimit),
    declarationIdentifier: validString(
      record.declarationIdentifier,
      safeText,
      parameterTextLimit,
    ),
  }
}

export type ConsoleOperation = 'read' | 'write'

const transportFailureMessage = 'Browser could not reach server.'
const invalidResponseMessage = 'Server returned invalid response.'
const rawTransportText =
  /\bHTTP\/?\s*[\d.]*\s*[1-5]\d\d\b|Console API request failed/iu

/**
 * Operator wording for a status. Only a caller that knows it is reading may
 * say the data is not available yet: a missing target on a write is a
 * different fact, and an unknown operation must not claim either.
 */
export function consoleHTTPStatusMessage(
  status: number,
  operation?: ConsoleOperation,
): string {
  switch (status) {
    case 400:
    case 422:
      return 'The server could not accept this request.'
    case 401:
    case 403:
      return 'This session is not permitted to perform this action.'
    case 404:
      return operation === 'read'
        ? 'This data is not available on this server yet.'
        : 'The server could not find this item. It may have been removed.'
    case 405:
    case 501:
      return 'This server does not support this action yet.'
    case 408:
    case 504:
      return 'The server took too long to respond.'
    case 409:
    case 412:
    case 428:
      return 'This changed on the server before the request finished. Refresh and try again.'
    case 410:
      return 'This item is no longer available on this server.'
    case 413:
      return 'This request is too large for the server to accept.'
    case 425:
    case 429:
      return 'The server is busy. Try again shortly.'
    case 502:
    case 503:
      return 'The server is temporarily unavailable.'
    default:
      return 'The server could not complete this request.'
  }
}

// The server's distinct step-up refusal (issue 1550). The console confirms with the
// identity provider in place and retries; this is what a control shows when that prompt
// was declined or failed, so it names the recovery step.
const stepUpRecoveryText =
  'This action needs a recent sign-in. Choose it again and confirm with your identity provider when asked. Nothing was changed.'

// The server's fixed causes for a declaration payload the pinned Apple schema
// refuses (issue 1725). They are the server's own judgement before anything is
// stored or sent; a device's report about a delivered declaration is shown on
// the device and declaration status views instead.
const payloadRefusalSentences: Readonly<Record<string, string>> = {
  'payload-key-required': 'is required and has no value',
  'payload-key-unknown': "is not a key in Apple's schema",
  'payload-value-type': 'has a value of the wrong type',
  'payload-value-refused': "has a value outside what Apple's schema allows",
  'payload-condition':
    "does not fit Apple's rule for which keys go together here",
  'payload-agent-denied': 'would stop the BrewMDM agent from running',
  'payload-agent-identity':
    "needs the binary's exact Team ID or signing ID beside it, to show that the rule can't match the BrewMDM agent",
  'payload-agent-not-allowed':
    'does not allow the BrewMDM agent, which the server adds to every revision it saves',
}

export interface PayloadRefusal {
  readonly cause: string | null
  readonly parameter: string | null
  readonly declarationIdentifier?: string
}

// Null for any other cause.
export function payloadRefusalText(refusal: PayloadRefusal): string | null {
  const sentence =
    refusal.cause !== null &&
    Object.hasOwn(payloadRefusalSentences, refusal.cause)
      ? payloadRefusalSentences[refusal.cause]
      : null
  if (sentence === null) return null
  const subject = refusal.parameter ?? 'A key in the payload'
  // The builder cannot reopen the type these causes are about.
  const repair = refusal.cause?.startsWith('payload-agent-')
    ? 'Send a corrected revision through the API, or publish a replacement to the same devices through an activation. Withdraw the old policy only when you can identify every device that the withdrawal affects and each reports the current replacement revision as active and valid. The declaration identifier and revision token must match exactly, including case, and an earlier revision does not count. While both are active, macOS keeps the deny rules of both and allows only binaries that both allow lists name, although Always Allow Managed Apps in the replacement can allow managed apps that the old list excluded. Use the declaration unassignment API for direct assignments, and the configuration withdrawal API for group assignments, which withdraws the old policy from all its targets. Then try again.'
    : 'Save a corrected revision of it, or unassign it, then try again.'
  return refusal.declarationIdentifier === undefined
    ? `${subject} ${sentence}. Nothing was saved.`
    : `The stored configuration ${refusal.declarationIdentifier} needs repair: ${subject} ${sentence}. ${repair} Nothing was changed.`
}

function causeMessage(
  cause: ConsoleAPIErrorCause,
  operation?: ConsoleOperation,
): string {
  switch (cause.kind) {
    case 'http-status': {
      if (cause.code === 'step-up-required') return stepUpRecoveryText
      const refused = payloadRefusalText({
        cause: cause.detail,
        parameter: cause.parameterText,
        declarationIdentifier: cause.declarationIdentifier,
      })
      if (refused !== null) return refused
      return cause.detail !== null && !rawTransportText.test(cause.detail)
        ? cause.detail
        : consoleHTTPStatusMessage(cause.status, operation)
    }
    case 'transport-failure':
      return transportFailureMessage
    case 'invalid-response':
      return invalidResponseMessage
  }
}

export class ConsoleAPIError extends Error {
  readonly cause: ConsoleAPIErrorCause

  private constructor(cause: ConsoleAPIErrorCause) {
    super(causeMessage(cause))
    this.name = 'ConsoleAPIError'
    this.cause = Object.freeze(cause)
  }

  static fromHTTPStatus(
    status: number,
    details: Partial<
      Extract<ConsoleAPIErrorCause, { readonly kind: 'http-status' }>
    > = {},
  ): ConsoleAPIError {
    if (!validStatus(status)) return ConsoleAPIError.invalidResponse()
    return new ConsoleAPIError({
      kind: 'http-status',
      status,
      code: details.code ?? null,
      detail: details.detail ?? null,
      ...(details.reason === undefined ? {} : { reason: details.reason }),
      retryable: details.retryable ?? defaultRetryable(status),
      requestId: details.requestId ?? null,
      parameter: details.parameter ?? null,
      payloadType: details.payloadType ?? null,
      replacement: details.replacement ?? null,
      parameterText: details.parameterText ?? details.parameter ?? null,
      ...(details.declarationIdentifier === undefined
        ? {}
        : { declarationIdentifier: details.declarationIdentifier }),
    })
  }

  static async fromHTTPResponse(response: Response): Promise<ConsoleAPIError> {
    const body = await response
      .clone()
      .json()
      .catch(() => null)
    const parsed = responseFailure(body)
    const requestId =
      parsed.requestId ??
      validString(response.headers.get('X-Request-ID'), safeRequestId, 128)
    return ConsoleAPIError.fromHTTPStatus(response.status, {
      code: parsed.code,
      detail: parsed.detail,
      reason: parsed.reason,
      retryable: parsed.retryable ?? undefined,
      requestId,
      parameter: parsed.parameter,
      payloadType: parsed.payloadType,
      replacement: parsed.replacement,
      parameterText: parsed.parameterText,
      declarationIdentifier: parsed.declarationIdentifier ?? undefined,
    })
  }

  static fromTransportFailure(error: unknown): ConsoleAPIError | null {
    return typeof DOMException !== 'undefined' &&
      error instanceof DOMException &&
      error.name === 'AbortError'
      ? null
      : new ConsoleAPIError({
          kind: 'transport-failure',
          retryable: true,
          requestId: null,
          parameter: null,
        })
  }

  static invalidResponse(requestId: string | null = null): ConsoleAPIError {
    return new ConsoleAPIError({
      kind: 'invalid-response',
      retryable: true,
      requestId: validString(requestId, safeRequestId, 128),
      parameter: null,
    })
  }
}

export function consoleAPIErrorMessage(
  error: ConsoleAPIError,
  operation?: ConsoleOperation,
): string {
  return causeMessage(error.cause, operation)
}

/**
 * Classifies anything a console read can throw. Null means the request was
 * aborted, which is not a failure to show.
 */
export function toConsoleAPIError(error: unknown): ConsoleAPIError | null {
  if (error instanceof ConsoleAPIError) return error
  if (typeof DOMException !== 'undefined' && error instanceof DOMException) {
    return error.name === 'AbortError'
      ? null
      : ConsoleAPIError.invalidResponse()
  }
  if (error instanceof TypeError) {
    return ConsoleAPIError.fromTransportFailure(error)
  }
  if (error !== null && typeof error === 'object' && 'status' in error) {
    const carried = error as {
      readonly status: unknown
      readonly failure?: unknown
      readonly requestId?: unknown
    }
    if (carried.failure instanceof ConsoleAPIError) return carried.failure
    if (carried.status === null) {
      return ConsoleAPIError.fromTransportFailure(error)
    }
    if (typeof carried.status === 'number') {
      return ConsoleAPIError.fromHTTPStatus(carried.status, {
        requestId: validString(carried.requestId, safeRequestId, 128),
      })
    }
  }
  return ConsoleAPIError.invalidResponse()
}

export function consoleAPIErrorIsPermission(error: ConsoleAPIError): boolean {
  return (
    error.cause.kind === 'http-status' &&
    (error.cause.status === 401 ||
      error.cause.status === 403 ||
      error.cause.code === 'unauthorized' ||
      error.cause.code === 'forbidden')
  )
}

export function consoleAPIErrorRequestId(
  error: ConsoleAPIError,
): string | null {
  return error.cause.requestId
}

/** Whether the server asked for an in-place step-up (issue 1550). */
export function consoleAPIErrorIsStepUp(error: ConsoleAPIError): boolean {
  return (
    error.cause.kind === 'http-status' &&
    error.cause.code === 'step-up-required'
  )
}

export function consoleAPIErrorRetryable(error: ConsoleAPIError): boolean {
  return error.cause.retryable && !consoleAPIErrorIsPermission(error)
}
