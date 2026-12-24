import { useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { Alert, AlertAction, AlertDescription, AlertTitle } from '@m7kni/ui'

import {
  consoleAPIErrorIsPermission,
  consoleAPIErrorMessage,
  consoleAPIErrorRetryable,
  type ConsoleAPIError,
  type ConsoleOperation,
} from '../lib/console-api-error'
import { capabilityLabel } from '../lib/capability-labels'
import { Icon } from './icon'
import { Toast } from './toast'

export type ErrorStateProps = {
  readonly title?: string
  readonly message: string
  readonly action?: ReactNode
  readonly failure?: ConsoleAPIError
  readonly capability?: string
  readonly operation?: ConsoleOperation
}

export function ErrorState({
  title,
  message,
  action,
  failure,
  capability,
  operation,
}: ErrorStateProps) {
  const permissionDenied =
    failure !== undefined && consoleAPIErrorIsPermission(failure)
  const retryable = failure === undefined || consoleAPIErrorRetryable(failure)
  const detail =
    failure === undefined ? message : consoleAPIErrorMessage(failure, operation)
  const requestId = failure?.cause.requestId ?? null
  return (
    <Alert
      variant={permissionDenied ? 'default' : 'destructive'}
      data-permission={permissionDenied || undefined}
    >
      <Icon name={permissionDenied ? 'lock' : 'error'} size={20} />
      {title ? (
        <AlertTitle role="heading" aria-level={3}>
          {title}
        </AlertTitle>
      ) : null}
      <AlertDescription>
        <p>{failure === undefined ? message : `${detail} ${message}`}</p>
        {permissionDenied && capability ? (
          <RequiredPermission capability={capability} />
        ) : null}
        {requestId ? <RequestId requestId={requestId} /> : null}
      </AlertDescription>
      {retryable && action ? <AlertAction>{action}</AlertAction> : null}
    </Alert>
  )
}

/** Plain words first; the identifier stays for a support request. */
export function RequiredPermission({
  capability,
}: {
  readonly capability: string
}) {
  const label = capabilityLabel(capability)
  return (
    <p>
      Required permission: {label === null ? null : `${label} `}(
      <code>{capability}</code>)
    </p>
  )
}

export function RequestId({ requestId }: { readonly requestId: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <>
      <p className="ui-error-state__request-id">
        Request ID <code>{requestId}</code>
        <button
          type="button"
          onClick={() => {
            const clipboard = navigator.clipboard
            if (clipboard === undefined) return
            void clipboard.writeText(requestId).then(
              () => setCopied(true),
              () => setCopied(false),
            )
          }}
        >
          Copy
        </button>
      </p>
      {copied
        ? createPortal(
            <div className="ui-copy-notice">
              <Toast
                type="success"
                title="Request ID copied"
                message="Share this identifier with support."
                onDismiss={() => setCopied(false)}
              />
            </div>,
            document.body,
          )
        : null}
    </>
  )
}
