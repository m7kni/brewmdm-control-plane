import { useBusyOverlay } from '../../components/unsaved-changes'
import { useState } from 'react'
import { Button, Panel, QueryBoundary } from '../../components'
import { IdentifierCopy } from '../../components/identifier-copy'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/session-elevation'
import { useConsoleQuery } from '../../lib/use-console-query'
import { ConfirmedAction } from './ConfirmedAction'

export type GitWebhook = { revision: number; saved: boolean; secret?: string }

/** Reads whether a webhook secret is saved, or creates or removes it. Only the
 * answer that creates a secret holds it. */
export async function gitWebhookRequest(
  cookie: string,
  send: typeof fetch,
  body?: { expectedRevision: number; enabled: boolean },
  signal?: AbortSignal,
): Promise<GitWebhook> {
  const csrf = readCSRFCookie(cookie)
  if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
  const response = await send('/api/v1/settings/git-webhook', {
    method: body === undefined ? 'GET' : 'PUT',
    credentials: 'same-origin',
    redirect: 'error',
    headers: {
      'X-CSRF-Token': csrf,
      ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    ...(signal === undefined ? {} : { signal }),
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  const value = (await response.json()) as Partial<GitWebhook> | null
  const creates = body?.enabled === true
  if (
    typeof value?.revision !== 'number' ||
    !Number.isSafeInteger(value.revision) ||
    typeof value.saved !== 'boolean' ||
    (creates && typeof value.secret !== 'string')
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    revision: value.revision,
    saved: value.saved,
    ...(creates && value.secret !== undefined ? { secret: value.secret } : {}),
  }
}

export function GitWebhookView({
  webhook,
  secret,
  origin,
  writable,
  busy,
  error,
  onSave,
}: {
  webhook: GitWebhook
  /** The secret made in this visit. It cannot be read again. */
  secret: string
  origin: string
  writable: boolean
  busy: boolean
  error: string
  onSave: (enabled: boolean) => void
}) {
  return (
    <>
      <p role="status">
        {webhook.saved
          ? 'A webhook secret is saved. It cannot be shown again.'
          : 'No webhook is set up. The server compares every hour.'}
      </p>
      {webhook.saved ? (
        <>
          <p>
            On GitHub, open the repository&apos;s webhook settings and add a
            webhook with this payload URL, the content type{' '}
            <code>application/json</code>, the secret, and only the push event.
          </p>
          <IdentifierCopy
            value={`${origin}/api/v1/fleet-config/git-webhook`}
            label="payload URL"
          />
        </>
      ) : null}
      {secret ? (
        <div>
          <p>
            Copy this secret now. It is not shown after you leave this page.
          </p>
          <IdentifierCopy value={secret} label="secret" />
        </div>
      ) : null}
      {error ? (
        <p className="text-fail" role="alert">
          {error}
        </p>
      ) : null}
      {writable ? (
        <div className="flex flex-wrap gap-2">
          {webhook.saved ? (
            <>
              <ConfirmedAction
                key={`replace-${webhook.revision}`}
                label="Replace secret"
                confirm="Replace secret now"
                consequence="GitHub deliveries are refused until you put the new secret on GitHub."
                busy={busy}
                onConfirm={() => onSave(true)}
              />
              <ConfirmedAction
                key={`remove-${webhook.revision}`}
                label="Remove webhook"
                confirm="Remove webhook now"
                consequence="GitHub deliveries are refused. The hourly comparison continues. Delete the webhook on GitHub too."
                busy={busy}
                onConfirm={() => onSave(false)}
              />
            </>
          ) : (
            <Button disabled={busy} onClick={() => onSave(true)}>
              Create webhook secret
            </Button>
          )}
        </div>
      ) : null}
    </>
  )
}

export function GitWebhookPanel({ writable }: { writable: boolean }) {
  const query = useConsoleQuery({
    key: 'git-webhook',
    load: (signal) =>
      gitWebhookRequest(document.cookie, fetch, undefined, signal),
  })
  const [written, setWritten] = useState<GitWebhook | null>(null)
  const [busy, setBusy] = useState(false)
  useBusyOverlay(busy)
  const [error, setError] = useState('')
  async function save(revision: number, enabled: boolean) {
    setBusy(true)
    setError('')
    try {
      const saved = await gitWebhookRequest(document.cookie, fetch, {
        expectedRevision: revision,
        enabled,
      })
      setWritten(saved)
      query.reload()
    } catch {
      setError(
        'The webhook was not changed. Check your access, or refresh the page and try again.',
      )
    } finally {
      setBusy(false)
    }
  }
  return (
    <Panel>
      <h2 id="git-webhook" className="font-semibold">
        GitHub webhook
      </h2>
      <p>
        Optional. GitHub tells this server about a push, and the server compares
        the repository within about a minute instead of within the hour. This
        needs a saved repository token. It applies nothing. GitHub must be able
        to reach this server.
      </p>
      <QueryBoundary
        state={query.state}
        subject="GitHub webhook"
        capability="governance.read"
        empty={{ when: () => false, view: null }}
        onRetry={query.reload}
      >
        {(read) => {
          // Only the write response can supply the secret for its revision.
          const webhook =
            written !== null && written.revision >= read.revision
              ? written
              : read
          return (
            <GitWebhookView
              webhook={webhook}
              secret={webhook.secret ?? ''}
              origin={window.location.origin}
              writable={writable}
              busy={busy}
              error={error}
              onSave={(enabled) => void save(webhook.revision, enabled)}
            />
          )
        }}
      </QueryBoundary>
    </Panel>
  )
}
