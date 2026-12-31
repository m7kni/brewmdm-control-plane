import { useConnectorDraft } from './use-connector-draft'
import { useState, type FormEvent } from 'react'
import {
  Button,
  ConfirmWithBlastRadius,
  Panel,
  Timestamp,
} from '../../components'
import { DocumentationLink } from '../../components/documentation-link'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
  toConsoleAPIError,
} from '../../lib/console-api-error'
import { connectorGuideHrefs } from '../../lib/runbook-links'
import { readCSRFCookie } from '../../lib/session-elevation'
import { useConsoleQuery } from '../../lib/use-console-query'
import { intuneConnectionSectionId } from './runtime-settings-model'

const path = '/api/v1/settings/intune'

const labels = {
  disconnected: 'Disconnected',
  'restart-required': 'Saved - restart required',
  'awaiting-sync': 'Waiting for the first sync',
  current: 'Connected',
  stale: 'Last sync is out of date',
  failed: 'Sync failed',
} as const

const failureAdvice = new Map([
  [
    'credential-unavailable',
    'Re-enter and save the client secret, then restart the server.',
  ],
  [
    'credential-rejected',
    'Check the Microsoft Entra tenant, application ID and client secret. Replace the secret if it has expired.',
  ],
  [
    'permission-denied',
    'Check the application has DeviceManagementManagedDevices.Read.All and Device.Read.All with admin consent.',
  ],
  [
    'provider-throttled',
    'Microsoft Graph is throttling the connection. Check again after the next sync.',
  ],
])

type Connection = {
  readonly state: keyof typeof labels
  readonly connectionId: string | null
  readonly tenantId: string | null
  readonly clientId: string | null
  readonly cadenceSeconds: number
  readonly lastSuccessfulAt: string | null
  readonly failureClass: string | null
}

function isConnection(value: unknown): value is Connection {
  if (typeof value !== 'object' || value === null) return false
  const fields = value as Record<string, unknown>
  return (
    typeof fields.state === 'string' &&
    Object.hasOwn(labels, fields.state) &&
    typeof fields.cadenceSeconds === 'number' &&
    Number.isSafeInteger(fields.cadenceSeconds) &&
    [
      'connectionId',
      'tenantId',
      'clientId',
      'lastSuccessfulAt',
      'failureClass',
    ].every((key) => typeof fields[key] === 'string' || fields[key] === null) &&
    (fields.state === 'disconnected') === (fields.connectionId === null)
  )
}

async function request(body?: object, signal?: AbortSignal) {
  const csrf = readCSRFCookie(document.cookie)
  if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
  const response = await fetch(path, {
    method: body === undefined ? 'GET' : 'PUT',
    credentials: 'same-origin',
    redirect: 'error',
    headers:
      body === undefined
        ? { 'X-CSRF-Token': csrf }
        : { 'X-CSRF-Token': csrf, 'Content-Type': 'application/json' },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    ...(signal === undefined ? {} : { signal }),
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  const value: unknown = await response.json()
  if (!isConnection(value)) throw ConsoleAPIError.invalidResponse()
  return value
}

/** Settings entry for the read-only Microsoft Graph connection. */
export function IntuneConnection({ mayWrite }: { readonly mayWrite: boolean }) {
  const query = useConsoleQuery({
    key: 'intune-connection',
    load: (signal) => request(undefined, signal),
  })
  const [saving, setSaving] = useState(false)
  const [confirming, setConfirming] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const connection =
    query.state.status === 'ready' && !query.state.refreshing
      ? query.state.data
      : null

  type PublicFields = {
    tenantId: string
    clientId: string
    cadenceSeconds: number
  }
  const [conflict, setConflict] = useState<PublicFields | null>(null)
  const draft = useConnectorDraft(saving, conflict !== null)
  async function mutate(body: object, fields?: PublicFields) {
    setSaving(true)
    setError(null)
    try {
      await request(body)
      setConflict(null)
      draft.clear()
      query.reload()
    } catch (problem) {
      if (
        problem instanceof ConsoleAPIError &&
        problem.cause.kind === 'http-status' &&
        problem.cause.status === 409
      ) {
        setConflict(fields ?? null)
        draft.clear()
        setError(
          'The connection changed. Review the current settings before trying again.',
        )
        query.reload()
      } else {
        setError(
          consoleAPIErrorMessage(
            toConsoleAPIError(problem) ?? ConsoleAPIError.invalidResponse(),
            'write',
          ),
        )
      }
    } finally {
      setSaving(false)
    }
  }

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (connection === null || saving) return
    const form = event.currentTarget
    const data = new FormData(form)
    const secret = form.elements.namedItem('clientSecret')
    if (secret instanceof HTMLInputElement) secret.value = ''
    const fields = {
      tenantId: String(data.get('tenantId') ?? '').trim(),
      clientId: String(data.get('clientId') ?? '').trim(),
      cadenceSeconds: Number(data.get('cadenceSeconds')),
    }
    void mutate(
      {
        expectedConnectionId: connection.connectionId,
        ...fields,
        clientSecret: String(data.get('clientSecret') ?? ''),
      },
      fields,
    )
  }

  const disconnectImpact =
    'Stops new inventory reads and removes the current imported view. Retained records and bindings are not deleted.'
  return (
    <Panel>
      <section aria-label="Intune connection">
        <h2 id={intuneConnectionSectionId}>Connection status</h2>
        <p>
          Read managed device and group metadata from Intune. This connection
          does not write to Microsoft Graph.{' '}
          <DocumentationLink href={connectorGuideHrefs.externalDeviceMetadata}>
            Connection setup and restart instructions
          </DocumentationLink>
        </p>
        <Button
          variant="secondary"
          icon="refresh"
          onClick={query.reload}
          disabled={saving || draft.dirty}
        >
          Refresh
        </Button>
        <p role="status">
          {connection === null
            ? query.state.status === 'loading' ||
              (query.state.status === 'ready' && query.state.refreshing)
              ? 'Checking connection status…'
              : 'Connection status is unknown. Refresh to try again.'
            : labels[connection.state]}
        </p>
        {query.state.status === 'partial' ? (
          <p className="text-ink-muted">
            Last known state {labels[query.state.data.state]}.
          </p>
        ) : null}
        {connection !== null ? (
          <>
            <p>
              Last successful sync:{' '}
              {connection.lastSuccessfulAt === null ? (
                'None for this connection'
              ) : (
                <Timestamp
                  value={{
                    kind: 'rfc3339',
                    value: connection.lastSuccessfulAt,
                  }}
                />
              )}
            </p>
            {connection.state === 'failed' ? (
              <p>
                {failureAdvice.get(connection.failureClass ?? '') ??
                  'Check server access to Microsoft Graph and try again after the next sync.'}
              </p>
            ) : null}
            {mayWrite ? (
              <>
                <p>
                  Restart the server after saving changes. Replacing the tenant
                  does not carry over its device bindings.
                </p>
                {conflict ? (
                  <>
                    <p>
                      {connection.connectionId === null
                        ? 'The stored connection is disconnected.'
                        : `Stored tenant: ${connection.tenantId}. Application: ${connection.clientId}. Sync interval: ${connection.cadenceSeconds} seconds.`}{' '}
                      Review your draft and enter the client secret again to
                      save it.
                    </p>
                    <Button
                      variant="secondary"
                      disabled={saving}
                      onClick={() => {
                        setConflict(null)
                        draft.clear()
                        setError(null)
                      }}
                    >
                      Discard Intune draft
                    </Button>
                  </>
                ) : null}
                <form
                  onChange={draft.onChange}
                  onReset={draft.clear}
                  key={
                    conflict
                      ? 'draft'
                      : (connection.connectionId ?? 'disconnected')
                  }
                  onSubmit={save}
                >
                  <fieldset disabled={saving}>
                    <legend>Connection credentials</legend>
                    <label>
                      Tenant ID{' '}
                      <input
                        name="tenantId"
                        defaultValue={
                          conflict?.tenantId ?? connection.tenantId ?? ''
                        }
                        required
                      />
                    </label>
                    <label>
                      Application ID{' '}
                      <input
                        name="clientId"
                        defaultValue={
                          conflict?.clientId ?? connection.clientId ?? ''
                        }
                        required
                      />
                    </label>
                    <label>
                      Client secret{' '}
                      <input
                        name="clientSecret"
                        type="password"
                        autoComplete="new-password"
                        required
                      />
                    </label>
                    <label>
                      Sync interval (seconds){' '}
                      <input
                        name="cadenceSeconds"
                        type="number"
                        min={60}
                        defaultValue={
                          conflict?.cadenceSeconds ?? connection.cadenceSeconds
                        }
                        required
                      />
                    </label>
                    <Button type="submit">
                      {connection.connectionId === null
                        ? 'Connect Intune'
                        : 'Save and rotate credentials'}
                    </Button>
                    {draft.dirty && !conflict ? (
                      <Button type="reset" variant="secondary">
                        Cancel edit
                      </Button>
                    ) : null}
                    {connection.connectionId === null ? null : (
                      <Button
                        variant="secondary"
                        onClick={() => setConfirming(true)}
                      >
                        Disconnect Intune
                      </Button>
                    )}
                  </fieldset>
                </form>
              </>
            ) : null}
          </>
        ) : null}
        {error === null ? null : <p role="alert">{error}</p>}
        <ConfirmWithBlastRadius
          open={confirming && connection?.connectionId != null && mayWrite}
          title="Disconnect Intune?"
          actionLabel="Disconnect"
          object={{ kind: 'Connection', name: 'Intune' }}
          blastRadius={disconnectImpact}
          impact={{ kind: 'fleet-change', description: disconnectImpact }}
          busy={saving}
          onCancel={() => setConfirming(false)}
          onConfirm={() => {
            setConfirming(false)
            if (connection?.connectionId != null) {
              void mutate({
                expectedConnectionId: connection.connectionId,
                disconnect: true,
              })
            }
          }}
        />
      </section>
    </Panel>
  )
}
