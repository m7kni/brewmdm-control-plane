import { useConnectorDraft } from './use-connector-draft'
import { NativeSelect } from '@m7kni/ui'
import { useState, type FormEvent } from 'react'
import {
  Button,
  EmptyState,
  Field,
  Panel,
  QueryBoundary,
} from '../../components'
import { DocumentationLink } from '../../components/documentation-link'
import { connectorGuideHrefs } from '../../lib/runbook-links'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  createOutboundMailApi,
  type OutboundMailView,
} from './runtime-settings-api'

const api = createOutboundMailApi()
const states: Record<OutboundMailView['state'], string> = {
  unconfigured: 'No outbound email connection is saved.',
  'not-tested': 'Connection saved. Send a test to check delivery.',
  usable: 'The provider accepted the test email.',
  failed:
    'Test delivery failed. Check the sender and replace the credential if needed.',
}

export function OutboundMailPanel({ writable }: { writable: boolean }) {
  const [refresh, setRefresh] = useState(0)
  const reload = () => setRefresh((value) => value + 1)
  const query = useConsoleQuery({
    key: `outbound-mail-${refresh}`,
    load: (signal) => api.read(signal),
    missing: 'Outbound email',
  })
  return (
    <Panel>
      <h2 id="outbound-email" className="font-semibold">
        Mail connection
      </h2>
      <p>
        <DocumentationLink href={connectorGuideHrefs.outboundEmail}>
          Outbound email setup and restart instructions
        </DocumentationLink>
      </p>
      <QueryBoundary
        state={query.state}
        subject="outbound email"
        capability="governance.read"
        empty={{
          // Keep the setup form and any pending disconnect notice in Connection.
          when: (view) =>
            view.state === 'unconfigured' && !writable && !view.restartPending,
          view: (
            <EmptyState
              title="No outbound email connection is saved."
              description="An administrator with settings write access can save a connection here."
              action={
                <Button variant="secondary" onClick={reload}>
                  Refresh connection
                </Button>
              }
            />
          ),
        }}
        onRetry={reload}
      >
        {(view) => (
          <Connection
            key={view.revision}
            initial={view}
            writable={writable}
            reload={reload}
          />
        )}
      </QueryBoundary>
    </Panel>
  )
}

function Connection({
  initial,
  writable,
  reload,
}: {
  initial: OutboundMailView
  writable: boolean
  reload: () => void
}) {
  const [view, setView] = useState(initial)
  const [reset, setReset] = useState(0)
  const [transport, setTransport] = useState(
    initial.transport || 'cloudflare-api',
  )
  const [busy, setBusy] = useState(false)
  const draft = useConnectorDraft(
    busy,
    transport !== (view.transport || 'cloudflare-api'),
  )
  const [confirming, setConfirming] = useState(false)
  const [error, setError] = useState('')
  async function act(
    operation: () => Promise<OutboundMailView>,
    testForm?: HTMLFormElement,
  ) {
    setBusy(true)
    setError('')
    try {
      const saved = await operation()
      setView(saved)
      if (saved.revision !== view.revision) {
        draft.clear()
        setTransport(saved.transport || 'cloudflare-api')
      }
      testForm?.reset()
      setConfirming(false)
    } catch {
      setError(
        'The request could not be completed. Check your access and inputs, or refresh the connection before trying again.',
      )
    } finally {
      setBusy(false)
    }
  }
  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const data = new FormData(form)
    const value = (key: string) => String(data.get(key) ?? '')
    void act(() =>
      api.save(view.revision, {
        transport,
        fromAddress: value('fromAddress'),
        fromName: value('fromName'),
        accountId: value('accountId'),
        credential: value('credential'),
      }),
    )
  }
  return (
    <>
      <div className="flex min-w-0 flex-col gap-2">
        <p className="m-0" role="status">
          {states[view.state]}
        </p>
        {view.restartPending ? (
          <p className="m-0 text-ink-muted">
            Restart the server to apply the saved change to notifications and
            scheduled reports. Test email uses the saved settings now.
          </p>
        ) : null}
        {view.fromAddress ? (
          <p className="m-0 text-ink-muted [overflow-wrap:anywhere]">
            Saved sender: {view.fromAddress}
          </p>
        ) : null}
        {error ? (
          <p className="m-0 text-fail" role="alert">
            {error}
          </p>
        ) : null}
        <div className="flex flex-wrap gap-2">
          <Button variant="secondary" disabled={busy} onClick={reload}>
            {draft.dirty ? 'Discard edits and refresh' : 'Refresh connection'}
          </Button>
        </div>
      </div>
      {writable ? (
        <>
          <form
            onChange={draft.onChange}
            onReset={(event) => {
              // A native reset selects the first transport option, even for
              // a saved SMTP connection. Recreate the saved form instead.
              event.preventDefault()
              setReset((value) => value + 1)
              draft.clear()
              setTransport(view.transport || 'cloudflare-api')
            }}
            className="flex min-w-0 flex-col gap-4"
            onSubmit={save}
            key={view.revision + '-' + reset}
          >
            <fieldset disabled={busy} className="flex min-w-0 flex-col gap-4">
              <Field id="mail-transport" label="Transport">
                <NativeSelect
                  value={transport}
                  onChange={(event) =>
                    setTransport(
                      event.currentTarget.value === 'smtp'
                        ? 'smtp'
                        : 'cloudflare-api',
                    )
                  }
                >
                  <option value="cloudflare-api">Cloudflare API</option>
                  <option value="smtp">Cloudflare SMTP (implicit TLS)</option>
                </NativeSelect>
              </Field>
              <Field id="mail-from-address" label="Sender address">
                <input
                  name="fromAddress"
                  type="email"
                  required
                  defaultValue={view.fromAddress}
                />
              </Field>
              <Field id="mail-from-name" label="Sender display name">
                <input name="fromName" defaultValue={view.fromName} />
              </Field>
              {transport === 'cloudflare-api' ? (
                <Field id="mail-account" label="Cloudflare account ID">
                  <input
                    name="accountId"
                    required
                    defaultValue={view.accountId}
                  />
                </Field>
              ) : null}
              <Field id="mail-credential" label="New credential">
                <input
                  name="credential"
                  type="password"
                  autoComplete="new-password"
                  required
                />
              </Field>
              <div className="flex flex-wrap gap-2">
                <Button type="submit" disabled={busy}>
                  Save connection
                </Button>
                {draft.dirty ? (
                  <Button type="reset" variant="secondary">
                    Cancel edit
                  </Button>
                ) : null}
              </div>
            </fieldset>
          </form>
          {view.state !== 'unconfigured' ? (
            <>
              <form
                className="flex min-w-0 flex-col gap-4 border-t border-border pt-4"
                onSubmit={(event) => {
                  event.preventDefault()
                  const form = event.currentTarget
                  const to = String(new FormData(form).get('recipient') ?? '')
                  void act(() => api.test(view.revision, to), form)
                }}
              >
                <Field id="mail-test-recipient" label="Test recipient">
                  <input name="recipient" type="email" required />
                </Field>
                <div className="flex flex-wrap gap-2">
                  <Button type="submit" variant="secondary" disabled={busy}>
                    Send test email
                  </Button>
                </div>
              </form>
              <div className="flex min-w-0 flex-col gap-2 border-t border-border pt-4">
                {confirming ? (
                  <p className="m-0">
                    After the restart, scheduled reports and email notifications
                    will not send until you save a new connection and restart
                    again. Schedules and subscriptions will be kept.
                  </p>
                ) : null}
                <div className="flex flex-wrap gap-2">
                  {confirming ? (
                    <>
                      <Button
                        onClick={() =>
                          void act(() => api.save(view.revision, null))
                        }
                        disabled={busy}
                      >
                        Confirm disconnect
                      </Button>
                      <Button
                        variant="secondary"
                        onClick={() => setConfirming(false)}
                        disabled={busy}
                      >
                        Cancel
                      </Button>
                    </>
                  ) : (
                    <Button
                      variant="secondary"
                      onClick={() => setConfirming(true)}
                      disabled={busy}
                    >
                      Disconnect email
                    </Button>
                  )}
                </div>
              </div>
            </>
          ) : null}
        </>
      ) : null}
    </>
  )
}
