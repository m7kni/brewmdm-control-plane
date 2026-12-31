import { useEffect, useRef, useState } from 'react'
import limits from '../../../../internal/mdm/ade/ade-onboarding-limits.v1.json' with { type: 'json' }
import { Badge, Button, FactList, Panel, Timestamp } from '../../components'
import {
  useBusyOverlay,
  useUnsavedChanges,
} from '../../components/unsaved-changes'
import { accessLost } from '../../lib/use-live-page'
import type { ADEOnboardingAPI, ADEPage } from './ade-api'

type Status = Awaited<ReturnType<ADEOnboardingAPI['status']>>

const stateLabels = {
  'not-configured': 'Not configured',
  'conversion-required': 'Imported token',
  'custody-inconsistent': 'Credential needs attention',
  pending: 'Setup in progress',
  configured: 'Configured',
  expired: 'Expired',
  'provider-rejected': 'Refused by Apple',
} as const satisfies Record<Status['state'], string>

function time(value: string | null | undefined) {
  return value == null ? null : <Timestamp value={{ kind: 'rfc3339', value }} />
}

export function ADETokenOnboarding({
  api,
  onChanged,
  sync,
}: {
  readonly api: ADEOnboardingAPI
  readonly onChanged: () => void
  readonly sync?: ADEPage['sync']
}) {
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [status, setStatus] = useState<Status | null>(null)
  const [message, setMessage] = useState('')
  const [stale, setStale] = useState(false)
  const [hasFile, setHasFile] = useState(false)
  const [change, setChange] = useState(false)
  const [abandon, setAbandon] = useState(false)
  const file = useRef<HTMLInputElement>(null)
  const pending = status?.pending
  const candidate = status?.candidate
  useUnsavedChanges(hasFile)
  useBusyOverlay(busy)

  function reset() {
    setHasFile(false)
    setChange(false)
    setAbandon(false)
    if (file.current) file.current.value = ''
  }
  async function run(action: () => Promise<Status>, failure: string) {
    if (busy) return
    setBusy(true)
    setMessage('')
    try {
      setStatus(await action())
      setStale(false)
    } catch {
      setMessage(failure)
    } finally {
      reset()
      setBusy(false)
    }
  }
  async function readStatus() {
    try {
      return await api.status()
    } catch (error) {
      if (accessLost(error)) setStatus(null)
      setStale(true)
      throw error
    }
  }

  function reload() {
    return run(
      readStatus,
      'Could not read the token status. Confirm your access and try again.',
    )
  }
  function start(mode: Parameters<ADEOnboardingAPI['start']>[0]) {
    if (!status) return
    void run(
      async () => ({
        ...status,
        state: 'pending' as const,
        pending: await api.start(mode),
        candidate: null,
      }),
      'Could not start setup. Refresh the token status and check how the current token was installed.',
    )
  }
  function check() {
    const selected = file.current?.files?.[0]
    if (!pending || !status) return
    if (
      !selected ||
      !selected.name.toLowerCase().endsWith('.p7m') ||
      selected.size === 0 ||
      selected.size > limits.cmsBytes
    ) {
      setMessage(`Choose a .p7m file of up to ${limits.cmsBytes} bytes.`)
      reset()
      return
    }
    setStatus({ ...status, candidate: null })
    void run(async () => {
      // Renew an aged session in place before reading the file. The validation
      // endpoint deliberately gives all service refusals the same response.
      const current = await readStatus()
      if (current.pending?.sessionId !== pending.sessionId) return current
      const bytes = new Uint8Array(await selected.arrayBuffer())
      try {
        let binary = ''
        for (const byte of bytes) binary += String.fromCharCode(byte)
        const preview = await api.validate(pending.sessionId, btoa(binary))
        return { ...current, candidate: preview }
      } finally {
        bytes.fill(0)
      }
    }, 'Could not check the token. Check the service and certificate in Apple Business before trying again.')
  }
  function complete(action: () => Promise<void>) {
    void run(async () => {
      await action()
      onChanged()
      return readStatus()
    }, 'Could not confirm the result. Refresh the token status before trying again.')
  }
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    if (!candidate) return
    const remaining = Date.parse(candidate.deadline) - Date.now()
    const timer = window.setTimeout(
      () => setNow(Date.now()),
      Math.max(0, remaining),
    )
    return () => window.clearTimeout(timer)
  }, [candidate])
  const expired = candidate && Date.parse(candidate.deadline) <= now
  const mismatch =
    status?.serverUUID &&
    candidate &&
    status.serverUUID !== candidate.serverUUID
  return (
    <>
      {open ? null : (
        <Button
          variant="secondary"
          onClick={() => {
            setOpen(true)
            void reload()
          }}
        >
          Manage ADE token
        </Button>
      )}
      {open && (
        <Panel>
          <section
            aria-labelledby="ade-connection-title"
            className="grid min-w-0 gap-3"
          >
            <h2 id="ade-connection-title" className="ui-panel__title">
              Automated enrolment connection
            </h2>
            <FactList
              label="Connection status"
              items={[
                {
                  label: 'Configuration',
                  value:
                    status === null ? (
                      busy ? (
                        'Reading status'
                      ) : (
                        'Status unavailable'
                      )
                    ) : (
                      <Badge
                        tone={
                          stale ||
                          status.state === 'expired' ||
                          status.renewalRequired
                            ? 'warn'
                            : 'neutral'
                        }
                      >
                        {stateLabels[status.state]}
                      </Badge>
                    ),
                },
                {
                  label: 'Affected service',
                  value: 'Device assignments and Setup Assistant',
                },
                { label: 'Apple Business service', value: status?.serverName },
                { label: 'Service ID', value: status?.serverUUID },
                { label: 'Apple Account binding', value: status?.accountHint },
                { label: 'Token expiry', value: time(status?.expiresAt) },
                { label: 'Local device sync', value: sync?.status },
                {
                  label: 'Last successful sync',
                  value: time(sync?.completedAt),
                },
              ]}
            />
            {stale && status !== null ? (
              <p role="status">Showing the last recorded token status.</p>
            ) : null}
            {message && <p role="alert">{message}</p>}
            {busy ? <p role="status">Token request in progress.</p> : null}
            <div className="flex flex-wrap gap-2">
              <Button
                variant="secondary"
                disabled={busy || hasFile}
                onClick={() => void reload()}
              >
                Refresh token status
              </Button>
              <Button
                variant="secondary"
                disabled={busy || hasFile}
                onClick={() => {
                  reset()
                  setStatus(null)
                  setMessage('')
                  setOpen(false)
                }}
              >
                Close connection
              </Button>
            </div>
            {status?.inventoryStale && (
              <p>Inventory is stale. Sync ADE devices after activation.</p>
            )}
            {status?.renewalRequired && (
              <p>The current token is due for renewal.</p>
            )}
            {status &&
              !stale &&
              !pending &&
              (status.state === 'not-configured' ? (
                <>
                  <p>
                    Create a public certificate for Apple Business. The private
                    key stays on this server.
                  </p>
                  <Button disabled={busy} onClick={() => start('initial')}>
                    Create certificate
                  </Button>
                </>
              ) : status.keyRotationRequired || !status.activeVersion ? (
                <p>
                  Token setup needs operator attention. Check credential custody
                  and the certificate before continuing.
                </p>
              ) : (
                <>
                  <p>
                    Renew on the same Apple Business service to keep its device
                    assignments.
                  </p>
                  <Button disabled={busy} onClick={() => start('renew')}>
                    Renew token
                  </Button>
                  <p>
                    If the current token was imported on the host using an
                    external key, create an instance certificate instead.
                  </p>
                  <Button
                    variant="secondary"
                    disabled={busy}
                    onClick={() => start('adopt-instance-key')}
                  >
                    Create instance certificate
                  </Button>
                </>
              ))}
            {pending && !stale && (
              <section
                aria-labelledby="ade-renewal-title"
                className="grid gap-3"
              >
                <h3 id="ade-renewal-title">
                  {pending.mode === 'initial'
                    ? 'Set up the token'
                    : 'Renew the token'}
                </h3>
                <p>
                  Upload the public certificate to the same service in Apple
                  Business, then download its server token. Downloading a
                  replacement can invalidate the current token.
                </p>
                <a
                  download="ade-certificate.pem"
                  href={`data:application/x-pem-file;charset=utf-8,${encodeURIComponent(pending.certificatePem)}`}
                >
                  Download certificate
                </a>
                <p>
                  <label>
                    Server token (.p7m)
                    <input
                      ref={file}
                      type="file"
                      accept=".p7m"
                      disabled={busy}
                      onChange={(event) => {
                        setHasFile(Boolean(event.currentTarget.files?.length))
                        setChange(false)
                        if (status) setStatus({ ...status, candidate: null })
                      }}
                    />
                  </label>
                </p>
                <div className="flex flex-wrap gap-2">
                  <Button disabled={busy || !hasFile} onClick={check}>
                    Check token
                  </Button>
                  {hasFile ? (
                    <Button variant="secondary" disabled={busy} onClick={reset}>
                      Clear token file
                    </Button>
                  ) : null}
                </div>
                {candidate && (
                  <>
                    <h3>Review token</h3>
                    <dl>
                      <dt>Service</dt>
                      <dd>{candidate.serverName}</dd>
                      <dt>Service ID</dt>
                      <dd>{candidate.serverUUID}</dd>
                      <dt>Apple Account</dt>
                      <dd>{candidate.accountHint}</dd>
                      <dt>Expires</dt>
                      <dd>{time(candidate.expiresAt)}</dd>
                    </dl>
                    {expired ? (
                      <p>Preview expired. Check the token again.</p>
                    ) : mismatch ? (
                      <p>This token belongs to a different service.</p>
                    ) : (
                      <>
                        <p>Confirm by {time(candidate.deadline)}.</p>
                        {candidate.accountHintChanged && (
                          <p>
                            <label>
                              <input
                                type="checkbox"
                                checked={change}
                                disabled={busy}
                                onChange={(e) => setChange(e.target.checked)}
                              />
                              I confirm the Apple Account change
                            </label>
                          </p>
                        )}
                        <Button
                          disabled={
                            busy || (candidate.accountHintChanged && !change)
                          }
                          onClick={() => {
                            if (Date.parse(candidate.deadline) <= Date.now()) {
                              setMessage(
                                'Preview expired. Check the token again.',
                              )
                              return
                            }
                            complete(() =>
                              api.activate(
                                pending.sessionId,
                                candidate,
                                change,
                              ),
                            )
                          }}
                        >
                          Activate token
                        </Button>
                      </>
                    )}
                  </>
                )}
                <p>
                  <label>
                    <input
                      type="checkbox"
                      disabled={busy}
                      checked={abandon}
                      onChange={(e) => setAbandon(e.target.checked)}
                    />
                    I understand that stopping setup will not undo changes in
                    Apple Business.
                  </label>
                </p>
                <Button
                  variant="secondary"
                  disabled={!abandon || busy}
                  onClick={() => complete(() => api.abandon(pending))}
                >
                  Stop setup
                </Button>
              </section>
            )}
          </section>
        </Panel>
      )}
    </>
  )
}
