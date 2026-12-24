import { useEffect, useRef, useState } from 'react'
import limits from '../../../../internal/mdm/ade/ade-onboarding-limits.v1.json' with { type: 'json' }
import { Button } from '../../components'
import { CreateDrawer } from '../../components/create-drawer'
import type { ADEOnboardingAPI } from './ade-api'

type Status = Awaited<ReturnType<ADEOnboardingAPI['status']>>

export function ADETokenOnboarding({
  api,
  onChanged,
}: {
  readonly api: ADEOnboardingAPI
  readonly onChanged: () => void
}) {
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [status, setStatus] = useState<Status | null>(null)
  const [message, setMessage] = useState('')
  const [hasFile, setHasFile] = useState(false)
  const [change, setChange] = useState(false)
  const [abandon, setAbandon] = useState(false)
  const file = useRef<HTMLInputElement>(null)
  const pending = status?.pending
  const candidate = status?.candidate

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
    } catch {
      setMessage(failure)
    } finally {
      reset()
      setBusy(false)
    }
  }
  function reload() {
    setStatus(null)
    return run(
      api.status,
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
      const current = await api.status()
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
    setStatus(null)
    void run(async () => {
      await action()
      onChanged()
      return api.status()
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
      <Button
        variant="secondary"
        disabled={busy}
        onClick={() => {
          setOpen(true)
          void reload()
        }}
      >
        Manage ADE token
      </Button>
      {open && (
        <CreateDrawer
          open
          title="Manage ADE token"
          dirty={hasFile}
          busy={busy}
          onClose={() => {
            if (!busy) {
              reset()
              setStatus(null)
              setOpen(false)
            }
          }}
        >
          {message && <p role="alert">{message}</p>}
          {busy && <p role="status">Checking token status…</p>}
          <Button
            variant="secondary"
            disabled={busy}
            onClick={() => void reload()}
          >
            Refresh token status
          </Button>
          {status?.serverName && (
            <p>
              Current service: {status.serverName} ({status.serverUUID}). Apple
              Account: {status.accountHint}. Expires {status.expiresAt}.
            </p>
          )}
          {status?.inventoryStale && (
            <p>Inventory is stale. Sync ADE devices after activation.</p>
          )}
          {status?.renewalRequired && (
            <p>The current token is due for renewal.</p>
          )}
          {status &&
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
          {pending && (
            <>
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
              <Button disabled={busy} onClick={check}>
                Check token
              </Button>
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
                    <dd>{candidate.expiresAt}</dd>
                  </dl>
                  {expired ? (
                    <p>Preview expired. Check the token again.</p>
                  ) : mismatch ? (
                    <p>This token belongs to a different service.</p>
                  ) : (
                    <>
                      <p>Confirm before {candidate.deadline}.</p>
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
                            api.activate(pending.sessionId, candidate, change),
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
            </>
          )}
        </CreateDrawer>
      )}
    </>
  )
}
