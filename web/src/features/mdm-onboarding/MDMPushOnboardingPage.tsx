import { useCallback, useEffect, useRef, useState } from 'react'
import { Link } from 'react-router'
import {
  Button,
  FactList,
  Field,
  PageHeader,
  Panel,
  Timestamp,
} from '../../components'
import {
  useBusyOverlay,
  useUnsavedChanges,
} from '../../components/unsaved-changes'
import { DocumentationLink } from '../../components/documentation-link'
import { connectorGuideHrefs } from '../../lib/runbook-links'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { accessLost } from '../../lib/use-live-page'
import { addDeviceHref } from '../add-device/add-device'
import {
  pushSigningEndpointKey,
  settingHref,
} from '../runtime-settings/runtime-settings-model'
import {
  getPushOnboardingStatus,
  type PushOnboardingStatus,
  importPushCertificate,
  recoverPushOnboarding,
  startPushOnboarding,
} from './mdm-onboarding-api'

export function MDMPushOnboardingPage() {
  const [status, setStatus] = useState<
    | { kind: 'loading' }
    | { kind: 'unavailable' }
    | { kind: 'ready'; value: PushOnboardingStatus }
  >({ kind: 'loading' })
  const [lastStatus, setLastStatus] = useState<PushOnboardingStatus | null>(
    null,
  )
  const lifecycle = useRef({
    generation: 0,
    controller: null as AbortController | null,
    mounted: false,
  })
  const invalidateStatus = useCallback(() => {
    lifecycle.current.generation++
    lifecycle.current.controller?.abort()
    setStatus({ kind: 'loading' })
  }, [])
  const readStatus = useCallback(() => {
    const current = lifecycle.current
    if (!current.mounted) return
    const generation = ++current.generation
    current.controller?.abort()
    const abort = new AbortController()
    current.controller = abort
    void getPushOnboardingStatus(abort.signal)
      .then((value) => {
        if (current.generation === generation) {
          setLastStatus(value)
          setStatus({ kind: 'ready', value })
        }
      })
      .catch((error: unknown) => {
        if (current.generation === generation) {
          if (accessLost(error)) setLastStatus(null)
          setStatus({ kind: 'unavailable' })
        }
      })
  }, [])
  const refreshStatus = useCallback(() => {
    if (!lifecycle.current.mounted) return
    invalidateStatus()
    void readStatus()
  }, [invalidateStatus, readStatus])
  useEffect(() => {
    const current = lifecycle.current
    current.mounted = true
    void readStatus()
    return () => {
      current.mounted = false
      current.generation++
      current.controller?.abort()
    }
  }, [readStatus])
  const [request, setRequest] = useState<{
    id: string
    signedRequest: string
  } | null>(null)
  const [accountHint, setAccountHint] = useState('')
  const [certificate, setCertificate] = useState<File | null>(null)
  const [idempotencyKey, setIdempotencyKey] = useState<string | null>(null)
  const [error, setError] = useState('')
  const [saved, setSaved] = useState(false)
  const [busy, setBusy] = useState(false)
  const [pendingRecovery, setPendingRecovery] = useState(false)
  useUnsavedChanges(certificate !== null || accountHint.trim() !== '')
  useBusyOverlay(busy)
  const start = async () => {
    invalidateStatus()
    setBusy(true)
    setError('')
    setSaved(false)
    setPendingRecovery(false)
    try {
      const key = idempotencyKey ?? crypto.randomUUID() + crypto.randomUUID()
      setIdempotencyKey(key)
      setRequest(await startPushOnboarding(key))
      setPendingRecovery(false)
    } catch (caught) {
      const failure = signingFailureMessage(caught)
      if (failure !== undefined) setPendingRecovery(true)
      setError(
        failure ??
          onboardingError('The signing request could not be created.', caught),
      )
    } finally {
      setBusy(false)
      void refreshStatus()
    }
  }
  const recover = async () => {
    invalidateStatus()
    setBusy(true)
    setError('')
    setSaved(false)
    setPendingRecovery(false)
    try {
      setRequest(await recoverPushOnboarding())
      setPendingRecovery(false)
    } catch (caught) {
      const failure = signingFailureMessage(caught)
      if (failure !== undefined) setPendingRecovery(true)
      setError(
        failure ??
          onboardingError(
            'The pending signing request could not be recovered.',
            caught,
          ),
      )
    } finally {
      setBusy(false)
      void refreshStatus()
    }
  }
  const upload = async () => {
    if (!request || !certificate || accountHint.trim() === '') return
    invalidateStatus()
    setBusy(true)
    setError('')
    setSaved(false)
    try {
      await importPushCertificate(
        request.id,
        new Uint8Array(await certificate.arrayBuffer()),
        accountHint.trim(),
      )
      setRequest(null)
      setCertificate(null)
      setAccountHint('')
      setIdempotencyKey(null)
      setPendingRecovery(false)
      setSaved(true)
    } catch (caught) {
      setError(certificateImportError(caught))
    } finally {
      setBusy(false)
      void refreshStatus()
    }
  }
  // Start with a new operation cannot replace the committed singleton, and
  // Recover needs one. An unavailable read does not tell us either way.
  const hasPendingRequest =
    status.kind === 'ready'
      ? status.value.pending
      : pendingRecovery || undefined
  const requestActionBusy = busy || status.kind === 'loading'
  const readiness = status.kind === 'ready' ? status.value.readiness : undefined
  const certificateStatus = lastStatus?.certificate
  const header = (
    <PageHeader
      eyebrow="Settings"
      title="Push certificate onboarding"
      about={
        <DocumentationLink href={connectorGuideHrefs.pushCertificate}>
          Push certificate setup and renewal
        </DocumentationLink>
      }
    />
  )

  return (
    <div className="console-page">
      {header}
      <Panel>
        <h2>Recorded push certificate metadata</h2>
        <p>
          Recorded metadata only, not a check of key custody, push connectivity,
          or Apple account identity. Expiry is evaluated at the database
          observation time, not the browser clock.
        </p>
        {status.kind === 'loading' ? (
          <p role="status">
            {lastStatus === null
              ? 'Loading certificate status…'
              : 'Reading current certificate status. Showing the last recorded status.'}
          </p>
        ) : status.kind === 'unavailable' ? (
          <p role="alert">
            {lastStatus === null
              ? 'Certificate status unavailable. No current metadata can be shown.'
              : 'Certificate status unavailable. Showing the last recorded status.'}
          </p>
        ) : null}
        {lastStatus === null ? null : (
          <>
            <FactList
              label="Push certificate status"
              items={[
                {
                  label: 'Configuration',
                  value:
                    certificateStatus == null
                      ? 'No certificate metadata recorded.'
                      : certificateStatus.status === 'active'
                        ? 'Recorded certificate: unexpired'
                        : 'Recorded certificate: expired',
                },
                {
                  label: 'Affected service',
                  value: 'Apple MDM push notifications',
                },
                { label: 'Identity binding', value: certificateStatus?.topic },
                { label: 'Expiry (UTC)', value: certificateStatus?.expiresAt },
                {
                  label: 'Renewal account hint (self-reported, not verified)',
                  value: certificateStatus?.accountHint,
                },
                {
                  label: 'Last successful status read',
                  value: (
                    <Timestamp
                      value={{ kind: 'rfc3339', value: lastStatus.readAt }}
                    />
                  ),
                },
                {
                  label: 'Next action',
                  value: (
                    <a href="#push-certificate-actions">
                      {lastStatus.pending || request !== null
                        ? 'Continue the signing request'
                        : certificateStatus == null
                          ? 'Set up the push certificate'
                          : 'Renew the push certificate'}
                    </a>
                  ),
                },
              ]}
            />
            {certificateStatus == null ? null : (
              <PushCertificateRenewalNotice topic={certificateStatus.topic} />
            )}
            {lastStatus.pending ? (
              <p>
                {request
                  ? 'Your signed request is ready. Download it and upload it to the Apple Push Certificates Portal.'
                  : 'A request is saved. Choose Recover pending request to continue.'}
              </p>
            ) : null}
          </>
        )}
        <Button
          variant="secondary"
          disabled={busy}
          onClick={() => void refreshStatus()}
        >
          Refresh certificate status
        </Button>
      </Panel>
      {readiness && (
        <Panel>
          <h2>Apple MDM setup</h2>
          <FactList
            items={[
              {
                label: 'Asset origin (deployment)',
                value: readiness.assetOriginConfigured
                  ? 'Configured'
                  : 'Missing',
              },
              {
                label: 'Hosted credential asset key (deployment)',
                value: readiness.hostedAssetKeyLoaded ? 'Loaded' : 'Not loaded',
              },
              {
                label: 'SCEP issuing authority (deployment)',
                value: readiness.scepAuthorityReady
                  ? 'Ready'
                  : 'Not available to device handlers',
              },
              {
                label: 'Customer signing credential (deployment)',
                value: readiness.signingCredentialAvailable
                  ? 'Provisioned'
                  : 'Missing or unavailable',
              },
              {
                label: 'Active push credential (this instance)',
                value: readiness.pushCredentialReady ? 'Ready' : 'Not ready',
              },
            ]}
          />
          <p>
            The deployment controls device and asset origins, the hosted asset
            key, the online SCEP issuer and the customer signing credential. The
            root signing key stays offline. The asset key is needed to save
            hosted credential assets, not to install the push certificate. See
            the{' '}
            <DocumentationLink href={connectorGuideHrefs.appleMdmDeployment}>
              Apple MDM deployment instructions
            </DocumentationLink>{' '}
            for missing host prerequisites. To use a different signing service,
            change the{' '}
            <Link to={settingHref(pushSigningEndpointKey)}>
              push certificate signing URL
            </Link>{' '}
            in Settings. No restart is needed.
          </p>
        </Panel>
      )}
      <section
        id="push-certificate-actions"
        aria-labelledby="push-certificate-actions-title"
        className="grid gap-3"
      >
        <h2 id="push-certificate-actions-title" className="ui-panel__title">
          {certificateStatus == null
            ? 'Install a push certificate'
            : 'Renew the push certificate'}
        </h2>
        <p>
          Generate the signing request, upload it through the Apple Push
          Certificates Portal, then return the issued certificate here. The
          private key remains in instance custody.
        </p>
        <p>
          If you use the default signing service, confirm that this instance has
          a verified customer record before starting. The pending request
          remains saved if signing fails, so it stays available for Recover.
        </p>
        {error ? (
          <p role="alert">
            {error}{' '}
            <DocumentationLink href={connectorGuideHrefs.pushCertificate}>
              Push certificate setup and recovery
            </DocumentationLink>
          </p>
        ) : null}
        {saved ? (
          <p role="status">
            The server saved the push certificate and renewal account hint.
            {status.kind === 'ready' &&
            status.value.certificate?.status === 'active' &&
            readiness?.pushCredentialReady ? (
              <>
                {' '}
                <Link
                  className="ui-inline-link"
                  to={addDeviceHref({ platform: 'mac', method: 'profile' })}
                >
                  Enrol a Mac manually
                </Link>{' '}
                or{' '}
                <Link
                  className="ui-inline-link"
                  to={addDeviceHref({ platform: 'ios', method: 'profile' })}
                >
                  Enrol an iPhone or iPad manually
                </Link>
                .
              </>
            ) : null}
          </p>
        ) : null}
        {request === null ? (
          <>
            {hasPendingRequest !== true ? (
              <Button disabled={requestActionBusy} onClick={() => void start()}>
                Create signing request
              </Button>
            ) : null}
            {hasPendingRequest === false ? null : pendingRecovery ? (
              <Panel>
                <h2>Pending request is saved</h2>
                <p>
                  The private key and pending request remain in instance
                  custody. Resolve the signing issue above, then retry with
                  Recover.
                </p>
                <Button
                  disabled={requestActionBusy}
                  variant="secondary"
                  onClick={() => void recover()}
                >
                  Recover pending request
                </Button>
              </Panel>
            ) : (
              <Button
                disabled={requestActionBusy}
                variant="secondary"
                onClick={() => void recover()}
              >
                Recover pending request
              </Button>
            )}
          </>
        ) : (
          <Panel>
            <h2>Complete the certificate request</h2>
            <ol>
              <li>Download the signed request.</li>
              <li>
                Sign in to the Apple Push Certificates Portal with the Managed
                Apple Account that will renew this certificate.
              </li>
              <li>
                Upload the signed request and download the issued certificate.
              </li>
              <li>
                Record an account hint and upload the issued certificate here.
              </li>
            </ol>
            <textarea
              readOnly
              value={request.signedRequest}
              aria-label="Signing request"
            />
            <Button
              variant="secondary"
              onClick={() => downloadSignedRequest(request.signedRequest)}
            >
              Download signed request
            </Button>
            <p>
              <a
                href="https://identity.apple.com/pushcert/"
                target="_blank"
                rel="noreferrer"
              >
                Open the Apple Push Certificates Portal
              </a>
            </p>
            <Field id="mdm-push-account-hint" label="Apple Account hint">
              <input
                value={accountHint}
                onChange={(event) => setAccountHint(event.target.value)}
              />
            </Field>
            <Field id="mdm-push-certificate" label="Returned certificate">
              <input
                type="file"
                onChange={(event) =>
                  setCertificate(event.target.files?.[0] ?? null)
                }
              />
            </Field>
            <div className="flex flex-wrap gap-2">
              <Button
                disabled={
                  busy || certificate === null || accountHint.trim() === ''
                }
                onClick={() => void upload()}
              >
                Save push certificate
              </Button>
              <Button
                variant="secondary"
                disabled={busy}
                onClick={() => {
                  setCertificate(null)
                  setAccountHint('')
                  setRequest(null)
                  setError('')
                }}
              >
                Cancel upload
              </Button>
            </div>
          </Panel>
        )}
      </section>
    </div>
  )
}

function downloadSignedRequest(value: string) {
  const url = URL.createObjectURL(new Blob([value], { type: 'text/plain' }))
  const link = document.createElement('a')
  link.href = url
  link.download = 'BrewMDM-PushCertificateRequest.plist'
  link.style.display = 'none'
  document.body.appendChild(link)
  try {
    link.click()
  } finally {
    link.remove()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
}

function signingFailureMessage(error: unknown): string | undefined {
  if (!(error instanceof ConsoleAPIError) || error.cause.kind !== 'http-status')
    return undefined
  const recovery =
    'The pending request remains saved. Use Recover pending request to retry.'
  switch (error.cause.code) {
    case 'mdm-push-signing-unavailable':
      return `The signing service could not be reached or is temporarily unavailable. Check the signing URL and the server's outbound connection. ${recovery}`
    case 'mdm-push-signing-credential-unavailable':
      return `The instance's signing credential is missing, unreadable or invalid. Check the deployment credential. ${recovery}`
    case 'mdm-push-signing-credential-refused':
      return `The signing service refused authorisation. Check the customer signing credential and that the service admits this instance's outbound address. ${recovery}`
    case 'mdm-push-signing-response-invalid':
      return `The signing service returned an invalid response. Repair the signing service. ${recovery}`
    default:
      return undefined
  }
}

function onboardingError(prefix: string, error: unknown): string {
  return error instanceof ConsoleAPIError
    ? `${prefix} ${consoleAPIErrorMessage(error)}`
    : prefix
}

// A renewal that would change the push topic is refused (BMC-0180): every
// enrolled device is bound to the recorded topic, so a new one would orphan
// them all. The refusal is shown before upload and again if it happens.
export function PushCertificateRenewalNotice({
  topic,
}: {
  readonly topic: string
}) {
  return (
    <p>
      Renew this certificate in the Apple Push Certificates Portal rather than
      creating a new one. A renewal must keep the topic {topic}: every enrolled
      device is bound to it, so a certificate with a different topic is refused.
      Accepting one would leave every enrolled device unmanaged until it
      re-enrols.
    </p>
  )
}

export function certificateImportError(error: unknown): string {
  if (
    error instanceof ConsoleAPIError &&
    error.cause.kind === 'http-status' &&
    error.cause.status === 409 &&
    error.cause.code === 'mdm-push-topic-changed'
  ) {
    return 'The returned certificate was refused. During a renewal, a certificate whose topic differs from the recorded topic is always refused: every enrolled device is bound to that topic and would stop being managed until it re-enrols. Renew the existing certificate in the Apple Push Certificates Portal, signed in with the Managed Apple Account recorded for it, rather than creating a new one.'
  }
  return onboardingError('The push certificate could not be saved.', error)
}
