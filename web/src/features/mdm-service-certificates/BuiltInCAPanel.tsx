import { useCallback, useEffect, useState } from 'react'
import {
  Badge,
  Button,
  Field,
  Panel,
  Skeleton,
  Timestamp,
} from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import {
  activateServiceCA,
  beginServiceCARequest,
  getServiceCA,
  type CAStatus,
} from './service-certificates-api'

// The built-in service CA set-up (issue 2948): the instance generates and seals the
// issuing key and shows its CSR; the Owner signs it with their offline root and
// uploads the issuing certificate with that root. Nothing here is secret.
export const builtInCAAnchor = 'built-in-service-ca'

export const builtInCAText =
  'Set up an issuing CA signed by a root you keep offline. You can download the active chain for services such as RADIUS and VPN. Choose built-in SCEP or built-in ACME when configuring a device certificate.'

export const caSigningText =
  'Sign this request with your offline root as an intermediate CA certificate: CA true with path length 0, key usage certificate signing, CRL signing, digital signature and key encipherment. Then upload the signed certificate and your root.'

export const caStateLabels: Record<CAStatus['state'], string> = {
  unconfigured: 'Not set up',
  pending: 'Waiting for the signed certificate',
  active: 'Active',
}

export function downloadText(value: string, name: string, type: string) {
  const url = URL.createObjectURL(new Blob([value], { type }))
  const link = document.createElement('a')
  link.href = url
  link.download = name
  link.style.display = 'none'
  document.body.appendChild(link)
  try {
    link.click()
  } finally {
    link.remove()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
}

function message(caught: unknown, fallback: string): string {
  return caught instanceof ConsoleAPIError
    ? consoleAPIErrorMessage(caught)
    : fallback
}

type LoadState =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed'; readonly message: string }
  | { readonly kind: 'ready'; readonly status: CAStatus }

export function BuiltInCAPanel() {
  const [state, setState] = useState<LoadState>({ kind: 'loading' })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [issuerPem, setIssuerPem] = useState('')
  const [rootPem, setRootPem] = useState('')

  const load = useCallback(async () => {
    try {
      setState({ kind: 'ready', status: await getServiceCA() })
    } catch (caught) {
      setState({
        kind: 'failed',
        message: message(caught, 'The built-in CA could not be loaded.'),
      })
    }
  }, [])
  useEffect(() => {
    let active = true
    getServiceCA()
      .then((status) => {
        if (active) setState({ kind: 'ready', status })
      })
      .catch((caught: unknown) => {
        if (active)
          setState({
            kind: 'failed',
            message: message(caught, 'The built-in CA could not be loaded.'),
          })
      })
    return () => {
      active = false
    }
  }, [])

  // run performs one set-up step and reports whether it succeeded.
  const run = async (
    step: () => Promise<CAStatus>,
    done: string,
  ): Promise<boolean> => {
    setError('')
    setNotice('')
    setBusy(true)
    try {
      setState({ kind: 'ready', status: await step() })
      setNotice(done)
      return true
    } catch (caught) {
      setError(message(caught, 'The built-in CA could not be updated.'))
      return false
    } finally {
      setBusy(false)
    }
  }

  const readFile = (file: File | undefined, set: (value: string) => void) => {
    if (file === undefined) return
    void file.text().then(set)
  }

  const activeCA = state.kind === 'ready' ? state.status.active : undefined

  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">Built-in CA</p>
          <h2 id={builtInCAAnchor} tabIndex={-1}>
            Built-in service certificate authority
          </h2>
        </div>
        {state.kind === 'ready' ? (
          <Badge>{caStateLabels[state.status.state]}</Badge>
        ) : null}
      </header>
      <p>{builtInCAText}</p>
      {notice ? <p role="status">{notice}</p> : null}
      {error ? <p role="alert">{error}</p> : null}
      {state.kind === 'loading' ? <Skeleton /> : null}
      {state.kind === 'failed' ? (
        <>
          <p role="alert">{state.message}</p>
          <Button variant="outline" size="sm" onClick={() => void load()}>
            Try again
          </Button>
        </>
      ) : null}
      {activeCA ? (
        <div data-testid="built-in-ca-active">
          <dl>
            <dt>Issuing CA</dt>
            <dd>{activeCA.subject}</dd>
            <dt>Valid</dt>
            <dd>
              <Timestamp
                value={{ kind: 'rfc3339', value: activeCA.notBefore }}
              />{' '}
              to{' '}
              <Timestamp
                value={{ kind: 'rfc3339', value: activeCA.notAfter }}
              />
            </dd>
            <dt>Issuing CA SHA-256</dt>
            <dd>
              <code>{activeCA.sha256Fingerprint}</code>
            </dd>
            <dt>Root</dt>
            <dd>{activeCA.rootSubject}</dd>
            <dt>Root expires</dt>
            <dd>
              <Timestamp
                value={{ kind: 'rfc3339', value: activeCA.rootNotAfter }}
              />
            </dd>
            <dt>Root SHA-256</dt>
            <dd>
              <code>{activeCA.rootSha256Fingerprint}</code>
            </dd>
            <dt>Certificate revocation list</dt>
            <dd>
              <code>{activeCA.crlUrl}</code>
            </dd>
          </dl>
          <div className="ui-panel__actions">
            <Button
              icon="download"
              onClick={() =>
                downloadText(
                  activeCA.chain,
                  'brewmdm-service-ca-chain.pem',
                  'application/x-pem-file',
                )
              }
            >
              Download chain
            </Button>
            <Button
              variant="outline"
              icon="download"
              onClick={() =>
                downloadText(
                  activeCA.rootCertificate,
                  'brewmdm-service-root-ca.pem',
                  'application/x-pem-file',
                )
              }
            >
              Download root certificate
            </Button>
            <Button
              variant="outline"
              icon="download"
              onClick={() =>
                downloadText(
                  activeCA.issuingCertificate,
                  'brewmdm-service-issuing-ca.pem',
                  'application/x-pem-file',
                )
              }
            >
              Download issuing certificate
            </Button>
          </div>
        </div>
      ) : null}
      {state.kind === 'ready' && state.status.pending ? (
        <div data-testid="built-in-ca-pending">
          <p>
            Request created{' '}
            <Timestamp
              value={{
                kind: 'rfc3339',
                value: state.status.pending.requestedAt,
              }}
            />
            . {caSigningText}
          </p>
          <Button
            variant="outline"
            icon="download"
            onClick={() => {
              if (state.status.pending)
                downloadText(
                  state.status.pending.csr,
                  'brewmdm-service-issuing-ca.csr',
                  'application/pkcs10',
                )
            }}
          >
            Download request
          </Button>
          <Field
            id="built-in-ca-issuer"
            label="Signed issuing CA certificate (PEM)"
          >
            <textarea
              value={issuerPem}
              rows={6}
              onChange={(event) => setIssuerPem(event.currentTarget.value)}
            />
          </Field>
          <Field
            id="built-in-ca-issuer-file"
            label="Or choose the certificate file"
          >
            <input
              type="file"
              accept=".pem,.crt,.cer"
              onChange={(event) =>
                readFile(event.currentTarget.files?.[0], setIssuerPem)
              }
            />
          </Field>
          <Field id="built-in-ca-root" label="Root certificate (PEM)">
            <textarea
              value={rootPem}
              rows={6}
              onChange={(event) => setRootPem(event.currentTarget.value)}
            />
          </Field>
          <Field id="built-in-ca-root-file" label="Or choose the root file">
            <input
              type="file"
              accept=".pem,.crt,.cer"
              onChange={(event) =>
                readFile(event.currentTarget.files?.[0], setRootPem)
              }
            />
          </Field>
          <Button
            disabled={busy || issuerPem.trim() === '' || rootPem.trim() === ''}
            onClick={() =>
              void run(
                () => activateServiceCA(issuerPem.trim(), rootPem.trim()),
                'The built-in CA is active.',
              ).then((succeeded) => {
                if (!succeeded) return
                setIssuerPem('')
                setRootPem('')
              })
            }
          >
            Activate CA
          </Button>
        </div>
      ) : null}
      {state.kind === 'ready' ? (
        <Button
          variant={
            state.status.state === 'unconfigured' ? 'primary' : 'outline'
          }
          disabled={busy}
          onClick={() =>
            void run(
              beginServiceCARequest,
              'A new issuing key was created. Download its request and sign it with your root.',
            )
          }
        >
          {state.status.state === 'unconfigured'
            ? 'Set up built-in CA'
            : state.status.pending
              ? 'Start a new request'
              : 'Replace issuing CA'}
        </Button>
      ) : null}
    </Panel>
  )
}
