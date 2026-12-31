import { Alert, AlertDescription } from '@m7kni/ui'
import { useEffect, useRef, useState } from 'react'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  CreateDialog,
  FactList,
  Field,
  Icon,
  IdentifierCopy,
  PageHeader,
  Panel,
  PermissionState,
  QueryBoundary,
  Table,
  Timestamp,
} from '../../components'
import {
  consoleAPIErrorMessage,
  toConsoleAPIError,
} from '../../lib/console-api-error'
import { visibleCSV } from '../../lib/csv'
import { downloadBlob, downloadCSV } from '../../lib/download'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  enrolmentIssuerApi,
  type EnrolmentIssuerApi,
  type Issuer,
  type IssuerInput,
  type IssuerStatus,
  type ProbeResult,
  type RevocationDue,
  type RevocationPage,
  type RevocationReason,
} from './enrolment-issuer-api'

const capability = 'endpoint-secrets.manage'

/** What the Owner reads for each result of asking the CA. */
export const resultText: Readonly<Record<ProbeResult, string>> = {
  ok: 'The CA answered and its certificates match the uploaded chain.',
  dns: 'The CA host name could not be resolved from this server.',
  connect:
    'This server could not connect to the CA, or its address is not allowed.',
  tls: 'The CA web server certificate is not trusted by this server.',
  timeout: 'The CA did not answer in time.',
  'http-status': 'The CA answered with an HTTP error.',
  'not-scep': 'The address answered, but not as a SCEP service.',
  capabilities:
    'The CA does not offer the SCEP capabilities BrewMDM needs: POST, SHA-256 and AES or triple DES.',
  'ca-untrusted': 'The CA certificates do not chain to the uploaded root.',
  rejected: 'The CA refused the request. Check its challenge and its profile.',
  pending:
    'The CA held the request for manual approval. Use a profile that issues at once.',
  'bad-reply': 'The CA sent a reply that could not be read.',
  'leaf-key': 'The CA returned a certificate for a different key.',
  'leaf-chain':
    'The CA returned a certificate that does not chain to the uploaded root.',
  'leaf-validity':
    'The CA returned a certificate that is not valid now or expires too soon.',
  'leaf-shape':
    'The CA returned a certificate that cannot be used as a device identity.',
}

export const activationText =
  'New SCEP enrolment identities will come from this CA. Devices already enrolled keep working and move to it at their next renewal. Hardware-attested ACME identities stay on the built-in CA. If a proxy checks device certificates, add this chain to it first.'

export const deactivationText =
  'New SCEP enrolment identities will come from the built-in CA again. Devices enrolled through the external CA keep working and move at their next renewal. Enrolment profiles issued but not yet installed stop working and must be issued again.'

export const discardDraftText =
  'The saved draft CA configuration and its sealed challenge will be removed. The active CA does not change.'

/** Why a certificate is on the list of those to revoke at the CA. */
export const revocationText: Readonly<Record<RevocationReason, string>> = {
  superseded: 'The device moved to a newer identity.',
  retired: 'The enrolment was retired.',
  revoked: 'BrewMDM stopped accepting it.',
  'refused-leaf': 'It failed BrewMDM’s checks and was never delivered.',
  'record-failed': 'It could not be recorded and was never delivered.',
}

type IssuerField = keyof IssuerInput

const emptyInput: IssuerInput = {
  displayName: '',
  url: '',
  caIdentifier: '',
  challenge: '',
  caCertificatesPem: '',
}

const fieldErrors: Readonly<Record<IssuerField, string>> = {
  displayName: 'Enter a name without leading or trailing spaces.',
  url: 'Enter the CA’s full http or https URL without a query. It cannot be this server or a loopback address.',
  caIdentifier: 'This CA identifier is too long or has control characters.',
  challenge: 'Enter the challenge the CA expects.',
  caCertificatesPem:
    'Paste exactly one self-signed root and any intermediates that chain to it, in PEM, all valid now.',
}

export interface Failure {
  readonly message: string
  readonly field?: IssuerField
}

/** The console's sentence for a refused change, on its field when one is named. */
export function changeFailure(error: unknown): Failure {
  const failure = toConsoleAPIError(error)
  if (failure === null) return { message: 'The request was cancelled.' }
  const { parameter } = failure.cause
  if (parameter === 'caCertificatesPem.publicKey') {
    return {
      field: 'caCertificatesPem',
      message: consoleAPIErrorMessage(failure),
    }
  }
  const field = (Object.keys(fieldErrors) as IssuerField[]).find(
    (name) => name === parameter,
  )
  return field === undefined
    ? { message: consoleAPIErrorMessage(failure) }
    : { message: fieldErrors[field], field }
}

function days(seconds: number): string {
  const value = Math.floor(seconds / 86_400)
  return value === 1 ? '1 day' : `${value} days`
}

function moment(value: string) {
  return <Timestamp value={{ kind: 'rfc3339', value }} />
}

function ChainWarning({
  days: warningDays,
  notAfter,
  children,
}: {
  readonly days: number
  readonly notAfter: string
  readonly children: string
}) {
  return (
    <Alert variant="warn" role="alert">
      <Icon name="triangle-alert" size={16} />
      <AlertDescription>
        A certificate in this chain expires on {moment(notAfter)}, inside the{' '}
        {warningDays}-day certificate expiry warning. {children}
      </AlertDescription>
    </Alert>
  )
}

function IssuerFacts({ issuer }: { readonly issuer: Issuer }) {
  return (
    <FactList
      label={`${issuer.displayName} details`}
      items={[
        { label: 'Name', value: issuer.displayName },
        {
          label: 'Server',
          value: <code>{`${issuer.urlScheme}://${issuer.urlHost}`}</code>,
        },
        { label: 'Root', value: issuer.trustAnchorSubject || null },
        {
          label: 'Root SHA-256',
          value: <code>{issuer.trustAnchorSha256}</code>,
        },
        { label: 'Intermediates', value: issuer.intermediates },
        { label: 'Chain valid until', value: moment(issuer.trustNotAfter) },
        { label: 'Saved', value: moment(issuer.savedAt) },
        ...(issuer.activatedAt === undefined
          ? []
          : [{ label: 'Activated', value: moment(issuer.activatedAt) }]),
      ]}
    />
  )
}

export type IssuerAction =
  'configure' | 'test' | 'activate' | 'deactivate' | 'discard' | 'download'

/** The page body for one status. It holds no state of its own. */
export function EnrolmentIssuerView({
  status,
  busy,
  notice,
  failure,
  onAction,
}: {
  readonly status: IssuerStatus
  readonly busy: boolean
  readonly notice: string | null
  readonly failure: string | null
  readonly onAction: (action: IssuerAction) => void
}) {
  const { builtIn, draft, active, health, chainWarnings, expiryWarningDays } =
    status
  const button = (
    action: IssuerAction,
    label: string,
    variant: 'primary' | 'outline' = 'outline',
  ) => (
    <Button variant={variant} disabled={busy} onClick={() => onAction(action)}>
      {label}
    </Button>
  )
  return (
    <>
      {notice === null ? null : (
        <Alert variant="ok" role="status">
          <Icon name="circle-check-big" size={16} />
          <AlertDescription>{notice}</AlertDescription>
        </Alert>
      )}
      {failure === null ? null : (
        <Alert variant="destructive" role="alert">
          <Icon name="error" size={16} />
          <AlertDescription>{failure}</AlertDescription>
        </Alert>
      )}
      <Panel>
        <header className="ui-panel__header">
          <div className="ui-panel__heading">
            <h2>New enrolment identities</h2>
          </div>
          <Badge tone={active === undefined ? 'neutral' : 'success'}>
            {active === undefined
              ? 'Built-in CA'
              : `External: ${active.displayName}`}
          </Badge>
        </header>
        {builtIn !== undefined && chainWarnings.includes('built-in') ? (
          <ChainWarning days={expiryWarningDays} notAfter={builtIn.notAfter}>
            Replace the built-in CA before then, or it stops signing identities.
          </ChainWarning>
        ) : null}
        <FactList
          label="Where new identities come from"
          items={[
            {
              label: 'Affected service',
              value: 'Identities issued during device enrolment',
            },
            {
              label: 'SCEP identities',
              value: active === undefined ? 'Built-in CA' : active.displayName,
            },
            {
              label: 'Hardware-attested ACME identities',
              value: 'Built-in CA',
            },
            ...(builtIn === undefined
              ? []
              : [
                  {
                    label: 'Built-in CA issuer',
                    value: builtIn.issuerSubject || null,
                  },
                  {
                    label: 'Built-in CA root',
                    value: builtIn.rootSubject || null,
                  },
                  {
                    label: 'Built-in CA root SHA-256',
                    value: <code>{builtIn.rootSha256}</code>,
                  },
                  {
                    label: 'Built-in CA valid until',
                    value: moment(builtIn.notAfter),
                  },
                ]),
          ]}
        />
      </Panel>
      {active === undefined ? null : (
        <Panel>
          <header className="ui-panel__header">
            <div className="ui-panel__heading">
              <h2>Active external CA</h2>
            </div>
            {health?.unavailable ? (
              <Badge tone="danger">Not issuing</Badge>
            ) : (
              <Badge
                tone={chainWarnings.includes('active') ? 'warn' : 'neutral'}
              >
                {chainWarnings.includes('active')
                  ? 'Chain expiry approaching'
                  : 'Configured'}
              </Badge>
            )}
          </header>
          {health?.unavailable ? (
            <Alert variant="destructive" role="alert">
              <Icon name="error" size={16} />
              <AlertDescription>
                The last {health.consecutiveFailures} requests to this CA
                failed. New devices cannot enrol until it answers again or you
                switch back to the built-in CA.
              </AlertDescription>
            </Alert>
          ) : null}
          {chainWarnings.includes('active') ? (
            <ChainWarning
              days={expiryWarningDays}
              notAfter={active.trustNotAfter}
            >
              Configure this CA again with a renewed chain, then activate it.
            </ChainWarning>
          ) : null}
          <IssuerFacts issuer={active} />
          <FactList
            label="How the CA has been answering"
            unavailable="None yet"
            items={[
              {
                label: 'Last certificate issued',
                value: health?.lastIssuedAt
                  ? moment(health.lastIssuedAt)
                  : undefined,
              },
              {
                label: 'Lifetime of that certificate',
                value:
                  health?.lastIssuedLifetimeSeconds === undefined
                    ? undefined
                    : days(health.lastIssuedLifetimeSeconds),
              },
              {
                label: 'Last failure',
                value: health?.lastFailureAt
                  ? moment(health.lastFailureAt)
                  : undefined,
              },
              {
                label: 'Reason',
                value: health?.lastFailureCause
                  ? resultText[health.lastFailureCause]
                  : undefined,
              },
            ]}
          />
          <div className="ui-panel__actions">
            {draft === undefined ? button('test', 'Test connection') : null}
            {button('download', 'Download chain')}
            {button('deactivate', 'Switch back to built-in CA')}
          </div>
        </Panel>
      )}
      {draft === undefined ? null : (
        <Panel>
          <header className="ui-panel__header">
            <div className="ui-panel__heading">
              <h2>Saved, not active</h2>
            </div>
            <Badge tone="warn">Draft</Badge>
          </header>
          <p>
            Nothing uses this CA yet. Test the connection, then activate it.
          </p>
          {chainWarnings.includes('draft') ? (
            <ChainWarning
              days={expiryWarningDays}
              notAfter={draft.trustNotAfter}
            >
              Save it again with a renewed chain before you activate it.
            </ChainWarning>
          ) : null}
          <IssuerFacts issuer={draft} />
          <div className="ui-panel__actions">
            {button('activate', 'Activate', 'primary')}
            {button('test', 'Test connection')}
            {active === undefined ? button('download', 'Download chain') : null}
            {button('discard', 'Discard draft')}
          </div>
        </Panel>
      )}
    </>
  )
}

/** Reads every cursor page of certificates to revoke, starting from the first. */
export async function loadAllRevocationsDue(
  readPage: (
    after: string | null,
    signal?: AbortSignal,
  ) => Promise<RevocationPage>,
  signal?: AbortSignal,
): Promise<readonly RevocationDue[]> {
  const all: RevocationDue[] = []
  const seenCursors = new Set<string>()
  let after: string | null = null
  for (;;) {
    const page = await readPage(after, signal)
    all.push(...page.items)
    if (page.next === undefined || seenCursors.has(page.next)) break
    seenCursors.add(page.next)
    after = page.next
  }
  return all
}

export function revocationsDueCSV(items: readonly RevocationDue[]): string {
  return visibleCSV(
    ['Serial number', 'CA', 'Expires', 'Reason', 'SHA-256'],
    items.map((item) => [
      item.serialNumber,
      item.issuer.displayName,
      item.expiresAt,
      revocationText[item.reason],
      item.certificateSha256,
    ]),
  )
}

/** One page of the certificates only the operator's CA can revoke. */
export function RevocationsDue({
  page,
  first,
  exporting = false,
  exportError = null,
  onFirst,
  onPrevious,
  onNext,
  onExportCSV = () => undefined,
}: {
  readonly page: RevocationPage
  readonly first: boolean
  readonly exporting?: boolean
  readonly exportError?: string | null
  readonly onFirst: () => void
  readonly onPrevious: () => void
  readonly onNext: (after: string) => void
  readonly onExportCSV?: () => void
}) {
  const { items, next } = page
  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <h2>Certificates to revoke at your CA</h2>
        </div>
        <Button
          variant="outline"
          aria-describedby="enrolment-issuer-revocations-csv-scope"
          disabled={exporting || (first && items.length === 0)}
          onClick={onExportCSV}
        >
          {exporting ? 'Exporting all pages…' : 'Download all pages (CSV)'}
        </Button>
      </header>
      <p>
        BrewMDM no longer accepts these certificates but cannot revoke them.
        Revoke each one at your CA by its serial number. A certificate leaves
        the list when it expires.
      </p>
      <p
        id="enrolment-issuer-revocations-csv-scope"
        className="ui-text-secondary"
      >
        CSV download fetches every page from the server, with expiry times in
        UTC.
      </p>
      {exportError === null ? null : (
        <Alert variant="destructive" role="alert">
          <Icon name="error" size={16} />
          <AlertDescription>{exportError}</AlertDescription>
        </Alert>
      )}
      <Table
        caption="Certificates to revoke at your CA"
        rows={items}
        rowKey={({ certificateSha256 }) => certificateSha256}
        empty="No certificate needs revoking."
        columns={[
          {
            key: 'serialNumber',
            header: 'Serial number',
            primary: true,
            render: ({ serialNumber }) => (
              <IdentifierCopy value={serialNumber} label="serial" />
            ),
          },
          {
            key: 'issuer',
            header: 'CA',
            render: ({ issuer }) => issuer.displayName,
          },
          {
            key: 'expiresAt',
            header: 'Expires',
            render: ({ expiresAt }) => moment(expiresAt),
          },
          {
            key: 'reason',
            header: 'Reason',
            render: ({ reason }) => revocationText[reason],
          },
          {
            key: 'certificateSha256',
            header: 'SHA-256',
            render: ({ certificateSha256 }) => (
              <IdentifierCopy value={certificateSha256} label="SHA-256" />
            ),
          },
        ]}
      />
      {first && next === undefined ? null : (
        <div className="ui-panel__actions">
          {first ? null : (
            <>
              <Button variant="outline" onClick={onFirst}>
                First page
              </Button>
              <Button variant="outline" onClick={onPrevious}>
                Previous page
              </Button>
            </>
          )}
          {next === undefined ? null : (
            <Button variant="outline" onClick={() => onNext(next)}>
              Next page
            </Button>
          )}
        </div>
      )}
    </Panel>
  )
}

/** Read apart from the status, so neither hides the other when it fails. */
function RevocationsDuePanel({ api }: { readonly api: EnrolmentIssuerApi }) {
  // The server pages forwards only, so the way back is the cursors passed.
  const [cursors, setCursors] = useState<readonly string[]>([])
  const [exporting, setExporting] = useState(false)
  const [exportError, setExportError] = useState<string | null>(null)
  const exportAbort = useRef<AbortController | null>(null)
  useEffect(() => () => exportAbort.current?.abort(), [])
  const after = cursors.at(-1) ?? null
  const query = useConsoleQuery<RevocationPage>({
    key: `enrolment-identity-issuer-revocations:${after ?? ''}`,
    load: (signal) => api.revocationsDue(after, signal),
    missing: 'The latest certificates to revoke',
  })

  const exportCSV = async () => {
    exportAbort.current?.abort()
    const controller = new AbortController()
    exportAbort.current = controller
    setExporting(true)
    setExportError(null)
    try {
      const all = await loadAllRevocationsDue(
        api.revocationsDue,
        controller.signal,
      )
      downloadCSV(
        'enrolment-issuer-revocations-due.csv',
        revocationsDueCSV(all),
      )
    } catch (caught) {
      if (controller.signal.aborted) return
      const failure = toConsoleAPIError(caught)
      setExportError(
        failure === null
          ? 'The CSV export was cancelled.'
          : consoleAPIErrorMessage(failure),
      )
    } finally {
      if (exportAbort.current === controller) exportAbort.current = null
      if (!controller.signal.aborted) setExporting(false)
    }
  }

  return (
    <QueryBoundary
      state={query.state}
      subject="certificates to revoke"
      capability={capability}
      empty={{ when: () => false, view: null }}
      onRetry={query.reload}
    >
      {(page) => (
        <RevocationsDue
          page={page}
          first={after === null}
          exporting={exporting}
          exportError={exportError}
          onFirst={() => setCursors([])}
          onPrevious={() => setCursors(cursors.slice(0, -1))}
          onNext={(next) => setCursors([...cursors, next])}
          onExportCSV={() => void exportCSV()}
        />
      )}
    </QueryBoundary>
  )
}

export function EnrolmentIssuerPage({
  api = enrolmentIssuerApi,
}: {
  readonly api?: EnrolmentIssuerApi
}) {
  const { hasCapability } = useCapabilities()
  const query = useConsoleQuery<IssuerStatus>({
    key: 'enrolment-identity-issuer',
    load: (signal) => api.read(signal),
    missing: 'The latest issuer status',
  })
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState<string | null>(null)
  const [failure, setFailure] = useState<string | null>(null)
  const [dialog, setDialog] = useState<
    'configure' | 'activate' | 'deactivate' | 'discard' | null
  >(null)
  const [input, setInput] = useState<IssuerInput>(emptyInput)
  const [inputFailure, setInputFailure] = useState<Failure | null>(null)

  // Closing the form drops the typed challenge with it.
  const close = () => {
    setDialog(null)
    setInput(emptyInput)
    setInputFailure(null)
  }

  const run = async (
    step: () => Promise<string | null>,
    refused: (caught: Failure) => void,
  ) => {
    setBusy(true)
    setNotice(null)
    setFailure(null)
    try {
      setNotice(await step())
      close()
    } catch (caught) {
      refused(changeFailure(caught))
    } finally {
      setBusy(false)
      query.reload()
    }
  }
  const refusedOnPage = (caught: Failure) => {
    close()
    setFailure(caught.message)
  }

  const save = () =>
    run(
      async () => {
        await api.save(input)
        return 'External CA saved. Test the connection, then activate it.'
      },
      (caught) => setInputFailure(caught),
    )
  const test = () =>
    run(async () => {
      const result = await api.test()
      if (result === 'ok') return `Connection test passed. ${resultText.ok}`
      setFailure(`Connection test failed. ${resultText[result]}`)
      return null
    }, refusedOnPage)
  const activate = () =>
    run(async () => {
      const result = await api.activate()
      if (result === 'ok')
        return 'External CA activated. New SCEP enrolment identities now come from it.'
      setFailure(`The CA was not activated. ${resultText[result]}`)
      return null
    }, refusedOnPage)
  const deactivate = () =>
    run(async () => {
      await api.deactivate()
      return 'New enrolment identities come from the built-in CA again.'
    }, refusedOnPage)
  const discard = () =>
    run(async () => {
      const draftId = status?.draft?.id
      if (draftId === undefined) return null
      await api.discardDraft(draftId)
      return 'Saved draft discarded. The active CA was not changed.'
    }, refusedOnPage)
  const download = () =>
    run(async () => {
      downloadBlob(
        new Blob([await api.chain()], { type: 'application/x-pem-file' }),
        'enrolment-issuer-chain.pem',
      )
      return null
    }, refusedOnPage)

  const status =
    query.state.status === 'ready' || query.state.status === 'partial'
      ? query.state.data
      : null
  const stored = status?.draft ?? status?.active

  const act = (action: IssuerAction) => {
    if (action === 'test') void test()
    else if (action === 'download') void download()
    else {
      setNotice(null)
      setFailure(null)
      // Only what the status shows is carried over. The address, identifier
      // and challenge are never read back.
      if (action === 'configure')
        setInput({ ...emptyInput, displayName: stored?.displayName ?? '' })
      setDialog(action)
    }
  }
  const set = (field: IssuerField) => (value: string) => {
    setInputFailure(null)
    setInput((current) => ({ ...current, [field]: value }))
  }
  const fieldError = (field: IssuerField) =>
    inputFailure?.field === field ? inputFailure.message : undefined
  const readChain = async (picker: HTMLInputElement) => {
    const file = picker.files?.[0]
    if (file === undefined) return
    try {
      set('caCertificatesPem')(await file.text())
    } catch {
      setInputFailure({
        field: 'caCertificatesPem',
        message: 'That file could not be read. Choose it again or paste it.',
      })
    }
  }

  return (
    <section className="console-page" aria-label="Enrolment identity issuer">
      <PageHeader
        eyebrow="Settings"
        title="Enrolment identity issuer"
        description="Choose which certificate authority signs the identity each device gets when it enrols."
        about={
          <p>
            BrewMDM uses its built-in CA until you activate your own. With an
            external SCEP CA active, devices still talk only to BrewMDM: it
            passes each request to your CA, checks the certificate that comes
            back and records it.
          </p>
        }
        actions={
          hasCapability(capability) ? (
            <>
              <Button
                variant="secondary"
                icon="refresh"
                disabled={busy || query.state.status === 'loading'}
                onClick={query.reload}
              >
                Refresh issuer status
              </Button>
              <Button
                icon="plus"
                disabled={busy || status === null}
                onClick={() => act('configure')}
              >
                Configure external CA
              </Button>
            </>
          ) : undefined
        }
      />
      {hasCapability(capability) ? (
        <QueryBoundary
          state={query.state}
          subject="enrolment issuer"
          capability={capability}
          empty={{ when: () => false, view: null }}
          onRetry={query.reload}
        >
          {(current) => (
            <EnrolmentIssuerView
              status={current}
              busy={busy}
              notice={notice}
              failure={failure}
              onAction={act}
            />
          )}
        </QueryBoundary>
      ) : (
        <PermissionState capability={capability} />
      )}
      {hasCapability(capability) ? <RevocationsDuePanel api={api} /> : null}
      <CreateDialog
        open={dialog === 'configure'}
        title="Configure external CA"
        description="Saving changes nothing about enrolment until you activate it. A saved draft is replaced."
        submitLabel="Save"
        busy={busy}
        error={
          inputFailure !== null && inputFailure.field === undefined
            ? inputFailure.message
            : undefined
        }
        onSubmit={() => void save()}
        onClose={close}
      >
        <Field
          id="enrolment-issuer-name"
          label="Name"
          error={fieldError('displayName')}
        >
          <input
            value={input.displayName}
            required
            onChange={(event) => set('displayName')(event.currentTarget.value)}
          />
        </Field>
        <Field
          id="enrolment-issuer-url"
          label="SCEP URL"
          hint={
            stored === undefined
              ? 'The address this server uses to reach your CA. Devices never see it.'
              : `The saved CA is on ${stored.urlScheme}://${stored.urlHost}. Enter the full address again.`
          }
          error={fieldError('url')}
        >
          <input
            type="url"
            value={input.url}
            required
            autoComplete="off"
            spellCheck={false}
            onChange={(event) => set('url')(event.currentTarget.value)}
          />
        </Field>
        <Field
          id="enrolment-issuer-identifier"
          label="CA identifier (optional)"
          hint="Only for a CA that hosts more than one SCEP profile at the same URL."
          error={fieldError('caIdentifier')}
        >
          <input
            value={input.caIdentifier}
            autoComplete="off"
            spellCheck={false}
            onChange={(event) => set('caIdentifier')(event.currentTarget.value)}
          />
        </Field>
        <Field
          id="enrolment-issuer-challenge"
          label="Challenge"
          hint={
            stored === undefined
              ? 'The static challenge your CA expects. It is sealed when saved and never shown again.'
              : `Leave blank to keep the challenge saved for ${stored.displayName}.`
          }
          error={fieldError('challenge')}
        >
          <input
            type="password"
            value={input.challenge}
            required={stored === undefined}
            autoComplete="new-password"
            onChange={(event) => set('challenge')(event.currentTarget.value)}
          />
        </Field>
        <Field
          id="enrolment-issuer-chain-file"
          label="Choose a PEM file (optional)"
          hint="Loads a .pem, .crt or .cer file into the CA chain below."
        >
          <input
            type="file"
            accept=".pem,.crt,.cer,application/x-pem-file"
            disabled={busy}
            onChange={(event) => void readChain(event.currentTarget)}
          />
        </Field>
        <Field
          id="enrolment-issuer-chain"
          label="CA chain (PEM)"
          hint="Your root certificate, then any intermediates."
          error={fieldError('caCertificatesPem')}
        >
          <textarea
            rows={8}
            value={input.caCertificatesPem}
            required
            spellCheck={false}
            onChange={(event) =>
              set('caCertificatesPem')(event.currentTarget.value)
            }
          />
        </Field>
      </CreateDialog>
      <ConfirmWithBlastRadius
        open={dialog === 'activate' && status?.draft !== undefined}
        title="Activate external CA"
        actionLabel="Activate"
        object={{ kind: 'CA', name: status?.draft?.displayName ?? '' }}
        blastRadius="Every device that enrols from now on with a SCEP identity."
        impact={{ kind: 'fleet-change', description: activationText }}
        busy={busy}
        onCancel={close}
        onConfirm={() => void activate()}
      />
      <ConfirmWithBlastRadius
        open={dialog === 'deactivate' && status?.active !== undefined}
        title="Switch back to built-in CA"
        actionLabel="Switch back"
        object={{ kind: 'CA', name: status?.active?.displayName ?? '' }}
        blastRadius="Every device that enrols from now on with a SCEP identity."
        impact={{ kind: 'fleet-change', description: deactivationText }}
        busy={busy}
        onCancel={close}
        onConfirm={() => void deactivate()}
      />
      <ConfirmWithBlastRadius
        open={dialog === 'discard' && status?.draft !== undefined}
        title="Discard saved draft"
        actionLabel="Discard draft"
        object={{ kind: 'Draft CA', name: status?.draft?.displayName ?? '' }}
        blastRadius="Only the unactivated draft configuration; no device or active CA changes."
        impact={{
          kind: 'irreversible',
          description: discardDraftText,
          notUndone:
            'The sealed SCEP URL and challenge must be entered again if you configure this CA later.',
        }}
        busy={busy}
        onCancel={close}
        onConfirm={() => void discard()}
      />
    </section>
  )
}
