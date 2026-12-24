import { useCallback, useEffect, useId, useRef, useState } from 'react'
import { useSearchParams } from 'react-router'
import { OwnerApiError } from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Button,
  ConfirmWithBlastRadius,
  DataErrorState,
  DataLoadingState,
  Field,
  FactList,
  Panel,
  Table,
  Timestamp,
} from '../../components'
import { appNotListedHint } from '../../lib/app-list-hint'
import { AccessMessage } from '../access/access-presentation'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import { catalogueRefusal } from '../mdm-package-catalogue/delivery-route-presentation'
import type { PackageCatalogueAPI } from '../mdm-package-catalogue/package-catalogue-api'
import {
  createRuntimeSettingsApi,
  type RuntimeSettingsApi,
} from '../runtime-settings/runtime-settings-api'
import {
  CatalogueInstallForm,
  type CatalogueSelection,
  type CatalogueUninstall,
} from './CatalogueInstallForm'
import {
  FreshMacDeliverySection,
  type FreshMacDeliverySelection,
} from './FreshMacDeliverySection'
import {
  agentDeliveryReceiptNotice,
  agentDeliveryRefusal,
  buildPackageDeliveryRequest,
  emptyPackageDeliveryForm,
  type FreshMacStep,
  type PackageDeliveryFormValues,
} from './homebrew-sequence-delivery'
import type {
  PackageDeliveries,
  PackageDeliveryAPI,
  PackageDeliveryRequest,
  PackageDeliveryStatus,
} from './package-delivery-api'

const defaultRuntimeSettingsApi = createRuntimeSettingsApi()

const commandText: Record<PackageDeliveryStatus['queued']['command'], string> =
  {
    queued: 'Waiting for the Mac to check in',
    sent: 'Sent to the Mac',
    answered: 'The Mac answered',
    failed: 'The command failed',
    parked: 'Held in the queue',
    cancelled: 'Cancelled while pending',
    'requester-ended': 'Closed because the requester no longer has access',
    unknown: 'Queue entry no longer held',
  }

/** Where the queued command is, in operator words. */
export function queuedCommandText(
  command: PackageDeliveryStatus['queued']['command'],
): string {
  return commandText[command]
}

/**
 * Turns the form into the generic delivery request, or names the first field
 * the server would refuse. The server still decides; this only saves a round
 * trip for obvious mistakes.
 */
export function deliveryRequest(
  enrolmentId: string,
  form: PackageDeliveryFormValues,
): PackageDeliveryRequest | string {
  return buildPackageDeliveryRequest(enrolmentId, form)
}

/** Why the server refused a delivery, or that its outcome is unknown. */
export function deliveryRefusal(
  error: unknown,
  catalogue = false,
): {
  readonly text: string
  readonly retry: boolean
} {
  const code = error instanceof OwnerApiError ? error.status : null
  const nothing = 'Nothing was queued.'
  switch (code) {
    case 400:
      return {
        text: `The server refused the package details as invalid. ${nothing}`,
        retry: false,
      }
    case 401:
      return {
        text: `Your session ended. Sign in again. ${nothing}`,
        retry: false,
      }
    case 403:
      return {
        text: `Not eligible: this needs the ${catalogue ? 'operations.create' : 'software.manage'} capability with a recent sign-in, and issued access rights on this Mac that allow installing an application and listing installed applications. ${nothing}`,
        retry: false,
      }
    case 404:
      return {
        text: catalogue
          ? `The selected catalogue revision or Mac is no longer available. ${nothing}`
          : `Not eligible: this enrolment is unknown, disabled, checked out, or has no issued access rights. ${nothing}`,
        retry: false,
      }
    case 409:
      return {
        text: catalogue
          ? (catalogueRefusal(error) ??
            `The selected revision is not approved, this item is already being installed on this Mac, or this submission's key was used for a different request. ${nothing}`)
          : `This submission's key was already used for a different request. ${nothing}`,
        retry: false,
      }
    default:
      return {
        text: 'The outcome is unknown. Check the deliveries below; retrying sends the same request with the same key, which the server queues at most once.',
        retry: true,
      }
  }
}

/** Why the server refused an uninstall, or that its outcome is unknown. */
function uninstallRefusal(error: unknown) {
  const refusal = catalogueRefusal(error)
  if (refusal !== null) return { text: refusal, retry: false }
  switch (error instanceof OwnerApiError ? error.status : null) {
    case 401:
      return {
        text: 'Your session ended. Sign in again. Nothing was sent.',
        retry: false,
      }
    case 403:
      return {
        text: 'This needs the software.manage capability with a recent sign-in, and a Mac that BrewMDM may manage software on. Nothing was sent.',
        retry: false,
      }
    case 404:
      return {
        text: 'The title or the Mac is no longer available. Nothing was sent.',
        retry: false,
      }
    case 409:
      return {
        text: 'This title is being installed on this Mac, or it has no approved version. Nothing was sent.',
        retry: false,
      }
    default:
      return {
        text: 'The outcome is unknown. You can ask again: the Mac runs the script once for each open uninstall.',
        retry: true,
      }
  }
}

function acknowledgementText(item: PackageDeliveryStatus) {
  const { acknowledgement } = item
  if (acknowledgement.state === 'acknowledged' && acknowledgement.at !== null)
    return (
      <>
        Acknowledged{' '}
        <Timestamp value={{ kind: 'rfc3339', value: acknowledgement.at }} />.
        Acknowledgement is not installation.
      </>
    )
  if (acknowledgement.state === 'refused')
    return `Refused by the Mac (${acknowledgement.deviceStatus ?? 'command failed'})`
  return 'Not yet acknowledged'
}

// Why a delivery ended not verified, in operator terms: the two-hour window
// ran out, or the Mac could not be asked for inventory (it settled before the
// window ended with no answer). A bundle that never appeared or a version
// mismatch is already in the observed text.
function notVerifiedWhy({ verification }: PackageDeliveryStatus): string {
  const { at, deadline, observedAt } = verification
  if (at === null || deadline === null) return ''
  if (Date.parse(at) >= Date.parse(deadline))
    return '; the verification window ended'
  return observedAt === null ? '; the Mac could not be asked for inventory' : ''
}

export function verificationText(item: PackageDeliveryStatus): string {
  const { verification, bundleIdentifier, expectedVersion } = item
  const observed =
    verification.observedVersion !== null
      ? `inventory reported version ${verification.observedVersion}`
      : verification.observedAt !== null
        ? `inventory did not report a version of ${bundleIdentifier}`
        : 'no inventory answer arrived'
  // The first answers can come before the Mac has finished installing.
  const hint =
    verification.observedAt !== null &&
    verification.observedVersion === null &&
    (verification.state === 'not-verified' || verification.attempts >= 3)
      ? `. ${appNotListedHint}`
      : ''
  switch (verification.state) {
    case 'not-started':
      if (item.queued.command === 'requester-ended') {
        return 'The request closed before the Mac could install the package.'
      }
      return item.queued.command === 'cancelled'
        ? 'Not started: the pending command was cancelled'
        : 'Not started: waits for the acknowledgement'
    case 'checking':
      return `Checking inventory (${
        verification.attempts < 3
          ? `${verification.attempts} of 3 queries`
          : 'asking again every 10 minutes until the window ends'
      })${verification.observedAt === null ? '' : `; the last answer: ${observed}`}${hint}`
    case 'installed':
      return verification.observedVersion === null
        ? 'Verified; the observed version was not returned'
        : `Verified: inventory lists ${bundleIdentifier} ${verification.observedVersion}`
    case 'not-verified':
      return `Not verified after acknowledgement: ${observed}, expected ${expectedVersion}${notVerifiedWhy(item)}${hint}`
  }
}

/** Open the exact attempt recorded by the catalogue, not a bundle name search. */
export function packageDeliveryHref(
  enrolmentId: string,
  deliveryId: string,
  context?: { readonly returnTo: string },
): string {
  const delivery = new URLSearchParams({ packageDelivery: deliveryId })
  return `${deviceRecordHref('enrolment', enrolmentId, 'configuration', context)}&${delivery}`
}

type LoadState =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed' }
  | { readonly kind: 'ready'; readonly deliveries: PackageDeliveries }

type Pending = {
  readonly enrolmentId: string
  readonly key: string
} & (
  | { readonly kind: 'raw'; readonly request: PackageDeliveryRequest }
  | { readonly kind: 'catalogue'; readonly selection: CatalogueSelection }
  | { readonly kind: 'uninstall'; readonly item: CatalogueUninstall }
  | {
      readonly kind: 'agent'
      readonly step: FreshMacStep
      readonly label: string
      readonly request: PackageDeliveryRequest
    }
)

// Signed package delivery for one Mac. The list needs fleet.read, installing an
// approved catalogue revision needs operations.create, and the Homebrew and
// package URL deliveries need software.manage. One Idempotency-Key per operator submission: it is
// made when the operator reviews the request and reused when that same
// submission is retried, so a retry never queues twice.
export function PackageDeliverySection({
  enrolmentId,
  deviceName,
  api,
  catalogue,
  runtimeSettings = defaultRuntimeSettingsApi,
  onAgentDelivery,
}: {
  readonly enrolmentId: string
  readonly deviceName: string
  readonly api: PackageDeliveryAPI
  readonly catalogue: Pick<
    PackageCatalogueAPI,
    'read' | 'readItem' | 'uninstallFromMac'
  >
  readonly runtimeSettings?: Pick<RuntimeSettingsApi, 'read'>
  readonly onAgentDelivery?: () => void
}) {
  const { hasCapability } = useCapabilities()
  const [parameters, setParameters] = useSearchParams()
  const selected = parameters.get('packageDelivery')
  const clearSelection = () =>
    setParameters(
      (current) => {
        const next = new URLSearchParams(current)
        next.delete('packageDelivery')
        return next
      },
      { preventScrollReset: true },
    )
  const headingId = useId()
  const formId = useId()
  const [state, setState] = useState<LoadState>({ kind: 'loading' })
  const [form, setForm] = useState<PackageDeliveryFormValues>(
    emptyPackageDeliveryForm,
  )
  const [formError, setFormError] = useState('')
  const [pending, setPending] = useState<Pending | null>(null)
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState<{
    readonly text: string
    readonly retry: boolean
  } | null>(null)
  const [notice, setNotice] = useState('')
  // The section is keyed by enrolment, so one read owner per mounted Mac.
  const activeRead = useRef<{ active: boolean; revision: number } | null>(null)
  const load = useCallback(async () => {
    const read = activeRead.current
    if (!read?.active) return
    const request = ++read.revision
    try {
      const deliveries = await api.list(enrolmentId)
      if (read.active && request === read.revision)
        setState({ kind: 'ready', deliveries })
    } catch {
      if (read.active && request === read.revision) setState({ kind: 'failed' })
    }
  }, [api, enrolmentId])
  useEffect(() => {
    const read = { active: true, revision: 0 }
    activeRead.current = read
    void Promise.resolve().then(() => {
      if (read.active) return load()
    })
    return () => {
      read.active = false
    }
  }, [load])
  if (!hasCapability('fleet.read')) return null
  const update =
    (field: keyof PackageDeliveryFormValues) =>
    (event: { readonly target: { readonly value: string } }) => {
      setForm({ ...form, [field]: event.target.value })
      setFormError('')
    }
  const review = () => {
    const request = deliveryRequest(enrolmentId, form)
    if (typeof request === 'string') {
      setFormError(request)
      return
    }
    setFailure(null)
    setNotice('')
    setPending({ kind: 'raw', enrolmentId, key: crypto.randomUUID(), request })
  }
  const reviewCatalogue = (selection: CatalogueSelection) => {
    setFailure(null)
    setNotice('')
    setPending({
      kind: 'catalogue',
      enrolmentId,
      key: crypto.randomUUID(),
      selection,
    })
  }
  const reviewUninstall = (item: CatalogueUninstall) => {
    setFailure(null)
    setNotice('')
    setPending({
      kind: 'uninstall',
      enrolmentId,
      key: crypto.randomUUID(),
      item,
    })
  }
  const reviewAgent = (selection: FreshMacDeliverySelection) => {
    setFailure(null)
    setNotice('')
    setPending({
      kind: 'agent',
      enrolmentId,
      key: crypto.randomUUID(),
      step: selection.step,
      label: selection.label,
      request: selection.request,
    })
  }
  const submit = async () => {
    if (pending === null || busy) return
    setBusy(true)
    setFailure(null)
    try {
      if (pending.kind === 'catalogue') {
        const { itemId, revisionId } = pending.selection
        const receipt = await api.installCatalogue(
          itemId,
          {
            enrolmentId: pending.enrolmentId,
            ...(revisionId === undefined ? {} : { revisionId }),
          },
          pending.key,
        )
        setPending(null)
        setNotice(
          receipt.state === 'waiting-for-script'
            ? "Waiting for this title's pre-install script. The package is sent only after the script passes. Follow it on the title's catalogue page."
            : 'Delivery queued. The Mac acknowledging it does not mean installed: inventory verification follows.',
        )
      } else if (pending.kind === 'uninstall') {
        await catalogue.uninstallFromMac(
          pending.item.itemId,
          pending.enrolmentId,
        )
        setPending(null)
        setNotice(
          "Uninstall asked for. It is done when the Mac no longer reports the app. Follow it on the title's catalogue page.",
        )
      } else if (pending.kind === 'agent') {
        const receipt = await api.deliverAgent(pending.request, pending.key)
        setPending(null)
        setNotice(agentDeliveryReceiptNotice(receipt))
        onAgentDelivery?.()
      } else {
        await api.deliver(pending.request, pending.key)
        setForm(emptyPackageDeliveryForm)
        setPending(null)
        setNotice(
          'Delivery queued. The Mac acknowledging it does not mean installed: inventory verification follows.',
        )
      }
    } catch (error) {
      const refusal =
        pending.kind === 'agent'
          ? agentDeliveryRefusal(error, pending.step)
          : pending.kind === 'uninstall'
            ? uninstallRefusal(error)
            : deliveryRefusal(error, pending.kind === 'catalogue')
      setFailure(refusal)
      // A definite refusal queued nothing: a corrected request is a new submission.
      if (!refusal.retry) setPending(null)
    } finally {
      setBusy(false)
      void load()
    }
  }
  const shown =
    pending !== null && pending.enrolmentId === enrolmentId ? pending : null
  return (
    <Panel>
      <section aria-labelledby={headingId}>
        <h2 id={headingId}>Signed package delivery</h2>
        <p>
          Install a vendor-signed macOS package on this Mac. Each delivery shows
          three separate facts: the server queued it, the Mac acknowledged it,
          and a fresh inventory answer after that acknowledgement verified the
          expected bundle identifier and version. A package that installs no
          inventoried app bundle cannot be verified and ends not verified.
        </p>
        {state.kind === 'loading' ? (
          <DataLoadingState label="Loading package deliveries" rows={2} />
        ) : state.kind === 'failed' ? (
          <DataErrorState
            subject="package deliveries"
            unchanged="Nothing is shown until they load."
            action={
              <Button variant="secondary" onClick={() => void load()}>
                Retry package deliveries
              </Button>
            }
          />
        ) : (
          <>
            {selected === null ? null : (
              <p>
                Viewing the delivery linked from the signed package catalogue.{' '}
                <Button variant="secondary" size="sm" onClick={clearSelection}>
                  Show all recorded deliveries
                </Button>
              </p>
            )}
            <Table
              caption="Package deliveries"
              rows={
                selected === null
                  ? state.deliveries.items
                  : state.deliveries.items.filter(({ id }) => id === selected)
              }
              rowKey={(row) => row.id}
              empty={
                selected === null
                  ? 'No packages delivered to this Mac.'
                  : 'This delivery is not in the returned history for this Mac. Other attempts are not evidence for it.'
              }
              columns={[
                {
                  key: 'bundleIdentifier',
                  header: 'Inventory bundle',
                  render: (row) => (
                    <>
                      <span className="ui-machine-value">
                        {row.bundleIdentifier}
                      </span>
                      {row.purpose === 'agent' ? ' (BrewMDM agent)' : ''}
                    </>
                  ),
                },
                {
                  key: 'expectedVersion',
                  header: 'Intended version',
                  render: (row) => row.expectedVersion,
                },
                {
                  key: 'queued',
                  header: 'Queued',
                  render: (row) => (
                    <>
                      <Timestamp
                        value={{ kind: 'rfc3339', value: row.queued.at }}
                      />
                      . {commandText[row.queued.command]}
                    </>
                  ),
                },
                {
                  key: 'acknowledgement',
                  header: 'Device acknowledgement',
                  render: acknowledgementText,
                },
                {
                  key: 'verification',
                  header: 'Inventory verification',
                  render: (row) => (
                    <>
                      {verificationText(row)}
                      {row.verification.observedAt === null ? null : (
                        <>
                          {' · '}
                          <Timestamp
                            value={{
                              kind: 'rfc3339',
                              value: row.verification.observedAt,
                            }}
                          />
                        </>
                      )}
                    </>
                  ),
                },
              ]}
            />
            {state.deliveries.truncated ? (
              <p>Only the newest deliveries are shown.</p>
            ) : null}
            <Button variant="secondary" onClick={() => void load()}>
              Refresh package deliveries
            </Button>
          </>
        )}
        {hasCapability('operations.create') ? (
          <>
            <CatalogueInstallForm
              api={catalogue}
              busy={busy}
              onReview={reviewCatalogue}
              onUninstall={
                hasCapability('software.manage') ? reviewUninstall : undefined
              }
            />
            {hasCapability('software.manage') ? (
              <>
                <FreshMacDeliverySection
                  enrolmentId={enrolmentId}
                  busy={busy}
                  runtimeSettings={runtimeSettings}
                  onReview={reviewAgent}
                />
                <details>
                  <summary>Advanced: install from a package URL</summary>
                  <form
                    aria-label="Deliver a signed package from a URL"
                    onSubmit={(event) => {
                      event.preventDefault()
                      review()
                    }}
                  >
                    <Field
                      id={`${formId}-url`}
                      label="Package URL"
                      hint="HTTPS only. The Mac fetches it directly."
                    >
                      <input
                        value={form.packageUrl}
                        onChange={update('packageUrl')}
                        inputMode="url"
                        autoComplete="off"
                      />
                    </Field>
                    <Field id={`${formId}-sha`} label="Package SHA-256">
                      <input
                        value={form.sha256}
                        onChange={update('sha256')}
                        autoComplete="off"
                        spellCheck={false}
                      />
                    </Field>
                    <Field id={`${formId}-size`} label="Package size in bytes">
                      <input
                        value={form.size}
                        onChange={update('size')}
                        inputMode="numeric"
                        autoComplete="off"
                      />
                    </Field>
                    <Field
                      id={`${formId}-chunk-size`}
                      label="Chunk size in bytes (optional)"
                    >
                      <input
                        value={form.chunkSize}
                        onChange={update('chunkSize')}
                        inputMode="numeric"
                        autoComplete="off"
                      />
                    </Field>
                    <Field
                      id={`${formId}-chunks`}
                      label="Chunk SHA-256 hashes (optional, one per line)"
                    >
                      <textarea
                        value={form.chunkSHA256s}
                        onChange={update('chunkSHA256s')}
                        rows={3}
                        spellCheck={false}
                      />
                    </Field>
                    <Field
                      id={`${formId}-bundle`}
                      label="Verification bundle identifier"
                      hint="The app bundle identifier inventory reports once installed."
                    >
                      <input
                        value={form.bundleIdentifier}
                        onChange={update('bundleIdentifier')}
                        autoComplete="off"
                        spellCheck={false}
                      />
                    </Field>
                    <Field
                      id={`${formId}-version`}
                      label="Expected version"
                      hint="The short or build version inventory reports once installed."
                    >
                      <input
                        value={form.expectedVersion}
                        onChange={update('expectedVersion')}
                        autoComplete="off"
                        spellCheck={false}
                      />
                    </Field>
                    {formError === '' ? null : (
                      <AccessMessage failed>{formError}</AccessMessage>
                    )}
                    <Button type="submit" disabled={busy}>
                      Review delivery
                    </Button>
                  </form>
                </details>
              </>
            ) : null}
          </>
        ) : null}
        {notice === '' ? null : (
          <AccessMessage failed={false}>{notice}</AccessMessage>
        )}
        {failure !== null && shown === null ? (
          <AccessMessage failed>{failure.text}</AccessMessage>
        ) : null}
        <ConfirmWithBlastRadius
          open={shown !== null}
          title={
            shown?.kind === 'agent'
              ? `Deliver ${shown.label} to ${deviceName}?`
              : shown?.kind === 'uninstall'
                ? `Uninstall ${shown.item.title} from ${deviceName}?`
                : `Deliver this package to ${deviceName}?`
          }
          actionLabel={
            shown?.kind === 'uninstall'
              ? 'Uninstall'
              : failure?.retry
                ? 'Retry delivery'
                : shown?.kind === 'agent'
                  ? 'Send delivery'
                  : 'Queue delivery'
          }
          object={{
            kind: 'MDM enrolment',
            name: `${deviceName} enrolment ${enrolmentId}`,
          }}
          blastRadius="This Mac only."
          impact={{
            kind: 'fleet-change',
            description:
              shown?.kind === 'agent'
                ? 'The server verifies the request and publishes the package declaration for this Mac, or holds it automatically until the prerequisite step is reported installed.'
                : shown?.kind === 'uninstall'
                  ? "The Mac runs this title's approved uninstall script once, as root. What the script removes does not come back."
                  : 'The server queues an install for this Mac. The Mac checks the package hashes before installing. Acknowledgement is not installation; a fresh inventory query afterwards verifies the bundle and version.',
          }}
          busy={busy}
          onCancel={() => {
            if (busy) return
            setPending(null)
            setFailure(null)
          }}
          onConfirm={() => void submit()}
        >
          {shown === null || shown.kind === 'uninstall' ? null : shown.kind ===
            'catalogue' ? (
            <FactList
              items={[
                { label: 'Catalogue title', value: shown.selection.title },
                {
                  label: 'Approved revision',
                  value: shown.selection.revisionLabel,
                },
              ]}
            />
          ) : (
            <FactList
              items={[
                ...(shown.kind === 'agent'
                  ? [{ label: 'Sequence step', value: shown.label }]
                  : []),
                {
                  label: 'Destination',
                  value: `${deviceName} (${enrolmentId})`,
                },
                { label: 'Package URL', value: shown.request.packageUrl },
                { label: 'Size', value: `${shown.request.size} bytes` },
                { label: 'SHA-256', value: shown.request.sha256 },
                {
                  label: 'Chunk hashes',
                  value:
                    shown.request.chunkSHA256s.length === 0
                      ? 'None'
                      : `${shown.request.chunkSHA256s.length} of ${shown.request.chunkSize} bytes`,
                },
                {
                  label:
                    shown.kind === 'agent'
                      ? 'Package identifier'
                      : 'Verification bundle identifier',
                  value: shown.request.bundleIdentifier,
                },
                {
                  label: 'Expected version',
                  value: shown.request.expectedVersion,
                },
              ]}
            />
          )}
          {failure === null ? null : <p role="alert">{failure.text}</p>}
        </ConfirmWithBlastRadius>
      </section>
    </Panel>
  )
}
