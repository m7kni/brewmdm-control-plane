import { Input } from '@m7kni/ui'
import { useEffect, useState, type FormEvent } from 'react'
import {
  Button,
  ErrorState,
  FactList,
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
  accessFieldHint,
  createDeviceDetailsClient,
  type AppleBusinessFacts,
  type DeviceDetails,
  type DeviceDetailsClient,
} from './device-details-api'
import {
  appleBusinessSummary,
  detailFieldLabels,
  detailInput,
} from './device-details-presentation'

const defaultClient = createDeviceDetailsClient()
const identityDetails = ['assetTag', 'department', 'location'] as const
const purchasingDetails = [
  'purchaseDate',
  'supplier',
  'orderNumber',
  'warrantyEnd',
  'leaseEnd',
  'price',
] as const
const editable = [...identityDetails, ...purchasingDetails] as const
type Draft = Readonly<Record<(typeof editable)[number], string>>

function toDraft(details: DeviceDetails['details'] | null): Draft {
  return Object.fromEntries(
    editable.map((field) => [field, details?.[field] ?? '']),
  ) as Draft
}

// DeviceDetailsPanel shows a device's operator details beside what Apple
// Business reports for it. The two never overwrite each other.
export function DeviceDetailsPanel({
  linux,
  deviceId,
  canManage,
  client = defaultClient,
}: {
  readonly deviceId: string
  readonly canManage: boolean
  readonly linux: boolean
  readonly client?: DeviceDetailsClient
}) {
  const [view, setView] = useState<DeviceDetails | null>(null)
  const [draft, setDraft] = useState(() => toDraft(null))
  const [message, setMessage] = useState('')
  // A refused save keeps the typed values: only a read replaces the draft.
  const [saveMessage, setSaveMessage] = useState('')
  const [saved, setSaved] = useState(false)
  const [busy, setBusy] = useState(false)
  const [newTag, setNewTag] = useState('')
  const [tagMessage, setTagMessage] = useState('')
  const [attempt, setAttempt] = useState(0)
  const load = () => setAttempt((current) => current + 1)

  useEffect(() => {
    let active = true
    void (async () => {
      try {
        const next = await client.read(deviceId)
        if (!active) return
        setView(next)
        setDraft(toDraft(next.details))
        setMessage('')
      } catch (error) {
        if (active)
          setMessage(
            `Device details could not be loaded. ${detailsError(error)}`,
          )
      }
    })()
    return () => {
      active = false
    }
  }, [client, deviceId, attempt])

  async function submit(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setSaveMessage('')
    setSaved(false)
    try {
      await client.set(deviceId, {
        assetTag: detailInput(draft.assetTag),
        department: detailInput(draft.department),
        location: detailInput(draft.location),
        purchaseDate: detailInput(draft.purchaseDate),
        supplier: detailInput(draft.supplier),
        orderNumber: detailInput(draft.orderNumber),
        warrantyEnd: detailInput(draft.warrantyEnd),
        leaseEnd: detailInput(draft.leaseEnd),
        price: detailInput(draft.price),
      })
      setSaved(true)
      load()
    } catch (error) {
      setSaveMessage(
        `Device details could not be saved. ${detailsError(error)} Your changes are still in the form.`,
      )
    } finally {
      setBusy(false)
    }
  }

  async function changeTags(add: readonly string[], remove: readonly string[]) {
    setBusy(true)
    setTagMessage('')
    try {
      await client.changeTags([deviceId], add, remove)
      setNewTag('')
      load()
    } catch (error) {
      setTagMessage(`Tags could not be changed. ${detailsError(error)}`)
    } finally {
      setBusy(false)
    }
  }

  const locked = (field: string) =>
    view?.readOnlyFields?.includes(field) === true
  function detailField(field: (typeof editable)[number]) {
    const isDate =
      field === 'purchaseDate' ||
      field === 'warrantyEnd' ||
      field === 'leaseEnd'
    return (
      <Field
        key={field}
        id={`device-details-${field}`}
        label={detailFieldLabels[field]}
        hint={
          locked(field)
            ? accessFieldHint
            : field === 'price'
              ? 'Use a decimal amount with no currency symbol.'
              : undefined
        }
      >
        <Input
          readOnly={locked(field)}
          type={isDate ? 'date' : 'text'}
          inputMode={field === 'price' ? 'decimal' : undefined}
          pattern={field === 'price' ? '[0-9]+([.][0-9]+)?' : undefined}
          value={draft[field]}
          autoComplete="off"
          onChange={(event) => {
            const value = event.target.value
            setSaved(false)
            setDraft((current) => ({ ...current, [field]: value }))
          }}
        />
      </Field>
    )
  }

  return (
    <>
      <Panel>
        <header className="ui-panel__header">
          <div className="ui-panel__heading">
            <p className="ui-panel__eyebrow">Set by operators</p>
            <h2 className="ui-panel__title">Device details</h2>
          </div>
        </header>
        {message === '' ? null : (
          <ErrorState
            message={message}
            action={
              <Button variant="outline" size="sm" onClick={load}>
                Try again
              </Button>
            }
          />
        )}
        {view === null && message === '' ? (
          <Skeleton label="Loading device details" />
        ) : null}
        {view !== null ? <DeviceDetailFacts view={view} linux={linux} /> : null}
        {view !== null && canManage ? (
          <form onSubmit={(event) => void submit(event)}>
            {identityDetails.map(detailField)}
            <fieldset>
              <legend>Purchasing</legend>
              {purchasingDetails.map(detailField)}
            </fieldset>
            <Button variant="primary" type="submit" disabled={busy}>
              Save details
            </Button>
            {saved ? <p role="status">Device details saved.</p> : null}
          </form>
        ) : null}
        {saveMessage === '' ? null : <ErrorState message={saveMessage} />}
        {view !== null ? (
          <section aria-label="Device tags">
            <h3>Tags</h3>
            {canManage && locked('tags') ? <p>{accessFieldHint}</p> : null}
            {view.details.tags.length === 0 ? (
              <p>No tags.</p>
            ) : (
              <ul>
                {view.details.tags.map((tag) => (
                  <li key={tag}>
                    {tag}
                    {canManage && !locked('tags') ? (
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={busy}
                        aria-label={`Remove tag ${tag}`}
                        onClick={() => void changeTags([], [tag])}
                      >
                        Remove
                      </Button>
                    ) : null}
                  </li>
                ))}
              </ul>
            )}
            {canManage && !locked('tags') ? (
              <form
                onSubmit={(event) => {
                  event.preventDefault()
                  const tag = newTag.trim()
                  if (tag !== '') void changeTags([tag], [])
                }}
              >
                <Field id="device-details-new-tag" label="Add a tag">
                  <Input
                    type="text"
                    value={newTag}
                    autoComplete="off"
                    onChange={(event) => setNewTag(event.target.value)}
                  />
                </Field>
                <Button variant="outline" type="submit" disabled={busy}>
                  Add tag
                </Button>
              </form>
            ) : null}
            {tagMessage === '' ? null : <ErrorState message={tagMessage} />}
          </section>
        ) : null}
      </Panel>
      {!linux && view !== null ? (
        <AppleBusinessPanel facts={view.appleBusiness} />
      ) : null}
    </>
  )
}

export function DeviceDetailFacts({
  view,
  linux,
}: {
  readonly view: DeviceDetails
  readonly linux?: boolean
}) {
  return (
    <FactList
      label="Device details"
      unavailable="Not set"
      items={[
        ...(linux
          ? []
          : [
              {
                label: 'Serial number',
                value: view.serialNumber ?? 'Not reported',
              },
            ]),
        ...editable.map((field) => ({
          label: detailFieldLabels[field],
          value: view.details[field],
        })),
        {
          label: 'Tags',
          value:
            view.details.tags.length === 0
              ? null
              : view.details.tags.join(', '),
        },
        ...(view.updatedAt === null
          ? []
          : [
              {
                label: 'Last changed',
                value: (
                  <Timestamp
                    value={{ kind: 'rfc3339', value: view.updatedAt }}
                  />
                ),
              },
            ]),
      ]}
    />
  )
}

export function AppleBusinessPanel({
  facts,
}: {
  readonly facts: AppleBusinessFacts
}) {
  if (facts.state === 'not_configured') return null
  const summary = appleBusinessSummary(facts)
  const at = (value: string | null) =>
    value === null ? null : <Timestamp value={{ kind: 'rfc3339', value }} />
  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">Reported by Apple</p>
          <h2 className="ui-panel__title">Apple Business</h2>
        </div>
      </header>
      {summary !== null ? (
        <p>{summary}</p>
      ) : (
        <>
          <FactList
            label="Apple Business listing"
            items={[
              { label: 'Organisation device ID', value: facts.orgDeviceId },
              { label: 'Product family', value: facts.productFamily },
              { label: 'Listed', value: at(facts.listedAt) },
            ]}
          />
          {facts.detailObservedAt === null ? (
            <p>
              No device details have been observed from Apple Business. The
              listing alone does not confirm Activation Lock or migration
              status.
            </p>
          ) : (
            <FactList
              label="Apple Business device observations"
              items={[
                {
                  label: 'Device details observed',
                  value: at(facts.detailObservedAt),
                },
                {
                  label: 'Activation Lock',
                  value:
                    facts.activationLockLocked === null
                      ? null
                      : facts.activationLockLocked
                        ? `On (${facts.activationLockType ?? 'unknown type'})`
                        : 'Off',
                },
                {
                  label: 'Can migrate',
                  value:
                    facts.migrationCapable === null
                      ? null
                      : facts.migrationCapable
                        ? 'Yes'
                        : 'No',
                },
                { label: 'Migration status', value: facts.migrationStatus },
                {
                  label: 'Migration deadline',
                  value: at(facts.migrationDeadline),
                },
              ]}
            />
          )}
        </>
      )}
    </Panel>
  )
}

export function detailsError(error: unknown): string {
  return error instanceof ConsoleAPIError
    ? consoleAPIErrorMessage(error)
    : 'The browser could not complete the request.'
}
