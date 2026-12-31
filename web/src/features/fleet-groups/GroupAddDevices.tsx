import { Textarea } from '@m7kni/ui'
import { useMemo, useState } from 'react'
import { createOwnerApiClient } from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Button,
  DevicePicker,
  Field,
  validateUUIDIdentifier,
} from '../../components'
import { CreateDrawer } from '../../components/create-drawer'
import {
  groupRosterSource,
  matchRosterSerials,
  type RosterSerialReview,
} from '../fleet/group-roster'

const owner = createOwnerApiClient()

export function GroupAddDevices({
  existing,
  groupName,
  revision,
  busy,
  stale,
  failure,
  onClose,
  onReload,
  onSave,
}: {
  /** Keep the same array between renders: a new one starts a new read. */
  readonly existing: readonly string[]
  readonly groupName: string
  readonly revision: number
  readonly busy: boolean
  readonly stale: boolean
  readonly failure: string
  readonly onClose: () => void
  readonly onReload: () => void
  readonly onSave: (selected: readonly string[]) => void
}) {
  const { appleMDMDisabled } = useCapabilities()
  const source = useMemo(
    () => groupRosterSource(owner, { existing, agentsOnly: appleMDMDisabled }),
    [existing, appleMDMDisabled],
  )
  const [selected, setSelected] = useState<readonly string[]>([])
  const [serials, setSerials] = useState('')
  const [reviewed, setReviewed] = useState<readonly string[] | null>(null)
  const [matching, setMatching] = useState(false)
  const [review, setReview] = useState<RosterSerialReview | null>(null)
  const [matchedOptions, setMatchedOptions] = useState<
    RosterSerialReview['options']
  >([])
  async function matchSerials() {
    setMatching(true)
    const result = await matchRosterSerials(owner, serials, appleMDMDisabled)
    setMatching(false)
    setReview(result)
    setMatchedOptions((current) => [...current, ...result.options])
    setSelected((current) => [
      ...new Set([
        ...current,
        ...result.matched.filter((key) => !existing.includes(key)),
      ]),
    ])
  }
  return (
    <CreateDrawer
      open
      title="Add devices"
      dirty={selected.length > 0 || serials.trim() !== ''}
      busy={busy}
      onClose={onClose}
    >
      <DevicePicker
        label="Devices to add"
        source={source}
        selectedIdentifiers={selected}
        selectedOptions={matchedOptions}
        onChange={setSelected}
        validateIdentifier={validateUUIDIdentifier}
        allowPaste={false}
        disabled={busy || reviewed !== null}
        emptyMessage="No more managed devices are available to add."
      />
      <Field
        id="group-member-serials"
        label="Paste serial numbers, one per line"
      >
        <Textarea
          value={serials}
          disabled={busy || matching || reviewed !== null}
          onChange={(event) => {
            setSerials(event.target.value)
            setReview(null)
          }}
        />
      </Field>
      <Button
        variant="secondary"
        disabled={
          busy || matching || reviewed !== null || serials.trim() === ''
        }
        onClick={() => void matchSerials()}
      >
        {matching ? 'Checking serial numbers…' : 'Select serial matches'}
      </Button>
      {review === null ? null : (
        <div role="status">
          <p>
            {review.matched.filter((key) => existing.includes(key)).length}{' '}
            already in this group.
          </p>
          {review.unchecked.length === 0 ? null : (
            <>
              <p>
                These serial numbers could not be checked. Select serial matches
                again before you save:
              </p>
              <ul>
                {review.unchecked.map((serial) => (
                  <li key={serial}>{serial}</li>
                ))}
              </ul>
            </>
          )}
          {review.unmatched.length === 0 ? null : (
            <>
              <p>No device matched these serial numbers:</p>
              <ul>
                {review.unmatched.map((serial) => (
                  <li key={serial}>{serial}</li>
                ))}
              </ul>
            </>
          )}
          {review.ambiguous.length === 0 ? null : (
            <>
              <p>
                These serial numbers do not identify one eligible device. Select
                the intended devices by name if they are listed:
              </p>
              <ul>
                {review.ambiguous.map((serial) => (
                  <li key={serial}>{serial}</li>
                ))}
              </ul>
            </>
          )}
        </div>
      )}
      {reviewed === null ? (
        <Button
          variant="primary"
          disabled={
            busy ||
            stale ||
            selected.length === 0 ||
            matching ||
            (serials.trim() !== '' &&
              (review === null || review.unchecked.length > 0))
          }
          onClick={() => setReviewed([...selected])}
        >
          Review membership
        </Button>
      ) : (
        <section aria-label="Review membership change">
          <h3>Review membership change</h3>
          <p>
            Add {reviewed.length} {reviewed.length === 1 ? 'device' : 'devices'}{' '}
            to {groupName} at revision {revision}. Everyone already in this
            group stays.
          </p>
          <p>
            Scope follows the selected devices shown above. Saving creates a new
            membership revision.
          </p>
          <Button
            variant="secondary"
            disabled={busy}
            onClick={() => setReviewed(null)}
          >
            Edit selection
          </Button>
          <Button
            variant="primary"
            disabled={busy || stale}
            onClick={() => onSave(reviewed)}
          >
            Save membership
          </Button>
        </section>
      )}
      {failure === '' ? null : <p role="alert">{failure}</p>}
      {stale ? (
        <Button variant="secondary" onClick={onReload}>
          Reload membership
        </Button>
      ) : null}
    </CreateDrawer>
  )
}
