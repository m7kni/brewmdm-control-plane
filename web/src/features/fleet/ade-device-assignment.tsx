import { useEffect, useState, type FormEvent } from 'react'
import { NativeSelect, NativeSelectOption } from '@m7kni/ui'
import { Button, DataLoadingState, Field } from '../../components'
import { CreateDrawer } from '../../components/create-drawer'
import {
  consoleAPIErrorIsPermission,
  consoleAPIErrorIsStepUp,
  toConsoleAPIError,
} from '../../lib/console-api-error'
import { ADEAssignmentReview } from '../ade-profiles/ADEAssignmentReview'
import { ChangeFollower } from '../ade-profiles/ADEProfilesPage'
import type {
  ADEProfilePage,
  ADEProfilesAPI,
} from '../ade-profiles/ade-profiles-api'
import { submissionFailure } from '../ade-profiles/ade-profiles-presentation'
import type { ADEDevice } from './ade-api'

/** Assign an existing profile using the same recorded change as the profile page. */
export function ADEAssignmentDrawer({
  api,
  devices,
  onClose,
  onRefused,
}: {
  readonly api: ADEProfilesAPI
  readonly devices: readonly ADEDevice[]
  readonly onClose: (recorded: boolean) => void
  readonly onRefused: () => void
}) {
  const [page, setPage] = useState<ADEProfilePage | null>(null)
  const [cursor, setCursor] = useState<string | undefined>()
  const [attempt, setAttempt] = useState(0)
  const [loadFailed, setLoadFailed] = useState(false)
  const [profileId, setProfileId] = useState('')
  const [changeId, setChangeId] = useState(() => crypto.randomUUID())
  const [recordedId, setRecordedId] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    let current = true
    void api.list(cursor).then(
      (value) => {
        if (!current) return
        setPage((previous) =>
          cursor !== undefined && previous && value.status === 'observed'
            ? {
                ...value,
                profiles: [...previous.profiles, ...value.profiles],
                unmatched: previous.unmatched,
              }
            : value,
        )
      },
      () => {
        if (current) setLoadFailed(true)
      },
    )
    return () => {
      current = false
    }
  }, [api, cursor, attempt])

  // Keep the whole snapshot for observation labels in the assignment receipt.
  const choices = page?.profiles.filter((item) => item.retired !== true) ?? []
  const profile = choices.find((item) => item.id === profileId)
  const canSubmit =
    !busy &&
    !loadFailed &&
    page?.status === 'observed' &&
    profile !== undefined &&
    devices.length > 0 &&
    devices.length <= page.devicesPerAssignment
  const submit = async (event: FormEvent) => {
    event.preventDefault()
    if (!canSubmit) return
    setBusy(true)
    setError('')
    try {
      setRecordedId(
        (
          await api.assign(
            changeId,
            profile.id,
            devices.map((device) => device.id),
          )
        ).id,
      )
    } catch (caught) {
      const failure = toConsoleAPIError(caught)
      if (
        failure !== null &&
        consoleAPIErrorIsPermission(failure) &&
        !consoleAPIErrorIsStepUp(failure)
      ) {
        onRefused()
      } else {
        setError(submissionFailure(failure))
        setBusy(false)
      }
    }
  }

  return (
    <CreateDrawer
      open
      title="Assign an ADE profile"
      dirty={recordedId === null && profileId !== ''}
      busy={busy && recordedId === null}
      onClose={() => onClose(recordedId !== null)}
    >
      {recordedId !== null && page !== null ? (
        <ChangeFollower
          api={api}
          id={recordedId}
          profiles={page.profiles}
          unmatched={page.unmatched}
          onResolved={() => undefined}
        />
      ) : (
        <form
          className="flex flex-col gap-4"
          onSubmit={(event) => void submit(event)}
        >
          <ul aria-label="Selected serial numbers">
            {devices.map((device) => (
              <li key={device.id}>{device.serial}</li>
            ))}
          </ul>
          {page === null ? (
            loadFailed ? null : (
              <DataLoadingState label="Loading enrolment profiles" />
            )
          ) : page.status === 'no-token' ? (
            <p>No ADE token is registered in the current profile snapshot.</p>
          ) : (
            <>
              {choices.length === 0 && page.nextCursor === null ? (
                <p>No enrolment profiles are available for assignment.</p>
              ) : (
                <Field id="ade-assignment-profile" label="Enrolment profile">
                  <NativeSelect
                    value={profileId}
                    disabled={busy}
                    onChange={(event) => {
                      setProfileId(event.currentTarget.value)
                      setChangeId(crypto.randomUUID())
                      setError('')
                    }}
                  >
                    <NativeSelectOption value="">
                      Choose a profile
                    </NativeSelectOption>
                    {choices.map((item) => (
                      <NativeSelectOption key={item.id} value={item.id}>
                        {item.profileName} ({item.profileUuid})
                      </NativeSelectOption>
                    ))}
                  </NativeSelect>
                </Field>
              )}
              <ADEAssignmentReview
                profile={profile ?? null}
                count={devices.length}
                maximum={page.devicesPerAssignment}
                replaced={
                  profile
                    ? devices.filter(
                        (device) =>
                          device.profileUuid !== null &&
                          device.profileUuid !== profile.profileUuid,
                      ).length
                    : 0
                }
              />
            </>
          )}
          {loadFailed ? (
            <div>
              <p role="alert">The enrolment profiles could not be loaded.</p>
              <Button
                variant="secondary"
                onClick={() => {
                  setLoadFailed(false)
                  setAttempt((value) => value + 1)
                }}
              >
                Try again
              </Button>
            </div>
          ) : page?.nextCursor && page.nextCursor !== cursor ? (
            <div>
              <Button
                variant="secondary"
                disabled={busy}
                onClick={() => setCursor(page.nextCursor ?? undefined)}
              >
                Load more profiles
              </Button>
            </div>
          ) : null}
          <div>
            <Button type="submit" disabled={!canSubmit}>
              Assign profile
            </Button>
          </div>
          {error ? <p role="alert">{error}</p> : null}
        </form>
      )}
    </CreateDrawer>
  )
}
