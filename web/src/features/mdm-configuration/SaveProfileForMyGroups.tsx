import { Input, Textarea } from '@m7kni/ui'
import { useEffect, useId, useRef, useState } from 'react'
import { useNavigate } from 'react-router'
import { Button, CreateDialog, Field } from '../../components'
import { toConsoleAPIError } from '../../lib/console-api-error'
import { createDeviceGroupsAPI } from '../fleet/device-groups-api'
import {
  loadGroupDirectory,
  type GroupDirectory,
} from '../library-assignments/group-directory'
import { saveLibraryProfileFormRevision } from '../mdm-profiles/mdm-profiles-api'
import { profileAPIErrorMessage } from '../mdm-profiles/profile-refusal'
import type { LibraryItem } from './builder-client'
import { displayName } from './library-presentation'
import { loadProfileCopy, safeCopySettings } from './profile-copy'

const groupsAPI = createDeviceGroupsAPI()

function parseSettingsPayload(text: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(text)
    if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed))
      return parsed as Record<string, unknown>
    return null
  } catch {
    return null
  }
}

// Saves a form-shaped library profile as a new item with a distinct identifier
// and authorised standing group assignments in one request, leaving the
// original profile and its assignments unchanged.
export function SaveProfileForMyGroups({
  item,
  onSaved,
}: {
  readonly item: LibraryItem
  readonly onSaved?: () => void
}) {
  const navigate = useNavigate()
  const nameId = useId()
  const payloadId = useId()
  const requestKey = useRef<string | null>(null)
  const [open, setOpen] = useState(false)
  const [directory, setDirectory] = useState<GroupDirectory | 'failed'>()
  const [selectedGroups, setSelectedGroups] = useState<readonly string[]>([])
  const [name, setName] = useState(`${displayName(item)} (copy)`)
  const [draft, setDraft] =
    useState<Awaited<ReturnType<typeof loadProfileCopy>>>()
  const [sourceFailed, setSourceFailed] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  const current = item.libraryRevision
  const payloadType =
    item.payloadTypes.length === 1 ? item.payloadTypes[0] : undefined
  useEffect(() => {
    if (!open || payloadType === undefined) return
    const controller = new AbortController()
    const { signal } = controller
    void loadProfileCopy(
      item.revisionId,
      item.identifier,
      payloadType,
      signal,
    ).then(
      (value) => {
        if (!signal.aborted) setDraft(value)
      },
      () => {
        if (!signal.aborted) setSourceFailed(true)
      },
    )
    loadGroupDirectory(groupsAPI, 'static').then(
      (value) => {
        if (!signal.aborted) setDirectory(value)
      },
      () => {
        if (!signal.aborted) setDirectory('failed')
      },
    )
    return () => controller.abort()
  }, [open, item.revisionId, item.identifier, payloadType])

  if (current === undefined || payloadType === undefined) return null

  const parsedPayload = draft && parseSettingsPayload(draft.text)
  const validSettings =
    parsedPayload && safeCopySettings(parsedPayload, payloadType)
  const resetKey = () => {
    requestKey.current = null
    setError(undefined)
  }
  const toggleGroup = (id: string) => {
    resetKey()
    setSelectedGroups((existing) =>
      existing.includes(id)
        ? existing.filter((entry) => entry !== id)
        : [...existing, id],
    )
  }
  const submit = async () => {
    if (
      busy ||
      !name.trim() ||
      !draft ||
      !parsedPayload ||
      !validSettings ||
      selectedGroups.length === 0
    )
      return
    setBusy(true)
    setError(undefined)
    try {
      requestKey.current ??= crypto.randomUUID()
      const result = await saveLibraryProfileFormRevision(
        item.revisionId,
        {
          expectedRevision: current,
          settings: {
            displayName: name.trim(),
            payloadType,
            payloadScope: draft.scope,
            payload: parsedPayload,
          },
          // The field is required, but a new identifier needs no reinstall request.
          reinstall: false,
          groupIds: selectedGroups,
          copy: true,
        },
        requestKey.current,
      )
      requestKey.current = null
      setOpen(false)
      onSaved?.()
      void navigate(`/library/configuration/profile/${result.profileId}`)
    } catch (caught) {
      const apiError = toConsoleAPIError(caught)
      setError(
        apiError !== null
          ? profileAPIErrorMessage(apiError)
          : 'Could not save a new item for your groups. Nothing was changed.',
      )
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <Button
        variant="secondary"
        onClick={() => {
          resetKey()
          setName(`${displayName(item)} (copy)`)
          setDraft(undefined)
          setSourceFailed(false)
          setDirectory(undefined)
          setSelectedGroups([])
          setOpen(true)
        }}
      >
        Save as a new item for my groups
      </Button>
      {open ? (
        <CreateDialog
          open
          title="Save as a new item for my groups"
          description="Create a separate profile with a new identifier. It will be installed as a new profile on eligible devices in your selected static groups. The original profile and its assignments stay unchanged."
          submitLabel="Save as a new item for my groups"
          submitDisabled={
            busy ||
            !name.trim() ||
            !validSettings ||
            selectedGroups.length === 0
          }
          busy={busy}
          error={
            sourceFailed
              ? 'The saved settings are unavailable or cannot be copied safely. Nothing was changed.'
              : error
          }
          onSubmit={() => void submit()}
          onClose={() => {
            if (!busy) {
              resetKey()
              setOpen(false)
            }
          }}
        >
          <p className="m-0 text-sm text-ink-muted">
            Payload type: <code>{payloadType}</code>
          </p>
          <Field id={nameId} label="Display name">
            <Input
              id={nameId}
              value={name}
              disabled={busy}
              onChange={(event) => {
                resetKey()
                setName(event.target.value)
              }}
            />
          </Field>
          <Field
            id={payloadId}
            label="Settings payload (JSON)"
            hint={
              !draft && !sourceFailed
                ? 'Loading saved settings'
                : 'Server validates fields against the Apple schema.'
            }
            error={
              parsedPayload === null
                ? 'Enter a valid JSON object for the settings payload.'
                : draft && !validSettings
                  ? 'Remove sensitive fields and masked values before saving.'
                  : undefined
            }
          >
            <Textarea
              id={payloadId}
              rows={5}
              className="font-mono"
              value={draft?.text ?? ''}
              disabled={busy || !draft}
              onChange={(event) => {
                if (!draft) return
                resetKey()
                setDraft({ ...draft, text: event.target.value })
              }}
            />
          </Field>
          <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
            <legend className="text-sm text-ink-muted">
              Groups to assign the new item to
            </legend>
            {directory === undefined ? (
              <p className="m-0 text-sm">Loading groups</p>
            ) : directory === 'failed' ? (
              <p role="alert" className="m-0 text-sm">
                Groups could not be loaded. Close this dialog and try again.
              </p>
            ) : directory.groups.length === 0 ? (
              <p className="m-0 text-sm">No static groups are available.</p>
            ) : (
              directory.groups.map((group) => (
                <label key={group.id} className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={selectedGroups.includes(group.id)}
                    disabled={busy}
                    onChange={() => toggleGroup(group.id)}
                  />
                  <span>{group.name}</span>
                </label>
              ))
            )}
          </fieldset>
        </CreateDialog>
      ) : null}
    </>
  )
}
