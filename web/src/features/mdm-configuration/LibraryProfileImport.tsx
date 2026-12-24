import { useId, useRef, useState } from 'react'
import { Button, CreateDialog, Field } from '../../components'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { importMDMProfile } from '../mdm-profiles/mdm-profiles-api'
import { profileAPIErrorMessage } from '../mdm-profiles/profile-refusal'
import {
  profileTooLarge,
  profileTooLargeMessage,
} from '../mdm-profiles/profile-upload-limit'

// Import into the library first; publishing it to an audience is a separate action.
export function LibraryProfileImport({
  onImported,
  compact = false,
}: {
  readonly onImported?: () => void
  readonly compact?: boolean
}) {
  const fileId = useId()
  const key = useRef<string>(undefined)
  const [open, setOpen] = useState(false)
  const [file, setFile] = useState<File | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  const [savedId, setSavedId] = useState<string>()
  const reset = () => {
    key.current = undefined
    setError(undefined)
    setFile(null)
  }
  const submit = async () => {
    if (busy || file === null) return
    if (profileTooLarge(file.size)) {
      setError(profileTooLargeMessage())
      return
    }
    key.current ??= crypto.randomUUID()
    setBusy(true)
    setError(undefined)
    try {
      const id = await importMDMProfile(
        new Uint8Array(await file.arrayBuffer()),
        key.current,
      )
      setSavedId(id)
      reset()
      setOpen(false)
      onImported?.()
    } catch (failure) {
      setError(
        failure instanceof ConsoleAPIError
          ? `The profile could not be saved to the library. ${profileAPIErrorMessage(failure)}`
          : 'The profile could not be saved to the library.',
      )
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <Button
        size={compact ? 'sm' : undefined}
        variant={compact ? 'ghost' : 'secondary'}
        onClick={() => {
          setSavedId(undefined)
          setOpen(true)
        }}
      >
        Import a profile
      </Button>
      {savedId === undefined ? null : (
        <span role="status">
          Profile saved to the library. No devices were assigned.{' '}
          <Button
            variant="secondary"
            href={`/library/configuration/profile/${savedId}`}
          >
            Open profile to assign groups
          </Button>
        </span>
      )}
      <CreateDialog
        open={open}
        title="Import profile"
        description="Save an unsigned XML mobileconfig file without assigning it. You can assign it from the profile detail."
        submitLabel="Save to library"
        submitDisabled={file === null || busy}
        busy={busy}
        error={error}
        onSubmit={submit}
        onClose={() => {
          if (busy) return
          reset()
          setOpen(false)
        }}
      >
        <Field id={fileId} label="Unsigned mobileconfig file">
          <input
            key={String(open)}
            type="file"
            disabled={busy}
            accept="application/x-apple-aspen-config,.mobileconfig,.plist,.xml"
            onChange={(event) => {
              key.current = undefined
              setError(undefined)
              setFile(event.target.files?.[0] ?? null)
            }}
          />
        </Field>
      </CreateDialog>
    </>
  )
}
