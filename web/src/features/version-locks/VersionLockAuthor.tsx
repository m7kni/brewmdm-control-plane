import { NativeSelect } from '@m7kni/ui'
import { useState } from 'react'
import { CreateDialog, Field, QueryBoundary } from '../../components'
import { toConsoleAPIError } from '../../lib/console-api-error'
import { useConsoleQuery } from '../../lib/use-console-query'
import { createBrewfilesApi, type Brewfile } from '../brewfiles/brewfiles-api'
import { createVersionLockApi } from './version-lock-api'

export function VersionLockAuthor({
  onAuthor,
  onClose,
}: {
  readonly onAuthor: () => void
  readonly onClose: () => void
}) {
  const { state, reload } = useConsoleQuery<readonly Brewfile[]>({
    key: 'version-lock-brewfiles',
    load: () => createBrewfilesApi().list(),
    missing: 'Saved Brewfiles',
    count: (files) => files.length,
  })
  const [id, setId] = useState('')
  const [document, setDocument] = useState<File | null>(null)
  const [posting, setPosting] = useState(false)
  const [errorMessage, setErrorMessage] = useState('')
  const selected =
    state.status === 'ready' || state.status === 'partial'
      ? state.data.find((file) => file.id === id)
      : undefined
  const author = async (brewfile: Brewfile, snapshot: File) => {
    setPosting(true)
    setErrorMessage('')
    try {
      await createVersionLockApi().author(
        brewfile.id,
        brewfile.configurationRevision,
        snapshot,
      )
      onAuthor()
    } catch (error) {
      const cause = toConsoleAPIError(error)?.cause
      if (cause?.kind === 'http-status' && cause.status === 409) {
        setErrorMessage(
          'The Brewfile changed or could not be verified. Check the current Brewfile and try again.',
        )
        reload()
      } else {
        setErrorMessage(
          'Could not generate the manifest. Choose an unmodified signed Apple silicon Homebrew packages document and a formula-only Brewfile without options.',
        )
      }
    } finally {
      setPosting(false)
    }
  }
  return (
    <CreateDialog
      open
      title="Generate a manifest"
      description="Use a saved Brewfile and an unmodified signed Homebrew packages document for Apple silicon. Generating a manifest does not assign it or install software."
      submitLabel={posting ? 'Generating…' : 'Generate manifest'}
      busy={posting}
      submitDisabled={!selected || !document}
      error={errorMessage || undefined}
      onClose={onClose}
      onSubmit={() => {
        if (selected && document && !posting) void author(selected, document)
      }}
    >
      <QueryBoundary
        state={state}
        subject="saved Brewfiles"
        capability="brewfiles.manage"
        onRetry={reload}
        empty={{
          when: (files) => files.length === 0,
          view: <p>Save a Brewfile before generating a manifest.</p>,
        }}
      >
        {(brewfiles) => (
          <>
            <Field id="version-lock-brewfile" label="Brewfile">
              <NativeSelect
                value={id}
                onChange={(event) => setId(event.currentTarget.value)}
                disabled={posting}
              >
                <option value="">Select a saved Brewfile</option>
                {brewfiles.map((file) => (
                  <option key={file.id} value={file.id}>
                    {file.name} (revision {file.configurationRevision})
                  </option>
                ))}
              </NativeSelect>
            </Field>
            <Field id="version-lock-snapshot" label="Signed packages document">
              <input
                type="file"
                accept=".json,application/json"
                disabled={posting}
                onChange={(event) =>
                  setDocument(event.currentTarget.files?.item(0) ?? null)
                }
              />
            </Field>
          </>
        )}
      </QueryBoundary>
    </CreateDialog>
  )
}
