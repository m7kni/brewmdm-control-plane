import { useRef, useState, type FormEvent } from 'react'
import {
  Button,
  ErrorState,
  FactList,
  Field,
  Timestamp,
} from '../../components'
import { toConsoleAPIError } from '../../lib/console-api-error'
import {
  renewalFailure,
  tokenFileTooLarge,
  type AppsLocation,
  type AppsLocationReceipt,
  type AppsLocationsAPI,
} from './apps-locations-api'
import {
  useBusyOverlay,
  useUnsavedChanges,
} from '../../components/unsaved-changes'

/** Renew one selected location. Closing the drawer drops the uploaded token. */
export function RenewLocationForm({
  api,
  location,
  readAt,
  onRenewed,
  onFailed,
}: {
  readonly api: AppsLocationsAPI
  readonly location: AppsLocation
  readonly readAt?: string
  readonly onRenewed: (receipt: AppsLocationReceipt) => void
  readonly onFailed: () => void
}) {
  const [token, setToken] = useState('')
  useUnsavedChanges(token !== '')
  const [busy, setBusy] = useState(false)
  useBusyOverlay(busy)
  const [error, setError] = useState('')
  const fileRead = useRef(0)
  const submit = async (event: FormEvent) => {
    event.preventDefault()
    if (busy || token === '') return
    setBusy(true)
    setError('')
    try {
      const result = await api.renew(location.unitId, token)
      setToken('')
      onRenewed(result)
    } catch (caught) {
      setError(renewalFailure(toConsoleAPIError(caught)))
      onFailed()
    } finally {
      setBusy(false)
    }
  }
  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(event) => void submit(event)}
    >
      <FactList
        label="Location being renewed"
        items={[
          { label: 'Apple location', value: location.displayName },
          { label: 'Library ID', value: location.libraryUid },
          {
            label: 'Current token expiry',
            value:
              location.expiresAt === null ? null : (
                <Timestamp
                  value={{ kind: 'rfc3339', value: location.expiresAt }}
                />
              ),
          },
          {
            label: 'Affected service',
            value: 'App and book catalogue and licences',
          },
          {
            label: 'Location status read',
            value:
              readAt === undefined ? null : (
                <Timestamp value={{ kind: 'rfc3339', value: readAt }} />
              ),
          },
        ]}
      />
      <p>
        Download a fresh content token for this same location in Apple Business
        Manager or Apple School Manager. Existing group assignments and licence
        history stay with this location.
      </p>
      <Field id="apps-renewal-file" label="Replacement content token file">
        <input
          type="file"
          disabled={busy}
          onChange={(event) => {
            const file = event.currentTarget.files?.[0]
            if (file === undefined) return
            event.currentTarget.value = ''
            const read = ++fileRead.current
            setToken('')
            if (tokenFileTooLarge(file.size)) {
              setError('That file is larger than a content token can be.')
              return
            }
            setError('')
            void file.text().then(
              (value) => {
                if (read !== fileRead.current) return
                const next = value.trim()
                if (next === '') setError('The token file was empty.')
                setToken(next)
              },
              () => {
                if (read === fileRead.current)
                  setError('The token file could not be read.')
              },
            )
          }}
        />
      </Field>
      <Field
        id="apps-renewal-token"
        label="Replacement content token"
        hint="Choose the file above or paste its contents here. The token is sealed and cannot be read back."
      >
        <input
          type="password"
          value={token}
          onChange={(event) => {
            ++fileRead.current
            setError('')
            setToken(event.currentTarget.value.trim())
          }}
          disabled={busy}
          required
          autoComplete="off"
          spellCheck={false}
        />
      </Field>
      <div>
        <Button type="submit" loading={busy} disabled={token === ''}>
          Renew token
        </Button>
      </div>
      {error === '' ? null : <ErrorState message={error} />}
    </form>
  )
}
