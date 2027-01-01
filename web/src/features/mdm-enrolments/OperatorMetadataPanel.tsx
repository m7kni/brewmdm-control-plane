import { Input } from '@m7kni/ui'
import { useEffect, useMemo, useState, type FormEvent } from 'react'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, FactList, Field, Panel, Timestamp } from '../../components'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { useDirectoryReadOwner } from '../directory-users/directory-read-owner'
import { accessFieldHint } from '../fleet/device-details-api'
import { DeviceDirectoryPanel } from '../fleet/device-directory-panel'
import type { DirectoryChange } from '../fleet/device-directory-presentation'
import {
  createDeviceMetadataClient,
  nativeDetailKeys,
  type NativeDetailChange,
  type NativeDeviceMetadata,
} from '../fleet/device-metadata-api'

const defaultMetadataClient = createDeviceMetadataClient()
const labels = {
  assetTag: 'Asset tag',
  department: 'Department',
  location: 'Location',
}

interface OperatorMetadataProps {
  readonly id: string
  readonly active: boolean
  readonly pairedFetch?: typeof fetch
}

export function OperatorMetadataPanel(props: OperatorMetadataProps) {
  const { owner } = useDirectoryReadOwner()
  return owner.canRead ? (
    <OperatorMetadataView key={`${props.id}:${owner.key}`} {...props} />
  ) : null
}

function OperatorMetadataView({
  id,
  active,
  pairedFetch,
}: OperatorMetadataProps) {
  const metadataClient = useMemo(
    () =>
      pairedFetch
        ? createDeviceMetadataClient({ fetch: pairedFetch })
        : defaultMetadataClient,
    [pairedFetch],
  )
  const { hasCapability, deviceGroupScoped } = useCapabilities()
  const canWrite = active && hasCapability('fleet.metadata.manage')
  const [snapshot, setSnapshot] = useState<NativeDeviceMetadata | null>(null)
  const [loadFailed, setLoadFailed] = useState(false)
  const [message, setMessage] = useState('')
  const [editing, setEditing] = useState(false)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    let current = true
    void metadataClient.readNativeMetadata(id).then(
      (next) => {
        if (current) setSnapshot(next)
      },
      () => {
        if (current) setLoadFailed(true)
      },
    )
    return () => {
      current = false
    }
  }, [id, active, metadataClient])
  if (snapshot === null)
    return loadFailed ? (
      <Panel>
        <p>Operator details are unavailable.</p>
      </Panel>
    ) : null
  const locked = (field: string) =>
    snapshot.readOnlyFields?.includes(field) === true
  const details = snapshot.details
  const directory =
    deviceGroupScoped || !hasCapability('fleet.read', 'fleet')
      ? {
          ...snapshot.directory,
          current:
            snapshot.directory.current === null
              ? null
              : { ...snapshot.directory.current, directoryUserId: null },
          history: snapshot.directory.history.map((item) => ({
            ...item,
            directoryUserId: null,
          })),
        }
      : snapshot.directory

  async function updateDirectory(change: DirectoryChange) {
    setMessage('')
    try {
      await metadataClient.setNativeDirectory(id, change)
      setSnapshot(await metadataClient.readNativeMetadata(id))
      return true
    } catch (error) {
      const unresolved =
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'http-status' &&
        error.cause.status === 422
      setMessage(
        unresolved
          ? 'That name did not identify exactly one active directory user.'
          : 'The assignment could not be saved. Refresh to check the current holder.',
      )
      return false
    }
  }

  async function saveDetails(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    const change: NativeDetailChange = {}
    for (const field of nativeDetailKeys) {
      if (locked(field)) continue
      const value = data.get(field)
      if (typeof value !== 'string') return
      const next = value.trim() || null
      if (next !== details[field].value) change[field] = next
    }
    if (Object.keys(change).length === 0) {
      setEditing(false)
      return
    }
    setBusy(true)
    setMessage('')
    try {
      await metadataClient.setNativeDetails(id, change)
      setSnapshot(await metadataClient.readNativeMetadata(id))
      setEditing(false)
    } catch {
      setMessage(
        'The details could not be saved. Refresh to check the current values.',
      )
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <DeviceDirectoryPanel
        directory={directory}
        canManage={canWrite && !locked('directory')}
        message={canWrite && locked('directory') ? accessFieldHint : ''}
        onChange={updateDirectory}
      />
      {message === '' ? null : <p role="alert">{message}</p>}
      <Panel>
        <h2>Operator details</h2>
        <FactList
          items={nativeDetailKeys.map((field) => ({
            label: labels[field],
            value: (
              <>
                {details[field].value ??
                  (details[field].editedAt === null ? 'Not set' : 'Cleared')}
                {details[field].editedAt === null ? null : (
                  <>
                    {' '}
                    · Edited{' '}
                    <Timestamp
                      value={{
                        kind: 'rfc3339',
                        value: details[field].editedAt,
                      }}
                    />
                  </>
                )}
              </>
            ),
          }))}
        />
        {canWrite && !editing ? (
          <Button variant="secondary" onClick={() => setEditing(true)}>
            Edit operator details
          </Button>
        ) : null}
        {canWrite && editing ? (
          <form onSubmit={(event) => void saveDetails(event)}>
            {nativeDetailKeys.map((field) => (
              <Field
                key={field}
                id={`mdm-operator-${field}`}
                label={labels[field]}
                hint={locked(field) ? accessFieldHint : undefined}
              >
                <Input
                  id={`mdm-operator-${field}`}
                  name={field}
                  readOnly={locked(field)}
                  defaultValue={details[field].value ?? ''}
                  disabled={busy}
                />
              </Field>
            ))}
            <Button type="submit" disabled={busy}>
              Save
            </Button>
            <Button
              type="button"
              variant="secondary"
              disabled={busy}
              onClick={() => setEditing(false)}
            >
              Cancel
            </Button>
          </form>
        ) : null}
      </Panel>
    </>
  )
}
