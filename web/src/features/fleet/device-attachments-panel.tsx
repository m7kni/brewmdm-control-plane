import { Input } from '@m7kni/ui'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import {
  Button,
  ErrorState,
  Field,
  Panel,
  Skeleton,
  Timestamp,
} from '../../components'
import { downloadBlob } from '../../lib/download'
import {
  createDeviceAttachmentsClient,
  type DeviceAttachment,
  type DeviceAttachmentList,
  type DeviceAttachmentsClient,
} from './device-attachments-api'
import { detailsError } from './device-details-panel'

const defaultClient = createDeviceAttachmentsClient()

export function formatAttachmentBytes(bytes: number): string {
  if (bytes >= 1024 * 1024 && bytes % (1024 * 1024) === 0)
    return `${bytes / (1024 * 1024)} MiB`
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`
  return `${bytes} B`
}

// DeviceAttachmentsPanel lists files stored on one device record and lets
// authorised operators attach, download and remove files within the protocol bounds.
export function DeviceAttachmentsPanel({
  deviceId,
  canManage,
  client = defaultClient,
}: {
  readonly deviceId: string
  readonly canManage: boolean
  readonly client?: DeviceAttachmentsClient
}) {
  const [view, setView] = useState<DeviceAttachmentList | null>(null)
  const [message, setMessage] = useState('')
  const [actionMessage, setActionMessage] = useState('')
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [busy, setBusy] = useState(false)
  const [attempt, setAttempt] = useState(0)
  const fileInputRef = useRef<HTMLInputElement | null>(null)
  const load = () => setAttempt((current) => current + 1)

  useEffect(() => {
    let active = true
    void (async () => {
      try {
        const next = await client.list(deviceId)
        if (!active) return
        setView(next)
        setMessage('')
      } catch (error) {
        if (active)
          setMessage(`Attachments could not be loaded. ${detailsError(error)}`)
      }
    })()
    return () => {
      active = false
    }
  }, [client, deviceId, attempt])

  async function submitUpload(event: FormEvent) {
    event.preventDefault()
    if (selectedFile === null) {
      setActionMessage('Choose a file to attach.')
      return
    }
    if (selectedFile.size === 0) {
      setActionMessage('Empty files cannot be attached.')
      return
    }
    if (
      view !== null &&
      view.maximumAttachmentBytes > 0 &&
      selectedFile.size > view.maximumAttachmentBytes
    ) {
      setActionMessage(
        `That file exceeds the ${formatAttachmentBytes(view.maximumAttachmentBytes)} attachment limit.`,
      )
      return
    }
    setBusy(true)
    setActionMessage('')
    try {
      await client.upload(deviceId, selectedFile)
      setSelectedFile(null)
      if (fileInputRef.current !== null) fileInputRef.current.value = ''
      load()
    } catch (error) {
      setActionMessage(`File could not be attached. ${detailsError(error)}`)
    } finally {
      setBusy(false)
    }
  }

  async function download(item: DeviceAttachment) {
    setBusy(true)
    setActionMessage('')
    try {
      const blob = await client.download(deviceId, item.id)
      downloadBlob(blob, item.fileName)
    } catch (error) {
      setActionMessage(
        `Attachment could not be downloaded. ${detailsError(error)}`,
      )
    } finally {
      setBusy(false)
    }
  }

  async function remove(item: DeviceAttachment) {
    setBusy(true)
    setActionMessage('')
    try {
      await client.remove(deviceId, item.id)
      load()
    } catch (error) {
      setActionMessage(
        `Attachment could not be removed. ${detailsError(error)}`,
      )
    } finally {
      setBusy(false)
    }
  }

  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">Operator records</p>
          <h2 className="ui-panel__title">Attachments</h2>
        </div>
      </header>
      {view === null ? (
        message === '' ? (
          <Skeleton lines={3} />
        ) : (
          <ErrorState
            message={message}
            action={
              <Button
                variant="outline"
                type="button"
                onClick={() => {
                  setMessage('')
                  load()
                }}
              >
                Retry
              </Button>
            }
          />
        )
      ) : (
        <>
          <p>
            Up to {view.maximumAttachmentsPerDevice} files per device, at most{' '}
            {formatAttachmentBytes(view.maximumAttachmentBytes)} each. Uploads
            and removals are audited.
          </p>
          {view.items.length === 0 ? (
            <p className="panel-empty">No files are attached to this device.</p>
          ) : (
            <ul>
              {view.items.map((item) => (
                <li key={item.id}>
                  <span>
                    {item.fileName} ({item.mediaType},{' '}
                    {formatAttachmentBytes(item.byteSize)}, added{' '}
                    <Timestamp
                      value={{ kind: 'rfc3339', value: item.uploadedAt }}
                    />
                    )
                  </span>{' '}
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={busy}
                    onClick={() => void download(item)}
                  >
                    Download
                  </Button>
                  {canManage ? (
                    <>
                      {' '}
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={busy}
                        aria-label={`Remove attachment ${item.fileName}`}
                        onClick={() => void remove(item)}
                      >
                        Remove
                      </Button>
                    </>
                  ) : null}
                </li>
              ))}
            </ul>
          )}
          {canManage ? (
            <form onSubmit={(event) => void submitUpload(event)}>
              <Field id="device-attachment-file" label="Attach file">
                <Input
                  ref={fileInputRef}
                  id="device-attachment-file"
                  type="file"
                  onChange={(event) => {
                    const file = event.target.files?.[0] ?? null
                    setSelectedFile(file)
                    setActionMessage('')
                  }}
                />
              </Field>
              <Button variant="outline" type="submit" disabled={busy}>
                Attach file
              </Button>
            </form>
          ) : null}
          {actionMessage === '' ? null : <ErrorState message={actionMessage} />}
        </>
      )}
    </Panel>
  )
}
