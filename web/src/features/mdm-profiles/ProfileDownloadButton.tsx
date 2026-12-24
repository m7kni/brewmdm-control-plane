import { useLayoutEffect, useRef, useState } from 'react'
import { Button } from '../../components'
import { downloadBlob } from '../../lib/download'
import {
  downloadMDMAssignmentProfile,
  downloadMDMEditorRevision,
  downloadMDMProfileDelivery,
  downloadMDMSavedProfile,
  type DownloadableProfileEditor,
  type MDMAssignmentProfileDownload,
} from './mdm-profiles-api'

export function ProfileDownloadButton({
  enrolmentId,
  deliveryId,
}: {
  readonly enrolmentId: string
  readonly deliveryId: string
}) {
  return (
    <ProfileAttachmentButton
      read={(signal) =>
        downloadMDMProfileDelivery(enrolmentId, deliveryId, signal)
      }
      label="Download .mobileconfig"
      failure="This delivery could not be downloaded."
    />
  )
}

export function AssignmentProfileDownloadButton({
  enrolmentId,
  assignment,
}: {
  readonly enrolmentId: string
  readonly assignment: MDMAssignmentProfileDownload
}) {
  return (
    <ProfileAttachmentButton
      read={(signal) =>
        downloadMDMAssignmentProfile(enrolmentId, assignment, signal)
      }
      label="Download .mobileconfig"
      failure="This assignment revision could not be downloaded."
    />
  )
}

export function SavedProfileDownloadButton({
  profileId,
}: {
  readonly profileId: string
}) {
  return (
    <ProfileAttachmentButton
      key={profileId}
      read={(signal) => downloadMDMSavedProfile(profileId, signal)}
      label="Download saved .mobileconfig"
      failure="This saved revision is not available to download."
    />
  )
}

export function EditorRevisionDownloadButton({
  editor,
  documentId,
  revisionId,
}: {
  readonly editor: DownloadableProfileEditor
  readonly documentId: string
  readonly revisionId: string
}) {
  return (
    <ProfileAttachmentButton
      read={(signal) =>
        downloadMDMEditorRevision(editor, documentId, revisionId, signal)
      }
      label="Download saved .mobileconfig"
      failure="The saved revision could not be downloaded."
    />
  )
}

function ProfileAttachmentButton({
  read,
  label,
  failure,
}: {
  readonly read: (
    signal: AbortSignal,
  ) => Promise<{ readonly bytes: Blob; readonly filename: string }>
  readonly label: string
  readonly failure: string
}) {
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState(false)
  const pending = useRef<AbortController | null>(null)
  useLayoutEffect(() => () => pending.current?.abort(), [])
  const download = async () => {
    if (pending.current !== null) return
    const request = new AbortController()
    pending.current = request
    setBusy(true)
    setFailed(false)
    try {
      const profile = await read(request.signal)
      if (!request.signal.aborted) downloadBlob(profile.bytes, profile.filename)
    } catch {
      if (!request.signal.aborted) setFailed(true)
    } finally {
      pending.current = null
      if (!request.signal.aborted) setBusy(false)
    }
  }
  return (
    <>
      <Button
        variant="secondary"
        size="sm"
        disabled={busy}
        onClick={() => void download()}
      >
        {label}
      </Button>
      {failed ? <span role="alert">{failure}</span> : null}
    </>
  )
}
