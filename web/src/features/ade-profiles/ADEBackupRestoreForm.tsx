import { useState } from 'react'
import { Textarea } from '@m7kni/ui'
import { Button, Field } from '../../components'
import {
  useBusyOverlay,
  useUnsavedChanges,
} from '../../components/unsaved-changes'
import type { ADEProfilesAPI } from './ade-profiles-api'

export function ADEBackupRestoreForm({
  api,
  onRecorded,
}: {
  readonly api: Pick<ADEProfilesAPI, 'reviewBackup' | 'restoreDefinition'>
  readonly onRecorded: (id: string) => void
}) {
  const [resource, setResource] = useState('')
  const [plan, setPlan] = useState<{
    id: string
    review: Awaited<ReturnType<ADEProfilesAPI['reviewBackup']>>
  } | null>(null)
  const [busy, setBusy] = useState(false)
  useBusyOverlay(busy)
  const [failure, setFailure] = useState('')
  useUnsavedChanges(resource !== '')

  async function reviewBackup() {
    const id = crypto.randomUUID()
    setBusy(true)
    setFailure('')
    setPlan(null)
    try {
      setPlan({ id, review: await api.reviewBackup(id, resource) })
    } catch {
      setFailure('The backup could not be reviewed. Nothing was recorded.')
    } finally {
      setBusy(false)
    }
  }

  async function importDefinition() {
    if (plan === null) return
    setBusy(true)
    setFailure('')
    try {
      const result = await api.restoreDefinition(
        plan.id,
        resource,
        plan.review.planDigest,
      )
      onRecorded(result.id)
    } catch {
      setFailure(
        'The restore could not be confirmed. Retry this review to check the same request.',
      )
    } finally {
      setBusy(false)
    }
  }

  const status = plan?.review.status
  return (
    <div>
      <p>
        Paste one ADEProfile resource from a fleet backup. Review it before
        restoring.
      </p>
      <Field id="ade-backup-resource" label="ADE profile backup JSON">
        <Textarea
          value={resource}
          disabled={busy || plan !== null}
          onChange={(event) => setResource(event.currentTarget.value)}
        />
      </Field>
      {plan === null ? (
        <Button
          disabled={busy || resource.trim() === ''}
          onClick={() => void reviewBackup()}
        >
          Review backup
        </Button>
      ) : (
        <>
          <p role="status">
            {plan.review.name} ({plan.review.platform} {plan.review.osMajor}.
            {plan.review.osMinor}).{' '}
            {status === 'retired'
              ? 'This definition is retired and cannot be restored.'
              : status === 'retirement-unknown'
                ? 'This backup does not record whether the definition was retired. Export it again before restoring.'
                : status === 'assignment-restore-blocked'
                  ? `Assignment restore is blocked: ${plan.review.assignmentCount} source devices have no verified destination mapping.`
                  : 'This resource does not include device assignment references.'}
          </p>
          {status === 'definition-ready' ||
          status === 'assignment-restore-blocked' ? (
            <>
              <p>
                This creates a new definition. Device assignments and platform
                defaults stay unchanged.
              </p>
              <Button disabled={busy} onClick={() => void importDefinition()}>
                Import definitions only
              </Button>
            </>
          ) : null}
          <Button
            variant="secondary"
            disabled={busy}
            onClick={() => {
              setPlan(null)
              setFailure('')
            }}
          >
            Edit backup
          </Button>
        </>
      )}
      {failure === '' ? null : <p role="alert">{failure}</p>}
    </div>
  )
}
