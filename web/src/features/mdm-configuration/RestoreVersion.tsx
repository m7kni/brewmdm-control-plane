import { useLayoutEffect, useRef, useState } from 'react'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button } from '../../components'
import { listMDMDeclarations } from '../mdm-declarations/mdm-declarations-api'
import { restoreLibraryProfile } from '../mdm-profiles/mdm-profiles-api'
import { declarationTargetsView } from './library-presentation'
import { restoreDeclaration } from './builder-save'

export function RestoreVersion({
  id,
  source,
  current,
  libraryRevision,
  onSaved,
}: {
  readonly id: string
  readonly source: string
  readonly current: string
  readonly libraryRevision?: number
  readonly onSaved: (id: string) => void
}) {
  const { sessionIdentity, administrativeAuthority, hasCapability } =
    useCapabilities()
  const [origin] = useState(() => sessionIdentity)
  const [phase, setPhase] = useState<
    'ready' | 'loading' | 'review' | 'pending' | 'saved' | 'failed'
  >('ready')
  const [targets, setTargets] = useState<
    readonly { id: string; name: string }[]
  >([])
  const controller = useRef<AbortController | null>(null)
  const [key] = useState(() => crypto.randomUUID())
  // A late receipt belongs to the view and session that submitted the restore.
  useLayoutEffect(() => () => controller.current?.abort(), [sessionIdentity])
  if (
    origin !== sessionIdentity ||
    !administrativeAuthority ||
    !hasCapability('operations.create') ||
    (libraryRevision !== undefined && !hasCapability('software.manage'))
  )
    return null
  const preview = async () => {
    setPhase('loading')
    const abort = new AbortController()
    controller.current = abort
    try {
      if (libraryRevision === undefined) {
        const view = declarationTargetsView(
          await listMDMDeclarations(abort.signal, id),
          id,
        )
        if (
          view.notice !== 'none' ||
          view.revisionId !== current ||
          view.rows.length > 64
        )
          throw new Error('Cannot confirm assignments')
        if (!abort.signal.aborted)
          setTargets(
            view.rows.map((row) => ({
              id: row.enrolmentId,
              name: row.deviceName ?? row.enrolmentId,
            })),
          )
      }
      if (!abort.signal.aborted) setPhase('review')
    } catch {
      if (!abort.signal.aborted) setPhase('failed')
    }
  }
  const save = async () => {
    const request = controller.current
    if (request === null || request.signal.aborted) return
    setPhase('pending')
    try {
      const savedId =
        libraryRevision === undefined
          ? await restoreDeclaration(
              id,
              source,
              current,
              targets.map((row) => row.id),
              key,
            )
          : (await restoreLibraryProfile(id, source, libraryRevision, key))
              .profileId
      if (request.signal.aborted) return
      setPhase('saved')
      onSaved(savedId)
    } catch {
      if (!request.signal.aborted) setPhase('failed')
    }
  }
  if (phase === 'saved') return null
  if (phase === 'failed')
    return (
      <p role="alert">
        Restore unavailable. Reload to check the current version and
        assignments.
      </p>
    )
  if (phase === 'loading')
    return <p role="status">Checking current assignments…</p>
  if (phase === 'ready')
    return (
      <Button variant="secondary" onClick={preview}>
        Review restore
      </Button>
    )
  return (
    <section
      aria-label="Restore impact"
      className="flex flex-col gap-2 break-words text-sm"
    >
      <p className="m-0">
        Save revision {source} as a new version. Earlier revisions stay in
        history.
      </p>
      {libraryRevision !== undefined ? (
        <p className="m-0">
          No existing devices will reinstall. New assignments can use this
          version. Existing group publications stay unchanged.
        </p>
      ) : targets.length === 0 ? (
        <p className="m-0">
          This declaration has no assigned devices. The new revision will be
          saved without deployment.
        </p>
      ) : (
        <>
          <p className="m-0">
            This updates {targets.length} assigned{' '}
            {targets.length === 1 ? 'device' : 'devices'}. No devices are added
            or removed.
          </p>
          <ul>
            {targets.map((row) => (
              <li key={row.id}>
                {row.name}
                {row.name === row.id ? null : ' · ' + row.id}
              </li>
            ))}
          </ul>
        </>
      )}
      <div className="flex flex-wrap gap-2">
        <Button disabled={phase === 'pending'} onClick={save}>
          Restore as new version
        </Button>
        <Button
          disabled={phase === 'pending'}
          variant="secondary"
          onClick={() => setPhase('ready')}
        >
          Cancel
        </Button>
      </div>
    </section>
  )
}
