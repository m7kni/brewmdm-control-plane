import { Input } from '@m7kni/ui'
import { useId, useRef, useState } from 'react'
import { useNavigate } from 'react-router'
import { Button, Dialog } from '../../components'
import { toConsoleAPIError } from '../../lib/console-api-error'
import * as cohort from '../mdm-cohorts/cohort-api'
import {
  replaceLibraryProfile,
  repinStandingProfileAssignment,
  type LibraryReplacement,
} from '../mdm-profiles/mdm-profiles-api'
import { profileAPIErrorMessage } from '../mdm-profiles/profile-refusal'
import type { LibraryItem } from './builder-client'
import {
  carryReplacement,
  carrySteps,
  type CarryFailure,
  type ReplaceChoice,
} from './library-replace'
import { displayName } from './library-presentation'

const carryAPI = {
  preview: cohort.preview,
  publish: cohort.publish,
  repin: repinStandingProfileAssignment,
}

function replaceFailureText(caught: unknown): string {
  const error = toConsoleAPIError(caught)
  if (error === null)
    return 'The replacement was cancelled. Nothing was changed.'
  const cause = error.cause
  if (
    cause.kind === 'http-status' &&
    cause.status === 409 &&
    cause.detail !== 'profile-uuid-reused'
  )
    return 'Not replaced: the profile changed since this page loaded, or the file matches the current revision. Reload the page and try again.'
  return profileAPIErrorMessage(error)
}

// Replace keeps the library profile and its targets: the new file must keep
// the PayloadIdentifier, and no target is chosen again. The operator says
// whether devices that already have the profile reinstall it now.
export function LibraryProfileReplace({
  item,
  onReplaced,
}: {
  readonly item: LibraryItem
  readonly onReplaced?: () => void
}) {
  const navigate = useNavigate()
  const fileId = useId()
  const choiceName = useId()
  const fileInput = useRef<HTMLInputElement>(null)
  const requestKey = useRef<string | null>(null)
  const [open, setOpen] = useState(false)
  const [file, setFile] = useState<File | null>(null)
  const [choice, setChoice] = useState<ReplaceChoice | null>(null)
  const [pending, setPending] = useState(false)
  const [failure, setFailure] = useState('')
  const [replaced, setReplaced] = useState<LibraryReplacement | null>(null)
  const [owed, setOwed] = useState<readonly CarryFailure[]>([])
  const current = item.libraryRevision
  if (current === undefined) return null

  const reset = () => {
    requestKey.current = null
    setFailure('')
  }
  const finish = (replacement: LibraryReplacement) => {
    setOpen(false)
    onReplaced?.()
    void navigate(`/library/configuration/profile/${replacement.profileId}`, {
      replace: true,
    })
  }
  const carry = async (
    replacement: LibraryReplacement,
    steps: ReturnType<typeof carrySteps>,
  ) => {
    let failures: CarryFailure[]
    try {
      const choices = await cohort.loadChoices()
      failures = await carryReplacement(
        replacement,
        steps,
        choices.workloads,
        carryAPI,
      )
    } catch {
      failures = steps.map((step) => ({
        step,
        text: 'The assignments could not be read, so they still serve the earlier revision.',
      }))
    }
    setOwed(failures)
    if (failures.length === 0) finish(replacement)
  }
  const replace = async () => {
    if (pending || file === null || choice === null) return
    setPending(true)
    setFailure('')
    try {
      const bytes = new Uint8Array(await file.arrayBuffer())
      requestKey.current ??= crypto.randomUUID()
      const replacement = await replaceLibraryProfile(
        item.revisionId,
        bytes,
        current,
        choice === 'reinstall',
        requestKey.current,
      )
      setReplaced(replacement)
      await carry(replacement, carrySteps(replacement))
    } catch (caught) {
      setFailure(replaceFailureText(caught))
    } finally {
      setPending(false)
    }
  }
  const retry = async () => {
    if (pending || replaced === null) return
    setPending(true)
    try {
      await carry(
        replaced,
        owed.map((failed) => failed.step),
      )
    } finally {
      setPending(false)
    }
  }

  return (
    <>
      <Button
        variant="secondary"
        onClick={() => {
          reset()
          setOpen(true)
        }}
      >
        Replace
      </Button>
      <Dialog
        open={open}
        title="Replace profile"
        portal
        onClose={() => {
          if (replaced === null) {
            reset()
            setFile(null)
            setChoice(null)
          }
          setOpen(false)
        }}
        busy={pending}
        dirty={replaced === null && (file !== null || choice !== null)}
        actions={(requestClose) =>
          replaced === null ? (
            <>
              <Button
                variant="secondary"
                disabled={pending}
                onClick={requestClose}
              >
                Cancel
              </Button>
              <Button
                disabled={pending || file === null || choice === null}
                disabledReason={
                  file === null
                    ? 'Choose the new profile file.'
                    : choice === null
                      ? 'Choose which devices install the new revision.'
                      : undefined
                }
                onClick={() => void replace()}
              >
                {pending ? 'Replacing…' : 'Replace profile'}
              </Button>
            </>
          ) : (
            <>
              <Button
                variant="secondary"
                disabled={pending}
                onClick={() => finish(replaced)}
              >
                Open revision {replaced.revision}
              </Button>
              <Button disabled={pending} onClick={() => void retry()}>
                {pending ? 'Retrying…' : 'Retry'}
              </Button>
            </>
          )
        }
      >
        {replaced === null ? (
          <div className="flex flex-col gap-3">
            <p className="m-0">
              Upload a new file for {displayName(item)}. It must keep the
              identifier <span className="font-mono">{item.identifier}</span>.
              Its assignments stay as they are. This saves revision{' '}
              {current + 1}.
            </p>
            <label className="text-sm text-ink-muted" htmlFor={fileId}>
              Profile file
            </label>
            <Input
              id={fileId}
              ref={fileInput}
              type="file"
              accept=".mobileconfig,application/x-apple-aspen-config"
              disabled={pending}
              onChange={(event) => {
                setFile(event.target.files?.[0] ?? null)
                reset()
              }}
            />
            <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
              <legend className="text-sm text-ink-muted">
                Devices that already have this profile
              </legend>
              <label className="flex items-start gap-2">
                <input
                  type="radio"
                  name={choiceName}
                  checked={choice === 'reinstall'}
                  disabled={pending}
                  onChange={() => {
                    setChoice('reinstall')
                    reset()
                  }}
                />
                <span>
                  Reinstall on all assigned devices. Every device that has an
                  earlier revision gets the new one.
                </span>
              </label>
              <label className="flex items-start gap-2">
                <input
                  type="radio"
                  name={choiceName}
                  checked={choice === 'new-only'}
                  disabled={pending}
                  onChange={() => {
                    setChoice('new-only')
                    reset()
                  }}
                />
                <span>
                  Only newly assigned devices. Devices that have an earlier
                  revision keep it; devices assigned or enrolled from now on get
                  the new one.
                </span>
              </label>
            </fieldset>
            {failure ? (
              <p role="alert" className="m-0">
                {failure}
              </p>
            ) : null}
          </div>
        ) : (
          <div className="flex flex-col gap-2">
            <p className="m-0" role="status">
              Revision {replaced.revision} is saved, but some assignments still
              serve an earlier revision.
            </p>
            <ul className="m-0" role="alert">
              {owed.map((failed) => (
                <li key={`${failed.step.kind}:${failed.step.id}`}>
                  {failed.text}
                </li>
              ))}
            </ul>
          </div>
        )}
      </Dialog>
    </>
  )
}
