import { useMemo, useState } from 'react'
import { Button, Field, Panel } from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import {
  createBrewfilesApi,
  type LegacyPublicationReview,
} from './brewfiles-api'
import { CopyableIdentifier } from '../packages/software-surface'

// Use the existing console primitives. Exact source is the focus: no visual
// editor, normalization, automatic adoption or publication from this surface.
export function LegacyPublicationCutover({
  id,
  disabled,
}: {
  readonly id: string
  readonly disabled: boolean
}) {
  const api = useMemo(() => createBrewfilesApi(), [])
  const [review, setReview] = useState<LegacyPublicationReview | null>(null)
  const [confirmed, setConfirmed] = useState(false)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<string | null>(null)
  const failure = (error: unknown) =>
    error instanceof ConsoleAPIError
      ? consoleAPIErrorMessage(error)
      : 'Legacy publication review could not be completed. Refresh the exact source before trying again.'
  async function open() {
    if (busy || disabled) return
    setBusy(true)
    setConfirmed(false)
    setReview(null)
    setMessage(null)
    try {
      setReview(await api.reviewLegacyPublication(id))
    } catch (error) {
      setMessage(failure(error))
    } finally {
      setBusy(false)
    }
  }
  async function adopt() {
    if (busy || disabled || review === null || !confirmed) return
    setBusy(true)
    try {
      await api.adoptLegacyPublication(review)
      setReview(null)
      setMessage(
        'Reviewed declarations adopted. No policy was published. A later explicit activation uses this accepted source; historical publication details remain unknown.',
      )
    } catch (error) {
      // Never silently refresh/retry or retain confirmation after a refusal.
      setReview(null)
      setMessage(failure(error))
    } finally {
      setConfirmed(false)
      setBusy(false)
    }
  }
  return (
    <>
      <Button disabled={disabled || busy} onClick={() => void open()}>
        Review legacy publication
      </Button>
      {message && <p role="status">{message}</p>}
      {review && (
        <Panel>
          <h3>Review legacy declarations for {review.name}</h3>
          <p>
            This accepts the exact current source as prospective declaration
            authority. It does not recover the old publication source, publish
            policy, or prove what devices received.
          </p>
          <p>
            Fleet target. Configuration revision {review.configurationRevision}.
            Observed legacy policy revision{' '}
            {review.observedLegacyPolicyRevision}.
          </p>
          <p>
            Package admission:{' '}
            {review.authoritative
              ? 'authoritative allowlist'
              : 'additive requirements'}
            .
          </p>
          <Field id={`${id}-legacy-source`} label="Exact source to adopt">
            <textarea
              id={`${id}-legacy-source`}
              readOnly
              value={review.source}
              rows={12}
            />
          </Field>
          <p>
            Source SHA-256:{' '}
            <CopyableIdentifier
              value={review.sourceDigest}
              label="source SHA-256"
            />
          </p>
          <p>
            Only positively witnessed fleet publications are supported. Unknown
            historical selectors and unrelated unqualified declarations remain
            refused.
          </p>
          <label>
            <input
              type="checkbox"
              checked={confirmed}
              disabled={busy || disabled}
              onChange={(event) => setConfirmed(event.target.checked)}
            />{' '}
            I reviewed this exact source, revision, fleet target and admission
            mode.
          </label>
          <Button
            disabled={busy || disabled || !confirmed}
            onClick={() => void adopt()}
          >
            Adopt reviewed declarations
          </Button>
          <Button
            disabled={busy}
            onClick={() => {
              setReview(null)
              setConfirmed(false)
            }}
          >
            Cancel legacy review
          </Button>
        </Panel>
      )}
    </>
  )
}
