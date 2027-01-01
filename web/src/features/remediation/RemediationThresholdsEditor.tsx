import { NativeSelect } from '@m7kni/ui'
import { useState } from 'react'
import { Button, Field, Panel } from '../../components'
import { DurationPicker } from '../../components/duration-picker'
import type { RingSetting } from './remediation-api'
import {
  allowedMinimumSeverities,
  defaultRingRate,
  describeEffectiveRingRate,
  describeEffectiveThresholds,
  hasErrors,
  remediationLimits,
  thresholdDraftFrom,
  validateRingRateDraft,
  validateThresholdDraft,
  type RingRateDraft,
  type ThresholdBasis,
  type ThresholdDraft,
} from './remediation-thresholds'

/** Editable thresholds: severity, promotion dwell and evidence age. */
export function GlobalThresholdsEditor({
  basis,
  busy,
  error,
  onSave,
}: {
  readonly basis: ThresholdBasis & { readonly remediateKnownExploited: boolean }
  readonly busy: boolean
  /** The visible reason the last save failed, if it did. */
  readonly error: string | null
  readonly onSave: (draft: ThresholdDraft) => void
}) {
  const [draft, setDraft] = useState<ThresholdDraft>(() =>
    thresholdDraftFrom(basis),
  )
  const [submitted, setSubmitted] = useState(false)
  const errors = validateThresholdDraft(draft)
  const shown = submitted ? errors : {}
  return (
    <Panel>
      <form
        aria-labelledby="remediation-thresholds"
        noValidate
        onSubmit={(event) => {
          event.preventDefault()
          setSubmitted(true)
          if (!busy && !hasErrors(errors)) onSave(draft)
        }}
      >
        <h2 id="remediation-thresholds">Eligibility thresholds</h2>
        <p data-testid="remediation-effective-thresholds">
          Saved thresholds: {describeEffectiveThresholds(basis)}.
        </p>
        <Field
          id="remediation-minimum-severity"
          label="Minimum severity"
          hint={
            basis.remediateKnownExploited
              ? 'Allowed: high or critical. Known-exploited findings can bypass minimum severity, but must still meet the other eligibility rules.'
              : 'Allowed: high or critical. Findings below the minimum are not remediated automatically.'
          }
          error={shown.minimumSeverity}
        >
          <NativeSelect
            value={draft.minimumSeverity}
            disabled={busy}
            onChange={(event) =>
              setDraft({ ...draft, minimumSeverity: event.currentTarget.value })
            }
          >
            {allowedMinimumSeverities.map((severity) => (
              <option key={severity} value={severity}>
                {severity}
              </option>
            ))}
          </NativeSelect>
        </Field>
        <DurationPicker
          id="remediation-minimum-dwell"
          label="Promotion dwell"
          value={draft.minimumDwellSeconds}
          min={remediationLimits.durationMinimumSeconds}
          max={remediationLimits.durationMaximumSeconds}
          disabled={busy}
          onChange={(minimumDwellSeconds) =>
            setDraft({ ...draft, minimumDwellSeconds })
          }
        />
        <p>
          Applies to time since first observation of the formula on the device
          in every ring. Early and broad also wait this long after the latest
          upgrade in the previous ring completes successfully.
        </p>
        {shown.minimumDwellSeconds ? (
          <p role="alert">{shown.minimumDwellSeconds}</p>
        ) : null}
        <DurationPicker
          id="remediation-maximum-evidence-age"
          label="Maximum evidence age"
          value={draft.maximumEvidenceAgeSeconds}
          min={remediationLimits.durationMinimumSeconds}
          max={remediationLimits.durationMaximumSeconds}
          disabled={busy}
          onChange={(maximumEvidenceAgeSeconds) =>
            setDraft({ ...draft, maximumEvidenceAgeSeconds })
          }
        />
        {shown.maximumEvidenceAgeSeconds ? (
          <p role="alert">{shown.maximumEvidenceAgeSeconds}</p>
        ) : null}
        {error !== null ? <p role="alert">{error}</p> : null}
        <Button variant="secondary" type="submit" disabled={busy}>
          Save thresholds
        </Button>
      </form>
    </Panel>
  )
}

/** One ring's maximum upgrades and its window, edited and saved together. */
export function RingRateEditor({
  ring,
  setting,
  busy,
  error,
  onSave,
}: {
  readonly ring: string
  readonly setting:
    Pick<RingSetting, 'enabled' | 'waveLimit' | 'rateWindowSeconds'> | undefined
  readonly busy: boolean
  readonly error: string | null
  readonly onSave: (draft: RingRateDraft) => void
}) {
  const savedOrDefault = setting ?? defaultRingRate
  const [draft, setDraft] = useState<RingRateDraft>({
    waveLimit: String(savedOrDefault.waveLimit),
    rateWindowSeconds: String(savedOrDefault.rateWindowSeconds),
  })
  const [submitted, setSubmitted] = useState(false)
  const errors = validateRingRateDraft(draft)
  const shown = submitted ? errors : {}
  return (
    <form
      aria-label={`${ring} ring rate limit`}
      noValidate
      onSubmit={(event) => {
        event.preventDefault()
        setSubmitted(true)
        if (!busy && !hasErrors(errors)) onSave(draft)
      }}
    >
      <p>
        {setting === undefined
          ? 'No saved rate limit. The fields show starting values.'
          : `${setting.enabled ? 'Saved limit' : 'Saved limit for when this ring is enabled'}: ${describeEffectiveRingRate(setting)}.`}
      </p>
      <Field
        id={`remediation-${ring}-limit`}
        label="Maximum upgrades per window"
        error={shown.waveLimit}
      >
        <input
          type="number"
          min={remediationLimits.waveLimitMinimum}
          max={remediationLimits.waveLimitMaximum}
          value={draft.waveLimit}
          disabled={busy}
          onChange={(event) =>
            setDraft({ ...draft, waveLimit: event.currentTarget.value })
          }
        />
      </Field>
      <DurationPicker
        id={`remediation-${ring}-window`}
        label="Rate window"
        value={draft.rateWindowSeconds}
        min={remediationLimits.durationMinimumSeconds}
        max={remediationLimits.durationMaximumSeconds}
        disabled={busy}
        onChange={(rateWindowSeconds) =>
          setDraft({ ...draft, rateWindowSeconds })
        }
      />
      <p>The window counts upgrades created in the preceding interval.</p>
      {shown.rateWindowSeconds ? (
        <p role="alert">{shown.rateWindowSeconds}</p>
      ) : null}
      {error !== null ? <p role="alert">{error}</p> : null}
      <Button variant="secondary" type="submit" disabled={busy}>
        Save {ring} rate limit
      </Button>
    </form>
  )
}
