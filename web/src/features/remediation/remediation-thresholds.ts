import limits from '../../../../api/remediation-limits.v1.json' with { type: 'json' }
import { humanDuration } from '../../lib/timestamps'
import type {
  GlobalControls,
  RemediationRing,
  RemediationSettings,
  RingSetting,
} from './remediation-api'

/** Severities the scheduler accepts as a minimum; lower ones are never eligible. */
export const allowedMinimumSeverities = ['high', 'critical'] as const
export type MinimumSeverity = (typeof allowedMinimumSeverities)[number]

/** Every bound is the one the server enforces (api/remediation-limits.v1.json). */
export const remediationLimits = limits

export interface ThresholdDraft {
  readonly minimumSeverity: string
  /** Integer seconds as text, the DurationPicker contract. */
  readonly minimumDwellSeconds: string
  readonly maximumEvidenceAgeSeconds: string
}

export type ThresholdBasis = Pick<
  GlobalControls,
  | 'minimumSeverity'
  | 'minimumConfidence'
  | 'minimumDwellSeconds'
  | 'maximumEvidenceAgeSeconds'
>

export interface ThresholdErrors {
  readonly minimumSeverity?: string
  readonly minimumDwellSeconds?: string
  readonly maximumEvidenceAgeSeconds?: string
}

export interface RingRateDraft {
  readonly waveLimit: string
  readonly rateWindowSeconds: string
}

/** Initial draft for a ring that has no saved policy. */
export const defaultRingRate = {
  waveLimit: 1,
  rateWindowSeconds: 86400,
} as const

export interface RingRateErrors {
  readonly waveLimit?: string
  readonly rateWindowSeconds?: string
}

export function thresholdDraftFrom(basis: ThresholdBasis): ThresholdDraft {
  return {
    minimumSeverity: basis.minimumSeverity,
    minimumDwellSeconds: String(basis.minimumDwellSeconds),
    maximumEvidenceAgeSeconds: String(basis.maximumEvidenceAgeSeconds),
  }
}

function durationError(text: string, noun: string): string | undefined {
  if (!/^\d+$/u.test(text)) return `Enter ${noun} as a whole number of seconds.`
  const value = Number(text)
  if (value < limits.durationMinimumSeconds)
    return `${noun[0]!.toUpperCase()}${noun.slice(1)} must be at least ${humanDuration(limits.durationMinimumSeconds)}.`
  if (value > limits.durationMaximumSeconds)
    return `${noun[0]!.toUpperCase()}${noun.slice(1)} must be ${limits.durationMaximumSeconds} seconds (${humanDuration(limits.durationMaximumSeconds)}) or less.`
  return undefined
}

export function validateThresholdDraft(draft: ThresholdDraft): ThresholdErrors {
  const errors: {
    -readonly [K in keyof ThresholdErrors]: ThresholdErrors[K]
  } = {}
  if (
    !(allowedMinimumSeverities as readonly string[]).includes(
      draft.minimumSeverity,
    )
  )
    errors.minimumSeverity = 'Choose high or critical.'
  const dwell = durationError(draft.minimumDwellSeconds, 'the promotion dwell')
  if (dwell !== undefined) errors.minimumDwellSeconds = dwell
  const age = durationError(
    draft.maximumEvidenceAgeSeconds,
    'the maximum evidence age',
  )
  if (age !== undefined) errors.maximumEvidenceAgeSeconds = age
  return errors
}

export function validateRingRateDraft(draft: RingRateDraft): RingRateErrors {
  const errors: { -readonly [K in keyof RingRateErrors]: RingRateErrors[K] } =
    {}
  if (
    !/^\d+$/u.test(draft.waveLimit) ||
    Number(draft.waveLimit) < limits.waveLimitMinimum ||
    Number(draft.waveLimit) > limits.waveLimitMaximum
  )
    errors.waveLimit = `Enter a whole number of upgrades from ${limits.waveLimitMinimum} to ${limits.waveLimitMaximum}.`
  const window = durationError(draft.rateWindowSeconds, 'the rate window')
  if (window !== undefined) errors.rateWindowSeconds = window
  return errors
}

export function hasErrors(errors: object): boolean {
  return Object.keys(errors).length > 0
}

/** A duration in the largest unit that states it without rounding. */
export function exactDuration(seconds: number): string {
  const [name, size] = (
    [
      ['day', 86400],
      ['hour', 3600],
      ['minute', 60],
    ] as const
  ).find(([, size]) => seconds % size === 0) ?? ['second', 1]
  const count = seconds / size
  return `${count} ${name}${count === 1 ? '' : 's'}`
}

/** Plain-language effective values, shown next to the editor so a reopened page states them. */
export function describeEffectiveThresholds(basis: ThresholdBasis): string {
  return [
    `minimum severity ${basis.minimumSeverity}`,
    `promotion dwell ${exactDuration(basis.minimumDwellSeconds)}`,
    `evidence no older than ${exactDuration(basis.maximumEvidenceAgeSeconds)}`,
  ].join(', ')
}

export function describeEffectiveRingRate(setting: {
  readonly waveLimit: number
  readonly rateWindowSeconds: number
}): string {
  return `Up to ${setting.waveLimit} upgrade${setting.waveLimit === 1 ? '' : 's'} per ${exactDuration(setting.rateWindowSeconds)}`
}

function sameBasis(a: ThresholdBasis, b: ThresholdBasis): boolean {
  return (
    a.minimumSeverity === b.minimumSeverity &&
    a.minimumConfidence === b.minimumConfidence &&
    a.minimumDwellSeconds === b.minimumDwellSeconds &&
    a.maximumEvidenceAgeSeconds === b.maximumEvidenceAgeSeconds
  )
}

export class ConcurrentChangeError extends Error {
  constructor(readonly subject: string) {
    super(
      `${subject} changed while you were editing. The latest values are shown; review them and save again.`,
    )
    this.name = 'ConcurrentChangeError'
  }
}

export interface ThresholdSaveDeps {
  readonly read: () => Promise<RemediationSettings>
  readonly writeGlobal: (controls: GlobalControls) => Promise<void>
}

function controlsFrom(latest: RemediationSettings): GlobalControls {
  return {
    enabled: latest.globalEnabled,
    minimumSeverity: latest.minimumSeverity,
    minimumConfidence: latest.minimumConfidence,
    minimumDwellSeconds: latest.minimumDwellSeconds,
    maximumEvidenceAgeSeconds: latest.maximumEvidenceAgeSeconds,
    remediateKnownExploited: latest.remediateKnownExploited,
    manualHalted: latest.manualHalted,
    expectedRevision: latest.revision,
  }
}

/**
 * Saves only the named switches through the global endpoint, which replaces
 * every control: the rest, thresholds included, are read again immediately
 * before the write and sent back as they are now.
 */
export async function saveGlobalSwitches(
  deps: ThresholdSaveDeps,
  switches: Partial<
    Pick<GlobalControls, 'enabled' | 'manualHalted' | 'remediateKnownExploited'>
  >,
): Promise<void> {
  await deps.writeGlobal({ ...controlsFrom(await deps.read()), ...switches })
}

/**
 * Saves the editable thresholds through the existing global endpoint, which
 * replaces every global control. The other controls are read again before
 * the write. That includes the exact stored confidence: recorded findings
 * have no confidence grade, so the editor does not expose that setting.
 * If a threshold changed since the draft began, the save is refused.
 */
export async function saveThresholds(
  deps: ThresholdSaveDeps,
  basis: ThresholdBasis,
  draft: ThresholdDraft,
): Promise<void> {
  if (hasErrors(validateThresholdDraft(draft)))
    throw new Error('The threshold draft is invalid.')
  const latest = await deps.read()
  if (!sameBasis(latest, basis))
    throw new ConcurrentChangeError('The remediation thresholds')
  await deps.writeGlobal({
    ...controlsFrom(latest),
    minimumSeverity: draft.minimumSeverity as MinimumSeverity,
    minimumDwellSeconds: Number(draft.minimumDwellSeconds),
    maximumEvidenceAgeSeconds: Number(draft.maximumEvidenceAgeSeconds),
  })
}

export interface RingSaveDeps {
  readonly read: () => Promise<RemediationSettings>
  readonly writeRing: (
    ring: RemediationRing,
    enabled: boolean,
    waveLimit: number,
    rateWindowSeconds: number,
    expectedRevision: number,
  ) => Promise<void>
}

/** Enables or disables one ring, keeping its limit and window as they are now. */
export async function saveRingEnabled(
  deps: RingSaveDeps,
  ring: RemediationRing,
  enabled: boolean,
): Promise<void> {
  const current = (await deps.read()).items.find((item) => item.ring === ring)
  await deps.writeRing(
    ring,
    enabled,
    current?.waveLimit ?? defaultRingRate.waveLimit,
    current?.rateWindowSeconds ?? defaultRingRate.rateWindowSeconds,
    current?.revision ?? 0,
  )
}

/**
 * Saves one ring's maximum upgrades and window together. The ring's enabled
 * flag is read again before the write so a concurrent enable or disable is
 * kept, and a concurrent change to the limit or window is refused.
 */
export async function saveRingRate(
  deps: RingSaveDeps,
  ring: RemediationRing,
  basis: Pick<RingSetting, 'waveLimit' | 'rateWindowSeconds'>,
  draft: RingRateDraft,
): Promise<void> {
  if (hasErrors(validateRingRateDraft(draft)))
    throw new Error('The ring rate draft is invalid.')
  const latest = await deps.read()
  const current = latest.items.find((item) => item.ring === ring)
  const { waveLimit: currentLimit, rateWindowSeconds: currentWindow } =
    current ?? defaultRingRate
  if (
    currentLimit !== basis.waveLimit ||
    currentWindow !== basis.rateWindowSeconds
  )
    throw new ConcurrentChangeError(`The ${ring} ring rate limit`)
  await deps.writeRing(
    ring,
    current?.enabled ?? false,
    Number(draft.waveLimit),
    Number(draft.rateWindowSeconds),
    current?.revision ?? 0,
  )
}
