import { useEffect, useRef, useState } from 'react'
import { Button, Timestamp } from '../../components'
import {
  useUnsavedChanges,
  useBusyOverlay,
} from '../../components/unsaved-changes'
import { DurationPicker } from '../../components/duration-picker'
import { humanDuration } from '../../lib/timestamps'
import type { RetentionPolicy } from '../../admin-api'

import './stated-retention-policy.css'

export interface StatedRetentionItem {
  readonly class: string
  readonly displayName: string
  readonly retentionDays: number | null
  readonly minimumDays: number
  readonly maximumDays: number
  readonly auditFloorDays: number
  readonly unboundedAllowed: boolean
}

export interface StatedRetentionPolicyModel {
  readonly revision: number
  readonly items: readonly StatedRetentionItem[]
  readonly updatedAt: string
}

type StatedRetentionPolicyProps = {
  readonly policy: StatedRetentionPolicyModel | null
  readonly canMutate: boolean
  readonly runtimePolicy?: RetentionPolicy | null
  readonly canMutateRuntime?: boolean
  readonly onSaveRuntime?: (input: {
    readonly expectedRevision: number
    readonly rawEvidenceRetentionDays: number
    readonly historyRetentionDays: number
    readonly maintenanceCadenceSeconds: number
    readonly maintenanceBatchSize: number
  }) => Promise<'updated' | 'matched'>
  readonly onSave?: (input: {
    readonly expectedRevision: number
    readonly reason: string
    readonly confirmShortening: boolean
    readonly changes: Readonly<Record<string, number | null>>
  }) => Promise<'updated' | 'matched'>
  readonly onReload?: () => Promise<boolean>
}

export function StatedRetentionPolicy(props: StatedRetentionPolicyProps) {
  return <StatedRetentionPolicyEditor {...props} />
}

function StatedRetentionPolicyEditor({
  policy,
  canMutate,
  onSave,
  runtimePolicy,
  canMutateRuntime = false,
  onSaveRuntime,
  onReload,
}: StatedRetentionPolicyProps) {
  const [values, setValues] = useState(() =>
    policy === null ? {} : policyValues(policy),
  )
  const [reason, setReason] = useState('')
  const [confirmedRevision, setConfirmedRevision] = useState<number | null>(
    null,
  )
  const confirmShortening = confirmedRevision === policy?.revision
  const [saving, setSaving] = useState(false)
  const [saveFailure, setSaveFailure] = useState<string | null>(null)
  const [needsReconcile, setNeedsReconcile] = useState(false)
  const [reloading, setReloading] = useState(false)
  const [rawDays, setRawDays] = useState(
    String(runtimePolicy?.rawEvidenceRetentionDays ?? ''),
  )
  const [historyDays, setHistoryDays] = useState(
    String(runtimePolicy?.historyRetentionDays ?? ''),
  )
  const [cadence, setCadence] = useState(
    String(runtimePolicy?.maintenanceCadenceSeconds ?? ''),
  )
  const [batch, setBatch] = useState(
    String(runtimePolicy?.maintenanceBatchSize ?? ''),
  )
  const previousRuntime = useRef(runtimePolicy)
  const previousStated = useRef(policy)
  const runtimeRevision = runtimePolicy?.revision
  const runtimeRawDays = runtimePolicy?.rawEvidenceRetentionDays
  const runtimeHistoryDays = runtimePolicy?.historyRetentionDays
  const runtimeCadence = runtimePolicy?.maintenanceCadenceSeconds
  const runtimeBatch = runtimePolicy?.maintenanceBatchSize
  useEffect(() => {
    if (
      runtimeRawDays === undefined ||
      runtimeHistoryDays === undefined ||
      runtimeCadence === undefined ||
      runtimeBatch === undefined
    )
      return
    const previous = previousRuntime.current
    setRawDays((draft) =>
      previous && draft !== String(previous.rawEvidenceRetentionDays)
        ? draft
        : String(runtimeRawDays),
    )
    setHistoryDays((draft) =>
      previous && draft !== String(previous.historyRetentionDays)
        ? draft
        : String(runtimeHistoryDays),
    )
    setCadence((draft) =>
      previous && draft !== String(previous.maintenanceCadenceSeconds)
        ? draft
        : String(runtimeCadence),
    )
    setBatch((draft) =>
      previous && draft !== String(previous.maintenanceBatchSize)
        ? draft
        : String(runtimeBatch),
    )
    previousRuntime.current = runtimePolicy
  }, [
    runtimePolicy,
    runtimeRevision,
    runtimeRawDays,
    runtimeHistoryDays,
    runtimeCadence,
    runtimeBatch,
  ])
  const statedRevision = policy?.revision
  useEffect(() => {
    if (policy !== null) {
      const previous = previousStated.current
      setValues((draft) =>
        Object.fromEntries(
          policy.items.map((item) => {
            const oldValue = previous?.items.find(
              (prior) => prior.class === item.class,
            )?.retentionDays
            return [
              item.class,
              previous && draft[item.class] !== oldValue
                ? draft[item.class]
                : item.retentionDays,
            ]
          }),
        ),
      )
      previousStated.current = policy
    }
    // A refreshed object at the same revision must not erase an operator's draft.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [statedRevision])
  const changes = policy === null ? {} : changedPolicyValues(policy, values)
  const statedChanged =
    policy !== null &&
    canMutate &&
    onSave !== undefined &&
    Object.keys(changes).length > 0
  const shortening = policy?.items.some((item) => {
    const next = changes[item.class]
    return (
      next != null && (item.retentionDays === null || next < item.retentionDays)
    )
  })
  const consentRequired = shortening && !confirmShortening
  const runtimeValues = [rawDays, historyDays, cadence, batch].map((value) =>
    value.trim() === '' ? Number.NaN : Number(value),
  )
  const runtimeChanged =
    canMutateRuntime &&
    onSaveRuntime !== undefined &&
    runtimePolicy !== null &&
    runtimePolicy !== undefined &&
    cadence !== String(runtimePolicy.maintenanceCadenceSeconds)

  useUnsavedChanges(statedChanged || runtimeChanged)
  useBusyOverlay(saving || reloading)
  return (
    <section
      className="stated-retention"
      aria-labelledby="stated-retention-heading"
    >
      <header>
        <p className="ui-panel__eyebrow">Stated policy</p>
        <h2 id="stated-retention-heading">Retention settings</h2>
        {policy !== null ? (
          <>
            <p>
              Configured deletion windows below control production pruning only
              for the classes marked effective. Maintenance cadence controls
              when pruning runs, not its cutoff. Unbounded effective windows
              mean no age-based deletion under this configured policy.
            </p>
            <p>
              Save sends changed class windows first, then changed maintenance
              settings in a separate request. If the second request fails, the
              class-window change remains saved.
            </p>
          </>
        ) : (
          <p>
            The configured class-window policy is unavailable. Retention
            settings are read-only until it can be read.
          </p>
        )}
      </header>
      <form
        onSubmit={async (event) => {
          event.preventDefault()
          if (
            saving ||
            consentRequired ||
            needsReconcile ||
            (!statedChanged && !runtimeChanged)
          )
            return
          if (
            runtimeChanged &&
            runtimeValues.some((value) => !Number.isSafeInteger(value))
          ) {
            setSaveFailure('Enter whole values for every maintenance setting.')
            return
          }
          setSaving(true)
          setSaveFailure(null)
          let statedSaved = false
          let statedMatched = false
          let runtimeAttempted = false
          let runtimeMatched = false
          try {
            if (statedChanged && policy !== null && onSave !== undefined) {
              const result = await onSave({
                expectedRevision: policy.revision,
                reason,
                confirmShortening,
                changes,
              })
              statedSaved = true
              statedMatched = result === 'matched'
              setReason('')
              setConfirmedRevision(null)
            }
            if (
              runtimeChanged &&
              runtimePolicy &&
              onSaveRuntime !== undefined
            ) {
              runtimeAttempted = true
              const result = await onSaveRuntime({
                expectedRevision: runtimePolicy.revision,
                rawEvidenceRetentionDays: runtimeValues[0],
                historyRetentionDays: runtimeValues[1],
                maintenanceCadenceSeconds: runtimeValues[2],
                maintenanceBatchSize: runtimeValues[3],
              })
              runtimeMatched = result === 'matched'
            }
            setSaveFailure(
              statedMatched || runtimeMatched
                ? 'Current retention values match the requested changes on readback. The write response was uncertain; current revisions are loaded for further edits.'
                : 'Saved the selected retention changes. Class windows control deletion cutoffs; cadence controls scheduling.',
            )
          } catch (error) {
            setNeedsReconcile(true)
            setSaveFailure(
              statedSaved
                ? `${statedMatched ? 'Stated class windows match the requested values on readback.' : 'Stated class windows were confirmed saved.'} The maintenance-settings save could not be confirmed. Review current values before retrying. ${error instanceof Error ? error.message : ''}`
                : runtimeAttempted
                  ? `The maintenance-settings save could not be confirmed. Review current values before retrying. ${error instanceof Error ? error.message : ''}`
                  : `The stated class-window save could not be confirmed. Maintenance settings were not sent. ${error instanceof Error ? error.message : 'Review current values before retrying.'}`,
            )
          } finally {
            setSaving(false)
          }
        }}
      >
        {policy !== null ? (
          <div
            className="stated-retention__table-wrap"
            role="region"
            aria-label="Retention periods by data class"
            tabIndex={0}
          >
            <table>
              <thead>
                <tr>
                  <th>Data class</th>
                  <th>Configured window or stored selection</th>
                  <th>Allowed range</th>
                  <th>Audit floor</th>
                </tr>
              </thead>
              <tbody>
                {policy.items.map((item) => (
                  <tr key={item.class}>
                    <th scope="row">
                      {item.displayName}
                      {item.class === 'normalized-inventory-history' ? (
                        <p>
                          Includes daily compliance, liveness and vulnerability
                          counts.
                        </p>
                      ) : null}
                    </th>
                    <td>
                      {canMutate && isConfiguredDeletionClass(item.class) ? (
                        <>
                          <span className="sr-only">
                            Effective configured deletion window:{' '}
                          </span>
                          <input
                            aria-label={`${item.displayName} retention days`}
                            type="number"
                            min={Math.max(
                              item.minimumDays,
                              item.auditFloorDays,
                            )}
                            max={item.maximumDays}
                            required={!item.unboundedAllowed}
                            value={values[item.class] ?? ''}
                            placeholder={
                              item.unboundedAllowed ? 'Unbounded' : undefined
                            }
                            inputMode="numeric"
                            disabled={saving}
                            onChange={(event) => {
                              setConfirmedRevision(null)
                              setValues({
                                ...values,
                                [item.class]:
                                  event.target.value === ''
                                    ? null
                                    : Number(event.target.value),
                              })
                            }}
                          />
                          {Object.hasOwn(changes, item.class) ? (
                            <span className="stated-retention__policy-note">
                              Stored: {formatRetentionDays(item.retentionDays)}
                            </span>
                          ) : null}
                        </>
                      ) : (
                        <>
                          {isConfiguredDeletionClass(item.class)
                            ? 'Effective configured deletion window: '
                            : 'Stored selection: '}
                          {formatRetentionDays(item.retentionDays)}
                          {!isConfiguredDeletionClass(item.class) ? (
                            <span className="stated-retention__policy-note">
                              {item.class === 'transient-auth-device-state'
                                ? 'Stored selection does not govern deletion; a separate fixed 1-day policy deletes transient authentication and device state.'
                                : 'Stored selection is not consumed by configured-policy deletion; production enforcement is not established for this class.'}
                            </span>
                          ) : null}
                        </>
                      )}
                    </td>
                    <td>
                      {item.minimumDays}–{item.maximumDays} days
                      {item.unboundedAllowed ? ' or unbounded' : ''}
                    </td>
                    <td>
                      {item.auditFloorDays === 0
                        ? 'None'
                        : `${item.auditFloorDays} days`}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
        {runtimePolicy ? (
          <div className="stated-retention__controls">
            <h3>Maintenance scheduler settings</h3>
            <p>
              Legacy raw evidence and history windows do not control
              configured-policy deletion. The stored batch size does not bound
              configured-policy deletion; those values are shown for reference
              only and cannot be changed here.
            </p>
            <div className="stated-retention__legacy-values">
              <div>
                <span>Raw evidence days</span>
                <span>{rawDays}</span>
              </div>
              <div>
                <span>History days</span>
                <span>{historyDays}</span>
              </div>
              <div>
                <span>Maintenance batch size</span>
                <span>{batch}</span>
              </div>
            </div>
            {canMutateRuntime ? (
              <DurationPicker
                id="retention-maintenance-cadence"
                label="Maintenance cadence"
                min={null}
                value={cadence}
                onChange={setCadence}
              />
            ) : (
              <div>
                <span>Maintenance cadence</span>
                <span>
                  {humanDuration(runtimePolicy.maintenanceCadenceSeconds)} (
                  {runtimePolicy.maintenanceCadenceSeconds} seconds)
                </span>
              </div>
            )}
          </div>
        ) : null}
        {canMutate || canMutateRuntime || needsReconcile ? (
          <div className="stated-retention__controls">
            {canMutate && statedChanged ? (
              <label>
                Change reason
                <input
                  disabled={saving}
                  value={reason}
                  minLength={8}
                  maxLength={500}
                  required
                  onChange={(event) => setReason(event.target.value)}
                />
              </label>
            ) : null}
            {canMutate && statedChanged ? (
              <label>
                <input
                  type="checkbox"
                  disabled={saving || !shortening}
                  checked={confirmShortening}
                  onChange={(event) =>
                    setConfirmedRevision(
                      event.target.checked && policy ? policy.revision : null,
                    )
                  }
                />{' '}
                I confirm any shorter window may make older data eligible for a
                later pruning job.
              </label>
            ) : null}
            {saveFailure !== null ? (
              <p role={saveFailure.startsWith('Saved') ? 'status' : 'alert'}>
                {saveFailure}
              </p>
            ) : null}
            {needsReconcile && onReload ? (
              <Button
                variant="secondary"
                disabled={reloading}
                onClick={async () => {
                  setReloading(true)
                  try {
                    if (await onReload()) {
                      setNeedsReconcile(false)
                      setSaveFailure(
                        'Current retention revisions were loaded. Your unsaved draft remains in the editor; review it before retrying.',
                      )
                    } else {
                      setSaveFailure(
                        'Current retention values could not all be loaded. Your draft remains here; retry the refresh before saving.',
                      )
                    }
                  } catch {
                    setSaveFailure(
                      'Current retention values could not be loaded. Your draft remains here; retry the refresh before saving.',
                    )
                  } finally {
                    setReloading(false)
                  }
                }}
              >
                {reloading ? 'Refreshing…' : 'Refresh current retention values'}
              </Button>
            ) : null}
            {canMutate || canMutateRuntime ? (
              <Button
                type="submit"
                disabled={
                  saving ||
                  consentRequired ||
                  needsReconcile ||
                  (!statedChanged && !runtimeChanged)
                }
              >
                {saving ? 'Saving…' : 'Save retention changes'}
              </Button>
            ) : null}
          </div>
        ) : null}
      </form>
      {policy !== null ? (
        <p className="ui-machine-value">
          Revision {policy.revision} · effective{' '}
          <Timestamp value={{ kind: 'rfc3339', value: policy.updatedAt }} />
        </p>
      ) : null}
    </section>
  )
}

export function formatRetentionDays(value: number | null): string {
  return value === null ? 'Unbounded' : `${value} days`
}

function policyValues(
  policy: StatedRetentionPolicyModel,
): Record<string, number | null> {
  return Object.fromEntries(
    policy.items.map((item) => [item.class, item.retentionDays]),
  )
}

// Keep this UI authority map aligned with configuredRetentionSelection in
// internal/maintenance/tasks.go. Unknown classes fail closed as read-only.
const configuredDeletionClasses = new Set([
  'raw-inventory-evidence',
  'normalized-inventory-history',
  'command-output',
  'operation-delivery-attempts',
  'operations',
  'audit-events',
  'endpoint-log-diagnostic',
  'endpoint-log-audit',
])

function isConfiguredDeletionClass(retentionClass: string): boolean {
  return configuredDeletionClasses.has(retentionClass)
}

export function changedPolicyValues(
  policy: StatedRetentionPolicyModel,
  values: Readonly<Record<string, number | null>>,
): Record<string, number | null> {
  return Object.fromEntries(
    policy.items
      .filter(
        (item) =>
          isConfiguredDeletionClass(item.class) &&
          values[item.class] !== item.retentionDays,
      )
      .map((item) => [item.class, values[item.class] ?? null]),
  )
}
