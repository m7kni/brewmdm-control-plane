import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link } from 'react-router'
import { createOwnerApiClient } from '../../admin-api'
import {
  Button,
  Panel,
  ConfirmWithBlastRadius,
  DataLoadingState,
  Dialog,
  EntityPicker,
  ErrorState,
  PageHeader,
  type EntityPickerOption,
  type ConfirmationImpact,
  validateUUIDIdentifier,
} from '../../components'
import { ConsoleAPIError } from '../../lib/console-api-error'
import {
  clearFailureHalt,
  getRemediationSettings,
  setGlobalRemediation,
  setGroupExclusion,
  setPackageExclusion,
  setPromotion,
  setRemediationRing,
  type RemediationRing,
  type RemediationSettings,
} from './remediation-api'
import {
  createDeviceGroupsAPI,
  type DeviceGroupsAPI,
} from '../fleet/device-groups-api'
import {
  GlobalThresholdsEditor,
  RingRateEditor,
} from './RemediationThresholdsEditor'
import {
  ConcurrentChangeError,
  defaultRingRate,
  saveGlobalSwitches,
  saveRingEnabled,
  saveRingRate,
  saveThresholds,
  type RingRateDraft,
  type ThresholdDraft,
} from './remediation-thresholds'
import {
  RemediationExclusions,
  RemediationRings,
  type PendingRingChange,
} from './RemediationLists'
import './remediation.css'

const globalDeps = {
  read: getRemediationSettings,
  writeGlobal: setGlobalRemediation,
}
const ringDeps = {
  read: getRemediationSettings,
  writeRing: setRemediationRing,
}

type LoadedRemediationSettings = RemediationSettings & {
  readonly promotedRings: readonly RemediationRing[]
  readonly excludedPackages: readonly string[]
  readonly excludedGroupIds: readonly string[]
}

type GlobalRemediationMode = 'enabled' | 'halted'

export function remediationViewState(
  settings: LoadedRemediationSettings | null,
  loadError: string | null,
): 'loading' | 'error' | 'loaded' {
  if (loadError !== null) return 'error'
  return settings === null ? 'loading' : 'loaded'
}

export function globalRemediationMode(
  settings: Pick<RemediationSettings, 'globalEnabled' | 'manualHalted'>,
): GlobalRemediationMode {
  return settings.globalEnabled && !settings.manualHalted ? 'enabled' : 'halted'
}

export function globalRemediationConfirmation(
  mode: GlobalRemediationMode,
): string {
  return mode === 'halted'
    ? 'Automatic remediation will stop immediately. No new remediation operations will be created until you re-enable it.'
    : 'Automatic remediation will resume using the existing safety thresholds and rollout limits.'
}

export interface GlobalRemediationConfirmationDetails {
  readonly object: {
    readonly kind: string
    readonly name: string
  }
  readonly blastRadius: string
  readonly impact: ConfirmationImpact
}

export function globalRemediationConfirmationDetails(
  mode: GlobalRemediationMode,
): GlobalRemediationConfirmationDetails {
  return {
    object: {
      kind: 'Remediation policy',
      name: 'Global automatic remediation',
    },
    blastRadius: 'all devices currently eligible for automatic remediation',
    impact: {
      kind: 'fleet-change',
      description: globalRemediationConfirmation(mode),
    },
  }
}

export function ringConfirmationDetails(
  ring: RemediationRing,
  kind: PendingRingChange['kind'],
  enabled: boolean,
): {
  readonly object: { readonly kind: string; readonly name: string }
  readonly blastRadius: string
  readonly impact: ConfirmationImpact
} {
  const action = enabled ? 'enable' : 'disable'
  const subject = kind === 'enable' ? `${ring} ring` : `${ring} promotion`
  return {
    object: { kind: 'Remediation rollout', name: subject },
    blastRadius: `every device that is or becomes eligible for the ${ring} ring; devices outside that ring are unchanged`,
    impact: {
      kind: 'fleet-change',
      description:
        kind === 'enable'
          ? `This will ${action} automatic formula upgrades in the ${ring} ring, subject to its existing safety thresholds and rollout limits.`
          : `This will ${action} promotion into the ${ring} ring, changing which devices can receive automatic formula upgrades subject to the existing safety thresholds and rollout limits.`,
    },
  }
}

export function GlobalRemediationControls({
  settings,
  busy,
  onRequest,
  onClearFailureHalt,
}: {
  readonly settings: LoadedRemediationSettings
  readonly busy: boolean
  readonly onRequest: (mode: GlobalRemediationMode) => void
  readonly onClearFailureHalt: () => void
}) {
  const mode = globalRemediationMode(settings)
  const [draftMode, setDraftMode] = useState<GlobalRemediationMode | null>(null)
  const selectedMode = draftMode ?? mode
  const failureHalted = settings.failureHalted
  return (
    <Panel>
      <form
        onSubmit={(event) => {
          event.preventDefault()
          if (!busy && !failureHalted && selectedMode !== mode)
            onRequest(selectedMode)
        }}
        aria-labelledby="global-remediation"
      >
        <h2 id="global-remediation" tabIndex={-1}>
          Global safety controls
        </h2>
        <p role="status">
          {failureHalted
            ? 'Automatic remediation is halted after an operation failure.'
            : mode === 'enabled'
              ? 'Automatic remediation is enabled.'
              : 'Automatic remediation is halted.'}
        </p>
        <div aria-label="Global remediation state" role="radiogroup">
          <label>
            <input
              type="radio"
              name="global-remediation-state"
              checked={selectedMode === 'enabled'}
              disabled={busy || failureHalted}
              onChange={() => setDraftMode('enabled')}
            />{' '}
            Enable automatic remediation
          </label>
          <label>
            <input
              type="radio"
              name="global-remediation-state"
              checked={selectedMode === 'halted'}
              disabled={busy || failureHalted}
              onChange={() => setDraftMode('halted')}
            />{' '}
            Halt automatic remediation
          </label>
        </div>
        <Button
          type="submit"
          disabled={busy || failureHalted || selectedMode === mode}
        >
          Save remediation state
        </Button>
        {failureHalted ? (
          <Button
            disabled={busy}
            onClick={onClearFailureHalt}
            variant="secondary"
          >
            Clear failure halt
          </Button>
        ) : null}
      </form>
    </Panel>
  )
}

export function RemediationPage() {
  const [settings, setSettings] = useState<LoadedRemediationSettings | null>(
    null,
  )
  const [loadError, setLoadError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [pendingGlobalMode, setPendingGlobalMode] =
    useState<GlobalRemediationMode | null>(null)
  const [pendingRingChange, setPendingRingChange] =
    useState<PendingRingChange | null>(null)
  const [editor, setEditor] = useState<RemediationRing | 'exclusions' | null>(
    null,
  )
  const [busy, setBusy] = useState(false)
  const pickerClient = useMemo(() => createOwnerApiClient(), [])
  const groupClient = useMemo(() => createDeviceGroupsAPI(), [])
  const [packageIdentities, setPackageIdentities] = useState<readonly string[]>(
    [],
  )
  const [groupIds, setGroupIds] = useState<readonly string[]>([])
  const [pickerOptions, setPickerOptions] = useState<
    readonly EntityPickerOption[]
  >([])
  const [pickerError, setPickerError] = useState('')
  const loadInFlight = useRef(false)
  const [thresholdError, setThresholdError] = useState<string | null>(null)
  const [ringRateErrors, setRingRateErrors] = useState<
    Partial<Record<RemediationRing, string>>
  >({})

  const load = useCallback(() => {
    if (loadInFlight.current) return Promise.resolve()
    loadInFlight.current = true
    return getRemediationSettings()
      .then(
        (loaded) => {
          setSettings(loaded)
          setLoadError(null)
        },
        () => {
          setSettings(null)
          setLoadError('Remediation settings could not be loaded.')
        },
      )
      .finally(() => {
        loadInFlight.current = false
      })
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  useEffect(() => {
    let active = true
    void loadRemediationPickerOptions(pickerClient, groupClient)
      .then((options) => {
        if (!active) return
        setPickerOptions(options)
        setPickerError('')
      })
      .catch(() => {
        if (active)
          setPickerError('Remediation exclusion options could not be loaded.')
      })
    return () => {
      active = false
    }
  }, [groupClient, pickerClient])

  const isSaveConflict = (error: unknown) =>
    error instanceof ConsoleAPIError &&
    error.cause.kind === 'http-status' &&
    error.cause.status === 409

  const failureText = (error: unknown, fallback: string) => {
    if (error instanceof ConcurrentChangeError) return error.message
    if (isSaveConflict(error))
      return 'Remediation settings changed before the save. Review the current values and try again.'
    return fallback
  }

  // After a refused save the current values are shown when they can be read;
  // when they cannot, the draft and the failure stay on the page.
  const refreshAfterFailure = async () => {
    try {
      setSettings(await getRemediationSettings())
    } catch {
      // The save failure is already shown.
    }
  }

  const globalControls = async (
    switches: Parameters<typeof saveGlobalSwitches>[1],
  ) => {
    setBusy(true)
    setNotice(null)
    try {
      await saveGlobalSwitches(globalDeps, switches)
      await load()
    } catch (error) {
      setNotice(failureText(error, 'Remediation controls could not be saved.'))
      if (isSaveConflict(error)) await refreshAfterFailure()
    } finally {
      setBusy(false)
    }
  }

  const global = async (mode: GlobalRemediationMode) => {
    await globalControls({
      enabled: mode === 'enabled',
      manualHalted: mode === 'halted',
    })
  }

  const ringUpdate = async (ring: RemediationRing, enabled: boolean) => {
    setBusy(true)
    setNotice(null)
    try {
      await saveRingEnabled(ringDeps, ring, enabled)
      await load()
    } catch (error) {
      setNotice(failureText(error, 'Ring controls could not be saved.'))
      if (isSaveConflict(error)) await refreshAfterFailure()
    } finally {
      setBusy(false)
    }
  }

  const thresholdSave = async (draft: ThresholdDraft) => {
    if (!settings) return
    setBusy(true)
    setNotice(null)
    setThresholdError(null)
    try {
      await saveThresholds(globalDeps, settings, draft)
      setNotice('Eligibility thresholds saved.')
      await load()
    } catch (error) {
      setThresholdError(
        failureText(error, 'Eligibility thresholds could not be saved.'),
      )
      await refreshAfterFailure()
    } finally {
      setBusy(false)
    }
  }

  const ringRateSave = async (ring: RemediationRing, draft: RingRateDraft) => {
    if (!settings) return
    const item = settings.items.find((entry) => entry.ring === ring)
    setBusy(true)
    setNotice(null)
    setRingRateErrors((errors) => ({ ...errors, [ring]: undefined }))
    try {
      await saveRingRate(ringDeps, ring, item ?? defaultRingRate, draft)
      setNotice(`The ${ring} ring rate limit was saved.`)
      await load()
    } catch (error) {
      setRingRateErrors((errors) => ({
        ...errors,
        [ring]: failureText(error, 'The ring rate limit could not be saved.'),
      }))
      await refreshAfterFailure()
    } finally {
      setBusy(false)
    }
  }

  const action = async (work: () => Promise<void>) => {
    setBusy(true)
    setNotice(null)
    try {
      await work()
      await load()
    } catch {
      setNotice('Remediation safety control could not be saved.')
    } finally {
      setBusy(false)
    }
  }

  const view = remediationViewState(settings, loadError)
  const editedRing = editor === 'exclusions' ? null : editor
  const editedSetting = settings?.items.find((item) => item.ring === editedRing)
  const closeEditor = () => {
    if (!busy) setEditor(null)
  }
  const pendingGlobalConfirmation =
    pendingGlobalMode === null
      ? null
      : globalRemediationConfirmationDetails(pendingGlobalMode)
  const pendingRingConfirmation =
    pendingRingChange === null
      ? null
      : ringConfirmationDetails(
          pendingRingChange.ring,
          pendingRingChange.kind,
          pendingRingChange.enabled,
        )
  return (
    <section className="console-page" aria-labelledby="remediation-heading">
      <PageHeader
        title={<span id="remediation-heading">Remediation</span>}
        description="Automatic remediation creates bounded formula upgrades only. It never creates an unattended removal operation."
      />
      <p>
        <Link className="ui-inline-link" to="/compliance/maintenance-windows">
          Manage quiet hours
        </Link>{' '}
        to defer scheduled operations and automatic remediation.
        {settings === null ? null : (
          <>
            {' '}
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() =>
                document.getElementById('global-remediation')?.focus()
              }
            >
              {settings.failureHalted
                ? 'Review failure halt'
                : 'Global safety controls'}
            </Button>
          </>
        )}
      </p>
      {view === 'loading' ? (
        <DataLoadingState label="Loading remediation settings" />
      ) : null}
      {view === 'error' && loadError !== null ? (
        <ErrorState
          title="Remediation settings could not be loaded"
          message="Nothing on the server was changed."
          action={
            <Button
              onClick={() => {
                setLoadError(null)
                void load()
              }}
            >
              Retry
            </Button>
          }
        />
      ) : null}
      {view === 'loaded' && settings !== null ? (
        <>
          {editor === null && notice !== null ? (
            <p role="alert">{notice}</p>
          ) : null}
          <RemediationRings
            items={settings.items}
            promotedRings={settings.promotedRings}
            busy={busy}
            onChange={setPendingRingChange}
            onEditRate={setEditor}
          />
          <RemediationExclusions
            packages={settings.excludedPackages}
            groupIds={settings.excludedGroupIds}
            pickerOptions={pickerOptions}
            pickerError={editor === 'exclusions' ? '' : pickerError}
            busy={busy}
            onAdd={() => setEditor('exclusions')}
          />
          <GlobalRemediationControls
            key={`${settings.globalEnabled}-${settings.manualHalted}-${settings.failureHalted}`}
            settings={settings}
            busy={busy}
            onRequest={setPendingGlobalMode}
            onClearFailureHalt={() => void action(clearFailureHalt)}
          />
          <Panel>
            <section aria-labelledby="known-exploited-remediation">
              <h2 id="known-exploited-remediation">Known-exploited priority</h2>
              <label>
                <input
                  type="checkbox"
                  disabled={busy}
                  checked={settings.remediateKnownExploited}
                  onChange={(event) =>
                    void globalControls({
                      remediateKnownExploited: event.currentTarget.checked,
                    })
                  }
                />{' '}
                Prioritise known-exploited vulnerabilities within the existing
                ring, dwell, provider, and evidence gates
              </label>
            </section>
          </Panel>
          <GlobalThresholdsEditor
            key={`${settings.minimumSeverity}-${settings.minimumConfidence}-${settings.minimumDwellSeconds}-${settings.maximumEvidenceAgeSeconds}`}
            basis={settings}
            busy={busy}
            error={thresholdError}
            onSave={(draft) => void thresholdSave(draft)}
          />
          {editedRing === null ? null : (
            <Dialog
              open
              portal
              key={`${editedRing}-${editedSetting?.revision}`}
              busy={busy}
              title={`Edit ${editedRing} rate limit`}
              onClose={closeEditor}
            >
              {notice !== null ? <p role="alert">{notice}</p> : null}
              <RingRateEditor
                key={`${editedRing}-${editedSetting?.waveLimit}-${editedSetting?.rateWindowSeconds}`}
                ring={editedRing}
                setting={editedSetting}
                busy={busy}
                error={ringRateErrors[editedRing] ?? null}
                onSave={(draft) => void ringRateSave(editedRing, draft)}
              />
            </Dialog>
          )}
          {editor === 'exclusions' ? (
            <Dialog
              open
              portal
              title="Add exclusions"
              busy={busy}
              dirty={packageIdentities.length > 0 || groupIds.length > 0}
              onClose={() => {
                setPackageIdentities([])
                setGroupIds([])
                closeEditor()
              }}
            >
              {notice !== null ? <p role="alert">{notice}</p> : null}
              {pickerError === '' ? null : <p role="alert">{pickerError}</p>}
              <EntityPicker
                id="remediation-excluded-packages"
                label="Formula packages to exclude"
                entityKind="package"
                options={pickerOptions}
                selectedIdentifiers={packageIdentities}
                onChange={setPackageIdentities}
                validateIdentifier={validatePackageIdentifier}
                disabled={busy}
                emptyMessage="No formula packages are available. Paste package identities if the package list is unavailable."
              />
              <Button
                type="button"
                disabled={busy || packageIdentities.length === 0}
                onClick={() =>
                  void action(async () => {
                    await Promise.all(
                      packageIdentities.map((identity) =>
                        setPackageExclusion(identity, true),
                      ),
                    )
                    setPackageIdentities([])
                  })
                }
              >
                Exclude selected packages
              </Button>
              <EntityPicker
                id="remediation-excluded-groups"
                label="Groups to exclude"
                entityKind="group"
                options={pickerOptions}
                selectedIdentifiers={groupIds}
                onChange={setGroupIds}
                validateIdentifier={validateUUIDIdentifier}
                disabled={busy}
                emptyMessage="No groups are available. Paste group IDs if the group list is unavailable."
              />
              {groupIds.length > 0 ? (
                <p>
                  Selected groups are excluded from future automatic remediation
                  while their devices are members. The counts above show saved
                  membership per group. Membership can overlap and a group
                  entered by ID may have unknown coverage.
                </p>
              ) : null}
              <Button
                type="button"
                disabled={busy || groupIds.length === 0}
                onClick={() =>
                  void action(async () => {
                    await Promise.all(
                      groupIds.map((groupId) =>
                        setGroupExclusion(groupId, true),
                      ),
                    )
                    setGroupIds([])
                  })
                }
              >
                Exclude selected groups
              </Button>
            </Dialog>
          ) : null}
          {pendingGlobalConfirmation === null ? null : (
            <ConfirmWithBlastRadius
              open
              title={
                pendingGlobalMode === 'halted'
                  ? 'Halt automatic remediation'
                  : 'Enable automatic remediation'
              }
              actionLabel={
                pendingGlobalMode === 'halted'
                  ? 'Halt automatic remediation'
                  : 'Enable automatic remediation'
              }
              object={pendingGlobalConfirmation.object}
              blastRadius={pendingGlobalConfirmation.blastRadius}
              impact={pendingGlobalConfirmation.impact}
              busy={busy}
              onCancel={() => setPendingGlobalMode(null)}
              onConfirm={() => {
                if (pendingGlobalMode === null) return
                const mode = pendingGlobalMode
                setPendingGlobalMode(null)
                void global(mode)
              }}
            />
          )}
          {pendingRingConfirmation === null ||
          pendingRingChange === null ? null : (
            <ConfirmWithBlastRadius
              open
              title={
                pendingRingChange.kind === 'enable'
                  ? `${pendingRingChange.enabled ? 'Enable' : 'Disable'} ${pendingRingChange.ring} ring?`
                  : `${pendingRingChange.enabled ? 'Promote to' : 'Remove promotion from'} ${pendingRingChange.ring}?`
              }
              actionLabel={
                pendingRingChange.kind === 'enable'
                  ? `${pendingRingChange.enabled ? 'Enable' : 'Disable'} ring`
                  : pendingRingChange.enabled
                    ? `Promote to ${pendingRingChange.ring}`
                    : `Remove ${pendingRingChange.ring} promotion`
              }
              object={pendingRingConfirmation.object}
              blastRadius={pendingRingConfirmation.blastRadius}
              impact={pendingRingConfirmation.impact}
              busy={busy}
              onCancel={() => setPendingRingChange(null)}
              onConfirm={() => {
                const change = pendingRingChange
                setPendingRingChange(null)
                if (change.kind === 'enable') {
                  void ringUpdate(change.ring, change.enabled)
                } else {
                  if (change.ring === 'canary') return
                  void action(() =>
                    setPromotion(
                      change.ring as 'early' | 'broad',
                      change.enabled,
                    ),
                  )
                }
              }}
            />
          )}
        </>
      ) : null}
    </section>
  )
}

export async function loadRemediationPickerOptions(
  owner: Pick<ReturnType<typeof createOwnerApiClient>, 'getFleetPackages'>,
  groups: Pick<DeviceGroupsAPI, 'list'>,
): Promise<readonly EntityPickerOption[]> {
  const [formulae, groupRecords] = await Promise.all([
    owner.getFleetPackages('formula'),
    loadAllRemediationGroups(groups),
  ])
  const groupOptions = groupRecords.map((group) => ({
    kind: 'group' as const,
    identifier: group.id,
    name: group.name,
    memberCount: group.endpointCount,
    context: `Revision ${group.currentRevision}`,
  }))
  return [
    ...formulae.items.map((item) => ({
      kind: 'package' as const,
      identifier: item.identity,
      identity: item.identity,
      packageKind: item.kind,
      context: `${item.devicesInstalled} device${
        item.devicesInstalled === 1 ? '' : 's'
      }`,
    })),
    ...groupOptions,
  ]
}

async function loadAllRemediationGroups(groups: Pick<DeviceGroupsAPI, 'list'>) {
  const records = []
  let cursor: string | null = null
  do {
    const page = await groups.list(cursor === null ? undefined : { cursor })
    records.push(...page.items)
    cursor = page.nextCursor
  } while (cursor !== null)
  return records
}

function validatePackageIdentifier(identifier: string): string | null {
  return identifier.trim() === '' ? 'Enter a package identity.' : null
}
