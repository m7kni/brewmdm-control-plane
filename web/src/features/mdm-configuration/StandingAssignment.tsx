import { NativeSelect } from '@m7kni/ui'
import { useRef, useState } from 'react'
import { Link } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, CreateDialog, Field } from '../../components'
import {
  createStandingDeclarationAssignment,
  createStandingProfileAssignment,
  previewStandingMobileProfile,
  type StandingMobileProfilePreview,
} from '../mdm-profiles/mdm-profiles-api'
import { useGroupDirectory } from '../library-assignments/use-group-directory'
import { toConsoleAPIError } from '../../lib/console-api-error'
import { GroupSettingOverlapNotice } from './SettingOverlapNotice'
import type { StandingPlatform } from './builder-client'

const platformLabels: Readonly<Record<StandingPlatform, string>> = {
  supported: 'All supported platforms',
  macos: 'Mac only',
  ios: 'All devices (iPhone and iPad)',
  tvos: 'Apple TV',
  watchos: 'Apple Watch',
  visionos: 'Apple Vision',
}

const profileScopes = ['supported', 'macos', 'ios'] as const
const declarationScopes = [
  ...profileScopes,
  'tvos',
  'watchos',
  'visionos',
] as const

function scopeLabel(platform: StandingPlatform, isDeclaration: boolean) {
  return platform === 'supported' && !isDeclaration
    ? 'All supported Mac, iPhone and iPad devices'
    : platformLabels[platform]
}

// The server's fixed causes for a declaration it will not assign to all
// devices. A saved declaration is never changed by the refusal.
const standingRefusalText: Readonly<Record<string, string>> = {
  'standing-archived':
    'This declaration is archived. Restore it, then try again.',
  'standing-not-operator':
    'Only declarations you wrote can be assigned to all devices. This one is owned by the server.',
  'standing-update-deadline':
    'Software update deadlines need your acknowledgement for each target, so they cannot be assigned to all devices.',
  'standing-protected-values':
    'This declaration carries protected values, which need their own authority for each target.',
  'standing-server-owned':
    'This declaration is managed by the server, packages or routes, so it cannot be assigned to all devices.',
  'standing-update-source':
    'This declaration is the source of a managed software update and cannot be assigned to all devices.',
  'standing-unreadable-payload':
    "This declaration's payload cannot be read. Save a corrected revision, then try again.",
  'standing-beta-programme':
    'This declaration enrols devices in a non-public beta programme, so it cannot be assigned to all devices.',
  'standing-status-subscription':
    'This declaration subscribes to device status, which is managed separately, so it cannot be assigned to all devices.',
  'standing-profile-route':
    'This declaration refers to profile route configuration, so it cannot be assigned to all devices.',
}

// Why the server refused, in words, when it said; otherwise null.
export function standingRefusalMessage(error: unknown): string | null {
  const cause = toConsoleAPIError(error)?.cause
  if (cause?.kind !== 'http-status' || cause.status !== 422) return null
  return cause.detail !== null &&
    Object.hasOwn(standingRefusalText, cause.detail)
    ? standingRefusalText[cause.detail]
    : null
}

// Assigns a saved profile or native declaration to every device, now and as
// devices enrol later. A declaration follows its current revision and takes
// exclusion groups on any platform choice; a profile pins the saved revision
// and previews an iPhone and iPad audience before it saves.
export function StandingAssignment({
  kind,
  itemId,
  name,
  platforms,
  nonMacOnly = false,
  readOnly = false,
  onSaved,
}: {
  readonly kind: 'profile' | 'declaration'
  readonly itemId: string
  readonly name: string
  readonly platforms: readonly StandingPlatform[]
  readonly nonMacOnly?: boolean
  readonly readOnly?: boolean
  readonly onSaved: () => void
}) {
  const isDeclaration = kind === 'declaration'
  const { hasCapability } = useCapabilities()
  const [open, setOpen] = useState(false)
  const [audience, setAudience] = useState('')
  const [exclusions, setExclusions] = useState<readonly string[]>([])
  const [preview, setPreview] = useState<StandingMobileProfilePreview>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  const [saved, setSaved] = useState<{
    assignmentId: string
    revision: number
    platform: StandingPlatform
  }>()
  const key = useRef<string>(undefined)
  const editable = !readOnly && hasCapability('operations.create')
  const activePlatforms = new Set(platforms)
  if (saved !== undefined) activePlatforms.add(saved.platform)
  const scopes = isDeclaration ? declarationScopes : profileScopes
  const available = scopes.filter(
    (platform) =>
      (!nonMacOnly || (platform !== 'supported' && platform !== 'macos')) &&
      !activePlatforms.has('supported') &&
      !activePlatforms.has(platform) &&
      (platform !== 'supported' || activePlatforms.size === 0),
  )
  const selected = available.find((platform) => platform === audience)

  const needsPreview = !isDeclaration && audience === 'ios'
  const showExclusions = isDeclaration ? audience !== '' : audience === 'ios'
  const resetPreview = () => {
    key.current = undefined
    setPreview(undefined)
    setError(undefined)
  }
  const readPreview = async () => {
    if (busy || isDeclaration || audience !== 'ios') return
    resetPreview()
    setBusy(true)
    try {
      setPreview(await previewStandingMobileProfile(itemId, exclusions))
    } catch {
      setError(
        'Could not preview eligible devices. Check the profile and excluded groups, then try again.',
      )
    } finally {
      setBusy(false)
    }
  }
  const submit = async () => {
    if (
      busy ||
      (needsPreview && preview === undefined) ||
      !editable ||
      selected === undefined
    )
      return
    const platform = selected === 'supported' ? undefined : selected
    const idempotencyKey = (key.current ??= crypto.randomUUID())
    setError(undefined)
    setBusy(true)
    try {
      const receipt = isDeclaration
        ? await createStandingDeclarationAssignment(
            itemId,
            name,
            platform,
            idempotencyKey,
            exclusions,
          )
        : platform === undefined || platform === 'macos' || platform === 'ios'
          ? await createStandingProfileAssignment(
              itemId,
              name,
              platform,
              idempotencyKey,
              exclusions,
            )
          : undefined
      if (receipt === undefined) return
      setSaved({ ...receipt, platform: selected })
      resetPreview()
      setAudience('')
      setExclusions([])
      setOpen(false)
      onSaved()
    } catch (failure) {
      setError(
        standingRefusalMessage(failure) ??
          'Could not save the standing assignment. Try again, or check the profile and your permissions.',
      )
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <div>
        <label className="flex items-center gap-2">
          <input
            type="checkbox"
            checked={activePlatforms.size > 0}
            disabled={!editable}
            onChange={() => setOpen(true)}
          />
          {nonMacOnly ? 'Other platforms' : 'All devices'}
        </label>
        {activePlatforms.size > 0 ? (
          <p className="m-0 text-sm text-ink-muted">
            Standing scope:{' '}
            {Array.from(activePlatforms, (platform) =>
              scopeLabel(platform, isDeclaration),
            ).join(', ')}
            . Standing targets are not removed by unticking groups.
          </p>
        ) : null}
        {saved === undefined ? null : (
          <>
            <p role="status">
              Standing assignment <code>{saved.assignmentId}</code> saved,
              revision {saved.revision}. Devices are evaluated separately.
            </p>
            <GroupSettingOverlapNotice
              query={{ layerAssignmentId: saved.assignmentId }}
              standingFleet
            />
          </>
        )}
      </div>
      <CreateDialog
        open={open && !readOnly}
        title="Assign to all devices"
        description={
          isDeclaration
            ? "Create a standing assignment for this declaration. It follows the declaration's current revision and covers eligible devices now and as they enrol later. A device or group assignment of the same declaration takes precedence."
            : 'Create a standing assignment for this saved profile revision. It covers eligible devices now and as they enrol later. It does not change the frozen targets of an existing publication.'
        }
        submitLabel="Save standing assignment"
        submitDisabled={
          busy ||
          selected === undefined ||
          (needsPreview && preview === undefined)
        }
        busy={busy}
        error={error}
        dirty={audience !== '' || exclusions.length > 0}
        onSubmit={submit}
        onClose={() => {
          if (busy) return
          setOpen(false)
          resetPreview()
          setAudience('')
          setExclusions([])
        }}
      >
        <p className="text-sm text-ink-muted">
          To preview and publish a Mac cohort instead, use{' '}
          <Link className="ui-inline-link" to="/devices/groups/assignments">
            Group assignments
          </Link>
          .
        </p>
        {available.length === 0 ? (
          <p>
            {nonMacOnly
              ? 'All other platform scopes are already assigned.'
              : 'All supported platforms are covered.'}{' '}
            Withdraw from all targets removes every assignment for this item.
          </p>
        ) : (
          <Field id="standing-profile-platform" label="Eligible platforms">
            <NativeSelect
              value={audience}
              disabled={busy}
              onChange={(event) => {
                resetPreview()
                setExclusions([])
                setAudience(event.target.value)
              }}
            >
              <option value="">Choose platforms</option>
              {available.map((platform) => (
                <option key={platform} value={platform}>
                  {scopeLabel(platform, isDeclaration)}
                </option>
              ))}
            </NativeSelect>
          </Field>
        )}
        {showExclusions ? (
          <>
            {hasCapability('device-groups.read') ? (
              <ExcludedGroups
                selected={exclusions}
                busy={busy}
                onChange={(ids) => {
                  resetPreview()
                  setExclusions(ids)
                }}
              />
            ) : (
              <p>
                Group exclusions are unavailable without permission to read
                device groups.
              </p>
            )}
            {isDeclaration ? null : (
              <Button
                variant="secondary"
                disabled={busy}
                onClick={() => void readPreview()}
              >
                Preview targets
              </Button>
            )}
            {preview === undefined ? null : (
              <p role="status">
                {preview.eligible} eligible now, {preview.excluded} in excluded
                groups. This is a target count, not delivery evidence. Device
                exceptions still take precedence.
              </p>
            )}
          </>
        ) : null}
      </CreateDialog>
    </>
  )
}

function ExcludedGroups({
  selected,
  busy,
  onChange,
}: {
  readonly selected: readonly string[]
  readonly busy: boolean
  readonly onChange: (ids: readonly string[]) => void
}) {
  const state = useGroupDirectory()
  return (
    <fieldset disabled={busy}>
      <legend>Excluded groups</legend>
      {state.kind === 'loading' ? <p role="status">Loading groups.</p> : null}
      {state.kind === 'failed' ? (
        <p role="alert">
          Groups could not be loaded. Reopen the dialog to try again.
        </p>
      ) : null}
      {state.kind === 'loaded' ? (
        <>
          {state.directory.groups.length === 0 ? (
            <p>No device groups are available.</p>
          ) : null}
          {state.directory.groups.map((group) => (
            <label key={group.id} className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={selected.includes(group.id)}
                onChange={(event) =>
                  onChange(
                    event.target.checked
                      ? [...selected, group.id]
                      : selected.filter((id) => id !== group.id),
                  )
                }
              />
              {group.name}
            </label>
          ))}
          {state.directory.complete ? null : (
            <p role="status">
              The group list is incomplete. Only the groups shown can be
              selected.
            </p>
          )}
        </>
      ) : null}
    </fieldset>
  )
}
