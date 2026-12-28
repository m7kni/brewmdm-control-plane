import { NativeSelect } from '@m7kni/ui'
import { useState } from 'react'
import { AppAutoPatchAssignments } from './AppAutoPatchAssignments'
import { AppAutoPatchDefinitions } from './AppAutoPatchDefinitions'
import { Link } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Button,
  FactList,
  Field,
  Panel,
  Table,
  Timestamp,
} from '../../components'
import {
  AppAutoPatchTitlePicker,
  type PreviewTitleChoice,
} from './AppAutoPatchTitlePicker'
import { useGroupDirectory } from '../library-assignments/use-group-directory'
import {
  appAutoPatchRolloutKey,
  settingHref,
} from '../runtime-settings/runtime-settings-model'
import {
  appAutoPatchBounds,
  appAutoPatchPreviewRelease,
  PatcherRefusal,
  type AppAutoPatchPreview,
  type AppAutoPatchSettings,
  type ThirdPartyPatcherApi,
} from './third-party-patcher-api'

export function AppAutoPatchPreviewPanel({
  api,
  maximumTitles,
}: {
  readonly api: ThirdPartyPatcherApi
  readonly maximumTitles?: number
}) {
  const { hasCapability, hasFleetCapability } = useCapabilities()
  const canReadTitles = hasCapability('fleet.read')
  const canReadTargets = hasCapability('device-groups.read') && canReadTitles
  const [titles, setTitles] = useState<readonly PreviewTitleChoice[]>([])
  const [groupId, setGroupId] = useState('')
  const [groupName, setGroupName] = useState('')
  const [ignoreExternalDrives, setIgnoreExternalDrives] = useState(false)
  const [deferral, setDeferral] = useState('')
  const [deadline, setDeadline] = useState('')
  const [notices, setNotices] = useState('')
  const [updateWithoutLogin, setUpdateWithoutLogin] = useState(false)
  const deferralError = rangeError(deferral, 'deferralMinutes', 'minutes')
  const deadlineError = rangeError(deadline, 'deadlineDays', 'days')
  const [result, setPreview] = useState<AppAutoPatchPreview | null>(null)
  const preview =
    result !== null &&
    (canReadTargets || result.scope === null) &&
    (canReadTitles || result.titles.length === 0)
      ? result
      : null
  const [failure, setFailure] = useState('')
  const [pending, setPending] = useState(false)

  const changed = () => {
    setPreview(null)
    setFailure('')
  }
  const generate = async () => {
    if (deferralError !== undefined || deadlineError !== undefined) return
    const settings: AppAutoPatchSettings = {
      ...(deferral === '' ? {} : { deferralMinutes: Number(deferral) }),
      ...(deadline === '' ? {} : { deadlineDays: Number(deadline) }),
      ...(notices === '' ? {} : { notifications: notices === 'on' }),
      ...(updateWithoutLogin ? { updateWithoutLogin: true } : {}),
    }
    setPending(true)
    setFailure('')
    setPreview(null)
    try {
      setPreview(
        await api.previewAppAutoPatch(
          ignoreExternalDrives,
          canReadTargets && groupId !== '' ? groupId : undefined,
          canReadTitles && maximumTitles !== undefined
            ? titles.map(({ itemId, patcherLabel }) => ({
                itemId,
                patcherLabel,
              }))
            : undefined,
          settings,
        ),
      )
    } catch (error) {
      setFailure(
        error instanceof PatcherRefusal
          ? error.issues.map(({ message }) => message).join(' ')
          : 'Could not generate the preview. Try again.',
      )
    } finally {
      setPending(false)
    }
  }

  return (
    <section
      aria-labelledby="app-auto-patch-title"
      className="flex flex-col gap-3"
    >
      <h2 id="app-auto-patch-title" className="ui-panel__title">
        App Auto-Patch
      </h2>
      <p>
        These are the live controls. Assignments here decide which Macs get App
        Auto-Patch while rollout is on.
      </p>
      <Panel as="div">
        <div className="flex flex-col gap-3">
          <h3>Preview</h3>
          <p>
            Review settings for {appAutoPatchPreviewRelease} and preview an
            optional group of Macs. Previewing does not save or apply anything.
          </p>
          <p>
            The rollout setting assigns no Mac by itself. While it is on,
            BrewMDM sends App Auto-Patch to the Macs assigned below.
          </p>
          {hasCapability('governance.read') ? (
            <div>
              <Button
                href={settingHref(appAutoPatchRolloutKey)}
                variant="secondary"
              >
                App Auto-Patch rollout setting
              </Button>
            </div>
          ) : null}
          {canReadTargets ? (
            <TargetGroupField
              value={groupId}
              disabled={pending}
              onChange={(id, name) => {
                setGroupId(id)
                setGroupName(name)
                setPreview(null)
                setFailure('')
              }}
            />
          ) : (
            <p>
              Previewing a group needs permission to read device groups and the
              fleet.
            </p>
          )}
          {canReadTitles && maximumTitles !== undefined ? (
            <AppAutoPatchTitlePicker
              maximum={maximumTitles}
              selected={titles}
              disabled={pending}
              onChange={(selection) => {
                setTitles(selection)
                setPreview(null)
                setFailure('')
              }}
            />
          ) : null}
          <Field
            id="app-auto-patch-ignore-external-drives"
            label="Ignore apps on external drives"
            hint="Exclude apps on volumes other than the boot volume from discovery."
          >
            <NativeSelect
              value={ignoreExternalDrives ? 'on' : 'off'}
              disabled={pending}
              onChange={(event) => {
                setIgnoreExternalDrives(event.currentTarget.value === 'on')
                setPreview(null)
                setFailure('')
              }}
            >
              <option value="off">Off</option>
              <option value="on">On</option>
            </NativeSelect>
          </Field>
          <Field
            id="app-auto-patch-deferral"
            label="Longest deferral (minutes)"
            hint={`How long a user can put an update off each time. The menu also offers 60, 120 and 240 minutes when they are shorter. Empty keeps App Auto-Patch's own menu, up to 240. From ${appAutoPatchBounds.deferralMinutes.minimum} to ${appAutoPatchBounds.deferralMinutes.maximum}.`}
            error={deferralError}
          >
            <input
              inputMode="numeric"
              value={deferral}
              disabled={pending}
              onChange={(event) => {
                setDeferral(event.currentTarget.value.trim())
                changed()
              }}
            />
          </Field>
          <Field
            id="app-auto-patch-deadline"
            label="Install deadline (days)"
            hint={`Days into the patch cycle after which updates install, whatever the user chose. An open app is then closed and can lose unsaved work. Setting this makes patch cycles weekly instead of daily. Empty sets no deadline. From ${appAutoPatchBounds.deadlineDays.minimum} to ${appAutoPatchBounds.deadlineDays.maximum}.`}
            error={deadlineError}
          >
            <input
              inputMode="numeric"
              value={deadline}
              disabled={pending}
              onChange={(event) => {
                setDeadline(event.currentTarget.value.trim())
                changed()
              }}
            />
          </Field>
          <Field
            id="app-auto-patch-notifications"
            label="App Auto-Patch notifications"
            hint="Notices about available updates and background updates. Reminders before a deadline and prompts to defer still appear."
          >
            <NativeSelect
              value={notices}
              disabled={pending}
              onChange={(event) => {
                setNotices(event.currentTarget.value)
                changed()
              }}
            >
              <option value="">App Auto-Patch default (shown)</option>
              <option value="on">Show</option>
              <option value="off">Hide</option>
            </NativeSelect>
          </Field>
          <Field
            id="app-auto-patch-update-without-login"
            label="Update closed apps when nobody is signed in"
            hint="App Auto-Patch's helper can check for updates at the login window. With this off, the App Auto-Patch app must be running."
          >
            <NativeSelect
              value={updateWithoutLogin ? 'on' : 'off'}
              disabled={pending}
              onChange={(event) => {
                setUpdateWithoutLogin(event.currentTarget.value === 'on')
                changed()
              }}
            >
              <option value="off">Off</option>
              <option value="on">On</option>
            </NativeSelect>
          </Field>
          <div>
            <Button
              variant="secondary"
              disabled={
                pending ||
                deferralError !== undefined ||
                deadlineError !== undefined
              }
              onClick={() => void generate()}
            >
              {pending ? 'Generating preview' : 'Generate preview'}
            </Button>
          </div>
          {failure === '' ? null : <p role="alert">{failure}</p>}
          {preview === null ? null : (
            <p>
              <strong>{preview.replacementNotice}</strong>
            </p>
          )}
          {preview === null ? null : (
            <div>
              <p>
                The preferences also approve App Auto-Patch on the Mac. The
                approvals arrive before the app and are removed with it.
              </p>
              <ul>
                {preview.approvals.map((approval) => (
                  <li key={approval}>{approval}</li>
                ))}
              </ul>
            </div>
          )}
          {preview === null || preview.titlePreferencesSha256 === '' ? null : (
            <p>
              They also lock App Auto-Patch's own settings, so a user cannot add
              titles or change how updates run. A user can still put an update
              off when asked.
            </p>
          )}
          {preview === null ? null : (
            <FactList
              label="App Auto-Patch preview details"
              items={[
                {
                  key: 'domain',
                  label: 'Preference domain',
                  value: preview.preferences.domain,
                },
                {
                  key: 'setting',
                  label: 'IgnoreExternalDrives (boolean)',
                  value: preview.ignoreExternalDrives ? 'On' : 'Off',
                },
                {
                  key: 'deferral',
                  label: 'Longest deferral',
                  value:
                    preview.settings.deferralMinutes === undefined
                      ? 'App Auto-Patch default (240 minutes)'
                      : `${preview.settings.deferralMinutes} minutes`,
                },
                {
                  key: 'deadline',
                  label: 'Deadline',
                  value:
                    preview.settings.deadlineDays === undefined
                      ? 'None'
                      : `${preview.settings.deadlineDays} days into a weekly cycle`,
                },
                {
                  key: 'notifications',
                  label: 'Notifications',
                  value:
                    preview.settings.notifications === undefined
                      ? 'App Auto-Patch default (shown)'
                      : preview.settings.notifications
                        ? 'Shown'
                        : 'Hidden',
                },
                {
                  key: 'updateWithoutLogin',
                  label: 'Closed app updates',
                  value: preview.settings.updateWithoutLogin
                    ? 'Even when nobody is signed in'
                    : 'While App Auto-Patch is running',
                },
                {
                  key: 'titles',
                  label: 'Titles updated once App Auto-Patch is installed',
                  value:
                    preview.titlePreferencesSha256 === ''
                      ? 'None'
                      : preview.titles
                          .map((title) => title.displayName)
                          .join(', '),
                },
                {
                  key: 'installer',
                  label: 'Pinned installer SHA-256 (not approved for delivery)',
                  value: <code>{preview.installerSha256}</code>,
                },
                {
                  key: 'preferences-digest',
                  label: 'Preferences SHA-256',
                  value: <code>{preview.preferences.sha256}</code>,
                },
                ...(preview.titlePreferencesSha256 === ''
                  ? []
                  : [
                      {
                        key: 'title-preferences-digest',
                        label: 'Title preferences SHA-256',
                        value: <code>{preview.titlePreferencesSha256}</code>,
                      },
                    ]),
                {
                  key: 'content-digest',
                  label: 'Content SHA-256',
                  value: <code>{preview.contentSha256}</code>,
                },
              ]}
            />
          )}
          {preview === null ? null : (
            <p>
              The content digest identifies the pinned release and installer,
              both sets of preferences, the notice about version 3.x and checked
              title identities and modes. It excludes the device roster and
              display names. The preview records no consent to deploy.
            </p>
          )}
          <p>
            Other preferences are not reviewed for this preview and are omitted.
          </p>
        </div>
      </Panel>
      {preview === null ? null : <TargetPreview scope={preview.scope} />}
      {preview === null || preview.titles.length === 0 ? null : (
        <Panel as="div">
          <Table
            caption="Checked catalogue titles"
            rows={preview.titles}
            rowKey={({ itemId }) => itemId}
            columns={[
              {
                key: 'displayName',
                header: 'Title',
                render: (row) => row.displayName,
              },
              {
                key: 'patcherLabel',
                header: 'Label',
                render: (row) => row.patcherLabel,
              },
              {
                key: 'targetBundleIdentifier',
                header: 'Bundle ID',
                render: (row) => row.targetBundleIdentifier,
              },
              {
                key: 'publisherTeamId',
                header: 'Publisher team',
                render: (row) => row.publisherTeamId,
              },
              { key: 'install', header: 'Mode', render: () => 'Update only' },
            ]}
          />
        </Panel>
      )}
      {canReadTitles ? (
        <AppAutoPatchDefinitions
          canChange={hasFleetCapability('software.manage')}
        />
      ) : null}
      {canReadTargets ? (
        <AppAutoPatchAssignments
          api={api}
          preview={preview}
          groupName={groupName}
          canChange={hasCapability('governance.mutate')}
        />
      ) : null}
      <Panel as="div">
        <div className="flex flex-col gap-3">
          <h3>Effective timing on macOS</h3>
          <p>
            There are no device timing observations for this preview. Generating
            it or publishing a previous patcher profile does not measure timing
            on a Mac.
          </p>
          <FactList
            label="Effective timing on macOS"
            unavailable="Not observed"
            items={[
              { label: 'Deferral prompt timeout', value: null },
              { label: 'Quiet mode', value: null },
              { label: 'Hard deadline', value: null },
            ]}
          />
        </div>
      </Panel>
    </section>
  )
}

function rangeError(
  value: string,
  key: keyof typeof appAutoPatchBounds,
  unit: string,
): string | undefined {
  const { minimum, maximum } = appAutoPatchBounds[key]
  return value === '' ||
    (/^[0-9]+$/u.test(value) &&
      Number(value) >= minimum &&
      Number(value) <= maximum)
    ? undefined
    : `Enter a whole number from ${minimum} to ${maximum} ${unit}, or leave this empty.`
}

function TargetGroupField({
  value,
  disabled,
  onChange,
}: {
  readonly value: string
  readonly disabled: boolean
  readonly onChange: (value: string, name: string) => void
}) {
  const state = useGroupDirectory()
  return (
    <Field
      id="app-auto-patch-target-group"
      label="Proposed device group"
      hint={
        state.kind === 'loaded' && !state.directory.complete
          ? 'Only part of the group directory loaded. The preview uses only the group selected here.'
          : 'Choose one group, or leave it empty to preview preferences without Macs.'
      }
      error={
        state.kind === 'failed'
          ? 'Could not read groups. No group is selected.'
          : undefined
      }
    >
      <NativeSelect
        value={value}
        disabled={disabled || state.kind !== 'loaded'}
        onChange={(event) => {
          const id = event.currentTarget.value
          const chosen =
            state.kind === 'loaded'
              ? state.directory.groups.find((group) => group.id === id)
              : undefined
          onChange(id, chosen?.name ?? '')
        }}
      >
        <option value="">
          {state.kind === 'loading' ? 'Loading device groups' : 'No group'}
        </option>
        {state.kind !== 'loaded'
          ? null
          : state.directory.groups.map((group) => (
              <option key={group.id} value={group.id}>
                {group.name}
              </option>
            ))}
      </NativeSelect>
    </Field>
  )
}

function TargetPreview({
  scope,
}: {
  readonly scope: AppAutoPatchPreview['scope']
}) {
  return (
    <Panel as="div">
      <div className="flex flex-col gap-3">
        <h3>Proposed targets</h3>
        {scope === null ? (
          <p>No group selected. No Macs targeted.</p>
        ) : (
          <>
            <p>
              Active Mac enrolments in group revision {scope.revision}, read{' '}
              <Timestamp value={{ kind: 'rfc3339', value: scope.asOf }} />. This
              is a snapshot of group membership, not approval to deliver.
            </p>
            {scope.macs.length === 0 ? (
              <p>No active Mac enrolments in this group.</p>
            ) : (
              <Table
                caption="Macs in the proposed group"
                rows={scope.macs}
                rowKey={({ enrolmentId }) => enrolmentId}
                columns={[
                  {
                    key: 'deviceName',
                    header: 'Mac enrolment',
                    render: ({ enrolmentId, deviceName }) => (
                      <Link to={`/devices/enrolments/${enrolmentId}`}>
                        {deviceName || enrolmentId}
                      </Link>
                    ),
                  },
                ]}
              />
            )}
          </>
        )}
      </div>
    </Panel>
  )
}
