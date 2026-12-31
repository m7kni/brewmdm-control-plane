import { useState } from 'react'
import { Link } from 'react-router'

import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Button,
  CreateDialog,
  FactList,
  Panel,
  QueryBoundary,
  Table,
  Timestamp,
  type TableColumn,
} from '../../components'
import { SavedGroupPicker } from '../../components/saved-group-picker'
import { useBusyOverlay } from '../../components/unsaved-changes'
import { useConsoleQuery } from '../../lib/use-console-query'
import { addDeviceHref } from '../add-device/add-device'
import {
  createDeviceGroupsAPI,
  type DeviceGroup,
} from '../fleet/device-groups-api'
import {
  runtimeSettingWriteCapability,
  settingHref,
} from '../runtime-settings/runtime-settings-model'
import {
  agentRolloutDeliveryStatus,
  agentRolloutRetryFailureMessage,
  agentRolloutSaveFailureMessage,
  agentRolloutUnusedTokenReason,
  createAgentRolloutApi,
  type AgentRollout,
  type AgentRolloutDelivery,
  type AgentRolloutDeliveryPage,
} from './agent-rollout-api'
import { enrolmentPath, groupDetailPath } from './group-model'

const defaultApi = createAgentRolloutApi()

// The Settings row where an administrator approves the Homebrew installer the server
// needs before it installs the agent on a Mac that lacks it.
const homebrewInstallerSetting = 'mdm.homebrewInstaller.pin'

// Enough pages for any fleet this console serves; a longer list stops here
// rather than looping on a server that keeps returning a cursor.
const groupPageLimit = 50

/** New agents can only be added to a static group. */
async function listStaticGroups(): Promise<readonly DeviceGroup[]> {
  const api = createDeviceGroupsAPI()
  const groups: DeviceGroup[] = []
  let cursor: string | undefined
  for (let page = 0; page < groupPageLimit; page += 1) {
    const result = await api.list(cursor === undefined ? {} : { cursor })
    groups.push(...result.items)
    if (result.nextCursor === null) break
    cursor = result.nextCursor
  }
  return groups.filter((group) => group.kind === 'static')
}

/**
 * A group's automatic agent rollout: one switch that has the server install
 * the BrewMDM agent on the group's Macs and enrol it, and the group each new
 * agent joins. Anyone who can read the group sees it; an Owner changes it.
 */
export function AgentRolloutPanel({
  groupId,
  linuxOnly,
}: {
  readonly groupId: string
  readonly linuxOnly: boolean
}) {
  const { administrativeAuthority, hasCapability } = useCapabilities()
  const canApproveInstaller =
    hasCapability('governance.read') &&
    hasCapability(runtimeSettingWriteCapability(homebrewInstallerSetting))
  const { state, reload } = useConsoleQuery<AgentRollout>({
    key: `agent-rollout:${groupId}`,
    load: (signal) => defaultApi.read(groupId, signal),
    missing: 'The automatic agent rollout setting',
  })
  const [editing, setEditing] = useState(false)
  // Keep an existing rollout visible so the owner can turn it off.
  if (linuxOnly && state.status === 'ready' && !state.data.enabled && !editing)
    return (
      <p>
        Automatic agent rollout and companion messages are unavailable for Linux
        devices.
      </p>
    )
  return (
    <Panel>
      <h2>Automatic agent rollout</h2>
      <p>
        Installs the BrewMDM agent on the Macs in this group and enrols it, with
        no enrolment token to hand out. Each new agent joins the group chosen
        here.
      </p>
      <QueryBoundary
        state={state}
        subject="automatic agent rollout"
        capability="device-groups.read"
        onRetry={reload}
        empty={{ when: () => false, view: null }}
      >
        {(rollout) => (
          <>
            <FactList
              label="Automatic agent rollout"
              items={[
                { label: 'Status', value: rollout.enabled ? 'On' : 'Off' },
                {
                  label: 'New agents join',
                  value:
                    rollout.targetGroupId === null ? (
                      'No group chosen'
                    ) : (
                      <Link to={groupDetailPath(rollout.targetGroupId)}>
                        {rollout.targetGroupName}
                      </Link>
                    ),
                },
                {
                  label: 'Installing the agent',
                  value: rollout.install.homebrewInstallerApproved ? (
                    'Ready. A Homebrew installer is approved, so a supervised Mac without the agent gets Homebrew and then the agent.'
                  ) : (
                    <>
                      Not ready. The server needs an approved Homebrew
                      installer.{' '}
                      {canApproveInstaller ? (
                        <Link to={settingHref(homebrewInstallerSetting)}>
                          Approve one in Settings
                        </Link>
                      ) : (
                        'Ask an Owner or Admin to approve one in Settings.'
                      )}
                    </>
                  ),
                },
                {
                  label: 'Last changed',
                  value:
                    rollout.updatedAt === null ? (
                      'Never'
                    ) : (
                      <Timestamp
                        value={{ kind: 'rfc3339', value: rollout.updatedAt }}
                      />
                    ),
                },
              ]}
            />
            {administrativeAuthority ? (
              <Button
                variant="outline"
                size="sm"
                onClick={() => setEditing(true)}
              >
                Change automatic agent rollout
              </Button>
            ) : (
              <p>Only an Owner or Admin can change automatic agent rollout.</p>
            )}
            {editing ? (
              <AgentRolloutDialog
                rollout={rollout}
                onClose={() => setEditing(false)}
                onSaved={() => {
                  setEditing(false)
                  reload()
                }}
              />
            ) : null}
            <AgentRolloutDeliveries
              key={groupId}
              groupId={groupId}
              canRetry={administrativeAuthority && rollout.enabled}
            />
          </>
        )}
      </QueryBoundary>
    </Panel>
  )
}

/** The automatic enrolments this group's setting started, newest first. */
function AgentRolloutDeliveries({
  groupId,
  canRetry,
}: {
  readonly groupId: string
  readonly canRetry: boolean
}) {
  const { hasCapability } = useCapabilities()
  const canOpenDevices = hasCapability('fleet.read')
  const canApproveDevices = hasCapability('device.approve')
  const [cursors, setCursors] = useState<readonly string[]>([])
  const cursor = cursors.at(-1)
  const { state, reload } = useConsoleQuery<AgentRolloutDeliveryPage>({
    key: `agent-rollout-deliveries:${groupId}:${cursor ?? ''}`,
    load: (signal) => defaultApi.deliveries(groupId, signal, cursor),
    missing: 'Automatic enrolments',
    count: (page) => page.items.length,
  })
  const [retrying, setRetrying] = useState<string | null>(null)
  useBusyOverlay(retrying !== null)
  const [errorMessage, setErrorMessage] = useState('')
  const retry = async (enrolmentId: string) => {
    setRetrying(enrolmentId)
    setErrorMessage('')
    try {
      await defaultApi.retry(enrolmentId)
      reload()
    } catch (error) {
      setErrorMessage(agentRolloutRetryFailureMessage(error))
    } finally {
      setRetrying(null)
    }
  }
  const columns: readonly TableColumn<AgentRolloutDelivery>[] = [
    {
      key: 'deviceName',
      header: 'Mac',
      render: (row) => {
        const name = row.deviceName ?? 'MDM device'
        return canOpenDevices ? (
          <Link to={enrolmentPath(row.enrolmentId)}>{name}</Link>
        ) : (
          name
        )
      },
    },
    {
      key: 'state',
      header: 'Status',
      render: (row) => {
        const unused = agentRolloutUnusedTokenReason(row)
        return (
          <>
            {agentRolloutDeliveryStatus(row)}
            {unused === null ? null : (
              <>
                <p>{unused.cause}</p>
                <p>
                  {unused.remedy}
                  {canApproveDevices ? (
                    <>
                      {' '}
                      <Link
                        to={addDeviceHref({
                          platform: 'mac',
                          method: 'agent',
                        })}
                      >
                        Review waiting requests
                      </Link>
                    </>
                  ) : null}
                </p>
              </>
            )}
          </>
        )
      },
    },
    { key: 'attempt', header: 'Attempt', render: (row) => row.attempt },
    {
      key: 'createdAt',
      header: 'Last change',
      render: (row) => (
        <Timestamp
          value={{ kind: 'rfc3339', value: row.settledAt ?? row.createdAt }}
        />
      ),
    },
    {
      key: 'retryAvailable',
      header: 'Actions',
      render: (row) =>
        canRetry && row.retryAvailable ? (
          <Button
            variant="outline"
            size="sm"
            disabled={retrying !== null}
            onClick={() => void retry(row.enrolmentId)}
          >
            {retrying === row.enrolmentId ? 'Starting…' : 'Try again'}
          </Button>
        ) : null,
    },
  ]
  return (
    <>
      <h3>Automatic enrolments</h3>
      {errorMessage === '' ? null : <p role="alert">{errorMessage}</p>}
      <QueryBoundary
        state={state}
        subject="automatic enrolments"
        capability="device-groups.read"
        onRetry={reload}
        empty={{
          when: (page) => page.items.length === 0 && cursor === undefined,
          view: (
            <p>
              None yet. Enrolment starts within a few minutes of a Mac in this
              group reporting the agent installed, while this setting is on.
            </p>
          ),
        }}
      >
        {(page) => (
          <>
            <Table
              caption="Automatic agent enrolments"
              columns={columns}
              rows={page.items}
              rowKey={(row) => row.id}
            />
            {page.nextCursor === null ? null : (
              <Button
                variant="outline"
                disabled={retrying !== null}
                onClick={() => {
                  if (page.nextCursor !== null)
                    setCursors([...cursors, page.nextCursor])
                }}
              >
                Older enrolments
              </Button>
            )}
          </>
        )}
      </QueryBoundary>
      {cursor === undefined ? null : (
        <Button
          variant="outline"
          disabled={retrying !== null}
          onClick={() => setCursors(cursors.slice(0, -1))}
        >
          Newer enrolments
        </Button>
      )}
    </>
  )
}

function AgentRolloutDialog({
  rollout,
  onSaved,
  onClose,
}: {
  readonly rollout: AgentRollout
  readonly onSaved: () => void
  readonly onClose: () => void
}) {
  const { state, reload } = useConsoleQuery<readonly DeviceGroup[]>({
    key: 'agent-rollout-target-groups',
    load: listStaticGroups,
    missing: 'Device groups',
    count: (groups) => groups.length,
  })
  const [enabled, setEnabled] = useState(rollout.enabled)
  const [target, setTarget] = useState(rollout.targetGroupId ?? '')
  const [posting, setPosting] = useState(false)
  const [errorMessage, setErrorMessage] = useState('')
  const save = async () => {
    setPosting(true)
    setErrorMessage('')
    try {
      await defaultApi.save(
        rollout.groupId,
        enabled ? target : null,
        rollout.revision,
      )
      onSaved()
    } catch (error) {
      setErrorMessage(agentRolloutSaveFailureMessage(error))
    } finally {
      setPosting(false)
    }
  }
  return (
    <CreateDialog
      open
      title="Automatic agent rollout"
      description="Turning this on lets the Macs in this group enrol an agent with no person approving each one, so the server asks you to confirm your sign-in. The change is audited."
      submitLabel={posting ? 'Saving…' : 'Save'}
      busy={posting}
      dirty={
        enabled !== rollout.enabled ||
        (enabled && target !== (rollout.targetGroupId ?? ''))
      }
      submitDisabled={
        (enabled && target === '') ||
        (enabled === rollout.enabled &&
          (enabled ? target : '') === (rollout.targetGroupId ?? ''))
      }
      error={errorMessage || undefined}
      onClose={onClose}
      onSubmit={() => {
        if (!posting) void save()
      }}
    >
      <label>
        <input
          type="checkbox"
          checked={enabled}
          disabled={posting}
          onChange={(event) => setEnabled(event.currentTarget.checked)}
        />{' '}
        Install and enrol agents automatically
      </label>
      {enabled ? (
        <QueryBoundary
          state={state}
          subject="device groups"
          capability="device-groups.read"
          onRetry={reload}
          empty={{
            when: (groups) => groups.length === 0,
            view: <p>Create a static device group for new agents to join.</p>,
          }}
        >
          {(groups) => (
            <SavedGroupPicker
              label="Add new agents to"
              groups={groups}
              selected={target}
              disabled={posting}
              onChange={setTarget}
            />
          )}
        </QueryBoundary>
      ) : null}
    </CreateDialog>
  )
}
