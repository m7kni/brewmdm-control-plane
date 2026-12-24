import { NativeSelect } from '@m7kni/ui'
import { useLayoutEffect, useRef, useState } from 'react'
import { createOwnerApiClient } from '../../admin-api'
import { Button, Field, Table, Timestamp } from '../../components'
import { useOwnHeading } from '../../components/page-header-slot'
import { useCapabilities } from '../../auth/CapabilityContext'
import { searchSessionProofMatches } from '../../auth-client'
import { useConsoleQuery, type QueryState } from '../../lib/use-console-query'
import { loadMDMOnlyEnrolments } from '../fleet/all-devices-sources'
import { createDeviceGroupsAPI } from '../fleet/device-groups-api'
import { loadGroupDirectory } from '../library-assignments/group-directory'
import { getBuilderType } from '../mdm-declarations/builder-api'
import {
  appBlockFloor,
  appBlockTargetReason,
  appSettingsType,
} from './app-block'
import { saveDeclaration } from './builder-save'
import { detailPath, maximumDirectTargets } from './library-presentation'

const directDevice = 'direct-device'

type PublishResult =
  | {
      readonly status:
        | 'idle'
        | 'saving'
        | 'configuration-failed'
        | 'activation-failed'
        | 'session-changed'
    }
  | {
      readonly status: 'saved'
      readonly configurationId: string
      readonly targetCount: number
    }

export function AppBlockWorkspace({
  bundleId,
  enrolmentId,
}: {
  readonly bundleId: string
  readonly enrolmentId: string | null
}) {
  const heading = useOwnHeading()
  const { hasCapability, sessionIdentity } = useCapabilities()
  const canReadGroups = hasCapability('device-groups.read')
  const [target, setTarget] = useState('')
  const groupId = target === '' || target === directDevice ? null : target
  const schema = useConsoleQuery({
    key: 'app.settings',
    load: () => getBuilderType('declaration', 'app.settings'),
  })
  const groups = useConsoleQuery({
    key: `app-block-groups:${canReadGroups}`,
    load: async () => (canReadGroups ? loadGroupDirectory() : null),
  })
  const group = useConsoleQuery({
    key: canReadGroups ? (groupId ?? '') : '',
    load: async () =>
      canReadGroups && groupId !== null
        ? createDeviceGroupsAPI().read(groupId)
        : null,
  })
  const enrolments = useConsoleQuery({
    key: 'app-block-enrolments',
    load: () => loadMDMOnlyEnrolments(createOwnerApiClient(), 'active'),
  })
  const support = ready(schema.state)
  const floor = support === null ? undefined : appBlockFloor(support)
  const directory = canReadGroups ? ready(groups.state) : null
  const revision = canReadGroups ? ready(group.state)?.revision : undefined
  const membership =
    revision !== undefined && revision.groupId === groupId
      ? revision
      : undefined
  const fleet = ready(enrolments.state)
  const byId = new Map(fleet?.items.map((row) => [row.enrolmentId, row]))
  const rows = (
    target === directDevice && enrolmentId !== null
      ? [enrolmentId]
      : (membership?.mdmMembers.map((member) => member.enrolmentId) ?? [])
  ).map((id) => {
    const enrolment = byId.get(id)
    return { id, enrolment, reason: appBlockTargetReason(enrolment, floor) }
  })
  const endpointIds = membership?.endpointIds ?? []
  const eligible = rows.filter((row) => row.reason === null).map(({ id }) => id)
  const [identifier] = useState(
    () => `app.brewmdm-restrictions.${crypto.randomUUID()}`,
  )
  const attempt = useRef<readonly string[] | null>(null)
  const inFlight = useRef(false)
  const configuration = useRef<string | null>(null)
  const [result, setResult] = useState<PublishResult>({ status: 'idle' })
  const mounted = useRef(false)
  useLayoutEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])
  const canPublish =
    floor !== undefined &&
    fleet !== null &&
    !fleet.truncated &&
    eligible.length > 0 &&
    eligible.length <= maximumDirectTargets

  const canContinue = () => {
    // A new view remounts this workspace. A cookie change in another tab
    // can precede that remount, so check the initiating view's bound proof too.
    if (!mounted.current) return false
    if (searchSessionProofMatches(sessionIdentity)) return true
    attempt.current = null
    configuration.current = null
    setResult({ status: 'session-changed' })
    return false
  }

  const publish = async () => {
    if (
      inFlight.current ||
      result.status === 'saved' ||
      result.status === 'session-changed' ||
      (attempt.current === null && !canPublish) ||
      !canContinue()
    )
      return
    inFlight.current = true
    // Freeze the exact reviewed target set across both audited writes and a
    // retry. An interrupted response must not lead to a second policy.
    const enrolmentIds = attempt.current ?? eligible
    attempt.current = enrolmentIds
    setResult({ status: 'saving' })
    try {
      const configurationId = (configuration.current ??= await saveDeclaration(
        {
          class: 'configuration',
          type: appSettingsType,
          identifier,
          payload: { Allowed: { DeniedApps: [bundleId] } },
          enrolmentIds,
        },
        `${identifier}:configuration`,
        null,
        sessionIdentity,
      ))
      if (!canContinue()) return
      await saveDeclaration(
        {
          class: 'activation',
          type: 'com.apple.activation.simple',
          identifier: `${identifier}.activation`,
          payload: { StandardConfigurations: [identifier] },
          enrolmentIds,
        },
        `${identifier}:activation`,
        null,
        sessionIdentity,
      )
      if (!canContinue()) return
      setResult({
        status: 'saved',
        configurationId,
        targetCount: enrolmentIds.length,
      })
    } catch {
      if (!canContinue()) return
      setResult({
        status:
          configuration.current === null
            ? 'configuration-failed'
            : 'activation-failed',
      })
    } finally {
      inFlight.current = false
    }
  }

  return (
    <section className="flex min-w-0 flex-col gap-4 px-6 py-4">
      <h1 ref={heading}>Block app</h1>
      <p>
        Bundle ID: <code>{bundleId}</code>
      </p>
      <p>
        This creates an App Settings declaration with one denied bundle ID and
        an activation. It does not uninstall the app or edit any existing
        configuration.
      </p>
      {floor === undefined ? (
        <p role="status">
          {schema.state.status === 'loading'
            ? 'Checking Apple support.'
            : 'Apple support for this restriction could not be confirmed.'}
        </p>
      ) : (
        <p>
          Requires a supervised iPhone or iPad with iOS or iPadOS {floor} or
          later, at system scope. This shortcut cannot block Mac apps by bundle
          ID. Blocking a system app can affect other features.
        </p>
      )}
      <Field id="app-block-target" label="Target">
        <NativeSelect
          value={target}
          disabled={result.status !== 'idle'}
          onChange={(event) => setTarget(event.target.value)}
        >
          <option value="">Choose a target</option>
          {enrolmentId === null ? null : (
            <option value={directDevice}>This device</option>
          )}
          {directory?.groups.map(({ id, name }) => (
            <option key={id} value={id}>
              {name}
            </option>
          ))}
        </NativeSelect>
      </Field>
      {canReadGroups && directory === null ? (
        <p role="status">
          {groups.state.status === 'loading'
            ? 'Loading groups.'
            : 'Groups could not be read.'}
        </p>
      ) : null}
      {directory?.complete === false ? (
        <p>Only part of the group directory could be loaded.</p>
      ) : null}
      {groupId !== null ? (
        <p>
          {membership === undefined ? (
            group.state.status === 'loading' ? (
              'Loading group members.'
            ) : (
              'Group members could not be read.'
            )
          ) : (
            <>
              Group revision {membership.revision}, recorded{' '}
              <Timestamp
                value={{ kind: 'rfc3339', value: membership.createdAt }}
              />
              . This is a one-time assignment to the eligible members listed
              below. Later group changes do not change the block.
            </>
          )}
        </p>
      ) : null}
      {fleet === null ? (
        <p role="status">
          {enrolments.state.status === 'loading'
            ? 'Loading enrolment evidence.'
            : 'Enrolment evidence could not be read.'}
        </p>
      ) : null}
      {fleet?.truncated === true ? (
        <p role="alert">
          The enrolment list is incomplete. No block can be published from this
          preview.
        </p>
      ) : null}
      {target === '' ? null : (
        <Table
          caption="App block targets"
          rows={[
            ...rows.map(({ id, enrolment, reason }) => ({
              id,
              key: `mdm:${id}`,
              lastSeen: enrolment?.lastSeenAt,
              reason,
            })),
            ...endpointIds.map((id) => ({
              id,
              key: `agent:${id}`,
              lastSeen: undefined,
              reason:
                'Agent group member; no iPhone or iPad enrolment in this membership',
            })),
          ]}
          rowKey={(row) => row.key}
          empty="No members to preview."
          columns={[
            { key: 'id', header: 'Device', render: (row) => row.id },
            {
              key: 'reason',
              header: 'Eligibility',
              render: (row) => row.reason ?? 'Eligible',
            },
            {
              key: 'lastSeen',
              header: 'MDM last seen',
              render: (row) =>
                row.lastSeen === undefined ? (
                  'Unknown'
                ) : (
                  <Timestamp value={{ kind: 'rfc3339', value: row.lastSeen }} />
                ),
            },
          ]}
        />
      )}
      {eligible.length > maximumDirectTargets ? (
        <p role="alert">
          Choose a group with at most {maximumDirectTargets} eligible devices.
        </p>
      ) : target !== '' &&
        fleet !== null &&
        !fleet.truncated &&
        floor !== undefined &&
        (target === directDevice || membership !== undefined) ? (
        <p role="status">
          Eligible devices in this preview: {eligible.length}.
        </p>
      ) : null}
      <div className="flex flex-wrap gap-2">
        <Button
          disabled={
            (result.status === 'idle' && !canPublish) ||
            result.status === 'saving' ||
            result.status === 'saved' ||
            result.status === 'session-changed'
          }
          onClick={() => void publish()}
        >
          {result.status === 'configuration-failed' ||
          result.status === 'activation-failed'
            ? 'Retry publish'
            : 'Publish block'}
        </Button>
        {result.status === 'saved' ? (
          <Button
            variant="secondary"
            href={detailPath({
              kind: 'declaration',
              id: result.configurationId,
            })}
          >
            View configuration
          </Button>
        ) : null}
      </div>
      {result.status === 'session-changed' ? (
        <p role="alert">
          The session changed. This draft cannot continue. Check the
          configuration library before starting again.
        </p>
      ) : null}
      {result.status === 'configuration-failed' ? (
        <p role="alert">
          Configuration save was not confirmed. No activation was sent. Retry to
          confirm the same save.
        </p>
      ) : null}
      {result.status === 'activation-failed' ? (
        <p role="alert">
          The configuration was saved, but its activation was not confirmed.
          Retry to confirm the activation on the same devices.
        </p>
      ) : null}
      {result.status === 'saved' ? (
        <p role="status">
          Block configuration and activation assigned to {result.targetCount}{' '}
          devices. Device application is not confirmed.
        </p>
      ) : null}
    </section>
  )
}

function ready<T>(state: QueryState<T>): T | null {
  return state.status === 'ready' && !state.refreshing ? state.data : null
}
