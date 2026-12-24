import { Link } from 'react-router'
import {
  deviceListPlatformLabels,
  isDeviceListPlatform,
} from '../fleet/all-devices-model'
import { useState } from 'react'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  FactList,
  PageHeader,
  Panel,
  PermissionState,
  QueryBoundary,
  Table,
  Timestamp,
} from '../../components'
import {
  consoleAPIErrorMessage,
  toConsoleAPIError,
} from '../../lib/console-api-error'
import { downloadBlob } from '../../lib/download'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  policySigningKeyApi,
  type PolicySigningKeyApi,
  type SigningKey,
  type SigningKeys,
} from './policy-signing-key-api'

const capability = 'policy.read'

const deviceCount = (count: number) =>
  count === 1 ? '1 device' : `${count} devices`

const backupText =
  'Take a backup now. An older backup does not hold the new key.'

function moment(value: string) {
  return <Timestamp value={{ kind: 'rfc3339', value }} />
}

/** What the page says about devices that can follow a change. */
export function moveText(able: number): string {
  return able === 0
    ? 'No enrolled device can move to a new key yet. Only new enrolments get the new key. Existing agents keep their key and still get new policy. A Mac takes the new key only when its agent is uninstalled and it is enrolled again. Removing the Linux package preserves the old identity. Changing keys is not yet a way to recover from a stolen key.'
    : `${deviceCount(able)} can move to a new key. The others keep the key they hold and still get new policy.`
}

/**
 * The devices a replacement cuts off: those on every key that does not open, not
 * only on the active one. The server counts them the same way.
 */
export function macsLeftBehind(keys: readonly SigningKey[]): number {
  return keys
    .filter(({ state, opens }) => state !== 'retired' && !opens)
    .reduce((total, key) => total + key.macs, 0)
}

export type KeyAction =
  | { readonly kind: 'change'; readonly key: SigningKey }
  | {
      readonly kind: 'replace'
      readonly key: SigningKey
      readonly leftBehind: number
    }
  | { readonly kind: 'retire'; readonly key: SigningKey }

function KeyDevices({
  epoch,
  api,
}: {
  readonly epoch: number
  readonly api: PolicySigningKeyApi
}) {
  const [cursors, setCursors] = useState<string[]>([])
  const cursor = cursors.at(-1)
  const query = useConsoleQuery({
    key: 'signing-devices-' + epoch + '-' + (cursor ?? ''),
    load: (signal) => api.devices(epoch, cursor, signal),
    count: (page) => page.items.length,
  })
  return (
    <>
      <h3>Devices holding key {epoch}</h3>
      {cursor ? (
        <Button
          variant="outline"
          onClick={() => setCursors(cursors.slice(0, -1))}
        >
          Previous page
        </Button>
      ) : null}
      <QueryBoundary
        state={query.state}
        subject="devices holding this key"
        capability={capability}
        onRetry={query.reload}
        empty={{
          when: (page) => page.items.length === 0,
          view: (
            <p>
              No devices remain on this page. Refresh the key list to check
              whether you can stop using this key.
            </p>
          ),
        }}
      >
        {({ items, nextCursor }) => (
          <>
            <Table
              caption={'Devices holding key ' + epoch}
              rows={items}
              rowKey={(row) => row.id}
              empty="No devices."
              columns={[
                {
                  key: 'name',
                  header: 'Device',
                  primary: true,
                  render: (row) => (
                    <Link to={'/devices/' + row.id}>{row.name}</Link>
                  ),
                },
                {
                  key: 'platform',
                  header: 'Platform',
                  render: (row) =>
                    isDeviceListPlatform(row.platform)
                      ? deviceListPlatformLabels[row.platform]
                      : row.platform,
                },
                {
                  key: 'heldBy',
                  header: 'Key held by',
                  render: (row) =>
                    ({
                      agent: 'Agent',
                      'script-runner': 'Script runner',
                      both: 'Agent and script runner',
                    })[row.heldBy],
                },
              ]}
            />
            {nextCursor ? (
              <Button
                variant="outline"
                onClick={() => setCursors([...cursors, nextCursor])}
              >
                Next page
              </Button>
            ) : null}
          </>
        )}
      </QueryBoundary>
    </>
  )
}

export function PolicySigningKeyView({
  api = policySigningKeyApi,
  status,
  canChange,
  busy,
  notice,
  failure,
  onAction,
  onDownload,
}: {
  readonly api?: PolicySigningKeyApi
  readonly status: SigningKeys
  readonly canChange: boolean
  readonly busy: boolean
  readonly notice: string | null
  readonly failure: string | null
  readonly onAction: (action: KeyAction) => void
  readonly onDownload: () => void
}) {
  const [shown, setShown] = useState<number | null>(null)
  const active = status.keys.find(({ state }) => state === 'active')
  const old = status.keys.filter(({ state }) => state !== 'active')
  return (
    <>
      {notice === null ? null : <p role="status">{notice}</p>}
      {failure === null ? null : <p role="alert">{failure}</p>}
      <Panel>
        <header className="ui-panel__header">
          <div className="ui-panel__heading">
            <h2>Active key</h2>
          </div>
          {active === undefined ? (
            <Badge tone="neutral">Not created yet</Badge>
          ) : active.opens ? (
            <Badge tone="success">Signing</Badge>
          ) : (
            <Badge tone="danger">Cannot sign</Badge>
          )}
        </header>
        {active === undefined ? (
          <p>BrewMDM creates the key when it first signs a policy.</p>
        ) : (
          <>
            {active.opens ? (
              <p>{moveText(status.macsAbleToMove)}</p>
            ) : (
              <p role="alert">
                The server cannot open this key, so the devices that hold it get
                no new policy. Restore the right BREWMDM_POLICY_WRAPPING_KEY and
                restart the server. That repairs every device. Replace the key
                only if the right value is lost.
              </p>
            )}
            <FactList
              label="Active key details"
              items={[
                {
                  label: 'Public key SHA-256',
                  value: <code>{active.fingerprint}</code>,
                },
                { label: 'Epoch', value: active.epoch },
                { label: 'Created', value: moment(active.createdAt) },
                { label: 'Devices that hold it', value: active.macs },
                ...(active.opens
                  ? []
                  : [
                      {
                        label: 'Devices on every key that does not open',
                        value: macsLeftBehind(status.keys),
                      },
                    ]),
                {
                  label: 'Devices that can move to a new key',
                  value: status.macsAbleToMove,
                },
              ]}
            />
            {canChange ? (
              <div className="ui-panel__actions">
                <Button
                  variant="outline"
                  disabled={busy}
                  onClick={() =>
                    onAction(
                      active.opens
                        ? { kind: 'change', key: active }
                        : {
                            kind: 'replace',
                            key: active,
                            leftBehind: macsLeftBehind(status.keys),
                          },
                    )
                  }
                >
                  {active.opens ? 'Change key' : 'Replace lost key'}
                </Button>
              </div>
            ) : (
              <p>
                You need permission to activate policy to change or retire a
                key.
              </p>
            )}
          </>
        )}
      </Panel>
      {active === undefined ? null : (
        <Panel>
          <header className="ui-panel__header">
            <div className="ui-panel__heading">
              <h2>Trust profile</h2>
            </div>
          </header>
          <p>
            BrewMDM sends the active key to the Macs it manages in a
            configuration profile. Download it only for Macs that another
            management server manages, and replace it there after each change.
            The script runner takes the key from it. The rest of the agent
            ignores it until a later release.
          </p>
          <div className="ui-panel__actions">
            <Button variant="outline" disabled={busy} onClick={onDownload}>
              Download trust profile
            </Button>
          </div>
        </Panel>
      )}
      {old.length === 0 ? null : (
        <Panel>
          <header className="ui-panel__header">
            <div className="ui-panel__heading">
              <h2>Old keys</h2>
            </div>
          </header>
          <p>
            An old key keeps signing for the devices that hold it. You can stop
            using it once no active device holds it, in its agent or in its
            script runner. Before that, stopping it would freeze those devices
            on their last policy: installs, removals, scripts and remote
            operations would stop. Where only the script runner holds it,
            scripts would stop. It cannot be undone.
          </p>
          <p>
            To move a Mac agent to the new key, uninstall it, enrol the device
            again, then revoke the old record. On Linux, retire the old record
            and follow the agent guide to start again with a new identity. To
            move only a script runner, give the Mac the current trust profile or
            pin file, or run <code>brewmdm-script-runner reset-trust</code>{' '}
            there as root. For a device that will never come back, open its
            record and choose Revoke device authority. A revoked device does not
            count.
          </p>
          <Table
            caption="Old keys"
            rows={old}
            rowKey={({ epoch }) => String(epoch)}
            empty="No old key."
            columns={[
              {
                key: 'epoch',
                header: 'Epoch',
                primary: true,
                render: ({ epoch }) => epoch,
              },
              {
                key: 'fingerprint',
                header: 'Public key SHA-256',
                render: ({ fingerprint }) => <code>{fingerprint}</code>,
              },
              {
                key: 'macs',
                header: 'Devices that hold it',
                render: ({ macs: count }) => count,
              },
              {
                key: 'state',
                header: 'State',
                render: ({ opens, retiredAt }) =>
                  retiredAt !== undefined ? (
                    <>Stopped {moment(retiredAt)}</>
                  ) : opens ? (
                    'Signing for the devices that hold it'
                  ) : (
                    'Cannot sign: the wrapping key does not open it'
                  ),
              },
              {
                key: 'opens',
                header: 'Action',
                render: (key) =>
                  key.state === 'retiring' && key.macs > 0 ? (
                    canChange ? (
                      <Button
                        variant="outline"
                        onClick={() =>
                          setShown(shown === key.epoch ? null : key.epoch)
                        }
                      >
                        {shown === key.epoch ? 'Hide' : 'View'} {key.macs}{' '}
                        {key.macs === 1 ? 'device' : 'devices'}
                      </Button>
                    ) : (
                      `${key.macs} ${key.macs === 1 ? 'device still holds' : 'devices still hold'} it`
                    )
                  ) : canChange && key.state === 'retiring' ? (
                    <Button
                      variant="outline"
                      disabled={busy}
                      onClick={() => onAction({ kind: 'retire', key })}
                    >
                      Stop using this key
                    </Button>
                  ) : null,
              },
            ]}
          />
          {canChange &&
          shown !== null &&
          old.some(
            (k) => k.epoch === shown && k.state === 'retiring' && k.macs > 0,
          ) ? (
            <KeyDevices key={shown} api={api} epoch={shown} />
          ) : null}
        </Panel>
      )}
    </>
  )
}

/** The confirmation for one action, in words the Owner can check. */
export function confirmation(action: KeyAction, able: number) {
  const { kind, key } = action
  const object = { kind: 'Key', name: `epoch ${key.epoch}` }
  if (kind === 'change')
    return {
      title: 'Change the policy signing key',
      actionLabel: 'Change key',
      object,
      blastRadius: 'Devices that enrol from now on get the new key.',
      impact: {
        kind: 'fleet-change' as const,
        description: `${moveText(able)} ${backupText}`,
      },
    }
  if (action.kind === 'replace')
    return {
      title: 'Replace the lost key',
      actionLabel: 'Replace key',
      object,
      blastRadius: `${deviceCount(action.leftBehind)} left behind.`,
      impact: {
        kind: 'irreversible' as const,
        description:
          'First try the right BREWMDM_POLICY_WRAPPING_KEY: that repairs every device. The old key cannot sign for the new one, so no device on it, or on an older key that does not open, can follow. Those devices keep their last policy, and their installs, removals, scripts and remote operations stop. New work leaves them out. To bring a Mac back, uninstall its agent, then enrol it again. On Linux, retire the old record and follow the agent guide to start again with a new identity.',
        notUndone:
          'The new key is sealed with the wrapping key the server has now. The old key is kept in the database, but the server cannot use both wrapping keys.',
      },
      // The number is the thing to check, so it is what the Owner types.
      typedConfirmation: String(action.leftBehind),
    }
  return {
    title: 'Stop using this key',
    actionLabel: 'Stop using key',
    object,
    blastRadius: 'No enrolled device holds this key.',
    impact: {
      kind: 'irreversible' as const,
      description: 'The server stops signing with this key.',
      notUndone: 'The private key is erased from the database.',
    },
  }
}

export function PolicySigningKeyPage({
  api = policySigningKeyApi,
}: {
  readonly api?: PolicySigningKeyApi
}) {
  const { hasCapability } = useCapabilities()
  const query = useConsoleQuery<SigningKeys>({
    key: 'policy-signing-key',
    load: (signal) => api.read(signal),
    missing: 'The latest policy signing keys',
  })
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState<string | null>(null)
  const [failure, setFailure] = useState<string | null>(null)
  const [action, setAction] = useState<KeyAction | null>(null)
  const able =
    query.state.status === 'ready' || query.state.status === 'partial'
      ? query.state.data.macsAbleToMove
      : 0

  const confirm = async (chosen: KeyAction) => {
    const { kind, key } = chosen
    setBusy(true)
    try {
      if (kind === 'retire') await api.retire(key.epoch)
      else if (chosen.kind === 'replace')
        await api.change(key.epoch, chosen.leftBehind)
      else await api.change(key.epoch)
      setNotice(
        kind === 'retire'
          ? 'The key is stopped and its private key is erased.'
          : `New devices now get the new key. ${backupText}`,
      )
    } catch (caught) {
      const failed = toConsoleAPIError(caught)
      setFailure(
        failed === null
          ? 'The request was cancelled.'
          : failed.cause.kind === 'http-status' && failed.cause.status === 409
            ? failed.cause.code === 'signing-key-in-use'
              ? 'Nothing changed. An enrolled device still holds this key. Move or revoke it first.'
              : 'Nothing changed. The keys or the number of devices changed since this page was read. Check them and try again.'
            : consoleAPIErrorMessage(failed),
      )
    } finally {
      setBusy(false)
      setAction(null)
      query.reload()
    }
  }

  const download = async () => {
    setBusy(true)
    setNotice(null)
    setFailure(null)
    try {
      downloadBlob(await api.profile(), 'brewmdm-agent-trust.mobileconfig')
    } catch (caught) {
      const failed = toConsoleAPIError(caught)
      setFailure(
        failed === null
          ? 'The request was cancelled.'
          : consoleAPIErrorMessage(failed),
      )
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="console-page" aria-label="Policy signing key">
      <PageHeader
        eyebrow="Settings"
        title="Policy signing key"
        description="See and change the key that signs every policy the server sends to devices."
        about={
          <p>
            Each agent learns the public key when it enrols and refuses policy
            signed with any other. The private key stays sealed in the database
            and is never shown.
          </p>
        }
      />
      {hasCapability(capability) ? (
        <QueryBoundary
          state={query.state}
          subject="policy signing keys"
          capability={capability}
          empty={{ when: () => false, view: null }}
          onRetry={query.reload}
        >
          {(status) => (
            <PolicySigningKeyView
              api={api}
              status={status}
              canChange={hasCapability('policy.activate')}
              busy={busy}
              notice={notice}
              failure={failure}
              onAction={(next) => {
                setNotice(null)
                setFailure(null)
                setAction(next)
              }}
              onDownload={() => void download()}
            />
          )}
        </QueryBoundary>
      ) : (
        <PermissionState capability={capability} />
      )}
      {action === null ? null : (
        <ConfirmWithBlastRadius
          open
          {...confirmation(action, able)}
          busy={busy}
          onCancel={() => setAction(null)}
          onConfirm={() => void confirm(action)}
        />
      )}
    </section>
  )
}
