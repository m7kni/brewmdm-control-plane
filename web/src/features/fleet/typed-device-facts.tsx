import type { ReactNode } from 'react'
import type { MDMTypedDeviceFacts, MDMTypedItem } from '../../admin-api'
import { IdentifierCopy, Panel, Timestamp } from '../../components'
import { DeviceResultsTable } from '../../components/device-results-table'

const typedFactLabels: Readonly<Record<string, string>> = {
  'device.operating-system.version': 'OS version',
  'device.operating-system.build-version': 'OS build',
  'device.operating-system.supplemental.build-version': 'Supplemental build',
  'device.operating-system.supplemental.extra-version':
    'Supplemental extra version',
  'device.power.battery-health': 'Battery health',
  'account.list.caldav': 'CalDAV accounts',
  'account.list.carddav': 'CardDAV accounts',
  'account.list.exchange': 'Exchange accounts',
  'account.list.google': 'Google accounts',
  'account.list.ldap': 'LDAP accounts',
  'account.list.mail.incoming': 'Incoming mail accounts',
  'account.list.mail.outgoing': 'Outgoing mail accounts',
  'account.list.subscribed-calendar': 'Subscribed calendars',
  'security.certificate.list': 'Managed certificate list',
  'app.managed.list': 'Managed application list',
  'package.list': 'Declarative package list',
  'security.lockdown-mode': 'Lockdown Mode',
  'diskmanagement.filevault.enabled': 'FileVault enabled',
  'mdm.enrollment-type': 'Reported enrolment type',
  'mdm.is-awaiting-configuration': 'Awaiting configuration',
  'softwareupdate.device-id': 'Software update device ID',
  'softwareupdate.install-state': 'Install state',
  'softwareupdate.install-reason': 'Install reason',
  'softwareupdate.pending-version': 'Pending version',
  'softwareupdate.failure-reason': 'Failure reason',
}

// On macOS Apple scopes these items to the user channel, so the device channel
// the owner reads, exports and subscribes never reports them. Only the Mac
// view (typed version 6) is labelled: on iOS the same items are system scope.
// Presentation only; it never changes a value or a state.
const macUserChannelItems: ReadonlySet<string> = new Set([
  'account.list.caldav',
  'account.list.carddav',
  'account.list.exchange',
  'account.list.google',
  'account.list.ldap',
  'account.list.mail.incoming',
  'account.list.mail.outgoing',
  'account.list.subscribed-calendar',
  'enhanced-logging.status',
  'enhanced-logging.timestamp',
])

export const macUserChannelLabel =
  'Reported on the macOS user channel, not the device channel.'

export function TypedDeviceFacts({
  facts,
}: {
  readonly facts: MDMTypedDeviceFacts
}) {
  const named: readonly {
    readonly label: string
    readonly description?: string
    readonly items: readonly MDMTypedItem[]
  }[] = [
    {
      label: 'Operating system',
      items: facts.items.filter((item) =>
        item.statusItem.startsWith('device.operating-system.'),
      ),
    },
    {
      label: 'Software updates',
      items: facts.items.filter((item) =>
        item.statusItem.startsWith('softwareupdate.'),
      ),
    },
    {
      label: 'Device identity and model',
      items: facts.items.filter(
        (item) =>
          item.statusItem.startsWith('device.identifier.') ||
          item.statusItem.startsWith('device.model.'),
      ),
    },
    {
      label: 'Battery',
      items: facts.items.filter(
        (item) => item.statusItem === 'device.power.battery-health',
      ),
    },
    {
      label: 'Managed accounts',
      items: facts.items.filter((item) => item.kind === 'accounts'),
    },
    {
      label: 'Managed certificates',
      items: facts.items.filter((item) => item.kind === 'certificates'),
    },
    {
      label: 'Managed applications',
      items: facts.items.filter((item) => item.kind === 'apps'),
    },
    {
      label: 'Declarative packages',
      items: facts.items.filter((item) => item.kind === 'packages'),
    },
    {
      label: 'Security and enrolment',
      items: facts.items.filter(
        (item) =>
          item.kind === 'boolean' || item.statusItem === 'mdm.enrollment-type',
      ),
    },
    {
      label: 'Enhanced logging',
      description:
        'Log collection is started from Apple support tooling. BrewMDM shows status only.',
      items: facts.items.filter((item) =>
        item.statusItem.startsWith('enhanced-logging.'),
      ),
    },
  ]
  // Every typed item is shown: one no named group claims is listed here, so
  // a newly typed status item cannot be silently left out of the page.
  const grouped = new Set(
    named.flatMap((group) => group.items.map((item) => item.statusItem)),
  )
  const other = facts.items.filter((item) => !grouped.has(item.statusItem))
  // The identity and logging groups and the remainder appear only when a
  // document has items for them. A Mac read now carries the identity, model and
  // enhanced-logging items macOS supports (version 6), so those groups show
  // there too, while the iOS-only items are never part of a Mac's document.
  const optional = new Set(['Device identity and model', 'Enhanced logging'])
  const groups: typeof named = [
    ...named.filter(
      (group) => !optional.has(group.label) || group.items.length > 0,
    ),
    ...(other.length === 0
      ? []
      : [{ label: 'Other device facts', items: other }]),
  ]
  return (
    <section aria-label="Typed device facts">
      <Panel>
        <h2>Typed device facts</h2>
        <p>
          Device reports, not authorisation inputs. Server observation times are
          receipt/application provenance, not device measurement times or the
          channel's last report time.
        </p>
        <p>
          Managed account and certificate lists are not exhaustive device
          inventories.
        </p>
        {groups.map((group) => (
          <section key={group.label} aria-label={group.label}>
            <h3>{group.label}</h3>
            {group.description && <p>{group.description}</p>}
            {group.items.map((item) => (
              <TypedFact
                key={item.statusItem}
                item={item}
                userChannel={
                  facts.schemaVersion === 6 &&
                  macUserChannelItems.has(item.statusItem)
                }
              />
            ))}
          </section>
        ))}
      </Panel>
    </section>
  )
}

// Why a software update item reads invalid. The two items that most often do
// are the pending version and the failure reason: Apple has a device answer
// with an error, not a value, when no update is pending or nothing has failed,
// and the console stores that as invalid. A dictionary that breaks Apple's
// schema is stored the same way, so the note names both causes.
export function softwareUpdateInvalidNote(
  item: Pick<MDMTypedItem, 'statusItem' | 'state'>,
): string | null {
  if (item.state !== 'invalid') return null
  if (item.statusItem === 'softwareupdate.pending-version')
    return 'The device returned an error for this item, which Apple devices do when no update is pending, or the value did not match the Apple schema for a pending version.'
  if (item.statusItem === 'softwareupdate.failure-reason')
    return 'The device returned an error for this item, which Apple devices do when no update has failed, or the value did not match the Apple schema for a failure reason.'
  return null
}

function TypedFact({
  item,
  userChannel,
}: {
  readonly item: MDMTypedItem
  readonly userChannel: boolean
}) {
  const label = typedFactLabels[item.statusItem] ?? item.statusItem
  const records = Array.isArray(item.value) ? item.value : null
  return (
    <section aria-label={label}>
      <h4>{label}</h4>
      {userChannel && <p>{macUserChannelLabel}</p>}
      <p>
        Report state: <strong>{item.state}</strong>
        {item.state === 'partial'
          ? ' - no complete baseline; absence is unknown.'
          : item.state === 'invalid'
            ? ' - invalid report; completeness is unusable.'
            : ''}
      </p>
      <p>
        Server observation:{' '}
        {item.observedAt === null ? (
          'unreported'
        ) : (
          <Timestamp value={{ kind: 'rfc3339', value: item.observedAt }} />
        )}
      </p>
      {item.reportId !== null && (
        <IdentifierCopy
          variant="ghost"
          label="typed status report ID"
          value={item.reportId}
        />
      )}
      {softwareUpdateInvalidNote(item) !== null && (
        <p>{softwareUpdateInvalidNote(item)}</p>
      )}
      {item.kind.startsWith('software-update-') &&
      item.state === 'reported' &&
      typeof item.value === 'object' &&
      item.value !== null &&
      !Array.isArray(item.value) ? (
        <dl>
          {Object.entries(item.value).map(([key, value]) => (
            <Fact
              key={key}
              label={key.replaceAll('-', ' ')}
              value={
                Array.isArray(value)
                  ? value.join(', ') || 'None reported'
                  : String(value)
              }
            />
          ))}
        </dl>
      ) : records === null ? (
        <p>
          {item.value === null
            ? item.state === 'invalid'
              ? 'Invalid device report'
              : 'No typed value reported'
            : String(item.value)}
        </p>
      ) : (
        <DeviceResultsTable
          caption={`${label} entries`}
          rows={records}
          searchText={(record) =>
            Object.entries(record)
              .filter(
                ([key, value]) =>
                  key !== 'observedAt' &&
                  key !== 'reportId' &&
                  typeof value !== 'object',
              )
              .map(([, value]) => String(value))
              .join(' ')
          }
          rowKey={(record) => record.identifier}
          empty={
            item.state === 'reported'
              ? 'Reported empty list.'
              : 'No valid entries reported; absence remains unknown.'
          }
          columns={[
            {
              key: 'identifier',
              header: 'Identifier',
              render: (record) => (
                <span className="ui-machine-value">{record.identifier}</span>
              ),
            },
            {
              key: 'name',
              header: 'Reported fields',
              render: (record) => (
                <dl>
                  {Object.entries(record)
                    .filter(
                      ([key]) =>
                        !['identifier', 'observedAt', 'reportId'].includes(key),
                    )
                    .map(([key, value]) => (
                      <Fact
                        key={key}
                        label={key.replaceAll('-', ' ')}
                        value={String(value)}
                      />
                    ))}
                </dl>
              ),
            },
            {
              key: 'observedAt',
              header: 'Element observation',
              render: (record) => (
                <>
                  <Timestamp
                    value={{ kind: 'rfc3339', value: record.observedAt }}
                  />
                  <IdentifierCopy
                    variant="ghost"
                    label="element report ID"
                    value={record.reportId}
                  />
                </>
              ),
            },
          ]}
        />
      )}
    </section>
  )
}

function Fact({
  label,
  value,
}: {
  readonly label: string
  readonly value: ReactNode
}) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>{value}</dd>
    </div>
  )
}
