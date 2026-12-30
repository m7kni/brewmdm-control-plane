import { Link } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Panel,
  QueryBoundary,
  Table,
  Timestamp,
  type TableColumn,
} from '../../components'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  appBlockHref,
  blockableBundleId,
  canDraftAppBlock,
} from '../mdm-configuration/app-block'
import {
  appUpdateText,
  installOutcomeText,
  modeChangeText,
} from './AssignmentDeviceLicences'
import { ManagementAppAdvice } from './ManagementAppAdvice'
import type {
  AppsCatalogueAPI,
  DeviceAppAssignment,
  DeviceAppInstall,
  DeviceAppInstalls,
} from './apps-catalogue-api'

const assignmentCount = (page: DeviceAppInstalls) =>
  (page.assignments ?? page.installs).length

const appKey = ({
  unitId,
  adamId,
  pricingParam,
}: Pick<DeviceAppInstall, 'unitId' | 'adamId' | 'pricingParam'>) =>
  JSON.stringify([unitId, adamId, pricingParam])

const allocationLabels: Record<DeviceAppAssignment['allocation'], string> = {
  assigned: 'Licence assignment recorded',
  released: 'Licence release recorded',
  uncertain: 'Current licence state uncertain',
  unknown: 'Allocation unknown',
}

type AppStatusRow = Partial<
  Pick<
    DeviceAppAssignment,
    'coverage' | 'allocation' | 'allocationAt' | 'observation'
  >
> & {
  asset: DeviceAppAssignment | DeviceAppInstall
  installMode: DeviceAppAssignment['installMode']
  delivery?: DeviceAppInstall | undefined
}

/** The catalogue page opened on one asset, where its assignment is edited. */
export function appAssetHref(
  asset: {
    readonly unitId: string
    readonly adamId: string
    readonly pricingParam: string
  },
  assignDevice?: string,
): string {
  const query = new URLSearchParams({
    unit: asset.unitId,
    asset: asset.adamId,
    pricing: asset.pricingParam,
  })
  if (assignDevice !== undefined) query.set('assignDevice', assignDevice)
  return `${consoleHref('mdm-apps-catalogue')}?${query}`
}

export function DeviceAppInstallRows({
  page,
  blockEnrolmentId,
  assignDevice,
}: {
  readonly page: DeviceAppInstalls
  readonly assignDevice?: string | undefined
  /** Set when the viewer may draft a block; it names the device the shortcut opens on. */
  readonly blockEnrolmentId?: string
}) {
  const session = useCapabilities()
  const canBrowseApps = consoleLinkVisible('mdm-apps-catalogue', session)
  const canOpenBlockDraft = consoleLinkVisible('mdm-configuration-new', session)
  const deliveryByAsset = new Map(
    page.installs.map((app) => [appKey(app), app]),
  )
  const rows: AppStatusRow[] =
    page.assignments === undefined
      ? page.installs.map((delivery) => ({
          asset: delivery,
          delivery,
          installMode: delivery.installMode,
        }))
      : page.assignments.map((assignment) => ({
          ...assignment,
          asset: assignment,
          delivery:
            assignment.coverage === 'covered'
              ? deliveryByAsset.get(appKey(assignment))
              : undefined,
        }))
  const columns: TableColumn<AppStatusRow>[] = [
    {
      key: 'asset',
      header: 'App',
      primary: true,
      render: ({ asset, coverage, delivery }) => {
        const name = asset.bundleIdentifier ?? `Store app ${asset.adamId}`
        return (
          <>
            {canBrowseApps ? (
              <Link
                to={appAssetHref(
                  asset,
                  coverage === 'withdrawn' ? undefined : assignDevice,
                )}
              >
                {name}
              </Link>
            ) : (
              name
            )}
            {canOpenBlockDraft &&
            blockEnrolmentId !== undefined &&
            delivery !== undefined &&
            delivery.state !== 'awaiting-bundle' &&
            asset.bundleIdentifier !== null &&
            blockableBundleId(asset.bundleIdentifier) ? (
              <>
                {' · '}
                <Link
                  to={appBlockHref(asset.bundleIdentifier, blockEnrolmentId)}
                >
                  Block app
                </Link>
              </>
            ) : null}
          </>
        )
      },
    },
    {
      key: 'installMode',
      header: 'Install mode',
      render: ({ installMode }) => installMode ?? 'Unknown',
    },
  ]
  if (page.assignments !== undefined) {
    columns.push(
      {
        key: 'coverage',
        header: 'Assignment',
        render: ({ coverage }) =>
          coverage === 'covered' ? 'Covered' : 'Withdrawn',
      },
      {
        key: 'allocation',
        header: 'Allocation',
        render: ({ allocation, allocationAt }) => (
          <>
            {allocationLabels[allocation ?? 'unknown']}
            {allocationAt && (
              <>
                {' '}
                · <Timestamp value={{ kind: 'rfc3339', value: allocationAt }} />
              </>
            )}
          </>
        ),
      },
      {
        key: 'observation',
        header: 'Device observation',
        render: ({ observation }) =>
          !observation ? (
            'Installation unknown'
          ) : (
            <>
              {observation.source === 'inventory'
                ? 'Observed in installed application inventory'
                : 'Reported installed by the managed app declaration'}
              {' · '}
              <Timestamp value={{ kind: 'rfc3339', value: observation.at }} />
            </>
          ),
      },
    )
  }
  columns.push({
    key: 'delivery',
    header:
      page.assignments === undefined ? 'Install outcome' : 'Recorded delivery',
    render: ({ coverage, delivery }) =>
      !delivery ? (
        'No current delivery recorded'
      ) : (
        <>
          {coverage && delivery.state === 'installed'
            ? `Managed app declaration reported (${appUpdateText(delivery)})${modeChangeText(delivery)}`
            : installOutcomeText(delivery)}
          {' · '}
          <Timestamp value={{ kind: 'rfc3339', value: delivery.at }} />
        </>
      ),
  })
  return (
    <>
      <p>
        Snapshot <Timestamp value={{ kind: 'rfc3339', value: page.asOf }} />.{' '}
        {page.assignments === undefined
          ? 'An install the device accepted is not confirmed from device inventory; an app sent as a declaration shows what the device last reported for it.'
          : 'Assignment, licence allocation and device observation are separate. Withdrawal does not mean the licence was released or the app removed.'}
      </p>
      <Table
        caption="Apps and Books install outcomes"
        rows={rows}
        rowKey={({ asset }) => appKey(asset)}
        layout="cards"
        columns={columns}
      />
    </>
  )
}

/** Apps and Books installs created by assignments, from the device's side. */
export function DeviceAppInstallsPanel({
  enrolmentId,
  api,
}: {
  readonly enrolmentId: string
  readonly api: AppsCatalogueAPI
}) {
  const session = useCapabilities()
  const { hasCapability } = session
  const canBrowseApps = consoleLinkVisible('mdm-apps-catalogue', session)
  const canAssign = canBrowseApps && hasCapability('operations.create')
  const query = useConsoleQuery({
    key: `device-app-installs-${enrolmentId}`,
    load: () => api.readDeviceInstalls(enrolmentId),
    missing: 'Apps and Books install outcomes',
    count: assignmentCount,
  })
  return (
    <Panel>
      <section aria-label="Apps and Books installs">
        <h2>Apps and Books installs</h2>
        {canAssign ? (
          <Link
            to={consoleHref('mdm-apps-catalogue', undefined, {
              assignDevice: enrolmentId,
            })}
          >
            Assign an app to this device
          </Link>
        ) : null}
        <QueryBoundary
          state={query.state}
          subject="Apps and Books install outcomes"
          capability="fleet.read"
          unchanged="No installation conclusion can be drawn from this failure."
          onRetry={query.reload}
          empty={{
            when: (page) => assignmentCount(page) === 0,
            view: (
              <p>
                No Apps and Books install outcome is recorded for this device
                yet.
                {canBrowseApps ? (
                  <>
                    {' '}
                    <Link to={consoleHref('mdm-apps-catalogue')}>
                      Assign apps in the Apps catalogue
                    </Link>
                    .
                  </>
                ) : null}
              </p>
            ),
          }}
        >
          {(page) => (
            <>
              <ManagementAppAdvice page={page} />
              <DeviceAppInstallRows
                page={page}
                assignDevice={canAssign ? enrolmentId : undefined}
                blockEnrolmentId={
                  canDraftAppBlock(hasCapability) ? enrolmentId : undefined
                }
              />
            </>
          )}
        </QueryBoundary>
      </section>
    </Panel>
  )
}
