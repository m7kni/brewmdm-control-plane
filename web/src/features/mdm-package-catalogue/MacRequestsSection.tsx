import { Link } from 'react-router'
import {
  Button,
  DataErrorState,
  DataLoadingState,
  Table,
  Timestamp,
} from '../../components'
import { useConsoleQuery } from '../../lib/use-console-query'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import { mdmEnrolmentName, secondaryName } from '../fleet/all-devices-model'
import { macRequestStateText } from './assignment-presentation'
import { ScriptStepsCell } from './ScriptStepsCell'
import type { MacRequest, PackageCatalogueAPI } from './package-catalogue-api'

function MacCell({ row }: { readonly row: MacRequest }) {
  const name = mdmEnrolmentName(row, `Enrolment ${row.enrolmentId}`)
  const logical = secondaryName(name, row)
  const serial = row.serialNumber?.trim() || null
  return (
    <>
      <Link
        to={deviceRecordHref('enrolment', row.enrolmentId)}
        title={row.enrolmentId}
      >
        {name}
      </Link>
      {logical ? (
        <div>
          <small>Logical name: {logical}</small>
        </div>
      ) : null}
      {serial ? (
        <div>
          <small>
            Serial <span className="ui-machine-value">{serial}</span>
          </small>
        </div>
      ) : null}
    </>
  )
}

/** What someone asked for on one Mac when scripts run for it (issue 2944). */
export function MacRequestsSection({
  api,
  itemId,
  itemName,
  canReadScriptOutput,
}: {
  readonly api: Pick<
    PackageCatalogueAPI,
    'readMacRequests' | 'readScriptOutput'
  >
  readonly itemId: string
  readonly itemName: string
  readonly canReadScriptOutput: boolean
}) {
  const { state, reload } = useConsoleQuery({
    key: itemId,
    load: () => api.readMacRequests(itemId),
  })
  return (
    <section aria-label="Asked for on one Mac">
      <h3>Asked for on one Mac</h3>
      <p>
        Uninstalls, and one-off and self-service installs that run scripts. Each
        script gets one try.
      </p>
      {state.status === 'loading' ? (
        <DataLoadingState
          label="Loading what was asked for on one Mac"
          rows={1}
        />
      ) : state.status === 'error' ? (
        <DataErrorState
          subject="what was asked for on one Mac"
          unchanged="Nothing is shown until they load."
        />
      ) : state.data.length === 0 ? (
        <p>None yet.</p>
      ) : (
        <Table
          caption={`${itemName}: asked for on one Mac`}
          rows={state.data}
          rowKey={(row: MacRequest) => row.id}
          columns={[
            {
              key: 'enrolmentId',
              header: 'Mac',
              render: (row: MacRequest) => <MacCell row={row} />,
            },
            {
              key: 'kind',
              header: 'Asked for',
              render: (row: MacRequest) => (
                <>
                  {row.kind === 'uninstall' ? 'Uninstall' : 'Install'}, version{' '}
                  {row.targetVersion}
                  {row.selfService ? ' from self-service' : ''},{' '}
                  <Timestamp
                    value={{ kind: 'rfc3339', value: row.requestedAt }}
                  />
                </>
              ),
            },
            {
              key: 'state',
              header: 'State',
              render: (row: MacRequest) => macRequestStateText(row),
            },
            {
              key: 'scripts',
              header: 'Scripts',
              render: (row: MacRequest) => (
                <ScriptStepsCell
                  steps={row.scripts}
                  enrolmentId={row.enrolmentId}
                  readOutput={
                    canReadScriptOutput
                      ? (step) => api.readScriptOutput(itemId, step.id)
                      : undefined
                  }
                />
              ),
            },
          ]}
        />
      )}
      <Button variant="secondary" onClick={reload}>
        Refresh this list
      </Button>
    </section>
  )
}
