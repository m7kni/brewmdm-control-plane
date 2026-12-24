import { Link } from 'react-router'
import {
  ListPage,
  QueryBoundary,
  RefreshButton,
  Table,
  Timestamp,
} from '../../components'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  createOperationsApiClient,
  type CampaignSummary,
} from './operations-api'
import { operationLabel } from './operation-view'
import { campaignStateText } from './CampaignDetailPage'

export function CampaignsPage({ cursor }: { readonly cursor?: string }) {
  const query = useConsoleQuery({
    key: 'campaigns:' + (cursor ?? ''),
    load: () => createOperationsApiClient().listCampaigns(cursor),
    poll: (options) =>
      createOperationsApiClient().listCampaigns(cursor, options),
    count: (page) => page.items.length,
  })
  return (
    <ListPage
      eyebrow="Activity"
      title="Campaigns"
      description="Package operations sent to devices in batches, newest first."
      actions={
        <>
          <Link to="/activity">Back to Operations</Link>
          <RefreshButton onClick={query.reload} />
        </>
      }
    >
      {query.lastRead && (
        <p>Last read {query.lastRead.toLocaleTimeString()}.</p>
      )}
      {cursor && <Link to="/activity?list=campaigns">Newest campaigns</Link>}
      <QueryBoundary
        state={query.state}
        subject="campaigns"
        capability="operations.read"
        onRetry={query.reload}
        empty={{
          when: (page) => page.items.length === 0,
          view: <p>No campaigns to show.</p>,
        }}
      >
        {(page) => (
          <>
            <CampaignRows items={page.items} />
            {page.nextCursor && (
              <Link
                to={
                  '/activity?list=campaigns&cursor=' +
                  encodeURIComponent(page.nextCursor)
                }
              >
                Older campaigns
              </Link>
            )}
          </>
        )}
      </QueryBoundary>
    </ListPage>
  )
}

export function CampaignRows({ items }: { readonly items: CampaignSummary[] }) {
  return (
    <Table
      caption="Campaigns"
      rows={items}
      rowKey={(item) => item.campaignId}
      rowHref={(item) => '/activity/campaigns/' + item.campaignId}
      columns={[
        {
          key: 'operation',
          header: 'Operation',
          primary: true,
          render: (item) => (
            <Link to={'/activity/campaigns/' + item.campaignId}>
              {operationLabel(item.operation.kind)}{' '}
              {item.operation.target.identity}
            </Link>
          ),
        },
        {
          key: 'state',
          header: 'State',
          render: (item) => campaignStateText[item.state],
        },
        {
          key: 'currentStage',
          header: 'Stage',
          render: (item) => `${item.currentStage} of ${item.stageCount}`,
        },
        {
          key: 'createdAt',
          header: 'Created',
          render: (item) => (
            <Timestamp
              value={{ kind: 'unix-seconds', value: item.createdAt }}
            />
          ),
        },
      ]}
    />
  )
}
