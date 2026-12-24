import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const {
  GovernancePage,
  GovernanceTable,
  MaintenanceHealthTable,
  createGovernanceRequestGuard,
  filterGovernanceRows,
  governanceFactsMatchQuery,
  governanceVisibleCSV,
  governanceRefreshFailureMessage,
  governanceRouteQueryKey,
  quotaColumns,
  sortGovernanceRows,
  usageColumns,
  previewColumns,
} = await server.ssrLoadModule('/src/features/governance/GovernancePage.tsx')

const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const { consoleRouteForPath } = await server.ssrLoadModule(
  '/src/app/route-manifest.ts',
)
const { statedPositionFacts } = await server.ssrLoadModule(
  '/src/features/governance/stated-positions.tsx',
)

test.after(async () => {
  await server.close()
})

function renderGovernancePage() {
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: ['/settings/governance'] },
      createElement(
        CapabilityProvider,
        {
          role: 'auditor',
          ownerAuthority: false,
          sessionIdentity: {},
          capabilities: ['governance.read'],
        },
        createElement(GovernancePage),
      ),
    ),
  )
}

test('governance opens on admission quotas, before the stated positions', () => {
  const markup = renderGovernancePage()
  const quotas = markup.indexOf('>Admission quotas</h2>')
  const loading = markup.indexOf('Loading admission quota state')
  const positions = markup.indexOf('>Stated positions</h2>')
  assert.ok(quotas !== -1 && loading !== -1 && positions !== -1)
  assert.ok(
    quotas < loading && loading < positions,
    'quota results must have the first section while loading',
  )
})

test('the admission search is available before the first quota response', () => {
  const markup = renderGovernancePage()
  assert.match(markup, /Search admission quota state/)
  assert.match(markup, /<input[^>]*type="search"/)
  assert.ok(
    markup.indexOf('Search admission quota state') <
      markup.indexOf('Loading admission quota state'),
  )
})

test('maintenance health links to the database maintenance settings', () => {
  const target = renderGovernancePage().match(
    /href="([^"\s]+)"[^>]*>Database maintenance settings<\/a>/u,
  )?.[1]
  assert.equal(
    target,
    '/settings/features#setting-maintenance.transient.cadenceSeconds',
  )
  assert.equal(
    consoleRouteForPath(target.split('#')[0])?.capability,
    'governance.read',
  )
})

test('governance refreshes publish only for the latest generation', () => {
  const guard = createGovernanceRequestGuard()
  const first = guard.begin()
  const second = guard.begin()
  assert.equal(guard.isCurrent(first), false)
  assert.equal(guard.isCurrent(second), true)
})

test('governance retains facts only for a failed refresh of the same canonical route query', () => {
  const activeQuery = governanceRouteQueryKey(
    '/governance',
    '?section=retention',
  )
  assert.equal(governanceFactsMatchQuery(activeQuery, activeQuery), true)
  assert.equal(
    governanceFactsMatchQuery(
      activeQuery,
      governanceRouteQueryKey('/governance', '?section=quotas'),
    ),
    false,
  )
  assert.equal(
    governanceFactsMatchQuery(
      activeQuery,
      governanceRouteQueryKey('/reports', ''),
    ),
    false,
  )
  assert.equal(governanceFactsMatchQuery(null, activeQuery), false)
  assert.equal(
    governanceRefreshFailureMessage(
      'Retention preview',
      true,
      'The governance service is unavailable. Try again.',
    ),
    'Retention preview could not be refreshed. The governance service is unavailable. Try again. The facts already shown remain available; retry when ready.',
  )
  assert.equal(
    governanceRefreshFailureMessage(
      'Retention preview',
      false,
      'The governance service is unavailable. Try again.',
    ),
    'Retention preview could not be loaded. The governance service is unavailable. Try again.',
  )
})

test('all bounded governance columns use the explicit controlled Table sort contract', () => {
  for (const columns of [quotaColumns, usageColumns, previewColumns]) {
    assert.ok(columns.every((column) => column.sortKey === column.key))
    assert.ok(columns.every((column) => column.sortable === undefined))
  }

  const markup = renderToStaticMarkup(
    createElement(GovernanceTable, {
      caption: 'Quota state',
      columns: quotaColumns,
      rows: [
        { surface: 'zeta', state: 'available', retryAt: null },
        {
          surface: 'alpha',
          state: 'cooldown',
          retryAt: '2026-08-08T10:00:00Z',
        },
      ],
      rowKey: (row) => row.surface,
      initialSort: { key: 'surface', direction: 'ascending' },
    }),
  )
  assert.match(markup, /aria-sort="ascending"/)
  assert.ok(markup.indexOf('alpha') < markup.indexOf('zeta'))
})

test('governance pagination describes one matching record in the singular', () => {
  const markup = renderToStaticMarkup(
    createElement(GovernanceTable, {
      caption: 'Quota state',
      columns: quotaColumns,
      rows: [{ surface: 'fixture', state: 'available', retryAt: null }],
      rowKey: (row) => row.surface,
      initialSort: { key: 'surface', direction: 'ascending' },
    }),
  )
  assert.match(markup, /Page 1 of 1; 1 matching record\./u)
})

test('populated legacy preview headers describe matches and cutoff, not deletion eligibility', () => {
  assert.deepEqual(
    previewColumns.map((column) => column.header),
    ['Retention class', 'Legacy-window matches', 'Legacy-window cutoff'],
  )
})

test('governance sorting is stable and numeric rather than lexicographic', () => {
  const rows = [
    { scope: 'ten', consumption: 10, ceiling: 20, windowEndsAt: null },
    { scope: 'two', consumption: 2, ceiling: 20, windowEndsAt: null },
  ]
  assert.deepEqual(
    sortGovernanceRows(rows, {
      key: 'consumption',
      direction: 'ascending',
    }).map((row) => row.scope),
    ['two', 'ten'],
  )
  assert.deepEqual(
    sortGovernanceRows(rows, {
      key: 'consumption',
      direction: 'descending',
    }).map((row) => row.scope),
    ['ten', 'two'],
  )
})

test('governance visible CSV uses presented column labels and formula-safe cells', () => {
  const csv = governanceVisibleCSV(quotaColumns, [
    { surface: '=unsafe', state: 'available', retryAt: null },
  ])
  assert.match(csv, /^"Admission surface","State","Retry"/)
  assert.match(csv, /"'=unsafe"/)
  assert.doesNotMatch(csv, /"surface"/)
})

test('governance search filters every bounded row field', () => {
  const rows = [
    { scope: 'fleet', consumption: 2 },
    { scope: 'email', consumption: 10 },
  ]
  assert.deepEqual(filterGovernanceRows(rows, 'EMAIL'), [rows[1]])
  assert.deepEqual(filterGovernanceRows(rows, '2'), [rows[0]])
})

test('Intune maintenance distinguishes an overdue sync from a recorded failure', () => {
  const domain = {
    domain: 'external_device_metadata',
    receiptState: 'recorded',
    lastCompletedAt: '2026-09-26T00:00:00Z',
    cursorState: 'scheduled',
    leaseState: 'none',
    dueState: 'scheduled',
    lastErrorClass: 'none',
    lastErrorAt: null,
    backlogState: 'not-indicated',
  }
  const render = (overrides) =>
    renderToStaticMarkup(
      createElement(MaintenanceHealthTable, {
        domains: [{ ...domain, ...overrides }],
      }),
    )
  const failure = {
    lastErrorClass: 'storage-unavailable',
    lastErrorAt: '2026-09-25T00:00:00Z',
  }

  const overdue = render({ dueState: 'overdue' })
  assert.match(
    overdue,
    /The recorded maintenance schedule shows that Intune sync is overdue.*may be out of date/,
  )
  assert.doesNotMatch(overdue, /recorded maintenance failure/)

  const failed = render(failure)
  assert.match(failed, /recorded maintenance failure.*error class and time/)
  assert.doesNotMatch(failed, /Intune sync is overdue/)
  assert.match(failed, /2026-09-26T00:00:00\.000Z/)
  assert.match(failed, /2026-09-25T00:00:00\.000Z/)

  const other = render({ ...failure, domain: 'quota', dueState: 'overdue' })
  assert.doesNotMatch(other, /Intune sync|recorded maintenance failure/)
})

test('Intune sync shows a success separately from a later failure', () => {
  const domain = {
    domain: 'external_device_metadata',
    receiptState: 'recorded',
    lastCompletedAt: '2026-09-25T00:00:00Z',
    cursorState: 'run-attached',
    leaseState: 'none',
    dueState: 'due',
    lastErrorClass: 'task-failed',
    lastErrorAt: '2026-09-26T00:00:00Z',
    backlogState: 'not-indicated',
  }
  const render = (overrides) =>
    renderToStaticMarkup(
      createElement(MaintenanceHealthTable, {
        domains: [{ ...domain, ...overrides }],
      }),
    )

  const withSuccess = render({})
  assert.match(
    withSuccess,
    /Last recorded successful sync<\/div>(?:(?!<\/td>).)*dateTime="2026-09-25T00:00:00\.000Z"/,
  )
  assert.match(
    withSuccess,
    /Last recorded maintenance failure<\/div>(?:(?!<\/td>).)*dateTime="2026-09-26T00:00:00\.000Z"/,
  )

  const withoutSuccess = render({
    receiptState: 'absent',
    lastCompletedAt: null,
    backlogState: 'unknown',
  })
  assert.match(
    withoutSuccess,
    /Last recorded successful sync<\/div>Not recorded/,
  )
  assert.match(withoutSuccess, /dateTime="2026-09-26T00:00:00\.000Z"/)
  assert.doesNotMatch(
    render({ domain: 'quota' }),
    /Last recorded successful sync|Last recorded maintenance failure/,
  )
})

const statedPolicy = {
  revision: 6,
  updatedAt: '2026-09-25T00:00:00Z',
  items: [],
}
const runtimePolicy = {
  rawEvidenceRetentionDays: 7,
  historyRetentionDays: 30,
  maintenanceCadenceSeconds: 7200,
  maintenanceBatchSize: 100,
  revision: 1,
}

function renderFacts(input) {
  return renderToStaticMarkup(
    createElement(
      'dl',
      null,
      ...statedPositionFacts(input).map((fact) =>
        createElement(
          'div',
          { key: fact.key },
          fact.label,
          ': ',
          fact.value,
          ';',
        ),
      ),
    ),
  )
}

test('stated positions read the loaded facts and never present an unread fact as a value', () => {
  const loaded = renderFacts({
    stated: statedPolicy,
    statedState: 'ready',
    runtime: runtimePolicy,
    runtimeState: 'ready',
    maintenance: [],
    maintenanceState: 'ready',
  })
  assert.match(loaded, /Retention policy revision: 6;/)
  assert.match(loaded, /Maintenance cadence: Every 2 hours;/)
  assert.match(loaded, /No attention signals/)
  // A revision is a bare number, so the stated editor's own "Revision 6" line
  // stays the only text that names it that way.
  assert.doesNotMatch(loaded, /Revision 6/)

  const loading = renderFacts({
    stated: null,
    statedState: 'loading',
    runtime: null,
    runtimeState: 'loading',
    maintenance: null,
    maintenanceState: 'loading',
  })
  assert.equal((loading.match(/Loading/g) ?? []).length, 4)

  const failed = renderFacts({
    stated: null,
    statedState: 'failed',
    runtime: null,
    runtimeState: 'failed',
    maintenance: null,
    maintenanceState: 'failed',
  })
  assert.equal((failed.match(/Unavailable/g) ?? []).length, 4)
  assert.doesNotMatch(failed, /: 0;|No attention signals|OK/)
})

test('maintenance attention is a failing stated position, not a quiet one', () => {
  const html = renderFacts({
    stated: statedPolicy,
    statedState: 'ready',
    runtime: runtimePolicy,
    runtimeState: 'ready',
    maintenance: [
      {
        domain: 'retention',
        receiptState: 'recorded',
        lastCompletedAt: '2026-09-25T00:00:00Z',
        cursorState: 'scheduled',
        leaseState: 'none',
        dueState: 'overdue',
        lastErrorClass: 'none',
        lastErrorAt: null,
        backlogState: 'not-indicated',
      },
    ],
    maintenanceState: 'ready',
  })
  assert.match(html, /data-status="fail"/)
  assert.match(html, />Failure</)
  assert.match(html, /Attention needed/)
})

test('governance page header uses the shared archetype', async () => {
  const { readFile } = await import('node:fs/promises')
  const source = await readFile(
    new URL('./GovernancePage.tsx', import.meta.url),
    'utf8',
  )
  assert.match(source, /<PageHeader/)
  assert.doesNotMatch(source, /console-page__header/)
})

test('the governance pager sits in one row', () => {
  const html = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(GovernanceTable, {
        caption: 'Admission quotas',
        columns: quotaColumns,
        rows: [],
        rowKey: (item) => item.surface,
        initialSort: { key: 'surface', direction: 'ascending' },
        fallback: null,
      }),
    ),
  )
  assert.match(
    html,
    /<div class="ui-action-row"><button[^>]*>Previous<\/button>/u,
  )
})
