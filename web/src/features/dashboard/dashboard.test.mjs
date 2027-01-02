import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const {
  dashboardAgentReleaseMismatchDetail,
  dashboardFailedOperationTargetsDetail,
  DashboardContent,
  dashboardObservationState,
} = await server.ssrLoadModule('/src/features/dashboard/DashboardPage.tsx')
const { SetupCardBody, setupSteps } = await server.ssrLoadModule(
  '/src/features/dashboard/SetupCard.tsx',
)
const { connectorRows: rowsFor } = await server.ssrLoadModule(
  '/src/features/settings-setup/connector-status.ts',
)
const connectorRows = (reads) => rowsFor(reads, { registerAppsLocation: true })
const { HealthStrip } = await server.ssrLoadModule('/src/app/HealthBanner.tsx')
const {
  advisoryHealthConditions,
  maintenanceHealthConditions,
  notificationHealthConditions,
  credentialAlarmHealthConditions,
  replaceHealthSource,
} = await server.ssrLoadModule('/src/app/HealthBanner.tsx')
const { adeTokenRenewalRunbookHref, isRunbookHref } =
  await server.ssrLoadModule('/src/lib/runbook-links.ts')
const { parseCredentialAlarmRead } = await server.ssrLoadModule(
  '/src/app/platform-health-api.ts',
)
const { consoleRoutes } = await server.ssrLoadModule(
  '/src/app/route-manifest.ts',
)
const { sessionExpiresSoon } = await server.ssrLoadModule(
  '/src/primary-auth-flows.tsx',
)

test.after(async () => {
  await server.close()
})

const access = {
  fleet: true,
  updates: true,
  policy: true,
  operations: true,
  governance: true,
  pushSetup: false,
  notifications: true,
}

test('a late older health refresh cannot replace a newer result for the same source', () => {
  const old = [{ id: 'maintenance:retention', message: 'old', href: '/system' }]
  const current = [
    { id: 'maintenance:retention', message: 'new', href: '/system' },
  ]
  assert.deepEqual(
    replaceHealthSource(current, 'maintenance', old, 1, 2),
    current,
  )
  assert.deepEqual(
    replaceHealthSource(old, 'maintenance', current, 2, 2),
    current,
  )
})

test('reported invalid MDM declarations become attention, without treating missing evidence as healthy', () => {
  const failed = dashboardFindings(
    {
      mdmDeclarations: {
        invalid: 1,
        observedAt: '2026-09-25T00:00:00Z',
        firstIdentifier: 'test.invalid',
      },
    },
    access,
  )
  assert.deepEqual(
    failed.map(({ title, count, href }) => ({ title, count, href })),
    [
      {
        title: 'Invalid MDM declarations',
        count: 1,
        href: '/library/declarations?status=invalid',
      },
    ],
  )
  assert.equal(
    failed[0].detail,
    'MDM declaration. Invalid items reported by active device enrolments.',
  )
  assert.equal(failed[0].actionLabel, 'View invalid items')
  assert.match(failed[0].source, /active device enrolments/u)
  assert.deepEqual(dashboardFindings({}, access), [])
})

test('the declaration action addresses the exact enrolment and uses the report time', () => {
  const enrolmentId = '11111111-1111-4111-8111-111111111111'
  const observedAt = '2026-09-24T00:00:00Z'
  const focusKey = 'a'.repeat(64)
  const dashboard = {
    mdmDeclarations: {
      invalid: 2,
      observedAt: '2026-09-25T00:00:00Z',
      firstIdentifier: 'test.invalid',
      firstName: 'Office Wi-Fi',
      firstInvalid: { enrolmentId, observedAt, focusKey },
    },
  }
  const [item] = dashboardFindings(dashboard, access)
  assert.equal(item.actionLabel, 'View invalid items')
  assert.equal(item.href, '/library/declarations?status=invalid')
  assert.match(item.detail, /Office Wi-Fi and 1 more/)
  assert.equal(item.count, 2)
  assert.equal(item.observedAt, observedAt)
  assert.deepEqual(
    dashboardFindings(dashboard, { ...access, fleet: false }),
    [],
  )
})

test('stale source observations are distinguished from fresh and unavailable ones', () => {
  const now = new Date('2026-09-27T12:00:00Z')
  assert.equal(
    dashboardObservationState('2026-09-27T11:30:00Z', now),
    'current',
  )
  assert.equal(dashboardObservationState('2026-09-26T11:59:00Z', now), 'stale')
  assert.equal(dashboardObservationState(null, now), 'unknown')
})

test('dashboard attention includes actionable maintenance with no fleet attention', () => {
  const domains = [
    {
      domain: 'quota',
      receiptState: 'present',
      lastCompletedAt: '2026-09-25T00:00:00Z',
      cursorState: 'ready',
      leaseState: 'none',
      dueState: 'overdue',
      lastErrorClass: 'storage_unavailable',
      lastErrorAt: '2026-09-25T00:00:00Z',
      backlogState: 'possible',
    },
  ]
  const item = dashboardFindings({}, access, domains)
  assert.deepEqual(
    item.map(({ count, href, title }) => ({ count, href, title })),
    [{ count: 1, href: '/settings/system', title: 'Maintenance health' }],
  )
  assert.deepEqual(
    dashboardFindings({}, { ...access, governance: false }, domains),
    [],
  )
})

test('mixed fleet puts recent failed targets ahead of drift and routine work', () => {
  const observedAt = '2026-11-01T12:00:00Z'
  const failedAt = '2026-11-01T11:00:00Z'
  const operationId = '55555555-5555-4555-8555-555555555555'
  const [next] = dashboardFindings(
    {
      outdatedPackages: { count: 20, observedAt, packages: [] },
      liveness: { current: 4, stale: 2, neverSeen: 0, retired: 3, observedAt },
      operations: {
        running: 4,
        queued: 5,
        recentlyFailed: 1,
        observedAt,
        latestFailure: { operationId, observedAt: failedAt },
      },
    },
    access,
  )
  assert.deepEqual(
    { state: next.state, href: next.href, observedAt: next.observedAt },
    {
      state: 'Failed',
      href: `/activity/operations/${operationId}?state=failed`,
      observedAt: failedAt,
    },
  )
})

test('failed target handoff does not guess a parent or use the operation summary clock', () => {
  const observedAt = '2026-11-01T12:00:00Z'
  const failedAt = '2026-11-01T11:00:00Z'
  const tile = { running: 0, queued: 0, recentlyFailed: 2, observedAt }
  const failures = (operations) => dashboardFindings({ operations }, access)
  const [ambiguous] = failures({
    ...tile,
    latestFailure: { operationId: null, observedAt: failedAt },
  })
  assert.equal(ambiguous.href, '/activity')
  assert.equal(ambiguous.observedAt, failedAt)
  const [missing] = failures(tile)
  assert.equal(missing.href, '/activity')
  assert.equal(missing.observedAt, null)
  assert.deepEqual(failures({ ...tile, recentlyFailed: 0 }), [])
})

test('attention items keep persisted counts separate and use existing drill-through paths', () => {
  const items = dashboardFindings(
    {
      outdatedPackages: {
        count: 2,
        observedAt: '2026-08-11T12:00:00Z',
        packages: [],
      },
      agentReleaseMismatch: {
        count: 3,
        observedAt: '2026-08-11T12:00:00Z',
      },
      liveness: {
        current: 4,
        stale: 5,
        neverSeen: 6,
        retired: 7,
        observedAt: '2026-08-11T12:00:00Z',
      },
      policyDeviation: {
        count: 8,
        observedAt: '2026-08-11T12:00:00Z',
      },
      operations: {
        running: 9,
        queued: 10,
        recentlyFailed: 11,
        observedAt: '2026-08-11T12:00:00Z',
        latestFailure: {
          operationId: null,
          observedAt: '2026-08-11T12:00:00Z',
        },
      },
    },
    access,
  )

  assert.deepEqual(
    items
      .map(({ count, href }) => ({ count, href }))
      .sort((a, b) => a.count - b.count),
    [
      { count: 2, href: '/software?outdated=true' },
      { count: 3, href: '/devices?agentReleaseMismatch=true&showHidden=1' },
      { count: 5, href: '/devices?liveness=stale&showHidden=1' },
      { count: 6, href: '/devices?liveness=never-seen&showHidden=1' },
      { count: 7, href: '/devices?retired=true&showHidden=1' },
      { count: 8, href: '/devices?policyDeviation=true&showHidden=1' },
      { count: 9, href: '/activity?state=active' },
      { count: 10, href: '/activity?state=active' },
      { count: 11, href: '/activity' },
    ],
  )
  assert.equal(
    items.some(({ count }) => count === 42),
    false,
  )
  assert.ok(
    items.every(({ observedAt }) => observedAt === '2026-08-11T12:00:00Z'),
  )
  assert.equal(
    items.find(({ title }) => title === 'Agents behind active release').detail,
    dashboardAgentReleaseMismatchDetail,
  )
  assert.equal(
    items.find(({ title }) => title === 'Recently failed operation targets')
      .detail,
    dashboardFailedOperationTargetsDetail,
  )
})

test('dashboard caveats retain comparison and failure-window qualifiers', () => {
  assert.equal(
    dashboardAgentReleaseMismatchDetail,
    'Mac agents behind the active release for their ring and variant. Versions that cannot be compared are excluded from this count.',
  )
  assert.equal(
    dashboardFailedOperationTargetsDetail,
    'Failed targets observed in the last 24 hours. Open the full operations list to review target outcomes, including operations still in progress.',
  )
})

test('attention items do not expose projections withheld by capability', () => {
  const items = dashboardFindings(
    {
      agentReleaseMismatch: { count: 3, observedAt: null },
      policyDeviation: { count: 4, observedAt: null },
      operations: {
        running: 5,
        queued: 6,
        recentlyFailed: 7,
        observedAt: null,
      },
      liveness: {
        current: 1,
        stale: 2,
        neverSeen: null,
        retired: 0,
        observedAt: null,
      },
    },
    { fleet: false, updates: false, policy: false, operations: true },
  )

  assert.deepEqual(
    items
      .map(({ count, href }) => ({ count, href }))
      .sort((a, b) => a.count - b.count),
    [
      { count: 5, href: '/activity?state=active' },
      { count: 6, href: '/activity?state=active' },
      { count: 7, href: '/activity' },
    ],
  )
})

function renderInRouter(element) {
  return renderToStaticMarkup(
    createElement(MemoryRouter, { initialEntries: ['/'] }, element),
  )
}

const configuredReads = {
  push: {
    kind: 'ready',
    value: {
      readAt: '2026-11-01T00:00:00Z',
      certificate: {
        status: 'active',
        topic: 'com.apple.mgmt.External.example',
        expiresAt: '2027-11-01T00:00:00Z',
        accountHint: null,
      },
      pending: false,
    },
  },
  alarms: {
    kind: 'ready',
    value: { asOf: '2026-11-01T00:00:00Z', alarms: [] },
  },
  serviceCertificates: { kind: 'denied' },
  enrolmentIssuer: { kind: 'not-read' },
  identityProvider: {
    kind: 'ready',
    value: {
      connection: {
        issuer: 'https://idp.example.test',
        clientId: 'brewmdm',
        redirectUri: 'https://brewmdm.example.test/callback',
        jitEnabled: false,
        revision: 1,
        secretReferenceConfigured: true,
      },
    },
  },
  notificationSinks: { kind: 'denied' },
  adeToken: { kind: 'not-read' },
  appsLocations: { kind: 'not-read' },
}

const receivedAt = new Date('2026-11-01T12:00:00Z')
const observedAt = '2026-11-01T11:30:00Z'
const quietDashboard = {
  liveness: { current: 4, stale: 0, neverSeen: 0, retired: 0, observedAt },
  outdatedPackages: { count: 0, packages: [], observedAt: null },
  agentReleaseMismatch: { count: 0, observedAt: null },
  policyDeviation: { count: 0, observedAt: null },
  operations: { running: 0, queued: 0, recentlyFailed: 0, observedAt: null },
}

function renderDashboard(props = {}) {
  return renderInRouter(
    createElement(DashboardContent, {
      access,
      fallbackClock: receivedAt,
      fleet: { status: 'loaded', dashboard: quietDashboard, receivedAt },
      healthReads: {
        maintenanceHealth: { kind: 'ready', value: [] },
        alarms: configuredReads.alarms,
        notificationSinks: { kind: 'ready', value: [] },
      },
      onRetry: () => {},
      setupRows: connectorRows(configuredReads),
      ...props,
    }),
  )
}

function visibleText(markup) {
  return markup
    .replace(/<[^>]*>/gu, ' ')
    .replace(/\s+/gu, ' ')
    .trim()
}

function renderedLinks(markup) {
  return Array.from(
    markup.matchAll(/<a\b([^>]*)>(.*?)<\/a>/gsu),
    ([, attributes, content]) => ({
      href: attributes
        .match(/(?:^|\s)href="([^"]*)"/u)?.[1]
        .replaceAll('&amp;', '&'),
      text: visibleText(content),
    }),
  )
}

function dashboardFindings(dashboard, grants, maintenanceDomains = []) {
  const markup = renderDashboard({
    access: { ...access, ...grants },
    fleet: { status: 'loaded', dashboard, receivedAt },
    healthReads: {
      maintenanceHealth: { kind: 'ready', value: maintenanceDomains },
      alarms: configuredReads.alarms,
      notificationSinks: { kind: 'ready', value: [] },
    },
    setupRows: [],
  })
  return Array.from(markup.matchAll(/<table\b[^>]*>(.*?)<\/table>/gsu))
    .map(([, table]) => table)
    .filter((table) =>
      /<caption[^>]*>(?:Attention findings|Fleet changes)<\/caption>/u.test(
        table,
      ),
    )
    .flatMap((table) => Array.from(table.matchAll(/<tr\b[^>]*>(.*?)<\/tr>/gsu)))
    .flatMap(([, row]) => {
      const cells = Array.from(
        row.matchAll(/<td\b[^>]*>(.*?)<\/td>/gsu),
        ([, cell]) => cell,
      )
      if (cells.length === 0) return []
      const [finding, state, count, observation] = cells
      const [title, detail] = finding.split(
        '<span class="dashboard-attention__detail">',
      )
      assert.ok(detail, 'each finding includes its cause beneath the title')
      const action = renderedLinks(detail)[0]
      const time = observation.match(/\bdatetime="([^"]*)"/iu)?.[1]
      return [
        {
          title: visibleText(title),
          count: Number(visibleText(count)),
          state: visibleText(state),
          href: action?.href ?? renderedLinks(title)[0]?.href,
          actionLabel: action?.text,
          detail: visibleText(detail.replace(/<a\b[^>]*>.*?<\/a>/gsu, '')),
          source: visibleText(observation),
          observedAt: time?.replace(/\.000Z$/u, 'Z') ?? null,
        },
      ]
    })
}

function assertLink(markup, href, text) {
  assert.ok(
    renderedLinks(markup).some(
      (link) => link.href === href && link.text === text,
    ),
    `missing link ${JSON.stringify({ href, text })}`,
  )
}

test('MDM-only observations reach the scorecards and the Needs attention findings', async () => {
  const { createOwnerApiClient } =
    await server.ssrLoadModule('/src/admin-api.ts')
  const mdmCounts = { agentOnly: 0, mdmOnly: 2, dualChannel: 0 }
  const client = createOwnerApiClient({
    cookies: () => '__Host-brewmdm-csrf=fixture',
    fetch: async () =>
      Response.json({
        ...quietDashboard,
        liveness: {
          current: 2,
          stale: 1,
          neverSeen: 0,
          retired: 0,
          observedAt,
          currentByManagement: mdmCounts,
          staleByManagement: { ...mdmCounts, mdmOnly: 1 },
        },
        policyDeviation: {
          count: 1,
          observedAt,
          byManagement: { ...mdmCounts, mdmOnly: 1 },
          stalePosture: 1,
          unknownPosture: 1,
          devices: [
            {
              id: '11111111-1111-4111-8111-111111111111',
              name: 'iPad',
              source: 'enrolment',
              homebrew: false,
              mdm: true,
              observedAt,
            },
          ],
        },
      }),
  })
  const dashboard = await client.getFleetDashboard()
  const items = dashboardFindings(dashboard, access)
  assert.deepEqual(
    items.map(({ title, count, href }) => ({ title, count, href })),
    [
      {
        title: 'Policy deviations',
        count: 1,
        href: '#policy-deviations',
      },
      {
        title: 'Stale devices',
        count: 1,
        href: '/devices?liveness=stale&showHidden=1',
      },
    ],
  )
  const markup = renderDashboard({
    fleet: { status: 'loaded', dashboard, receivedAt },
  })
  const current = markup.match(/>Current devices<.*?<\/article>/u)?.[0] ?? ''
  assertLink(current, '/devices?liveness=current&showHidden=1', '2')
  assert.match(
    visibleText(current),
    /0 agent only · 2 MDM only · 0 agent \+ MDM/u,
  )
  const policy =
    markup.match(/<p[^>]*>Policy deviations<\/p>.*?<\/article>/u)?.[0] ?? ''
  assertLink(policy, '#policy-deviations', '1')
  assert.match(visibleText(policy), /MDM posture: 1 stale, 1 unknown/u)
  const liveness = markup.match(/>Device liveness<\/h2>.*?<\/dl>/u)?.[0] ?? ''
  assertLink(liveness, '/devices?liveness=current&showHidden=1', '2')
  assertLink(liveness, '/devices?liveness=stale&showHidden=1', '1')
  assert.match(markup, /Partial evidence/u)
  assert.doesNotMatch(markup, /No fleet observations yet|No issues recorded/u)
})

test('the policy count and attention finding link to the same admitted devices from both sources', () => {
  const dual = '22222222-2222-4222-8222-222222222222'
  const mdm = '33333333-3333-4333-8333-333333333333'
  const devices = [
    {
      id: dual,
      name: 'Dual Mac',
      source: 'agent',
      homebrew: true,
      mdm: false,
      observedAt,
    },
    {
      id: mdm,
      name: 'iPad',
      source: 'enrolment',
      homebrew: false,
      mdm: true,
      observedAt,
    },
  ]
  const tile = {
    count: 2,
    observedAt,
    byManagement: { agentOnly: 0, mdmOnly: 1, dualChannel: 1 },
    devices,
  }
  const render = (policyDeviation) =>
    renderDashboard({
      fleet: {
        status: 'loaded',
        dashboard: { ...quietDashboard, policyDeviation },
        receivedAt,
      },
    })
  const markup = render(tile)
  const policy =
    markup.match(/<p[^>]*>Policy deviations<\/p>.*?<\/article>/u)?.[0] ?? ''
  const finding =
    markup.match(
      /<tr[^>]*>(?:(?!<\/tr>).)*Policy deviations(?:(?!<\/tr>).)*<\/tr>/u,
    )?.[0] ?? ''
  assertLink(policy, '#policy-deviations', '2')
  assertLink(finding, '#policy-deviations', 'Review policy deviations')
  const review = (page) =>
    page.match(/<section id="policy-deviations">.*?<\/table>/u)?.[0] ?? ''
  const readback = review(markup)
  assert.deepEqual(renderedLinks(readback), [
    {
      href: `/devices/${dual}?tab=compliance&returnTo=%2F%23policy-deviation-agent-${dual}`,
      text: 'Dual Mac',
    },
    {
      href: `/devices/enrolments/${mdm}?tab=compliance&returnTo=%2F%23policy-deviation-enrolment-${mdm}#device-posture`,
      text: 'iPad',
    },
  ])
  const rows = Array.from(
    readback.matchAll(/<tr\b[^>]*>.*?<\/tr>/gu),
    ([row]) => visibleText(row),
  )
  assert.ok(
    rows.some(
      (row) => /Dual Mac Homebrew /u.test(row) && !row.includes('MDM posture'),
    ),
  )
  assert.ok(
    rows.some(
      (row) => /iPad.*MDM posture/u.test(row) && !row.includes('Homebrew'),
    ),
  )
  assert.doesNotMatch(visibleText(readback), /Showing the latest/u)
  const partial = review(render({ ...tile, devices: devices.slice(0, 1) }))
  assert.match(visibleText(partial), /Showing the latest 1 of 2/u)
  assertLink(
    partial,
    '/devices?policyDeviation=true&showHidden=1',
    'Review Homebrew policy deviations',
  )
  assertLink(partial, '/compliance/device-posture', 'Investigate MDM posture')
})

test('APNs card uses time left, not the age of the certificate record', () => {
  const uploadedAt = '2026-10-24T12:00:00Z'
  for (const [expiry, status] of [
    ['2027-10-24T12:00:00Z', null],
    ['2026-12-01T12:00:01Z', null],
    ['2026-12-01T12:00:00Z', /Expires within 30 days/u],
    ['2026-11-08T12:00:00Z', /Expires within 7 days/u],
    ['2026-11-01T12:00:00Z', /Expired, renewal required/u],
  ]) {
    const markup = renderDashboard({
      fleet: {
        status: 'loaded',
        receivedAt,
        dashboard: {
          ...quietDashboard,
          mdmPushExpiry: { expiresAt: expiry, observedAt: uploadedAt },
        },
      },
    })
    const card =
      markup.match(/APNs certificate expiry.*?<\/article>/u)?.[0] ?? ''
    assert.match(card, /Push certificate record.*2026-10-24T12:00:00\.000Z/u)
    assert.doesNotMatch(card, /Older than 24 hours/u)
    if (status === null)
      assert.doesNotMatch(card, /Expires within|Expired, renewal required/u)
    else assert.match(card, status)
  }
})

test('outdated package findings tell operators what is shown and where to review updates', () => {
  const markup = renderDashboard({
    fleet: {
      status: 'loaded',
      receivedAt,
      dashboard: {
        ...quietDashboard,
        outdatedPackages: {
          count: 2,
          observedAt,
          packages: [{ kind: 'formula', identity: 'example', deviceCount: 4 }],
        },
      },
    },
  })
  const outdated =
    markup.match(/>Outdated packages<\/h2>.*?<\/section>/u)?.[0] ?? ''
  assertLink(outdated, '/software?outdated=true', 'Review outdated packages')
  assert.match(visibleText(outdated), /example/u)
  assert.doesNotMatch(
    visibleText(markup),
    /backend response|completeness metadata|not tracked yet/u,
  )
})

function assertOrder(markup, ...labels) {
  const offsets = labels.map((label) => markup.indexOf(label))
  assert.ok(
    offsets.every((offset) => offset !== -1),
    labels.join(', '),
  )
  assert.deepEqual(
    offsets,
    [...offsets].sort((a, b) => a - b),
  )
}

test('a fresh tenant gets one required setup handoff before fleet work', () => {
  const markup = renderDashboard({
    setupRows: connectorRows({
      ...configuredReads,
      push: {
        kind: 'ready',
        value: { ...configuredReads.push.value, certificate: null },
      },
      identityProvider: { kind: 'ready', value: { connection: null } },
    }),
  })
  assert.equal(markup.match(/Next required step/gu)?.length, 1)
  assert.match(
    markup,
    /Linux agents can enrol without an Apple push certificate/u,
  )
  assertOrder(
    markup,
    'Apple push certificate',
    'Next required step',
    'Required for Apple devices',
    'href="/settings/mdm-onboarding"',
    '>Needs attention</h2>',
  )
  assert.match(
    markup,
    /href="\/settings\/mdm-onboarding"[^>]*>Set up push certificate<\/a>/u,
  )
  assert.doesNotMatch(markup, /href="\/settings\/authentication"/u)
  assert.ok(consoleRoutes.some(({ path, rail }) => path === '/' && rail))
  assert.ok(
    consoleRoutes.some(
      ({ path, navigation }) => path === '/settings' && navigation,
    ),
  )
})

test('the returning dashboard leads with reachable findings and keeps fleet changes below them', async () => {
  const { operationListFiltersFromSearchParams } = await server.ssrLoadModule(
    '/src/features/operations/operations-api.ts',
  )
  const dashboard = {
    ...quietDashboard,
    liveness: { ...quietDashboard.liveness, stale: 2, retired: 3 },
    operations: {
      running: 2,
      queued: 0,
      recentlyFailed: 2,
      observedAt,
      latestFailure: { operationId: null, observedAt },
    },
  }
  const markup = renderDashboard({
    fleet: { status: 'loaded', dashboard, receivedAt },
  })
  assert.doesNotMatch(markup, /Set up BrewMDM/u)
  assertOrder(
    markup,
    'href="/activity"',
    'href="/devices?liveness=stale&amp;showHidden=1"',
    'Fleet health scorecards',
    '>Fleet changes</h2>',
    'Running operation targets',
    'Lifecycle history',
    'Revoked agents',
  )
  const firstHref = markup.match(/href="([^"]+)"/u)?.[1]
  const target = new URL(firstHref, 'https://console.example.test')
  assert.ok(consoleRoutes.some(({ path }) => path === target.pathname))
  assert.equal(
    operationListFiltersFromSearchParams(target.searchParams).state,
    undefined,
  )
  assert.match(
    markup,
    /Failed targets observed in the last 24 hours.*full operations list.*operations still in progress/u,
  )
  assert.match(markup, /Operation target records.*2026-11-01T11:30:00\.000Z/u)
})

test('quiet, empty, partial, stale and failed reads do not tell the same story', () => {
  assert.match(renderDashboard(), /No direct attention items/u)
  assert.match(renderDashboard(), /Last report .*?<time/u)
  const empty = {
    ...quietDashboard,
    liveness: {
      current: 0,
      stale: 0,
      neverSeen: 0,
      retired: 0,
      observedAt: null,
    },
  }
  for (const [dashboard, state] of [
    [empty, /No fleet observations yet/u],
    [{ liveness: quietDashboard.liveness }, /Partial evidence/u],
    [
      {
        ...quietDashboard,
        liveness: {
          ...quietDashboard.liveness,
          observedAt: '2026-10-30T00:00:00Z',
        },
      },
      /Older evidence/u,
    ],
  ]) {
    const markup = renderDashboard({
      fleet: { status: 'loaded', dashboard, receivedAt },
    })
    assert.match(markup, state)
    assert.doesNotMatch(markup, /No direct attention items/u)
  }
  const failedRead = {
    fleet: {
      status: 'error',
      message: 'The service could not be reached.',
      retryable: true,
    },
    healthReads: {
      maintenanceHealth: { kind: 'ready', value: [] },
      alarms: configuredReads.alarms,
      notificationSinks: {
        kind: 'ready',
        value: [
          { lastSuccessAt: null, lastFailureAt: observedAt, pausedAt: null },
        ],
      },
    },
  }
  const markup = renderDashboard(failedRead)
  assertOrder(
    markup,
    'Fleet read failed',
    'href="/settings/notifications"',
    'Try again',
  )
  assert.match(
    markup,
    /Notification delivery records.*2026-11-01T11:30:00\.000Z/u,
  )
  assert.doesNotMatch(
    markup,
    /No direct attention items|No fleet observations yet/u,
  )
  // Independent evidence still ages when the fleet read has no receipt time.
  assert.doesNotMatch(markup, /Older than 24 hours/u)
  assert.match(
    renderDashboard({
      ...failedRead,
      fallbackClock: new Date('2026-11-02T12:00:00Z'),
    }),
    /Older than 24 hours/u,
  )
})

test('a dashboard with never-seen devices is not an empty fleet read', () => {
  const dashboard = {
    ...quietDashboard,
    liveness: {
      current: 0,
      stale: 0,
      neverSeen: 2,
      retired: 0,
      observedAt: null,
    },
  }
  const markup = renderDashboard({
    fleet: { status: 'loaded', dashboard, receivedAt },
  })
  const finding = markup.match(
    /<tr[^>]*>(?:(?!<\/tr>).)*Devices never seen(?:(?!<\/tr>).)*<\/tr>/u,
  )?.[0]
  assert.ok(finding, 'the counted devices have an attention row')
  const item = dashboardFindings(dashboard, access).find(
    ({ title }) => title === 'Devices never seen',
  )
  assert.equal(item?.count, 2)
  assert.equal(item?.href, '/devices?liveness=never-seen&showHidden=1')
  assert.match(visibleText(finding), /Never seen/u)
  assert.match(visibleText(finding), /not checked in yet/u)
  assert.match(visibleText(finding), /Age unknown/u)
  assert.doesNotMatch(markup, /No fleet observations yet|No issues recorded/u)
})

test('the dashboard setup card reads its steps from connector status and links into Settings > Setup', () => {
  const incomplete = connectorRows({
    ...configuredReads,
    identityProvider: { kind: 'ready', value: { connection: null } },
  })
  const markup = renderInRouter(
    createElement(SetupCardBody, { rows: incomplete }),
  )
  assert.match(markup, /href="\/settings"/u)
  assert.match(markup, />Open Settings &gt; Setup</u)
  // The steps are the connectors the card reads. Service certificates stay on
  // Setup: their only read is the whole configuration list.
  assert.deepEqual(
    setupSteps(incomplete).map(({ id }) => id),
    ['push-certificate', 'identity-provider', 'notification-sink'],
  )
  for (const name of [
    'Apple push certificate',
    'Identity provider',
    'Notification destination',
  ])
    assert.match(markup, new RegExp(`>${name}\\s+<`, 'u'))
  assert.match(markup, />Not configured</u)
  assert.doesNotMatch(
    markup,
    /Service certificates|ADE server token|Apps and Books token/u,
  )
  // The former checklist copy and its deep links are gone.
  assert.doesNotMatch(
    markup,
    /Enrol your first endpoint|href="\/access"|href="\/policy"/u,
  )
})

test('the setup card retires once every readable connector is configured', () => {
  // Connectors outside the session's grants never hold the card open.
  assert.equal(
    renderInRouter(
      createElement(SetupCardBody, { rows: connectorRows(configuredReads) }),
    ),
    '',
  )
})

test('an unavailable or unread connector never holds the card open', () => {
  for (const unread of [
    {
      notificationSinks: { kind: 'failed', cause: 'Server returned HTTP 503.' },
    },
    {
      push: {
        kind: 'failed',
        cause: 'This session is not permitted to perform this action.',
      },
    },
    // The dashboard never reads service certificates; Setup shows them.
    { serviceCertificates: { kind: 'ready', value: [] } },
    { serviceCertificates: { kind: 'not-read' } },
  ])
    assert.equal(
      renderInRouter(
        createElement(SetupCardBody, {
          rows: connectorRows({ ...configuredReads, ...unread }),
        }),
      ),
      '',
      JSON.stringify(unread),
    )
  // Open for another reason, the card still shows the push step's state.
  assert.match(
    renderInRouter(
      createElement(SetupCardBody, {
        rows: connectorRows({
          ...configuredReads,
          push: { kind: 'failed', cause: 'Server returned HTTP 503.' },
          identityProvider: { kind: 'ready', value: { connection: null } },
        }),
      }),
    ),
    />Unavailable</u,
  )
})

const pushAlarms = {
  kind: 'ready',
  value: {
    asOf: '2026-11-01T00:00:00Z',
    alarms: [
      {
        kind: 'push-certificate',
        expiresAt: '2026-11-20T00:00:00Z',
        window: '30d',
        recordedAt: '2026-10-31T00:00:00Z',
      },
    ],
  },
}
const currentPush = {
  ...configuredReads.push,
  value: {
    ...configuredReads.push.value,
    certificate: {
      ...configuredReads.push.value.certificate,
      expiresAt: pushAlarms.value.alarms[0].expiresAt,
    },
  },
}

test('the setup card shows a push alarm only alongside a required setup step', () => {
  const renderSetup = (reads) =>
    renderInRouter(createElement(SetupCardBody, { rows: connectorRows(reads) }))
  for (const push of [
    { kind: 'failed', cause: 'Server returned HTTP 503.' },
    currentPush,
    { kind: 'denied' },
  ]) {
    const reads = { ...configuredReads, alarms: pushAlarms, push }
    assert.equal(renderSetup(reads), '', push.kind)
    const setup = renderSetup({
      ...reads,
      identityProvider: { kind: 'ready', value: { connection: null } },
    })
    assert.match(setup, /Apple push certificate\s*<span[^>]*>Needs attention</u)
    assert.match(setup, /href="\/settings\/authentication"/u)
    assert.doesNotMatch(setup, /href="\/settings\/mdm-onboarding"/u)
  }
})

test('a recorded push alarm is an actionable Dashboard finding with device.approve', () => {
  const alarms = pushAlarms
  for (const push of [
    { kind: 'failed', cause: 'Server returned HTTP 503.' },
    currentPush,
  ]) {
    const rows = connectorRows({ ...configuredReads, alarms, push })
    const markup = renderDashboard({
      access: { ...access, pushSetup: true },
      healthReads: {
        alarms,
        maintenanceHealth: { kind: 'ready', value: [] },
        notificationSinks: { kind: 'denied' },
      },
      setupRows: rows,
    })
    assert.doesNotMatch(markup, /Set up BrewMDM/u, push.kind)
    assert.match(
      markup,
      /href="\/settings\/mdm-onboarding"[^>]*>(?:(?!<\/a>).)*Apple push certificate/u,
      push.kind,
    )
    assert.match(markup, />Expiring</u)
    assert.match(markup, /2026-10-31T00:00:00\.000Z/u)
  }
  // Without device.approve the alarm is evidence but cannot be acted on here.
  const markup = renderDashboard({
    healthReads: {
      alarms,
      maintenanceHealth: { kind: 'ready', value: [] },
      notificationSinks: { kind: 'denied' },
    },
  })
  assert.match(markup, />Expiring</u)
  assert.doesNotMatch(markup, /href="\/settings\/mdm-onboarding"/u)
})

test('a newer expiring alarm supersedes the older expired push certificate record everywhere on the dashboard', () => {
  const recordedAt = '2026-11-01T11:45:00Z'
  const expiresAt = '2026-11-20T00:00:00Z'
  const alarms = {
    kind: 'ready',
    value: {
      asOf: recordedAt,
      alarms: [
        { kind: 'push-certificate', expiresAt, window: '30d', recordedAt },
      ],
    },
  }
  const markup = renderDashboard({
    access: { ...access, pushSetup: true },
    fleet: {
      status: 'loaded',
      dashboard: {
        ...quietDashboard,
        mdmPushExpiry: { expiresAt: '2026-10-31T00:00:00Z', observedAt },
      },
      receivedAt,
    },
    healthReads: {
      alarms,
      maintenanceHealth: { kind: 'ready', value: [] },
      notificationSinks: { kind: 'ready', value: [] },
    },
  })
  assert.doesNotMatch(
    markup,
    /Renew it to restore contact|Expired, renewal required/u,
  )
  assert.match(markup, />Expiring</u)
  assert.match(markup, /Credential alarm.*2026-11-01T11:45:00\.000Z/u)
  const card = markup.match(/APNs certificate expiry.*?<\/article>/u)?.[0] ?? ''
  assert.ok(
    card.includes('dateTime="' + new Date(expiresAt).toISOString() + '"'),
  )
  assert.match(card, /Credential alarm.*2026-11-01T11:45:00\.000Z/u)
  const source =
    markup.match(/<dt>APNs certificate<\/dt><dd>.*?<\/dd>/u)?.[0] ?? ''
  assert.match(source, /Credential alarm.*2026-11-01T11:45:00\.000Z/u)
})

test('a newer push certificate record supersedes the expired alarm for the previous certificate', () => {
  const alarms = {
    kind: 'ready',
    value: {
      asOf: observedAt,
      alarms: [
        {
          kind: 'push-certificate',
          expiresAt: '2026-10-31T00:00:00Z',
          window: 'expired',
          recordedAt: '2026-11-01T11:00:00Z',
        },
      ],
    },
  }
  const dashboard = {
    ...quietDashboard,
    mdmPushExpiry: {
      expiresAt: '2027-11-01T00:00:00Z',
      observedAt,
    },
  }
  const render = (mdmPushExpiry) =>
    renderDashboard({
      fleet: {
        status: 'loaded',
        dashboard: { ...dashboard, mdmPushExpiry },
        receivedAt,
      },
      healthReads: {
        alarms,
        maintenanceHealth: { kind: 'ready', value: [] },
        notificationSinks: { kind: 'ready', value: [] },
      },
    })
  const renewed = render(dashboard.mdmPushExpiry)
  assert.doesNotMatch(
    renewed,
    /Renew it to restore contact|Expired, renewal required/u,
  )
  assert.match(
    renewed,
    /APNs certificate expiry.*Push certificate record.*2026-11-01T11:30:00\.000Z/u,
  )

  const alarmWins = render({
    ...dashboard.mdmPushExpiry,
    observedAt: '2026-11-01T10:00:00Z',
  })
  assert.match(alarmWins, /Renew it to restore contact/u)
  const card =
    alarmWins.match(/APNs certificate expiry.*?<\/article>/u)?.[0] ?? ''
  assert.match(
    card,
    /Expired, renewal required.*Credential alarm.*2026-11-01T11:00:00\.000Z/u,
  )

  const conflict = render({
    ...dashboard.mdmPushExpiry,
    observedAt: alarms.value.alarms[0].recordedAt,
  })
  assert.doesNotMatch(
    conflict,
    /Renew it to restore contact|Expired, renewal required|No issues recorded/u,
  )
  assert.match(conflict, /Push certificate expiry observations disagree/u)
})

test('a refused alarm or sink read clears the shared value, as the strip clears its conditions', async () => {
  const { sharedHealthFailure } = await server.ssrLoadModule(
    '/src/app/HealthBanner.tsx',
  )
  const { settledShellRead } = await server.ssrLoadModule(
    '/src/app/shell-health-reads.tsx',
  )
  const { ConsoleAPIError } = await server.ssrLoadModule(
    '/src/lib/console-api-error.ts',
  )
  const ready = { kind: 'ready', value: [] }
  for (const status of [401, 403]) {
    const refused = sharedHealthFailure(ConsoleAPIError.fromHTTPStatus(status))
    assert.deepEqual(refused, { kind: 'denied' }, String(status))
    // The refusal replaces the last value read; it never survives as a fact.
    assert.deepEqual(settledShellRead(ready, refused), { kind: 'denied' })
  }
  // Any other failure keeps the last value, as the strip keeps its conditions.
  const failed = sharedHealthFailure(ConsoleAPIError.fromHTTPStatus(503))
  assert.deepEqual(failed, {
    kind: 'failed',
    cause: 'The server is temporarily unavailable.',
  })
  assert.equal(settledShellRead(ready, failed), ready)
})

test('retained shared evidence does not attest a quiet refresh', async () => {
  const { shellHealthState, publishShellRead } = await server.ssrLoadModule(
    '/src/app/shell-health-reads.tsx',
  )
  const sinkRead = {
    kind: 'ready',
    value: [{ pausedAt: null, lastFailureAt: null, lastSuccessAt: observedAt }],
  }
  const { alarms } = configuredReads
  let state = shellHealthState(
    {},
    { alarms: true, notificationSinks: true, maintenanceHealth: true },
  )
  const publish = (key, read) => {
    state = publishShellRead(state, state.generation, key, read)
  }
  const render = () => renderDashboard({ healthReads: state.reads })
  publish('alarms', alarms)
  publish('notificationSinks', sinkRead)
  const maintenance = { kind: 'ready', value: [] }
  publish('maintenanceHealth', maintenance)
  assert.match(render(), /No issues recorded/u)

  for (const [key, ready, label] of [
    ['notificationSinks', sinkRead, 'Notification destinations'],
    ['alarms', alarms, 'Credential alarms'],
    ['maintenanceHealth', maintenance, 'Maintenance health'],
  ]) {
    publish(key, { kind: 'failed', cause: 'Synthetic refresh failure.' })
    assert.equal(state.reads[key].kind, 'ready')
    assert.deepEqual(state.reads[key].value, ready.value)
    assert.equal(
      connectorRows({ ...configuredReads, ...state.reads }).find(
        ({ id }) => id === 'notification-sink',
      ).state,
      'configured',
    )
    const retained = render()
    assert.doesNotMatch(
      retained,
      /No issues recorded|No direct attention items/u,
    )
    assert.match(retained, new RegExp(`${label} could not be refreshed`, 'u'))
    publish(key, ready)
    assert.match(render(), /No issues recorded/u)
  }
})

test('notification failures stay in the header and never add a strip', () => {
  assert.equal(
    renderInRouter(createElement(HealthStrip, { conditions: [] })),
    '',
  )
  const markup = renderInRouter(
    createElement(HealthStrip, {
      conditions: [
        {
          id: 'notification:sink-1',
          message:
            'webhook notification destination has a delivery failure after its last success.',
          href: '/settings/notifications',
        },
      ],
    }),
  )
  assert.equal(markup, '')
})

test('maintenance health banner includes only actionable persisted conditions', () => {
  const base = {
    receiptState: 'present',
    lastCompletedAt: '2026-08-25T07:00:00Z',
    cursorState: 'ready',
    leaseState: 'none',
    dueState: 'scheduled',
    lastErrorClass: 'none',
    lastErrorAt: null,
    backlogState: 'clear',
  }
  assert.deepEqual(
    maintenanceHealthConditions([
      { ...base, domain: 'retention' },
      { ...base, domain: 'quota', dueState: 'overdue' },
      {
        ...base,
        domain: 'external_device_metadata',
        receiptState: 'absent',
        cursorState: 'uninitialized',
        dueState: 'unknown',
        backlogState: 'unknown',
      },
    ]),
    [
      {
        id: 'maintenance:quota',
        message: 'quota maintenance needs attention.',
        urgent: false,
        href: '/settings/governance',
      },
    ],
  )
})

test('platform health includes disabled advisory providers and sinks whose latest delivery failed', () => {
  assert.deepEqual(
    advisoryHealthConditions([
      {
        provider: 'osv',
        status: 'disabled',
        lastAttemptAt: null,
        lastSuccessAt: null,
        advisoriesSeen: 0,
        remedyPath: '/software/vulnerabilities',
      },
      {
        provider: 'nvd',
        status: 'healthy',
        lastAttemptAt: null,
        lastSuccessAt: null,
        advisoriesSeen: 1,
        remedyPath: '/software/vulnerabilities',
      },
    ]),
    [
      {
        id: 'advisory:osv',
        message: 'OSV advisory provider is disabled.',
        href: '/software/vulnerabilities',
      },
    ],
  )
  assert.deepEqual(
    notificationHealthConditions([
      {
        id: 'sink-1',
        kind: 'webhook',
        destinationSource: 'sealed',
        destination: 'example.test',
        host: 'example.test',
        createdAt: '2026-08-25T06:00:00Z',
        lastSuccessAt: '2026-08-25T07:00:00Z',
        lastFailureAt: '2026-08-25T08:00:00Z',
        pausedAt: null,
        consecutiveFailures: 0,
        droppedWhilePaused: 0,
      },
      {
        id: 'sink-2',
        kind: 'email',
        destinationSource: 'sealed',
        destination: 'o***@example.test',
        host: '',
        createdAt: '2026-08-25T06:00:00Z',
        lastSuccessAt: '2026-08-25T08:00:00Z',
        lastFailureAt: '2026-08-25T07:00:00Z',
        pausedAt: null,
        consecutiveFailures: 0,
        droppedWhilePaused: 0,
      },
    ]),
    [
      {
        id: 'notification:sink-1',
        message:
          'webhook notification destination has a delivery failure after its last success.',
        href: '/settings/notifications',
      },
    ],
  )
})

test('health sources update independently without clearing a failed source', () => {
  const current = [
    { id: 'maintenance:quota', message: 'quota', href: '/system' },
    { id: 'advisory:osv', message: 'osv', href: '/software/vulnerabilities' },
  ]
  assert.deepEqual(replaceHealthSource(current, 'maintenance', []), [
    { id: 'advisory:osv', message: 'osv', href: '/software/vulnerabilities' },
  ])
  assert.deepEqual(
    replaceHealthSource(current, 'notification', [
      { id: 'notification:sink-1', message: 'sink', href: '/notifications' },
    ]),
    [
      { id: 'maintenance:quota', message: 'quota', href: '/system' },
      { id: 'advisory:osv', message: 'osv', href: '/software/vulnerabilities' },
      { id: 'notification:sink-1', message: 'sink', href: '/notifications' },
    ],
  )
})

test('session expiry warning is proactive and does not report an expired session as expiring', () => {
  const now = Date.parse('2026-08-25T08:00:00Z')
  assert.equal(sessionExpiresSoon('2026-08-25T08:04:59Z', now), true)
  assert.equal(sessionExpiresSoon('2026-08-25T08:05:01Z', now), false)
  assert.equal(sessionExpiresSoon('2026-08-25T07:59:59Z', now), false)
})

test('credential alarms join the health banner from the recorded alarm windows', () => {
  const read = {
    asOf: '2026-10-25T00:00:00Z',
    alarms: [
      {
        kind: 'ade-token',
        expiresAt: '2026-11-20T00:00:00Z',
        window: '30d',
        recordedAt: '2026-10-24T00:00:00Z',
      },
      {
        kind: 'push-certificate',
        expiresAt: '2026-10-20T00:00:00Z',
        window: 'expired',
        recordedAt: '2026-10-21T00:00:00Z',
      },
    ],
  }
  assert.deepEqual(credentialAlarmHealthConditions(read), [
    {
      id: 'credential:ade-token',
      message: 'ADE server token expires within 30 days.',
      href: adeTokenRenewalRunbookHref,
      linkLabel: 'Renewal runbook',
    },
    {
      id: 'credential:push-certificate',
      message: 'MDM push certificate has expired.',
      href: '/settings',
    },
  ])
  for (const [window, days] of [
    ['60d', 60],
    ['14d', 14],
    ['7d', 7],
  ]) {
    assert.deepEqual(
      credentialAlarmHealthConditions({
        asOf: read.asOf,
        alarms: [{ ...read.alarms[1], window }],
      }).map((item) => item.message),
      [`MDM push certificate expires within ${days} days.`],
    )
  }
  assert.deepEqual(
    credentialAlarmHealthConditions({ asOf: read.asOf, alarms: [] }),
    [],
  )
})

test('the TLS chain alarm joins the health banner like the other credential lifecycles', () => {
  const read = parseCredentialAlarmRead({
    asOf: '2026-10-25T00:00:00Z',
    alarms: ['push-certificate', 'ade-token', 'tls-chain'].map((kind) => ({
      kind,
      expiresAt: '2026-11-01T00:00:00Z',
      window: '14d',
      recordedAt: '2026-10-24T00:00:00Z',
    })),
  })
  const tls = credentialAlarmHealthConditions(read).find(
    ({ id }) => id === 'credential:tls-chain',
  )
  assert.deepEqual(tls, {
    id: 'credential:tls-chain',
    message: 'TLS certificate chain expires within 14 days.',
    href: new URL(
      '../../guide/self-hosting/renewal-calendar/#tls-chain-expiry-alarm',
      adeTokenRenewalRunbookHref,
    ).href,
    linkLabel: 'Renew server certificates',
  })
  assert.deepEqual(
    credentialAlarmHealthConditions({
      asOf: read.asOf,
      alarms: [{ ...read.alarms[2], window: 'expired' }],
    }).map((item) => item.message),
    ['TLS certificate chain has expired.'],
  )
})

test('the Apple Business API key alarm joins the health banner', () => {
  const read = parseCredentialAlarmRead({
    asOf: '2026-10-25T00:00:00Z',
    alarms: [
      'push-certificate',
      'ade-token',
      'tls-chain',
      'apple-business-api',
    ].map((kind) => ({
      kind,
      expiresAt: '2026-11-01T00:00:00Z',
      window: '7d',
      recordedAt: '2026-10-24T00:00:00Z',
    })),
  })
  assert.equal(read.alarms.length, 4)
  const key = credentialAlarmHealthConditions(read).find(
    ({ id }) => id === 'credential:apple-business-api',
  )
  assert.deepEqual(key, {
    id: 'credential:apple-business-api',
    message: 'Apple Business API key expires within 7 days.',
    href: '/settings#apple-business-connection',
  })
})

test('the Apps and Books token alarm joins the health banner', () => {
  const read = parseCredentialAlarmRead({
    asOf: '2026-10-25T00:00:00Z',
    alarms: [
      'push-certificate',
      'ade-token',
      'tls-chain',
      'apple-business-api',
      'apps-and-books-token',
    ].map((kind) => ({
      kind,
      expiresAt: '2026-11-01T00:00:00Z',
      window: '30d',
      recordedAt: '2026-10-24T00:00:00Z',
    })),
  })
  assert.equal(read.alarms.length, 5)
  const apps = (alarm) =>
    credentialAlarmHealthConditions({ asOf: read.asOf, alarms: [alarm] })[0]
  for (const [window, message] of [
    ['60d', 'Apps and Books token expires within 60 days.'],
    ['30d', 'Apps and Books token expires within 30 days.'],
    ['14d', 'Apps and Books token expires within 14 days.'],
    ['7d', 'Apps and Books token expires within 7 days.'],
    ['expired', 'Apps and Books token has expired.'],
  ])
    assert.deepEqual(apps({ ...read.alarms[4], window }), {
      id: 'credential:apps-and-books-token',
      message,
      href: '/settings/apps-and-books',
      linkLabel: 'Manage location tokens',
    })
})

test('credential alarm read parser accepts only the closed projection', () => {
  const alarm = {
    kind: 'push-certificate',
    expiresAt: '2026-11-01T00:00:00.123456Z',
    window: '7d',
    recordedAt: '2026-10-25T00:00:00Z',
  }
  assert.deepEqual(
    parseCredentialAlarmRead({ asOf: '2026-10-25T00:00:01Z', alarms: [alarm] })
      .alarms,
    [alarm],
  )
  for (const bad of [
    null,
    { asOf: '2026-10-25T00:00:01Z' },
    { asOf: 'yesterday', alarms: [] },
    { asOf: '2026-10-25T00:00:01Z', alarms: [{ ...alarm, accountHint: 'x' }] },
    { asOf: '2026-10-25T00:00:01Z', alarms: [{ ...alarm, kind: 'tls' }] },
    { asOf: '2026-10-25T00:00:01Z', alarms: [{ ...alarm, window: '45d' }] },
    { asOf: '2026-10-25T00:00:01Z', alarms: [alarm, alarm] },
    { asOf: '2026-10-25T00:00:01Z', alarms: [], extra: true },
  ]) {
    assert.throws(() => parseCredentialAlarmRead(bad))
  }
})

test('credential alarms link to the canonical console body or renewal instructions', async () => {
  const read = {
    asOf: '2026-10-25T00:00:00Z',
    alarms: [
      'push-certificate',
      'ade-token',
      'tls-chain',
      'apps-and-books-token',
    ].map((kind) => ({
      kind,
      expiresAt: '2026-11-01T00:00:00Z',
      window: '7d',
      recordedAt: '2026-10-25T00:00:00Z',
    })),
  }
  for (const { id, href } of credentialAlarmHealthConditions(read)) {
    // The two host-owned credentials are renewed outside the console.
    if (id === 'credential:ade-token') {
      assert.equal(href, adeTokenRenewalRunbookHref)
      continue
    }
    if (id === 'credential:tls-chain') {
      assert.equal(
        href,
        new URL(
          '../../guide/self-hosting/renewal-calendar/#tls-chain-expiry-alarm',
          adeTokenRenewalRunbookHref,
        ).href,
      )
      continue
    }
    const route = consoleRoutes.find((item) => item.path === href)
    assert.ok(route, `${href} is not a console route`)
    if (id === 'credential:apps-and-books-token') {
      assert.equal(route.id, 'apps-books-setup')
      assert.equal(route.capability, 'device.approve')
    } else {
      assert.equal(route.navigation, true)
      assert.ok(
        [null, 'device.approve', 'fleet.read'].includes(route.capability),
      )
    }
  }
})

test('the ADE token alarm leads to the renewal runbook, not a console route', () => {
  const [condition] = credentialAlarmHealthConditions({
    asOf: '2026-10-25T00:00:00Z',
    alarms: [
      {
        kind: 'ade-token',
        expiresAt: '2026-11-01T00:00:00Z',
        window: 'expired',
        recordedAt: '2026-10-25T00:00:00Z',
      },
    ],
  })
  assert.equal(condition.message, 'ADE server token has expired.')
  assert.equal(condition.href, adeTokenRenewalRunbookHref)
  assert.ok(isRunbookHref(condition.href))
  assert.match(
    condition.href,
    /^https:\/\/docs\.brewmdm\.app\/brewmdm-control-plane\/runbooks\/ade-token-renewal\/$/u,
  )
  assert.equal(
    consoleRoutes.some((item) => item.path === condition.href),
    false,
  )
  // The runbook page the link names exists in the repository.
  assert.ok(
    existsSync(
      new URL(
        '../../../../docs/runbooks/ade-token-renewal.md',
        import.meta.url,
      ),
    ),
  )
  // The strip renders it as an anchor that opens a new tab, labelled for what it is.
  const html = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(HealthStrip, { conditions: [condition] }),
    ),
  )
  assert.match(
    html,
    new RegExp(
      `<a href="${adeTokenRenewalRunbookHref.replaceAll('.', '\\.')}" target="_blank" rel="noopener noreferrer">Renewal runbook</a>`,
      'u',
    ),
  )
})

test('a specific failure record leads an equally urgent aggregate handoff', () => {
  const operationId = '55555555-5555-4555-8555-555555555555'
  const dashboard = {
    ...quietDashboard,
    mdmDeclarations: {
      invalid: 1,
      firstIdentifier: 'test.invalid',
      observedAt,
    },
    operations: {
      ...quietDashboard.operations,
      recentlyFailed: 1,
      observedAt,
      latestFailure: { operationId, observedAt },
    },
  }
  const markup = renderDashboard({
    fleet: { status: 'loaded', dashboard, receivedAt },
  })
  assertOrder(
    markup,
    `href="/activity/operations/${operationId}?state=failed"`,
    'href="/library/declarations?status=invalid"',
    'Fleet health scorecards',
  )
})

test('a refused maintenance read drops its value and says so', () => {
  const markup = renderDashboard({
    healthReads: {
      maintenanceHealth: { kind: 'denied' },
      alarms: configuredReads.alarms,
      notificationSinks: { kind: 'ready', value: [] },
    },
  })
  assert.match(markup, /Maintenance health could not be loaded/u)
  assert.doesNotMatch(markup, /No issues recorded/u)
})

test('a Linux-only fleet needs no Apple setup but still sees its other setup steps', () => {
  const setupRows = connectorRows({
    ...configuredReads,
    push: {
      kind: 'ready',
      value: { ...configuredReads.push.value, certificate: null },
    },
    identityProvider: { kind: 'ready', value: { connection: null } },
  })
  const dashboard = {
    ...quietDashboard,
    liveness: { ...quietDashboard.liveness, linuxOnly: true },
  }
  const markup = renderDashboard({
    setupRows,
    fleet: { status: 'loaded', dashboard, receivedAt },
  })
  assert.doesNotMatch(
    markup,
    /Set up push certificate|APNs certificate expiry/u,
  )
  assert.match(markup, /Next required step/u)
  assert.match(markup, /href="\/settings\/authentication"/u)
})

test('completed failures link to operations counted in the same 24 hours', () => {
  const observedAt = '2026-11-01T12:00:00Z'
  const operations = {
    running: 0,
    queued: 0,
    recentlyFailed: 3,
    observedAt,
    completedFailures: { count: 1, observedAt },
  }
  const links = (rights) =>
    dashboardFindings({ operations }, rights).filter((item) =>
      item.href?.includes('completed-with-failures'),
    )
  const [item] = links(access)
  assert.equal(item?.count, 1)
  const url = new URL(item.href, 'https://example.test')
  assert.equal(url.pathname, '/activity')
  assert.equal(url.searchParams.get('completedBy'), observedAt)
  assert.deepEqual(links({ ...access, operations: false }), [])
})
