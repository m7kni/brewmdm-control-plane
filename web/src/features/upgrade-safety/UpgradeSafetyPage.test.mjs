import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const { UpgradeSafetyPage, UpgradeSafetyReports } = await server.ssrLoadModule(
  '/src/features/upgrade-safety/UpgradeSafetyPage.tsx',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
test.after(() => server.close())

test('an authorised operator can open the rules editor from the reports toolbar', () => {
  const render = (capabilities) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(
          CapabilityProvider,
          {
            capabilities,
            ownerAuthority: false,
            role: 'member',
            sessionIdentity: {},
          },
          createElement(UpgradeSafetyPage),
        ),
      ),
    )
  const owner = render(['policy.activate'])
  assert.match(
    owner,
    /<button[^>]*>(?:(?!<\/button>).)*Edit upgrade safety rules<\/button>/s,
  )
  assert.doesNotMatch(owner, /Loading fleet upgrade safety rules/)
  assert.doesNotMatch(render([]), /Edit upgrade safety rules/)
})

const report = {
  deferralId: '10000000-0000-4000-8000-000000000001',
  deviceId: '20000000-0000-4000-8000-000000000001',
  deviceName: 'Later deadline device',
  packageKind: 'formula',
  packageIdentity: 'homebrew/core/hello',
  targetVersion: '2.0',
  state: 'deferred-blocking-process',
  deadlineAt: '2026-10-04T12:00:00Z',
  deadlineDisposition: 'not-reached',
  deferralCount: 1,
  blockingProcessEvidence: 'present',
  offerLeaseElapsed: false,
  acceptedAt: '2026-10-01T12:00:00Z',
}

const earlier = {
  ...report,
  deferralId: '10000000-0000-4000-8000-000000000002',
  deviceId: '20000000-0000-4000-8000-000000000002',
  deviceName: 'Earlier deadline device',
  deadlineAt: '2026-10-02T12:00:00Z',
}
const unreported = {
  ...report,
  deferralId: '10000000-0000-4000-8000-000000000003',
  deviceId: '20000000-0000-4000-8000-000000000003',
  deviceName: 'Unknown deadline device',
  deadlineAt: null,
  state: 'detection-unavailable',
  blockingProcessEvidence: 'detection-unavailable',
  offerLeaseElapsed: null,
}

function reportTable(
  direction,
  asOf = '2026-10-03T12:00:00Z',
  deadlineTiming = '',
) {
  const html = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(UpgradeSafetyReports, {
        page: { items: [unreported, report, earlier], truncated: true, asOf },
        search: '',
        reportState: '',
        deadlineTiming,
        sort: { key: 'deadlineAt', direction },
        onSortChange: () => {},
        onSelect: () => {},
      }),
    ),
  )
  const body = html.match(/<tbody[^>]*>(.*?)<\/tbody>/s)?.[1] ?? ''
  const rows = [...body.matchAll(/<tr\b[^>]*>(.*?)<\/tr>/gs)]
    .map((match) => match[1])
    .filter((row) => !/^<td\b[^>]*\scolspan="/i.test(row))
  return { body, rows }
}

test('the report list orders deadlines without treating missing evidence as a date', () => {
  const { rows: ascending } = reportTable('ascending')
  assert.match(ascending[0], /datetime="2026-10-02T12:00:00\.000Z"/i)
  assert.match(ascending[0], /Earlier deadline device/)
  assert.match(ascending[1], /Later deadline device/)
  assert.match(ascending[2], /Unknown deadline device/)
  assert.doesNotMatch(ascending[2], /datetime="2026-10-0[24]T/i)

  const { rows: descending } = reportTable('descending')
  assert.match(descending[0], /Later deadline device/)
  assert.match(descending[1], /Earlier deadline device/)
  assert.match(descending[2], /Unknown deadline device/)
})

test('deadline timing can change at refresh without rewriting report evidence', () => {
  const { rows: before } = reportTable('ascending', '2026-10-01T12:00:00Z')
  assert.match(before[0], /Upcoming at read/)
  const { rows: clockSkew } = reportTable('ascending', '2026-10-01T11:59:59Z')
  assert.match(clockSkew[0], /age unavailable/)
  const {
    rows: [elapsed, upcoming, unknown],
  } = reportTable('ascending')
  assert.match(elapsed, /Elapsed at read/)
  assert.match(elapsed, /Not reached when reported/)
  assert.match(elapsed, /2 days ago/)
  assert.match(upcoming, /Upcoming at read/)
  assert.match(unknown, /No deadline reported/)
  assert.doesNotMatch(unknown, /(?:Upcoming|Elapsed) at read/)
})

test('deadline filters use the Owner read time, not the reported disposition', () => {
  // The same report crosses the boundary without a new device observation.
  const { rows: upcoming } = reportTable(
    'ascending',
    '2026-10-03T12:00:00Z',
    'upcoming',
  )
  assert.equal(upcoming.length, 1)
  assert.match(upcoming[0], /Later deadline device/)

  const atDeadline = '2026-10-04T12:00:00Z'
  const atBoundary = reportTable('ascending', atDeadline, 'upcoming')
  assert.deepEqual(atBoundary.rows, [])
  assert.match(atBoundary.body, /No returned reports match these filters\./)
  const { rows: elapsed } = reportTable('ascending', atDeadline, 'elapsed')
  assert.equal(elapsed.length, 2)
  assert.match(elapsed[1], /Later deadline device/)
  assert.match(elapsed[1], /Not reached when reported/)

  const { rows: unknown } = reportTable('ascending', atDeadline, 'unreported')
  assert.equal(unknown.length, 1)
  assert.match(unknown[0], /Unknown deadline device/)
})
