import assert from 'node:assert/strict'
import test from 'node:test'
import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const api = await server.ssrLoadModule(
  '/src/features/lifecycle-deadlines/lifecycle-deadline-api.ts',
)
const {
  DeadlinePanel,
  DeadlineOverview,
  LifecycleDeadlinesPage,
  PrefixDriftPanel,
  deadlineStanding,
} = await server.ssrLoadModule(
  '/src/features/lifecycle-deadlines/LifecycleDeadlinesPage.tsx',
)
test.after(async () => {
  await server.close()
})

function validDeadline(id) {
  return {
    id,
    title: 'Deadline',
    deadlineMonth: '2026-09',
    status: 'supported',
    summary: 'Published month.',
    affectedDevices: [],
    unknownDevices: [],
    affectedPackages: [],
    unknownPackages: [],
    truncated: false,
  }
}

test('lifecycle deadline parser preserves affected and unknown evidence separately', () => {
  const page = api.parseLifecycleDeadlineReport({
    deadlines: [
      {
        id: 'macos-x86_64-tier-3',
        title: 'Tier 3',
        deadlineMonth: '2026-09',
        status: 'supported',
        summary: 'Published month.',
        affectedDevices: [
          {
            id: '11111111-1111-4111-8111-111111111111',
            name: 'Intel Mac',
            architecture: 'x86_64',
          },
        ],
        unknownDevices: [],
        affectedPackages: [],
        unknownPackages: [],
        truncated: false,
      },
      {
        id: 'macos-x86_64-removal',
        title: 'Removal',
        deadlineMonth: '2027-09',
        status: 'supported',
        summary: 'Published month.',
        affectedDevices: [],
        unknownDevices: [],
        affectedPackages: [],
        unknownPackages: [],
        truncated: false,
      },
      {
        id: 'unsigned-cask-removal',
        title: 'Casks',
        deadlineMonth: '2026-09',
        status: 'unknown',
        summary: 'Signing is not collected.',
        affectedDevices: [],
        unknownDevices: [],
        affectedPackages: [],
        unknownPackages: [{ kind: 'cask', identity: 'homebrew/cask/example' }],
        truncated: false,
      },
    ],
    prefixDrift: validPrefixDrift(),
  })
  assert.equal(page.deadlines[0].affectedDevices[0].name, 'Intel Mac')
  assert.deepEqual(
    page.deadlines.map((deadline) => deadline.id),
    ['macos-x86_64-tier-3', 'unsigned-cask-removal', 'macos-x86_64-removal'],
  )
  assert.equal(
    page.deadlines.find((deadline) => deadline.id === 'unsigned-cask-removal')
      .unknownPackages[0].identity,
    'homebrew/cask/example',
  )
  assert.equal(page.prefixDrift.status, 'supported')
})

test('lifecycle deadline parser refuses a fabricated clean prefix result', () => {
  assert.throws(() =>
    api.parseLifecycleDeadlineReport({
      deadlines: [
        validDeadline('macos-x86_64-tier-3'),
        validDeadline('macos-x86_64-removal'),
        validDeadline('unsigned-cask-removal'),
      ],
      prefixDrift: { status: 'clear', summary: 'No drift' },
    }),
  )
})

const dualID = '33333333-3333-4333-8333-333333333333'
const unknownID = '44444444-4444-4444-8444-444444444444'
const noHeadID = '55555555-5555-4555-8555-555555555555'
function observation(overrides = {}) {
  return {
    observationId: '66666666-6666-4666-8666-666666666666',
    collectedAt: '2026-10-24T06:00:00Z',
    acceptedAt: '2026-10-24T06:00:01.5Z',
    freshness: 'current',
    homebrewPrefixObservations: { optHomebrew: 'present', usrLocal: 'present' },
    ...overrides,
  }
}
function validPrefixDrift(overrides = {}) {
  return {
    status: 'supported',
    summary: 'Prefix classification.',
    evaluatedAt: '2026-10-24T06:30:00.123456Z',
    staleCutoff: '2026-10-23T06:30:00.123456Z',
    policyRevision: 3,
    affectedDevices: [
      { id: dualID, name: 'Dual Mac', observation: observation() },
    ],
    unknownDevices: [
      {
        id: unknownID,
        name: 'Undetermined Mac',
        observation: observation({
          homebrewPrefixObservations: {
            optHomebrew: 'present',
            usrLocal: 'undetermined',
          },
        }),
      },
      { id: noHeadID, name: 'Silent Mac', observation: null },
    ],
    truncated: false,
    ...overrides,
  }
}
function reportWith(prefixDrift) {
  return {
    deadlines: [
      validDeadline('macos-x86_64-tier-3'),
      validDeadline('macos-x86_64-removal'),
      validDeadline('unsigned-cask-removal'),
    ],
    prefixDrift,
  }
}

test('lifecycle deadline parser keeps flagged dual-prefix rows and their provenance', () => {
  const omitted = observation()
  delete omitted.homebrewPrefixObservations
  const page = api.parseLifecycleDeadlineReport(
    reportWith(
      validPrefixDrift({
        unknownDevices: [
          ...validPrefixDrift().unknownDevices,
          { id: unknownID, name: 'V1 Mac', observation: omitted },
        ],
      }),
    ),
  )
  assert.equal(page.prefixDrift.affectedDevices[0].id, dualID)
  assert.deepEqual(
    page.prefixDrift.affectedDevices[0].observation.homebrewPrefixObservations,
    { optHomebrew: 'present', usrLocal: 'present' },
  )
  assert.equal(page.prefixDrift.unknownDevices[1].observation, null)
  assert.equal(
    'homebrewPrefixObservations' in
      page.prefixDrift.unknownDevices[2].observation,
    false,
  )
  assert.equal(page.prefixDrift.policyRevision, 3)
})

test('lifecycle deadline parser refuses inconsistent or open prefix rows', () => {
  const affected = (row) => validPrefixDrift({ affectedDevices: [row] })
  for (const prefixDrift of [
    { status: 'unknown', summary: 'old shape' },
    validPrefixDrift({ status: 'unknown' }),
    validPrefixDrift({ extra: true }),
    validPrefixDrift({ policyRevision: 0 }),
    validPrefixDrift({ staleCutoff: '2026-10-24T06:30:00.123456Z' }),
    affected({ id: dualID, name: 'Dual Mac', observation: null }),
    affected({
      id: dualID,
      name: 'Dual Mac',
      observation: observation({ freshness: 'stale' }),
    }),
    affected({
      id: dualID,
      name: 'Dual Mac',
      observation: observation({
        homebrewPrefixObservations: {
          optHomebrew: 'present',
          usrLocal: 'absent',
        },
      }),
    }),
    affected({
      id: dualID,
      name: 'Dual Mac',
      observation: observation({ homebrewPrefixObservations: null }),
    }),
    affected({
      id: dualID,
      name: 'Dual Mac',
      observation: observation({
        homebrewPrefixObservations: {
          optHomebrew: 'present',
          usrLocal: 'present',
          path: '/usr/local',
        },
      }),
    }),
    affected({
      id: dualID,
      name: 'Dual Mac',
      architecture: 'arm64',
      observation: observation(),
    }),
  ]) {
    assert.throws(
      () => api.parseLifecycleDeadlineReport(reportWith(prefixDrift)),
      undefined,
      JSON.stringify(prefixDrift),
    )
  }
})

test('prefix drift panel flags dual-prefix devices and links to their detail', () => {
  const html = renderToStaticMarkup(
    React.createElement(
      MemoryRouter,
      null,
      React.createElement(PrefixDriftPanel, {
        drift: api.parseLifecycleDeadlineReport(reportWith(validPrefixDrift()))
          .prefixDrift,
      }),
    ),
  )
  assert.match(html, /Devices reporting both prefixes/)
  assert.match(html, new RegExp(`href="/devices/${dualID}"`))
  assert.match(html, /\/opt\/homebrew present · \/usr\/local present/)
  assert.match(html, /Devices with unknown prefix state/)
  assert.match(html, /A prefix could not be determined/)
  assert.match(html, /No facts reported/)
  assert.match(html, /1 affected/)
  assert.doesNotMatch(html, /Only the first matching devices are shown/)
})

test('an empty prefix drift result never reads as a clean fleet', () => {
  const html = renderToStaticMarkup(
    React.createElement(
      MemoryRouter,
      null,
      React.createElement(PrefixDriftPanel, {
        drift: validPrefixDrift({
          affectedDevices: [],
          unknownDevices: [],
          truncated: true,
        }),
      }),
    ),
  )
  assert.match(html, /This is not a fleet-wide clean result/)
  assert.match(html, /Only the first matching devices are shown/)
})

test('unsigned cask deadline shows package evidence without device sections', () => {
  const html = renderToStaticMarkup(
    React.createElement(
      MemoryRouter,
      null,
      React.createElement(DeadlinePanel, {
        deadline: {
          id: 'unsigned-cask-removal',
          title: 'Unsigned casks are due for removal',
          deadlineMonth: '2026-09',
          status: 'unknown',
          summary: 'Signing is not collected.',
          affectedDevices: [
            {
              id: '11111111-1111-4111-8111-111111111111',
              name: 'Intel Mac',
              architecture: 'x86_64',
            },
          ],
          unknownDevices: [
            {
              id: '22222222-2222-4222-8222-222222222222',
              name: 'Unclassified Mac',
              architecture: '',
            },
          ],
          affectedPackages: [
            { kind: 'cask', identity: 'homebrew/cask/signed' },
          ],
          unknownPackages: [
            { kind: 'cask', identity: 'homebrew/cask/unsigned' },
          ],
          truncated: false,
        },
      }),
    ),
  )
  assert.doesNotMatch(html, /Affected devices/)
  assert.doesNotMatch(html, /Intel Mac/)
  assert.doesNotMatch(html, /Devices with unknown architecture/)
  assert.doesNotMatch(html, /Unclassified Mac/)
  assert.match(html, /Affected packages/)
  assert.match(html, /Packages needing classification/)
  assert.match(html, /1 affected item · 1 item not classified/)
  assert.match(html, /homebrew\/cask\/unsigned/)
  assert.doesNotMatch(html, /href="\/devices\//)
  assert.match(
    html,
    /href="\/software\/packages\/cask~homebrew%2Fcask%2Fsigned"/,
  )
  assert.match(
    html,
    /href="\/software\/packages\/cask~homebrew%2Fcask%2Funsigned"/,
  )
})

test('macOS deadline shows device evidence without package sections', () => {
  const html = renderToStaticMarkup(
    React.createElement(
      MemoryRouter,
      null,
      React.createElement(DeadlinePanel, {
        deadline: {
          ...validDeadline('macos-x86_64-tier-3'),
          affectedDevices: [
            {
              id: '11111111-1111-4111-8111-111111111111',
              name: 'Intel Mac',
              architecture: 'x86_64',
            },
          ],
          affectedPackages: [
            { kind: 'cask', identity: 'homebrew/cask/example' },
          ],
        },
      }),
    ),
  )
  assert.match(html, /Affected devices/)
  assert.match(html, /Intel Mac/)
  assert.match(html, /Devices with unknown architecture/)
  assert.match(html, /1 affected item · 0 items not classified/)
  assert.match(html, /href="\/devices\/11111111-1111-4111-8111-111111111111"/)
  assert.doesNotMatch(html, /Affected packages/)
  assert.doesNotMatch(html, /Packages needing classification/)
  assert.doesNotMatch(html, /href="\/software\/packages\//)
})

test('a deadline month is escalated from the earliest day it could fall on', () => {
  const now = new Date('2026-08-25T10:00:00Z')
  const soon = deadlineStanding('2026-09', now)
  assert.equal(soon.status, 'fail')
  assert.equal(soon.daysUntilMonthStart, 7)
  assert.equal(soon.label, 'Deadline month begins in 7 days')
  const later = deadlineStanding('2027-09', now)
  assert.equal(later.status, 'info')
  assert.match(later.label, /^Deadline month begins in \d+ days$/)
  const begun = deadlineStanding('2026-08', now)
  assert.equal(begun.status, 'fail')
  assert.equal(begun.label, 'Deadline month has begun')
  assert.equal(
    deadlineStanding('2026-09', new Date('2026-08-18T00:00:00Z')).status,
    'fail',
  )
  assert.equal(
    deadlineStanding('2026-09', new Date('2026-08-17T00:00:00Z')).status,
    'info',
  )
  assert.equal(
    deadlineStanding('2026-09', new Date('2026-08-31T23:00:00Z')).label,
    'Deadline month begins in 1 day',
  )
})

test('the deadline overview ranks deadlines by month and states the magnitude', () => {
  const deadline = (id, deadlineMonth, extra) => ({
    ...validDeadline(id),
    title: id,
    deadlineMonth,
    ...extra,
  })
  const markup = renderToStaticMarkup(
    React.createElement(DeadlineOverview, {
      now: new Date('2026-08-25T10:00:00Z'),
      deadlines: [
        deadline('macos-x86_64-removal', '2026-10', {}),
        deadline('macos-x86_64-tier-3', '2026-09', {
          affectedDevices: [
            {
              id: '11111111-1111-4111-8111-111111111111',
              name: 'Intel Mac',
              architecture: 'x86_64',
            },
          ],
        }),
        deadline('unsigned-cask-removal', '2026-09', {
          status: 'unknown',
          unknownPackages: [{ kind: 'cask', identity: 'homebrew/cask/x' }],
        }),
      ],
    }),
  )
  assert.match(markup, /Deadline month begins in 7 days/)
  assert.match(markup, /data-status="fail"/)
  assert.match(markup, />Failure</)
  assert.ok(
    markup.indexOf('macos-x86_64-tier-3') <
      markup.indexOf('macos-x86_64-removal'),
  )
  assert.match(markup, /ui-badge--warn">Evidence: unknown/)
  assert.match(markup, /ui-badge--success">Evidence: supported/)
  assert.equal((markup.match(/>Failure</g) ?? []).length, 1)
  assert.match(markup, /data-status="warn"/)

  const unexposed = renderToStaticMarkup(
    React.createElement(
      MemoryRouter,
      null,
      React.createElement(DeadlinePanel, {
        deadline: deadline('macos-x86_64-removal', '2026-09', {}),
        now: new Date('2026-09-01T00:00:00Z'),
      }),
    ),
  )
  assert.match(unexposed, /Deadline month has begun/)
  assert.doesNotMatch(unexposed, />Failure</)
})

test('the lifecycle page uses the shared page header and reports loading', () => {
  const markup = renderToStaticMarkup(
    React.createElement(
      MemoryRouter,
      null,
      React.createElement(LifecycleDeadlinesPage),
    ),
  )
  assert.match(markup, /<h1[^>]*>Homebrew lifecycle deadlines<\/h1>/)
  assert.match(markup, /console-page-header__title/)
  assert.match(markup, /Loading lifecycle deadlines/)
})
