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
const page = await server.ssrLoadModule(
  '/src/features/mdm-local-admin/MDMLocalAdminPage.tsx',
)
const names = await server.ssrLoadModule(
  '/src/features/mdm-local-admin/enrolment-names.ts',
)
test.after(async () => {
  await server.close()
})

const uuidA = 'A1B2C3D4E5F60718293A4B5C6D7E8F90'
const uuidB = 'F0E1D2C3B4A5968778695A4B3C2D1E0F'
const enrolmentId = '11111111-1111-4111-8111-111111111111'

const profile = (overrides = {}) => ({
  serverId: 'ade-server',
  profileUuid: uuidA,
  profileName: 'Engineering Macs',
  awaitDeviceConfigured: true,
  policy: {
    adminShortName: 'fleetadmin',
    adminFullName: null,
    adminHidden: true,
    primaryAccount: 'standard',
    rotationIntervalDays: 30,
  },
  revision: 1,
  updatedAt: '2026-11-01T00:00:00Z',
  conflicts: [],
  lateReleaseCount: 2,
  ...overrides,
})

const render = (profiles, nameMap = new Map()) =>
  renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(page.LocalAdminProfilesTable, {
        profiles,
        names: nameMap,
        onReview: () => {},
      }),
    ),
  )

test('the profiles render as one table row each, not a stacked panel', () => {
  const markup = render([
    profile(),
    profile({ profileUuid: uuidB, profileName: 'Kiosks', policy: null }),
  ])
  assert.match(markup, /<table/)
  assert.match(markup, /Engineering Macs/)
  assert.match(markup, /Kiosks/)
  assert.doesNotMatch(markup, /<h2/)
  assert.equal((markup.match(/<tr/g) ?? []).length, 3, 'header plus two rows')
})

test('every policy field stays in the row, and the profile UUID is not the identifier', () => {
  const markup = render([
    profile({ conflicts: [{ enrolmentId, reason: 'short-name-exists' }] }),
  ])
  for (const text of [
    'fleetadmin',
    'Hidden',
    'Standard account',
    '30 days',
    'Waits in Setup Assistant',
  ])
    assert.ok(markup.includes(text), text)
  assert.doesNotMatch(markup, new RegExp(uuidA))
  assert.doesNotMatch(markup, new RegExp(enrolmentId))
})

test('a profile with no name is labelled without falling back to its UUID', () => {
  assert.equal(
    page.profileLabel(profile({ profileName: '' })),
    'Unnamed ADE profile',
  )
  const markup = render([profile({ profileName: '' })])
  assert.match(markup, /Unnamed ADE profile/)
  assert.doesNotMatch(markup, new RegExp(uuidA))
})

test('a conflicting enrolment is named by its device, never by its raw id', () => {
  const map = names.buildEnrolmentNames(
    [{ id: 'agent-1', name: 'Test MacBook', ddmFacts: { enrolmentId } }],
    [
      {
        enrolmentId: '22222222-2222-4222-8222-222222222222',
        modelFamily: 'Mac',
        serialNumber: 'C02TEST',
      },
      {
        enrolmentId: '33333333-3333-4333-8333-333333333333',
        modelFamily: null,
        serialNumber: null,
      },
    ],
  )
  assert.equal(names.enrolmentLabel(map, enrolmentId), 'Test MacBook')
  assert.equal(
    names.enrolmentLabel(map, '22222222-2222-4222-8222-222222222222'),
    'Mac C02TEST',
  )
  assert.equal(
    names.enrolmentLabel(map, '33333333-3333-4333-8333-333333333333'),
    'Unnamed device',
  )
  assert.equal(names.enrolmentLabel(map, 'not-listed'), 'Unnamed device')
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(page.ConflictList, {
        conflicts: [{ enrolmentId, reason: 'short-name-exists' }],
        names: map,
      }),
    ),
  )
  assert.match(markup, />Test MacBook</)
  assert.match(
    markup,
    new RegExp('href="/devices/enrolments/' + enrolmentId + '"'),
  )
  assert.doesNotMatch(markup, />Enrolment 1111/)
})
