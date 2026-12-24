import assert from 'node:assert/strict'
import test from 'node:test'
import { readFile } from 'node:fs/promises'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const fixture = JSON.parse(
  await readFile(
    new URL('./configuration.fixture.json', import.meta.url),
    'utf8',
  ),
)
const { effectiveRows, stateSummary, notReported } = await server.ssrLoadModule(
  '/src/features/mdm-configuration/effective-configuration.ts',
)
const { EffectiveConfigurationView } = await server.ssrLoadModule(
  '/src/features/mdm-configuration/EffectiveConfigurationPage.tsx',
)
const { parseMDMConfiguration } = await server.ssrLoadModule(
  '/src/features/mdm-configuration/parser.ts',
)
const { consoleRoutes } = await server.ssrLoadModule(
  '/src/app/route-manifest.ts',
)

test('the effective-configuration route is registered and reachable from the device', () => {
  const route = consoleRoutes.find(
    (candidate) => candidate.id === 'fleet-device-effective-configuration',
  )
  assert.equal(route?.path, '/devices/:deviceId/effective-configuration')
  assert.equal(route?.capability, 'fleet.read')
  assert.equal(route?.navigation, false)
})

test('every intent, layer entry and withheld change is one row with its source', () => {
  const rows = effectiveRows(parseMDMConfiguration(fixture))
  assert.deepEqual(
    rows.map((row) => [row.origin, row.name, row.source, row.withheld]),
    [
      ['intent', 'Direct login window', 'Direct', false],
      ['intent', 'com.example.activation.cohort', 'Cohort', false],
      ['intent', 'Passcode baseline', 'Direct', false],
      ['entry', 'Login window', 'Layer', false],
      ['withheld', 'opaque/profile/example', 'Layer', true],
    ],
  )
  const [profile, declaration, named, entry, withheld] = rows
  assert.equal(profile.kind, 'Profile')
  assert.equal(profile.state, null)
  assert.equal(profile.route, 'declarative')
  assert.equal(declaration.kind, 'activation')
  assert.equal(declaration.state, 'WARN')
  assert.equal(declaration.route, 'none')
  assert.equal(entry.assignment, 'Group historical-group')
  assert.equal(entry.revision, '3')
  assert.equal(entry.appleType, null)
  assert.equal(named.kind, 'configuration')
  assert.equal(withheld.assignment, 'Group historical-group')
  assert.equal(withheld.route, 'none')
})

test('a withheld change names the withheld candidate source, not the accepted one', () => {
  const accepted = fixture.withheld[0].acceptedSource
  const withheld = parseMDMConfiguration({
    ...fixture,
    withheld: [
      {
        ...fixture.withheld[0],
        candidateSource: {
          ...accepted,
          revision: 9,
          selectorKind: 'device',
          selectorId: 'candidate-device',
        },
      },
    ],
  })
  const row = effectiveRows(withheld).find((item) => item.withheld)
  assert.equal(row.assignment, 'Device candidate-device')
  assert.equal(row.revision, '9')
})

test('a removal intent is named as a removal and the read is rendered value-free', () => {
  const removal = parseMDMConfiguration({
    ...fixture,
    intents: [{ ...fixture.intents[0], desired: 'absent' }],
  })
  assert.equal(effectiveRows(removal)[0].desired, 'absent')
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(EffectiveConfigurationView, {
        deviceId: 'device-one',
        state: { kind: 'loaded', configuration: removal },
      }),
    ),
  )
  assert.match(markup, /Removal requested/u)
})

test('the frame lists sources, links back to the device and keeps failures honest', () => {
  const view = (state) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(EffectiveConfigurationView, {
          deviceId: 'device-one',
          state,
        }),
      ),
    )
  const loaded = view({
    kind: 'loaded',
    configuration: parseMDMConfiguration(fixture),
  })
  assert.match(loaded, /<h1[^>]*>Effective configuration<\/h1>/u)
  assert.match(loaded, /Source assignment/u)
  assert.match(loaded, /Direct login window/u)
  assert.match(loaded, /Cohort/u)
  assert.match(loaded, /href="\/devices\/device-one\?tab=configuration"/u)
  assert.match(view({ kind: 'failed' }), /role="alert"/u)
  assert.match(view({ kind: 'failed' }), /could not be loaded/u)
  assert.match(view({ kind: 'unavailable' }), /unavailable/u)
  assert.match(view({ kind: 'loading' }), /Loading effective configuration/u)
  for (const markup of [loaded, view({ kind: 'failed' })])
    assert.doesNotMatch(markup, /payload|secret/iu)
})

test('a PPPC layer conflict explains why new FileVault delivery is pending and names both claimants', () => {
  const source = fixture.conflicts[0].claimants[0]
  const configuration = parseMDMConfiguration({
    ...fixture,
    withheld: [{ ...fixture.withheld[0], key: 'filevault', kind: 'grant' }],
    conflicts: [
      {
        key: `pppc/SystemPolicyDownloadsFolder/bundleID/com.example.app/${'a'.repeat(64)}`,
        claimants: [
          { ...source, assignmentId: 'first-import', revision: 2 },
          { ...source, assignmentId: 'second-import', revision: 5 },
        ],
      },
    ],
  })
  const render = (data) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(EffectiveConfigurationView, {
          deviceId: 'device-one',
          state: { kind: 'loaded', configuration: data },
        }),
      ),
    )
  const pending = render(configuration)
  assert.match(pending, /profile layer conflict blocked this evaluation/iu)
  assert.match(pending, /SystemPolicyDownloadsFolder/u)
  assert.match(pending, /first-import.*revision 2/u)
  assert.match(pending, /second-import.*revision 5/u)
  assert.match(pending, /filevault/iu)
  assert.match(pending, /withheld grant/u)
  assert.match(pending, /Accepted generation 7/u)

  const resolved = render({
    ...configuration,
    evaluation: { ...configuration.evaluation, status: 'selected' },
    conflicts: [],
    withheld: [],
  })
  assert.doesNotMatch(resolved, /first-import|second-import|layer conflict/iu)
  assert.match(resolved, /evaluation or delivery work is pending/u)
})

test('an intent shows its stored revision id, Apple type and assignment instead of not reported', () => {
  const rows = effectiveRows(parseMDMConfiguration(fixture))
  const [profile, declaration, named] = rows
  assert.equal(profile.appleType, 'com.apple.loginwindow')
  assert.equal(profile.revision, '00000000-0000-4000-8000-0000000000b1')
  assert.equal(
    profile.assignment,
    'Direct assignment 00000000-0000-4000-8000-0000000000a1',
  )
  assert.equal(declaration.appleType, 'com.apple.activation.simple')
  assert.equal(declaration.revision, '00000000-0000-4000-8000-0000000000b2')
  assert.equal(
    declaration.assignment,
    'Cohort assignment 00000000-0000-4000-8000-0000000000a2',
  )
  assert.equal(named.name, 'Passcode baseline')
  assert.equal(named.appleType, 'com.apple.configuration.passcode.settings')
  for (const row of rows.filter((item) => item.origin === 'intent'))
    assert.notEqual(row.revision, notReported)
  const bodyless = parseMDMConfiguration({
    ...fixture,
    intents: [
      {
        ...fixture.intents[0],
        desired: 'absent',
        revisionId: null,
        payloadTypes: [],
      },
    ],
  })
  const [row] = effectiveRows(bodyless)
  assert.equal(row.revision, notReported)
  assert.equal(row.appleType, null)
  assert.equal(row.name, 'Direct login window')
})

test('the frame renders the new fields and a state summary, not a placeholder, for intents', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(EffectiveConfigurationView, {
        deviceId: 'device-one',
        state: {
          kind: 'loaded',
          configuration: parseMDMConfiguration(fixture),
        },
      }),
    ),
  )
  assert.match(markup, /Passcode baseline/u)
  assert.match(markup, /com\.apple\.configuration\.passcode\.settings/u)
  assert.match(markup, /com\.apple\.loginwindow/u)
  assert.match(markup, /00000000-0000-4000-8000-0000000000b3/u)
  assert.doesNotMatch(markup, /not reported/u)
  assert.match(markup, /0 FAIL, 1 WARN, 1 OK of 4 recorded sources/u)
  assert.match(markup, /2 with no reported state/u)
})

test('the state summary counts sent sources and never counts a withheld change or a missing state as OK', () => {
  const summary = stateSummary(effectiveRows(parseMDMConfiguration(fixture)))
  assert.deepEqual(summary, {
    total: 4,
    ok: 1,
    warn: 1,
    fail: 0,
    unreported: 2,
  })
})
