import assert from 'node:assert/strict'
import test from 'node:test'
import { readFile } from 'node:fs/promises'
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

test('a removal intent retains the requested absence', () => {
  const removal = parseMDMConfiguration({
    ...fixture,
    intents: [{ ...fixture.intents[0], desired: 'absent' }],
  })
  assert.equal(effectiveRows(removal)[0].desired, 'absent')
})

test('an intent shows its stored revision id, Apple type and assignment instead of not reported', () => {
  const rows = effectiveRows(parseMDMConfiguration(fixture))
  const [profile, declaration, named] = rows
  assert.equal(profile.appleType, 'com.apple.loginwindow')
  assert.equal(profile.revision, '00000000-0000-4000-8000-0000000000b1')
  assert.equal(profile.assignment, 'Direct assignment')
  assert.equal(profile.assignmentId, '00000000-0000-4000-8000-0000000000a1')
  assert.equal(declaration.appleType, 'com.apple.activation.simple')
  assert.equal(declaration.revision, '00000000-0000-4000-8000-0000000000b2')
  assert.equal(declaration.assignment, 'Cohort assignment')
  assert.equal(declaration.assignmentId, '00000000-0000-4000-8000-0000000000a2')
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

test('effective assignments prefer the named group and preserve its selector ID', () => {
  const value = structuredClone(fixture)
  value.entries[0].selectorName = 'Engineering Macs'
  const [entry] = effectiveRows(parseMDMConfiguration(value)).filter(
    (row) => row.origin === 'entry',
  )
  assert.equal(entry.assignment, 'Engineering Macs')
  assert.equal(entry.selectorId, value.entries[0].source.selectorId)
  assert.equal(entry.assignmentId, value.entries[0].source.assignmentId)
})

test('an all-devices intent names its scope separately from its copyable assignment ID', () => {
  const intent = { ...fixture.intents[0], sourceKind: 'all-devices' }
  const [row] = effectiveRows(
    parseMDMConfiguration({ ...fixture, intents: [intent] }),
  )
  assert.equal(row.source, 'All devices')
  assert.equal(row.assignment, 'All devices assignment')
  assert.equal(row.assignmentId, intent.id)
})
