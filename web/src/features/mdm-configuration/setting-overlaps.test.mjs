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
const { effectiveRows, overlapRows } = await server.ssrLoadModule(
  '/src/features/mdm-configuration/effective-configuration.ts',
)
const { EffectiveConfigurationView } = await server.ssrLoadModule(
  '/src/features/mdm-configuration/EffectiveConfigurationPage.tsx',
)
const {
  loadAssignmentWarnings,
  SettingOverlapWarnings,
  GroupSettingOverlapNotice,
  GroupSettingOverlapWarnings,
  PublishedOverlapNotices,
  maximumPublishedOverlapReads,
  maximumWarningReads,
  watchAssignmentWarnings,
  watchGroupOverlaps,
} = await server.ssrLoadModule(
  '/src/features/mdm-configuration/SettingOverlapNotice.tsx',
)
const { CapabilityContext } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext',
)
const { groupAssignmentWarnings } = await server.ssrLoadModule(
  '/src/features/mdm-configuration/effective-configuration.ts',
)
const { parseMDMConfiguration, parseGroupSettingOverlaps } =
  await server.ssrLoadModule('/src/features/mdm-configuration/parser.ts')

const configuration = parseMDMConfiguration(fixture)
const renderNotice = (notice) =>
  renderToStaticMarkup(createElement(MemoryRouter, null, notice))

test('the effective configuration marks the source that sets an overlapping setting and lists both payloads', () => {
  const rows = effectiveRows(configuration)
  const marked = rows.filter((row) => row.overlappingSettings.length > 0)
  assert.deepEqual(
    marked.map((row) => [row.name, row.overlappingSettings]),
    [['Passcode baseline', ['MinimumLength']]],
  )
  assert.deepEqual(overlapRows(configuration), [
    {
      id: 'com.apple.configuration.passcode.settings/MinimumLength',
      setting: 'com.apple.configuration.passcode.settings/MinimumLength',
      sources: [
        'Passcode baseline (declaration com.apple.configuration.passcode.settings MinimumLength)',
        'com.example.layer.passcode (profile com.apple.mobiledevice.passwordpolicy minLength)',
      ],
    },
  ])
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(EffectiveConfigurationView, {
        deviceId: 'device-one',
        state: { kind: 'loaded', configuration },
      }),
    ),
  )
  assert.match(markup, /overlapping setting: MinimumLength/u)
  assert.match(markup, /aria-label="Overlapping settings"/u)
  assert.match(markup, /1 setting is set by more than one assigned/u)
  assert.match(markup, /no assignment was refused/u)
  assert.match(markup, /com\.apple\.mobiledevice\.passwordpolicy minLength/u)
})

test('the effective configuration keeps distinct overlapping keys from the same two sources in separate rows', () => {
  const [length] = fixture.settingOverlaps
  const [declaration, profile] = length.sources
  const inactivitySetting =
    'com.apple.configuration.passcode.settings/MaximumInactivityInMinutes'
  const multiple = parseMDMConfiguration({
    ...fixture,
    settingOverlaps: [
      length,
      {
        setting: inactivitySetting,
        sources: [
          { ...declaration, key: 'MaximumInactivityInMinutes' },
          { ...profile, key: 'maxInactivity' },
        ],
      },
    ],
  })

  assert.deepEqual(overlapRows(multiple), [
    {
      id: 'com.apple.configuration.passcode.settings/MinimumLength',
      setting: 'com.apple.configuration.passcode.settings/MinimumLength',
      sources: [
        'Passcode baseline (declaration com.apple.configuration.passcode.settings MinimumLength)',
        'com.example.layer.passcode (profile com.apple.mobiledevice.passwordpolicy minLength)',
      ],
    },
    {
      id: inactivitySetting,
      setting: inactivitySetting,
      sources: [
        'Passcode baseline (declaration com.apple.configuration.passcode.settings MaximumInactivityInMinutes)',
        'com.example.layer.passcode (profile com.apple.mobiledevice.passwordpolicy maxInactivity)',
      ],
    },
  ])
})

test('a device with no overlap says so and marks no source', () => {
  const clean = parseMDMConfiguration({ ...fixture, settingOverlaps: [] })
  assert.ok(
    effectiveRows(clean).every((row) => row.overlappingSettings.length === 0),
  )
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(EffectiveConfigurationView, {
        deviceId: 'device-one',
        state: { kind: 'loaded', configuration: clean },
      }),
    ),
  )
  assert.match(markup, /No setting is set by more than one assigned/u)
  assert.doesNotMatch(markup, /overlapping setting:/u)
})

test('the configuration parser refuses a malformed overlap rather than showing a guess', () => {
  const [overlap] = fixture.settingOverlaps
  for (const settingOverlaps of [
    [{ ...overlap, sources: [overlap.sources[0]] }],
    [
      {
        ...overlap,
        sources: [{ ...overlap.sources[0], value: 8 }, overlap.sources[1]],
      },
    ],
    [
      {
        ...overlap,
        sources: [{ ...overlap.sources[0], kind: 'asset' }, overlap.sources[1]],
      },
    ],
  ])
    assert.throws(() => parseMDMConfiguration({ ...fixture, settingOverlaps }))
  const { settingOverlapsTruncated, ...missing } = fixture
  assert.equal(settingOverlapsTruncated, false)
  assert.throws(() => parseMDMConfiguration(missing))
})

test('after an assignment the warning names the assigned payload, the other payload and the key', async () => {
  const reads = []
  const read = async (enrolmentId) => {
    reads.push(enrolmentId)
    if (enrolmentId === 'device-unreadable') throw new Error('unavailable')
    return enrolmentId === 'device-clean'
      ? parseMDMConfiguration({ ...fixture, settingOverlaps: [] })
      : configuration
  }
  const warnings = await loadAssignmentWarnings(
    read,
    ['device-one', 'device-clean', 'device-unreadable'],
    'declaration',
    'com.example.configuration.passcode',
  )
  assert.deepEqual(reads, ['device-one', 'device-clean', 'device-unreadable'])
  assert.equal(warnings.length, 1)
  assert.equal(warnings[0].enrolmentId, 'device-one')
  const markup = renderNotice(
    createElement(SettingOverlapWarnings, { warnings }),
  )
  assert.match(markup, /role="status"/u)
  assert.match(markup, /The assignment was made/u)
  assert.match(
    markup,
    /href="\/devices\/enrolments\/device-one\?tab=configuration#effective-configuration"/u,
  )
  assert.match(
    markup,
    /Passcode baseline \(declaration com\.apple\.configuration\.passcode\.settings MinimumLength\) and com\.example\.layer\.passcode \(profile com\.apple\.mobiledevice\.passwordpolicy minLength\) both set MinimumLength\./u,
  )
  // The profile side of the same overlap warns about the declaration.
  const profile = await loadAssignmentWarnings(
    read,
    ['device-one'],
    'profile',
    'com.example.layer.passcode',
  )
  assert.equal(profile.length, 1)
  assert.equal(profile[0].others[0].name, 'Passcode baseline')
  // A payload with no overlap, or the wrong kind for its identifier, warns of nothing.
  for (const [kind, identifier] of [
    ['profile', 'app.example.direct'],
    ['profile', 'com.example.configuration.passcode'],
  ])
    assert.deepEqual(
      await loadAssignmentWarnings(read, ['device-one'], kind, identifier),
      [],
    )
  assert.equal(
    renderNotice(createElement(SettingOverlapWarnings, { warnings: [] })),
    '',
  )
})

test('the warning reads at most a bounded number of target devices', async () => {
  const reads = []
  const many = Array.from(
    { length: maximumWarningReads + 5 },
    (_, i) => `device-${i}`,
  )
  await loadAssignmentWarnings(
    async (id) => {
      reads.push(id)
      return configuration
    },
    many,
    'declaration',
    'com.example.configuration.passcode',
  )
  assert.equal(reads.length, maximumWarningReads)
})

test('a read made while the layer evaluation is pending is repeated until it finishes, then lists the overlap', async () => {
  // The upload queued an evaluation: the first reads see no overlap and
  // pending, the third sees the worker's result.
  let reads = 0
  const read = async () => {
    reads += 1
    return reads < 3
      ? parseMDMConfiguration({
          ...fixture,
          settingOverlaps: [],
          pending: true,
        })
      : parseMDMConfiguration({ ...fixture, pending: false })
  }
  const states = []
  const slept = []
  await watchAssignmentWarnings({
    read,
    enrolmentIds: ['device-one'],
    kind: 'declaration',
    identifier: 'com.example.configuration.passcode',
    active: () => true,
    sleep: async (ms) => void slept.push(ms),
    onState: (state, finished) =>
      states.push([state.warnings.length, state.pending, finished]),
  })
  assert.deepEqual(states, [
    [0, true, false],
    [0, true, false],
    [1, false, true],
  ])
  assert.equal(slept.length, 2)
  const checking = renderNotice(
    createElement(SettingOverlapWarnings, {
      warnings: [],
      evaluation: 'checking',
    }),
  )
  assert.match(checking, /still being evaluated/u)
  assert.doesNotMatch(checking, /The assignment was made/u)
})

test('the pending re-read is bounded, says so when unfinished and stops on unmount', async () => {
  const pending = async () =>
    parseMDMConfiguration({ ...fixture, settingOverlaps: [], pending: true })
  const states = []
  await watchAssignmentWarnings({
    read: pending,
    enrolmentIds: ['device-one'],
    kind: 'profile',
    identifier: 'com.example.layer.passcode',
    active: () => true,
    sleep: async () => {},
    intervalMs: 3000,
    maximumMs: 60000,
    onState: (state, finished) => states.push(finished),
  })
  assert.equal(states.length, 21)
  assert.equal(states.at(-1), true)
  assert.ok(states.slice(0, -1).every((finished) => !finished))
  const unfinished = renderNotice(
    createElement(SettingOverlapWarnings, {
      warnings: [],
      evaluation: 'unfinished',
    }),
  )
  assert.match(unfinished, /may not be listed yet/u)

  let live = true
  let calls = 0
  await watchAssignmentWarnings({
    read: async () => {
      calls += 1
      return parseMDMConfiguration({ ...fixture, pending: true })
    },
    enrolmentIds: ['device-one'],
    kind: 'profile',
    identifier: 'com.example.layer.passcode',
    active: () => live,
    sleep: async () => {
      live = false
    },
    onState: () => {},
  })
  assert.equal(calls, 1)
})

// A group assignment: the server compares the payload being assigned with what
// each member already has, so the response names the payload and, per affected
// member, the overlaps whose sources include it.
const groupView = (overrides = {}) => ({
  payload: {
    kind: 'declaration',
    id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    identifier: 'com.example.group.declaration',
    name: null,
  },
  comparison: 'full',
  members: 2,
  checked: 2,
  unmatched: 0,
  agentless: 0,
  held: 0,
  uncomparable: 0,
  truncated: false,
  pending: false,
  affected: [
    {
      enrolmentId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
      overlaps: [
        {
          setting: 'com.apple.configuration.passcode.settings/MinimumLength',
          sources: [
            {
              kind: 'declaration',
              id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
              identifier: 'com.example.group.declaration',
              name: null,
              type: 'com.apple.configuration.passcode.settings',
              key: 'MinimumLength',
            },
            {
              kind: 'profile',
              id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
              identifier: 'com.example.direct.passcode',
              name: 'Direct passcode',
              type: 'com.apple.mobiledevice.passwordpolicy',
              key: 'minLength',
            },
          ],
        },
      ],
      singleCopyClashes: [],
    },
  ],
  ...overrides,
})
const readState = (view, finished = true) => ({ kind: 'read', view, finished })
const renderGroup = (state) =>
  renderNotice(createElement(GroupSettingOverlapWarnings, { state }))

test('a group assignment warning names both payloads and the key for each affected member', () => {
  const view = parseGroupSettingOverlaps(groupView())
  const warnings = groupAssignmentWarnings(view)
  assert.equal(warnings.length, 1)
  assert.equal(warnings[0].enrolmentId, 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb')
  const markup = renderGroup(readState(view))
  assert.match(markup, /The assignment was made, but a device in the group/u)
  assert.match(
    markup,
    /com\.example\.group\.declaration \(declaration com\.apple\.configuration\.passcode\.settings MinimumLength\) and Direct passcode \(profile com\.apple\.mobiledevice\.passwordpolicy minLength\) both set MinimumLength\./u,
  )
  assert.match(markup, /Checked 2 of 2 devices in the group\./u)
  assert.doesNotMatch(markup, /No overlapping settings found/u)
})

test('the group overlap parser refuses an unknown field, a missing field and a one-sided overlap', () => {
  assert.throws(() => parseGroupSettingOverlaps({ ...groupView(), value: 8 }))
  const { held, ...missing } = groupView()
  assert.equal(held, 0)
  assert.throws(() => parseGroupSettingOverlaps(missing))
  const one = groupView()
  one.affected[0].overlaps[0].sources.pop()
  assert.throws(() => parseGroupSettingOverlaps(one))
})

test('a group read never says "no overlaps" while the evaluation is pending, for a failed read or an empty group', () => {
  // Clean and settled: it may say so.
  assert.match(
    renderGroup(
      readState(parseGroupSettingOverlaps(groupView({ affected: [] }))),
    ),
    /No overlapping settings found for the devices checked/u,
  )
  // Clean but still evaluating: it must not.
  const pending = parseGroupSettingOverlaps(
    groupView({ affected: [], pending: true }),
  )
  const unfinished = renderGroup(readState(pending, true))
  assert.match(
    unfinished,
    /still being evaluated, held back or blocked, so overlaps may not all be listed yet/u,
  )
  assert.doesNotMatch(unfinished, /No overlapping settings found/u)
  const checking = renderGroup(readState(pending, false))
  assert.match(checking, /this list updates when that finishes/u)
  assert.doesNotMatch(checking, /No overlapping settings found/u)
  // An empty group says there is nobody to check, not that nothing conflicts.
  const empty = renderGroup(
    readState(
      parseGroupSettingOverlaps(
        groupView({ members: 0, checked: 0, affected: [] }),
      ),
    ),
  )
  assert.match(empty, /No MDM devices are in the group yet/u)
  assert.doesNotMatch(empty, /No overlapping settings found/u)
  // A failed read is reported as unchecked.
  const failed = renderGroup({ kind: 'failed' })
  assert.match(failed, /could not be checked/u)
  assert.doesNotMatch(failed, /No overlapping settings found/u)
})

test('a group read states its bounds: devices left unchecked, held devices and unmatched devices', () => {
  const markup = renderGroup(
    readState(
      parseGroupSettingOverlaps(
        groupView({
          members: 80,
          checked: 48,
          truncated: true,
          held: 2,
          unmatched: 3,
          agentless: 4,
          uncomparable: 5,
        }),
      ),
    ),
  )
  assert.match(markup, /Checked 48 of 87 devices in the group\./u)
  assert.match(markup, /The rest are not checked here/u)
  assert.match(markup, /2 devices keep direct profile assignments/u)
  assert.match(
    markup,
    /3 devices in the group are not matched to an MDM enrolment/u,
  )
  assert.match(
    markup,
    /4 enrolled devices in the group without the agent were not checked/u,
  )
  assert.match(
    markup,
    /5 checked devices also have a profile or declaration with settings that could not be compared because they use managed preference domains or could not be read\. Overlaps with those settings are not listed\./u,
  )
})

test('the group read repeats while the evaluation is pending, stops when it finishes, and reports a failure as failed', async () => {
  let reads = 0
  const states = []
  await watchGroupOverlaps({
    read: async () => {
      reads += 1
      return parseGroupSettingOverlaps(
        reads < 3 ? groupView({ affected: [], pending: true }) : groupView(),
      )
    },
    query: { layerAssignmentId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' },
    active: () => true,
    sleep: async () => {},
    onState: (state) =>
      states.push([state.kind, state.view?.affected.length, state.finished]),
  })
  assert.deepEqual(states, [
    ['read', 0, false],
    ['read', 0, false],
    ['read', 1, true],
  ])
  // A bounded wait: still pending at the end is reported as finished (unfinished).
  const bounded = []
  const waits = []
  await watchGroupOverlaps({
    read: async () => parseGroupSettingOverlaps(groupView({ pending: true })),
    query: { layerAssignmentId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' },
    active: () => true,
    sleep: async (ms) => {
      waits.push(ms)
    },
    intervalMs: 3000,
    maximumMs: 60000,
    onState: (state) => bounded.push(state.finished),
  })
  // The wait doubles from 3 s to at most 30 s: reads at 0, 3, 9, 21 and 45 s.
  assert.deepEqual(bounded, [false, false, false, false, true])
  assert.deepEqual(waits, [3000, 6000, 12000, 24000])
  const failed = []
  await watchGroupOverlaps({
    read: async () => {
      throw new Error('unavailable')
    },
    query: { layerAssignmentId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' },
    active: () => true,
    onState: (state) => failed.push(state.kind),
  })
  assert.deepEqual(failed, ['failed'])
})

test('a group read claims no overlaps only for settings that were compared', () => {
  const clean = (overrides) =>
    renderGroup(
      readState(
        parseGroupSettingOverlaps(groupView({ affected: [], ...overrides })),
      ),
    )
  const claim = /No overlapping settings found/u
  assert.match(clean({}), claim)
  const none = clean({ comparison: 'none', checked: 0 })
  assert.match(none, /sets nothing that can be compared/u)
  assert.doesNotMatch(none, claim)
  assert.doesNotMatch(none, /Checked/u)
  for (const overrides of [{ comparison: 'partial' }, { uncomparable: 1 }]) {
    const markup = clean(overrides)
    assert.match(markup, /No overlaps found among the settings that could/u)
    assert.doesNotMatch(markup, claim)
  }
  // Agentless or unmatched members alone are not an empty group, and nothing
  // was compared.
  for (const overrides of [{ agentless: 2 }, { unmatched: 2 }]) {
    const markup = clean({ members: 0, checked: 0, ...overrides })
    assert.match(markup, /Checked 0 of 2 devices in the group\./u)
    assert.doesNotMatch(markup, claim)
    assert.doesNotMatch(markup, /No MDM devices are in the group yet/u)
  }
})

test('the warning names the payload by id, not by an identifier another body shares', () => {
  const view = groupView()
  view.affected[0].overlaps[0].sources.unshift({
    ...view.affected[0].overlaps[0].sources[0],
    id: 'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
    name: 'Another body',
  })
  const [warning] = groupAssignmentWarnings(parseGroupSettingOverlaps(view))
  assert.equal(warning.assigned.id, view.payload.id)
})

const withCapabilities = (granted, element) =>
  renderToStaticMarkup(
    createElement(
      CapabilityContext.Provider,
      {
        value: {
          role: 'custom',
          administrativeAuthority: false,
          hasCapability: (name) => granted.includes(name),
        },
      },
      element,
    ),
  )
const group = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const workload = (index, include = [group], exceptions = false) => ({
  id: String(index),
  name: `Workload ${index}`,
  payloadKind: 'profile',
  sourceId: group,
  include,
  exclude: [],
  exceptions,
})

test('a role that cannot read group members is told nothing was checked', () => {
  const query = {
    kind: 'profile',
    sourceId: group,
    include: [group],
    exclude: [],
  }
  const named = createElement(GroupSettingOverlapNotice, { query })
  const standing = createElement(GroupSettingOverlapNotice, {
    query: { layerAssignmentId: group },
  })
  const refused = /your role does not include reading/u
  assert.match(withCapabilities(['fleet.read'], named), refused)
  assert.match(withCapabilities(['device-groups.read'], named), refused)
  const both = ['fleet.read', 'device-groups.read']
  assert.match(withCapabilities(both, named), /Checking the group/u)
  assert.match(withCapabilities(both, standing), refused)
  assert.match(
    withCapabilities([...both, 'operations.read'], standing),
    /Checking the group/u,
  )
})

test('a publication says which workloads were not checked and why', () => {
  const markup = withCapabilities(
    ['fleet.read', 'device-groups.read'],
    createElement(PublishedOverlapNotices, {
      workloads: [
        workload(0, []),
        ...Array.from({ length: maximumPublishedOverlapReads }, (_, index) =>
          workload(index + 1, [group], index === 0),
        ),
        workload(9),
      ],
    }),
  )
  assert.match(markup, /no group is included, so the/u)
  assert.equal(
    markup.match(/Checking the group/gu).length,
    maximumPublishedOverlapReads,
  )
  assert.equal(
    markup.match(/more workloads than are checked at once/gu).length,
    1,
  )
  assert.equal(
    markup.match(/Per-device exceptions are not checked/gu).length,
    1,
  )
})

test('a cohort publish lists an all-devices claim of the same declaration and never says no overlaps', () => {
  const claim = {
    enrolmentId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
    key: 'com.example.group.declaration',
    assignmentId: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
    revision: 2,
  }
  const view = parseGroupSettingOverlaps(
    groupView({ affected: [], fleetClaims: [claim] }),
  )
  const markup = renderGroup(readState(view))
  assert.match(
    markup,
    /An all-devices assignment of this declaration also reaches these devices/u,
  )
  assert.match(
    markup,
    /standing all devices assignment cccccccc-cccc-4ccc-8ccc-cccccccccccc, revision 2/u,
  )
  assert.match(
    markup,
    /href="\/devices\/enrolments\/bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb\?tab=configuration#effective-configuration"/u,
  )
  assert.doesNotMatch(markup, /No overlapping settings found/u)
  assert.throws(() =>
    parseGroupSettingOverlaps(
      groupView({ fleetClaims: [{ ...claim, value: 1 }] }),
    ),
  )
})

test('the standing dialog explains why the server refused a declaration, and only for a known cause', async () => {
  const { standingRefusalMessage } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/StandingAssignment.tsx',
  )
  const { ConsoleAPIError } = await server.ssrLoadModule(
    '/src/lib/console-api-error.ts',
  )
  const refused = (detail) =>
    ConsoleAPIError.fromHTTPStatus(422, {
      code: 'invalid-layer-request',
      detail,
    })
  assert.match(
    standingRefusalMessage(refused('standing-update-deadline')),
    /update deadlines need your acknowledgement/u,
  )
  assert.equal(standingRefusalMessage(refused('something-else')), null)
  assert.equal(standingRefusalMessage(refused(null)), null)
  assert.equal(
    standingRefusalMessage(
      ConsoleAPIError.fromHTTPStatus(503, { detail: 'standing-archived' }),
    ),
    null,
  )
})

// Apple allows one of some payloads on an iPhone or iPad, so a second profile
// carrying it does not install. The notice names both and says what to do, and
// never that their settings combine.
const notificationsClash = {
  payloadType: 'com.apple.notificationsettings',
  sources: [
    {
      kind: 'profile',
      id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      identifier: 'com.example.notifications.one',
      name: 'Kiosk notifications',
    },
    {
      kind: 'profile',
      id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
      identifier: 'com.example.notifications.two',
      name: null,
    },
  ],
}
const clashSentence =
  'Kiosk notifications and com.example.notifications.two each carry the com.apple.notificationsettings payload. An iPhone or iPad takes only one, so only one of these profiles can install. Put both in one profile.'
const clashed = parseMDMConfiguration({
  ...fixture,
  settingOverlaps: [],
  singleCopyClashes: [notificationsClash],
})

test('the warning after an assignment names the payload, the other profile and what to do', async () => {
  for (const [identifier, expected] of [
    ['com.example.notifications.two', 1],
    ['com.example.unrelated', 0],
  ]) {
    let state
    await watchAssignmentWarnings({
      read: async () => ({ ...clashed, pending: false }),
      enrolmentIds: ['bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'],
      kind: 'profile',
      identifier,
      active: () => true,
      onState: (next) => {
        state = next
      },
    })
    assert.equal(state.clashes.length, expected)
    const markup = renderNotice(createElement(SettingOverlapWarnings, state))
    assert.equal(markup.includes(clashSentence), expected === 1)
    assert.doesNotMatch(markup, /rules for that setting/)
  }
})

test('a group assignment warns about a second single-copy payload even when no setting compares', () => {
  for (const comparison of ['full', 'none']) {
    const markup = renderGroup(
      readState(
        parseGroupSettingOverlaps(
          groupView({
            comparison,
            affected: [
              {
                enrolmentId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
                overlaps: [],
                singleCopyClashes: [notificationsClash],
              },
            ],
          }),
        ),
      ),
    )
    assert.ok(markup.includes(clashSentence))
    assert.doesNotMatch(markup, /sets the same setting|No overlapping/)
  }
})

test('the effective configuration says only one of the profiles can install', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(EffectiveConfigurationView, {
        deviceId: 'device-one',
        state: { kind: 'loaded', configuration: clashed },
      }),
    ),
  )
  assert.ok(markup.includes(clashSentence))
  assert.doesNotMatch(markup, /No setting is set by more than one/)
})

// The row that carries the profile, and any delivery error on it, says why one
// of the two will not install. A layer entry is named by the identifier in its
// key.
test('the rows of clashing profiles carry the reason', () => {
  const rows = effectiveRows(
    parseMDMConfiguration({
      ...fixture,
      singleCopyClashes: [
        {
          payloadType: 'com.apple.app.lock',
          sources: [
            {
              kind: 'profile',
              id: '00000000-0000-4000-8000-0000000000a1',
              identifier: 'app.example.direct',
              name: null,
            },
            {
              kind: 'profile',
              id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
              identifier: 'example',
              name: null,
            },
          ],
        },
      ],
    }),
  )
  assert.deepEqual(
    rows
      .filter((row) => row.clashingPayloads.length > 0)
      .map((row) => [row.id, row.clashingPayloads]),
    [
      [
        'intent:profile:00000000-0000-4000-8000-0000000000a1',
        ['com.apple.app.lock'],
      ],
      ['entry:opaque/profile/example', ['com.apple.app.lock']],
    ],
  )
})
