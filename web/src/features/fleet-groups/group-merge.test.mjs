import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { createServer } from 'vite'

// BMC-0507: one group object, static or rule-based, used by every assignment
// surface. These tests pin the route manifest, the redirects of the retired
// Cohorts paths, and the pure view model the Groups list, the group detail
// tabs and the assignments surface share.
const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const manifest = await server.ssrLoadModule('/src/app/route-manifest.ts')
const model = await server.ssrLoadModule(
  '/src/features/fleet-groups/group-model.ts',
)
const data = await server.ssrLoadModule(
  '/src/features/fleet-groups/group-data.ts',
)
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)

test.after(async () => {
  await server.close()
})

const groupId = '11111111-1111-4111-8111-111111111111'
const otherGroupId = '22222222-2222-4222-8222-222222222222'

test('the assigned-items read accepts only the requested group and its closed metadata', async () => {
  const payload = {
    groupId,
    restricted: true,
    truncated: false,
    items: [
      {
        id: otherGroupId,
        kind: 'operation-schedule',
        name: 'Fixture formula',
        relation: 'targeted',
      },
    ],
  }
  const request = (body) =>
    data.loadAssignedItems(groupId, {
      cookies: () => '__Host-brewmdm-csrf=synthetic',
      fetch: async (path, init) => {
        assert.equal(path, `/api/v1/device-groups/${groupId}/assigned-items`)
        assert.equal(new Headers(init.headers).get('X-CSRF-Token'), 'synthetic')
        return Response.json(body)
      },
    })
  const accepted = await request(payload)
  assert.equal(accepted.restricted, true)
  assert.equal(accepted.truncated, false)
  assert.deepEqual(
    accepted.items.map(({ id, kind, name, relation }) => ({
      id,
      kind,
      name,
      relation,
    })),
    payload.items,
  )
  await assert.rejects(
    request({ ...payload, groupId: otherGroupId }),
    ConsoleAPIError,
  )
  await assert.rejects(request({ ...payload, deniedCount: 1 }), ConsoleAPIError)
  await assert.rejects(
    request({
      ...payload,
      items: [{ ...payload.items[0], revisionId: otherGroupId }],
    }),
    ConsoleAPIError,
  )
})

test('the Cohorts routes redirect to the group assignments surface', () => {
  assert.equal(
    manifest.consoleRedirectForPath('/fleet/mdm-cohorts'),
    '/devices/groups/assignments',
  )
  assert.equal(
    manifest.consoleRedirectForPath('/devices/groups/cohorts'),
    '/devices/groups/assignments',
  )
  assert.equal(
    manifest.consoleRedirectForPath('/devices/groups/cohorts/'),
    '/devices/groups/assignments',
  )
  // A group record is never mistaken for the retired path.
  assert.equal(
    manifest.consoleRedirectForPath(`/devices/groups/${groupId}`),
    undefined,
  )
})

test('the assignments surface and the group detail tabs resolve to capability-gated routes', () => {
  const assignments = manifest.consoleRouteForPath(
    '/devices/groups/assignments',
  )
  assert.equal(assignments.id, 'mdm-cohorts')
  assert.equal(assignments.section, 'Devices')
  assert.equal(assignments.capability, 'operations.read')
  assert.equal(assignments.label, 'Group assignments')
  for (const [suffix, id] of [
    ['', 'fleet-group-detail'],
    ['/assigned', 'fleet-group-assigned'],
    ['/history', 'fleet-group-history'],
  ]) {
    const route = manifest.consoleRouteForPath(
      `/devices/groups/${groupId}${suffix}`,
    )
    assert.equal(route?.id, id, suffix)
    assert.equal(route.capability, 'device-groups.read')
    assert.equal(route.section, 'Devices')
    assert.equal(route.tab, 'fleet-groups')
    assert.equal(route.navigation, false)
  }
  // The old Fleet paths still redirect, tabs included.
  assert.equal(
    manifest.consoleRedirectForPath(`/fleet/groups/${groupId}`),
    `/devices/groups/${groupId}`,
  )
})

test('no manifest row keeps the Cohorts name as a destination', () => {
  for (const route of manifest.consoleRoutes) {
    assert.doesNotMatch(route.path, /cohort/iu, route.id)
    assert.doesNotMatch(route.label, /cohort/iu, route.id)
  }
})

test('a group is static unless it carries a rule', () => {
  assert.equal(model.groupKindLabel('static'), 'Static')
  assert.equal(model.groupKindLabel('dynamic'), 'Rule-based')
})

test('assigned items join MDM workloads and Brewfiles to the group they target', () => {
  const items = model.assignedItemsByGroup({
    choices: {
      sources: [
        { id: 's-wifi', kind: 'declaration', name: 'Wi-Fi settings' },
        { id: 's-os', kind: 'update-policy', name: 'Enforce latest macOS' },
      ],
      workloads: [
        {
          id: 'w1',
          kind: 'declaration',
          sourceId: 's-wifi',
          roles: [],
          includeGroups: [groupId],
          excludeGroups: [otherGroupId],
        },
        {
          id: 'w2',
          kind: 'update-policy',
          sourceId: 's-os',
          roles: ['laptop'],
          includeGroups: [],
          excludeGroups: [groupId],
        },
        {
          id: 'w3',
          kind: 'app',
          sourceId: 'missing',
          roles: [],
          includeGroups: [groupId],
          excludeGroups: [],
        },
      ],
    },
    brewfiles: [
      {
        id: 'b1',
        name: 'Engineering tools',
        targetGroup: { groupId, revision: 1, priority: 10 },
      },
      { id: 'b2', name: 'Fleet default', targetGroup: null },
    ],
  })
  assert.deepEqual(
    items
      .get(groupId)
      .map(({ name, kind, relation }) => ({ name, kind, relation })),
    [
      {
        name: 'Enforce latest macOS',
        kind: 'update-policy',
        relation: 'excluded',
      },
      { name: 'Engineering tools', kind: 'brewfile', relation: 'targeted' },
      { name: 'Unnamed app', kind: 'app', relation: 'included' },
      { name: 'Wi-Fi settings', kind: 'declaration', relation: 'included' },
    ],
  )
  assert.deepEqual(
    items.get(otherGroupId).map(({ name, relation }) => ({ name, relation })),
    [{ name: 'Wi-Fi settings', relation: 'excluded' }],
  )
  assert.equal(items.get('33333333-3333-4333-8333-333333333333'), undefined)
})

test('every assigned item links to a console route that exists', () => {
  for (const kind of [
    'profile',
    'profile-layer',
    'declaration',
    'declaration-layer',
    'app',
    'update-policy',
    'brewfile',
  ]) {
    const path = model.assignedItemPath(kind, groupId)
    assert.ok(
      manifest.consoleRouteForPath(
        new URL(path, 'https://console.example').pathname,
      ),
      `${kind} -> ${path}`,
    )
  }
  assert.equal(
    model.assignedItemPath('profile-layer', otherGroupId),
    `/library/configuration/import?assignment=${otherGroupId}#standing-group-assignments`,
  )
})

test('a revision change counts members added and removed against the previous revision', () => {
  assert.deepEqual(model.revisionChange(null, ['a', 'b']), {
    added: 2,
    removed: 0,
  })
  assert.deepEqual(model.revisionChange(['a', 'b'], ['b', 'c', 'd']), {
    added: 2,
    removed: 1,
  })
  assert.deepEqual(model.revisionChange(['a'], ['a']), { added: 0, removed: 0 })
})

test('a device is named, never shown as a raw identifier', () => {
  const names = new Map([
    ['44444444-4444-4444-8444-444444444444', 'Studio Mac'],
  ])
  assert.equal(
    model.deviceLabel(names, '44444444-4444-4444-8444-444444444444'),
    'Studio Mac',
  )
  assert.equal(
    model.deviceLabel(names, '55555555-5555-4555-8555-555555555555'),
    'Unknown device',
  )
  // The control plane falls back to the identifier when a device has no name.
  const echoed = new Map([
    [
      '55555555-5555-4555-8555-555555555555',
      '55555555-5555-4555-8555-555555555555',
    ],
  ])
  assert.equal(
    model.deviceLabel(echoed, '55555555-5555-4555-8555-555555555555'),
    'Unknown device',
  )
})

test('the group pickers of the assignments surface offer names and member counts', () => {
  const options = model.groupPickerOptions(
    [
      { id: groupId, name: 'Lab Macs', memberCount: 3 },
      { id: otherGroupId, name: 'Servers', memberCount: null },
    ],
    true,
  )
  assert.deepEqual(options, [
    { kind: 'group', identifier: groupId, name: 'Lab Macs', memberCount: 3 },
    {
      kind: 'group',
      identifier: otherGroupId,
      name: 'Servers',
      memberCount: null,
    },
  ])
  const devices = model.devicePickerOptions([
    {
      id: '44444444-4444-4444-8444-444444444444',
      name: 'Studio Mac',
      profile: { role: 'laptop', current: true, issuanceId: 'i' },
    },
    {
      id: '55555555-5555-4555-8555-555555555555',
      name: '55555555-5555-4555-8555-555555555555',
      profile: { role: 'server', current: true, issuanceId: 'j' },
    },
  ])
  assert.equal(devices[0].name, 'Studio Mac')
  assert.equal(devices[0].context, 'Laptop')
  // A name that is only the identifier is not offered as a name.
  // Told apart from other unnamed devices by the first block of its identifier.
  assert.equal(devices[1].name, 'Unnamed device (enrolment 55555555)')
  assert.equal(devices[1].context, 'Unattended server')
})

test('exceptions round-trip between the wire record and the two pickers', () => {
  const split = model.splitExceptions({ a: true, b: false, c: true })
  assert.deepEqual(split, { include: ['a', 'c'], exclude: ['b'] })
  assert.deepEqual(model.joinExceptions(['a', 'c'], ['b']), {
    a: true,
    c: true,
    b: false,
  })
  // A device chosen on both sides is an exclusion, the safer reading.
  assert.deepEqual(model.joinExceptions(['a'], ['a']), { a: false })
})

test('the assignments page uses the shared pickers and no raw identifier headings', async () => {
  const source = await readFile(
    new URL('../mdm-cohorts/MDMCohortsPage.tsx', import.meta.url),
    'utf8',
  )
  assert.match(source, /EntityPicker/u)
  assert.doesNotMatch(source, /<select\s+multiple/u)
  assert.doesNotMatch(source, /\{d\.deviceId\}: \{d\.class\}/u)
  assert.doesNotMatch(source, />MDM cohorts</u)
})

test('assignment picker distinguishes empty groups from withheld membership', () => {
  const groups = [{ id: groupId, name: 'Empty', memberCount: 0 }]
  assert.equal(model.groupPickerOptions(groups, true)[0].memberCount, 0)
  assert.equal(model.groupPickerOptions(groups, false)[0].memberCount, null)
})

test('assignments name every source they could not read', async () => {
  const choices = {
    sources: [],
    workloads: [],
    complete: false,
    devices: [],
    groups: [],
  }
  const denied = await data.loadGroupAssignments({
    canReadWorkloads: false,
    canReadBrewfiles: false,
    canReadProfileLayers: false,
  })
  assert.equal(denied.sourcesRead, 0)
  assert.equal(denied.notes.length, 3)
  assert.match(denied.notes.join(' '), /layer assignments/u)
  const agentOnly = await data.loadGroupAssignments({
    appleMDMDisabled: true,
    canReadWorkloads: true,
    canReadBrewfiles: true,
    canReadProfileLayers: true,
    loadChoices: async () => {
      throw new Error('No cohort route')
    },
    readLibrary: async () => {
      throw new Error('No profile library route')
    },
    listBrewfiles: async () => [],
  })
  assert.equal(agentOnly.sourcesRead, 1)
  assert.deepEqual(agentOnly.notes, [])
  const failed = await data.loadGroupAssignments({
    canReadWorkloads: true,
    canReadBrewfiles: true,
    loadChoices: async () => {
      throw ConsoleAPIError.fromHTTPStatus(503)
    },
    listBrewfiles: async () => [],
    canReadProfileLayers: true,
    readLibrary: async () => {
      throw ConsoleAPIError.fromHTTPStatus(503)
    },
  })
  assert.equal(failed.sourcesRead, 1)
  assert.match(failed.notes.join(' '), /could not be loaded/u)
  assert.match(
    failed.notes.join(' '),
    /layer assignments could not be checked/u,
  )
  const partial = await data.loadGroupAssignments({
    canReadWorkloads: true,
    canReadBrewfiles: false,
    canReadProfileLayers: true,
    readLibrary: async () => ({ items: [] }),
    loadChoices: async () => choices,
  })
  assert.equal(partial.sourcesRead, 1)
  assert.doesNotMatch(partial.notes.join(' '), /layer assignment/u)
  assert.match(partial.notes.join(' '), /partial/u)
  assert.match(partial.notes.join(' '), /Brewfile/u)
})

test('profiles assigned to groups through layer assignments are pointed to, never shown as nothing assigned', async () => {
  const profile = (groups) => ({
    kind: 'profile',
    layerAssignments: { groups, devices: 0 },
  })
  const declaration = { kind: 'declaration', layerAssignments: null }
  const assignments = await data.loadGroupAssignments({
    canReadWorkloads: false,
    canReadBrewfiles: false,
    canReadProfileLayers: true,
    readLibrary: async () => ({
      items: [profile(2), profile(0), profile(1), declaration],
    }),
  })
  assert.match(
    assignments.notes.join(' '),
    /2 profiles are assigned to groups through layer assignments and are not listed here/u,
  )
})

test('revision history reads newest first and stops at the first revision', async () => {
  const seen = []
  const client = {
    readRevision: async (_group, revision) => {
      seen.push(revision)
      return { revision }
    },
  }
  assert.deepEqual(
    (await data.loadRevisionWindow(client, groupId, 5, 3)).map(
      (item) => item.revision,
    ),
    [5, 4, 3],
  )
  assert.deepEqual(
    (await data.loadRevisionWindow(client, groupId, 2, 21)).map(
      (item) => item.revision,
    ),
    [2, 1],
  )
  assert.deepEqual(await data.loadRevisionWindow(client, groupId, 0, 21), [])
})

const unnamedId = '55555555-5555-4555-8555-555555555555'

test('an unnamed device is told apart and links to its enrolment, never named by its identifier', () => {
  const named = model.deviceReference(
    new Map([[unnamedId, 'Studio Mac']]),
    unnamedId,
  )
  assert.deepEqual(named, {
    named: true,
    label: 'Studio Mac',
    path: `/devices/enrolments/${unnamedId}`,
  })
  // Absent from the sources page, or named by its own identifier (a User
  // Enrollment device has no serial number).
  for (const names of [new Map(), new Map([[unnamedId, unnamedId]])]) {
    const reference = model.deviceReference(names, unnamedId)
    assert.equal(reference.named, false)
    assert.equal(reference.label, 'Unknown device (enrolment 55555555)')
    assert.equal(reference.path, `/devices/enrolments/${unnamedId}`)
    assert.doesNotMatch(reference.label, /[0-9a-f]{8}-[0-9a-f]{4}/u)
  }
  assert.notEqual(
    model.deviceReference(new Map(), '66666666-6666-4666-8666-666666666666')
      .label,
    model.deviceReference(new Map(), unnamedId).label,
  )
})

test('a selected record the picker does not list is kept under a disambiguated name', () => {
  const listed = model.groupPickerOptions(
    [{ id: groupId, name: 'Lab Macs', memberCount: null }],
    true,
  )
  const withGroups = model.withUnlistedSelections(listed, 'group', [
    groupId,
    otherGroupId,
    otherGroupId,
  ])
  assert.equal(withGroups.length, 2)
  assert.deepEqual(withGroups[1], {
    kind: 'group',
    identifier: otherGroupId,
    name: 'Unknown group (22222222)',
    memberCount: null,
    context: 'Not in the current group list',
  })
  // Nothing missing: the same list comes back.
  assert.equal(model.withUnlistedSelections(listed, 'group', [groupId]), listed)
  const withDevices = model.withUnlistedSelections([], 'device', [unnamedId])
  assert.equal(withDevices[0].name, 'Unknown device (enrolment 55555555)')
  assert.equal(withDevices[0].kind, 'device')
})

test('revisions merge newest first with one row per revision', () => {
  const row = (revision, marker = '') => ({ revision, marker })
  const merged = model.mergeRevisions(
    [row(5), row(4), row(3, 'first')],
    [row(3, 'second'), row(2), row(1)],
  )
  assert.deepEqual(
    merged.map((item) => item.revision),
    [5, 4, 3, 2, 1],
  )
  assert.equal(merged[2].marker, 'first')
})

test('loaded data is shown only for the inputs it was loaded for', () => {
  const state = { key: `${groupId}:3`, value: ['rows for revision 3'] }
  assert.deepEqual(model.keyedValue(state, `${groupId}:3`), [
    'rows for revision 3',
  ])
  // Another revision of the group, another group, or other capabilities.
  assert.equal(model.keyedValue(state, `${groupId}:4`), null)
  assert.equal(model.keyedValue(state, `${otherGroupId}:3`), null)
  assert.equal(model.keyedValue(null, 'true:true'), null)
})

test('group revision history distinguishes agent and MDM memberships', () => {
  const agent = model.revisionMemberKeys({
    endpointIds: ['same'],
    mdmMembers: [],
  })
  const mdmOnly = model.revisionMemberKeys({
    endpointIds: [],
    mdmMembers: [{ enrolmentId: 'same', source: 'mdm' }],
  })
  assert.deepEqual(model.revisionChange(agent, mdmOnly), {
    added: 1,
    removed: 1,
  })
  assert.deepEqual(model.revisionChange(mdmOnly, [...agent, ...mdmOnly]), {
    added: 1,
    removed: 0,
  })
})
