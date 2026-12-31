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
const addressing = await server.ssrLoadModule(
  '/src/features/device-record/device-record-addressing.ts',
)
const tabs = await server.ssrLoadModule(
  '/src/features/device-record/device-record-tabs.ts',
)
const { createDeviceRecordModel } = await server.ssrLoadModule(
  '/src/features/device-record/device-record-model.ts',
)
const { DeviceRecordFrame } = await server.ssrLoadModule(
  '/src/features/device-record/DeviceRecordFrame.tsx',
)
const { enrolmentRecordModel } = await server.ssrLoadModule(
  '/src/features/mdm-enrolments/enrolment-record-model.ts',
)
const { agentDeviceRecordModel, agentRecordFacts } = await server.ssrLoadModule(
  '/src/features/fleet/device-detail-record-model.tsx',
)
const { changeEnrolmentMembership } = await server.ssrLoadModule(
  '/src/features/device-record/EnrolmentGroups.tsx',
)
const { consoleRoutes } = await server.ssrLoadModule(
  '/src/app/route-manifest.ts',
)

test.after(async () => {
  await server.close()
})

const {
  deviceRecordHref,
  parseDeviceRecordHref,
  reservedDeviceRecordSegments,
} = addressing
const {
  canonicalDeviceRecordSearch,
  deviceRecordTabFromSearchParams,
  deviceRecordTabIds,
  deviceRecordTabs,
  legacyDeviceRecordTabs,
} = tabs

const agentId = '11111111-1111-4111-8111-111111111111'
const enrolmentId = '22222222-2222-4222-8222-222222222222'
const shapes = [
  ['agent', agentId, `/devices/${agentId}`],
  ['enrolment', enrolmentId, `/devices/enrolments/${enrolmentId}`],
  ['automated', 'QUNUSVZF', '/devices/automated/QUNUSVZF'],
]

test('group edits preserve other members and pin the current static revision', async () => {
  const group = {
    id: 'fixture-group',
    name: 'Test group',
    kind: 'static',
    ownership: null,
    description: 'Retain this',
  }
  const neighbour = '33333333-3333-4333-8333-333333333333'
  const revision = {
    revision: 4,
    endpointIds: [agentId],
    mdmMembers: [{ enrolmentId: neighbour, source: 'mdm' }],
  }
  const writes = []
  const api = {
    read: async () => ({ group, revision }),
    revise: async (id, input) => {
      writes.push({ id, input })
      return { group }
    },
  }
  assert.equal(
    await changeEnrolmentMembership(api, group.id, enrolmentId, true),
    'Test group',
  )
  assert.deepEqual(writes.pop(), {
    id: group.id,
    input: {
      name: group.name,
      description: group.description,
      expectedRevision: 4,
      endpointIds: [agentId],
      enrolmentIds: [enrolmentId, neighbour],
    },
  })
  revision.mdmMembers.push({ enrolmentId, source: 'mdm' })
  revision.revision = 5
  assert.equal(
    await changeEnrolmentMembership(api, group.id, enrolmentId, true),
    null,
  )
  assert.deepEqual(writes, [])
  const reviewed = []
  const review = (save) => async (target, edit) => {
    reviewed.push({ id: target.id, edit })
    return save
  }
  assert.equal(
    await changeEnrolmentMembership(
      api,
      group.id,
      enrolmentId,
      false,
      review(false),
    ),
    false,
  )
  assert.deepEqual(writes, [], 'a refused review still saved the group')
  await changeEnrolmentMembership(
    api,
    group.id,
    enrolmentId,
    false,
    review(true),
  )
  const asked = {
    id: group.id,
    edit: { endpointIds: [agentId], enrolmentIds: [neighbour] },
  }
  assert.deepEqual(reviewed, [asked, asked])
  assert.deepEqual(writes.pop()?.input, {
    name: group.name,
    description: group.description,
    expectedRevision: 5,
    endpointIds: [agentId],
    enrolmentIds: [neighbour],
  })
  group.kind = 'dynamic'
  assert.equal(
    await changeEnrolmentMembership(api, group.id, enrolmentId, false),
    null,
  )
  group.kind = 'static'
  group.ownership = { state: 'code-owned' }
  assert.equal(
    await changeEnrolmentMembership(api, group.id, enrolmentId, false),
    null,
  )
  assert.deepEqual(writes, [])
})

function facts(count) {
  return Array.from({ length: count }, (_, index) => ({
    id: `fact-${index}`,
    label: `Fact ${index}`,
    value: `value-${index}`,
    priority: count - index,
  }))
}

function model(source, id, platform = 'macos') {
  return createDeviceRecordModel({
    source,
    id,
    title: `${source} title`,
    subtitle: `${source} subtitle`,
    platform,
    facts: facts(3),
    actions: createElement('button', { type: 'button' }, 'Actions'),
  })
}

function renderFrame(recordModel, entry, renderTab = (tab) => `body:${tab}`) {
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: [entry] },
      createElement(DeviceRecordFrame, { model: recordModel, renderTab }),
    ),
  )
}

const observedAt = '2026-11-28T09:00:00Z'
const mdmRecordFixture = {
  enrolment: {
    enrolmentId,
    platform: 'ios',
    modelFamily: 'iPad',
    osVersion: '26.0',
    lastSeenAt: '2026-11-29T10:00:00Z',
    state: 'active',
    enrolmentType: 'device',
    ade: false,
  },
  inventory: {
    status: 'observed',
    items: [
      {
        name: 'DeviceName',
        state: 'reported',
        value: 'Fixture iPad',
        observedAt,
      },
    ],
  },
  deviceFacts: { items: [] },
  personallyOwned: false,
  installedApplications: null,
}

function mdmSummary(overrides = {}) {
  const model = enrolmentRecordModel({ ...mdmRecordFixture, ...overrides })
  return renderFrame(model, `/devices/enrolments/${enrolmentId}?tab=software`)
}

test('the MDM record uses the reported name and keeps the name observation separate from contact', () => {
  const markup = mdmSummary()
  assert.match(markup, /<h1[^>]*>Fixture iPad<\/h1>/)
  assert.match(markup, /iPadOS[\s\S]*?>MDM</u)
  assert.match(
    markup,
    new RegExp(
      `<dt>Enrolment ID</dt><dd>.*?<code[^>]*>${enrolmentId}</code>`,
      'u',
    ),
  )
  assert.match(
    markup,
    /MDM inventory, observed <span[^>]*><time[^>]*2026-11-28T09:00:00.000Z/,
  )
  assert.match(markup, /MDM device channel contact/)
  assert.match(markup, /dateTime="2026-11-29T10:00:00\.000Z"/)
})

test('MDM evidence distinguishes confirmed empty apps, a failed report and unavailable inventory', () => {
  const apps = { status: 'observed', items: [], observedAt, observedCount: 0 }
  const empty = mdmSummary({ installedApplications: apps })
  const appFact = (markup) =>
    markup.match(
      /<dt>MDM application inventory<\/dt><dd>([\s\S]*?)<\/dd>/u,
    )?.[1]
  const observedAppList =
    /\(installed applications, observed <span[^>]*><time[^>]*dateTime="2026-11-28T09:00:00\.000Z"/u
  assert.match(appFact(empty), /^Reported empty list /u)
  assert.match(appFact(empty), observedAppList)
  const failed = mdmSummary({
    installedApplications: { ...apps, status: 'invalid', observedCount: 4 },
  })
  assert.match(appFact(failed), /^Report could not be read /u)
  assert.match(appFact(failed), observedAppList)
  assert.doesNotMatch(failed, /Reported empty list/u)
  const missing = mdmSummary({
    inventory: { status: 'unavailable', items: [] },
    installedApplications: {
      status: 'unavailable',
      items: [],
      observedAt: null,
      observedCount: 0,
    },
  })
  assert.match(missing, /<h1[^>]*>iPad<\/h1>/u)
  assert.match(
    missing,
    /<dt>MDM inventory evidence<\/dt><dd>Observation unavailable<\/dd>/u,
  )
  assert.equal(appFact(missing), 'Observation unavailable')
  assert.doesNotMatch(missing, /Reported empty list/u)
})

test('partial MDM inventory preserves valid evidence alongside invalid values', () => {
  const markup = mdmSummary({
    inventory: {
      status: 'observed',
      items: [
        ...mdmRecordFixture.inventory.items,
        { name: 'ServiceSubscriptions', state: 'invalid', observedAt },
      ],
    },
  })
  assert.match(markup, /Fixture iPad/)
  assert.match(markup, /Partial report/)
})

test('the device record tab list is Overview, Inventory, Software, Configuration, Compliance, Activity, Attributes', () => {
  assert.deepEqual(
    deviceRecordTabs.map((tab) => tab.label),
    [
      'Overview',
      'Inventory',
      'Software',
      'Configuration',
      'Compliance',
      'Activity',
      'Attributes',
    ],
  )
  assert.deepEqual(
    deviceRecordTabs.map((tab) => tab.id),
    [...deviceRecordTabIds],
  )
})

test('the legacy tab map sends every retired value to the tab that holds its panels', () => {
  assert.deepEqual(
    { ...legacyDeviceRecordTabs },
    {
      security: 'compliance',
      operations: 'activity',
      diagnostics: 'attributes',
      packages: 'software',
      declarations: 'configuration',
    },
  )
  for (const [legacy, current] of Object.entries(legacyDeviceRecordTabs)) {
    assert.equal(
      deviceRecordTabFromSearchParams(new URLSearchParams(`tab=${legacy}`)),
      current,
    )
    assert.equal(
      canonicalDeviceRecordSearch(`?tab=${legacy}&keep=1`),
      `?tab=${current}&keep=1${legacy === 'declarations' ? '&section=declarations' : ''}`,
    )
  }
})

test('a current tab value is canonical and anything unknown opens Overview', () => {
  for (const id of deviceRecordTabIds) {
    assert.equal(
      deviceRecordTabFromSearchParams(new URLSearchParams(`tab=${id}`)),
      id,
    )
    assert.equal(canonicalDeviceRecordSearch(`?tab=${id}`), null)
  }
  for (const value of [
    'constructor',
    '__proto__',
    'toString',
    'SECURITY',
    '',
  ]) {
    assert.equal(
      deviceRecordTabFromSearchParams(new URLSearchParams(`tab=${value}`)),
      'overview',
    )
  }
  assert.equal(canonicalDeviceRecordSearch(''), '?tab=overview')
  assert.equal(
    canonicalDeviceRecordSearch('?tab=software&tab=security'),
    '?tab=software',
  )
})

test('deviceRecordHref round-trips all three URL shapes with every tab', () => {
  for (const [source, id, path] of shapes) {
    assert.equal(deviceRecordHref(source, id), path)
    assert.deepEqual(parseDeviceRecordHref(path), { source, id })
    for (const tab of deviceRecordTabIds) {
      const href = deviceRecordHref(source, id, tab)
      assert.equal(href, `${path}?tab=${tab}`)
      assert.deepEqual(parseDeviceRecordHref(href), { source, id, tab })
    }
  }
})

test('deviceRecordHref encodes an id so it stays one path segment', () => {
  for (const source of ['agent', 'enrolment', 'automated']) {
    const id = 'a/b+c=d?e#f g'
    const href = deviceRecordHref(source, id, 'activity')
    assert.equal(href.split('?').length, 2)
    assert.deepEqual(parseDeviceRecordHref(href), {
      source,
      id,
      tab: 'activity',
    })
  }
})

test('parsing maps a legacy tab and ignores a fragment', () => {
  assert.deepEqual(
    parseDeviceRecordHref(`/devices/${agentId}?tab=security#panel`),
    { source: 'agent', id: agentId, tab: 'compliance' },
  )
})

test('addressing covers the manifest routes and no sibling route reads as a device', () => {
  const paths = new Set(consoleRoutes.map((route) => route.path))
  for (const path of [
    '/devices/:deviceId',
    '/devices/enrolments/:enrolmentId',
    '/devices/automated/:recordId',
  ])
    assert.ok(paths.has(path), path)
  const staticSegments = new Set(
    [...paths]
      .filter((path) => path.startsWith('/devices/'))
      .map((path) => path.split('/')[2])
      .filter((segment) => !segment.startsWith(':')),
  )
  for (const segment of staticSegments) {
    assert.ok(reservedDeviceRecordSegments.has(segment), segment)
    assert.equal(parseDeviceRecordHref(`/devices/${segment}`), null)
    assert.throws(() => deviceRecordHref('agent', segment), RangeError)
  }
  for (const href of [
    '/devices',
    '/devices/',
    `/devices/${agentId}/effective-policy`,
    '/devices/enrolments',
    '/devices/automated/',
    '/devices/groups/x',
    '/devices/%E0%A4%A',
    '/fleet/devices/x',
  ])
    assert.equal(parseDeviceRecordHref(href), null, href)
  for (const id of ['', '.', '..'])
    assert.throws(() => deviceRecordHref('enrolment', id), RangeError)
})

test('the model keeps at most six facts in priority order', () => {
  const built = createDeviceRecordModel({
    source: 'agent',
    id: agentId,
    title: 't',
    subtitle: 's',
    platform: 'macos',
    facts: facts(8),
  })
  assert.deepEqual(
    built.facts.map((fact) => fact.id),
    ['fact-7', 'fact-6', 'fact-5', 'fact-4', 'fact-3', 'fact-2'],
  )
})

test('the lower-priority facts remain reachable on an evidence tab', () => {
  const built = createDeviceRecordModel({
    source: 'agent',
    id: agentId,
    title: 'Fixture Mac',
    subtitle: 'Fixture',
    platform: 'macos',
    facts: facts(8),
  })
  const markup = renderFrame(built, `/devices/${agentId}?tab=compliance`)
  assert.match(markup, /<summary>More device facts<\/summary>/)
  assert.match(markup, /<dt>Fact 1<\/dt><dd>value-1<\/dd>/)
  assert.match(markup, /<dt>Fact 0<\/dt><dd>value-0<\/dd>/)
  assert.match(markup, /body:compliance/)
})

test('the model labels the platform and never shows a lowercase ios', () => {
  for (const [platform, label] of [
    ['macos', 'macOS'],
    ['ios', 'iOS'],
    ['ipados', 'iPadOS'],
    ['tvos', 'tvOS'],
    ['watchos', 'watchOS'],
    ['visionos', 'visionOS'],
    ['linux', 'Linux'],
    [null, 'Platform not reported'],
  ])
    assert.equal(model('enrolment', enrolmentId, platform).platformLabel, label)
})

test('each source declares which tabs apply and what is missing', () => {
  const missing = (source) =>
    Object.fromEntries(
      model(source, 'x').tabs.map((tab) => [
        tab.id,
        tab.applicability.applicable ? null : tab.applicability.missing,
      ]),
    )
  assert.deepEqual(missing('agent'), {
    overview: null,
    inventory: null,
    software: null,
    configuration: null,
    compliance: null,
    activity: null,
    attributes: null,
  })
  assert.deepEqual(missing('enrolment'), {
    overview: null,
    inventory: null,
    software: null,
    configuration: null,
    compliance: null,
    activity: null,
    attributes: 'agent',
  })
  assert.deepEqual(missing('automated'), {
    overview: null,
    inventory: 'enrolment',
    software: 'enrolment',
    configuration: 'enrolment',
    compliance: 'enrolment',
    activity: 'enrolment',
    attributes: 'enrolment',
  })
})

test('an agent, an enrolment and an automated model render through one frame', () => {
  for (const [source, id, path] of shapes) {
    const markup = renderFrame(model(source, id), `${path}?tab=overview`)
    assert.match(markup, new RegExp(`<h1[^>]*>${source} title</h1>`))
    assert.match(markup, new RegExp(`${source} subtitle`))
    assert.match(markup, /macOS/)
    const factsMarkup = markup.match(
      /<dl class="device-record__facts">[\s\S]*?<\/dl>/u,
    )?.[0]
    assert.equal(factsMarkup?.match(/<dt/g)?.length, 3)
    assert.match(markup, new RegExp(`<code[^>]*>${id}</code>`))
    assert.match(markup, /body:overview/)
    assert.match(markup, /<button type="button">Actions<\/button>/)
    for (const tab of deviceRecordTabs) {
      assert.ok(
        markup.includes(`href="${path}?tab=${tab.id}"`),
        `${source} links ${tab.id}`,
      )
      assert.ok(markup.includes(`>${tab.label}</a>`), tab.label)
    }
    assert.equal(markup.match(/aria-current="page"/g)?.length, 1)
  }
})

test('the record keeps channel context across tabs without calling ADE a check-in', () => {
  for (const [source, id, path] of shapes) {
    const record = model(source, id)
    const expected = {
      agent: /BrewMDM agent/,
      enrolment: /MDM/,
      automated: /Automated Device Enrolment/,
    }[source]
    for (const tab of ['overview', 'compliance']) {
      const markup = renderFrame(record, `${path}?tab=${tab}`)
      assert.match(markup.match(/<header[\s\S]*?<\/header>/)[0], expected)
    }
  }
  const dual = createDeviceRecordModel({
    ...model('agent', agentId),
    managementChannels: ['agent', 'mdm'],
  })
  const markup = renderFrame(dual, `/devices/${agentId}?tab=inventory`)
  assert.match(
    markup.match(/<header[\s\S]*?<\/header>/)[0],
    /BrewMDM agent[\s\S]*?>MDM</,
  )
})

test('a Mac heading only shows MDM alongside the agent when enrolment is confirmed', () => {
  for (const [mdmEnrolment, expected] of [
    [null, false],
    [{ status: 'enrolled', supervised: true }, true],
    [{ status: 'inactive', supervised: true }, false],
    [{ status: 'ambiguous', supervised: null }, false],
  ]) {
    const record = agentDeviceRecordModel(
      {
        device: {
          id: agentId,
          name: 'Fixture Mac',
          platform: 'macos',
          liveness: 'current',
          lastSeenAt: observedAt,
          authorityStatus: 'active',
          mdmEnrolment,
        },
        compliance: null,
      },
      null,
    )
    const markup = renderFrame(record, `/devices/${agentId}?tab=inventory`)
    const header = markup.match(/<header[\s\S]*?<\/header>/u)?.[0]
    assert.ok(header)
    assert.match(header, /<h1[^>]*>Fixture Mac<\/h1>/u)
    assert.match(header, /macOS[\s\S]*?BrewMDM agent/u)
    assert.equal(/>MDM</u.test(header), expected, mdmEnrolment?.status)
    assert.match(
      header,
      /dateTime="2026-11-28T09:00:00\.000Z"[\s\S]*?\(agent activity\)/u,
    )
  }
})

test('stale agent activity retains its observation time and is not an empty read', () => {
  const record = (liveness) =>
    createDeviceRecordModel({
      ...model('agent', agentId),
      facts: agentRecordFacts({
        device: { id: agentId, liveness, lastSeenAt: observedAt },
        compliance: null,
      }).filter((fact) => fact.id === 'liveness' || fact.id === 'last-seen'),
    })
  const entry = `/devices/${agentId}?tab=inventory`
  const stale = renderFrame(record('stale'), entry)
  assert.match(stale, />Stale<\/span>/)
  assert.match(
    stale,
    /dateTime="2026-11-28T09:00:00\.000Z"[\s\S]*\(agent activity\)/,
  )
  const empty = renderFrame(record('never-seen'), entry)
  assert.match(empty, /No authoritative activity/)
  assert.doesNotMatch(empty, /<time/)
})

test('tab links keep unrelated search parameters', () => {
  const markup = renderFrame(
    model('agent', agentId),
    `/devices/${agentId}?tab=overview&from=fleet`,
  )
  assert.ok(
    markup.includes(`href="/devices/${agentId}?tab=activity&amp;from=fleet"`),
  )
})

test('the fleet return link keeps filters and sort while fixing the destination', () => {
  const markup = renderFrame(model('agent', agentId), {
    pathname: '/devices/' + agentId,
    state: { fleetSearch: 'platform=macos&sort=name&direction=asc' },
  })
  assert.match(
    markup,
    /href="\/devices\?platform=macos&amp;sort=name&amp;direction=asc"[^>]*>Back to results<\/a>/,
  )
})

test('an evidence deep link keeps the result filters when switching tabs', () => {
  const origin = '/compliance/device-posture?group=fixture#results'
  const search = new URLSearchParams({ tab: 'compliance', returnTo: origin })
  const markup = renderFrame(
    model('agent', agentId),
    `/devices/${agentId}?${search}`,
  )
  assert.match(
    markup,
    /<a\b[^>]*\shref="\/compliance\/device-posture\?group=fixture#results"[^>]*>Back to results<\/a>/,
  )
  assert.ok(
    markup.includes(
      `?tab=inventory&amp;returnTo=${encodeURIComponent(origin)}`,
    ),
  )
})

test('an app deployment evidence link returns to the same app, target and filters', () => {
  const origin = `/library/apps?search=fixture&app=${agentId}&appTarget=${enrolmentId}#results`
  const evidence = deviceRecordHref('enrolment', enrolmentId, 'software', {
    returnTo: origin,
  })
  const expectedPath = `/devices/enrolments/${enrolmentId}`
  const target = new URL(evidence, 'https://console.invalid')
  assert.equal(target.pathname, expectedPath)
  assert.equal(target.searchParams.get('tab'), 'software')
  assert.equal(target.searchParams.get('returnTo'), origin)

  const record = enrolmentRecordModel(mdmRecordFixture)
  const markup = renderFrame(record, evidence)
  const back = markup.match(/href="([^"]+)"[^>]*>Back to results<\/a>/u)?.[1]
  assert.equal(back?.replaceAll('&amp;', '&'), origin)
  const inventory = markup.match(/href="([^"]+)"[^>]*>Inventory<\/a>/u)?.[1]
  assert.ok(inventory)
  const switched = new URL(inventory.replaceAll('&amp;', '&'), target)
  assert.equal(switched.pathname, expectedPath)
  assert.equal(switched.searchParams.get('tab'), 'inventory')
  assert.equal(switched.searchParams.get('returnTo'), origin)
})

test('a package installation and a configuration delivery link return to their own page', () => {
  for (const origin of [
    '/software/packages/formula~openssl%403?outdated=true&search=fixture',
    `/library/configuration/declaration/${agentId}`,
  ]) {
    const evidence = deviceRecordHref('agent', agentId, 'software', {
      returnTo: origin,
    })
    assert.equal(
      new URL(evidence, 'https://console.invalid').searchParams.get('returnTo'),
      origin,
    )
    const markup = renderFrame(model('agent', agentId), evidence)
    const back = markup.match(/href="([^"]+)"[^>]*>Back to results<\/a>/u)?.[1]
    assert.equal(back?.replaceAll('&amp;', '&'), origin)
  }
})

test('a return link cannot point outside known result routes', () => {
  for (const origin of [
    '//example.invalid/compliance/device-posture',
    '//[',
    'https://example.invalid',
    '/activity/operations/..',
    '/activity/operations/%2E%2E',
    '/settings/access',
  ]) {
    const search = new URLSearchParams({ tab: 'compliance', returnTo: origin })
    const markup = renderFrame(
      model('agent', agentId),
      `/devices/${agentId}?${search}`,
    )
    assert.doesNotMatch(markup, /Back to results/, origin)
  }
})

test('a legacy tab value renders the tab that replaced it', () => {
  const markup = renderFrame(
    model('agent', agentId),
    `/devices/${agentId}?tab=diagnostics`,
  )
  assert.match(markup, /body:attributes/)
})

for (const [platform, label, expected] of [
  ['ipados', 'iPadOS', /does not run on iPadOS/],
  ['ios', 'iOS', /does not run on iOS/],
  ['tvos', 'tvOS', /does not run on tvOS/],
  ['watchos', 'watchOS', /does not run on watchOS/],
  ['visionos', 'visionOS', /does not run on visionOS/],
  ['macos', 'macOS', /managed through MDM only/],
]) {
  test(`an inapplicable tab on ${label} names the missing agent and reads nothing`, () => {
    const rendered = []
    const markup = renderFrame(
      model('enrolment', enrolmentId, platform),
      `/devices/enrolments/${enrolmentId}?tab=attributes`,
      (selected) => {
        rendered.push(selected)
        return 'must not render'
      },
    )
    assert.deepEqual(rendered, [])
    assert.doesNotMatch(markup, /must not render/)
    assert.match(markup, /BrewMDM agent/)
    assert.match(markup, expected)
    assert.match(markup, /data-device-record-missing="agent"/)
  })
}

test('every tab but Overview on an automated record says the device has not enrolled', () => {
  for (const { id } of deviceRecordTabs) {
    const markup = renderFrame(
      model('automated', 'QUNUSVZF'),
      `/devices/automated/QUNUSVZF?tab=${id}`,
    )
    if (id === 'overview') {
      assert.match(markup, /body:overview/)
      assert.doesNotMatch(markup, /has not enrolled/)
    } else {
      assert.match(markup, /has not enrolled/)
      assert.match(markup, /data-device-record-missing="enrolment"/)
      assert.doesNotMatch(markup, new RegExp(`body:${id}`))
    }
  }
})

test('catalogue, declaration and directory user pages are return origins', () => {
  for (const origin of [
    '/library/signed-packages?item=fixture#assignments',
    '/library/declarations?search=fixture',
    '/devices/users/fixture-user',
  ]) {
    const href = deviceRecordHref('enrolment', enrolmentId, 'software', {
      returnTo: origin,
    })
    assert.equal(
      new URL(href, 'https://console.invalid').searchParams.get('returnTo'),
      origin,
    )
  }
  assert.equal(
    deviceRecordHref('enrolment', enrolmentId, 'software', {
      returnTo: '/library/signed-packages/extra',
    }),
    `/devices/enrolments/${enrolmentId}?tab=software`,
  )
})

test('Back to results retains the inventory view, source depth and row anchor', () => {
  const returnTo =
    '/devices?view=triage&filter=stale&agentPages=2#fleet-row-agent%3A' +
    agentId
  const markup = renderFrame(model('agent', agentId), {
    pathname: '/devices/' + agentId,
    state: { fleetReturnTo: returnTo },
  })
  assert.ok(
    markup.includes(`href="${returnTo.replaceAll('&', '&amp;')}"`),
    'the record returns to the exact fleet row',
  )
  assert.equal(
    addressing.deviceRecordReturnTo('//example.invalid/devices?filter=stale'),
    null,
  )
  assert.equal(
    addressing.deviceRecordReturnTo('/devices/../settings#fleet-row-agent'),
    null,
  )
  assert.equal(addressing.deviceRecordReturnTo('/devices/enrolments'), null)
})
