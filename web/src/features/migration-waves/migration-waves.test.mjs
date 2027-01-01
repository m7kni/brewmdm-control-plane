import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())

const load = (path) => server.ssrLoadModule(path)
const { createMigrationWavesApi, waveReasons } = await load(
  '/src/features/migration-waves/migration-waves-api.ts',
)
const { waveFailureMessage, waveReasonHref, waveReasonLabels } = await load(
  '/src/features/migration-waves/migration-waves-text.ts',
)
const { MigrationWavesBody, MovingPaths } = await load(
  '/src/features/migration-waves/MigrationWavesPage.tsx',
)
const { MigrationWaveView, WaveDeviceTable, searchWaveDevices } = await load(
  '/src/features/migration-waves/MigrationWavePage.tsx',
)
const { WaveActivityConfirmation, WaveActivityReport } = await load(
  '/src/features/migration-waves/WaveActivities.tsx',
)
const { deadlineProblem, runWaveActivity } = await load(
  '/src/features/migration-waves/wave-activity.ts',
)
const { WaveTotals } = await load(
  '/src/features/migration-waves/MigrationWaveTotals.tsx',
)
const { AddDevicesReport } = await load(
  '/src/features/migration-waves/AddDevicesReport.tsx',
)
const { AppleBusinessDevices } = await load(
  '/src/features/migration-waves/AppleBusinessPicker.tsx',
)
const { waveDevicesCSV } = await load(
  '/src/features/migration-waves/migration-waves-csv.ts',
)
const { CapabilityProvider } = await load('/src/auth/CapabilityContext.tsx')

const waveId = '11111111-1111-4111-8111-111111111111'
const enrolmentId = '22222222-2222-4222-8222-222222222222'
const at = '2026-12-01T09:00:00Z'
const path = `/api/v1/mdm/migration-waves/${waveId}`
const wave = {
  id: waveId,
  name: 'Pilot',
  note: 'Finance floor',
  plannedDeadline: at,
  revision: 3,
  createdAt: at,
  updatedAt: at,
  closedAt: null,
}
const summary = {
  ...wave,
  deviceCount: 3,
  counts: { waiting: 1, moved: 1, failed: 1 },
}
const detail = {
  ...summary,
  reasons: [
    { state: 'moved', reason: 'managed-migration', count: 1 },
    { state: 'failed', reason: 'enrolment-refused', count: 1 },
    { state: 'waiting', reason: 'not-in-apple-business', count: 1 },
  ],
  readiness: {
    items: [
      {
        item: 'apple-business',
        platform: null,
        status: 'ok',
        cause: null,
        observedAt: at,
      },
      {
        item: 'push-certificate',
        platform: null,
        status: 'blocker',
        cause: 'expired',
        observedAt: null,
      },
      {
        item: 'enrolment-profile',
        platform: 'macos',
        status: 'warning',
        cause: 'profile-does-not-hold',
        observedAt: null,
      },
    ],
    schedulable: {
      available: 0,
      unavailable: 2,
      obstacles: [{ obstacle: 'not-in-apple-business', count: 2 }],
    },
    manageable: {
      available: 0,
      unavailable: 2,
      obstacles: [{ obstacle: 'not-in-apple-business', count: 2 }],
    },
    serverId: 'server-1',
  },
}
const waiting = {
  serialNumber: 'SYN1',
  note: 'Front desk',
  addedAt: at,
  productFamily: null,
  state: 'waiting',
  reason: 'not-in-apple-business',
  flags: ['agent-installed'],
  setup: null,
  enrolmentId: null,
  movedAt: null,
  deadline: null,
  refusal: null,
  appleCause: null,
  appleObservedAt: null,
}
const moved = {
  ...waiting,
  serialNumber: 'SYN2',
  state: 'moved',
  reason: 'managed-migration',
  flags: [],
  setup: 'incomplete',
  enrolmentId,
  movedAt: at,
}
const refused = {
  ...waiting,
  serialNumber: 'SYN3',
  state: 'failed',
  reason: 'enrolment-refused',
  flags: [],
  refusal: { stage: 'enroll', cause: 'device-not-assigned' },
}

function client(...responses) {
  const calls = []
  return {
    calls,
    api: createMigrationWavesApi({
      cookies: () => '__Host-brewmdm-csrf=test-token',
      fetch: async (url, init) => {
        calls.push([
          init.method,
          url,
          init.body,
          new Headers(init.headers).get('Content-Type'),
        ])
        assert.equal(
          new Headers(init.headers).get('X-CSRF-Token'),
          'test-token',
        )
        const next = responses.shift()
        return next instanceof Response ? next : Response.json(next)
      },
    }),
  }
}

function render(element, capabilities = ['fleet.read']) {
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(
        CapabilityProvider,
        {
          capabilities,
          role: 'member',
          ownerAuthority: false,
          sessionIdentity: {},
        },
        element,
      ),
    ),
  )
}

test('the client sends each wave request in the shape the server takes', async () => {
  const added = {
    applied: true,
    revision: 4,
    added: [{ line: 1, serialNumber: 'SYN4' }],
    alreadyInWave: [],
    inOtherWave: [],
    invalid: [],
  }
  const { api, calls } = client(
    { waves: [summary], nextCursor: null },
    { wave: detail },
    { wave },
    { wave },
    { wave: { ...wave, closedAt: at } },
    added,
    { revision: 5, removed: ['SYN4'], notInWave: [] },
  )
  const details = { name: 'Pilot', note: null, plannedDeadline: at }
  assert.deepEqual(await api.list(true), [summary])
  assert.deepEqual(await api.read(waveId), detail)
  await api.create(details)
  await api.update(waveId, 3, details)
  assert.equal((await api.close(waveId)).closedAt, at)
  assert.deepEqual((await api.addDevices(waveId, 'SYN4', true)).added, [
    { line: 1, serialNumber: 'SYN4' },
  ])
  await api.removeDevices(waveId, ['SYN4'])
  const json = 'application/json'
  assert.deepEqual(calls, [
    ['GET', '/api/v1/mdm/migration-waves?closed=true', undefined, null],
    ['GET', path, undefined, null],
    ['POST', '/api/v1/mdm/migration-waves', JSON.stringify(details), json],
    ['PUT', path, JSON.stringify({ ...details, expectedRevision: 3 }), json],
    ['POST', `${path}/close`, '{}', json],
    ['POST', `${path}/devices?skipInvalid=true`, 'SYN4', 'text/csv'],
    ['POST', `${path}/devices/remove`, '{"serialNumbers":["SYN4"]}', json],
  ])
})

test('a filtered device read follows every page', async () => {
  const { api, calls } = client(
    { devices: [waiting], nextCursor: 'SYN1' },
    { devices: [{ ...waiting, serialNumber: 'SYN5' }], nextCursor: null },
  )
  const devices = await api.devices(waveId, {
    state: 'waiting',
    reason: 'not-in-apple-business',
  })
  assert.deepEqual(
    devices.map((device) => device.serialNumber),
    ['SYN1', 'SYN5'],
  )
  const query = 'state=waiting&reason=not-in-apple-business'
  assert.deepEqual(
    calls.map(([, url]) => url),
    [`${path}/devices?${query}`, `${path}/devices?${query}&cursor=SYN1`],
  )
})

test('a status the console has no words for is refused', async () => {
  const { api } = client({
    devices: [{ ...waiting, reason: 'something-new' }],
    nextCursor: null,
  })
  await assert.rejects(api.devices(waveId))
  for (const reason of waveReasons)
    assert.ok(waveReasonLabels[reason], `${reason} has no label`)
})

test('each reason reads as its own sentence', () => {
  assert.deepEqual(waveReasonLabels, {
    'several-enrolments': 'Two or more enrolments report this serial number',
    'managed-migration': 'Moved by managed migration',
    'automated-enrolment': 'Enrolled by Automated Device Enrolment',
    'enrolled-by-hand': 'Enrolled by hand',
    'apple-reported-failure': 'Apple reports that the migration failed',
    'enrolment-refused': 'BrewMDM refused the enrolment',
    'apple-refused-request': 'Apple refused the last request',
    'apple-request-unconfirmed':
      'The last request to Apple has no known outcome',
    'profile-assignment-failed': 'Apple did not accept the enrolment profile',
    'deadline-passed':
      'The deadline passed and the device has not moved. It is usually just switched off',
    'apple-state-unknown': 'Not yet read from Apple Business',
    'not-in-apple-business': 'Not in Apple Business, enrol it by hand',
    migrating: 'Migrating now',
    scheduled: 'Migration scheduled',
    'no-enrolment-profile': 'Assigned here without an enrolment profile',
    'assigned-awaiting-enrolment': 'Assigned here, not enrolled yet',
    'not-eligible-for-managed-migration':
      'Not eligible for managed migration, enrol it by hand or erase it',
    'not-scheduled': 'Ready to schedule in Apple Business',
  })
})

test('every reason that leaves something to do has its own guide entry', async () => {
  const guide = await readFile(
    new URL(
      '../../../../docs/guide/apple-mdm-onboarding/moving-from-another-mdm.md',
      import.meta.url,
    ),
    'utf8',
  )
  // The site's anchor rule: lowercase, punctuation dropped, spaces to hyphens.
  const entries = guide
    .split('\n## What to do about a device that has not moved\n')[1]
    .split('\n## ')[0]
    .split('\n')
    .filter((line) => line.startsWith('### '))
    .map((line) =>
      line
        .slice(4)
        .toLowerCase()
        .replace(/[^a-z0-9 -]/g, '')
        .replaceAll(' ', '-'),
    )
  const moved = ['managed-migration', 'automated-enrolment', 'enrolled-by-hand']
  const linked = waveReasons
    .filter((reason) => !moved.includes(reason))
    .map((reason) => waveReasonHref(reason).split('#')[1])
  assert.deepEqual(linked, entries)
  for (const reason of moved) assert.equal(waveReasonHref(reason), null)
})

test('the Apple Business list is read a page at a time', async () => {
  const device = {
    serialNumber: 'SYN1',
    productFamily: 'Mac',
    assignedHere: false,
  }
  const page = { observedAt: at, devices: [device], nextCursor: 'SYN1' }
  const { api, calls } = client(
    page,
    { ...page, nextCursor: null },
    { ...page, devices: [{ ...device, assignedHere: 'yes' }] },
  )
  assert.deepEqual(await api.appleDevices('', null), page)
  await api.appleDevices('S 1&', 'SYN1')
  await assert.rejects(api.appleDevices('', null))
  const devices = '/api/v1/mdm/migration-waves/apple-business-devices'
  assert.deepEqual(
    calls.slice(0, 2).map(([, url]) => url),
    [devices, `${devices}?search=S+1%26&cursor=SYN1`],
  )
})

test('the Apple Business list says when it is empty and when it is unread', () => {
  const view = (page, selected = new Set()) =>
    render(
      createElement(AppleBusinessDevices, {
        page: { observedAt: at, devices: [], nextCursor: null, ...page },
        selected,
        disabled: false,
        onSelected: () => {},
      }),
    )
  assert.match(view({ observedAt: null }), /has not been read yet/)
  assert.match(view({}), /No devices to add/)
  const listed = view(
    {
      devices: ['SYN1', 'SYN2'].map((serialNumber) => ({
        serialNumber,
        productFamily: 'iPad',
        assignedHere: false,
      })),
    },
    new Set(['SYN2']),
  )
  assert.match(listed, /aria-label="Select SYN1"/)
  assert.equal(listed.match(/checked=""/g)?.length, 1)
})

test('exported cells cannot run as formulas', () => {
  const [header, ...rows] = waveDevicesCSV([
    { ...waiting, note: '=1+1' },
    { ...moved, note: 'said "hello", twice' },
    ...['+1', '-1', '@SUM(A1)'].map((note) => ({ ...waiting, note })),
  ])
    .trimEnd()
    .split('\r\n')
  assert.equal(
    header,
    '"Serial number","Product family","State","Reason","Details","Deadline","Moved at","Read from Apple","Note"',
  )
  assert.ok(rows[0].endsWith(`,"'=1+1"`))
  assert.equal(
    rows[1],
    `"SYN2","","Moved","Moved by managed migration","Setup incomplete, the hold limit was reached.","","${at}","","said ""hello"", twice"`,
  )
  for (const [index, note] of ['+1', '-1', '@SUM(A1)'].entries())
    assert.ok(rows[index + 2].endsWith(`,"'${note}"`))
})

test('a refused change shows the reason the server gives', async () => {
  const cause = 'Another migration wave already has this name.'
  const { api } = client(
    Response.json(
      { error: 'migration-wave-name-taken', cause, retryable: false },
      { status: 409 },
    ),
  )
  const failure = await api
    .create({ name: 'Pilot', note: null, plannedDeadline: null })
    .catch((error) => error)
  assert.equal(waveFailureMessage(failure), cause)
})

test('only someone who can manage groups is offered a new wave', () => {
  const never = { list: () => new Promise(() => {}) }
  const body = createElement(MigrationWavesBody, { api: never })
  assert.match(render(body, ['fleet.read', 'device-groups.manage']), /New wave/)
  const reader = render(body)
  assert.match(reader, /Move from another MDM/)
  assert.match(
    reader,
    /href="[^"]*\/moving-from-another-mdm\/"[^>]*>Guide to moving/,
  )
  assert.doesNotMatch(reader, /New wave/)
})

test('the device list sums the open waves and links to them', () => {
  const second = { ...summary, counts: { waiting: 4, moved: 0, failed: 2 } }
  const markup = render(createElement(WaveTotals, { waves: [summary, second] }))
  assert.match(markup, /href="\/devices\/enrolment\/migration"/)
  assert.match(
    markup,
    /2 open waves: waiting 5 devices, moved 1 device, failed 3 devices\./,
  )
  assert.equal(render(createElement(WaveTotals, { waves: [] })), '')
})

test('with no waves the page explains both paths and links the guide', () => {
  const markup = render(createElement(MovingPaths, { canManage: true }))
  assert.match(markup, /Managed migration, without an erase/)
  assert.match(markup, /Enrol by hand/)
  assert.match(
    markup,
    /href="[^"]*\/guide\/apple-mdm-onboarding\/moving-from-another-mdm\/"/,
  )
  assert.match(markup, /ask an administrator who can approve devices/u)
  assert.doesNotMatch(markup, /remove the old management/u)
})

test('a wave shows what stands in its way and how many devices are where', () => {
  const view = (capabilities, data = detail) =>
    render(
      createElement(MigrationWaveView, {
        wave: data,
        api: { devices: () => new Promise(() => {}) },
        onChanged: () => {},
      }),
      capabilities,
    )
  const manager = ['fleet.read', 'device-groups.manage']
  const markup = view(manager)
  for (const text of [
    'Finance floor',
    'Expired. This stops devices moving.',
    'Enrolment profile, Mac',
    'The profile does not hold Setup Assistant until setup is complete',
    'Not in Apple Business: 2',
    'BrewMDM refused the enrolment (1)',
    'Add devices',
    'Close wave',
  ])
    assert.ok(markup.includes(text), `the wave page omits "${text}"`)
  for (const [capabilities, data] of [
    [['fleet.read'], detail],
    [manager, { ...detail, closedAt: at }],
  ])
    assert.doesNotMatch(view(capabilities, data), /Add devices|Close wave/)
})

const ready = {
  ...detail,
  readiness: {
    items: [detail.readiness.items[0]],
    schedulable: { available: 102, unavailable: 0, obstacles: [] },
    manageable: { available: 1, unavailable: 101, obstacles: [] },
    serverId: 'server-1',
  },
}
const batch = (submittedDevices, remainingDevices, activity = {}) => ({
  activity: { outcome: 'submitted', cause: null, ...activity },
  submittedDevices,
  remainingDevices,
  skipped: [],
})

test('a wave offers Apple Business requests to those who can make them', () => {
  const capabilities = ['fleet.read', 'device-groups.read', 'mdm.ade.manage']
  const view = (data, held = capabilities) =>
    render(
      createElement(MigrationWaveView, {
        wave: data,
        api: { devices: () => new Promise(() => {}) },
        onChanged: () => {},
      }),
      held,
    )
  const button = (markup, label) =>
    markup.match(new RegExp(`<button[^>]*>(?:<[^>]*>)*${label}<`))?.[0]
  const offered = view(ready)
  for (const label of [
    'Schedule migration',
    'Change deadline',
    'Cancel migration',
  ]) {
    assert.ok(button(offered, label), `the wave page omits "${label}"`)
    assert.doesNotMatch(button(offered, label), /disabled=""/)
  }
  assert.match(offered, /102 devices can be scheduled now, and 1 device can/)
  const blocked = view({
    ...ready,
    readiness: { ...ready.readiness, items: detail.readiness.items },
  })
  assert.match(button(blocked, 'Schedule migration'), /disabled=""/)
  assert.doesNotMatch(button(blocked, 'Cancel migration'), /disabled=""/)
  for (const markup of [
    view(ready, ['fleet.read', 'device-groups.read', 'device-groups.manage']),
    view(ready, ['fleet.read', 'mdm.ade.manage']),
    view({ ...ready, closedAt: at }),
    view({ ...ready, readiness: { ...ready.readiness, serverId: null } }),
  ])
    assert.doesNotMatch(markup, /Schedule migration/)
})

test('each confirmation names the devices, the service and the deadline', () => {
  const confirmation = (type, data = ready) =>
    render(
      createElement(WaveActivityConfirmation, {
        type,
        wave: data,
        serverId: 'server-1',
        api: {},
        onCancel: () => {},
        onFinished: () => {},
      }),
    )
  const schedule = confirmation('schedule')
  assert.match(schedule, /102 devices in the wave Pilot/)
  assert.match(schedule, /<code>server-1<\/code>/)
  assert.match(schedule, /type="datetime-local"/)
  assert.match(schedule, /Deadline: <span[^>]*><time[^>]*2026-12-01T09:00/)
  assert.match(confirmation('change-deadline'), /1 device in the wave Pilot/)
  const cancel = confirmation('cancel')
  assert.match(cancel, /1 device in the wave Pilot/)
  assert.doesNotMatch(cancel, /datetime-local/)
  assert.doesNotMatch(
    confirmation('schedule', { ...ready, plannedDeadline: null }),
    /Deadline: </,
  )
})

test('a wave request repeats while devices remain', async () => {
  const skipped = [{ reason: 'assigned-here', count: 1 }]
  const { api, calls } = client(
    { ...batch(100, 2), skipped },
    {
      ...batch(2, 0),
      skipped: [{ reason: 'already-requested', count: 100 }],
    },
  )
  const request = {
    type: 'schedule',
    deadline: at,
    confirmedServerId: 'server-1',
    expectedRevision: 3,
  }
  const progress = []
  const run = await runWaveActivity(
    () => api.submitActivity(waveId, request),
    (...step) => progress.push(step),
  )
  assert.deepEqual(run, { accepted: 102, skipped, stopped: null })
  assert.deepEqual(progress, [
    [100, 2],
    [102, 0],
  ])
  const call = [
    'POST',
    `${path}/apple-business-activities`,
    JSON.stringify(request),
    'application/json',
  ]
  assert.deepEqual(calls, [call, call])
  const report = render(createElement(WaveActivityReport, { run }))
  assert.match(report, /accepted the request for 102 devices/)
  assert.match(report, /Already assigned to this server: 1/)
})

test('a wave request stops at the first outcome that is not an acceptance', async () => {
  const conflict = Response.json(
    {
      error: 'migration-wave-changed',
      cause: 'The migration wave changed.',
      retryable: false,
    },
    { status: 409 },
  )
  for (const [second, expected] of [
    [
      batch(100, 50, { outcome: 'refused', cause: 'conflict' }),
      [/for 100 devices was refused: conflict/, /Not requested: 50 devices/],
    ],
    [
      batch(100, 50, { outcome: 'unknown', cause: 'upstream' }),
      [/for 100 devices has no known outcome/, /Not requested: 50 devices/],
    ],
    [conflict, [/The migration wave changed\./]],
    [new Response(null, { status: 503 }), [/has no known result/]],
    // More devices left than before would never end.
    [batch(100, 150), [/has no known result/]],
  ]) {
    const { api, calls } = client(batch(100, 150), second, batch(50, 0))
    const run = await runWaveActivity(
      () => api.submitActivity(waveId, {}),
      () => {},
    )
    assert.equal(calls.length, 2)
    assert.equal(run.accepted, 100)
    const report = render(createElement(WaveActivityReport, { run }))
    assert.match(report, /accepted the request for 100 devices/)
    for (const text of expected) assert.match(report, text)
  }
})

test('a wave request sends no further batch once its page is left', async () => {
  const { api, calls } = client(batch(100, 2), batch(2, 0))
  const run = await runWaveActivity(
    () => api.submitActivity(waveId, {}),
    () => {},
    () => false,
  )
  assert.equal(calls.length, 1)
  assert.deepEqual(run.stopped, { kind: 'left', remaining: 2 })
})

test('device rows say why in words, and moved ones open the enrolment', () => {
  const table = (onRemove) =>
    render(
      createElement(WaveDeviceTable, {
        devices: [waiting, moved, refused],
        onRemove,
      }),
    )
  const markup = table(() => {})
  for (const text of [
    'Not in Apple Business, enrol it by hand',
    'The BrewMDM agent is already installed.',
    'Setup incomplete, the hold limit was reached.',
    'At enroll: device not assigned.',
  ])
    assert.ok(markup.includes(text), `the device table omits "${text}"`)
  // The moved row opens its enrolment; the other two open their guide entry.
  assert.deepEqual(
    markup
      .match(/href="[^"]*"/g)
      .map((href) => href.replace(/"https:[^#]*/, '"')),
    [
      'href="#not-in-apple-business"',
      `href="/devices/enrolments/${enrolmentId}"`,
      'href="#brewmdm-refused-the-enrolment"',
    ],
  )
  assert.doesNotMatch(markup, /Expected to enrol automatically/)
  const byHand = {
    ...moved,
    reason: 'enrolled-by-hand',
    flags: ['expected-automated'],
    productFamily: 'Mac',
    note: '<b>desk</b>',
  }
  const flagged = render(
    createElement(WaveDeviceTable, { devices: [byHand], onRemove: null }),
  )
  assert.match(flagged, /Expected to enrol automatically/)
  assert.match(flagged, />Mac</)
  assert.match(flagged, /&lt;b&gt;desk&lt;\/b&gt;/)
  assert.match(markup, />Remove</)
  assert.doesNotMatch(table(null), />Remove</)
})

test('the add report says what became of every line', () => {
  const result = {
    applied: false,
    added: [],
    alreadyInWave: [],
    inOtherWave: [],
    invalid: [
      {
        line: 4,
        serialNumber: 'SYN 4',
        cause: 'serial-number-not-printable',
      },
    ],
  }
  const refusedAll = render(createElement(AddDevicesReport, { result }))
  assert.match(refusedAll, /Nothing was added/)
  assert.match(refusedAll, /SYN 4/)
  const partly = render(
    createElement(AddDevicesReport, {
      result: {
        ...result,
        applied: true,
        added: [{ line: 1, serialNumber: 'SYN1' }],
        inOtherWave: [
          { line: 2, serialNumber: 'SYN2', waveId, waveName: 'Second' },
        ],
      },
    }),
  )
  assert.match(partly, /Added: 1/)
  // One serial is in another wave and one line is not a serial number.
  assert.match(partly, /Not added: 2\./)
  assert.match(partly, /already in the open wave Second/)
  assert.ok(partly.indexOf('SYN1') < partly.indexOf('SYN2'))
})

test('the device search matches a serial number or a note', () => {
  const listed = (search) =>
    searchWaveDevices([waiting, moved, { ...refused, note: null }], search).map(
      (device) => device.serialNumber,
    )
  assert.deepEqual(listed(' syn2 '), ['SYN2'])
  assert.deepEqual(listed('FRONT'), ['SYN1', 'SYN2'])
  assert.deepEqual(listed(''), ['SYN1', 'SYN2', 'SYN3'])
  assert.deepEqual(listed('absent'), [])
})

test('deadline feedback follows the server limit files', async () => {
  const read = async (file) =>
    JSON.parse(await readFile(new URL(file, import.meta.url), 'utf8'))
  const { scheduleMinimumLeadHours: lead } = await read(
    '../../../../api/migration-wave-limits.v1.json',
  )
  const { migrationDeadlineMaxDays: days } = await read(
    '../../../../internal/mdm/applebusiness/businesslimits/apple-business-limits.v1.json',
  )
  const now = Date.parse(at)
  const after = (hours) => now + hours * 3_600_000
  assert.equal(
    deadlineProblem(after(lead) - 1, now),
    `Choose a deadline at least ${lead} hours from now.`,
  )
  assert.equal(deadlineProblem(after(lead), now), null)
  assert.equal(deadlineProblem(after(days * 24), now), null)
  assert.equal(
    deadlineProblem(after(days * 24) + 1, now),
    `Choose a deadline at most ${days} days from now.`,
  )
})
