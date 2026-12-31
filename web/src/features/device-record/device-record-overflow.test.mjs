import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const { DeviceRecordFrame } = await server.ssrLoadModule(
  '/src/features/device-record/DeviceRecordFrame.tsx',
)
const { createDeviceRecordModel } = await server.ssrLoadModule(
  '/src/features/device-record/device-record-model.ts',
)
const overview = await server.ssrLoadModule(
  '/src/features/mdm-enrolments/enrolment-overview-side.tsx',
)
const agentOverview = await server.ssrLoadModule(
  '/src/features/fleet/agent-overview-side.tsx',
)
const { EnrolmentRecord } = await server.ssrLoadModule(
  '/src/features/mdm-enrolments/MDMEnrolmentDetailPage.tsx',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)

test.after(async () => {
  await server.close()
})

const enrolmentId = '22222222-2222-4222-8222-222222222222'
// One unbroken run: the worst case for a container that does not wrap.
const unbroken = 'long-unbroken-value-'.repeat(8)
const read = (path) => readFileSync(new URL(path, import.meta.url), 'utf8')
const recordCss = read('./device-record.css')
const dashboardCss = read('../dashboard/dashboard.css')
const detailFixture = JSON.parse(
  read('../../../../internal/httpapi/testdata/mdm-enrolment-read/detail.json'),
)

/** The declaration block of every rule whose selector list names selector. */
function rules(css, selector, media = null) {
  const found = []
  for (const chunk of css.replace(/\/\*[\s\S]*?\*\//gu, '').split('}')) {
    const open = chunk.lastIndexOf('{')
    if (open < 0) continue
    const head = chunk.slice(0, open)
    const inMedia = head.includes('@media')
      ? head.slice(head.indexOf('@media'), head.indexOf('{')).trim()
      : null
    const names = head
      .split('{')
      .pop()
      .split(/,(?![^(]*\))/u)
      .map((name) => name.replace(/\s+/gu, ' ').trim())
    if (names.includes(selector) && inMedia === media)
      found.push(chunk.slice(open + 1))
  }
  return found
}

function declared(css, selector, property, media = null) {
  const blocks = rules(css, selector, media)
  assert.ok(blocks.length > 0, `no rule for ${selector}`)
  return blocks
    .map((block) =>
      new RegExp(`(?:^|[;\\s])${property}\\s*:\\s*([^;]+);`, 'u').exec(block),
    )
    .filter(Boolean)
    .map((match) => match[1].trim())
}

test('record containers shrink and long values wrap in the record header', () => {
  for (const selector of [
    '.device-record__header',
    '.device-record__identity',
    '.device-record__facts',
    '.device-record__fact',
    '.device-record__channels',
    '.device-record__overview',
    '.device-record__overview-main',
    '.device-record__overview-side',
    '.device-record__summary-list > li',
  ]) {
    assert.ok(
      declared(recordCss, selector, 'min-width').includes('0'),
      `${selector} must set min-width: 0`,
    )
  }
  for (const selector of [
    '.device-record__title',
    '.device-record__subtitle',
    '.device-record__fact dd',
    '.device-record__fact dt',
    '.device-record__identifier',
    '.device-record__summary-list > li > *',
  ]) {
    assert.ok(
      declared(recordCss, selector, 'overflow-wrap').includes('anywhere'),
      `${selector} must wrap an unbroken value`,
    )
  }
  assert.ok(
    declared(
      recordCss,
      '.device-record__body :where(dd, dt, td, th, p, li, h2, h3, code, summary)',
      'overflow-wrap',
    ).includes('anywhere'),
  )
  assert.match(
    declared(recordCss, '.device-record__facts', 'grid-template-columns')[0],
    /minmax\(min\(100%, 9rem\), 1fr\)/u,
    'a facts column never forces a width wider than its container',
  )
})

test('the record header is a flat identity row with no hero banner', () => {
  const header = rules(recordCss, '.device-record__header').join('')
  assert.doesNotMatch(header, /background|radial-gradient|border-radius/u)
  assert.doesNotMatch(recordCss, /color-bg-nav|radial-gradient/u)
  assert.deepEqual(declared(recordCss, '.device-record__header', 'flex-wrap'), [
    'wrap',
  ])
})

test('the Overview is one column until the working width has room for two', () => {
  assert.deepEqual(
    declared(recordCss, '.device-record__overview', 'grid-template-columns'),
    ['minmax(0, 1fr)'],
  )
  assert.deepEqual(
    declared(
      recordCss,
      '.device-record__overview',
      'grid-template-columns',
      '@media (min-width: 80rem)',
    ),
    ['minmax(0, 1fr) minmax(0, 24rem)'],
  )
})

test('the dashboard strip and panels shrink and wrap', () => {
  assert.match(
    declared(dashboardCss, '.dashboard-scorecards', 'grid-template-columns')[0],
    /minmax\(min\(100%, 12rem\), 1fr\)/u,
  )
  assert.deepEqual(declared(dashboardCss, '.dashboard-page > *', 'min-width'), [
    '0',
  ])
  assert.deepEqual(
    declared(dashboardCss, '.dashboard-panel__header', 'flex-wrap'),
    ['wrap'],
  )
  assert.ok(
    declared(
      dashboardCss,
      '.dashboard-scorecard__detail',
      'overflow-wrap',
    ).includes('anywhere'),
  )
  assert.match(
    declared(dashboardCss, '.dashboard-two-up', 'grid-template-columns')[0],
    /minmax\(min\(100%, 16rem\), 1fr\)/u,
  )
  assert.deepEqual(
    declared(dashboardCss, '.dashboard-scorecard__icon', 'display'),
    ['none'],
  )
})

function renderFrame(model, path = '/devices/enrolments/x?tab=overview') {
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: [path] },
      createElement(DeviceRecordFrame, {
        model,
        renderTab: (tab) => createElement('p', null, `body:${tab}`),
      }),
    ),
  )
}

test('very long names, subtitles and fact values render whole inside the header', () => {
  const model = createDeviceRecordModel({
    source: 'enrolment',
    id: enrolmentId,
    title: `host-${unbroken}`,
    subtitle: `subtitle-${unbroken}`,
    platform: 'macos',
    facts: [
      {
        id: 'serial',
        label: `Label ${unbroken}`,
        value: unbroken,
        priority: 1,
      },
      { id: 'os', label: 'OS', value: `macOS ${unbroken}`, priority: 2 },
    ],
    actions: createElement('button', { type: 'button' }, 'Actions'),
  })
  const markup = renderFrame(model)
  const header = markup.match(/<header[\s\S]*?<\/header>/u)[0]
  // The heading names the device in full and carries it as a title, so a clipped
  // heading can still be read; nothing is truncated in the markup itself.
  assert.match(
    header,
    new RegExp(
      `<h1[^>]*title="host-${unbroken}"[^>]*>host-${unbroken}</h1>`,
      'u',
    ),
  )
  assert.ok(header.includes(`subtitle-${unbroken}`))
  assert.ok(header.includes(`<dt>Label ${unbroken}</dt><dd>${unbroken}</dd>`))
  assert.ok(header.includes(`macOS ${unbroken}`))
  assert.match(header, /<button type="button">Actions<\/button>/u)
})

function enrolmentDetail(patch = {}) {
  return {
    ...detailFixture,
    enrolment: {
      ...detailFixture.enrolment,
      enrolmentId,
      platform: 'macos',
      modelFamily: 'Mac',
      serialNumber: `SERIAL${unbroken}`,
    },
    actions: [
      { action: 'inventory', available: true, reason: null },
      { action: 'declarative-sync', available: false, reason: 'Not yet.' },
      { action: 'erase', available: true, reason: null },
    ],
    lostMode: null,
    channelHold: null,
    personallyOwned: false,
    installedApplications: null,
    ...patch,
  }
}

function renderRecord(detail, search = '?tab=overview') {
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: [`/devices/enrolments/${enrolmentId}${search}`] },
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          deviceGroupScoped: false,
          sessionIdentity: {},
          capabilities: ['fleet.read', 'identity.manage', 'operations.create'],
        },
        createElement(EnrolmentRecord, {
          detail,
          busy: false,
          setBusy: () => {},
          notice: '',
          setNotice: () => {},
          destructive: null,
          setDestructive: () => {},
          lifecycleNotice: '',
          onRun: () => {},
          onConfirmPower: async () => false,
          onRefresh: () => {},
          onRefreshDeclarations: async () => true,
          onLifecycleCompleted: () => {},
          onLifecycleRefused: () => {},
        }),
      ),
    ),
  )
}

function closedDeviceActions(markup) {
  const [header, afterHeader] = markup.split('</header>')
  const trigger = header.match(
    /<button[^>]*aria-controls="([^"]+)"[^>]*aria-expanded="false"[^>]*>Actions<\/button>/u,
  )
  assert.ok(trigger, 'the Actions button controls a closed panel')
  const panelStart = `<div id="${trigger[1]}" hidden="" data-enrolment-actions`
  const panelEnd = afterHeader.indexOf('<nav')
  assert.ok(panelEnd > 0)
  const panel = afterHeader.slice(0, panelEnd)
  assert.ok(panel.includes(panelStart), 'the controlled panel is hidden')
  return { header, panel }
}

test('Request inventory is a queued command and follows the server answer', () => {
  const { header, panel } = closedDeviceActions(renderRecord(enrolmentDetail()))
  const request = /<button[^>]*>Request inventory<\/button>/u
  assert.match(header, /<button[^>]*>Refresh enrolment<\/button>/u)
  assert.doesNotMatch(header, request)
  const queued = panel.match(
    /<section[^>]*aria-label="Queued commands"[^>]*>[\s\S]*?<\/section>/u,
  )?.[0]
  assert.ok(queued)
  const available = queued.match(request)?.[0]
  assert.ok(available)
  assert.doesNotMatch(available, /\sdisabled(?:=|\s|>)/u)
  const refused = closedDeviceActions(
    renderRecord(
      enrolmentDetail({
        actions: [
          { action: 'inventory', available: false, reason: 'Not now.' },
        ],
      }),
    ),
  )
  const disabled = refused.panel.match(request)?.[0]
  assert.ok(disabled)
  assert.match(disabled, /\sdisabled=""/u)
  assert.match(disabled, /aria-describedby="reason-inventory"/u)
  assert.match(refused.panel, /id="reason-inventory">Not now\.<\/p>/u)
})

test('destructive commands stay in their own section inside the closed Actions panel', () => {
  const { header, panel } = closedDeviceActions(renderRecord(enrolmentDetail()))
  const erase = />Erase<\/button>/u
  const destructive = panel.match(
    /<section[^>]*aria-label="Destructive and recovery commands"[^>]*>[\s\S]*?<\/section>/u,
  )?.[0]
  assert.ok(destructive)
  assert.match(destructive, erase)
  assert.doesNotMatch(header, erase)
  assert.doesNotMatch(destructive, />Request inventory<\/button>/u)
})

test('the Overview lists device checks and recent activity; other tabs do not', () => {
  const markup = renderRecord(enrolmentDetail())
  assert.match(markup, /class="device-record__overview"/u)
  assert.match(markup, /aria-label="Device checks"/u)
  assert.match(markup, /aria-label="Recent activity"/u)
  assert.match(
    markup,
    new RegExp(
      `href="/devices/enrolments/${enrolmentId}\\?tab=compliance"`,
      'u',
    ),
  )
  assert.match(
    markup,
    new RegExp(`href="/devices/enrolments/${enrolmentId}\\?tab=activity"`, 'u'),
  )
  const inventory = renderRecord(enrolmentDetail(), '?tab=inventory')
  assert.doesNotMatch(inventory, /device-record__overview/u)
})

test('recent activity lists the newest inventory replies and stops at five rows', () => {
  const rows = overview.enrolmentActivity(
    enrolmentDetail({
      inventoryAnswers: {
        DeviceInformation: '2026-10-12T00:00:00Z',
        SecurityInfo: '2026-10-05T00:00:00Z',
        ProfileList: '2026-10-09T00:00:00Z',
        CertificateList: '2026-10-01T00:00:00Z',
        UserList: null,
      },
      // Release and replacement history belongs to the Activity tab.
      enrolmentHistory: [
        { kind: 'profile-replaced', at: '2026-10-13T11:00:00Z' },
      ],
    }),
  )
  assert.equal(rows.length, overview.overviewActivityLimit)
  assert.deepEqual(
    rows.map((row) => row.label),
    [
      'Last MDM contact',
      'Device information reply',
      'Installed profiles reply',
      'Security information reply',
      'Enrolled',
    ],
  )
  const none = overview.enrolmentActivity(
    enrolmentDetail({ inventoryAnswers: undefined }),
  )
  assert.deepEqual(
    none.map((row) => row.id),
    ['last-contact', 'enrolled'],
  )
})

test('recent activity shows the newest MDM commands with their state', () => {
  const command = (commandUuid, state, queuedAt) => ({
    commandUuid,
    requestType: 'DeviceInformation',
    state,
    queuedAt,
    failure: null,
  })
  const rows = overview.enrolmentActivity(
    enrolmentDetail({
      inventoryAnswers: { SecurityInfo: '2026-10-12T00:00:00Z' },
    }),
    [
      command('a', 'acknowledged', '2026-10-01T00:00:00Z'),
      command('b', 'failed', '2026-10-04T00:00:00Z'),
      command('c', 'queued', '2026-10-03T00:00:00Z'),
      command('d', 'sent', '2026-10-02T00:00:00Z'),
    ],
  )
  assert.deepEqual(
    rows.map((row) => row.label),
    [
      'Last MDM contact',
      'DeviceInformation: Failed',
      'DeviceInformation: Queued',
      'DeviceInformation: Sent',
      'Enrolled',
    ],
  )
})

test('device checks lead with the posture verdict and the failing rules', () => {
  const rule = (ruleId, state) => ({ ruleId, state })
  const checks = overview.postureChecks({
    status: 'ready',
    value: {
      policy: { rules: [] },
      device: {
        verdict: {
          state: 'non-compliant',
          reason: 'value-mismatch',
          rules: [
            rule('met', 'compliant'),
            rule('old', 'stale'),
            rule('broken', 'non-compliant'),
          ],
        },
      },
    },
  })
  assert.deepEqual(
    checks.map((check) => [check.id, check.status]),
    [
      ['posture', 'fail'],
      ['posture:broken', 'fail'],
      ['posture:old', 'warn'],
    ],
  )
  for (const [status, text] of [
    ['loading', 'Loading'],
    ['missing', 'Not available'],
    ['failed', 'Could not be read'],
  ])
    assert.deepEqual(
      overview.postureChecks({ status }).map((check) => check.text),
      [text],
    )
})

test('the agent Overview summarises the loaded workspace', () => {
  const workspace = {
    compliance: { status: 'non-compliant' },
    inventoryState: 'absent',
    timeline: {
      items: [
        { kind: 'enrollment', occurredAt: '2026-10-01T00:00:00Z' },
        { kind: 'check-in', occurredAt: '2026-10-03T00:00:00Z' },
      ],
    },
  }
  assert.deepEqual(
    agentOverview.agentChecks(workspace).map((check) => check.status),
    ['fail', 'info'],
  )
  assert.deepEqual(
    agentOverview.agentActivity(workspace).map((row) => row.label),
    ['Agent check-in', 'Enrolled'],
  )
  assert.deepEqual(
    agentOverview.agentActivity({ ...workspace, timeline: null }),
    [],
  )
})

test('the Overview leaves enrolment history to the Activity tab', () => {
  const detail = enrolmentDetail({
    enrolmentHistory: [
      { kind: 'profile-replaced', at: '2026-10-13T11:00:00Z' },
    ],
  })
  assert.doesNotMatch(renderRecord(detail), /Previous profile superseded/u)
})

test('device checks only report what the loaded enrolment carries', () => {
  const certificate = (expiry) => ({
    source: 'certificate-list',
    identifier: `cert-${expiry}`,
    state: 'parsed',
    expiry,
  })
  const checks = (patch) =>
    Object.fromEntries(
      overview
        .enrolmentChecks(enrolmentDetail(patch))
        .map((check) => [check.id, check]),
    )
  const expired = checks({
    certificates: {
      status: 'observed',
      expiryWarningSeconds: 1,
      evaluatedAt: null,
      truncated: false,
      items: [certificate('expired'), certificate('valid')],
    },
  })
  assert.equal(expired.certificates.status, 'fail')
  assert.equal(expired.certificates.text, '1 certificate expired')
  // A certificate with no readable expiry is never reported as valid.
  const unreadable = checks({
    certificates: {
      status: 'observed',
      expiryWarningSeconds: 1,
      evaluatedAt: null,
      truncated: false,
      items: [certificate('unknown'), certificate('valid')],
    },
  })
  assert.equal(unreadable.certificates.status, 'info')
  assert.equal(
    unreadable.certificates.text,
    '1 certificate with unknown expiry',
  )
  const allValid = checks({
    certificates: {
      status: 'observed',
      expiryWarningSeconds: 1,
      evaluatedAt: null,
      truncated: false,
      items: [certificate('valid')],
    },
  })
  assert.equal(allValid.certificates.text, 'All valid')
  // A truncated list may omit an expired certificate, so valid is not claimed.
  const truncated = checks({
    certificates: {
      status: 'observed',
      expiryWarningSeconds: 1,
      evaluatedAt: null,
      truncated: true,
      items: [certificate('valid')],
    },
  })
  assert.equal(truncated.certificates.status, 'info')
  assert.equal(
    truncated.certificates.text,
    'Retained list valid; list incomplete',
  )
  // What was retained still speaks when it is already bad.
  const truncatedBad = checks({
    certificates: {
      status: 'observed',
      expiryWarningSeconds: 1,
      evaluatedAt: null,
      truncated: true,
      items: [certificate('expiring')],
    },
  })
  assert.equal(truncatedBad.certificates.status, 'warn')
  const unavailable = checks({
    certificates: {
      ...detailFixture.certificates,
      status: 'unavailable',
      items: [],
    },
    identity: undefined,
    declarativeStatus: 'unavailable',
  })
  for (const id of ['certificates', 'identity', 'declarative'])
    assert.equal(unavailable[id].text, 'Not reported', id)
  assert.equal(
    checks({ identity: { state: 'failed', expiresAt: '2026-10-01T00:00:00Z' } })
      .identity.status,
    'fail',
  )
  assert.equal(
    checks({ channelHold: { state: 'held', heldUntil: null } })['channel-hold']
      .status,
    'warn',
  )
  assert.equal('channel-hold' in checks({ channelHold: null }), false)
})

test('the identity renewal wording appears once on the Overview, in Details', () => {
  const markup = renderRecord(
    enrolmentDetail({
      identity: { state: 'pending', expiresAt: '2027-01-15T12:00:00.000Z' },
    }),
  )
  assert.equal(markup.match(/Renewal pending/gu)?.length, 1)
  // The summary says only the short state, beside its own label.
  assert.match(markup, /Management identity[\s\S]*?Pending/u)
})
