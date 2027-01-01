import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import { gunzipSync } from 'node:zlib'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'
import ownerFixture from '../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }

let server
let browser
let origin
before(async () => {
  server = await preview({ preview: { host: '127.0.0.1', port: 0 } })
  origin = 'http://127.0.0.1:' + server.httpServer.address().port
  browser = await chromium.launch({ headless: true, ...browserLaunchOptions() })
})
after(async () => {
  await browser?.close()
  await server?.close()
})

const collector =
  'https://faro-collector-test-west-1.grafana.net/collect/fixture_public-key7'
const requestID = 'f82ae4d7-8ba3-42a1-acd4-a76ddcf42e31'
const excludedID = '75d473bd-f5d5-4bcd-b448-a9172a183715'
const userID = 'bc76cc24-4d67-41c6-b684-ee7a7c0aa803'
const session = {
  authenticated: true,
  userId: userID,
  displayName: 'wirecanary-operator',
  ownerAuthority: false,
  role: 'custom',
  scope: 'general',
  assignments: [
    {
      id: '11111111-1111-4111-8111-111111111111',
      customRoleId: '22222222-2222-4222-8222-222222222222',
      limited: false,
      capabilities: ['fleet.read'],
    },
  ],
  capabilities: ['fleet.read'],
  idleExpiresAt: '2099-01-01T01:00:00Z',
  absoluteExpiresAt: '2099-01-01T02:00:00Z',
}
const anonymous = {
  authenticated: false,
  capabilities: [],
  ownerAuthority: false,
  displayName: null,
  userId: null,
  role: null,
  scope: null,
  idleExpiresAt: null,
  absoluteExpiresAt: null,
}
const check = expect.configure({ timeout: 15_000 })

async function open(
  t,
  { enabled = true, signedIn = true, replay = true, outage = false } = {},
) {
  const page = await browser.newPage({
    serviceWorkers: 'block',
    viewport: { width: 1366, height: 850 },
  })
  t.after(() => page.close())
  const wire = []
  const chunks = []
  const blocked = []
  const apiHeaders = []
  const failures = []
  page.on('requestfailed', (req) => {
    if (req.url() === collector) failures.push(req.method())
  })
  const cors = {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
    'Access-Control-Allow-Headers': '*',
    'Access-Control-Expose-Headers': 'X-Request-ID',
  }
  // Intercept before navigation. Even a malformed collector address must
  // never fall through to the network.
  await page.context().route('**/*', async (route) => {
    const req = route.request()
    const url = new URL(req.url())
    if (url.href === collector) {
      if (req.method() === 'OPTIONS')
        return route.fulfill({ status: 204, headers: cors })
      const headers = await req.allHeaders()
      const raw = req.postDataBuffer()
      const data =
        headers['content-encoding'] === 'gzip' ? gunzipSync(raw) : raw
      wire.push({ headers, body: JSON.parse(data.toString()) })
      if (outage) return route.abort('failed')
      return route.fulfill({ status: 202, headers: cors, body: '' })
    }
    if (url.href === 'https://external.invalid/api/v1/wirecanary-external')
      return route.fulfill({
        status: 203,
        headers: { ...cors, 'X-Request-ID': excludedID },
        body: 'external',
      })
    if (url.origin !== origin) {
      blocked.push(url.origin)
      return route.abort()
    }
    if (req.resourceType() === 'document') {
      const response = await route.fetch({ maxRedirects: 0 })
      const meta = enabled
        ? `<meta name="brewmdm-faro" content="${collector}" data-environment="preprod" data-version="v1.2.3" data-replay="${replay}">`
        : ''
      const body = (await response.text())
        .replace('</head>', meta + '</head>')
        .replace(
          '</body>',
          `<article id="probe" title="wirecanary-title" data-detail="wirecanary-detail">
          <span>wirecanary-text</span>
          <img src="/wirecanary-image" alt="wirecanary-alt">
          <input value="wirecanary-input">
        </article></body>`,
        )
      return route.fulfill({ response, body })
    }
    if (url.pathname === '/wirecanary-image')
      return route.fulfill({ status: 204 })
    if (!url.pathname.startsWith('/api/')) {
      if (url.pathname.includes('console-faro-')) chunks.push(url.pathname)
      return route.continue()
    }
    switch (url.pathname) {
      case '/api/v1/session':
        return route.fulfill({
          headers: {
            'Set-Cookie': 'fixture=wirecanary-cookie; Path=/; SameSite=Strict',
          },
          json: signedIn ? session : anonymous,
        })
      case '/api/v1/dashboard':
        return route.fulfill({
          json: ownerFixture.ownerResponses.getFleetDashboard,
        })
      case '/api/v1/devices':
        return route.fulfill({ json: ownerFixture.ownerResponses.listDevices })
      case '/api/v1/session/step-up/fixture':
        return route.fulfill({
          status: 203,
          headers: { 'X-Request-ID': excludedID },
          body: 'wirecanary-step-up',
        })
      case '/api/v1/wirecanary-request':
        apiHeaders.push(await req.allHeaders())
        return route.fulfill({
          status: 202,
          headers: { 'X-Request-ID': requestID },
          json: { result: 'wirecanary-body' },
        })
      default:
        return route.fulfill({ status: 404, json: { error: 'not-found' } })
    }
  })
  await page.goto(origin + '/?fixture=wirecanary-query#wirecanary-hash')
  if (signedIn) await check(page.locator('#console-content')).toBeVisible()
  else
    await check(
      page.getByRole('heading', { name: 'Sign in', exact: true }),
    ).toBeVisible()
  const events = () => wire.flatMap(({ body }) => body.events ?? [])
  const fields = (name) =>
    events()
      .filter((entry) => entry.name === name)
      .map((entry) => entry.attributes)
  const recordings = () =>
    fields('faro.session_recording.event').map((entry) =>
      JSON.parse(entry.event),
    )
  const spans = () =>
    wire
      .flatMap(({ body }) => body.traces?.resourceSpans ?? [])
      .flatMap((resource) => resource.scopeSpans)
      .flatMap((scope) => scope.spans)
  return {
    page,
    wire,
    chunks,
    blocked,
    apiHeaders,
    failures,
    events,
    fields,
    recordings,
    spans,
  }
}

async function visitDevices(page) {
  await page
    .getByRole('complementary')
    .getByRole('link', { name: 'Devices', exact: true })
    .click()
  await check(page).toHaveURL(
    (url) => url.origin === origin && url.pathname === '/devices',
  )
  await check(
    page.getByRole('navigation', { name: 'Device views' }),
  ).toBeVisible()
}

async function readFixture(page, background = false) {
  const response = await page.evaluate(async (poll) => {
    const result = await fetch(
      '/api/v1/wirecanary-request?token=wirecanary-secret',
      poll ? { headers: { 'X-BrewMDM-Background': '1' } } : undefined,
    )
    return [
      result.status,
      result.headers.get('X-Request-ID'),
      await result.json(),
    ]
  }, background)
  assert.deepEqual(response, [202, requestID, { result: 'wirecanary-body' }])
}

test(
  'the signed-in console sends safe replay, navigation and request telemetry',
  { timeout: 90_000 },
  async (t) => {
    const {
      page,
      wire,
      blocked,
      chunks,
      apiHeaders,
      fields,
      recordings,
      spans,
    } = await open(t)
    await check
      .poll(() =>
        recordings().some(
          (entry) => entry.type === 2 && entry.data.node.type === 0,
        ),
      )
      .toBe(true)
    const full = recordings().find((entry) => entry.type === 2)
    assert.ok(
      JSON.stringify(full.data.node).includes('••••'),
      'the initial DOM snapshot must contain masked text',
    )
    assert.ok(
      chunks.length > 0,
      'the SDK chunk check must detect the enabled console',
    )
    await page.evaluate(() => {
      for (const effectiveDirective of ['connect-src', 'default-src']) {
        document.dispatchEvent(
          new SecurityPolicyViolationEvent('securitypolicyviolation', {
            effectiveDirective,
            blockedURI: 'https://example.invalid/wirecanary-csp',
          }),
        )
      }
      const probe = document.querySelector('#probe')
      probe.title = 'wirecanary-change'
      probe.querySelector('span').firstChild.data = 'wirecanary-mutated'
      const added = document.createElement('time')
      added.textContent = 'wirecanary-added'
      probe.append(added)
      window.dispatchEvent(
        new ErrorEvent('error', {
          error: new TypeError('wirecanary-error'),
          filename: 'wirecanary-file',
          message: 'wirecanary-message',
        }),
      )
    })
    await page.locator('#probe input').fill('wirecanary-typed')
    await check
      .poll(() =>
        recordings().some(
          (entry) =>
            entry.type === 3 &&
            entry.data.source === 0 &&
            entry.data.adds.some(({ node }) => node.tagName === 'time'),
        ),
      )
      .toBe(true)
    await visitDevices(page)
    await check
      .poll(() =>
        fields('view_changed').some(({ toView }) => toView === 'fleet'),
      )
      .toBe(true)
    await check
      .poll(() =>
        fields('console.action').some(
          ({ action }) => action === 'navigation.select',
        ),
      )
      .toBe(true)
    const ignored = await page.evaluate(async () => {
      const external = await fetch(
        'https://external.invalid/api/v1/wirecanary-external',
      )
      const credential = await fetch('/api/v1/session/step-up/fixture')
      return [await external.text(), await credential.text()]
    })
    assert.deepEqual(ignored, ['external', 'wirecanary-step-up'])
    await readFixture(page)
    await check
      .poll(() =>
        fields('console.request').some((item) => item.request_id === requestID),
      )
      .toBe(true)
    const request = fields('console.request').find(
      (item) => item.request_id === requestID,
    )
    assert.equal(request.request_view, 'fleet')
    assert.equal(request.method, 'GET')
    assert.equal(request.status, '202')
    assert.match(request.duration_ms, /^\d+$/u)
    const requestSpans = () =>
      spans().filter((span) =>
        span.attributes.some(
          ({ key, value }) =>
            key === 'request.id' && value.stringValue === requestID,
        ),
      )
    await check.poll(() => requestSpans().length).toBe(1)
    const [span] = requestSpans()
    assert.equal(span.kind, 3) // OTLP SPAN_KIND_CLIENT
    assert.ok(span.traceId && span.spanId && !span.parentSpanId)
    const attrs = Object.fromEntries(
      span.attributes.map(({ key, value }) => [key, value]),
    )
    assert.equal(attrs['http.request.method'].stringValue, 'GET')
    assert.equal(Number(attrs['http.response.status_code'].intValue), 202)
    assert.equal(attrs['view.name'].stringValue, 'fleet')
    assert.ok(
      wire.some(
        ({ body }) => body.meta.session.id === attrs['session.id'].stringValue,
      ),
    )
    assert.equal(apiHeaders.length, 1)
    assert.equal(apiHeaders[0].traceparent, undefined)
    await check
      .poll(() =>
        wire.some(({ body }) =>
          body.exceptions?.some(({ type }) => type === 'TypeError'),
        ),
      )
      .toBe(true)
    assert.ok(!fields('console.request').some(({ status }) => status === '203'))
    for (const { headers, body } of wire) {
      assert.equal(headers.cookie, undefined)
      assert.equal(headers.referer, undefined)
      assert.equal(body.meta.app.environment, 'preprod')
      assert.equal(body.meta.app.version, 'v1.2.3')
      assert.equal(body.meta.user, undefined)
      assert.deepEqual(body.meta.page, { id: body.meta.view.name })
    }
    assert.ok(
      !fields('console.action').some(
        ({ action }) => action === 'security.policy',
      ),
    )
    const initialSession = wire[0].body.meta.session.id
    await page.clock.setFixedTime(new Date(Date.now() + 16 * 60_000))
    await page.evaluate(() => window.dispatchEvent(new Event('focus')))
    await check
      .poll(() =>
        wire.some(
          ({ body }) =>
            body.meta.session.id !== initialSession &&
            body.events?.some(
              ({ name, attributes }) =>
                name === 'faro.session_recording.event' &&
                JSON.parse(attributes.event).type === 2,
            ),
        ),
      )
      .toBe(true)
    const exported = JSON.stringify([wire, recordings()])
    for (const marker of [
      'wirecanary',
      userID,
      excludedID,
      'fixture_public-key7',
      'external.invalid',
      '/session/step-up',
      'LAB-SERIAL',
      'Lab Mac',
    ])
      assert.ok(
        !exported.includes(marker),
        'private data reached the collector',
      )
    assert.deepEqual(blocked, [])
  },
)

for (const [name, settings] of [
  ['sign-in', { signedIn: false }],
  ['disabled console', { enabled: false }],
]) {
  test(name + ' loads no Faro SDK and sends nothing', async (t) => {
    const { page, chunks, blocked, wire } = await open(t, settings)
    if (settings.enabled === false) await visitDevices(page)
    await page.waitForLoadState('networkidle')
    assert.deepEqual(chunks, [])
    assert.equal(wire.length, 0)
    assert.deepEqual(blocked, [])
  })
}

test('replay off still delivers request events without recordings', async (t) => {
  const { page, blocked, events, fields } = await open(t, { replay: false })
  await check.poll(() => fields('session_start').length).toBeGreaterThan(0)
  await visitDevices(page)
  await readFixture(page)
  await check
    .poll(() =>
      fields('console.request').some((item) => item.request_id === requestID),
    )
    .toBe(true)
  assert.ok(
    !events().some(({ name }) => name.startsWith('faro.session_recording.')),
  )
  assert.deepEqual(blocked, [])
})

test('collector failure leaves navigation and same-origin responses intact', async (t) => {
  const { page, blocked, failures } = await open(t, {
    replay: false,
    outage: true,
  })
  await check.poll(() => failures.includes('POST')).toBe(true)
  await visitDevices(page)
  await readFixture(page)
  assert.deepEqual(blocked, [])
})

test('background polls stay measurable without keeping the operator session alive', async (t) => {
  const { page, fields, spans, wire, apiHeaders } = await open(t, {
    replay: false,
  })
  await check.poll(() => fields('session_start').length).toBe(1)
  const start = Date.now()
  const reads = () =>
    wire.flatMap(({ body }) =>
      (body.events ?? [])
        .filter(
          ({ name, attributes }) =>
            name === 'console.request' && attributes.request_id === requestID,
        )
        .map(({ attributes }) => ({
          kind: attributes.request_kind,
          session: body.meta.session.id,
        })),
    )
  for (const at of [6, 12]) {
    await page.clock.setFixedTime(new Date(start + at * 60000))
    await readFixture(page, true)
  }
  await check.poll(() => reads().length).toBe(2)
  await page.clock.setFixedTime(new Date(start + 16 * 60000))
  await readFixture(page)
  await check.poll(() => reads().length).toBe(3)
  const [first, second, manual] = reads()
  assert.equal(first.session, second.session)
  assert.notEqual(second.session, manual.session)
  const expected = ['background', 'background', 'foreground']
  assert.deepEqual(
    reads().map((item) => item.kind),
    expected,
  )
  assert.deepEqual(
    apiHeaders.map((h) => h['x-brewmdm-background']),
    ['1', '1', undefined],
  )
  const kinds = () =>
    spans()
      .map((span) =>
        Object.fromEntries(
          span.attributes.map(({ key, value }) => [key, value.stringValue]),
        ),
      )
      .filter((attrs) => attrs['request.id'] === requestID)
      .map((attrs) => attrs['request.kind'])
  await check.poll(kinds).toEqual(expected)
  assert.doesNotMatch(JSON.stringify(wire), /wirecanary/)
})
