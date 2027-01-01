import { gunzipSync } from 'node:zlib'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'

test('Faro only sends approved fields and retires stale session handles', async (t) => {
  const server = await createServer({
    server: { host: '127.0.0.1', port: 0, hmr: false, ws: false },
  })
  t.after(() => server.close())
  await server.listen()
  const origin = 'http://127.0.0.1:' + server.httpServer.address().port
  const browser = await chromium.launch({
    headless: true,
    ...browserLaunchOptions(),
  })
  t.after(() => browser.close())
  const page = await browser.newPage()
  const wire = []
  const url = origin + '/collect'
  await page.route(url, async (route) => {
    const req = route.request()
    const headers = await req.allHeaders()
    const raw = req.postDataBuffer()
    const bytes = headers['content-encoding'] === 'gzip' ? gunzipSync(raw) : raw
    wire.push({ body: JSON.parse(bytes.toString()), headers })
    await route.fulfill({ status: 202, body: '' })
  })
  await page.route(origin + '/devices/private-canary*', (route) =>
    route.fulfill({
      contentType: 'text/html',
      body: '<button>private-canary</button>',
    }),
  )
  await page.goto(
    origin + '/devices/private-canary?query=private-canary#private-canary',
  )
  const id = '11111111-1111-4111-8111-111111111111'
  await page.evaluate(
    async ({ url, id }) => {
      const { startConsoleFaro } = await import('/src/lib/console-faro.ts')
      document.cookie = 'example=private-canary'
      sessionStorage.setItem(
        'com.grafana.faro.lastNavigationId',
        'private-canary',
      )
      const config = {
        url,
        environment: 'preprod',
        version: '1.2.3',
        replay: false,
      }
      const first = startConsoleFaro(config, 'dashboard')
      first.action('search.open')
      first.action('private-canary')
      first.request('POST', 404, 35.6, id, 'fleet')
      first.request('GET', 200, 1, 'private-canary')
      first.request('private-canary', 200, 1, id)
      first.view('private-canary')
      first.view('fleet')
      window.dispatchEvent(
        new ErrorEvent('error', {
          error: new TypeError('private-canary'),
          filename: 'private-canary',
        }),
      )
      console.error('private-canary')
      window.restart = () => {
        first.action('navigation.open')
        first.stop()
        const second = startConsoleFaro(config, 'fleet')
        first.view('dashboard')
        first.action('navigation.select')
        first.stop()
        second.action('search.select')
        window.dispatchEvent(
          new ErrorEvent('error', { error: { name: 'private-canary' } }),
        )
        window.finish = second.stop
      }
    },
    { url, id },
  )
  const events = () => wire.flatMap(({ body }) => body.events ?? [])
  const errors = () => wire.flatMap(({ body }) => body.exceptions ?? [])
  await expect
    .poll(() => errors().map((item) => item.type))
    .toEqual(['TypeError'])
  await expect
    .poll(
      () => events().filter((event) => event.name === 'console.request').length,
    )
    .toBe(2)
  await page.evaluate(() => window.restart())
  await expect
    .poll(() => errors().map((item) => item.type))
    .toEqual(['TypeError', 'RuntimeError'])
  await expect
    .poll(
      () =>
        events().filter((event) => event.name === 'faro.user.action').length,
    )
    .toBe(2)
  await expect
    .poll(
      () => events().filter((event) => event.name === 'view_changed').length,
    )
    .toBe(4)
  await page.evaluate(() => window.finish())
  assert.doesNotMatch(JSON.stringify(wire), /private-canary/)
  for (const { body, headers } of wire) {
    assert.equal(headers.referer, undefined)
    assert.equal(headers.cookie, undefined)
    assert.equal(headers['x-faro-session-id'], body.meta.session.id)
    assert.deepEqual(body.meta.page, { id: body.meta.view.name })
    assert.equal(body.meta.user, undefined)
    assert.equal(body.meta.browser?.userAgent, undefined)
    assert.equal(body.logs, undefined)

    assert.equal(body.meta.app.name, 'brewmdm-console')
  }
  const starts = wire.filter(({ body }) =>
    body.events?.some((event) => event.name === 'session_start'),
  )
  assert.equal(starts.length, 2)
  assert.notEqual(
    starts[0].body.meta.session.id,
    starts[1].body.meta.session.id,
  )
  const attributes = (name) =>
    events()
      .filter((item) => item.name === name)
      .map((item) => item.attributes)
  assert.deepEqual(
    attributes('faro.user.action').map((event) => event.userActionName),
    ['search.open', 'search.select'],
  )
  assert.deepEqual(attributes('console.action'), [
    { action: 'search.open' },
    { action: 'search.select' },
  ])
  assert.deepEqual(attributes('console.request'), [
    {
      method: 'POST',
      status: '404',
      duration_ms: '36',
      request_view: 'fleet',
      request_kind: 'foreground',
      request_id: id,
    },
    {
      method: 'GET',
      status: '200',
      duration_ms: '1',
      request_view: 'dashboard',
      request_kind: 'foreground',
    },
  ])
  assert.ok(
    attributes('view_changed').some(
      (field) => field.fromView === 'unknown' && field.toView === 'fleet',
    ),
  )
  assert.ok(
    errors().every(
      (item) => item.value === item.type && item.stacktrace === undefined,
    ),
  )
  assert.ok(
    !events().some((event) => event.name.startsWith('faro.session_recording.')),
  )
})
