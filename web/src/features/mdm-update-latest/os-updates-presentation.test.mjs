import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const api = await server.ssrLoadModule(
  '/src/features/mdm-update-latest/update-latest-api.ts',
)
const page = await server.ssrLoadModule(
  '/src/features/mdm-update-latest/MDMUpdateLatestPage.tsx',
)
test.after(async () => {
  await server.close()
})

const fixture = (name) =>
  JSON.parse(
    readFileSync(new URL('./' + name + '.fixture.json', import.meta.url)),
  )
const inRouter = (element) =>
  renderToStaticMarkup(createElement(MemoryRouter, null, element))

test('the cohorts render as a table row each, with intent and target in the row', () => {
  const view = api.parseView(fixture('view'))
  const markup = inRouter(
    createElement(page.CohortsTable, {
      view,
      readiness: null,
      onReview: () => {},
    }),
  )
  assert.match(markup, /<table/)
  assert.match(markup, /Laptops/)
  assert.match(markup, /Servers/)
  assert.match(markup, /No intent is set/)
  assert.match(markup, /macOS 27\.0\.1/)
  assert.doesNotMatch(markup, /<h2/)
})

test('a held device is listed by its name and its id is only a copy value', () => {
  const view = api.parseView(fixture('view-grouped'))
  const held = view.roles[1].heldDevices
  assert.ok(held.length > 0)
  const names = new Map([[held[0].deviceId, 'Build server 3']])
  const markup = inRouter(
    createElement(page.HeldDevicesTable, { devices: held, names }),
  )
  assert.match(markup, /<table/)
  assert.match(markup, /Build server 3/)
  assert.match(markup, new RegExp(held[0].detail.slice(0, 20)))
  assert.match(markup, new RegExp('Copy device ID'))
})

test('a device with no known name is not labelled by its id', () => {
  assert.equal(page.deviceLabel(new Map(), 'abc'), 'Device name unavailable')
  assert.equal(
    page.deviceLabel(new Map([['abc', 'Mac mini']]), 'abc'),
    'Mac mini',
  )
  const view = api.parseView(fixture('view-grouped'))
  const held = view.roles[1].heldDevices
  const markup = inRouter(
    createElement(page.HeldDevicesTable, { devices: held, names: new Map() }),
  )
  assert.match(markup, /Device name unavailable/)
  // the id appears once as a copy value, never as the row's heading cell
  assert.doesNotMatch(markup, new RegExp('<a[^>]*>' + held[0].deviceId))
})
