import assert from 'node:assert/strict'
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
const { FleetCertificateTable } = await server.ssrLoadModule(
  '/src/features/fleet-certificates/FleetCertificatesPage.tsx',
)

test('certificate rows use device and certificate names, with exact opaque references still available', () => {
  const enrolmentId = '11111111-1111-4111-8111-111111111111'
  const issuer = 'b'.repeat(64)
  const receipt = {
    enrolmentId,
    fingerprint: 'a'.repeat(64),
    issuer,
    profile: null,
    expiresAt: '2099-04-06T00:00:00Z',
    observedAt: '2026-10-01T00:00:00Z',
    state: 'valid',
  }
  const render = (item) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(FleetCertificateTable, {
          items: [item],
          onFilter: () => {},
        }),
      ),
    )
  const named = render({
    ...receipt,
    deviceName: 'Fixture Mac',
    logicalName: 'Fixture Workstation',
    subjectCommonName: 'Fixture device identity',
    issuerCommonName: 'Fixture CA',
  })
  assert.match(
    named,
    new RegExp(
      `href="/devices/enrolments/${enrolmentId}"[^>]*>Fixture Mac<br`,
      'u',
    ),
  )
  assert.match(named, /Logical name: Fixture Workstation/u)
  assert.match(named, />Fixture device identity</u)
  assert.match(named, new RegExp(`title="${issuer}">Fixture CA<`, 'u'))
  assert.doesNotMatch(named, />bbbbbbbb…bbbb</u)
  const unnamed = render({
    ...receipt,
    deviceName: null,
    logicalName: null,
    modelName: 'Fixture model',
  })
  assert.match(unnamed, />Fixture model<\/a>/u)
  assert.match(unnamed, />Common name unavailable<\/td>/u)
  assert.match(
    unnamed,
    new RegExp(`title="${issuer}">Common name unavailable<`, 'u'),
  )
})
