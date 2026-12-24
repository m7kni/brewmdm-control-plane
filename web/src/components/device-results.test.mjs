import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'
import partial from '../../../internal/mdm/adeprofile/testdata/console/change.json' with { type: 'json' }

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true, hmr: false, ws: false },
})
test.after(() => server.close())

test('the ADE assignment shows a complete summary and a page of selected devices', async () => {
  const { ChangeResult } = await server.ssrLoadModule(
    '/src/features/ade-profiles/ADEProfilesPage.tsx',
  )
  const devices = Array.from({ length: 500 }, (_, i) => ({
    ...partial.devices[i % 2],
    serial: 'SERIAL-' + (i + 1),
    id: Buffer.from('SERIAL-' + (i + 1)).toString('base64url'),
  }))
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(ChangeResult, {
        profiles: [],
        unmatched: [],
        detail: {
          ...partial,
          devices,
          assignedCount: 250,
          deviceCount: 500,
          readback: null,
        },
      }),
    ),
  )
  assert.match(markup, /accepted 250 of 500 selected devices/)
  assert.match(markup, /SERIAL-25</)
  assert.doesNotMatch(markup, /SERIAL-26</)
  assert.match(markup, /Next page/)
})

test('the migration report pages the combined results in file order', async () => {
  const { AddDevicesReport } = await server.ssrLoadModule(
    '/src/features/migration-waves/AddDevicesReport.tsx',
  )
  const added = Array.from({ length: 500 }, (_, i) => ({
    line: i + 2,
    serialNumber: 'SERIAL-' + (i + 2),
  }))
  const markup = renderToStaticMarkup(
    createElement(AddDevicesReport, {
      result: {
        added,
        applied: true,
        alreadyInWave: [{ line: 1, serialNumber: 'FIRST' }],
        inOtherWave: [],
        invalid: [],
      },
    }),
  )
  assert.match(markup, /Added: 500. Already in this wave: 1/)
  assert.ok(
    markup.indexOf('FIRST') >= 0 &&
      markup.indexOf('FIRST') < markup.indexOf('SERIAL-2<'),
  )
  assert.match(markup, /SERIAL-25</)
  assert.doesNotMatch(markup, /SERIAL-26</)
  assert.match(markup, /Next page/)
})
