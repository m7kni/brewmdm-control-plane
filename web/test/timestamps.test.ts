import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

import {
  epochSecondsToDate,
  humanDuration,
  relativeTimestamp,
} from '../src/lib/timestamps.ts'

const componentServer = await createServer({
  appType: 'custom',
  server: { middlewareMode: true, hmr: { port: 24_680 } },
})
const { Table } = await componentServer.ssrLoadModule(
  '/src/components/table.tsx',
)
const { Timestamp } = await componentServer.ssrLoadModule(
  '/src/components/timestamp.tsx',
)

test.after(async () => {
  await componentServer.close()
})

test('epochSecondsToDate converts a known Unix-seconds value emitted by the API', () => {
  // internal/httpapi emits Unix SECONDS (see agent_routes.go's `unix()` helper and
  // the `.Unix()` call sites). 1735689600 seconds is 2025-01-01T00:00:00.000Z.
  const date = epochSecondsToDate(1735689600)
  assert.equal(date.toISOString(), '2025-01-01T00:00:00.000Z')
})

test('epochSecondsToDate treats the value as seconds, not milliseconds', () => {
  // Passing epoch seconds straight to `new Date(...)` is the exact regression this
  // helper exists to prevent: it would land in January 1970 instead of the real date.
  const epochSeconds = 1735689600
  const wrong = new Date(epochSeconds)
  const correct = epochSecondsToDate(epochSeconds)
  assert.notEqual(correct.getTime(), wrong.getTime())
  assert.equal(correct.getUTCFullYear(), 2025)
  assert.equal(wrong.getUTCFullYear(), 1970)
})

test('epochSecondsToDate handles the Unix epoch itself', () => {
  assert.equal(epochSecondsToDate(0).toISOString(), '1970-01-01T00:00:00.000Z')
})

test('human duration and relative presentation choose operator-scale units', () => {
  assert.equal(humanDuration(12 * 60 * 60), '12 hours')
  assert.equal(humanDuration(30 * 24 * 60 * 60), '30 days')
  assert.equal(
    relativeTimestamp(
      new Date('2026-08-08T12:00:00.000Z'),
      new Date('2026-08-08T10:00:00.000Z'),
    ),
    'in 2 hours',
  )
})

test('Table renders a parent-controlled server sort without reordering the supplied page', () => {
  const requested: unknown[] = []
  const markup = renderToStaticMarkup(
    createElement(Table, {
      caption: 'Server results',
      columns: [
        {
          key: 'name',
          header: 'Name',
          sortKey: 'name',
          initialDirection: 'descending',
          render: (row: { readonly name: string }) => row.name,
        },
      ],
      rows: [{ name: 'Zulu' }, { name: 'Alpha' }],
      rowKey: (row: { readonly name: string }) => row.name,
      sort: { key: 'name', direction: 'ascending' },
      onSortChange: (sort: unknown) => requested.push(sort),
      busy: true,
    }),
  )

  assert.match(markup, /aria-sort="ascending"/u)
  assert.match(markup, /aria-busy="true"/u)
  assert.ok(
    markup.indexOf('Zulu') < markup.indexOf('Alpha'),
    'Table must preserve the server page order',
  )
  assert.match(
    markup,
    /<button[^>]*>Name<svg[^>]*aria-hidden="true"[^>]*><path[^>]*><\/path><\/svg><\/button>/u,
  )
  assert.deepEqual(requested, [], 'rendering must not request a sort')
})

test('Timestamp shows a local minute in detail and relative time in a table, with UTC on hover', () => {
  const canonical = '2026-08-08T09:30:00.000Z'
  const absolute = new Intl.DateTimeFormat('en-GB', {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  }).format(new Date(canonical))
  const stamp = createElement(Timestamp, {
    value: { kind: 'rfc3339', value: '2026-08-08T10:30:00+01:00' },
    now: new Date('2026-08-08T11:30:00.000Z'),
  })
  const detail = renderToStaticMarkup(stamp)
  const table = renderToStaticMarkup(
    createElement(Table, {
      caption: 'Evidence',
      columns: [{ key: 'name', header: 'Time', render: () => stamp }],
      rows: [{ name: 'sample' }],
      rowKey: () => 'sample',
    }),
  )
  for (const markup of [detail, table]) {
    assert.ok(markup.includes('dateTime="' + canonical + '"'))
    assert.match(markup, /title="8 Aug 2026, 09:30:00 UTC"/u)
  }
  assert.ok(detail.includes('>' + absolute + '</time>'))
  assert.match(table, /<time[^>]*>2 hours ago<\/time>/u)
})

test('Timestamp merges the machine-value class with a caller class', () => {
  const markup = renderToStaticMarkup(
    createElement(Timestamp, {
      value: { kind: 'rfc3339', value: '2026-08-08T10:30:00+01:00' },
      className: 'dashboard-observation',
    }),
  )

  assert.match(markup, /<time class="ui-machine-value dashboard-observation"/u)

  const fallback = renderToStaticMarkup(
    createElement(Timestamp, {
      value: { kind: 'rfc3339', value: 'not-a-time-secret-material' },
      className: 'dashboard-observation',
    }),
  )
  assert.match(
    fallback,
    /<span class="dashboard-observation">Recorded time unavailable<\/span>/u,
  )
  assert.equal(fallback.includes('ui-machine-value'), false)
})

test('Timestamp converts Unix seconds before rendering', () => {
  const markup = renderToStaticMarkup(
    createElement(Timestamp, {
      value: { kind: 'unix-seconds', value: 1_735_689_600 },
    }),
  )

  assert.match(markup, /dateTime="2025-01-01T00:00:00.000Z"/u)
})

test('Timestamp fails closed without echoing invalid input', () => {
  const raw = 'not-a-time-secret-material'
  const markup = renderToStaticMarkup(
    createElement(Timestamp, {
      value: { kind: 'rfc3339', value: raw },
    }),
  )

  assert.equal(markup.includes(raw), false)
  assert.match(markup, />Recorded time unavailable<\/span>$/u)

  const impossible = renderToStaticMarkup(
    createElement(Timestamp, {
      value: { kind: 'rfc3339', value: '2026-02-31T10:00:00Z' },
    }),
  )
  assert.match(impossible, />Recorded time unavailable<\/span>$/u)

  const fractional = renderToStaticMarkup(
    createElement(Timestamp, {
      value: { kind: 'unix-seconds', value: 1.5 },
    }),
  )
  assert.match(fractional, />Recorded time unavailable<\/span>$/u)
})
