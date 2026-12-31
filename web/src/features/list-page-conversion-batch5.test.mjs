import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'

// Fifth batch of #427 AC1 and AC4: Releases, Operations, Quiet hours, Homebrew
// settings, Reports and Requests. The pages load before they draw, so the
// assertions read the source; the browser specs prove the rendered behaviour.
const source = (file) => readFile(new URL(file, import.meta.url), 'utf8')

test('Releases folds the gate into About and puts the freshness line after the table', async () => {
  const text = await source('releases/ReleasesPage.tsx')
  assert.match(text, /about=/)
  assert.doesNotMatch(text, /description="[^"]*gated on a failure ratio/)
  const body = text.slice(text.indexOf('<QueryBoundary'))
  assert.ok(
    body.indexOf('<ReleasesTable') < body.indexOf('Last updated'),
    'the releases table comes first',
  )
})

test('Operations has no heading over its filters and puts the freshness line after the table', async () => {
  const view = await source('operations/operation-view.tsx')
  assert.doesNotMatch(view, /Find operations/)
  const text = await source('operations/OperationsPage.tsx')
  const body = text.slice(text.indexOf('<QueryBoundary'))
  assert.ok(
    body.indexOf('<OperationsTable') < body.indexOf('Last updated'),
    'the operations table comes first',
  )
  const header = text.slice(
    text.indexOf('<ListPage'),
    text.indexOf('filters={'),
  )
  assert.ok(header.includes('{listSwitcher}'), 'the switcher is in the header')
})

test('Scheduled operations keeps its search and create in one toolbar', async () => {
  const text = await source('operations/operation-schedules-panel.tsx')
  const toolbar = text.slice(
    text.indexOf('className="console-list-page__toolbar"'),
    text.indexOf('<CreateDrawer'),
  )
  assert.ok(toolbar.includes('<ScheduleFilters'))
  assert.ok(toolbar.includes('New scheduled operation'))
})

test('Quiet hours has a search toolbar, states its loads and names its groups', async () => {
  const text = await source('remediation/MaintenanceWindowsPage.tsx')
  assert.match(text, /filters=\{/)
  assert.match(text, /<QueryBoundary/)
  // One render path: a failed first read no longer replaces the whole page.
  assert.doesNotMatch(text, /<h1\b/)
  assert.match(text, /groupNames\.get\(id\) \?\? id/)
})

test('Homebrew settings has one toolbar over both tables and folds the drift note into About', async () => {
  const text = await source('brew-configuration/BrewConfigurationPage.tsx')
  assert.match(text, /about=/)
  assert.doesNotMatch(text, /description="[^"]*has drifted/)
  assert.equal(text.match(/<FilterBar\b/g).length, 1)
  assert.ok(
    text.indexOf('<FilterBar') < text.indexOf('<QueryBoundary'),
    'the filters are in the toolbar, not between the tables',
  )
  assert.match(text, /No revision matches this search\./)
  assert.match(text, /No device matches these filters\./)
})

test('Reports hides an empty preview, separates digests and sorts them from the table header', async () => {
  const text = await source('reports/ReportsPage.tsx')
  assert.match(text, /about=/)
  assert.match(text, /\{!showSchedules && showReport \? reportPanel : null\}/)
  assert.match(text, /\{!showSchedules \? null : deviceGroupScoped \? \(/)
  assert.doesNotMatch(text, /label="Sort by"|label="Direction"/)
  assert.match(text, /sortKey: 'createdAt'/)
})

test('Requests keeps one toolbar through every state and lists eligible software in a table', async () => {
  const text = await source('requests/RequestsPage.tsx')
  assert.match(text, /about=/)
  assert.match(text, /filters=\{requestFilters\}/)
  // One render path: a load or a failure no longer replaces the whole page.
  assert.doesNotMatch(text, /<PageHeader/)
  assert.match(text, /caption="Eligible software"/)
  assert.doesNotMatch(text, /<ul\b|Sort catalogue/)
  const panel = text.slice(text.indexOf('<RequestTable'))
  assert.ok(
    panel.includes('requests-visible.csv'),
    'the export sits after the request table',
  )
})
