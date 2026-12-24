import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'

// Fourth batch of #427 AC1 and AC4: each header is one subtitle line with the
// rest behind the About popover, and the page has a search toolbar. The pages
// load before they draw, so the assertions read the source.
const source = (file) => readFile(new URL(file, import.meta.url), 'utf8')

test('Vulnerabilities puts retained findings before the coverage notes and folds the caveat into About', async () => {
  const text = await source('vulnerabilities/VulnerabilitiesPage.tsx')
  assert.match(text, /about=/)
  assert.doesNotMatch(
    text,
    /description="[^"]*It is not a complete inventory-wide security claim/,
  )
  const body = text.slice(text.indexOf('function AssessmentPanels'))
  assert.ok(
    body.indexOf('<RetainedFindings') <
      body.indexOf('aria-label="Mapping coverage"'),
    'the findings table comes first',
  )
})

test('Version locks has a search toolbar over all three tables and an About note', async () => {
  const text = await source('version-locks/VersionLocksPage.tsx')
  assert.match(text, /filters=\{/)
  assert.match(text, /about=/)
  assert.match(
    text,
    /<VersionLockSections\b(?=[^>]*\bpage=\{page\})(?=[^>]*\bquery=\{search\})[^>]*\/>/,
  )
  assert.match(
    text,
    /full\.manifests\.length > 0 && page\.manifests\.length === 0/,
  )
})

test('Lifecycle deadlines has a search toolbar and one subtitle line with About', async () => {
  const text = await source('lifecycle-deadlines/LifecycleDeadlinesPage.tsx')
  assert.match(text, /filters=\{/)
  assert.match(text, /about=/)
  assert.doesNotMatch(
    text,
    /description="[^"]*A month is shown where no exact day/,
  )
  assert.match(
    text,
    /<PrefixDriftPanel drift=\{report\.prefixDrift\} query=\{search\} \/>/,
  )
})

test('Check policies has a search toolbar and keeps the group rule behind About', async () => {
  const text = await source('compliance-check-policies/CheckPoliciesPage.tsx')
  assert.match(text, /filters=\{/)
  assert.match(text, /about=/)
  assert.match(text, /<CreateDialog/)
  assert.doesNotMatch(text, /description="[^"]*union of their checks/)
})

test('Notifications has a search toolbar and keeps the write-only note behind About', async () => {
  const text = await source('notifications/NotificationsPage.tsx')
  assert.match(text, /filters=\{/)
  assert.match(text, /about=/)
  assert.match(text, /<CreateDialog/)
  assert.doesNotMatch(text, /description="[^"]*write-only/)
})
