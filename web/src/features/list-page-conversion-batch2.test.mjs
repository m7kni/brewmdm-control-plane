import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'

// Second batch of #427 AC1 and AC4: each page renders through ListPage, so the
// header is one subtitle line with the rest behind the About popover, and its
// search, filters and create live in the toolbar above the collection. The
// pages load their data before they draw, so the assertions read the source.
const pages = [
  {
    file: 'brewfiles/BrewfilesPage.tsx',
    title: 'Brewfiles',
    subtitle:
      'Declarative package sets, assigned to groups and installed as a single operation.',
    toolbar: ['filters=', 'New Brewfile', 'Download visible CSV'],
  },
  {
    file: 'commands/CommandsPage.tsx',
    title: 'Homebrew commands',
    subtitle:
      'Run an allowlisted read-only command against selected devices and capture its output.',
    toolbar: ['filters=', 'New Homebrew command', '<CreateDialog'],
  },
  {
    file: 'audit-export/AuditExportPage.tsx',
    title: 'Audit log',
    subtitles: [
      'Investigate recorded events and export the evidence in scope.',
      'Find and download a previously generated audit file.',
      'Configure continuous delivery of audit events.',
    ],
    toolbar: [
      'filters=',
      'Audit log filters',
      'Export current filters',
      'create=',
      '<CreateDialog',
    ],
    about: true,
  },
  {
    file: 'command-analytics/CommandAnalyticsPage.tsx',
    title: 'Command analytics',
    subtitle:
      'What real users type locally, aggregated per device and time window.',
    toolbar: ['filters=', 'Export command analytics'],
    about: true,
  },
  {
    file: 'reports/ReportsPage.tsx',
    title: 'Fleet reports',
    subtitles: [
      'Review a point-in-time account of fleet state and export report data for further analysis.',
      'Manage when recurring fleet reports are delivered and who receives them.',
    ],
    toolbar: ['filters=', 'View report', 'Export full report CSV'],
    about: true,
  },
  {
    file: 'export/ExportPage.tsx',
    title: 'Saved exports',
    subtitle:
      'Download matching list rows or save a fixed snapshot of a fleet read model.',
    toolbar: ['create=', '<CreateDialog', 'Create export'],
    about: true,
  },
  {
    file: 'diagnostics-level/DiagnosticsLevelPage.tsx',
    title: 'Diagnostics level',
    subtitle: 'Raised levels expire automatically.',
    toolbar: ['toolbarActions=', 'Set diagnostics levels'],
    about: true,
  },
  {
    file: 'mdm-baseline/MDMBaselinePage.tsx',
    title: 'macOS baseline',
    subtitle:
      'The macOS security baseline as a rule set: each control with the Macs passing, failing and not yet saying.',
    toolbar: ['toolbarActions=', 'Set tenant bindings'],
    about: true,
  },
  {
    file: 'mdm-service-certificates/MDMServiceCertificatesPage.tsx',
    title: 'Service certificates',
    subtitle:
      'Deliver Wi-Fi, VPN and other service identities with a built-in or external SCEP or ACME issuer.',
    toolbar: ['toolbarActions=', 'Configure certificate'],
    about: true,
  },
]

for (const page of pages) {
  test(`${page.title} is a list page with one subtitle line and its controls in the toolbar`, async () => {
    const source = await readFile(new URL(page.file, import.meta.url), 'utf8')
    assert.match(source, /<ListPage\b/)
    assert.doesNotMatch(source, /<h1\b/)
    assert.ok(source.includes(`title="${page.title}"`), 'title')
    if (page.subtitles) {
      const description = source.match(
        /description=\{\n([\s\S]+?)\n\s*\}/u,
      )?.[1]
      assert.ok(
        description,
        'the ListPage description selects the workspace subtitle',
      )
      for (const subtitle of page.subtitles)
        assert.ok(
          description.includes(`'${subtitle}'`),
          `subtitle: ${subtitle}`,
        )
    } else {
      assert.ok(source.includes(`description="${page.subtitle}"`), 'subtitle')
    }
    if (page.about) assert.match(source, /\babout=/)
    const start = source.indexOf('<ListPage')
    const body = source.indexOf('\n    >\n', start)
    const header = source.slice(start, body === -1 ? undefined : body)
    for (const control of page.toolbar)
      assert.ok(source.includes(control), `${page.title} carries ${control}`)
    assert.ok(header.length > 0)
  })
}

test('Homebrew commands creates through a dialog, not a form above the results', async () => {
  const source = await readFile(
    new URL('commands/CommandsPage.tsx', import.meta.url),
    'utf8',
  )
  assert.doesNotMatch(source, /<h2>New Homebrew command<\/h2>/)
  assert.match(source, /<CreateDialog[\s\S]*submitLabel="Run command"/)
})
