import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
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

const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)

// Each page: module, export, route, heading, the one subtitle line that stays
// visible, and the fragment of explanation that moved behind the info popover.
const pages = [
  {
    module: '/src/features/taps/TapsPage.tsx',
    name: 'TapsPage',
    path: '/software/taps',
    title: 'Taps',
    subtitle: 'Taps named by a package identity in current inventory.',
    toolbar: ['Search taps', 'Download visible CSV'],
  },
  {
    module: '/src/features/conformance/ConformancePage.tsx',
    name: 'ConformancePage',
    path: '/compliance/conformance',
    title: 'Conformance',
    subtitle:
      'Installed packages that violate the active terms - a forbidden package, licence, or tap.',
    toolbar: ['Search findings', 'Finding type'],
  },
  {
    module: '/src/features/compliance/CompliancePage.tsx',
    name: 'CompliancePage',
    path: '/compliance',
    title: 'Compliance overview',
    subtitle:
      'Investigate failed rules, gaps in evidence and the devices affected.',
    toolbar: ['Show rules'],
  },
  {
    module: '/src/features/custom-attributes/CustomAttributesPage.tsx',
    name: 'CustomAttributesPage',
    path: '/devices/attributes',
    title: 'Custom attributes',
    subtitle: 'Publish attributes to use in device group rules.',
    toolbar: ['Search', 'Create definition'],
    loadsFirst: true,
  },
  {
    module: '/src/features/vetted-commands/VettedCommandsPage.tsx',
    name: 'VettedCommandsPage',
    path: '/library/commands',
    title: 'Vetted commands',
    subtitle:
      'Read-only checks run on a schedule or on demand, diffed against their previous result.',
    toolbar: ['Search saved checks', 'Download visible CSV'],
    loadsFirst: true,
  },
  {
    module: '/src/features/fleet/FleetPage.tsx',
    name: 'FleetPage',
    path: '/devices',
    title: 'All devices',
    subtitle: 'Agent, MDM and Apple enrolment records.',
    toolbar: ['Fleet list controls', 'Download visible CSV'],
  },
  {
    module: '/src/features/mdm-enrolments/MDMEnrolmentsPage.tsx',
    name: 'MDMEnrolmentsBody',
    path: '/devices/enrolment/mdm',
    title: 'MDM-only enrolments',
    subtitle: 'Device enrolments without a confirmed agent link.',
    toolbar: [
      'Enrolment state',
      'Correlation review',
      'Refused re-enrolments',
      'Refresh MDM devices',
    ],
  },
  {
    module: '/src/features/fleet/ade-surface.tsx',
    name: 'ADEDevicesBody',
    path: '/devices/enrolment/automated',
    title: 'Automated',
    subtitle: 'Devices from the last local ADE sync.',
    toolbar: ['ADE token renewal runbook'],
    props: { api: { list: () => new Promise(() => {}) } },
  },
]

for (const page of pages) {
  test(`${page.title} is a list page: an accessible subtitle, an info popover, then the toolbar and the collection`, async () => {
    if (page.loadsFirst === true) {
      // These pages render a skeleton until their first read settles, so the
      // header is asserted on the source: one ListPage, the subtitle, an about
      // popover and the search and create controls in the toolbar.
      const source = await readFile(
        new URL(`../..${page.module}`, import.meta.url),
        'utf8',
      )
      assert.match(source, /<ListPage/)
      if (page.noAbout !== true) assert.match(source, /\babout=/)
      assert.match(source, /filters=/)
      assert.ok(source.includes(`title="${page.title}"`))
      assert.ok(source.includes(`description="${page.subtitle}"`))
      assert.doesNotMatch(source, /<h1\b/)
      return
    }
    const module = await server.ssrLoadModule(page.module)
    const markup = renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: [page.path] },
        createElement(
          CapabilityProvider,
          {
            role: 'owner',
            ownerAuthority: true,
            sessionIdentity: {},
            capabilities: [
              'fleet.read',
              'commands.read',
              'commands.manage',
              'custom-attributes.read',
              'custom-attributes.manage',
              'identity.manage',
              'device.approve',
            ],
          },
          createElement(module[page.name], page.props),
        ),
      ),
    )
    assert.match(markup, new RegExp(`<h1[^>]*>${page.title}</h1>`))
    if (page.noAbout !== true)
      assert.match(markup, /aria-label="About this page"/)
    assert.ok(
      markup.includes(`aria-description="${page.subtitle}"`) &&
        !markup.includes(
          `console-page-header__description">${page.subtitle}</p>`,
        ),
      'the subtitle describes the heading without adding a line above the results',
    )
    const header = markup.indexOf('</header>')
    const collection = markup.indexOf('console-list-page__collection')
    assert.ok(header > 0 && collection > header)
    const toolbar = markup.indexOf('console-list-page__toolbar')
    if (page.toolbar === undefined) assert.equal(toolbar, -1)
    else {
      assert.ok(toolbar > header && collection > toolbar)
      const toolbarMarkup = markup.slice(toolbar, collection)
      for (const control of page.toolbar)
        assert.ok(toolbarMarkup.includes(control), `toolbar carries ${control}`)
      if (page.name === 'FleetPage')
        assert.match(
          toolbarMarkup,
          /<button\b[^>]*class="[^"]*\bborder-strong\b[^"]*"[^>]*>(?:(?!<\/button>).)*Download visible CSV<\/button>/su,
          'the export uses the secondary action appearance',
        )
    }
  })
}
