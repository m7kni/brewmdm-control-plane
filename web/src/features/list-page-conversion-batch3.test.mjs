import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'

// Third batch of #427 AC1 and AC4: Signed packages, Apps catalogue, Setup,
// Admission, Governance and the Access header. Each header is one subtitle line
// with the rest behind the About popover. The Signed packages toolbar and dialog
// are exercised in the catalogue release-scope browser fixture.
const pages = [
  {
    file: 'mdm-package-catalogue/PackageCataloguePage.tsx',
    title: 'Signed packages',
    list: true,
    needs: ["label: 'Add a catalogue item'", 'about='],
    forbids: [/<h1\b/, /aria-label="Add a catalogue item"/],
  },
  {
    file: 'mdm-apps-catalogue/AppsCataloguePage.tsx',
    title: 'Apps',
    list: true,
    needs: ['about='],
    forbids: [/<h1\b/],
  },
  {
    file: 'settings-setup/SettingsSetupPage.tsx',
    title: 'Setup',
    list: true,
    needs: ['about='],
    forbids: [/<h1\b/, /<PageHeader/],
  },
  {
    file: 'policy/PolicyPage.tsx',
    title: 'Homebrew admission',
    needs: ['about='],
    forbids: [
      /Activating a revision changes what a future operation may admit; it does not change a device on its own\."/,
    ],
  },
  {
    file: 'governance/GovernancePage.tsx',
    title: 'Governance',
    needs: ['about='],
    forbids: [/the operating posture they sit inside\."/],
  },
  {
    file: 'access/AccessPage.tsx',
    title: 'Access header',
    needs: ['about={<p>{accessSectionAbout[section]}</p>}'],
    forbids: [],
  },
]

for (const page of pages) {
  test(`${page.title} keeps one subtitle line and moves the rest behind About`, async () => {
    const source = await readFile(new URL(page.file, import.meta.url), 'utf8')
    if (page.list) assert.match(source, /<ListPage/)
    for (const need of page.needs)
      assert.ok(source.includes(need), `source has ${need}`)
    for (const forbid of page.forbids) assert.doesNotMatch(source, forbid)
  })
}
