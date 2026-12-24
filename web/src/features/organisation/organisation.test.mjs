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
const model = await server.ssrLoadModule(
  '/src/features/organisation/organisation.ts',
)
const page = await server.ssrLoadModule(
  '/src/features/organisation/OrganisationPage.tsx',
)
const runtimeModel = await server.ssrLoadModule(
  '/src/features/runtime-settings/runtime-settings-model.ts',
)
const { OrganisationLink } = await server.ssrLoadModule(
  '/src/features/settings-setup/SettingsSetupPage.tsx',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const { consoleRoutes, consoleRouteForPath } = await server.ssrLoadModule(
  '/src/app/route-manifest.ts',
)
const vectors = async (path) =>
  JSON.parse(
    await readFile(
      new URL(`../../../../internal/${path}`, import.meta.url),
      'utf8',
    ),
  )
const values = await vectors(
  'runtimesettings/testdata/organisation-values.v1.json',
)
const contact = await vectors('email/emailtmpl/testdata/contact.v1.json')
const limits = JSON.parse(
  await readFile(
    new URL('../../../../api/organisation-limits.v1.json', import.meta.url),
    'utf8',
  ),
)

test.after(async () => {
  await server.close()
})

const maximum = {
  displayName: limits.displayNameMaximumCharacters,
  helpDeskName: limits.helpDeskNameMaximumCharacters,
  supportEmail: limits.supportEmailMaximumCharacters,
  supportPhone: limits.supportPhoneMaximumCharacters,
  supportLink: limits.supportLinkMaximumCharacters,
  helpText: limits.helpTextMaximumCharacters,
  privacyPolicyLink: limits.privacyPolicyLinkMaximumCharacters,
}

function setting(field, value = '', revision = 0) {
  return {
    key: `organisation.${field}`,
    group: 'organisation',
    groupLabel: 'Organisation and employee support',
    label: `Label ${field}`,
    description: `About ${field}.`,
    effect: null,
    kind: 'text',
    unit: null,
    minimum: null,
    maximum: null,
    maxItems: null,
    maxLength: maximum[field],
    default: '',
    value,
    isDefault: value === '',
    revision,
    updatedAt: null,
    updatedBy: null,
  }
}

const list = (stored = {}) =>
  Object.keys(maximum).map((field) =>
    setting(field, stored[field] ?? '', stored[field] === undefined ? 0 : 1),
  )
const settings = (stored) => model.organisationSettings(list(stored))

test('every field accepts and refuses exactly what the server does', () => {
  for (const [field, name] of [
    ['displayName', 'name'],
    ['helpDeskName', 'name'],
    ['supportEmail', 'supportEmail'],
    ['supportPhone', 'supportPhone'],
    ['supportLink', 'supportLink'],
  ]) {
    assert.ok(values[name].accepted.length > 0 && values[name].refused.length)
    for (const value of ['', ...values[name].accepted])
      assert.equal(
        model.fieldError(field, value, maximum[field]),
        null,
        `${field} ${value}`,
      )
    for (const value of values[name].refused)
      assert.notEqual(
        model.fieldError(field, value, maximum[field]),
        null,
        `${field} ${value}`,
      )
  }
})

test('the mail preview shows the lines the server writes', () => {
  for (const { name, contact: saved, lines } of contact.cases)
    assert.deepEqual(
      model.contactLines({
        displayName: saved.organisationName,
        helpDeskName: saved.helpDeskName,
        supportEmail: saved.supportEmail,
        supportPhone: saved.supportPhone,
        supportLink: saved.supportLink,
      }),
      lines,
      name,
    )
})

test('a value that would be refused is never previewed as if it were in force', () => {
  const draft = {
    ...model.emptyOrganisation,
    displayName: ' Example Ltd ',
    supportLink: 'http://help.example.test',
  }
  assert.deepEqual(model.previewValues(settings(), draft), {
    ...model.emptyOrganisation,
    displayName: 'Example Ltd',
  })
})

test('only changed fields are saved, each against its own revision, and a refusal stops the rest', async () => {
  const stored = settings({ displayName: 'Example Ltd', supportPhone: '123' })
  const draft = {
    ...model.currentValues(stored, {}),
    helpDeskName: 'Example IT',
    supportEmail: 'help@example.test',
    supportPhone: '',
    supportLink: 'https://help.example.test',
  }
  const sent = []
  const accepted = await model.saveOrganisation(
    async (...request) => {
      sent.push(request)
      return { ...setting('helpDeskName'), key: request[0] }
    },
    stored,
    draft,
  )
  assert.deepEqual(sent, [
    ['organisation.helpDeskName', 'Example IT', 0],
    ['organisation.supportEmail', 'help@example.test', 0],
    ['organisation.supportPhone', '', 1],
    ['organisation.supportLink', 'https://help.example.test', 0],
  ])
  assert.equal(accepted.failed, null)
  assert.equal(accepted.saved.length, 4)
  const refused = new Error('refused')
  const attempted = []
  const stopped = await model.saveOrganisation(
    async (key) => {
      attempted.push(key)
      if (key === 'organisation.supportEmail') throw refused
      return { ...setting('helpDeskName'), key }
    },
    stored,
    draft,
  )
  assert.deepEqual(attempted, [
    'organisation.helpDeskName',
    'organisation.supportEmail',
  ])
  assert.deepEqual(
    stopped.saved.map(({ key }) => key),
    ['organisation.helpDeskName'],
  )
  assert.deepEqual(stopped.failed, { field: 'supportEmail', error: refused })
})

test('a save never hides a newer value that was read', () => {
  const read = [setting('displayName', 'Newer Ltd', 5)]
  assert.equal(
    model.withSaved(read, [setting('displayName', 'Older Ltd', 4)])[0].value,
    'Newer Ltd',
  )
  assert.equal(
    model.withSaved(read, [setting('displayName', 'Saved Ltd', 6)])[0].value,
    'Saved Ltd',
  )
})

test('a server without all seven settings shows none of them', () => {
  assert.equal(model.organisationSettings(list().slice(1)), null)
})

const preview = (draft, unsaved = false) =>
  renderToStaticMarkup(
    createElement(page.EmployeePreview, {
      values: { ...model.emptyOrganisation, ...draft },
      unsaved,
    }),
  )

test('an untouched instance previews the shipped presentation with no empty labels', () => {
  const html = preview({})
  assert.match(html, /own footer, with no organisation or contact/u)
  assert.doesNotMatch(html, /Need help\?|Email: |Phone: |Help: /u)
  assert.equal(html.match(/Left out/gu).length, 3)
})

test('the preview escapes what it shows and says when it is not saved', () => {
  const html = preview({ displayName: '<b>Example</b>' }, true)
  assert.match(html, /&lt;b&gt;Example/u)
  assert.doesNotMatch(html, /<b>Example/u)
  assert.match(html, /not saved yet/u)
})

test('a runtime setting that ships empty may be emptied on the Features page; another may not', () => {
  const optional = setting('helpDeskName', 'Example IT', 1)
  assert.deepEqual(runtimeModel.valueFromDraft(optional, ' '), {
    ok: true,
    value: '',
  })
  assert.equal(
    runtimeModel.valueFromDraft({ ...optional, default: '27.0' }, '').ok,
    false,
  )
  assert.equal(runtimeModel.displayValue(optional, ''), 'Not set')
})

test('Setup leads to the Organisation page for an account that may read it', () => {
  const route = consoleRoutes.find(({ id }) => id === 'organisation')
  assert.equal(route.section, 'Settings')
  assert.equal(route.tab, 'settings-setup')
  assert.equal(route.capability, 'governance.read')
  const link = (capabilities) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(
          CapabilityProvider,
          {
            role: 'owner',
            ownerAuthority: true,
            sessionIdentity: {},
            capabilities,
          },
          createElement(OrganisationLink),
        ),
      ),
    )
  const href = link(['governance.read']).match(/href="([^"]+)"/u)[1]
  assert.equal(consoleRouteForPath(href)?.id, 'organisation')
  assert.equal(link([]), '')
})
