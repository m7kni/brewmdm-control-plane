import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())

const {
  addDeviceHref,
  addDeviceMethods,
  addDevicePlatforms,
  methodsForPlatform,
  parseAddDeviceSelection,
  profilePlatformFor,
  selectionForPlatform,
} = await server.ssrLoadModule('/src/features/add-device/add-device.ts')
const { AddDevicePage } = await server.ssrLoadModule(
  '/src/features/add-device/AddDevicePage.tsx',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)

const ownerCapabilities = [
  'fleet.read',
  'device.approve',
  'identity.manage',
  'operations.read',
]
const approverCapabilities = ['fleet.read', 'device.approve']
const client = {}

function render(search, capabilities = ownerCapabilities, availability = {}) {
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: ['/devices/enrolment' + search] },
      createElement(
        CapabilityProvider,
        {
          capabilities,
          ...availability,
          role: 'member',
          ownerAuthority: false,
          sessionIdentity: {},
        },
        createElement(AddDevicePage, { client }),
      ),
    ),
  )
}

const expiry =
  'The enrolment challenge in this profile expires 15 minutes after issue.'

test('the platforms are named in order, and each offers its own methods', () => {
  assert.deepEqual(
    addDevicePlatforms.map(({ id, label }) => [id, label]),
    [
      ['mac', 'Mac'],
      ['ios', 'iPhone or iPad'],
      ['tv', 'Apple TV'],
      ['vision', 'Apple Vision'],
      ['linux', 'Linux'],
    ],
  )
  assert.deepEqual(methodsForPlatform('mac'), [
    'agent',
    'profile',
    'portal',
    'account-driven',
    'automated',
  ])
  assert.deepEqual(methodsForPlatform('ios'), [
    'profile',
    'account-driven',
    'automated',
  ])
  assert.deepEqual(
    Object.entries(addDeviceMethods).map(([id, { label }]) => [id, label]),
    [
      ['agent', 'Agent'],
      ['profile', 'Manual MDM profile'],
      ['portal', 'Sign-in page'],
      ['account-driven', 'Account-driven enrolment'],
      ['automated', 'Automated'],
    ],
  )
  assert.equal(profilePlatformFor('mac'), 'macOS')
  assert.equal(profilePlatformFor('ios'), 'iOS')
  for (const [platform, profile] of [
    ['tv', 'tvOS'],
    ['vision', 'visionOS'],
  ]) {
    assert.deepEqual(methodsForPlatform(platform), ['profile'])
    assert.equal(profilePlatformFor(platform), profile)
  }
})

test('the address names the platform and method and round-trips', () => {
  assert.equal(addDeviceHref({}), '/devices/enrolment')
  assert.equal(
    addDeviceHref({ platform: 'ios', method: 'profile' }),
    '/devices/enrolment?platform=ios&method=profile',
  )
  for (const selection of [
    { platform: 'mac', method: 'agent' },
    { platform: 'mac', method: 'profile' },
    { platform: 'mac', method: 'portal' },
    { platform: 'mac', method: 'account-driven' },
    { platform: 'mac', method: 'automated' },
    { platform: 'ios', method: 'profile' },
    { platform: 'ios', method: 'account-driven' },
    { platform: 'ios', method: 'automated' },
    { platform: 'tv', method: 'profile' },
    { platform: 'vision', method: 'profile' },
  ]) {
    const query = addDeviceHref(selection).split('?')[1]
    assert.deepEqual(
      parseAddDeviceSelection(new URLSearchParams(query)),
      selection,
    )
  }
})

test('a platform without a usable method falls back to the manual profile, and junk selects nothing', () => {
  const parse = (query) => parseAddDeviceSelection(new URLSearchParams(query))
  assert.deepEqual(parse(''), {})
  assert.deepEqual(parse('platform=ios'), {
    platform: 'ios',
    method: 'profile',
  })
  assert.deepEqual(parse('platform=mac'), {
    platform: 'mac',
    method: 'profile',
  })
  // The agent is unavailable on iOS.
  assert.deepEqual(parse('platform=ios&method=agent'), {
    platform: 'ios',
    method: 'profile',
  })
  assert.deepEqual(parse('platform=ios&method=portal'), {
    platform: 'ios',
    method: 'profile',
  })
  assert.deepEqual(parse('platform=tv&method=account-driven'), {
    platform: 'tv',
    method: 'profile',
  })
  assert.deepEqual(parse('platform=vision&method=account-driven'), {
    platform: 'vision',
    method: 'profile',
  })
  assert.deepEqual(parse('platform=windows&method=agent'), {})
  assert.deepEqual(parse('method=agent'), {})
  assert.deepEqual(parse('platform=mac&method=nope'), {
    platform: 'mac',
    method: 'profile',
  })
  // Query parameters that belong to a method's own list are not ours.
  assert.deepEqual(parse('platform=mac&method=agent&claimSearch=lab'), {
    platform: 'mac',
    method: 'agent',
  })
})

// The choice links of the markup, in order, with their attributes.
function choices(markup) {
  return [...markup.matchAll(/<a [^>]*class="add-device__choice"[^>]*>/g)].map(
    ([tag]) => tag,
  )
}

test('choosing a platform keeps a method it has and otherwise opens the manual profile', () => {
  assert.deepEqual(selectionForPlatform('ios', undefined), {
    platform: 'ios',
    method: 'profile',
  })
  assert.deepEqual(selectionForPlatform('ios', 'automated'), {
    platform: 'ios',
    method: 'automated',
  })
  // The agent is unavailable on iOS.
  assert.deepEqual(selectionForPlatform('ios', 'agent'), {
    platform: 'ios',
    method: 'profile',
  })
  assert.deepEqual(selectionForPlatform('mac', 'agent'), {
    platform: 'mac',
    method: 'agent',
  })
  assert.deepEqual(selectionForPlatform('mac', 'account-driven'), {
    platform: 'mac',
    method: 'account-driven',
  })
  assert.deepEqual(selectionForPlatform('ios', 'account-driven'), {
    platform: 'ios',
    method: 'account-driven',
  })
  assert.deepEqual(selectionForPlatform('tv', 'account-driven'), {
    platform: 'tv',
    method: 'profile',
  })
  assert.deepEqual(selectionForPlatform('vision', 'account-driven'), {
    platform: 'vision',
    method: 'profile',
  })
})

test('Add a device starts with the situation and puts the result and requirement before the selected steps', () => {
  const first = render('')
  assert.match(first, /What are you adding\?/)
  assert.match(first, /Bought through Apple or a reseller/)
  assert.match(first, /Already in use/)
  assert.match(first, /No Apple Business account/)
  assert.match(first, /Linux/)
  assert.doesNotMatch(first, /Download macOS enrolment profile/)

  const noAccount = render('?platform=mac&method=profile')
  assert.match(noAccount, /MDM only/)
  assert.ok(
    noAccount.indexOf('Check the Apple push certificate') <
      noAccount.indexOf('Download the profile below.'),
  )
  assert.doesNotMatch(noAccount, /Enrol a Mac with the agent/)
  assert.doesNotMatch(noAccount, /<p[^>]*>Method<\/p>/)
})

test('the first screen links to each situation and waits for a device choice', () => {
  const markup = render('')
  assert.match(markup, /<h1[^>]*>Add a device<\/h1>/)
  assert.match(markup, /role="group"[^>]*aria-labelledby/)
  const links = choices(markup)
  assert.equal(links.length, 4)
  for (const link of links) assert.doesNotMatch(link, /aria-current/)
  for (const situation of ['bought', 'in-use', 'manual'])
    assert.ok(
      links.some((link) =>
        link.includes(`href="/devices/enrolment?situation=${situation}"`),
      ),
    )
  assert.match(links[3], /platform=linux&amp;method=agent/)
  assert.doesNotMatch(markup, /aria-label="Enrolment sections"/)
  assert.doesNotMatch(markup, /type="radio"/)
  assert.doesNotMatch(markup, /Macs that completed enrolment proof/)
  assert.doesNotMatch(markup, /Download (macOS|iPhone\/iPad) enrolment profile/)
  assert.doesNotMatch(markup, />Method<\/p>/)
})

test('enrolment work is reachable before choosing a platform, without widening access', async () => {
  const { SectionTabs } = await server.ssrLoadModule('/src/app/Navigation.tsx')
  const expected = [
    '/devices/enrolment/automated',
    '/devices/enrolment/local-admin',
    '/devices/enrolment/mdm',
    '/devices/enrolment/migration',
    '/devices/enrolment/pre-authorisations',
  ]
  const links = (capabilities) => {
    const menu = renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: ['/devices/enrolment'] },
        createElement(
          CapabilityProvider,
          {
            capabilities,
            role: 'member',
            ownerAuthority: false,
            sessionIdentity: {},
          },
          createElement(SectionTabs),
        ),
      ),
    )
    const linksIn = (markup) =>
      [...markup.matchAll(/href="(\/devices\/enrolment\/[^"?]+)"/gu)].map(
        ([, href]) => href,
      )
    const body = linksIn(render('', capabilities))
    const tasks = linksIn(menu)
    assert.deepEqual(
      body.filter((href) => tasks.includes(href)),
      [],
    )
    return [...body, ...tasks].sort()
  }
  assert.deepEqual(links(ownerCapabilities), expected)
  assert.deepEqual(links(['device.approve']), [
    '/devices/enrolment/pre-authorisations',
  ])
  assert.deepEqual(links(['fleet.read']), expected.slice(0, 4))
})

test('a situation determines the iPhone or iPad path and an existing profile link still works', () => {
  for (const [situation, method] of [
    ['bought', 'automated'],
    ['in-use', 'account-driven'],
    ['manual', 'profile'],
  ]) {
    const markup = render(`?situation=${situation}`)
    assert.match(markup, />Platform<\/p>/)
    assert.doesNotMatch(markup, />Method<\/p>/)
    assert.ok(
      choices(markup).some((link) =>
        link.includes(`platform=ios&amp;method=${method}`),
      ),
    )
    assert.doesNotMatch(markup, /Download iPhone\/iPad enrolment profile/)
  }
  const markup = render('?platform=ios')
  const current = choices(markup).filter((link) =>
    /aria-current="true"/.test(link),
  )
  assert.equal(current.length, 2)
  assert.match(current[0], /situation=manual/)
  assert.match(current[1], /platform=ios&amp;method=profile/)
  assert.match(markup, /Download iPhone\/iPad enrolment profile/)
  assert.doesNotMatch(markup, /Download macOS enrolment profile/)
  assert.ok(markup.includes(expiry))
  assert.doesNotMatch(markup, /Macs that completed enrolment proof/)
})

test('a Mac can enrol by the manual profile: the macOS download and its challenge expiry, nothing for iPad', () => {
  const markup = render('?platform=mac&method=profile')
  assert.match(markup, /Download macOS enrolment profile/)
  assert.doesNotMatch(markup, /Download iPhone\/iPad enrolment profile/)
  assert.ok(markup.includes(expiry))
  assert.match(markup, /MDM only/)
  assert.doesNotMatch(
    markup,
    /Enrol a Mac with the agent|Account-driven enrolment for|Automated enrolment for/,
  )
  // After installing, the Mac is found in the enrolled device list.
  assert.match(markup, /href="\/devices\/enrolment\/mdm"/)
})

test('a watch link returns to platform selection without offering a download', () => {
  const query = '?platform=watch&method=profile'
  assert.deepEqual(parseAddDeviceSelection(new URLSearchParams(query)), {})
  const markup = render(query)
  assert.doesNotMatch(markup, /platform=watch/)
  assert.doesNotMatch(markup, /Download Apple Watch enrolment profile/)
  assert.doesNotMatch(markup, />Method<\/p>/)
})

for (const [platform, label, step] of [
  ['tv', 'Apple TV', /Apple Configurator/],
  ['vision', 'Apple Vision', /install it from Settings/],
])
  test(`${label} offers only its own manual profile and says how it installs`, () => {
    const markup = render(`?platform=${platform}`)
    assert.match(
      markup,
      new RegExp(`Enrol an ${label} with a manual MDM profile`),
    )
    assert.match(markup, new RegExp(`Download ${label} enrolment profile`))
    assert.doesNotMatch(
      markup,
      /Download (macOS|iPhone\/iPad) enrolment profile/,
    )
    assert.match(markup, step)
    assert.ok(markup.includes(expiry))
    assert.doesNotMatch(markup, />Automated</)
    assert.doesNotMatch(markup, />Account-driven enrolment</)
    assert.doesNotMatch(markup, />Agent</)
  })

test('a session without identity management is told why the download is withheld', () => {
  const markup = render('?platform=ios&method=profile', approverCapabilities)
  assert.doesNotMatch(markup, /Download iPhone\/iPad enrolment profile/)
  assert.match(
    markup,
    /Your current role does not include permission to issue enrolment profiles\./,
  )
})

test('the Mac sign-in method links to the standalone portal and respects Settings visibility', () => {
  const query = '?platform=mac&method=portal'
  const markup = render(query, [...ownerCapabilities, 'governance.read'])
  assert.match(markup, /href="\/enrol"/)
  assert.match(
    markup,
    /href="\/settings\/features\?fromPlatform=mac&amp;fromMethod=portal#setting-enrolmentPage\.enabled"/,
  )
  assert.match(
    markup,
    /href="\/settings\/features\?fromPlatform=mac&amp;fromMethod=portal#setting-mdm\.accountDriven\.mac"/,
  )
  assert.match(
    markup,
    /href="\/settings\/organisation\?fromPlatform=mac&amp;fromMethod=portal"/,
  )
  assert.doesNotMatch(markup, /Download macOS enrolment profile/)

  const approver = render(query, approverCapabilities)
  assert.match(approver, /href="\/enrol"/)
  assert.doesNotMatch(approver, /href="\/settings\//)
})

test('Mac and iPhone or iPad device enrolment link to the personal device list without offering account-driven sign-in', () => {
  const personalDevices =
    /href="\/devices\?enrolmentType=user-enrollment-device"/
  for (const search of [
    '?platform=mac&method=profile',
    '?platform=ios&method=profile',
    '?platform=mac&method=portal',
  ]) {
    const markup = render(search)
    assert.match(markup, personalDevices)
    assert.doesNotMatch(markup, /href="[^"]*\/mdm\/v1\/account-driven/)
    assert.doesNotMatch(markup, /href="[^"]*com\.apple\.remotemanagement/)
    assert.doesNotMatch(render(search, ['device.approve']), personalDevices)
  }
  assert.match(
    render('?platform=mac&method=profile', [
      ...ownerCapabilities,
      'governance.read',
    ]),
    /href="\/settings\/features\?fromPlatform=mac&amp;fromMethod=profile#setting-mdm\.accountDriven\.mac"/,
  )
  assert.doesNotMatch(
    render('?platform=mac&method=profile', ownerCapabilities),
    /href="\/settings\/features/,
  )
  assert.doesNotMatch(
    render('?platform=mac&method=profile', approverCapabilities),
    /href="\/settings\//,
  )
  assert.doesNotMatch(render('?platform=tv&method=profile'), personalDevices)
  assert.doesNotMatch(render('?platform=mac&method=automated'), personalDevices)
})

test('Account-driven enrolment shows platform sign-in steps and matching setting links without linking to discovery or enrolment endpoints', () => {
  const macQuery = '?platform=mac&method=account-driven'
  const macWithSettings = render(macQuery, [
    ...ownerCapabilities,
    'governance.read',
  ])
  assert.match(macWithSettings, /Account-driven enrolment for a Mac/)
  assert.match(macWithSettings, /System Settings › General › Device Management/)
  assert.match(macWithSettings, /Sign In to Work or School Account/)
  assert.doesNotMatch(macWithSettings, /VPN &amp; Device Management/)
  assert.match(
    macWithSettings,
    /href="\/settings\/features\?fromPlatform=mac&amp;fromMethod=account-driven#setting-mdm\.accountDriven\.mac"/,
  )
  assert.doesNotMatch(
    macWithSettings,
    /setting-mdm\.accountDriven\.(iphone|ipad)/,
  )
  assert.match(
    macWithSettings,
    /href="https:\/\/docs\.brewmdm\.app\/brewmdm-control-plane\/guide\/apple-mdm-onboarding\/#account-driven-enrolment"/,
  )
  assert.match(
    macWithSettings,
    /href="\/devices\?enrolmentType=user-enrollment-device"/,
  )
  assert.match(macWithSettings, /href="\/devices\/enrolment\/mdm"/)
  assert.doesNotMatch(macWithSettings, /href="[^"]*\/mdm\/v1\/account-driven/)
  assert.doesNotMatch(
    macWithSettings,
    /href="[^"]*com\.apple\.remotemanagement/,
  )

  const macWithoutSettings = render(macQuery, ownerCapabilities)
  assert.doesNotMatch(macWithoutSettings, /href="\/settings\//)
  assert.doesNotMatch(
    render(macQuery, ['device.approve']),
    /href="\/devices(\?enrolmentType=user-enrollment-device|\/enrolment\/mdm)"/,
  )

  const iosQuery = '?platform=ios&method=account-driven'
  const iosWithSettings = render(iosQuery, [
    ...ownerCapabilities,
    'governance.read',
  ])
  assert.match(
    iosWithSettings,
    /Account-driven enrolment for an iPhone or iPad/,
  )
  assert.match(
    iosWithSettings,
    /Settings › General › VPN &amp; Device Management/,
  )
  assert.match(iosWithSettings, /Sign In to Work or School Account/)
  assert.doesNotMatch(iosWithSettings, /System Settings ›/)
  assert.match(
    iosWithSettings,
    /href="\/settings\/features\?fromPlatform=ios&amp;fromMethod=account-driven#setting-mdm\.accountDriven\.iphone"/,
  )
  assert.match(
    iosWithSettings,
    /href="\/settings\/features\?fromPlatform=ios&amp;fromMethod=account-driven#setting-mdm\.accountDriven\.ipad"/,
  )
  assert.doesNotMatch(iosWithSettings, /setting-mdm\.accountDriven\.mac/)
  assert.doesNotMatch(iosWithSettings, /href="[^"]*\/mdm\/v1\/account-driven/)
  assert.doesNotMatch(
    iosWithSettings,
    /href="[^"]*com\.apple\.remotemanagement/,
  )

  const iosWithoutSettings = render(iosQuery, ownerCapabilities)
  assert.doesNotMatch(iosWithoutSettings, /href="\/settings\//)
})

test('the agent method hosts the claim queue, links to pre-authorisations and points to the Mac installer on the enrolment page', () => {
  const markup = render('?platform=mac&method=agent')
  assert.match(markup, /Macs that completed enrolment proof/)
  assert.match(markup, /href="\/devices\/enrolment\/pre-authorisations"/)
  assert.match(markup, /href="\/enrol"/)
  assert.match(markup, /Mac installer for the BrewMDM agent/)
  assert.match(markup, /after sign-in when the page offers it/)
  assert.doesNotMatch(markup, /Download macOS enrolment profile/)
})

test(
  'Add a device shows the last manual profile retry time and drops it when refresh fails',
  { timeout: 60_000 },
  async (t) => {
    const browserServer = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => browserServer.close())
    await browserServer.listen()
    const browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    t.after(() => browser.close())
    const page = await browser.newPage({ serviceWorkers: 'block' })
    const origin = `http://127.0.0.1:${browserServer.httpServer.address().port}`
    const ownerID = '11111111-1111-4111-8111-111111111111'
    const deadline = '2099-12-10T12:00:00Z'
    let fail = false
    await page.route('**/*', (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin || request.method() !== 'GET')
        return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (url.pathname === '/api/v1/session') {
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: ownerID,
            displayName: 'Fixture Owner',
            role: 'owner',
            ownerAuthority: true,
            capabilities: ownerCapabilities,
            scope: 'general',
            idleExpiresAt: deadline,
            absoluteExpiresAt: deadline,
          },
        })
      }
      if (url.pathname === '/api/v1/mdm/enrolment-profiles') {
        return fail
          ? route.fulfill({ status: 503, json: { error: 'unavailable' } })
          : route.fulfill({
              json: {
                schemaVersion: 1,
                profiles: [
                  {
                    issuanceId: '22222222-2222-4222-8222-222222222222',
                    issuedAt: '2099-12-10T11:50:00Z',
                    expiresAt: '2099-12-10T12:05:00Z',
                    state: 'used',
                    issuedByOwnerUserId: ownerID,
                    issuedByOwnerName: null,
                    credential: null,
                    retryNotBefore: deadline,
                  },
                ],
              },
            })
      }
      return route.fulfill({ status: 404, json: { error: 'not-found' } })
    })
    await page.goto(`${origin}/devices/enrolment`)
    const situations = page.getByRole('group', {
      name: 'What are you adding?',
      exact: true,
    })
    const manual = situations.getByRole('link', {
      name: 'No Apple Business account',
    })
    await expect(manual).toHaveAccessibleDescription(
      'Install a manual MDM profile on an Apple device.',
    )
    await page.setViewportSize({ width: 1280, height: 800 })
    await page.emulateMedia({ colorScheme: 'dark' })
    await expect(manual).toBeInViewport()
    await manual.click()
    const platforms = page.getByRole('group', { name: 'Platform', exact: true })
    const mac = platforms.getByRole('link', { name: 'Mac', exact: true })
    await expect(mac).toHaveAccessibleDescription('macOS computers.')
    await expect(mac).toHaveText('Mac')
    // The whole choice, including its separate description, is clickable.
    const summary = platforms.getByText('macOS computers.', { exact: true })
    await summary.scrollIntoViewIfNeeded()
    const box = await summary.boundingBox()
    assert.ok(box)
    await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2)
    await expect(page).toHaveURL(
      `${origin}/devices/enrolment?platform=mac&method=profile`,
    )
    await expect(mac).toHaveAttribute('aria-current', 'true')
    await expect(manual).toHaveAttribute('aria-current', 'true')
    await expect(page.getByRole('group', { name: 'Method' })).toHaveCount(0)
    await expect(page.getByText('MDM only.', { exact: true })).toBeInViewport()

    await expect(page.getByRole('heading', { level: 1 })).toHaveText([
      'Add a device',
    ])
    const retry = page.getByRole('region', {
      name: 'Last manual profile retry',
    })
    await expect(retry.locator('time')).toHaveAttribute('datetime', deadline)
    await expect(retry).toContainText(/freshly issued profile/i)
    fail = true
    await retry.getByRole('button', { name: 'Refresh retry time' }).click()
    await expect(retry).toContainText(/could not check/i)
    await expect(retry.locator('time')).toHaveCount(0)
  },
)

test(
  'Add a device lets an Owner end the first-enrolment hold of the refused profile',
  { timeout: 60_000 },
  async (t) => {
    const browserServer = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => browserServer.close())
    await browserServer.listen()
    const browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    t.after(() => browser.close())
    const page = await browser.newPage({ serviceWorkers: 'block' })
    const origin = `http://127.0.0.1:${browserServer.httpServer.address().port}`
    const ownerID = '11111111-1111-4111-8111-111111111111'
    const issuanceId = '22222222-2222-4222-8222-222222222222'
    const deadline = '2099-12-10T12:00:00Z'
    const ends = []
    let ended = false
    await page.route('**/*', (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin) return route.abort()
      if (
        request.method() === 'POST' &&
        url.pathname === '/api/v1/mdm/enrolment-hold-ends'
      ) {
        ends.push({
          body: request.postDataJSON(),
          key: request.headers()['idempotency-key'],
        })
        ended = true
        return route.fulfill({
          json: {
            schemaVersion: 1,
            receipt: {
              holdEndId: '33333333-3333-4333-8333-333333333333',
              endedByOwnerUserId: ownerID,
              endedAt: '2099-12-10T11:56:00Z',
              targetIssuanceId: issuanceId,
              identityCount: 1,
              publicState: 'ended',
            },
          },
        })
      }
      if (request.method() !== 'GET') return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (url.pathname === '/api/v1/session') {
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: ownerID,
            displayName: 'Fixture Owner',
            role: 'owner',
            ownerAuthority: true,
            capabilities: ownerCapabilities,
            scope: 'general',
            idleExpiresAt: deadline,
            absoluteExpiresAt: deadline,
          },
        })
      }
      if (url.pathname === '/api/v1/mdm/enrolment-profiles') {
        const profile = {
          issuanceId,
          issuedAt: '2099-12-10T11:50:00Z',
          expiresAt: '2099-12-10T12:05:00Z',
          state: 'used',
          issuedByOwnerUserId: ownerID,
          issuedByOwnerName: null,
          credential: null,
        }
        return route.fulfill({
          json: {
            schemaVersion: 1,
            profiles: [
              ended ? profile : { ...profile, retryNotBefore: deadline },
            ],
          },
        })
      }
      return route.fulfill({ status: 404, json: { error: 'not-found' } })
    })
    await page.goto(`${origin}/devices/enrolment?platform=mac&method=profile`)
    const retry = page.getByRole('region', {
      name: 'Last manual profile retry',
    })
    await expect(retry.locator('time')).toHaveAttribute('datetime', deadline)
    await retry.getByRole('button', { name: 'End hold now' }).click()
    await expect(retry).toContainText(/the hold has ended/i)
    await expect(retry.locator('time')).toHaveCount(0)
    await expect(
      retry.getByRole('button', { name: 'End hold now' }),
    ).toHaveCount(0)
    assert.equal(ends.length, 1)
    assert.deepEqual(ends[0].body, { issuanceId })
    assert.match(ends[0].key, /^[\x21-\x2b\x2d-\x7e]{16,128}$/)
  },
)

test('Automated directs Owners to token setup on the ADE list instead of duplicating the action', () => {
  for (const query of [
    '?platform=mac&method=automated',
    '?platform=ios&method=automated',
  ]) {
    const markup = render(query)
    assert.match(markup, /choose Manage ADE token on the Automated page/)
    assert.match(markup, /href="\/devices\/enrolment\/automated"/)
    assert.doesNotMatch(markup, /<button[^>]*>[^<]*token/i)
    assert.doesNotMatch(
      markup,
      /Download (macOS|iPhone\/iPad) enrolment profile/,
    )
  }
})

test('Linux always opens the agent and explains who can issue a token', () => {
  for (const method of ['profile', 'automated', 'portal', 'agent', '']) {
    assert.deepEqual(
      parseAddDeviceSelection(
        new URLSearchParams('platform=linux&method=' + method),
      ),
      { platform: 'linux', method: 'agent' },
    )
  }
  assert.deepEqual(methodsForPlatform('linux'), ['agent'])
  const markup = render('?platform=linux', ['fleet.read'])
  assert.match(markup, /Enrol a Linux machine/)
  assert.match(markup, /permission to approve/)
  assert.doesNotMatch(
    markup,
    /Issue Linux token|Enrol a Mac|Manual MDM profile/,
  )
})

test('Linux explains missing configuration only to a session that can issue tokens', () => {
  const availability = { linuxEnrolmentDisabled: true }
  const owner = render('?platform=linux', ownerCapabilities, availability)
  assert.match(owner, /Linux enrolment is not configured/)
  assert.match(owner, /operator-guide\/#pre-authorised-enrolment-custody/)
  assert.match(owner, /BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION/)
  assert.doesNotMatch(owner, /Issue Linux token/)

  const operator = render('?platform=linux', ['fleet.read'], availability)
  assert.match(operator, /permission to approve/)
  assert.doesNotMatch(operator, /Linux enrolment is not configured|LOOKUP_KEY/)
})

test('Linux offers verified packages and follows only the selected one-use token', async (t) => {
  const vite = await createServer({
    server: { host: '127.0.0.1', port: 0, ws: false },
  })
  t.after(() => vite.close())
  await vite.listen()
  const browser = await chromium.launch({
    headless: true,
    ...browserLaunchOptions(),
  })
  t.after(() => browser.close())
  const page = await browser.newPage({ serviceWorkers: 'block' })
  page.setDefaultTimeout(8000)
  const origin = 'http://127.0.0.1:' + vite.httpServer.address().port
  const groupId = '22222222-2222-4222-8222-222222222222'
  const id = '33333333-3333-4333-8333-333333333333'
  const other = '44444444-4444-4444-8444-444444444444'
  const capability = 'a'.repeat(43)
  const writes = []
  const issued = {
    id,
    instanceId: other,
    platform: 'linux',
    state: 'active',
    targetGroupId: groupId,
    maximumUses: 1,
    endpointUpdateVariant: 'production',
    createdAt: new Date().toISOString(),
  }
  let state = 'active'
  let configured = false
  let mintMissing = false
  let mintRequests = 0
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', {
      value: {
        writeText: async (text) => {
          window.lastCopy = text
        },
      },
    })
  })
  await page.route('**/*', (route) => {
    const request = route.request()
    const url = new URL(request.url())
    if (url.origin !== origin) return route.abort()
    if (!url.pathname.startsWith('/api/')) return route.continue()
    if (url.pathname === '/api/v1/session') {
      const end = '2099-12-10T12:00:00Z'
      return route.fulfill({
        headers: {
          'Set-Cookie':
            '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
        },
        json: {
          authenticated: true,
          userId: other,
          displayName: 'Fixture owner',
          role: 'owner',
          ownerAuthority: true,
          capabilities: [...ownerCapabilities, 'device-groups.read'],
          ...(configured ? {} : { linuxEnrolmentDisabled: true }),
          scope: 'general',
          idleExpiresAt: end,
          absoluteExpiresAt: end,
        },
      })
    }
    if (url.pathname === '/api/v1/device-groups')
      return route.fulfill({
        json: {
          items: [
            {
              id: groupId,
              name: 'Workshop',
              ownership: null,
              description: null,
              kind: 'static',
              currentRevision: 1,
              memberCount: 0,
              endpointCount: 0,
              createdAt: issued.createdAt,
              updatedAt: issued.createdAt,
            },
          ],
          nextCursor: null,
        },
      })
    if (url.pathname === '/api/v1/device-enrollment/preauthorizations') {
      if (request.method() === 'POST') {
        mintRequests += 1
        if (mintMissing || !configured)
          return route.fulfill({ status: 404, json: {} })
        writes.push(request.postDataJSON())
        return route.fulfill({
          status: 201,
          json: {
            schemaVersion: 1,
            authorizations: [
              { ...issued, capability, expiresAt: writes.at(-1).expiresAt },
            ],
          },
        })
      }
      if (state === 'error') return route.fulfill({ status: 503, json: {} })
      const row = {
        ...issued,
        expiresAt: writes.at(-1).expiresAt,
        mintBatchId: other,
        batchSize: 1,
        targetGroupName: 'Workshop',
        deviceIdentityCustody: 'fixture',
        generation: 1,
        useCount: 0,
        placement: null,
        boundDeviceKeyFingerprint: null,
        reservedAt: null,
        consumedAt: null,
        expiredAt: null,
        revokedAt: null,
      }
      const next = url.searchParams.get('afterAuthorizationId') === other
      return route.fulfill({
        json: {
          schemaVersion: 1,
          items: [
            next ? { ...row, state } : { ...row, id: other, state: 'revoked' },
          ],
          nextAuthorizationId: next ? null : other,
          total: 2,
        },
      })
    }
    return route.fulfill({ status: 404, json: {} })
  })
  await page.goto(origin + '/devices/enrolment')
  await page.getByRole('link', { name: 'Linux', exact: true }).click()
  const button = (name) => page.getByRole('button', { name, exact: true })
  await expect(
    page.getByText(/Linux enrolment is not configured/),
  ).toBeVisible()
  await expect(button('Issue Linux token')).toHaveCount(0)
  assert.equal(mintRequests, 0)
  configured = true
  await page.reload()
  const address = page.getByLabel('Agent address', { exact: true })
  await address.fill("https://example.test/';echo unsafe")
  await expect(button('Copy commands')).toBeDisabled()
  await address.fill('https://agent.example.test')
  const copy = async (name) => {
    await page.evaluate(() => {
      window.lastCopy = null
    })
    await button(name).click()
    await page.waitForFunction(() => window.lastCopy !== null)
    return page.evaluate(() => window.lastCopy)
  }
  const release = page.getByRole('link', { name: /^v\d+\.\d+\.\d+ release$/u })
  const [tag] = (await release.innerText()).split(' ')
  const version = tag.slice(1)
  const releases = 'https://github.com/m7kni/brewmdm-linux-agent/releases'
  await expect(release).toHaveAttribute('href', `${releases}/tag/${tag}`)
  for (const [distro, install, selector, packages] of [
    [
      'ubuntu',
      'apt',
      '$(dpkg --print-architecture)',
      {
        amd64: `brewmdm_${version}_amd64.deb`,
        arm64: `brewmdm_${version}_arm64.deb`,
      },
    ],
    [
      'fedora',
      'dnf',
      '$(uname -m)',
      {
        x86_64: `brewmdm-${version}-1.x86_64.rpm`,
        aarch64: `brewmdm-${version}-1.aarch64.rpm`,
      },
    ],
  ]) {
    await page.getByLabel('Distribution', { exact: true }).selectOption(distro)
    const script = await copy('Copy commands')
    const pkg = script.match(/^  pkg="([^"]+)"$/mu)?.[1]
    for (const [arch, filename] of Object.entries(packages)) {
      assert.equal(pkg?.replace(selector, arch), filename)
    }
    let index = -1
    for (const part of [
      `release=${releases}/download/${tag}\n`,
      'SHA256SUMS',
      'sha256sum',
      'gh attestation verify',
      '--signer-workflow m7kni/brewmdm-linux-agent/.github/workflows/ci.yml',
      'sudo ' + install,
      'brewmdm enrol --server https://agent.example.test',
      'brewmdm status',
    ]) {
      assert.ok(script.indexOf(part) > index, part)
      index = script.indexOf(part)
    }
    assert.match(script, /systemd-ask-password/)
  }
  await page.getByRole('checkbox', { name: 'Select Workshop' }).check()
  mintMissing = true
  await button('Issue Linux token').click()
  await expect(page.getByText(/Could not confirm token creation/)).toBeVisible()
  await expect(page.getByText(/Linux enrolment is not configured/)).toHaveCount(
    0,
  )
  mintMissing = false
  const before = Date.now()
  await button('Issue Linux token').click()
  await expect(page.getByText(/Waiting for the machine/)).toBeVisible()
  const expiresAt = writes[0].expiresAt
  assert.ok(
    Date.parse(expiresAt) >= before + 3599000 &&
      Date.parse(expiresAt) <= Date.now() + 3600000,
  )
  assert.deepEqual(writes, [
    {
      platform: 'linux',
      targetGroupId: groupId,
      placement: null,
      endpointUpdateVariant: 'production',
      count: 1,
      maximumUses: 1,
      expiresAt,
    },
  ])
  assert.equal(await copy('Copy token'), capability)
  assert.ok(!(await copy('Copy commands')).includes(capability))
  assert.ok(!(await page.content()).includes(capability))
  assert.ok(!page.url().includes(capability))
  for (const [next, pattern] of [
    ['error', /Could not check/],
    ['reserved', /Enrolment in progress/],
    ['consumed', /Token used/],
    ['expired', /Token expired/],
    ['revoked', /Token revoked/],
  ]) {
    state = next
    await button('Check status').click()
    await expect(page.getByText(pattern)).toBeVisible()
    await expect(button('Copy token')).toHaveCount(0)
    if (next === 'consumed')
      await expect(
        page.getByRole('link', { name: 'Check all devices' }),
      ).toHaveAttribute('href', '/devices')
    if (next === 'expired' || next === 'consumed') {
      await button('Start again').click()
      await page.getByRole('checkbox', { name: 'Select Workshop' }).check()
      state = 'active'
      await button('Issue Linux token').click()
      await expect(button('Copy token')).toBeVisible()
    }
  }
  await expect(page.getByText(/already has an enrolment/)).toBeVisible()
  await expect(page.getByText(/Revoke device/)).toBeVisible()
  await expect(page.getByText(/Retire exact selection/)).toBeVisible()
})
