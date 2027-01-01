import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'
import { consoleAnswer } from '../../test/fixtures/console-walk-api.mjs'

const anonymousSession = {
  absoluteExpiresAt: null,
  authenticated: false,
  capabilities: [],
  displayName: null,
  idleExpiresAt: null,
  role: null,
  ownerAuthority: false,
  scope: null,
  userId: null,
}

const operatorSession = {
  ...anonymousSession,
  absoluteExpiresAt: '2099-01-01T02:00:00Z',
  authenticated: true,
  displayName: 'Fixture operator',
  idleExpiresAt: '2099-01-01T01:00:00Z',
  role: 'operator',
  ownerAuthority: false,
  scope: 'general',
  userId: '11111111-1111-4111-8111-111111111111',
}

function operatorMenu(root) {
  return root.locator('summary').filter({
    has: root.page().getByText('Fixture operator', { exact: true }),
  })
}

function displayDensity(root, choice) {
  return root
    .getByRole('group', { name: 'Display density', exact: true })
    .getByRole('button', { name: choice, exact: true })
}

test(
  'an authenticated session renders a user menu instead of a Sign in heading in the sidebar',
  { timeout: 60_000 },
  async () => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0 },
    })
    let browser
    try {
      await server.listen()
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const page = await browser.newPage({
        viewport: { width: 1280, height: 900 },
      })
      const url = `http://127.0.0.1:${server.httpServer.address().port}`
      let session = {
        ...operatorSession,
        displayName: `SSO: ${operatorSession.displayName}`,
      }
      await page.route('**/api/v1/**', async (route) => {
        switch (new URL(route.request().url()).pathname) {
          case '/api/v1/session':
            return route.fulfill({ json: session })
          case '/api/v1/session/refresh':
            assert.equal(route.request().method(), 'POST')
            return route.fulfill({ json: { session } })
          case '/api/v1/session/logout':
            assert.equal(route.request().method(), 'POST')
            session = anonymousSession
            return route.fulfill({ json: { status: 'logged-out' } })
          default:
            return route.fulfill({ status: 503, json: {} })
        }
      })
      await page.goto(url)

      const footer = page.locator('[data-slot="app-shell-sidebar-footer"]')
      const menu = footer.locator('summary')
      const caret = menu.locator('svg[aria-hidden="true"]')
      await expect(
        menu.getByText(operatorSession.displayName, { exact: true }),
      ).toBeVisible()
      await expect(menu.getByText('Operator', { exact: true })).toBeVisible()
      await expect(caret).toBeVisible()
      await expect(
        footer.getByRole('heading', { name: 'Sign in', exact: true }),
      ).toHaveCount(0)
      await expect(footer.getByText('Sign in', { exact: true })).toHaveCount(0)
      await expect(footer.getByText('Access', { exact: true })).toHaveCount(0)
      await expect(
        footer.getByRole('heading', { name: 'Appearance', exact: true }),
      ).not.toBeVisible()
      await caret.click()
      const appearance = footer.getByRole('group', {
        name: 'Appearance preference',
      })
      await appearance
        .getByRole('button', { name: 'Dark', exact: true })
        .click()
      await expect(page.locator('html')).toHaveAttribute(
        'data-appearance',
        'dark',
      )
      await expect(displayDensity(footer, 'Compact')).toHaveAttribute(
        'aria-pressed',
        'true',
      )
      await displayDensity(footer, 'Comfortable').click()
      await expect(page.locator('html')).toHaveAttribute(
        'data-density',
        'comfortable',
      )
      session = { ...operatorSession, displayName: null }
      await footer.getByRole('button', { name: 'Refresh session' }).click()
      await expect(
        footer.getByText('Your session was refreshed.'),
      ).toBeVisible()
      await expect(menu).toHaveText('Operator')

      await page.setViewportSize({ width: 390, height: 844 })
      await page.getByRole('button', { name: 'Open navigation' }).click()
      const drawer = page.getByRole('dialog', { name: 'BrewMDM navigation' })
      const mobileMenu = drawer.locator('summary')
      await expect(mobileMenu).toHaveText('Operator')
      await mobileMenu.locator('svg[aria-hidden="true"]').click()
      await expect(
        drawer.getByRole('button', { name: 'Dark', exact: true }),
      ).toHaveAttribute('aria-pressed', 'true')
      await expect(displayDensity(drawer, 'Comfortable')).toHaveAttribute(
        'aria-pressed',
        'true',
      )
      await drawer
        .getByRole('button', { name: 'Sign out', exact: true })
        .click()

      assert.equal(session, anonymousSession)
      await expect(
        page.getByRole('heading', { name: 'Sign in', exact: true }),
      ).toBeVisible()
      await expect(
        page.getByRole('status').filter({ hasText: 'You are signed out.' }),
      ).toBeVisible()
      await expect(footer).toHaveCount(0)
      await expect(page.locator('html[data-density]')).toHaveCount(0)
    } finally {
      await browser?.close()
      await server.close()
    }
  },
)

test(
  'display density follows the operator across tabs and survives unavailable browser storage',
  { timeout: 60_000 },
  async () => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0 },
    })
    let browser
    try {
      await server.listen()
      const url = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({
        viewport: { width: 1280, height: 900 },
        serviceWorkers: 'block',
      })
      const first = await context.newPage()
      const second = await context.newPage()
      const reader = { ...operatorSession, capabilities: ['fleet.read'] }
      let secondSession = reader
      const writes = []
      await context.route('**/api/v1/**', async (route) => {
        const request = route.request()
        const url = new URL(request.url())
        const path = url.pathname
        if (request.method() !== 'GET') writes.push(path)
        if (path === '/api/v1/session')
          return route.fulfill({
            headers: {
              'Set-Cookie':
                '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
            },
            json: request.frame().page() === first ? reader : secondSession,
          })
        const json = consoleAnswer(path, url)
        return json === undefined
          ? route.fulfill({ status: 503, json: {} })
          : route.fulfill({ json })
      })

      const openProfile = async (tab) => {
        const footer = tab.locator('[data-slot="app-shell-sidebar-footer"]')
        await operatorMenu(footer).click()
        return footer
      }
      const expectDensity = (tab, density) =>
        expect(tab.locator('html')).toHaveAttribute('data-density', density)

      await first.goto(url + '/devices')
      let profile = await openProfile(first)
      const deviceRow = first
        .getByRole('table', { name: 'All devices', exact: true })
        .getByRole('row')
        .filter({ has: first.getByRole('link', { name: 'Lab Mac' }) })
      await expect(deviceRow).toBeVisible()
      const rowHeight = () =>
        deviceRow.evaluate((row) => row.getBoundingClientRect().height)
      const compactHeight = await rowHeight()
      await displayDensity(profile, 'Comfortable').click()
      await expectDensity(first, 'comfortable')
      await expect.poll(rowHeight).toBeGreaterThan(compactHeight)
      await first.reload()
      profile = await openProfile(first)
      await expect(displayDensity(profile, 'Comfortable')).toHaveAttribute(
        'aria-pressed',
        'true',
      )
      await second.goto(url)
      await expectDensity(second, 'comfortable')
      await displayDensity(profile, 'Compact').click()
      await expectDensity(second, 'compact')
      await displayDensity(profile, 'Comfortable').click()
      await expectDensity(second, 'comfortable')

      secondSession = {
        ...reader,
        userId: '22222222-2222-4222-8222-222222222222',
      }
      await second.reload()
      let secondProfile = await openProfile(second)
      await expectDensity(second, 'compact')
      await displayDensity(secondProfile, 'Comfortable').click()
      await displayDensity(secondProfile, 'Compact').click()
      await expectDensity(second, 'compact')
      await first.reload()
      await expectDensity(first, 'comfortable')

      const key = `brewmdm.console.density.v1:${operatorSession.userId}`
      await second.evaluate(
        (name) => localStorage.setItem(name, 'invalid'),
        key,
      )
      await expectDensity(first, 'compact')

      await second.addInitScript(() => {
        Object.defineProperty(window, 'localStorage', {
          get() {
            throw new DOMException('Storage is blocked', 'SecurityError')
          },
        })
      })
      await second.reload()
      secondProfile = await openProfile(second)
      await expectDensity(second, 'compact')
      await displayDensity(secondProfile, 'Comfortable').click()
      await expectDensity(second, 'comfortable')
      await expect(
        secondProfile.getByRole('status').filter({
          hasText: 'This browser could not save your spacing',
        }),
      ).toBeVisible()
      assert.deepEqual(writes, [], 'changing density used only browser storage')
    } finally {
      await browser?.close()
      await server.close()
    }
  },
)

// The same comparator covers the offer, the exact observed deadline, and expiry.
async function expectAccountElevation(menu, deadline = null) {
  const elevate = menu.getByRole('button', { name: 'Elevate', exact: true })
  const status = menu.getByTestId('account-elevation-status')
  if (deadline === null) {
    await expect(elevate).toBeVisible()
    await expect(status).toHaveCount(0)
  } else {
    await expect(status).toBeVisible()
    await expect(status.locator('time')).toHaveAttribute('datetime', deadline)
    await expect(elevate).toHaveCount(0)
  }
}

async function withElevationConsole(run) {
  const server = await createServer({ server: { host: '127.0.0.1', port: 0 } })
  let browser
  try {
    await server.listen()
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    const page = await browser.newPage({
      viewport: { width: 1280, height: 900 },
    })
    await page.clock.install({ time: new Date('2030-01-01T00:00:00Z') })
    await page.addInitScript((fixtureOrigin) => {
      if (window.location.origin !== fixtureOrigin) return
      document.cookie =
        '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict'
      window.popupBlocked = false
      window.open = () => {
        if (window.popupBlocked) return null
        const popup = {
          closed: false,
          location: { href: 'about:blank' },
          close() {
            popup.closed = true
          },
        }
        window.fixturePopup = popup
        return popup
      }
    }, origin)
    const state = {
      starts: [],
      cancels: [],
      writes: [],
      windowSeconds: 30,
      deadline: null,
      statusUnavailable: false,
      cancellation: 'cancelled',
    }
    let policy = { jitEnabled: false, revision: 1 }
    const oidcSession = {
      ...operatorSession,
      role: 'owner',
      ownerAuthority: true,
      capabilities: ['access.read', 'access.mutate'],
    }
    await page.route('**/api/v1/**', async (route) => {
      const request = route.request()
      const path = new URL(request.url()).pathname
      switch (path) {
        case '/api/v1/session':
          return route.fulfill({ json: oidcSession })
        case '/api/v1/oidc/connection':
          return route.fulfill({ json: { connection: null } })
        case '/api/v1/oidc/admission':
          if (request.method() === 'GET') return route.fulfill({ json: policy })
          state.writes.push(request.postDataJSON())
          if (state.deadline === null)
            return route.fulfill({
              status: 403,
              json: { error: 'step-up-required' },
            })
          policy = {
            jitEnabled: request.postDataJSON().jitEnabled,
            revision: policy.revision + 1,
          }
          return route.fulfill({ json: policy })
        case '/api/v1/session/step-up':
          assert.equal(request.headers()['x-csrf-token'], 'fixture')
          return state.statusUnavailable
            ? route.fulfill({ status: 503, json: {} })
            : route.fulfill({
                json: {
                  method: 'identity-provider',
                  elevatedUntil: state.deadline,
                  windowSeconds: state.windowSeconds,
                },
              })
        case '/api/v1/session/step-up/identity-provider/start': {
          const nonce = request.postDataJSON().returnNonce
          const attemptRef = `33333333-3333-4333-8333-${String(state.starts.length + 1).padStart(12, '0')}`
          state.starts.push({ nonce, attemptRef })
          return route.fulfill({
            json: {
              attemptRef,
              authorizationUrl: 'https://idp.example.test/authorize',
            },
          })
        }
        case '/api/v1/session/step-up/identity-provider/cancel':
          state.cancels.push(request.postDataJSON().attemptRef)
          return route.fulfill({ json: { outcome: state.cancellation } })
        default:
          if (request.method() !== 'GET') state.writes.push(path)
          return route.fulfill({ status: 503, json: {} })
      }
    })
    const url = `${origin}/settings/authentication`
    await page.goto(url)
    const footer = page.locator('[data-slot="app-shell-sidebar-footer"]')
    const menu = operatorMenu(footer)
    const prompt = page.getByRole('dialog', {
      name: 'Confirm with your identity provider',
      exact: true,
    })
    const elevate = footer.getByRole('button', { name: 'Elevate', exact: true })
    const confirm = prompt.getByRole('button', {
      name: 'Continue to identity provider',
      exact: true,
    })
    const retry = prompt.getByRole('button', { name: 'Try again', exact: true })
    const cancel = prompt.getByRole('button', { name: 'Cancel', exact: true })
    const result = async (outcome, attempt) => {
      await page.waitForFunction(
        () =>
          window.fixturePopup?.location.href ===
            'https://idp.example.test/authorize' && !window.fixturePopup.closed,
      )
      const { nonce } = attempt ?? state.starts.at(-1)
      await page.evaluate(
        ({ outcome, nonce }) => {
          const channel = new BroadcastChannel('brewmdm-step-up')
          channel.postMessage({
            type: 'brewmdm-step-up',
            result: outcome,
            nonce,
          })
          channel.close()
        },
        { outcome, nonce },
      )
    }
    const deadline = () =>
      page.evaluate(
        (seconds) => new Date(Date.now() + seconds * 1000).toISOString(),
        state.windowSeconds,
      )
    await run({
      page,
      url,
      footer,
      menu,
      prompt,
      elevate,
      confirm,
      retry,
      cancel,
      state,
      result,
      deadline,
    })
  } finally {
    try {
      await browser?.close()
    } finally {
      await server.close()
    }
  }
}

test(
  'the authenticated user menu starts on-demand confirmation and restores Elevate at expiry',
  { timeout: 60_000 },
  async () => {
    await withElevationConsole(
      async ({
        page,
        url,
        footer,
        menu,
        prompt,
        elevate,
        confirm,
        cancel,
        state,
        result,
        deadline,
      }) => {
        const jit = page.getByLabel('Allow just-in-time access as Auditor')
        await jit.check()
        await page.getByLabel(/identity provider already restricts/u).check()
        await menu.click()
        await expectAccountElevation(footer)
        await elevate.click()
        await confirm.click()

        const until = await deadline()
        state.deadline = until
        await result('confirmed')
        await expect(prompt).toBeHidden()
        await expectAccountElevation(footer, until)
        await expect(page).toHaveURL(url)
        await expect(jit).toBeChecked()
        assert.deepEqual(
          state.writes,
          [],
          'opening Elevate did not submit the dirty form',
        )
        const save = page.getByRole('button', {
          name: 'Save setting',
          exact: true,
        })
        await save.click()
        await expect(
          page.getByText('Sign-in admission setting saved and audited.', {
            exact: true,
          }),
        ).toBeVisible()
        assert.equal(state.starts.length, 1)
        assert.equal(state.writes.length, 1)

        // Saving outside the account menu dismisses it. Reopen it while
        // elevation is current to check the transition at expiry.
        await expect(menu.locator('..')).toHaveJSProperty('open', false)
        await menu.click()
        await expectAccountElevation(footer, until)
        state.deadline = null
        await page.clock.fastForward((state.windowSeconds + 1) * 1000)
        await expectAccountElevation(footer)
        await jit.uncheck()
        await save.click()
        await expect(prompt).toBeVisible()
        await cancel.click()
        assert.equal(state.starts.length, 1)
        assert.equal(
          state.writes.length,
          2,
          'the now-refused write was not replayed',
        )

        await page.setViewportSize({ width: 390, height: 844 })
        await page.getByRole('button', { name: 'Open navigation' }).click()
        const drawer = page.getByRole('dialog', { name: 'BrewMDM navigation' })
        await operatorMenu(drawer).click()
        await expectAccountElevation(drawer)
      },
    )
  },
)

test(
  'on-demand confirmation distinguishes refusal, timeout and dismissal and can recheck uncertain status',
  { timeout: 60_000 },
  async () => {
    await withElevationConsole(
      async ({
        page,
        footer,
        menu,
        prompt,
        elevate,
        confirm,
        retry,
        cancel,
        state,
        result,
        deadline,
      }) => {
        await menu.click()
        await expectAccountElevation(footer)
        await elevate.click()
        await page.evaluate(() => {
          window.popupBlocked = true
        })
        await confirm.click()
        await expect(prompt.getByRole('alert')).toContainText(/allow pop-ups/iu)
        await expect(retry).toBeEnabled()
        assert.deepEqual(state.starts, [])
        assert.deepEqual(state.cancels, [])

        await page.evaluate(() => {
          window.popupBlocked = false
        })
        await retry.click()
        await result('auth-time-missing')
        await expect(prompt.getByRole('alert')).toContainText('auth_time')
        await retry.click()
        await expect.poll(() => state.starts.length).toBe(2)
        await result('confirmed', state.starts[0])
        await expect(
          prompt.getByRole('button', {
            name: /waiting for your identity provider/iu,
          }),
        ).toBeVisible()
        await expect
          .poll(() => state.cancels[0])
          .toBe(state.starts[0].attemptRef)

        state.statusUnavailable = true
        state.cancellation = 'already-settled'
        await page.clock.fastForward((state.windowSeconds + 1) * 1000)
        await expect(prompt.getByRole('alert')).toContainText(
          /sign-in window timed out/iu,
        )
        await expect(
          prompt.getByRole('status').filter({ hasText: 'already decided' }),
        ).toBeVisible()
        await expect(retry).toBeEnabled()
        assert.equal(state.cancels[1], state.starts[1].attemptRef)
        await cancel.click()
        await expect(prompt).toBeHidden()
        await expect(
          footer.getByText('Sign-in confirmation dismissed.', { exact: true }),
        ).toBeVisible()
        await expect(elevate).toHaveCount(0)
        const retryStatus = footer.getByRole('button', {
          name: 'Retry status',
          exact: true,
        })
        await expect(retryStatus).toBeVisible()

        const until = await deadline()
        state.statusUnavailable = false
        state.deadline = until
        await retryStatus.click()
        await expectAccountElevation(footer, until)
        assert.equal(
          state.starts.length,
          2,
          'Retry status did not start another ceremony',
        )
        assert.deepEqual(state.writes, [])
      },
    )
  },
)

test(
  'the authenticated sidebar reports the release served by this origin',
  { timeout: 60_000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0 },
    })
    let browser
    try {
      await server.listen()
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const page = await browser.newPage({
        viewport: { width: 1280, height: 900 },
      })
      const url = `http://127.0.0.1:${server.httpServer.address().port}`
      const commitSha = 'a1b2c3d' + 'e'.repeat(33)
      const cases = [
        {
          name: 'release label takes precedence over the commit',
          body: { version: '2.4.1', commitSha },
          label: '2.4.1',
          title: commitSha,
          helpVersion: '2.4.1',
        },
        {
          name: 'an unstamped release has a version but no build',
          body: { version: '2.4.1' },
          label: '2.4.1',
          helpVersion: '2.4.1',
        },
        {
          name: 'commit is shortened when no release label is set',
          body: { commitSha },
          label: 'a1b2c3d',
          title: commitSha,
        },
        {
          name: 'a development placeholder is not a release or commit',
          body: { version: 'unstable', commitSha: 'unknown' },
          label: 'Release unavailable',
        },
        {
          name: 'a failed read does not invent release metadata',
          status: 503,
          body: {},
          label: 'Release unavailable',
        },
      ]
      for (const sample of cases) {
        await t.test(sample.name, async () => {
          await page.route('**/api/v1/**', async (route) => {
            switch (new URL(route.request().url()).pathname) {
              case '/api/v1/session':
                return route.fulfill({ json: operatorSession })
              case '/api/v1/system/info':
                return route.fulfill({
                  status: sample.status,
                  json: sample.body,
                })
              default:
                return route.fulfill({ status: 503, json: {} })
            }
          })
          try {
            await page.goto(url)
            const footer = page.locator(
              '[data-slot="app-shell-sidebar-footer"]',
            )
            const release = footer.getByText(sample.label, { exact: true })
            await expect(release).toBeVisible()
            if (sample.title)
              await expect(release).toHaveAttribute('title', sample.title)
            else await expect(release).not.toHaveAttribute('title')

            const trigger = page.getByRole('button', {
              name: 'Help',
              exact: true,
            })
            await expect(trigger).toBeVisible()
            await trigger.click()
            const help = page.getByRole('dialog', { name: 'Help' })
            await expect(
              help.getByRole('link', { name: 'Documentation' }),
            ).toHaveAttribute('href', 'https://docs.brewmdm.app/')
            const reference = help.getByRole('link', { name: 'API reference' })
            await expect(reference).toHaveAttribute(
              'href',
              '/api/v1/openapi.json',
            )
            await expect(reference).toHaveAttribute('target', '_blank')
            if (sample.helpVersion)
              await expect(
                help.getByText(sample.helpVersion, { exact: true }),
              ).toBeVisible()
            else if (!sample.title)
              await expect(help.getByText('Release unavailable')).toBeVisible()
            if (sample.title)
              await expect(
                help.getByText(sample.title, { exact: true }),
              ).toBeVisible()
            else await expect(help.getByText(/^Build:/u)).toHaveCount(0)
            if (!sample.helpVersion)
              await expect(help.getByText(/^Version:/u)).toHaveCount(0)
            await page.keyboard.press('Escape')
            await expect(help).not.toBeVisible()
          } finally {
            await page.unrouteAll({ behavior: 'wait' })
          }
        })
      }
    } finally {
      await browser?.close()
      await server.close()
    }
  },
)
