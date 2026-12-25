import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const configuredAt = '2026-10-14T12:00:00Z'
const bundleIdentifier = 'com.example.configured'
const groupId = '11111111-1111-4111-8111-111111111111'
const configurationsPath = '/api/v1/mdm/apps-catalogue/configurations'

let server
let browser
let origin

test.before(async () => {
  server = await createServer({
    server: { host: '127.0.0.1', port: 0, ws: false },
  })
  await server.listen()
  origin = `http://127.0.0.1:${server.httpServer.address().port}`
  browser = await chromium.launch({
    headless: true,
    ...browserLaunchOptions(),
  })
})

test.after(async () => {
  try {
    await browser?.close()
  } finally {
    await server?.close()
  }
})

async function withConfigurationsDrawer(run, state) {
  const context = await browser.newContext({ serviceWorkers: 'block' })
  try {
    const page = await context.newPage()
    await page.addInitScript((fixtureOrigin) => {
      if (window.location.origin !== fixtureOrigin) return
      document.cookie = '__Host-brewmdm-csrf=fixture-csrf; Path=/; Secure'
    }, origin)
    await page.route('**/*', (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (request.method() === 'POST' && url.pathname === configurationsPath) {
        const body = request.postDataJSON()
        if ('plist' in body) {
          const saved = {
            bundleIdentifier: body.bundleIdentifier,
            revision: body.expectedRevision + 1,
            createdAt: configuredAt,
          }
          state.configurations = [
            saved,
            ...state.configurations.filter(
              (item) => item.bundleIdentifier !== saved.bundleIdentifier,
            ),
          ]
          return route.fulfill({ json: saved })
        }
        if (body.assigned) {
          state.assigned = true
        } else {
          state.assigned = false
        }
        return route.fulfill({
          json: {
            id: body.targetId,
            targetKind: body.targetKind,
            targetId: body.targetId,
            assigned: body.assigned,
          },
        })
      }
      if (url.pathname === '/api/v1/mdm/apps-catalogue') {
        return route.fulfill({
          json: {
            status: 'no-library',
            asOf: configuredAt,
            libraries: [],
            iosApps: [],
          },
        })
      }
      if (url.pathname === '/api/v1/mdm/apps-catalogue/assignments') {
        return route.fulfill({ json: { asOf: configuredAt, items: [] } })
      }
      if (url.pathname === configurationsPath) {
        const bundle = url.searchParams.get('bundleIdentifier')
        const view = url.searchParams.get('view')
        if (bundle && view) {
          if (view === 'assignments') {
            return route.fulfill({
              json: {
                items: state.assigned
                  ? [
                      {
                        id: groupId,
                        targetId: groupId,
                        targetKind: 'group',
                        label: 'Fixture group',
                        state: 'assigned',
                        deliveryChannel: null,
                        desiredRevision: null,
                        acknowledgedRevision: null,
                      },
                    ]
                  : [],
              },
            })
          }
          if (view === 'groups') {
            return route.fulfill({
              json: {
                items: state.assigned
                  ? []
                  : [
                      {
                        id: groupId,
                        targetId: groupId,
                        targetKind: 'group',
                        label: 'Fixture group',
                        state: 'selectable',
                        deliveryChannel: null,
                        desiredRevision: null,
                        acknowledgedRevision: null,
                      },
                    ],
              },
            })
          }
          return route.fulfill({ json: { items: [] } })
        }
        return route.fulfill({
          json: { configurations: state.configurations },
        })
      }
      return route.fulfill({ status: 404 })
    })
    await page.goto(
      `${origin}/src/features/mdm-apps-catalogue/managed-app-provenance.fixture.html?theme=light&edit=yes`,
    )
    await page.getByRole('button', { name: 'App configurations' }).click()
    const drawer = page.getByRole('dialog', { name: 'App configurations' })
    await expect(drawer).toBeVisible()
    await run(page, drawer)
  } finally {
    await context.close()
  }
}

test(
  'AppConfigurations keeps the active target view button enabled and marks it with aria-current',
  { timeout: 60_000 },
  async () => {
    const state = {
      assigned: false,
      configurations: [
        { bundleIdentifier, revision: 1, createdAt: configuredAt },
      ],
    }
    await withConfigurationsDrawer(async (_page, drawer) => {
      await drawer
        .getByRole('button', { name: `Assignments for ${bundleIdentifier}` })
        .click()
      const views = [
        'Assignments',
        'Delivery status',
        'Choose a group',
        'Choose a device',
      ]
      const buttonFor = (name) =>
        drawer.getByRole('button', { name, exact: true })
      const expectActiveView = async (activeName) => {
        for (const name of views) {
          const button = buttonFor(name)
          await expect(button).toBeEnabled()
          if (name === activeName) {
            await expect(button).toHaveAttribute('aria-current', 'true')
          } else {
            await expect(button).not.toHaveAttribute('aria-current')
          }
        }
      }
      await expectActiveView('Assignments')
      for (const name of views.slice(1)) {
        await buttonFor(name).click()
        await expectActiveView(name)
        await expect(buttonFor(name)).toBeFocused()
      }
      await buttonFor('Assignments').click()
      await expectActiveView('Assignments')
      await expect(buttonFor('Assignments')).toBeFocused()
    }, state)
  },
)

test(
  'AppConfigurations moves focus to the new view when a sub-view replaces the focused control',
  { timeout: 60_000 },
  async () => {
    const state = {
      assigned: false,
      configurations: [
        { bundleIdentifier, revision: 1, createdAt: configuredAt },
      ],
    }
    await withConfigurationsDrawer(async (page, drawer) => {
      const expectFocusInsideDrawer = async () => {
        const inside = await drawer.evaluate(
          (element) =>
            document.activeElement !== document.body &&
            element.contains(document.activeElement),
        )
        assert.equal(inside, true)
      }

      await drawer.getByRole('button', { name: 'New configuration' }).click()
      await expect(drawer.getByLabel('Bundle identifier')).toBeFocused()

      await drawer.getByRole('button', { name: 'Back to list' }).click()
      await expectFocusInsideDrawer()

      const revise = drawer.getByRole('button', {
        name: `Revise ${bundleIdentifier}`,
      })
      await expect(revise).toBeEnabled()
      await revise.click()
      await expect(drawer.getByLabel('Configuration XML')).toBeFocused()

      await drawer
        .getByLabel('Configuration XML')
        .fill('<dict><key>mode</key><string>standard</string></dict>')
      await drawer.getByRole('button', { name: 'Save revision' }).click()
      await expect(
        drawer.getByText(`Saved revision 2 for ${bundleIdentifier}.`),
      ).toBeVisible()
      await expectFocusInsideDrawer()

      const assignmentsButton = drawer.getByRole('button', {
        name: `Assignments for ${bundleIdentifier}`,
      })
      await assignmentsButton.click()
      await expect(
        drawer.getByRole('heading', { name: bundleIdentifier }),
      ).toBeFocused()

      await drawer
        .getByRole('button', { name: 'Choose a group', exact: true })
        .click()
      await drawer.getByRole('button', { name: 'Assign Fixture group' }).click()
      await expect(
        drawer.getByRole('button', { name: 'Assignments', exact: true }),
      ).toBeFocused()

      await drawer
        .getByRole('button', { name: 'Back to configurations' })
        .click()
      await expect(
        drawer.getByRole('button', {
          name: `Assignments for ${bundleIdentifier}`,
        }),
      ).toBeFocused()
      await expect(page.locator('body')).not.toBeFocused()
    }, state)
  },
)

test(
  'AppConfigurations links XML format instructions as the Configuration XML accessible description',
  { timeout: 60_000 },
  async () => {
    const state = {
      assigned: false,
      configurations: [
        { bundleIdentifier, revision: 1, createdAt: configuredAt },
      ],
    }
    const instructions =
      /Values are write-only\. Paste an Apple XML plist or a dictionary starting with <dict>\. Template variables stay as written\./
    await withConfigurationsDrawer(async (_page, drawer) => {
      await drawer.getByRole('button', { name: 'New configuration' }).click()
      await expect(
        drawer.getByLabel('Configuration XML'),
      ).toHaveAccessibleDescription(instructions)

      await drawer.getByRole('button', { name: 'Back to list' }).click()
      const revise = drawer.getByRole('button', {
        name: `Revise ${bundleIdentifier}`,
      })
      await expect(revise).toBeEnabled()
      await revise.click()
      await expect(
        drawer.getByLabel('Configuration XML'),
      ).toHaveAccessibleDescription(instructions)
    }, state)
  },
)
