import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'

test(
  'every tabbed page reads title, tabs, then actions, with the tabs level',
  { timeout: 600_000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => server.close())
    await server.listen()
    const { consoleRoutes } = await server.ssrLoadModule(
      '/src/app/route-manifest.ts',
    )
    const paths = consoleRoutes
      .filter((route) => route.navigation && route.tab !== null)
      .map((route) => route.path)
    const browser = await chromium.launch(browserLaunchOptions())
    t.after(() => browser.close())
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const page = await browser.newPage({ serviceWorkers: 'block' })
    await page.route('**/*', (route) => {
      const url = new URL(route.request().url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (url.pathname !== '/api/v1/session') {
        return route.fulfill({ status: 503, json: {} })
      }
      return route.fulfill({
        json: {
          authenticated: true,
          userId: '11111111-1111-4111-8111-111111111111',
          displayName: 'Fixture operator',
          role: 'owner',
          ownerAuthority: true,
          scope: 'general',
          capabilities: [
            ...new Set(consoleRoutes.flatMap((r) => r.capability ?? [])),
          ],
          idleExpiresAt: '2099-12-10T12:00:00Z',
          absoluteExpiresAt: '2099-12-10T12:00:00Z',
        },
      })
    })
    const tabs = page.locator('.console-navigation__tabs')

    for (const width of [1440, 768, 375]) {
      await t.test(`at ${width} px`, async () => {
        await page.setViewportSize({ width, height: 900 })
        const tops = new Map()
        const faults = []
        await page.goto(`${origin}${paths[0]}`)
        for (const path of paths) {
          // Navigating inside the app, as moving between tabs does.
          await page.evaluate((to) => {
            history.pushState(null, '', to)
            dispatchEvent(new PopStateEvent('popstate'))
          }, path)
          await expect(
            tabs.locator(`a[aria-current="page"][href="${path}"]`),
          ).toBeVisible({ timeout: 20_000 })
          await page.waitForTimeout(250)
          const layout = await page.evaluate(() => {
            const box = (node) => node?.getBoundingClientRect()
            const nav = document.querySelector('.console-navigation__tabs')
            const title = document.querySelector('h1')
            const description = document.querySelector(
              '.console-v2-shell__section-heading .console-page-header__description',
            )
            const actions = [
              ...document.querySelectorAll('.console-page-header__actions'),
            ].map((node) => box(node).top)
            return {
              headings: document.querySelectorAll('h1').length,
              sideways:
                document.querySelector('main').scrollWidth -
                document.querySelector('main').clientWidth,
              titleBottom: box(title)?.bottom,
              tabsTop: box(nav).top,
              tabsBottom: box(nav).bottom,
              actions,
              cut:
                description !== null &&
                (description.scrollHeight > description.clientHeight + 1 ||
                  description.scrollWidth > description.clientWidth + 1),
            }
          })
          tops.set(path, Math.round(layout.tabsTop))
          if (layout.headings !== 1) faults.push(`${path}: headings`)
          if (layout.titleBottom > layout.tabsTop) {
            faults.push(`${path}: title below tabs`)
          }
          if (layout.actions.some((top) => top < layout.tabsBottom - 1)) {
            faults.push(`${path}: actions above tabs`)
          }
          if (layout.sideways > 0) {
            faults.push(`${path}: scrolls sideways by ${layout.sideways} px`)
          }
          if (width === 1440 && layout.cut) {
            faults.push(`${path}: description cut`)
          }
        }
        const level = tops.get(paths[0])
        for (const [path, top] of tops) {
          if (top !== level)
            faults.push(`${path}: tabs at ${top}, not ${level}`)
        }
        assert.deepEqual(faults, [])
      })
    }
  },
)
