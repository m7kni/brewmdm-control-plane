import assert from 'node:assert/strict'
import test from 'node:test'
import { expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'

export function testPageOrder(chromium, width) {
  test(
    `at ${width} px every destination has one title, a stable rail or labelled picker, then actions`,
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
      const { operatorHome } = await server.ssrLoadModule(
        '/src/app/operator-navigation.ts',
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
      const narrow = width < 896
      const tabs = page.locator(
        narrow ? '.console-navigation__picker' : '.console-navigation__tabs',
      )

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
        if (narrow) {
          // The patch shortcut immediately hands off to the filtered report.
          if (path === '/software/patch-report') {
            await expect(page).toHaveURL(
              origin + '/activity/reports?type=title-patch',
            )
          }
          const route = consoleRoutes.find(
            (item) =>
              item.path ===
              (path === '/software/patch-report' ? '/activity/reports' : path),
          )
          const picker = tabs.getByRole('button')
          const { section, task } = operatorHome(route)
          const label = task.pages[0] === route.id ? task.title : route.label
          await expect(picker).toHaveText(section + label, {
            timeout: 20_000,
          })
          await picker.click()
          await expect(
            page.getByRole('menuitem', { name: label, exact: true }),
          ).toHaveAttribute('href', route.path)
          if (route.id === 'packages')
            await expect(
              page.getByRole('menuitem', { name: 'Updates', exact: true }),
            ).toHaveAttribute('href', '/software/patch-report')
          await page.keyboard.press('Escape')
        } else {
          await expect(
            tabs.locator('a[aria-current="page"][href="' + path + '"]'),
          ).toBeVisible({ timeout: 20_000 })
        }
        await page.waitForTimeout(250)
        const layout = await page.evaluate(() => {
          const box = (node) => node?.getBoundingClientRect()
          const nav = document.querySelector(
            window.innerWidth < 896
              ? '.console-navigation__picker'
              : '.console-navigation__tabs',
          )
          const title = document.querySelector('h1')
          const description = document.querySelector(
            '.console-v2-shell__section-heading .console-page-header__description',
          )
          const actions = [
            ...document.querySelectorAll('.console-page-header__actions'),
          ].map((node) => ({
            top: box(node).top,
            left: box(node).left,
            inline: node.closest('.console-page-header') !== null,
          }))
          return {
            headings: document.querySelectorAll('h1').length,
            sideways:
              document.querySelector('main').scrollWidth -
              document.querySelector('main').clientWidth,
            titleTop: box(title)?.top,
            titleBottom: box(title)?.bottom,
            titleRight: box(title)?.right,
            tabsTop: box(nav).top,
            navRight: box(nav).right,
            mainLeft: box(document.querySelector('main')).left,
            navOverflow: nav.scrollWidth - nav.clientWidth,
            tabsBottom: box(nav).bottom,
            actions,
            cut:
              description !== null &&
              (description.scrollHeight > description.clientHeight + 1 ||
                description.scrollWidth > description.clientWidth + 1),
          }
        })
        if (narrow) tops.set(path, Math.round(layout.tabsTop))
        if (!narrow && layout.navRight > layout.mainLeft)
          faults.push(path + ' rail overlaps content')
        if (layout.navOverflow > 0) faults.push(path + ' navigation clipped')
        if (layout.headings !== 1) faults.push(`${path}: headings`)
        if (narrow && layout.titleTop < layout.tabsBottom - 1) {
          faults.push(`${path}: picker overlaps title`)
        }
        if (
          layout.actions.some(
            ({ top, left, inline }) =>
              top < layout.titleBottom - 1 &&
              (!inline ||
                left < layout.titleRight ||
                top < layout.titleTop - 8),
          )
        ) {
          faults.push(`${path}: actions above the title`)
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
        if (top !== level) faults.push(`${path}: tabs at ${top}, not ${level}`)
      }
      assert.deepEqual(faults, [])
    },
  )
}
