import assert from 'node:assert/strict'
import test from 'node:test'
import { expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'
import { consoleAnswer } from './console-walk-api.mjs'

// Walks the console from the home page by clicking links only, so a route that
// no link reaches fails here by name.
export function testRouteWalk(chromium, group) {
  // Use the complement so new sections join the walk automatically.
  const inGroup = ({ section }) =>
    (['Devices', 'Enrolment', 'Settings'].includes(section)
      ? 'devices and settings'
      : 'other sections') === group
  test(
    `${group}: every console route is reached by links, with one title and no error, in both themes`,
    { timeout: 420_000 },
    async (t) => {
      const server = await createServer({
        server: { host: '127.0.0.1', port: 0, ws: false },
      })
      t.after(() => server.close())
      await server.listen()
      const { consoleRoutes, consoleRouteForPath } = await server.ssrLoadModule(
        '/src/app/route-manifest.ts',
      )
      const targets = consoleRoutes.filter(inGroup)
      assert.ok(targets.length > 0)
      const browser = await chromium.launch(browserLaunchOptions())
      t.after(() => browser.close())
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      const page = await browser.newPage({
        serviceWorkers: 'block',
        viewport: { width: 1440, height: 900 },
        colorScheme: 'light',
        reducedMotion: 'reduce',
      })
      const session = {
        authenticated: true,
        userId: '33333333-3333-4333-8333-333333333333',
        displayName: 'Fixture operator',
        role: 'owner',
        ownerAuthority: true,
        scope: 'general',
        capabilities: [
          ...new Set(consoleRoutes.flatMap((route) => route.capability ?? [])),
        ],
        idleExpiresAt: '2099-12-10T12:00:00Z',
        absoluteExpiresAt: '2099-12-10T12:00:00Z',
      }
      const open = new Set()
      page.on('request', (request) => open.add(request))
      page.on('requestfinished', (request) => open.delete(request))
      page.on('requestfailed', (request) => open.delete(request))
      await page.route('**/*', (route) => {
        const url = new URL(route.request().url())
        if (url.origin !== origin) return route.abort()
        if (url.pathname === '/healthz')
          return route.fulfill({ json: { status: 'ok' } })
        if (url.pathname === '/readyz')
          return route.fulfill({ json: { status: 'ready' } })
        if (!url.pathname.startsWith('/api/')) return route.continue()
        if (url.pathname === '/api/v1/session')
          return route.fulfill({
            headers: {
              'Set-Cookie':
                '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
            },
            json: session,
          })
        const answer = consoleAnswer(url.pathname, url)
        // An unanswered read shows on the page as the error state this test refuses.
        return answer === undefined
          ? route.fulfill({ status: 503, json: {} })
          : route.fulfill({ json: answer })
      })
      const settle = async () => {
        for (let quiet = 0, i = 0; quiet < 3 && i < 200; i++) {
          await page.waitForTimeout(40)
          quiet =
            open.size === 0 &&
            (await page.locator('.ui-data-loading').count()) === 0
              ? quiet + 1
              : 0
        }
      }

      const visibleLinks = () =>
        page.evaluate(() =>
          [...document.querySelectorAll('a[href]')]
            .filter(
              (a) =>
                a.checkVisibility() ||
                a
                  .closest('details.fleet-tools, details.dashboard-breakdowns')
                  ?.checkVisibility(),
            )
            .map((a) => ({
              href: a.getAttribute('href'),
              text: a.textContent.trim().replace(/\s+/g, ' ').slice(0, 60),
              // The rail's plain anchors load the whole app again.
              reloads: a.closest('[aria-label="Sections"]') !== null,
            })),
        )
      // Menus whose links are on the page only while they are open.
      const menus = {
        Actions: {
          button: () =>
            page.locator('#console-content button[aria-haspopup="dialog"]', {
              hasText: /^Actions$/,
            }),
          content: () => page.locator('[role=dialog], [role=menu]'),
          link: (href) =>
            page
              .locator('[role=dialog], [role=menu]')
              .locator(`a[href="${href}"]`),
        },
      }
      const openMenu = async (name) => {
        await menus[name].button().click()
        await expect(menus[name].content()).toBeVisible()
        await settle()
      }
      const closeMenu = async (name) => {
        await page.keyboard.press('Escape')
        await expect(menus[name].content()).toHaveCount(0)
        await expect(page.locator('[data-base-ui-inert]')).toHaveCount(0)
      }

      const faults = []
      const reached = new Map()
      const checkedRoutes = new Set()
      const opened = new Set()
      const visited = new Set()
      const queue = []
      // Some links cross sections. Keep those paths available as a last resort.
      const detours = []
      // A tab of a record is not a route of its own. It is opened only to look for
      // links, when a route is still unreached.
      const tabs = []
      // One checked visit for each route, and for each family of library record.
      const visitKey = (route, url) =>
        [
          route.id,
          route.id === 'settings-directory'
            ? (url.searchParams.get('area') ?? '')
            : '',
          route.path.includes(':family') ? url.pathname.split('/')[3] : '',
        ].join(' ')

      const check = async (name) => {
        for (const theme of ['dark', 'light']) {
          await page.emulateMedia({ colorScheme: theme })
          await expect(page.locator('html')).toHaveAttribute(
            'data-theme',
            theme,
          )
          const { titles, errors } = await page.evaluate(() => {
            const shown = (selector) =>
              [...document.querySelectorAll(selector)]
                .filter((n) => n.getClientRects().length)
                .map((n) => n.textContent.slice(0, 200))
            return { titles: shown('h1'), errors: shown('[role=alert]') }
          })
          if (titles.length !== 1 || errors.length)
            faults.push(
              `${name} (${theme}): titles ${JSON.stringify(titles)}, errors ${JSON.stringify(errors)}`,
            )
        }
      }

      // Four links redirect. Check the destination of the real click before
      // counting the link, rather than counting its landing page a second time.
      const checkLanding = (id, path, url, route) => {
        if (id === 'patch-report') {
          assert.equal(route.id, 'reports')
          assert.equal(url.searchParams.get('type'), 'title-patch')
        } else if (id === 'mdm-posture-device') {
          const link = new URL(path.at(-1).href, origin)
          const agent = link.searchParams.get('source') === 'agent'
          const record = agent ? '/devices' : '/devices/enrolments'
          assert.equal(
            url.pathname,
            `${record}/${link.pathname.split('/').at(-1)}`,
          )
          assert.equal(url.searchParams.get('tab'), 'compliance')
        } else if (
          id === 'fleet-device-effective-policy' ||
          id === 'fleet-device-effective-configuration'
        ) {
          const link = new URL(path.at(-1).href, origin)
          assert.equal(
            url.pathname,
            link.pathname.slice(0, link.pathname.lastIndexOf('/')),
          )
          assert.equal(url.searchParams.get('tab'), 'configuration')
          assert.equal(url.hash, `#${link.pathname.split('/').at(-1)}`)
        } else {
          assert.equal(route.id, id)
        }
      }

      const collect = async (path, checked, id) => {
        await settle()
        const url = new URL(page.url())
        const route = consoleRouteForPath(url.pathname)
        if (checked) {
          checkLanding(id, path, url, route)
          await check(`${id} ${url.pathname}${url.search}`)
          checkedRoutes.add(id)
        }
        const links = await visibleLinks()
        // A collapsed task is an offered path only if the operator has its
        // disclosure. Follow each path by opening the task before clicking.
        const controls = await page
          .locator(
            '.console-navigation__task button[aria-expanded="false"]:visible',
          )
          .evaluateAll((nodes) =>
            nodes.map((node) => node.getAttribute('aria-controls')),
          )
        for (const target of controls) {
          const button = page.locator('button[aria-controls="' + target + '"]')
          await button.click()
          await expect(button).toHaveAttribute('aria-expanded', 'true')
          const children = await page
            .locator('[id="' + target + '"] a[href]:visible')
            .evaluateAll((nodes) =>
              nodes.map((link) => ({
                href: link.getAttribute('href'),
                text: link.textContent.trim(),
              })),
            )
          assert.ok(children.length, 'a task disclosure must open its pages')
          links.push(...children)
          await button.click()
        }
        for (const [menu, { button, content }] of Object.entries(menus)) {
          const scope = `${menu} ${route?.id}`
          if (opened.has(scope) || (await button().count()) === 0) continue
          opened.add(scope)
          await openMenu(menu)
          const items = await content()
            .locator('a[href]')
            .evaluateAll((nodes) =>
              nodes.map((a) => ({
                href: a.getAttribute('href'),
                text: a.textContent.trim(),
              })),
            )
          links.push(...items.map((item) => ({ ...item, menu })))
          await closeMenu(menu)
        }
        // A plain destination link is preferred over a filtered one.
        const filtered = (link) => Number(/[?#]/.test(link.href))
        for (const link of links.sort((a, b) => filtered(a) - filtered(b))) {
          if (!link.href.startsWith('/')) continue
          const target = new URL(link.href, origin)
          const next = consoleRouteForPath(target.pathname)
          if (!next) continue
          const tab = target.searchParams.get('tab')
          const isTab =
            tab !== null && !next.navigation && next.path.includes(':')
          const key = isTab ? `${next.id} ${tab}` : visitKey(next, target)
          if (visited.has(key)) continue
          visited.add(key)
          const entry = { route: next, path: [...path, link], checked: !isTab }
          if (!inGroup(next)) detours.push(entry)
          else if (isTab) tabs.push(entry)
          else queue.push(entry)
        }
      }

      const follow = async ({ href, menu }) => {
        // The dashboard keeps individual package links in the breakdown.
        const breakdown = page
          .locator('details.dashboard-breakdowns:not([open])')
          .filter({
            has: page.locator('a[href="' + href + '"]'),
          })
        if ((await breakdown.count()) > 0)
          await breakdown.locator('summary').first().click()
        const tools = page.locator('details.fleet-tools:not([open])').filter({
          has: page.locator('a[href="' + href + '"]'),
        })
        if ((await tools.count()) > 0)
          await tools.locator('summary').first().click()
        const task = page
          .locator('.console-navigation__children[hidden]')
          .filter({
            has: page.locator('a[href="' + href + '"]'),
          })
        if ((await task.count()) > 0) {
          const target = await task.getAttribute('id')
          await page.locator('button[aria-controls="' + target + '"]').click()
        }
        if (menu) {
          await openMenu(menu)
          await menus[menu].link(href).click({ timeout: 5000 })
        } else
          await page
            .locator(`a[href="${href}"]`)
            .filter({ visible: true })
            .first()
            .click({ timeout: 5000 })
        await settle()
      }

      // The one URL this test loads.
      await page.goto(origin + '/')
      reached.set('dashboard', 'the home page')
      visited.add('dashboard ')
      await collect([], true, 'dashboard')
      while (
        queue.length ||
        ((tabs.length || detours.length) &&
          targets.some((route) => !reached.has(route.id)))
      ) {
        const next = queue.length ? queue : tabs.length ? tabs : detours
        // Take the cheapest next visit: as few clicks, and reloads, as possible.
        const offered = new Set((await visibleLinks()).map((link) => link.href))
        const plans = next.map((entry) => {
          let start = entry.path.length - 1
          while (
            start > 0 &&
            (entry.path[start].menu || !offered.has(entry.path[start].href))
          )
            start--
          const steps = entry.path.slice(start)
          return {
            entry,
            steps,
            cost:
              steps.length + steps.filter((step) => step.reloads).length * 100,
          }
        })
        const { entry, steps } = plans.reduce((best, plan) =>
          plan.cost < best.cost ? plan : best,
        )
        next.splice(next.indexOf(entry), 1)
        try {
          // Every section is one click from any page, so a path can start again.
          if (!steps[0].menu && !offered.has(steps[0].href))
            await follow({ href: '/' })
          for (const step of steps) await follow(step)
          if (!reached.has(entry.route.id))
            reached.set(
              entry.route.id,
              entry.path
                .map(
                  (step) =>
                    `${step.menu ? step.menu + ' > ' : ''}${step.text} (${step.href})`,
                )
                .join(', '),
            )
          await collect(
            entry.path,
            entry.checked || !checkedRoutes.has(entry.route.id),
            entry.route.id,
          )
        } catch (error) {
          faults.push(
            `${entry.route.id}: could not follow ${entry.path.map((step) => step.href).join(' > ')}: ${error.message.slice(0, 1500)}`,
          )
          await page.keyboard.press('Escape')
        }
      }
      for (const [id, how] of reached) t.diagnostic(`${id}: ${how}`)
      const unreached = targets
        .filter(
          (route) => !reached.has(route.id) || !checkedRoutes.has(route.id),
        )
        .map((route) => route.id)
      // One assertion, so a link that cannot be followed is reported beside the route it hides.
      assert.deepEqual({ unreached, faults }, { unreached: [], faults: [] })

      if (group === 'devices and settings')
        await t.test(
          'the sparkline guide opens on demand when the last-seen column is visible',
          async () => {
            await follow({ href: '/devices' })
            const legend = page.getByText(
              'Tall ticks show observed agent activity',
            )
            const guide = page.getByText('How to read check-ins', {
              exact: true,
            })
            const columns = page.locator('.fleet-column-picker')
            await columns.locator('summary').click()
            const lastSeen = columns.getByRole('checkbox', {
              name: 'Last seen',
            })
            await lastSeen.check()
            await columns.locator('summary').click()
            await expect(guide).toBeVisible()
            await expect(legend).toBeHidden()
            await guide.click()
            await expect(legend).toBeVisible()
            await columns.locator('summary').click()
            await lastSeen.uncheck()
            await expect(guide).toHaveCount(0)
            await expect(legend).toHaveCount(0)
          },
        )
    },
  )
}
