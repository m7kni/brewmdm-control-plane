import type { Locator, Page } from '@playwright/test'
import { expect, withConsoleShell } from './console-test'

/** The compact session panel is mounted inside the modal navigation drawer. */
export async function openConsoleSessionPanel(page: Page) {
  const trigger = page.getByRole('button', {
    name: 'Open navigation',
    exact: true,
  })
  const drawer = page.getByRole('dialog', { name: 'BrewMDM navigation' })
  const compact = await trigger.isVisible()
  if (compact) await trigger.click()
  const menu = (compact ? drawer : page.getByRole('complementary')).locator(
    '.session-menu',
  )
  await expect(menu).toBeVisible()
  return {
    menu,
    close: async () => {
      if (compact) {
        await page.keyboard.press('Escape')
        await expect(drawer).toBeHidden()
      }
    },
  }
}

/** Open the session menu unless it already is: its summary is a toggle. */
export async function openConsoleSessionMenu(menu: Locator) {
  if (
    !(await menu.getByRole('button', { name: 'Refresh session' }).isVisible())
  )
    await menu.locator('summary').click()
}

/** Start a real refresh without waiting on its response, which the caller may hold. */
export async function startConsoleSessionRefresh(page: Page) {
  const panel = await openConsoleSessionPanel(page)
  await openConsoleSessionMenu(panel.menu)
  await Promise.all([
    page.waitForRequest(
      (request) =>
        request.method() === 'POST' &&
        new URL(request.url()).pathname === '/api/v1/session/refresh',
    ),
    panel.menu.getByRole('button', { name: 'Refresh session' }).click(),
  ])
  await panel.close()
}

/** Reach a section through the actual sidebar or compact drawer, never a URL shortcut. */
export async function openConsoleSection(page: Page, section: string) {
  const trigger = page.getByRole('button', {
    name: 'Open navigation',
    exact: true,
  })
  const drawer = page.getByRole('navigation', {
    name: 'Narrow navigation',
    exact: true,
  })
  await withConsoleShell(page, async () => {
    if (await drawer.isVisible()) {
      await expect(
        drawer.getByRole('link', { name: section, exact: true }),
      ).toBeVisible()
      await drawer.getByRole('link', { name: section, exact: true }).click()
    } else if (await trigger.isVisible()) {
      await trigger.click()
      await expect(
        drawer.getByRole('link', { name: section, exact: true }),
      ).toBeVisible()
      await drawer.getByRole('link', { name: section, exact: true }).click()
    } else {
      await expect(
        page
          .getByRole('complementary')
          .locator('.console-navigation__section')
          .and(page.getByRole('link', { name: section, exact: true })),
      ).toBeVisible()
      await page
        .getByRole('complementary')
        .locator('.console-navigation__section')
        .and(page.getByRole('link', { name: section, exact: true }))
        .click()
    }
  })
  if (section !== 'Home') {
    await expect(
      page.getByRole('navigation', {
        name: `${section} navigation`,
        exact: true,
      }),
    ).toBeVisible()
  }
}

/** Reach a task through the expanded section or the narrow-screen picker. */
export async function openConsoleTab(
  page: Page,
  section: string,
  label: string,
) {
  const tabs = page.getByRole('navigation', {
    name: `${section} navigation`,
    exact: true,
  })
  if (!(await tabs.isVisible())) await openConsoleSection(page, section)
  await expect(tabs).toBeVisible()
  const link = tabs.getByRole('link', { name: label, exact: true })
  if (await tabs.locator(':scope > ul').isVisible()) {
    if (!(await link.isVisible())) {
      const group = tabs.locator(':scope > ul > li').filter({
        has: page.getByRole('link', {
          name: label,
          exact: true,
          includeHidden: true,
        }),
      })
      await group.getByRole('button').click()
    }
    await link.click()
  } else {
    const picker = tabs.getByRole('button')
    await expect(picker).toContainText(section)
    await picker.click()
    await page.getByRole('menuitem', { name: label, exact: true }).click()
  }
}

/** Connector bodies have no tab: reach one through its Settings > Setup row action. */
export async function openSetupConnector(page: Page, connector: string) {
  await openConsoleTab(page, 'Settings', 'Setup')
  await expect(page).toHaveURL(/\/settings$/u)
  await page
    .locator('#console-content')
    .getByRole('row')
    .filter({ hasText: connector })
    .getByRole('link')
    .click()
}
