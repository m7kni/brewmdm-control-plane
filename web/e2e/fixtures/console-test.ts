// The Playwright `test` every console spec uses instead of '@playwright/test'.
//
// Its `page` waits for the routed console shell (#console-content) after every
// navigation to the console origin, bounded by the running test's own timeout
// (see console-shell.ts). A spec that navigates and then asserts directly would
// otherwise race the bundle and /api/v1/session against a fixed 5 s expect
// window, which a loaded gate host overruns on an arbitrary spec each run.
//
// A navigation that is not meant to reach the shell (sign-in, a refused session,
// another origin) goes through `gotoWithoutShell`, which names that intent.
//
// A bundle script lost to a host network change (net::ERR_NETWORK_CHANGED) leaves
// the application unmounted for good, so that one cause is reloaded a few times
// and each reload is recorded on the test. Nothing else is retried.
import {
  expect,
  test as base,
  type Page,
  type Response as PlaywrightResponse,
} from '@playwright/test'

import { localOrigin, localPort } from './local-origin'
import {
  ConsoleNetworkChangedError,
  observeConsoleBoot,
  waitForConsoleShell,
} from './console-shell'

type Goto = Page['goto']

const plainGoto = new WeakMap<Page, Goto>()
type OwnedNavigation = <T>(navigate: () => Promise<T>) => Promise<T>
const ownedNavigations = new WeakMap<Page, OwnedNavigation>()

/**
 * Apply the existing boot policy to a real link click or a test-owned HTTP origin.
 * `navigate` must be a raw navigation: a click, or gotoWithoutShell for a URL.
 * The fixture's page.goto already retries a network change, so passing it here
 * would nest that retry inside this one and multiply the cap.
 */
export function withConsoleShell<T>(
  page: Page,
  navigate: () => Promise<T>,
): Promise<T> {
  const owned = ownedNavigations.get(page)
  if (owned === undefined)
    throw new Error(
      'withConsoleShell needs a page from the console-test fixture.',
    )
  return owned(navigate)
}

/** Navigate without waiting for the console shell. */
export function gotoWithoutShell(
  page: Page,
  ...args: Parameters<Goto>
): Promise<PlaywrightResponse | null> {
  const goto = plainGoto.get(page)
  if (goto === undefined)
    throw new Error(
      'gotoWithoutShell needs a page from the console-test fixture, not one built by hand.',
    )
  const observation = observeConsoleBoot(page)
  observation.sessionStatus = undefined
  observation.scriptNetworkChange = undefined
  observation.assetRefused = undefined
  return goto(...args)
}

function onConsoleOrigin(page: Page): boolean {
  try {
    const origin = new URL(page.url()).origin
    // WebAuthn specs use localhost on the same fixture server. No other host,
    // port or scheme is a console boot surface owned by this fixture.
    return origin === localOrigin || origin === `http://localhost:${localPort}`
  } catch {
    return false
  }
}

type Navigation = 'goto' | 'reload' | 'goBack' | 'goForward'
const navigations: readonly Navigation[] = [
  'goto',
  'reload',
  'goBack',
  'goForward',
]
// A host network change loses in-flight requests; the browser does not retry
// them. A navigation is repeated this many times before the cause is reported.
const networkChangeRetries = 3

function lostToNetworkChange(error: unknown): boolean {
  return error instanceof Error && error.message.includes('ERR_NETWORK_CHANGED')
}

async function useConsolePage(page: Page, use: (page: Page) => Promise<void>) {
  // Record boot events from before the first navigation, and start the
  // readiness clock with the test.
  const observation = observeConsoleBoot(page)
  // Every console spec runs with reduced motion. The console honours it by
  // shortening each transition to 0.01ms, so an axe scan never samples a
  // colour between its start and end values (the active sidebar label was
  // caught at 4.23:1 mid-transition). The scans themselves are unchanged.
  await page.emulateMedia({ reducedMotion: 'reduce' })
  const plainReload = page.reload.bind(page) as () => Promise<unknown>
  const navigateWithShell = async <T>(
    navigate: () => Promise<T>,
    explicitlyOwned = false,
  ): Promise<T> => {
    // A status from an earlier load says nothing about this one.
    observation.sessionStatus = undefined
    observation.scriptNetworkChange = undefined
    observation.assetRefused = undefined
    let result: T
    for (let attempt = 0; ; attempt += 1) {
      try {
        result = await navigate()
        break
      } catch (error) {
        if (!lostToNetworkChange(error) || attempt >= networkChangeRetries)
          throw error
        noteRetry(String(error), attempt + 1)
      }
    }
    if (!explicitlyOwned && !onConsoleOrigin(page)) return result
    for (let attempt = 1; ; attempt += 1) {
      try {
        await waitForConsoleShell(page)
        return result
      } catch (error) {
        if (
          !(error instanceof ConsoleNetworkChangedError) ||
          attempt > networkChangeRetries
        )
          throw error
        noteRetry(error.message.split('\n')[0] ?? '', attempt)
        observation.sessionStatus = undefined
        observation.scriptNetworkChange = undefined
        observation.assetRefused = undefined
        await plainReload()
      }
    }
  }
  ownedNavigations.set(page, (navigate) => navigateWithShell(navigate, true))
  for (const name of navigations) {
    const navigate = (
      page[name] as (...args: unknown[]) => Promise<unknown>
    ).bind(page)
    if (name === 'goto') plainGoto.set(page, navigate as Goto)
    ;(page as unknown as Record<Navigation, unknown>)[name] = (
      ...args: unknown[]
    ) => navigateWithShell(() => navigate(...args))
  }
  await use(page)
}

export const test = base.extend<{ isolatedPage: Page }>({
  page: async ({ page }, use) => useConsolePage(page, use),
  isolatedPage: async ({ browser, baseURL, viewport }, use) => {
    // A separate context starts with no cookies or local browser preferences.
    const isolated = await browser.newContext({ baseURL, viewport })
    try {
      await useConsolePage(await isolated.newPage(), use)
    } finally {
      await isolated.close()
    }
  },
})

// Visible in the report and in the run's output, so a run that needed a retry is
// not mistaken for a clean one.
function noteRetry(reason: string, attempt: number) {
  const info = base.info()
  const description = `reloaded (${attempt} of ${networkChangeRetries}): ${reason}`
  info.annotations.push({
    type: 'console-boot-network-change',
    description,
  })
  console.log(
    `console-boot-network-change [${info.project.name}] ${info.titlePath.slice(1).join(' > ')}: ${description}`,
  )
}

export { expect }
