// Readiness of the routed console shell (#console-content).
//
// The shell exists only after the bundle has executed and /api/v1/session has
// answered, so on a loaded gate host its arrival is bounded by the host, not by
// the product. A fixed 5 s expect window therefore fails unrelated tests
// whenever the host stalls. This waits for the shell itself and bounds the wait
// by the running test's own timeout instead. Three terminal events end it early
// with a named cause: a crashed page, a session request the server refused, and a
// script of the bundle lost to a host network change.
//
// That last one is why a shell can stay absent for the whole test: Chromium aborts
// the requests in flight with net::ERR_NETWORK_CHANGED whenever the host's network
// interfaces change, which on a shared host network happens whenever another run's
// container starts or stops. A bundle script lost that way never executes, so the
// application never mounts and never asks for the session.
import { test, type Page, type Request, type TestInfo } from '@playwright/test'

type BootObservation = {
  crashed: boolean
  // Status of the most recent GET /api/v1/session response, if any.
  sessionStatus: number | undefined
  pageErrors: string[]
  // Requests the page has started and not yet finished, by method and URL path,
  // so a stall names the request it is waiting on.
  pending: Map<Request, string>
  // Requests that failed outright, with the browser's reason.
  failedRequests: string[]
  consoleErrors: string[]
  // The first script request lost to a host network change since the last
  // navigation began, and when.
  scriptNetworkChange: { path: string; at: number } | undefined
  // The first bundle asset (a script or stylesheet under /assets/) the server or a
  // route answered with an error status since the last navigation began.
  assetRefused: { path: string; status: number } | undefined
}

/** The bundle could not run because a script request met a host network change. */
export class ConsoleNetworkChangedError extends Error {}

const observations = new WeakMap<Page, BootObservation>()

/** Start recording boot events for a page. Call it before the first navigation. */
export function observeConsoleBoot(page: Page): BootObservation {
  const existing = observations.get(page)
  if (existing !== undefined) return existing
  touch(test.info())
  const observation: BootObservation = {
    crashed: false,
    sessionStatus: undefined,
    pageErrors: [],
    pending: new Map(),
    failedRequests: [],
    consoleErrors: [],
    scriptNetworkChange: undefined,
    assetRefused: undefined,
  }
  observations.set(page, observation)
  page.on('crash', () => {
    observation.crashed = true
  })
  page.on('pageerror', (error) => {
    observation.pageErrors.push(error.message)
  })
  page.on('request', (request) => {
    observation.pending.set(request, describeRequest(request))
  })
  page.on('requestfinished', (request) => {
    observation.pending.delete(request)
  })
  page.on('requestfailed', (request) => {
    observation.pending.delete(request)
    const errorText = request.failure()?.errorText ?? 'failed'
    observation.failedRequests.push(
      `${describeRequest(request)} (${errorText})`,
    )
    if (
      errorText.includes('ERR_NETWORK_CHANGED') &&
      observation.scriptNetworkChange === undefined &&
      isScript(request)
    )
      observation.scriptNetworkChange = {
        path: describeRequest(request),
        at: Date.now(),
      }
  })
  page.on('console', (message) => {
    if (message.type() === 'error')
      observation.consoleErrors.push(message.text())
  })
  page.on('response', (response) => {
    const request = response.request()
    if (
      request.method() === 'GET' &&
      new URL(response.url()).pathname === '/api/v1/session'
    )
      observation.sessionStatus = response.status()
    if (
      response.status() >= 400 &&
      observation.assetRefused === undefined &&
      isBundleAsset(request)
    )
      observation.assetRefused = {
        path: describeRequest(request),
        status: response.status(),
      }
  })
  return observation
}

function isBundleAsset(request: Request): boolean {
  try {
    return new URL(request.url()).pathname.startsWith('/assets/')
  } catch {
    return false
  }
}

function isScript(request: Request): boolean {
  try {
    return (
      request.resourceType() === 'script' ||
      new URL(request.url()).pathname.endsWith('.js')
    )
  } catch {
    return false
  }
}

function describeRequest(request: Request): string {
  try {
    return `${request.method()} ${new URL(request.url()).pathname}`
  } catch {
    return `${request.method()} ${request.url().slice(0, 80)}`
  }
}

const firstTouch = new WeakMap<TestInfo, number>()
// Room left after a readiness wait for the assertions that follow it.
const reserve = 5_000
const floor = 1_000

/**
 * Bound for one readiness wait: what is left of the running test's own timeout,
 * less a reserve for the assertions that follow. Successive waits therefore share
 * the test's time instead of each claiming a fresh window, and a test that stalls
 * fails with the named cause before the generic test timeout fires. The clock
 * starts when the test first observes the console (installFixtures) or waits,
 * and the timeout it reads follows test.slow().
 */
export function consoleReadyBudget(): number {
  const info = test.info()
  return Math.max(floor, info.timeout - (Date.now() - touch(info)) - reserve)
}

function touch(info: TestInfo): number {
  const started = firstTouch.get(info) ?? Date.now()
  firstTouch.set(info, started)
  return started
}

const poll = 200
// A script lost to a network change does not stop the shell mounting when the
// page had already run everything it needs, so the shell gets this long to appear.
const networkChangeGrace = 1_500
const networkChangedCause =
  'a script of the bundle was lost to a host network change (net::ERR_NETWORK_CHANGED)'

/**
 * Resolve once #console-content is visible. Reject with the observed boot
 * evidence when the page crashes, the session request is refused, or `timeout`
 * (default: consoleReadyBudget()) passes first.
 */
export async function waitForConsoleShell(
  page: Page,
  options: { timeout?: number } = {},
): Promise<void> {
  const timeout = options.timeout ?? consoleReadyBudget()
  const observation = observeConsoleBoot(page)
  const shell = page.locator('#console-content')
  let settled = false
  // A terminal event is read from Node-side state on a short poll; it never
  // ends the wait while the shell is already visible.
  const terminal = (async () => {
    while (!settled) {
      const status = observation.sessionStatus
      if (observation.crashed) return 'the page crashed'
      if (
        status !== undefined &&
        status >= 400 &&
        !(await shell.isVisible().catch(() => false))
      )
        return `the session request was refused with status ${status}`
      const refused = observation.assetRefused
      if (
        refused !== undefined &&
        !(await shell.isVisible().catch(() => false))
      )
        return `a bundle asset was refused with status ${refused.status}: ${refused.path}`
      const lost = observation.scriptNetworkChange
      if (
        lost !== undefined &&
        Date.now() - lost.at >= networkChangeGrace &&
        !(await shell.isVisible().catch(() => false))
      )
        return `${networkChangedCause}: ${lost.path}`
      await new Promise((resolve) => setTimeout(resolve, poll))
    }
    return undefined
  })()
  const outcome = await Promise.race([
    shell.waitFor({ state: 'visible', timeout }).then(
      () => ({ failure: undefined }),
      (error: unknown) => ({ failure: undefined, error }),
    ),
    terminal.then((reason) => ({ failure: reason })),
  ])
  // The poll loop sees `settled` on its next tick and ends; nothing awaits it.
  settled = true
  if ('error' in outcome)
    throw new Error(await describeBootFailure(page, observation, timeout), {
      cause: outcome.error,
    })
  if (outcome.failure !== undefined) {
    const message = await describeBootFailure(
      page,
      observation,
      timeout,
      outcome.failure,
    )
    throw outcome.failure.startsWith(networkChangedCause)
      ? new ConsoleNetworkChangedError(message)
      : new Error(message)
  }
}

async function describeBootFailure(
  page: Page,
  observation: BootObservation,
  timeout: number,
  cause?: string,
): Promise<string> {
  const evidence = await page
    .evaluate(() => {
      const session = performance
        .getEntriesByType('resource')
        .filter((entry) => new URL(entry.name).pathname === '/api/v1/session')
        .map(
          (entry) =>
            `${(entry as PerformanceResourceTiming).responseStatus} after ${Math.round(entry.duration)} ms`,
        )
      return {
        readyState: document.readyState,
        session: session.length === 0 ? 'none completed' : session.join(', '),
        root: (
          document.querySelector('.console-application')?.textContent ?? ''
        )
          .replace(/\s+/g, ' ')
          .slice(0, 120),
      }
    })
    .catch(() => undefined)
  const lines = [
    cause === undefined
      ? `The console shell (#console-content) did not render within ${timeout} ms at ${page.url()}.`
      : `The console shell (#console-content) cannot render at ${page.url()}: ${cause}.`,
    'The shell mounts only after the bundle runs and /api/v1/session answers: a stalled host delays it, a refused session or an unrendered route prevents it.',
    `Boot evidence: ${
      evidence === undefined
        ? 'page not inspectable'
        : `readyState=${evidence.readyState}; session responses seen in page: ${evidence.session}; application text: "${evidence.root}"`
    }; latest session status seen by the test: ${observation.sessionStatus ?? 'none'}; page errors: ${listOrNone(observation.pageErrors)}.`,
    `Network evidence: requests still pending: ${listOrNone([...observation.pending.values()])}; requests failed: ${listOrNone(observation.failedRequests)}; console errors: ${listOrNone(observation.consoleErrors)}.`,
  ]
  return lines.join('\n')
}

function listOrNone(items: string[]): string {
  return items.length === 0 ? 'none' : items.slice(0, 5).join(' | ')
}
