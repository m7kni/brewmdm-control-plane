// Readiness for the isolated ADE browser harness (ade-browser.test.mjs).
//
// The fixture is served by a Vite dev server as an unbundled module graph, and its
// navigation link renders only once every module in that graph has loaded. A request
// in that graph that fails (a gate host drops in-flight loopback requests with
// net::ERR_NETWORK_CHANGED when another container changes the host network) is final
// for the document: nothing retries it, no page error is raised, the link never
// renders and a click waits out its whole action timeout. So readiness here is the
// link itself, observed against the test's own deadline, and a failed module request
// reloads the page instead of waiting for a render that cannot come.
import { createServer } from 'vite'

export const fixturePath = '/src/features/fleet/ade-browser.fixture.html'

// Room left after a readiness wait for the assertions that follow it.
const reserve = 5_000
const floor = 1_000
const poll = 100
// Pause before reloading after a failed request, so a fault that persists is not
// retried in a tight loop.
const retryPause = 250

/** What is left of the running test's own timeout, less a reserve; shared by every wait. */
export function createBudget(testTimeout) {
  const started = Date.now()
  return () => Math.max(floor, testTimeout - (Date.now() - started) - reserve)
}

export async function startFixtureServer() {
  const server = await createServer({
    server: { host: '127.0.0.1', port: 0 },
  })
  await server.listen()
  return {
    server,
    url: `http://127.0.0.1:${server.httpServer.address().port}${fixturePath}`,
  }
}

const observations = new WeakMap()

// Requests of the fixture's own module graph. The API is answered by page.route and the
// favicon is not part of the graph, so neither prevents the link from rendering.
function isModuleRequest(request, origin) {
  const url = new URL(request.url())
  return (
    url.origin === origin &&
    !url.pathname.startsWith('/api/') &&
    url.pathname !== '/favicon.ico'
  )
}

/** Record boot events for a page. Call before its first navigation. */
export function observeFixtureBoot(page, origin) {
  const existing = observations.get(page)
  if (existing !== undefined) return existing
  const observation = {
    crashed: false,
    failedModules: [],
    pageErrors: [],
  }
  observations.set(page, observation)
  page.on('crash', () => {
    observation.crashed = true
  })
  page.on('pageerror', (error) => {
    observation.pageErrors.push(error.message)
  })
  page.on('requestfailed', (request) => {
    // A navigation cancels the requests still in flight (ERR_ABORTED), the reload
    // this wait itself issues included; that is not a failure to reload for.
    const reason = request.failure()?.errorText ?? 'failed'
    if (reason !== 'net::ERR_ABORTED' && isModuleRequest(request, origin))
      observation.failedModules.push(
        `${new URL(request.url()).pathname}${new URL(request.url()).search} ${reason}`,
      )
  })
  return observation
}

export function fixtureLink(page) {
  return page.getByRole('link', { name: 'ADE devices', exact: true })
}

/**
 * Navigate to the fixture and resolve once its link is visible. A failed module
 * request reloads the page; the wait ends with the observed evidence when the page
 * crashes or `timeout` (default: what is left of the test's budget) passes. Resolves
 * to the number of loads it took.
 */
export async function loadFixture(page, url, { budget, timeout } = {}) {
  const origin = new URL(url).origin
  const observation = observeFixtureBoot(page, origin)
  const deadline = Date.now() + (timeout ?? budget())
  const link = fixtureLink(page)
  for (let attempt = 1; ; attempt += 1) {
    const mark = observation.failedModules.length
    const remaining = deadline - Date.now()
    if (remaining <= 0) throw readinessError(page, observation, attempt - 1)
    await page
      .goto(url, { timeout: remaining, waitUntil: 'commit' })
      .catch(() => undefined)
    // A terminal event is read from Node-side state on a short poll; it never ends
    // the wait while the link is already visible.
    while (observation.failedModules.length === mark) {
      if (await link.isVisible().catch(() => false)) return attempt
      if (observation.crashed)
        throw readinessError(page, observation, attempt, 'the page crashed')
      if (Date.now() >= deadline)
        throw readinessError(page, observation, attempt)
      await new Promise((resolve) => setTimeout(resolve, poll))
    }
    await new Promise((resolve) => setTimeout(resolve, retryPause))
  }
}

function readinessError(page, observation, loads, cause) {
  const failed = observation.failedModules
  return new Error(
    [
      cause === undefined
        ? `The ADE fixture link did not render at ${page.url()} after ${loads} load(s).`
        : `The ADE fixture cannot render at ${page.url()}: ${cause}.`,
      'The link renders only after every module of the fixture graph has loaded; a stalled host delays that, a failed module request prevents it.',
      `Failed module requests: ${failed.length === 0 ? 'none' : failed.slice(-3).join(' | ')}; page errors: ${
        observation.pageErrors.length === 0
          ? 'none'
          : observation.pageErrors.slice(0, 3).join(' | ')
      }.`,
    ].join('\n'),
  )
}
