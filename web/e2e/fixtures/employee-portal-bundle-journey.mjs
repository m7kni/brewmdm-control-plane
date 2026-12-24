import { readFile } from 'node:fs/promises'
import { chromium, expect } from '@playwright/test'

// The Go fixture serves the production HTTP composition and embedded webui.
// Nothing fulfils or changes browser requests, including the OIDC return.
const consoleOrigin = process.env.BREWMDM_PROOF_CONSOLE_ORIGIN
const providerOrigin = process.env.BREWMDM_PROOF_PROVIDER_ORIGIN
const denyProxy = process.env.BREWMDM_PROOF_DENY_PROXY
const portal = '/api/v1/user-enrolment'
const portalSignIn = `${portal}/sign-in`
const portalCallback = `${portal}/callback`
const initialRequests = [
  'GET /enrol',
  'GET /enrol-assets/portal.js',
  'GET /enrol-assets/portal.css',
  `GET ${portal}`,
]
const assetRequests = new Set([
  ...initialRequests,
  'GET /enrol-assets/space-grotesk-latin.woff2',
  'GET /enrol-assets/space-grotesk-latin-ext.woff2',
  'GET /enrol-assets/space-grotesk-vietnamese.woff2',
])

let phase = 'launch Chromium'
let browser
async function runJourney(outcome) {
  if (!['allowed', 'refused'].includes(outcome))
    throw new Error('expected a portal outcome')
  if (
    !/^https:\/\/localhost:[0-9]+$/u.test(consoleOrigin ?? '') ||
    !/^https:\/\/127\.0\.0\.1:[0-9]+$/u.test(providerOrigin ?? '') ||
    !/^http:\/\/127\.0\.0\.1:[0-9]+$/u.test(denyProxy ?? '')
  )
    throw new Error('expected two distinct TLS loopback sites')

  browser = await chromium.launch({ timeout: 15_000 })
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    proxy: { server: denyProxy, bypass: 'localhost,127.0.0.1' },
    serviceWorkers: 'block',
  })
  context.setDefaultTimeout(15_000)
  const page = await context.newPage()
  const observed = new Set()
  const authorize = providerOrigin + '/authorize'
  const signInURL = consoleOrigin + portalSignIn
  const callbackURL = consoleOrigin + portalCallback
  let portalReturns = 0
  const isNavigationTo = (request, target) =>
    request?.isNavigationRequest() &&
    request.method() === 'GET' &&
    request.url().split('?')[0] === target
  page.on('request', (request) => {
    const { origin, pathname, protocol } = new URL(request.url())
    if (protocol === 'data:' || protocol === 'blob:') return
    if (isNavigationTo(request, authorize)) return
    const providerRequest = request.redirectedFrom()
    if (
      isNavigationTo(request, callbackURL) &&
      isNavigationTo(providerRequest, authorize) &&
      isNavigationTo(providerRequest.redirectedFrom(), signInURL)
    ) {
      const redirects = new URL(providerRequest.url()).searchParams.getAll(
        'redirect_uri',
      )
      if (redirects.length === 1 && redirects[0] === callbackURL)
        portalReturns++
    }
    observed.add(
      origin === consoleOrigin
        ? `${request.method()} ${pathname}`
        : 'non-portal origin',
    )
  })
  const assertRequests = (permitted) => {
    expect([...observed].filter((entry) => !permitted.has(entry))).toEqual([])
    expect([...observed]).toEqual(expect.arrayContaining(initialRequests))
  }

  phase = 'load the served signed-out portal without console resources'
  await page.goto(consoleOrigin + '/enrol')
  const signIn = page.getByRole('link', { name: 'Sign in', exact: true })
  const downloadProfile = page.getByRole('button', {
    name: 'Download enrolment profile',
  })
  await expect(signIn).toBeVisible()
  await expect(downloadProfile).toHaveCount(0)
  await page.evaluate(() => document.fonts.ready.then(() => undefined))
  assertRequests(assetRequests)
  console.log('employee portal: composed origin serves only portal resources')

  phase = 'complete sign-in through the dedicated employee callback'
  const [state] = await Promise.all([
    page.waitForResponse(
      (response) =>
        response.url() === consoleOrigin + portal &&
        response.request().method() === 'GET',
    ),
    signIn.click(),
  ])
  expect(portalReturns).toBe(1)
  expect(state.status()).toBe(200)
  const signInRequest = `GET ${portalSignIn}`
  const callbackRequest = `GET ${portalCallback}`
  const ceremonyRequests = new Set([
    ...assetRequests,
    signInRequest,
    callbackRequest,
  ])
  if (outcome === 'refused') {
    phase = 'refuse an employee outside the eligible groups'
    expect(await state.json()).toMatchObject({
      signedIn: false,
      profile: { offered: false, issued: false },
      agent: { offered: false, issued: false },
    })
    await expect(signIn).toBeVisible()
    await expect(page.getByRole('status')).toContainText(
      'Your account cannot enrol a Mac here.',
    )
    await expect(downloadProfile).toHaveCount(0)
    await page.evaluate(() => document.fonts.ready.then(() => undefined))
    assertRequests(ceremonyRequests)
    console.log('employee portal: group refusal without enrolment offers')
    return
  }
  await expect(downloadProfile).toBeEnabled()

  phase = 'download the profile after employee sign-in'
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    downloadProfile.click(),
  ])
  expect(download.suggestedFilename()).toBe('BrewMDM-Enrolment.mobileconfig')
  expect(await readFile(await download.path(), 'utf8')).toBe('fixture profile')
  await expect(downloadProfile).toBeDisabled()
  const pending = page.getByText('Mac enrolment is not yet confirmed.', {
    exact: true,
  })
  await expect(pending).toBeVisible()

  phase = 'refresh the persisted progress without fetching console resources'
  const [progress] = await Promise.all([
    page.waitForResponse(
      (response) =>
        response.url() === consoleOrigin + portal &&
        response.request().method() === 'GET',
    ),
    page.getByRole('button', { name: 'Check enrolment status' }).click(),
  ])
  expect(progress.status()).toBe(200)
  expect(await progress.json()).toMatchObject({
    signedIn: true,
    profile: { offered: true, issued: true },
  })
  await expect(pending).toBeVisible()
  await page.evaluate(() => document.fonts.ready.then(() => undefined))
  const downloadRequest = `POST ${portal}/profile`
  assertRequests(new Set([...ceremonyRequests, downloadRequest]))
  expect(observed.has(signInRequest) && observed.has(downloadRequest)).toBe(
    true,
  )
  console.log(
    'employee portal: profile downloaded and pending progress refreshed',
  )
}

try {
  await runJourney(process.env.BREWMDM_PROOF_PORTAL_OUTCOME)
} catch {
  // Do not print Playwright exceptions, which may contain OIDC parameters.
  console.log(`employee portal failed: ${phase}`)
  process.exitCode = 1
} finally {
  await browser?.close()
}
