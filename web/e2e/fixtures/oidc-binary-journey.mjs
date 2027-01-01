import { chromium, expect } from '@playwright/test'

// Driven by TestServingBinaryOIDCJourney. No Playwright server or intercepted
// response: Chromium talks to the embedded console and a loopback TLS IdP.
const consoleOrigin = process.env.BREWMDM_PROOF_CONSOLE_ORIGIN
const providerOrigin = process.env.BREWMDM_PROOF_PROVIDER_ORIGIN
const denyProxy = process.env.BREWMDM_PROOF_DENY_PROXY
const maxAge = process.env.BREWMDM_PROOF_MAX_AGE
const sessionPath = '/api/v1/session'
const sessionName = '__Host-brewmdm-session'
const csrfName = '__Host-brewmdm-csrf'
const admissionPath = '/api/v1/oidc/admission'
const settingsPath = '/settings/authentication'

function matches(response, origin, path) {
  const url = new URL(response.url())
  return url.origin === origin && url.pathname === path
}

let phase = 'launch Chromium'
let browser
try {
  if (
    !/^https:\/\/localhost:[0-9]+$/u.test(consoleOrigin ?? '') ||
    !/^https:\/\/127\.0\.0\.1:[0-9]+$/u.test(providerOrigin ?? '') ||
    !/^http:\/\/127\.0\.0\.1:[0-9]+$/u.test(denyProxy ?? '')
  )
    throw new Error('expected two distinct TLS loopback sites')

  if (!maxAge) throw new Error('missing synthetic proof inputs')

  browser = await chromium.launch({ timeout: 15_000 })
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    viewport: { width: 1440, height: 900 },
    proxy: { server: denyProxy, bypass: 'localhost,127.0.0.1' },
    serviceWorkers: 'block',
  })
  context.setDefaultTimeout(15_000)
  const page = await context.newPage()
  const authenticationURL = consoleOrigin + settingsPath
  const credentials = async () => {
    const cookies = await context.cookies(consoleOrigin)
    return [sessionName, csrfName].map(
      (name) => cookies.find((cookie) => cookie.name === name)?.value,
    )
  }
  const call = (path, method) =>
    page.evaluate(
      async ({ path, method, csrfName }) => {
        const csrf = document.cookie
          .split('; ')
          .find((entry) => entry.startsWith(`${csrfName}=`))
          ?.slice(csrfName.length + 1)
        const headers = { 'X-CSRF-Token': csrf ?? '' }
        if (method === 'POST') headers['Content-Type'] = 'application/json'
        const response = await fetch(path, {
          method,
          headers,
          body: method === 'POST' ? '{}' : undefined,
        })
        return { status: response.status, body: await response.json() }
      },
      { path, method, csrfName },
    )

  // Like the console, send no CSRF header on an anonymous session read.
  const readAnonymousSession = () =>
    page.evaluate(async (path) => {
      const response = await fetch(path)
      return { status: response.status, body: await response.json() }
    }, sessionPath)

  phase = 'establish the first Owner from the console root via the provider'
  await page.goto(consoleOrigin + '/')
  expect(await readAnonymousSession()).toMatchObject({
    status: 200,
    body: { authenticated: false },
  })
  const signIn = page.getByRole('button', {
    name: 'Sign in with organisation account',
  })
  const [firstAuthorization, signInCallback] = await Promise.all([
    page.waitForResponse((response) =>
      matches(response, providerOrigin, '/authorize'),
    ),
    page.waitForResponse((response) =>
      matches(response, consoleOrigin, '/api/v1/auth/oidc/callback'),
    ),
    signIn.click(),
  ])
  expect(firstAuthorization.status()).toBe(303)
  const firstScopes = new URL(firstAuthorization.url()).searchParams.get(
    'scope',
  )
  expect(firstScopes?.split(' ')).toEqual(
    expect.arrayContaining(['openid', 'email']),
  )
  expect(signInCallback.status()).toBe(303)
  const settings = page.getByRole('link', { name: 'Settings', exact: true })
  await expect(settings).toBeVisible()
  const firstSession = await call(sessionPath, 'GET')
  expect(firstSession).toMatchObject({
    status: 200,
    body: {
      authenticated: true,
      userId: expect.any(String),
      role: 'owner',
      ownerAuthority: true,
    },
  })
  const ownerId = firstSession.body.userId
  expect(ownerId).not.toBe('')
  const signedIn = await credentials()
  expect(signedIn.every(Boolean)).toBe(true)

  phase = 'reach Authentication through Settings'
  await settings.click()
  await page
    .getByRole('navigation', { name: 'Settings navigation' })
    .getByRole('link', { name: 'Authentication', exact: true })
    .click()
  await expect(page).toHaveURL(authenticationURL)
  await expect(
    page.getByRole('heading', { name: 'Single sign-on' }),
  ).toBeVisible()

  phase = 'end elevation and observe an actual admission refusal'
  const end = await call('/api/v1/session/step-up/end', 'POST')
  expect(end.status).toBe(200)
  const otherTab = await context.newPage()
  await otherTab.goto(authenticationURL)
  await expect(
    otherTab.getByRole('heading', { name: 'Who may sign in' }),
  ).toBeVisible()
  const elevatedAccess = (tab) =>
    tab.getByRole('region', { name: 'Elevated access' })
  await expect(elevatedAccess(otherTab)).toBeHidden()
  const jitAccess = page.getByLabel('Allow just-in-time access as Auditor')
  const providerRestriction = page.getByLabel(
    /identity provider already restricts/u,
  )
  await jitAccess.check()
  await providerRestriction.check()
  const browserStorage = () =>
    page.evaluate(() => [{ ...sessionStorage }, { ...localStorage }])
  const storageBeforeSave = await browserStorage()
  const [refused] = await Promise.all([
    page.waitForResponse(
      (response) =>
        matches(response, consoleOrigin, admissionPath) &&
        response.request().method() === 'PUT',
    ),
    page.getByRole('button', { name: 'Save setting' }).click(),
  ])
  expect(refused.status()).toBe(403)
  phase = 'admission refusal guides organisation confirmation'
  expect(await refused.json()).toMatchObject({
    error: 'step-up-required',
    cause: expect.stringContaining("your organisation's identity provider"),
  })
  expect(await call(admissionPath, 'GET')).toMatchObject({
    status: 200,
    body: { jitEnabled: false, revision: 1 },
  })

  phase = 'blocked popup keeps the refused action open for retry'
  const navigations = []
  page.on('framenavigated', (frame) => {
    if (frame === page.mainFrame()) navigations.push(frame.url())
  })
  const prompt = page.getByRole('dialog', {
    name: 'Confirm with your identity provider',
  })
  const continueToProvider = prompt.getByRole('button', {
    name: 'Continue to identity provider',
  })
  const blockedRequests = []
  const observeBlockedRequests = (request) => {
    const { origin, pathname } = new URL(request.url())
    if (
      origin === providerOrigin ||
      (origin === consoleOrigin &&
        (pathname.startsWith('/api/v1/session/step-up/') ||
          pathname.startsWith('/api/v1/auth/oidc/') ||
          pathname === '/api/v1/session/logout' ||
          (pathname === admissionPath && request.method() === 'PUT')))
    )
      blockedRequests.push(pathname)
  }
  context.on('request', observeBlockedRequests)
  // Block only the browser's window-opening edge, not the console or API.
  const restoreOpen = await page.evaluateHandle(() => {
    const open = window.open
    window.open = () => null
    return () => {
      window.open = open
    }
  })
  await continueToProvider.click()
  await expect(prompt.getByRole('alert')).toContainText(
    /allow pop-ups.*try again here/iu,
  )
  await expect(continueToProvider).toBeEnabled()
  await expect(jitAccess).toBeChecked()
  await expect(providerRestriction).toBeChecked()

  phase = 'blocked popup starts no confirmation and changes no server state'
  expect(await call('/api/v1/session/step-up', 'GET')).toMatchObject({
    status: 200,
    body: { elevatedUntil: null },
  })
  expect(await call(admissionPath, 'GET')).toMatchObject({
    status: 200,
    body: { jitEnabled: false, revision: 1 },
  })
  expect(await call(sessionPath, 'GET')).toMatchObject({
    status: 200,
    body: {
      authenticated: true,
      userId: ownerId,
      role: 'owner',
      ownerAuthority: true,
    },
  })
  expect(await credentials()).toEqual(signedIn)
  await expect(page).toHaveURL(authenticationURL)
  expect(navigations).toHaveLength(0)
  expect(await browserStorage()).toEqual(storageBeforeSave)
  expect(blockedRequests).toEqual([])
  context.off('request', observeBlockedRequests)
  await restoreOpen.evaluate((restore) => restore())
  await restoreOpen.dispose()
  console.log(
    'compiled console: blocked popup preserves the session and pending action',
  )

  phase = 'retry the same confirmation at the synthetic provider'
  const [authorization, completion] = await Promise.all([
    context.waitForEvent('response', {
      predicate: (response) => matches(response, providerOrigin, '/authorize'),
    }),
    context.waitForEvent('response', {
      predicate: (response) =>
        matches(response, consoleOrigin, '/step-up/complete'),
    }),
    continueToProvider.click(),
  ])
  expect(authorization.status()).toBe(303)
  const parameters = new URL(authorization.url()).searchParams
  expect(parameters.getAll('prompt')).toEqual(['login'])
  expect(parameters.getAll('max_age')).toEqual([maxAge])

  phase = 'confirm in the popup and retry the write in the original session'
  expect(completion.status()).toBe(200)
  expect(new URL(completion.url()).searchParams.get('result')).toBe('confirmed')
  await expect(
    page.getByText('Sign-in admission setting saved and audited.'),
  ).toBeVisible()
  expect(await call(admissionPath, 'GET')).toMatchObject({
    status: 200,
    body: { jitEnabled: true, revision: 2 },
  })
  await expect(page).toHaveURL(authenticationURL)
  expect(navigations).toHaveLength(0)
  expect(await credentials()).toEqual(signedIn)

  phase = 'read the same timed elevation in both signed-in tabs'
  await expect(elevatedAccess(page).getByRole('timer')).toBeVisible()
  await expect(elevatedAccess(otherTab).getByRole('timer')).toBeVisible()

  phase = 'end elevated access from the other tab without signing out'
  await elevatedAccess(otherTab)
    .getByRole('button', { name: 'End now' })
    .click()
  await expect(elevatedAccess(otherTab)).toBeHidden()
  await expect(elevatedAccess(page)).toBeHidden()
  expect(await call('/api/v1/session/step-up', 'GET')).toMatchObject({
    status: 200,
    body: { elevatedUntil: null },
  })

  phase = 'refuse a later write and leave it undone on Cancel'
  await page.getByLabel('Allow just-in-time access as Auditor').uncheck()
  const [refusedAfterEnd] = await Promise.all([
    page.waitForResponse(
      (response) =>
        matches(response, consoleOrigin, admissionPath) &&
        response.request().method() === 'PUT',
    ),
    page.getByRole('button', { name: 'Save setting' }).click(),
  ])
  expect(refusedAfterEnd.status()).toBe(403)
  expect(await refusedAfterEnd.json()).toMatchObject({
    error: 'step-up-required',
  })
  await prompt.getByRole('button', { name: 'Cancel', exact: true }).click()
  await expect(prompt).toBeHidden()
  await expect(page.getByRole('button', { name: 'Save setting' })).toBeEnabled()
  expect(await call(admissionPath, 'GET')).toMatchObject({
    status: 200,
    body: { jitEnabled: true, revision: 2 },
  })
  expect(await credentials()).toEqual(signedIn)
  expect(navigations).toHaveLength(0)

  phase = 'find Elevate in the compiled account disclosure'
  const accountMenu = page.locator('.session-menu')
  const disclosure = accountMenu.locator('summary')
  const setAccountMenuOpen = async (open) => {
    if ((await accountMenu.evaluate((details) => details.open)) !== open)
      await disclosure.click()
  }
  const elevate = accountMenu.getByRole('button', {
    name: 'Elevate',
    exact: true,
  })
  const saveSetting = page.getByRole('button', { name: 'Save setting' })
  const elevationPath = '/api/v1/session/step-up'
  const expectSameSessionCookies = async () => {
    const current = await credentials()
    expect(current.every((value, index) => value === signedIn[index])).toBe(
      true,
    )
  }
  await setAccountMenuOpen(true)
  await expect(elevate).toBeVisible()

  phase = 'block the on-demand sign-in without starting an attempt or saving'
  const manualRequests = { starts: 0, authorizations: 0, saves: 0 }
  const observeManualRequests = (request) => {
    const { origin, pathname } = new URL(request.url())
    if (origin === providerOrigin && pathname === '/authorize')
      manualRequests.authorizations += 1
    if (origin !== consoleOrigin) return
    if (
      pathname === `${elevationPath}/identity-provider/start` &&
      request.method() === 'POST'
    )
      manualRequests.starts += 1
    if (pathname === admissionPath && request.method() === 'PUT')
      manualRequests.saves += 1
  }
  context.on('request', observeManualRequests)
  blockedRequests.length = 0
  context.on('request', observeBlockedRequests)
  const restoreManualOpen = await page.evaluateHandle(() => {
    const open = window.open
    window.open = () => null
    return () => {
      window.open = open
    }
  })
  await elevate.click()
  // The manual intent can use different dialog copy, but shares the provider gesture.
  const manualPrompt = page.getByRole('dialog')
  const confirmManually = manualPrompt.getByRole('button', {
    name: 'Continue to identity provider',
  })
  await expect(manualPrompt).toBeVisible()
  expect(blockedRequests).toEqual([])
  await confirmManually.click()
  await expect(manualPrompt.getByRole('alert')).toContainText(/pop-ups/iu)
  const retryManualConfirmation = manualPrompt.getByRole('button', {
    name: 'Try again',
    exact: true,
  })
  await expect(retryManualConfirmation).toBeEnabled()
  await expect(jitAccess).not.toBeChecked()
  expect(await call(elevationPath, 'GET')).toMatchObject({
    status: 200,
    body: { method: 'identity-provider', elevatedUntil: null },
  })
  expect(await call(admissionPath, 'GET')).toMatchObject({
    status: 200,
    body: { jitEnabled: true, revision: 2 },
  })
  expect(await call(sessionPath, 'GET')).toMatchObject({
    status: 200,
    body: {
      authenticated: true,
      userId: ownerId,
      role: 'owner',
      ownerAuthority: true,
    },
  })
  await expectSameSessionCookies()
  await expect(page).toHaveURL(authenticationURL)
  expect(navigations).toHaveLength(0)
  expect(blockedRequests).toEqual([])
  context.off('request', observeBlockedRequests)
  await restoreManualOpen.evaluate((restore) => restore())
  await restoreManualOpen.dispose()

  phase =
    'retry Elevate and verify the live same-session deadline without a write'
  const [manualAuthorization, manualCompletion] = await Promise.all([
    context.waitForEvent('response', {
      predicate: (response) => matches(response, providerOrigin, '/authorize'),
    }),
    context.waitForEvent('response', {
      predicate: (response) =>
        matches(response, consoleOrigin, '/step-up/complete'),
    }),
    retryManualConfirmation.click(),
  ])
  expect(manualAuthorization.status()).toBe(303)
  const manualParameters = new URL(manualAuthorization.url()).searchParams
  expect(manualParameters.getAll('scope')).toEqual(['openid'])
  expect(manualParameters.getAll('prompt')).toEqual(['login'])
  expect(manualParameters.getAll('max_age')).toEqual([maxAge])
  expect(manualCompletion.status()).toBe(200)
  expect(new URL(manualCompletion.url()).searchParams.get('result')).toBe(
    'confirmed',
  )
  await expect(manualPrompt).toBeHidden()
  const manualElevation = await call(elevationPath, 'GET')
  expect(manualElevation).toMatchObject({
    status: 200,
    body: {
      method: 'identity-provider',
      elevatedUntil: expect.any(String),
      windowSeconds: Number(maxAge),
    },
  })
  const remaining = Date.parse(manualElevation.body.elevatedUntil) - Date.now()
  expect(remaining).toBeGreaterThan(0)
  expect(remaining).toBeLessThanOrEqual(
    manualElevation.body.windowSeconds * 1000,
  )
  const localDeadline = await page.evaluate((deadline) => {
    const parts = new Intl.DateTimeFormat(undefined, {
      hour: 'numeric',
      minute: '2-digit',
    }).formatToParts(new Date(deadline))
    return `${parts.find(({ type }) => type === 'hour').value}:${parts.find(({ type }) => type === 'minute').value}`
  }, manualElevation.body.elevatedUntil)
  await setAccountMenuOpen(true)
  await expect(accountMenu).toContainText(localDeadline)
  await expect(elevate).toBeHidden()
  await setAccountMenuOpen(false)
  expect(await call(sessionPath, 'GET')).toMatchObject({
    status: 200,
    body: {
      authenticated: true,
      userId: ownerId,
      role: 'owner',
      ownerAuthority: true,
    },
  })
  await expectSameSessionCookies()
  await expect(page).toHaveURL(authenticationURL)
  expect(navigations).toHaveLength(0)
  await expect(jitAccess).not.toBeChecked()
  await expect(saveSetting).toBeEnabled()
  expect(await call(admissionPath, 'GET')).toMatchObject({
    status: 200,
    body: { jitEnabled: true, revision: 2 },
  })
  expect(manualRequests).toEqual({ starts: 1, authorizations: 1, saves: 0 })

  phase = 'save the preserved draft once without another prompt or replay'
  const waitForAdmissionWrite = () =>
    page.waitForResponse(
      (response) =>
        matches(response, consoleOrigin, admissionPath) &&
        response.request().method() === 'PUT',
    )
  const [manualSave] = await Promise.all([
    waitForAdmissionWrite(),
    saveSetting.click(),
  ])
  expect(manualSave.status()).toBe(200)
  await expect(
    page.getByText('Sign-in admission setting saved and audited.'),
  ).toBeVisible()
  await expect(manualPrompt).toBeHidden()
  expect(await call(admissionPath, 'GET')).toMatchObject({
    status: 200,
    body: { jitEnabled: false, revision: 3 },
  })
  expect(manualRequests).toEqual({ starts: 1, authorizations: 1, saves: 1 })

  phase = 'end the manual window from another tab and refuse the next Save'
  await setAccountMenuOpen(true)
  await expect(elevate).toBeHidden()
  await elevatedAccess(otherTab)
    .getByRole('button', { name: 'End now' })
    .click()
  await expect(elevate).toBeVisible()
  expect(await call(elevationPath, 'GET')).toMatchObject({
    status: 200,
    body: { elevatedUntil: null },
  })
  await setAccountMenuOpen(false)
  await jitAccess.check()
  await providerRestriction.check()
  const [refusedAfterManualEnd] = await Promise.all([
    waitForAdmissionWrite(),
    saveSetting.click(),
  ])
  expect(refusedAfterManualEnd.status()).toBe(403)
  expect(await refusedAfterManualEnd.json()).toMatchObject({
    error: 'step-up-required',
  })
  await expect(prompt).toBeVisible()
  await prompt.getByRole('button', { name: 'Cancel', exact: true }).click()
  await expect(prompt).toBeHidden()
  expect(await call(admissionPath, 'GET')).toMatchObject({
    status: 200,
    body: { jitEnabled: false, revision: 3 },
  })
  expect(manualRequests).toEqual({ starts: 1, authorizations: 1, saves: 2 })
  context.off('request', observeManualRequests)
  await expectSameSessionCookies()
  await expect(page).toHaveURL(authenticationURL)
  expect(navigations).toHaveLength(0)
  console.log(
    'compiled console: manual Elevate preserves the draft, permits one Save and ends across tabs',
  )

  phase = 'sign out through the console session menu'
  await page.locator('.session-menu summary').click()
  await page.getByRole('button', { name: 'Sign out', exact: true }).click()
  await expect(signIn).toBeVisible()
  expect(await credentials()).toEqual([undefined, undefined])
  expect(await readAnonymousSession()).toMatchObject({
    status: 200,
    body: { authenticated: false },
  })

  phase = 'sign in from a saved Authentication link via the synthetic provider'
  await page.goto(consoleOrigin + '/access?tab=authentication')
  const [returnAuthorization, returnCallback] = await Promise.all([
    page.waitForResponse((response) =>
      matches(response, providerOrigin, '/authorize'),
    ),
    page.waitForResponse((response) =>
      matches(response, consoleOrigin, '/api/v1/auth/oidc/callback'),
    ),
    signIn.click(),
  ])
  expect(returnAuthorization.status()).toBe(303)
  expect(returnCallback.status()).toBe(303)

  phase = 'resume the saved Authentication link instead of the console root'
  await expect(page).toHaveURL(authenticationURL)
  await expect(
    page.getByRole('heading', { name: 'Single sign-on' }),
  ).toBeVisible()
  expect(await call(sessionPath, 'GET')).toMatchObject({
    status: 200,
    body: {
      authenticated: true,
      userId: ownerId,
      role: 'owner',
      ownerAuthority: true,
    },
  })
  console.log(
    'compiled console: sign-in, refusal, same-session confirmation and persisted admission verified',
  )
  console.log('compiled console: sign-out and saved sign-in link verified')

  phase = 'open Pre-authorisations and observe the served dependency failure'
  const listPath = '/api/v1/device-enrollment/preauthorizations'
  const waitForList = () =>
    page.waitForResponse((response) =>
      matches(response, consoleOrigin, listPath),
    )
  const [, listCsrf] = await credentials()
  expect(Boolean(listCsrf)).toBe(true)
  const expectUnfilteredList = (response) => {
    const request = response.request()
    const headers = request.headers()
    expect(request.url()).toBe(consoleOrigin + listPath)
    expect(request.method()).toBe('GET')
    expect(request.postData()).toBeNull()
    expect(headers['x-csrf-token'] === listCsrf).toBe(true)
    expect(headers['content-type']).toBeUndefined()
    expect(headers['content-encoding']).toBeUndefined()
    expect(headers['idempotency-key']).toBeUndefined()
    expect(response.headers()['content-type']).toMatch(/^application\/json\b/u)
  }

  await page.goto(consoleOrigin + '/devices/enrolment')
  const [listUnavailable] = await Promise.all([
    waitForList(),
    (async () => {
      const section = page.getByRole('navigation', {
        name: 'Devices navigation',
      })
      const link = section.getByRole('link', {
        name: 'Pre-authorisations',
        exact: true,
      })
      if (!(await link.isVisible())) {
        await section
          .locator(':scope > ul > li')
          .filter({
            has: page.getByRole('link', {
              name: 'Pre-authorisations',
              exact: true,
              includeHidden: true,
            }),
          })
          .getByRole('button')
          .click()
      }
      await link.click()
    })(),
  ])
  await expect(page).toHaveURL(
    consoleOrigin + '/devices/enrolment/pre-authorisations',
  )
  expectUnfilteredList(listUnavailable)
  expect(listUnavailable.status()).toBe(503)
  const failure = await listUnavailable.json()
  expect(failure).toMatchObject({ error: 'unavailable', retryable: true })
  expect(failure).not.toHaveProperty('items')
  const table = page.getByRole('table', {
    name: 'Authorisations, newest first',
  })
  const retry = page
    .getByRole('alert')
    .getByRole('button', { name: 'Try again' })
  await expect(retry).toBeVisible()
  await expect(table).toHaveCount(0)

  phase = 'retry the same served list and receive the stored whitespace name'
  const [listOK] = await Promise.all([waitForList(), retry.click()])
  expectUnfilteredList(listOK)
  expect(listOK.status()).toBe(200)
  const result = await listOK.json()
  expect(result).toMatchObject({
    schemaVersion: 1,
    total: 2,
    nextAuthorizationId: null,
    items: [
      { state: 'active', targetGroupName: 'Fixture group', revokedAt: null },
      {
        state: 'revoked',
        targetGroupName: ' ',
        revokedAt: expect.any(String),
        boundDeviceKeyFingerprint: null,
      },
    ],
  })
  const [active, revoked] = result.items
  expect(active).not.toHaveProperty('capability')
  expect(revoked).not.toHaveProperty('capability')

  phase =
    'render the revoked row with the stored whitespace group name after HTTP 200'
  const retained = table.getByRole('row').filter({ hasText: revoked.id })
  await expect(retained.getByText('revoked', { exact: true })).toBeVisible()
  const current = table.getByRole('row').filter({ hasText: active.id })
  await expect(current.getByText('active', { exact: true })).toBeVisible()
  await expect(retry).toHaveCount(0)
  console.log(
    'compiled console: served unfiltered pre-authorisation list recovered and rendered both rows',
  )
} catch {
  // Playwright exceptions can include a callback URL or the values of cookies.
  // The phase describes the failed assertion group without that evidence.
  console.log(`compiled console failed: ${phase}`)
  process.exitCode = 1
} finally {
  await browser?.close()
}
