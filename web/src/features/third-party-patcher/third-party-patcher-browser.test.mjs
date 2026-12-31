import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'

// @ts-expect-error TS5097 -- Node's direct TypeScript runner needs the source extension.
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import fixture from '../../../e2e/fixtures/third-party-patcher.json' with { type: 'json' }

const base = '/api/v1/settings/third-party-patcher'
const runtimePath = '/api/v1/settings/runtime'
const cataloguePath = '/api/v1/mdm/package-catalogue'
const rolloutKey = 'mdm.appAutoPatch.rolloutOptIn'
const rolloutSetting = {
  key: rolloutKey,
  group: 'signed-packages',
  groupLabel: 'Signed packages',
  label: 'Allow App Auto-Patch rollout',
  description: 'Let BrewMDM send App Auto-Patch to the Macs assigned to it.',
  effect: 'Macs that are already assigned start to receive App Auto-Patch.',
  scope: 'Macs covered by an App Auto-Patch assignment',
  applies: null,
  kind: 'boolean',
  unit: null,
  minimum: null,
  maximum: null,
  maxItems: null,
  maxLength: null,
  atMostSetting: null,
  atLeastSetting: null,
  default: false,
  value: false,
  isDefault: true,
  followsDefault: true,
  savedValueIgnored: false,
  revision: 0,
  updatedAt: null,
  updatedBy: null,
}
const groupId = '33333333-3333-4333-8333-333333333333'
const selectedMac = '44444444-4444-4444-8444-444444444444'
const leftBehindMac = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const reviewMac = 'bbbbbbbb-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const boundTitle = {
  id: '55555555-5555-4555-8555-555555555555',
  displayName: 'Fixture Tool',
  installerIdentifier: 'com.example.tool.pkg',
  targetBundleIdentifier: 'com.example.Tool',
  publisherTeamId: 'ABCDEFGHIJ',
  targetVersionField: 'CFBundleShortVersionString',
  activeRevision: null,
  createdAt: '2026-11-30T16:00:00Z',
  retiredAt: null,
  deliveryRoute: 'patcher',
  patcherLabel: 'fixture-tool',
}
const checkedTitle = {
  itemId: boundTitle.id,
  patcherLabel: 'fixture-tool',
  displayName: 'Fixture Tool',
  targetBundleIdentifier: 'com.example.tool',
  publisherTeamId: 'ABCDEFGHIJ',
  install: 'update',
}
const owner = {
  authenticated: true,
  userId: '22222222-2222-4222-8222-222222222222',
  displayName: 'Fixture Owner',
  role: 'owner',
  ownerAuthority: true,
  scope: 'general',
  capabilities: [
    'operations.read',
    'operations.create',
    'software.manage',
    'governance.read',
    'governance.mutate',
    'device-groups.read',
    'fleet.read',
  ],
  idleExpiresAt: '2099-01-01T01:00:00Z',
  absoluteExpiresAt: '2099-01-01T02:00:00Z',
}
const { release, settings, rendered } = fixture.preview
const oldValues = { ...settings.values }
delete oldValues.CheckIntervalHours
const first = {
  revision: 1,
  release: '1.0.0',
  savedAt: '2026-11-30T16:00:00Z',
  savedBy: owner.userId,
}
const second = { ...first, revision: 2, release }
const revisions = {
  1: {
    ...first,
    preview: {
      release: first.release,
      settings: {
        ...settings,
        values: { ...oldValues, DeadlineDaysHard: 9, RetiredPreference: true },
      },
      issues: [],
      rendered: null,
    },
  },
  2: { ...second, preview: fixture.preview },
}
const previous = {
  publication: 3,
  revision: first.revision,
  release: first.release,
  publishedAt: first.savedAt,
  publishedBy: owner.userId,
  preferencesSha256: 'a'.repeat(64),
  notificationsSha256: '',
  accessSha256: '',
}
const definitionsPath = `${cataloguePath}/definitions`
const definitionsPackage = {
  itemId: '99999999-9999-4999-8999-999999999999',
  revisionId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
  number: 1,
  installerIdentifier: 'com.example.definitions.pkg',
  installerVersion: '1.0',
  publisherTeamId: 'ABCDEFGHIJ',
  signerCommonName: 'Fixture',
  packageSha256: 'f'.repeat(64),
  packageSize: 100,
  admittedAt: first.savedAt,
  admittedByUserId: owner.userId,
  approval: null,
  current: true,
}
const digests = {
  preferencesSha256: rendered.profiles.find(
    ({ payload }) => payload === 'preferences',
  ).sha256,
  notificationsSha256: rendered.profiles.find(
    ({ payload }) => payload === 'notifications',
  ).sha256,
  accessSha256: '', // Available Software is not included in this fixture.
}
const publication = {
  ...previous,
  ...digests,
  publication: 4,
  revision: 2,
  release,
}

test(
  'browser: save, reopen, compare and publish the same patcher policy snapshot',
  { timeout: 60_000 },
  async () => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, hmr: false },
    })
    let browser
    try {
      await server.listen()
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({ serviceWorkers: 'block' })
      const page = await context.newPage()
      page.setDefaultTimeout(7_500)
      await page.addInitScript((fixtureOrigin) => {
        if (window.location.origin !== fixtureOrigin) return
        // Capture the copy action without touching the operating-system clipboard.
        Object.defineProperty(navigator, 'clipboard', {
          value: {
            writeText: async (text) => {
              document.body.dataset.copiedDigest = text
            },
          },
        })
      }, origin)
      // Canned responses, not a second implementation of the policy store.
      let saved = false
      let published = false
      const appAutoPatchRequests = []
      const changes = []
      const assignmentId = '88888888-8888-4888-8888-888888888888'
      const assignmentPath = `${base}/app-auto-patch/assignments`
      let assignmentsUnavailable = false
      let definitions = null
      let definitionUploads = 0
      await context.route('**/*', (route) => {
        const request = route.request()
        const {
          origin: destination,
          pathname,
          searchParams,
        } = new URL(request.url())
        if (destination !== origin) return route.abort()
        if (request.method() === 'GET') {
          if (pathname === assignmentPath) {
            if (assignmentsUnavailable)
              return route.fulfill({
                status: 503,
                json: { error: 'unavailable' },
              })
            const included = changes.length === 1
            return route.fulfill({
              json: {
                optedIn: false,
                truncated: included,
                assignments: included
                  ? [
                      {
                        id: assignmentId,
                        targetKind: 'group',
                        targetId: groupId,
                        name: 'Fixture Macs',
                        effect: 'include',
                        publicationPolicy: 'fixed',
                        contentSha256: 'd'.repeat(64),
                        needsReview: true,
                        settings: changes[0].review.settings ?? {},
                        deliveryReady: false,
                        activeMacs: 2,
                      },
                      {
                        id: '99999999-8888-4888-8888-888888888888',
                        targetKind: 'enrolment',
                        targetId: selectedMac,
                        name: 'Named Direct Mac',
                        effect: 'include',
                        publicationPolicy: 'fixed',
                        contentSha256: 'd'.repeat(64),
                        needsReview: false,
                        settings: {},
                        deliveryReady: true,
                        activeMacs: 1,
                      },
                      {
                        id: '99999999-7777-4777-8777-777777777777',
                        targetKind: 'enrolment',
                        targetId: reviewMac,
                        name: '',
                        effect: 'exclude',
                        publicationPolicy: '',
                        contentSha256: '',
                        needsReview: false,
                        settings: {},
                        deliveryReady: false,
                        activeMacs: 0,
                      },
                    ]
                  : [],
                macs: included
                  ? [
                      {
                        enrolmentId: selectedMac,
                        deviceName: 'Named Scope Mac',
                        state: 'assigned',
                        contentSha256: 'e'.repeat(64),
                        rolloutState: 'held',
                        rolloutReason: 'inventory-required',
                        rolloutFailure: null,
                        observedInstallation: 'unknown',
                        installedBuild: '',
                        patcherLeftBehind: false,
                        definitionFiles: '',
                        definitionFilesObservedAt: null,
                        definitionFilesCurrent: false,
                      },
                      {
                        enrolmentId: reviewMac,
                        deviceName: '',
                        state: 'review-required',
                        contentSha256: '',
                        rolloutState: 'eligible',
                        rolloutReason: 'review-required',
                        rolloutFailure: null,
                        observedInstallation: 'managed',
                        installedBuild: '160',
                        patcherLeftBehind: false,
                        definitionFiles: 'installed',
                        definitionFilesObservedAt: null,
                        definitionFilesCurrent: false,
                      },
                      {
                        enrolmentId: leftBehindMac,
                        deviceName: '',
                        state: 'unassigned',
                        contentSha256: '',
                        rolloutState: 'held',
                        rolloutReason: 'independent-installation',
                        rolloutFailure: null,
                        observedInstallation: 'independent',
                        installedBuild: '',
                        patcherLeftBehind: true,
                        definitionFiles: '',
                        definitionFilesObservedAt: null,
                        definitionFilesCurrent: false,
                      },
                    ]
                  : [],
              },
            })
          }
          if (pathname === definitionsPath)
            return route.fulfill({
              json: {
                admission: {
                  state: 'available',
                  publisherTeams: ['ABCDEFGHIJ'],
                  maxPackageBytes: 1000,
                },
                source: 'https://example.test/source/',
                files: [
                  {
                    path: '/Library/Example/Installomator.sh',
                    size: 8,
                    sha256: 'c'.repeat(64),
                  },
                ],
                packages: definitions === null ? [] : [definitions],
                truncated: false,
              },
            })
          if (pathname === '/api/v1/session')
            return route.fulfill({
              headers: {
                'Set-Cookie':
                  '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
              },
              json: owner,
            })
          if (pathname === '/api/v1/device-groups')
            return route.fulfill({
              json: {
                items: [
                  {
                    id: groupId,
                    name: 'Fixture Macs',
                    description: null,
                    kind: 'static',
                    currentRevision: 2,
                    memberCount: 1,
                    endpointCount: 0,
                    createdAt: first.savedAt,
                    updatedAt: first.savedAt,
                    ownership: null,
                  },
                ],
                nextCursor: null,
              },
            })
          if (pathname === cataloguePath) {
            const narrowed = searchParams.get('search') === 'Fixture Tool'
            return route.fulfill({
              json: {
                admission: {
                  state: 'unavailable',
                  publisherTeams: [],
                  maxPackageBytes: 0,
                },
                items: narrowed
                  ? [
                      boundTitle,
                      {
                        ...boundTitle,
                        id: '66666666-6666-4666-8666-666666666666',
                        displayName: 'Fixture Tool unbound',
                        patcherLabel: null,
                      },
                      {
                        ...boundTitle,
                        id: '77777777-7777-4777-8777-777777777777',
                        displayName: 'Fixture Tool retired',
                        retiredAt: first.savedAt,
                        patcherLabel: 'retired-tool',
                      },
                    ]
                  : [],
                curatedTitles: [],
                truncated: !narrowed,
              },
            })
          }
          if (pathname === runtimePath)
            return route.fulfill({
              json: {
                settings: [rolloutSetting],
                features: [],
                writeAvailable: true,
              },
            })
          if (pathname === base)
            return route.fulfill({
              json: {
                ...fixture.view,
                revisions: saved ? [second, first] : [first],
                publications: published ? [publication, previous] : [previous],
              },
            })
          if (pathname === `${base}/revisions/1`)
            return route.fulfill({ json: revisions[1] })
          if (saved && pathname === `${base}/revisions/2`)
            return route.fulfill({ json: revisions[2] })
          if (!pathname.startsWith('/api/')) return route.continue()
        }
        if (
          request.method() === 'PUT' &&
          pathname === `${runtimePath}/${rolloutKey}`
        ) {
          return route.fulfill({
            json: {
              setting: {
                ...rolloutSetting,
                value: true,
                isDefault: false,
                followsDefault: false,
                revision: 1,
                updatedAt: first.savedAt,
                updatedBy: owner.userId,
              },
            },
          })
        }
        if (request.method() === 'POST') {
          if (pathname === definitionsPath) {
            definitionUploads += 1
            if (definitionUploads === 1)
              return route.fulfill({
                status: 422,
                json: { error: 'package-refused', reason: 'target' },
              })
            definitions = definitionsPackage
            return route.fulfill({ status: 201, json: definitions })
          }
          if (
            pathname ===
            `${definitionsPath}/${definitionsPackage.itemId}/revisions/${definitionsPackage.revisionId}/approval`
          ) {
            expect(request.postDataJSON()).toEqual({
              packageSha256: definitionsPackage.packageSha256,
            })
            definitions = {
              ...definitionsPackage,
              approval: { at: first.savedAt, byUserId: owner.userId },
            }
            return route.fulfill({ json: definitions })
          }
          if (pathname === assignmentPath) {
            changes.push(request.postDataJSON())
            return route.fulfill({ json: { id: assignmentId } })
          }
          if (pathname === `${base}/app-auto-patch/preview`) {
            const draft = request.postDataJSON()
            appAutoPatchRequests.push(draft)
            return route.fulfill({
              json: {
                release: '4.1.0-160',
                installerSha256: 'c'.repeat(64),
                contentSha256: (draft.titles === undefined ? 'd' : 'e').repeat(
                  64,
                ),
                titlePreferencesSha256:
                  draft.titles === undefined ? '' : 'f'.repeat(64),
                replacementNotice:
                  'Installing this release removes App Auto-Patch 3.x.',
                approvals: ['Its root helper can change other apps.'],
                ignoreExternalDrives: true,
                settings: draft.settings ?? {},
                titles: draft.titles === undefined ? [] : [checkedTitle],
                scope:
                  draft.groupId === undefined
                    ? null
                    : {
                        groupId,
                        revision: 2,
                        asOf: first.savedAt,
                        macs: [
                          {
                            enrolmentId: selectedMac,
                            deviceName: 'Fixture Mac',
                          },
                        ],
                      },
                preferences: {
                  domain: 'xyz.techitout.appAutoPatch',
                  identifier:
                    'com.brewmdm.third-party-patcher.app-auto-patch.preferences',
                  sha256: 'b'.repeat(64),
                },
              },
            })
          }
          if (!saved && pathname === `${base}/revisions`) {
            saved = true
            return route.fulfill({ status: 201, json: revisions[2] })
          }
          if (saved && !published && pathname === `${base}/publications`) {
            published = true
            return route.fulfill({ status: 201, json: publication })
          }
        }
        return route.fulfill({ status: 404, json: { error: 'not-found' } })
      })

      const entry = page.getByRole('link', {
        name: 'Third-Party-Patcher',
        exact: true,
      })
      await page.goto(`${origin}/settings/all?q=third-party-patcher`, {
        waitUntil: 'commit',
      })
      await expect(entry).toBeVisible({ timeout: 15_000 })
      await entry.click()
      await expect(page).toHaveURL(`${origin}/settings/third-party-patcher`)
      const appAutoPatch = page.getByRole('region', {
        name: 'App Auto-Patch',
        exact: true,
      })
      const valueFor = (panel, label) =>
        panel
          .locator('dl > div')
          .filter({ has: page.getByText(label, { exact: true }) })
          .locator('dd')
      const chosenSettings = {
        deferralMinutes: 1440,
        deadlineDays: 3,
        notifications: false,
        updateWithoutLogin: true,
      }
      const contentDigest = valueFor(appAutoPatch, 'Content SHA-256')
      const preferencesDigest = valueFor(appAutoPatch, 'Preferences SHA-256')
      const timing = appAutoPatch.getByLabel('Effective timing on macOS')
      const expectTimingUnobserved = async () => {
        await expect(timing.locator('dt')).toHaveText([
          'Deferral prompt timeout',
          'Quiet mode',
          'Hard deadline',
        ])
        await expect(timing.locator('dd')).toHaveText([
          'Not observed',
          'Not observed',
          'Not observed',
        ])
      }
      const packageFile = appAutoPatch.getByLabel(
        'Signed definitions package (.pkg)',
      )
      const uploadPackage = async () => {
        await packageFile.setInputFiles({
          name: 'definitions.pkg',
          mimeType: 'application/octet-stream',
          buffer: Buffer.from('fixture'),
        })
        await appAutoPatch
          .getByRole('button', { name: 'Upload and verify' })
          .click()
      }
      await expect(
        appAutoPatch.getByText('No definitions package has been uploaded.'),
      ).toBeVisible()
      await uploadPackage()
      await expect(
        appAutoPatch.getByText(/it must install exactly the reviewed files/),
      ).toBeVisible()
      await uploadPackage()
      await appAutoPatch
        .getByRole('button', { name: 'Approve package' })
        .click()
      await expect(
        appAutoPatch.getByText(/Record earlier assignments again/),
      ).toBeVisible()
      await expect(
        appAutoPatch.getByRole('button', { name: 'Approve package' }),
      ).toHaveCount(0)
      const externalDrives = appAutoPatch.getByLabel(
        'Ignore apps on external drives',
      )
      await externalDrives.selectOption('on')
      await appAutoPatch
        .getByRole('button', { name: 'Generate preview' })
        .click()
      await expect(contentDigest).toHaveText('d'.repeat(64))
      await expect(preferencesDigest).toHaveText('b'.repeat(64))
      await expect(
        appAutoPatch.getByText(
          'Installing this release removes App Auto-Patch 3.x.',
        ),
      ).toBeVisible()
      await expect(
        appAutoPatch.getByText('Its root helper can change other apps.'),
      ).toBeVisible()
      // Without a reviewed title nothing is sent, so nothing is locked.
      const locked = appAutoPatch.getByText(/a user cannot add titles/)
      await expect(locked).toHaveCount(0)
      await expect(
        appAutoPatch.getByText('No group selected. No Macs targeted.'),
      ).toBeVisible()
      // The form refuses what the server would, before anything is sent.
      const generate = appAutoPatch.getByRole('button', {
        name: 'Generate preview',
      })
      const longest = appAutoPatch.getByLabel('Longest deferral (minutes)')
      const withoutLogin = appAutoPatch.getByLabel(
        'Update closed apps when nobody is signed in',
      )
      await expect(withoutLogin).toHaveValue('off')
      await expect(valueFor(appAutoPatch, 'Closed app updates')).toHaveText(
        'While App Auto-Patch is running',
      )
      const installBy = appAutoPatch.getByLabel('Install deadline (days)')
      await longest.fill('10081')
      await expect(
        appAutoPatch.getByText(/Enter a whole number from 1 to 10080 minutes/),
      ).toBeVisible()
      await expect(generate).toBeDisabled()
      await longest.fill('1440')
      await installBy.fill('7')
      await expect(generate).toBeDisabled()
      await installBy.fill('3')
      await appAutoPatch
        .getByLabel('App Auto-Patch notifications')
        .selectOption('off')
      await withoutLogin.selectOption('on')
      const targetGroup = appAutoPatch.getByLabel('Proposed device group')
      await targetGroup.selectOption(groupId)
      await expect(
        appAutoPatch.getByText('b'.repeat(64), { exact: true }),
      ).toHaveCount(0)
      await appAutoPatch
        .getByRole('button', { name: 'Generate preview' })
        .click()
      await expect(
        appAutoPatch.getByRole('link', { name: 'Fixture Mac', exact: true }),
      ).toHaveAttribute('href', `/devices/enrolments/${selectedMac}`)
      expect(appAutoPatchRequests).toEqual([
        { release: '4.1.0-160', ignoreExternalDrives: true },
        {
          release: '4.1.0-160',
          ignoreExternalDrives: true,
          groupId,
          settings: chosenSettings,
        },
      ])
      await expect(valueFor(appAutoPatch, 'Longest deferral')).toHaveText(
        '1440 minutes',
      )
      await expect(valueFor(appAutoPatch, 'Deadline')).toHaveText(
        '3 days into a weekly cycle',
      )
      await expect(valueFor(appAutoPatch, 'Notifications')).toHaveText('Hidden')
      await expect(valueFor(appAutoPatch, 'Closed app updates')).toHaveText(
        'Even when nobody is signed in',
      )
      expect(saved).toBe(false)
      expect(published).toBe(false)
      await expectTimingUnobserved()
      await expect(
        appAutoPatch.getByText('No current assignments.'),
      ).toBeVisible()
      const previousProvider = page.getByRole('region', {
        name: 'Previous provider',
      })
      await expect(
        previousProvider.getByRole('button', { name: 'Open latest revision' }),
      ).toBeVisible()
      await expect(
        previousProvider.getByRole('button', { name: 'Approve and assign' }),
      ).toHaveCount(0)
      await expect(
        appAutoPatch.getByRole('button', { name: 'Open latest revision' }),
      ).toHaveCount(0)
      const assign = appAutoPatch.getByRole('button', {
        name: 'Approve and assign',
      })
      // Each change names its target and reach, and cancelling writes nothing.
      const reviewChange = async (open, title, ...facts) => {
        const dialog = page.getByRole('dialog', { name: title })
        await open.click()
        for (const fact of facts) await expect(dialog).toContainText(fact)
        await dialog.getByRole('button', { name: 'Cancel' }).click()
        await expect(dialog).toHaveCount(0)
        await open.click()
        return dialog
      }
      const target = appAutoPatch.getByLabel('Assignment target')
      await target.selectOption(selectedMac)
      const excluding = await reviewChange(
        appAutoPatch.getByRole('button', { name: 'Exclude target' }),
        'Exclude from App Auto-Patch?',
        'Mac: Fixture Mac',
        'This Mac only',
      )
      await excluding.getByRole('button', { name: 'Cancel' }).click()
      await target.selectOption('')
      const assigning = await reviewChange(
        assign,
        'Assign App Auto-Patch?',
        'Device group: Fixture Macs',
        '1 active Mac in the group now, and any that join later.',
        'Rollout is off, so nothing is sent until it is turned on.',
      )
      expect(changes).toEqual([])
      await assigning
        .getByRole('button', { name: 'Assign', exact: true })
        .click()
      await expect(appAutoPatch.getByText(/New review required/)).toBeVisible()
      await expect(
        appAutoPatch.getByText(/Only part of the Mac list/),
      ).toBeVisible()
      // Only the Mac with a copy left behind carries the notice.
      const notice = appAutoPatch.getByText(/without BrewMDM's preferences/)
      await expect(notice).toHaveCount(1)
      await expect(
        appAutoPatch
          .getByRole('row')
          .filter({ hasText: /without BrewMDM's preferences/ }),
      ).toContainText(leftBehindMac)
      const effectiveScope = appAutoPatch.getByRole('table', {
        name: 'Effective scope by Mac',
      })
      await expect(
        effectiveScope.getByRole('row').filter({ hasText: reviewMac }),
      ).toContainText('Held. The assignment needs a new review')
      await expect(appAutoPatch.getByText(/another manager/)).toHaveCount(0)
      expect(changes[0]).toEqual({
        targetKind: 'group',
        targetId: groupId,
        effect: 'include',
        publicationPolicy: 'fixed',
        contentSha256: 'd'.repeat(64),
        review: {
          release: '4.1.0-160',
          ignoreExternalDrives: true,
          titles: [],
          settings: chosenSettings,
        },
      })
      await expect(
        appAutoPatch.getByText(
          /Longest deferral 1440 minutes\. Deadline 3 days into a weekly cycle\. Notifications hidden\./,
        ),
      ).toBeVisible()
      const currentAssignments = appAutoPatch.getByRole('table', {
        name: 'Current assignments',
      })
      await expect(currentAssignments).toContainText(
        'Updates closed apps even when nobody is signed in.',
      )
      await expect(
        currentAssignments.getByRole('link', {
          name: 'Named Direct Mac',
          exact: true,
        }),
      ).toHaveAttribute('href', `/devices/enrolments/${selectedMac}`)
      await expect(
        currentAssignments.getByRole('link', {
          name: reviewMac,
          exact: true,
        }),
      ).toHaveAttribute('href', `/devices/enrolments/${reviewMac}`)
      await expect(
        currentAssignments.getByRole('row').filter({ hasText: 'Fixture Macs' }),
      ).toContainText('d'.repeat(12))
      await expect(currentAssignments.getByText('d'.repeat(64))).toHaveCount(0)
      await currentAssignments
        .getByRole('row')
        .filter({ hasText: 'Fixture Macs' })
        .getByRole('button', { name: 'Copy content digest', exact: true })
        .click()
      await expect
        .poll(() =>
          page.evaluate(() => document.body.dataset.copiedDigest ?? ''),
        )
        .toBe('d'.repeat(64))

      await expect(
        effectiveScope.getByRole('link', {
          name: 'Named Scope Mac',
          exact: true,
        }),
      ).toHaveAttribute('href', `/devices/enrolments/${selectedMac}`)
      await expect(
        effectiveScope.getByRole('link', {
          name: leftBehindMac,
          exact: true,
        }),
      ).toHaveAttribute('href', `/devices/enrolments/${leftBehindMac}`)
      await expect(
        effectiveScope.getByRole('row').filter({ hasText: 'Named Scope Mac' }),
      ).toContainText('e'.repeat(12))
      await expect(effectiveScope.getByText('e'.repeat(64))).toHaveCount(0)
      await effectiveScope
        .getByRole('row')
        .filter({ hasText: 'Named Scope Mac' })
        .getByRole('button', { name: 'Copy content digest', exact: true })
        .click()
      await expect
        .poll(() =>
          page.evaluate(() => document.body.dataset.copiedDigest ?? ''),
        )
        .toBe('e'.repeat(64))

      const withdrawing = await reviewChange(
        currentAssignments
          .getByRole('row')
          .filter({ hasText: 'Fixture Macs' })
          .getByRole('button', { name: 'Withdraw', exact: true }),
        'Withdraw this assignment?',
        'Device group: Fixture Macs',
        'At least 2 active Macs in the group now, and any that join later.',
      )
      expect(changes).toHaveLength(1)
      await withdrawing
        .getByRole('button', { name: 'Withdraw assignment' })
        .click()
      await expect(
        appAutoPatch.getByText('No current assignments.'),
      ).toBeVisible()
      expect(changes[1]).toEqual({
        targetKind: 'group',
        targetId: groupId,
        effect: 'withdraw',
        expectedId: assignmentId,
      })
      assignmentsUnavailable = true
      await appAutoPatch
        .getByRole('button', { name: 'Refresh assignments' })
        .click()
      await expect(
        appAutoPatch.getByText(/Could not read assignments/),
      ).toBeVisible()
      await expect(
        appAutoPatch.getByRole('button', { name: 'Approve and assign' }),
      ).toHaveCount(0)
      assignmentsUnavailable = false
      await externalDrives.selectOption('off')
      await expect(
        appAutoPatch.getByRole('link', { name: 'Fixture Mac', exact: true }),
      ).toHaveCount(0)
      await expect(
        appAutoPatch.getByText('b'.repeat(64), { exact: true }),
      ).toHaveCount(0)
      await targetGroup.selectOption('')
      await externalDrives.selectOption('on')
      await longest.fill('')
      await installBy.fill('')
      await appAutoPatch
        .getByLabel('App Auto-Patch notifications')
        .selectOption('')
      await withoutLogin.selectOption('off')
      const findTitle = appAutoPatch.getByRole('searchbox', {
        name: 'Find catalogue titles',
      })
      await expect(
        appAutoPatch.getByText('Some matches are hidden.', { exact: false }),
      ).toBeVisible()
      await findTitle.fill('Fixture Tool')
      await appAutoPatch
        .getByRole('button', { name: 'Search catalogue' })
        .click()
      const titleChoice = appAutoPatch.getByLabel('Add a catalogue title')
      await expect(titleChoice.locator('option')).toHaveText([
        'Select an update-only title',
        'Fixture Tool (com.example.Tool)',
      ])
      await titleChoice.selectOption(boundTitle.id)
      await appAutoPatch
        .getByRole('button', { name: 'Generate preview' })
        .click()
      const checked = appAutoPatch.getByRole('table', {
        name: 'Checked catalogue titles',
      })
      await expect(checked.getByRole('cell')).toHaveText([
        'Fixture Tool',
        'fixture-tool',
        'com.example.tool',
        'ABCDEFGHIJ',
        'Update only',
      ])
      await expect(contentDigest).toHaveText('e'.repeat(64))
      await expect(locked).toBeVisible()
      await expect(preferencesDigest).toHaveText('b'.repeat(64))
      expect(appAutoPatchRequests[2]).toEqual({
        release: '4.1.0-160',
        ignoreExternalDrives: true,
        titles: [{ itemId: boundTitle.id, patcherLabel: 'fixture-tool' }],
      })
      await expect(
        appAutoPatch.getByText('No group selected. No Macs targeted.'),
      ).toBeVisible()
      await appAutoPatch
        .getByRole('button', { name: 'Remove Fixture Tool' })
        .click()
      await expect(checked).toHaveCount(0)
      await expect(contentDigest).toHaveCount(0)
      await expect(
        appAutoPatch.getByText('b'.repeat(64), { exact: true }),
      ).toHaveCount(0)
      expect(saved).toBe(false)
      expect(published).toBe(false)
      const current = page.getByTestId('patcher-published')
      const publishedRevision = valueFor(current, 'Published revision')
      const save = page.getByRole('button', { name: 'Save revision' })
      const preview = page.getByRole('button', { name: 'Preview', exact: true })
      await page.getByRole('button', { name: 'Open latest revision' }).click()
      await expect(save).toBeDisabled()
      await page
        .getByLabel('Patcher release', { exact: true })
        .selectOption(release)
      const deadline = page.getByLabel('Deadline (days)', { exact: true })
      await expect(deadline).toHaveValue('9')
      await deadline.fill('10')
      const unsupported = page.getByTestId('patcher-unsupported')
      await expect(unsupported).toContainText('RetiredPreference')
      await expect(preview).toBeDisabled()
      await expect(save).toBeDisabled()
      await expect(
        page.getByLabel('Check versions every (hours)', { exact: true }),
      ).toHaveValue('12')
      await unsupported
        .getByRole('button', { name: 'Remove unsupported settings' })
        .click()
      await expect(unsupported).toHaveCount(0)

      const post = (path) =>
        page.waitForRequest(
          (request) =>
            request.method() === 'POST' &&
            request.url() === `${origin}${base}${path}`,
        )
      const [saveRequest] = await Promise.all([
        post('/revisions'),
        save.click(),
      ])
      expect(saveRequest.postDataJSON()).toEqual({
        release,
        settings,
        expectedRevision: 1,
      })
      await expect(
        page.getByRole('button', { name: 'Open revision 2', exact: true }),
      ).toBeVisible()
      await expect(publishedRevision).toHaveText('1')
      await expect(current).toContainText('2 (not published)')

      await page.reload()
      await page
        .getByRole('button', { name: 'Open revision 2', exact: true })
        .click()
      await expect(page.getByTestId('patcher-editing')).toHaveText(
        'Editing saved revision 2',
      )
      await expect(deadline).toHaveValue('10')
      const reopened = page.getByTestId('patcher-preview')
      const preferences = reopened.getByRole('region', {
        name: 'Patcher settings',
      })
      await preferences.locator('summary').click()
      await expect(
        valueFor(preferences, 'DeadlineDaysHard (integer)'),
      ).toHaveText('10')
      await expect(
        valueFor(preferences, 'QuietApplyEnabled (boolean)'),
      ).toHaveText('On')
      await expect(
        preferences.getByText(/^DialogTimeoutDeferralAction/),
      ).toHaveCount(0)
      await reopened.getByText(/upstream keys left out$/).click()
      await expect(
        valueFor(reopened, 'DialogTimeoutDeferralAction'),
      ).toContainText('no released program reads it')

      await page
        .getByRole('button', { name: 'Compare 2 with published', exact: true })
        .click()
      const comparison = page.getByTestId('patcher-comparison')
      await expect(comparison.getByRole('heading')).toHaveText(
        'Revision 1 to 2',
      )
      await expect(valueFor(comparison, 'Deadline')).toHaveText('9 to 10')
      await expect(valueFor(comparison, 'RetiredPreference')).toHaveText(
        'On to Left out',
      )

      await page
        .getByRole('button', { name: 'Publish revision 2', exact: true })
        .click()
      const confirm = page.getByRole('dialog', { name: 'Publish this profile' })
      await expect(
        confirm.getByText('Revision 2', { exact: true }),
      ).toBeVisible()
      const [publishRequest] = await Promise.all([
        post('/publications'),
        confirm.getByRole('button', { name: 'Publish', exact: true }).click(),
      ])
      expect(publishRequest.postDataJSON()).toEqual({
        revision: 2,
        expectedPublication: 3,
        ...digests,
      })
      await expect(publishedRevision).toHaveText('2')
      await expect(current).toContainText('2 (published)')
      await expectTimingUnobserved()

      await appAutoPatch
        .getByRole('link', { name: 'App Auto-Patch rollout setting' })
        .click()
      await expect(page).toHaveURL(
        `${origin}/settings/features#setting-${rolloutKey}`,
      )
      const optIn = page.getByRole('switch', { name: rolloutSetting.label })
      await expect(optIn).toBeVisible()
      await expect(optIn).not.toBeChecked()
      const row = page.locator(`[data-setting-key="${rolloutKey}"]`)
      await expect(
        row.getByRole('button', { name: 'Save', exact: true }),
      ).toBeDisabled()
      await optIn.check()
      const saveSetting = row.getByRole('button', { name: 'Save', exact: true })
      const turnOn = page.getByRole('dialog', { name: 'Turn on this setting?' })
      await saveSetting.click()
      await expect(turnOn).toContainText(rolloutSetting.label)
      await expect(turnOn).toContainText(rolloutSetting.scope)
      await turnOn.getByRole('button', { name: 'Cancel' }).click()
      await expect(turnOn).toHaveCount(0)
      await expect(optIn).not.toBeChecked()
      await optIn.check()
      await saveSetting.click()
      const [settingRequest] = await Promise.all([
        page.waitForRequest(
          (request) =>
            request.method() === 'PUT' &&
            request.url() === `${origin}${runtimePath}/${rolloutKey}`,
        ),
        turnOn.getByRole('button', { name: 'Turn on', exact: true }).click(),
      ])
      expect(settingRequest.postDataJSON()).toEqual({
        value: true,
        expectedRevision: 0,
      })
      await expect(row.getByText(/In force: On/)).toBeVisible()
    } finally {
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)
