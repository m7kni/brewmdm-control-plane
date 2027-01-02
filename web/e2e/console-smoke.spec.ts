import { consoleRoutes } from '../src/app/route-manifest'
import { operatorHome } from '../src/app/operator-navigation'
import { Buffer } from 'node:buffer'
import { stdout } from 'node:process'
import type { Locator, Page, Route } from '@playwright/test'
import {
  fleetCheckInHours,
  type MaintenanceHealthDomain,
  type MDMLocalAdminProfile,
} from '../src/admin-api'
import type { CommandAnalyticsFleet } from '../src/admin-api-command-analytics'
import type { ConsoleCapability } from '../src/auth-client'
import type { AccessUserPage } from '../src/features/access/access-api'
import type { CheckPolicy } from '../src/features/compliance-check-policies/check-policy-api'
import type {
  ManagedScriptDetail,
  ManagedScriptSummary,
  ManagedScriptRun,
} from '../src/features/managed-scripts/managed-scripts-api'
import type {
  OutboundMailView,
  RuntimeSetting,
} from '../src/features/runtime-settings/runtime-settings-api'
import cohortLimits from '../../api/cohort-limits.v1.json' with { type: 'json' }
import securityBaselineFixture from '../../internal/httpapi/testdata/security-baseline/observed.json' with { type: 'json' }
import adeProfileFixture from '../../internal/mdm/adeprofile/testdata/console/page.json' with { type: 'json' }
import adeChangeFixture from '../../internal/mdm/adeprofile/testdata/console/change.json' with { type: 'json' }
import adePageFixture from '../src/features/fleet/ade-page.fixture.json' with { type: 'json' }
import retainedAppsFixture from '../../internal/httpapi/testdata/apps-catalogue/latest-unavailable.json' with { type: 'json' }
import macDeviceFactsV4 from '../test/fixtures/device-facts-macos-v4.json' with { type: 'json' }
import multipleAppsLocations from '../../internal/httpapi/testdata/apps-catalogue/two-libraries.json' with { type: 'json' }
import packageCatalogueFixture from '../../internal/httpapi/testdata/mdm-package-catalogue/catalogue.json' with { type: 'json' }
import packageItemFixture from '../../internal/httpapi/testdata/mdm-package-catalogue/item-detail.json' with { type: 'json' }
import managedRequestsFixture from '../../internal/httpapi/testdata/mdm-package-catalogue/self-service-requests.json' with { type: 'json' }
import offersFixture from '../../internal/httpapi/testdata/mdm-package-catalogue/self-service-offers.json' with { type: 'json' }
import mdmDeviceEvidence from '../src/features/mdm-declarations/device-evidence.fixture.json' with { type: 'json' }
import postureDeviceFixture from '../src/features/mdm-posture/device.fixture.json' with { type: 'json' }
import postureFleetFixture from '../src/features/mdm-posture/fleet.fixture.json' with { type: 'json' }
import contactVectors from '../../internal/runtimesettings/testdata/organisation-values.v1.json' with { type: 'json' }
import type { SetupProgress } from '../src/features/setup-progress/setup-progress-api'
import cohortsChoicesFixture from '../src/features/mdm-cohorts/choices.fixture.json' with { type: 'json' }
import cohortsPageFixture from '../src/features/mdm-cohorts/page.fixture.json' with { type: 'json' }
import libraryFixture from '../src/features/mdm-configuration/library.fixture.json' with { type: 'json' }
import configurationFixture from '../src/features/mdm-configuration/configuration.fixture.json' with { type: 'json' }
import updateLatestViewFixture from '../src/features/mdm-update-latest/view.fixture.json' with { type: 'json' }
import { expect, gotoWithoutShell, test } from './fixtures/console-test'
import {
  openConsoleSection,
  openConsoleSessionMenu,
  openConsoleSessionPanel,
  openConsoleTab,
} from './fixtures/console-navigation'
import {
  certificateListHref,
  certificateRow,
  certificateWarningDays,
  certificateWarningKey,
  certificateWarningLabel,
  installCertificateWarningSetting,
  installFleetCertificateFixture,
} from './fixtures/fleet-certificates'
import fileVaultDescriptor from './fixtures/filevault-editor-descriptor.json' with { type: 'json' }
import { localOrigin } from './fixtures/local-origin'
import {
  lifecycleDeadlineFixture,
  ownerReadResponseFixtures,
} from './fixtures/owner-device-fixture'
import patcherFixture from './fixtures/third-party-patcher.json' with { type: 'json' }
import pppcDescriptor from './fixtures/pppc-editor-descriptor.json' with { type: 'json' }
import roleCapabilities from './fixtures/role-capabilities.json' with { type: 'json' }
import sysextDescriptor from './fixtures/sysext-editor-descriptor.json' with { type: 'json' }

// The short functional browser smoke every pull request, main push and gate runs (just
// test-console-smoke): sign in, move through the shell, and follow links between
// device and directory-user records, and reach Signed packages from Library.
const csrf = 'console-smoke-csrf'
const csrfCookie = `__Host-brewmdm-csrf=${csrf}; Path=/; Secure; SameSite=Strict`

// Search binds to the proof sent on the first session read, not a cookie
// returned by that read. Signed-in fixtures start after the callback.
async function seedSearchProof(page: Page) {
  await page.context().addCookies([
    {
      name: '__Host-brewmdm-csrf',
      value: csrf,
      domain: new URL(localOrigin).hostname,
      path: '/',
      secure: true,
      sameSite: 'Strict',
    },
  ])
}

async function failureTokenColour(page: Page) {
  return page.evaluate(() => {
    const probe = document.createElement('span')
    probe.style.color = 'var(--color-status-fail)'
    document.body.append(probe)
    const colour = getComputedStyle(probe).color
    probe.remove()
    return colour
  })
}

async function expectControlContrast(control: Locator) {
  await expect(control).toBeVisible()
  const { text, edge, borderWidth } = await control.evaluate((element) => {
    const canvas = document.createElement('canvas')
    canvas.width = canvas.height = 1
    const context = canvas.getContext('2d')!
    const paint = (colour: string) => {
      context.fillStyle = colour
      context.fillRect(0, 0, 1, 1)
    }
    const luminance = () => {
      const [red, green, blue] = context.getImageData(0, 0, 1, 1).data
      const linear = (channel: number) => {
        const value = channel / 255
        return value <= 0.04045
          ? value / 12.92
          : ((value + 0.055) / 1.055) ** 2.4
      }
      return (
        0.2126 * linear(red!) + 0.7152 * linear(green!) + 0.0722 * linear(blue!)
      )
    }
    const ratio = (a: number, b: number) =>
      (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05)
    // Composite the flat surfaces behind these controls, including transparent
    // controls in the account drawer. Canvas resolves CSS colour spaces to sRGB.
    const surfaces: string[] = []
    for (
      let parent = element.parentElement;
      parent;
      parent = parent.parentElement
    )
      surfaces.unshift(getComputedStyle(parent).backgroundColor)
    for (const surface of surfaces) paint(surface)
    const outside = luminance()
    const style = getComputedStyle(element)
    paint(style.backgroundColor)
    const inside = luminance()
    paint(style.borderTopColor)
    const border = luminance()
    context.clearRect(0, 0, 1, 1)
    for (const surface of surfaces) paint(surface)
    paint(style.backgroundColor)
    paint(style.color)
    return {
      text: ratio(luminance(), inside),
      edge: Math.min(ratio(border, inside), ratio(border, outside)),
      borderWidth: parseFloat(style.borderTopWidth),
    }
  })
  expect(text, 'control text contrast').toBeGreaterThanOrEqual(4.5)
  expect(borderWidth, 'visible control border').toBeGreaterThan(0)
  expect(edge, 'control border contrast').toBeGreaterThanOrEqual(3)
}

const device = ownerReadResponseFixtures.listDevices.items[0]!
const activationAt = '2026-08-08T10:10:00.000Z'
const setupProgressPath = `/api/v1/devices/${device.id}/setup-progress`
const setupProgress: SetupProgress = {
  enrolmentId: '77777777-7777-4777-8777-777777777777',
  generation: '88888888-8888-4888-8888-888888888888',
  generationStartedAt: '2026-08-08T10:00:00Z',
  readAt: '2026-08-08T11:00:00Z',
  lastContactAt: '2026-08-08T10:45:00Z',
  agentLastContactAt: null,
  agentRequired: true,
  tasks: [
    {
      task: 'enrolment',
      state: 'done',
      reason: 'enrolled',
      nextStep: 'none',
      evidencedAt: activationAt,
      source: null,
      software: null,
    },
    {
      task: 'agent',
      state: 'unknown',
      reason: 'agent-generation-unproven',
      nextStep: 'check-agent',
      evidencedAt: null,
      source: null,
      software: null,
    },
    {
      task: 'policy',
      state: 'unknown',
      reason: 'policy-generation-unproven',
      nextStep: 'review-policy',
      evidencedAt: null,
      source: null,
      software: null,
    },
    {
      task: 'software',
      state: 'waiting',
      reason: 'software-acknowledged',
      nextStep: 'wait',
      evidencedAt: '2026-08-08T10:45:00Z',
      source: 'catalogue',
      software: {
        name: 'Example Tool',
        bundleIdentifier: 'com.example.tool',
        expectedVersion: '1.2.3',
        observedVersion: null,
        required: 1,
        observed: 0,
        truncated: false,
      },
    },
  ],
  homebrewSequence: null,
}

// An anonymous projection carries only the OIDC-only fields.
const anonymous = {
  authenticated: false,
  userId: null,
  displayName: null,
  role: null,
  ownerAuthority: false,
  capabilities: [],
  scope: null,
  idleExpiresAt: null,
  absoluteExpiresAt: null,
}

const owner = {
  authenticated: true,
  userId: '33333333-3333-4333-8333-333333333333',
  displayName: 'Owner',
  role: 'owner',
  ownerAuthority: true,
  capabilities: ['fleet.read', 'operations.read', 'policy.read'],
  scope: 'general',
  idleExpiresAt: '2026-08-08T12:00:00Z',
  absoluteExpiresAt: '2026-08-08T13:00:00Z',
}

const directoryStorage = {
  revision: 0,
  restartPending: false,
  location: 'directory',
  endpoint: '',
  region: '',
  bucket: '',
  prefix: '',
  accessKeyId: '',
}

async function installConsole(
  page: Page,
  {
    notificationSink,
    assignedUsers = false,
    outboundMail = false,
    intune = false,
    applePushSetup = false,
    maintenance,
    metadataRead = false,
    signedPackages = false,
    people,
    authentication = false,
    inventoryOperator = false,
    operatorPreset = false,
    certificateWarningAccess = false,
    policyCeilings = false,
    commandAnalytics = false,
    commandRunner = false,
    versionLockAuthor = false,
    adeProfileManager = false,
    groupManager = false,
    deviceViewAdmin = false,
    fleetReadDenied = false,
    signedInOwner = false,
    operationCancel = false,
  }: {
    notificationSink?: 'paused' | 'failing'
    assignedUsers?: boolean
    outboundMail?: boolean
    intune?: boolean
    applePushSetup?: boolean
    maintenance?: readonly MaintenanceHealthDomain[]
    metadataRead?: boolean
    signedPackages?: boolean
    people?: () => AccessUserPage
    authentication?: boolean
    inventoryOperator?: boolean
    operatorPreset?: boolean
    certificateWarningAccess?: boolean
    policyCeilings?: boolean
    commandAnalytics?: boolean
    commandRunner?: boolean
    versionLockAuthor?: boolean
    adeProfileManager?: boolean
    groupManager?: boolean
    deviceViewAdmin?: boolean
    fleetReadDenied?: boolean
    signedInOwner?: boolean
    operationCancel?: boolean
  } = {},
) {
  let signedIn = signedInOwner
  const session = signedInOwner
    ? {
        ...owner,
        capabilities: roleCapabilities.owner,
      }
    : assignedUsers
      ? {
          ...owner,
          role: 'auditor',
          displayName: 'Auditor',
          capabilities: ['fleet.read', 'fleet.metadata.read'],
        }
      : notificationSink
        ? {
            ...owner,
            capabilities: [...owner.capabilities, 'notifications.manage'],
          }
        : outboundMail || intune
          ? {
              ...owner,
              capabilities: [
                ...owner.capabilities,
                'governance.read',
                'governance.mutate',
              ],
            }
          : applePushSetup
            ? {
                ...owner,
                capabilities: [...owner.capabilities, 'device.approve'],
              }
            : maintenance !== undefined
              ? {
                  ...owner,
                  capabilities: [...owner.capabilities, 'governance.read'],
                }
              : metadataRead
                ? {
                    ...owner,
                    capabilities: [
                      ...owner.capabilities,
                      'fleet.metadata.read',
                    ],
                  }
                : signedPackages
                  ? {
                      ...owner,
                      capabilities: [
                        ...owner.capabilities,
                        'operations.create',
                        'software.manage',
                        'catalogue.requests.read',
                      ],
                    }
                  : policyCeilings
                    ? {
                        ...owner,
                        capabilities: [
                          ...owner.capabilities,
                          'conformance.read',
                          'policy.activate',
                        ],
                      }
                    : operatorPreset
                      ? {
                          ...owner,
                          displayName: 'Operator',
                          role: 'operator',
                          capabilities: roleCapabilities.operator,
                        }
                      : owner
  const asInventoryOperator = inventoryOperator && !people
  const fleetDevice = asInventoryOperator
    ? { ...device, mdmEnrolment: { status: 'enrolled', supervised: true } }
    : device
  await page.route('**/api/v1/**', async (route: Route) => {
    const url = new URL(route.request().url())
    const path = url.pathname
    if (path === '/api/v1/session')
      return route.fulfill({
        headers: signedIn ? { 'Set-Cookie': csrfCookie } : {},
        json: signedIn
          ? {
              ...session,
              ...(fleetReadDenied
                ? { role: 'auditor', displayName: 'Auditor' }
                : {}),
              ...(asInventoryOperator
                ? {
                    role: 'operator',
                    displayName: 'Operator',
                    ownerAuthority: false,
                  }
                : {}),
              capabilities: [
                ...session.capabilities.filter(
                  (capability) =>
                    !fleetReadDenied || capability !== 'fleet.read',
                ),
                ...(people || authentication ? ['access.read'] : []),
                ...(authentication ? ['access.mutate'] : []),
                ...(certificateWarningAccess ? ['governance.read'] : []),
                ...(commandAnalytics || commandRunner ? ['commands.read'] : []),
                ...(commandRunner ? ['commands.run'] : []),
                ...(versionLockAuthor ? ['brewfiles.manage'] : []),
                ...(adeProfileManager
                  ? ['mdm.ade.manage', 'device.approve']
                  : []),
                ...(groupManager
                  ? ['device-groups.read', 'device-groups.manage']
                  : []),
                ...(asInventoryOperator ? ['operations.create'] : []),
                ...(operationCancel ? ['operations.cancel'] : []),
                ...(deviceViewAdmin ? ['governance.mutate'] : []),
              ],
            }
          : anonymous,
      })
    if (people && route.request().method() === 'GET') {
      if (path === '/api/v1/access/users')
        return route.fulfill({ json: people() })
      if (path === '/api/v1/access/roles')
        return route.fulfill({ json: { items: [] } })
    }
    if (
      path === '/api/v1/auth/sign-in-options' ||
      path === '/api/v1/access/invitations' ||
      path === '/api/v1/invitations' ||
      path === '/api/v1/authentication/recovery/address'
    )
      throw new Error(`the console requested retired auth route ${path}`)
    if (path === '/api/v1/session/logout') {
      expect(route.request().method()).toBe('POST')
      expect(route.request().headers()['x-csrf-token']).toBe(csrf)
      signedIn = false
      return route.fulfill({
        headers: {
          'Set-Cookie':
            '__Host-brewmdm-csrf=; Path=/; Secure; SameSite=Strict; Max-Age=0',
        },
        json: { status: 'logged-out' },
      })
    }
    if (authentication && route.request().method() === 'GET') {
      if (path === '/api/v1/oidc/connection')
        return route.fulfill({
          json: {
            connection: {
              issuer: 'https://issuer.example.test',
              clientId: 'brewmdm-console',
              redirectUri:
                'https://console.example.test/api/v1/auth/oidc/callback',
              jitEnabled: false,
              revision: 1,
              secretReferenceConfigured: true,
            },
          },
        })
      if (path === '/api/v1/oidc/admission')
        return route.fulfill({ json: { jitEnabled: false, revision: 1 } })
    }
    if (path === '/api/v1/auth/oidc/start') {
      // Stand in for the completed callback. The first authenticated session
      // read must already have CSRF proof for the account menu to use that view.
      signedIn = true
      return route.fulfill({
        status: 303,
        headers: { Location: '/', 'Set-Cookie': csrfCookie },
      })
    }
    if (path === '/api/v1/audit-events/emergency')
      return route.fulfill({ json: { events: [], hasMore: false } })
    if (path === '/api/v1/mdm/configuration-rollouts')
      return route.fulfill({
        json: { items: [], haltedCount: 0, truncated: false },
      })
    if (path === '/api/v1/mdm/device-correlations/suggestions')
      return route.fulfill({ json: { items: [] } })
    if (path === '/api/v1/devices')
      return route.fulfill({
        json: {
          ...ownerReadResponseFixtures.listDevices,
          items: [fleetDevice],
        },
      })
    if (path === `/api/v1/devices/${device.id}`)
      return route.fulfill({
        json: {
          ...fleetDevice,
          livenessEvaluation:
            ownerReadResponseFixtures.listDevices.livenessEvaluation,
        },
      })
    if (path === '/api/v1/policy-assignment-state')
      return route.fulfill({
        json: {
          items: url.searchParams
            .getAll('endpointId')
            .map((endpointId) => ({ endpointId, state: 'policy-applied' })),
          noPolicyAssignedCount: 0,
        },
      })
    if (path === '/api/v1/mdm/fleet-certificates') {
      const base = {
        enrolmentId: device.id,
        fingerprint: 'a'.repeat(64),
        issuer: '1'.repeat(64),
        profile: '2'.repeat(64),
        expiresAt: '2026-08-10T12:00:00Z',
        observedAt: '2026-08-08T12:00:00Z',
        state: 'expiring',
      }
      const matches = [
        base,
        { ...base, fingerprint: 'b'.repeat(64), issuer: '3'.repeat(64) },
        { ...base, fingerprint: 'c'.repeat(64), state: 'valid' },
      ].filter((item) =>
        (['state', 'issuer', 'profile'] as const).every(
          (key) =>
            !url.searchParams.has(key) ||
            url.searchParams.get(key) === item[key],
        ),
      )
      const offset = url.searchParams.get('cursor') === 'fixture-next' ? 2 : 0
      return route.fulfill({
        json: {
          thresholdDays: 14,
          items: matches.slice(offset, offset + 2),
          nextCursor: matches.length > offset + 2 ? 'fixture-next' : null,
        },
      })
    }
    if (path === '/api/v1/mdm/enrolments')
      return route.fulfill({ json: { enrolments: [], nextCursor: null } })
    if (path === '/api/v1/mdm/migration-waves')
      return route.fulfill({ json: { waves: [], nextCursor: null } })
    const migrationWave =
      '/api/v1/mdm/migration-waves/11111111-1111-4111-8111-111111111111'
    if (path === `${migrationWave}/devices`)
      return route.fulfill({ json: { devices: [], nextCursor: null } })
    if (path === migrationWave)
      return route.fulfill({
        json: {
          wave: {
            id: '11111111-1111-4111-8111-111111111111',
            name: 'Pilot wave',
            note: null,
            plannedDeadline: null,
            revision: 1,
            createdAt: activationAt,
            updatedAt: activationAt,
            closedAt: null,
            deviceCount: 0,
            counts: { waiting: 0, moved: 0, failed: 0 },
            reasons: [],
            readiness: {
              items: [],
              schedulable: { available: 0, unavailable: 0, obstacles: [] },
            },
          },
        },
      })
    if (path === '/api/v1/mdm/ade-devices') {
      const list = ownerReadResponseFixtures['ade.list']
      return route.fulfill({
        json:
          url.searchParams.get('view') === 'filtered'
            ? { ...list, fleetNoProfileCount: 0 }
            : list,
      })
    }
    if (path === '/api/v1/mdm/ade-profiles')
      return route.fulfill({ json: adeProfileFixture })
    if (path === '/api/v1/posture/devices')
      return route.fulfill({
        json: { ...postureFleetFixture, complete: true },
      })
    if (path === '/api/v1/device-groups')
      return route.fulfill({ json: { items: [], nextCursor: null } })
    if (route.request().method() === 'GET' && path === '/api/v1/scripts')
      return route.fulfill({ json: { items: [] } })
    if (
      route.request().method() === 'GET' &&
      /^\/api\/v1\/devices\/[^/]+\/script-runs$/u.test(path)
    )
      return route.fulfill({ json: { items: [], waitingForUser: [] } })
    if (
      route.request().method() === 'GET' &&
      /^\/api\/v1\/scripts\/[^/]+\/scheduled-runs$/u.test(path)
    )
      return route.fulfill({ json: { items: [] } })
    const scriptId = '11111111-1111-4111-8111-111111111111'
    if (
      route.request().method() === 'GET' &&
      path === `/api/v1/scripts/${scriptId}`
    ) {
      const revision = {
        revision: 1,
        createdAt: activationAt,
        interpreter: 'zsh',
        executionContext: 'root',
        body: ':\n',
        parameters: [],
        timeoutMilliseconds: 10_000,
        outputBytesPerStream: 4_096,
      } as const
      const script: ManagedScriptDetail = {
        id: scriptId,
        name: 'Example script',
        description: 'A no-op script for the console smoke.',
        latestRevision: revision.revision,
        interpreter: revision.interpreter,
        executionContext: revision.executionContext,
        createdAt: revision.createdAt,
        archivedAt: null,
        assignments: 0,
        runs: 0,
        failedRuns: 0,
        latestRevisionApproved: false,
        revisions: [revision],
        assignmentList: [],
        agentUpdateNeeded: 0,
        waitingForRoom: 0,
      }
      return route.fulfill({ json: script })
    }
    if (assignedUsers && (await serveAssignedUsers(route, path))) return
    if (path === '/api/v1/settings/package-storage')
      return route.fulfill({ json: directoryStorage })
    if ((outboundMail || intune) && path === '/api/v1/settings/runtime')
      return route.fulfill({
        json: { settings: [], features: [], writeAvailable: true },
      })
    if (outboundMail && path === '/api/v1/session/step-up')
      return route.fulfill({
        json: {
          method: 'identity-provider',
          elevatedUntil: null,
          windowSeconds: 300,
        },
      })
    if (path === '/api/v1/system/nodes' && route.request().method() === 'GET')
      return route.fulfill({
        json: {
          committedSchemaDigest: 'a'.repeat(64),
          maintenanceLease: { holderNodeId: null, expiresAt: null },
          nodes: [
            {
              nodeId: '33333333-3333-4333-8333-333333333333',
              hostLabel: 'control-plane-1',
              releaseVersion: '0.1.0-fixture',
              state: 'serving',
              live: true,
              startedAt: '2026-01-31T09:00:00Z',
              lastSeenAt: '2026-01-31T12:00:00Z',
              schemaCurrent: true,
              configurationMatches: true,
              holdsMaintenanceLease: false,
            },
          ],
          warnings: [],
        },
      })
    if (
      maintenance !== undefined &&
      path === '/api/v1/maintenance/health' &&
      route.request().method() === 'GET'
    )
      return route.fulfill({ json: { domains: maintenance } })
    if (notificationSink && route.request().method() === 'GET') {
      const paused = notificationSink === 'paused'
      if (path === '/api/v1/notifications/sinks')
        return route.fulfill({
          json: {
            items: [
              {
                id: '44444444-4444-4444-8444-444444444444',
                kind: 'webhook',
                destinationSource: 'sealed',
                destination: 'hooks.example.test',
                host: 'hooks.example.test',
                createdAt: '2026-08-08T10:00:00Z',
                lastSuccessAt: paused ? null : '2026-08-08T10:30:00Z',
                lastFailureAt: paused ? null : '2026-08-08T11:00:00Z',
                pausedAt: paused ? '2026-08-08T11:00:00Z' : null,
                consecutiveFailures: paused ? 10 : 1,
                droppedWhilePaused: paused ? 3 : 0,
              },
            ],
          },
        })
      if (
        path === '/api/v1/notifications/events' ||
        path === '/api/v1/notifications/subscriptions'
      )
        return route.fulfill({ json: { items: [] } })
    }
    return route.fulfill({ status: 404, json: { error: 'not-found' } })
  })
}

async function signIn(page: Page, landing = { path: '/', title: 'Dashboard' }) {
  await gotoWithoutShell(page, '/')
  const signIn = page.getByRole('button', {
    name: 'Sign in with organisation account',
  })
  await expect(signIn).toBeVisible()
  await expect(page.getByRole('button')).toHaveCount(1)
  await expect(page.locator('input, textarea')).toHaveCount(0)
  await signIn.click()
  await expect(page).toHaveURL(`${localOrigin}${landing.path}`)
  await expect(page).toHaveTitle(`${landing.title} - BrewMDM`)
}

async function expectInitialTableContent(
  content: Locator,
  label: string,
  bounds: 'text' | 'control' = 'text',
) {
  await expect(content, label).toBeVisible()
  const layout = await content.evaluate(async (element, bounds) => {
    await document.fonts.ready
    const scroller = element.closest('table')?.parentElement
    const cell = element.closest('td')
    if (!scroller || !cell) throw new Error('Expected content in a table row')
    const frame = scroller.getBoundingClientRect()
    const cellFrame = cell.getBoundingClientRect()
    const clipLeft = frame.left + scroller.clientLeft
    const range = document.createRange()
    range.selectNodeContents(element)
    const rects =
      bounds === 'control'
        ? [element.getBoundingClientRect()]
        : Array.from(range.getClientRects()).filter((rect) => rect.width > 0)
    return {
      scrollLeft: scroller.scrollLeft,
      left: Math.max(0, clipLeft, cellFrame.left),
      right: Math.min(
        document.documentElement.clientWidth,
        clipLeft + scroller.clientWidth,
        cellFrame.right,
      ),
      rects: rects.map(({ left, right }) => ({ left, right })),
    }
  }, bounds)
  expect(layout.scrollLeft, label).toBe(0)
  expect(layout.rects.length, label).toBeGreaterThan(0)
  for (const rect of layout.rects) {
    expect(rect.left, label).toBeGreaterThanOrEqual(layout.left)
    expect(rect.right, label).toBeLessThanOrEqual(layout.right)
  }
}

async function openDeviceRecord(page: Page) {
  await openConsoleSection(page, 'Devices')
  await expect(page).toHaveURL(/\/devices$/)
  const list = page.getByRole('table', { name: 'All devices' })
  await expect(list).toBeVisible()

  await list.getByRole('link', { name: device.name, exact: true }).click()
  await expect(page).toHaveURL(new RegExp(`/devices/${device.id}`))
  await expect(
    page
      .locator('#console-content')
      .getByRole('heading', { name: device.name, exact: true }),
  ).toBeVisible()
}

async function openDeviceAttributes(page: Page) {
  await page
    .getByRole('navigation', { name: 'Device record tabs' })
    .getByRole('link', { name: 'Attributes', exact: true })
    .click()
  await expect(page).toHaveURL(/tab=attributes/u)
}

test('device posture waits for navigation before reading the next result page', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const [first, ...rest] = postureFleetFixture.devices
  const cursor = first!.enrolmentId
  let reads = 0
  await page.route(
    (url) => url.pathname === '/api/v1/posture/devices',
    (route) => {
      reads++
      const after = new URL(route.request().url()).searchParams.get('cursor')
      return route.fulfill({
        json:
          after === cursor
            ? {
                ...postureFleetFixture,
                complete: true,
                counts: null,
                devices: rest,
                nextCursor: null,
              }
            : {
                ...postureFleetFixture,
                complete: false,
                devices: [first],
                nextCursor: cursor,
              },
      })
    },
  )
  await page.goto('/compliance/device-posture')
  const rows = page
    .getByRole('table', { name: 'Devices', exact: true })
    .locator('tbody tr')
  await expect(rows).toHaveCount(1)
  expect(reads).toBe(1)
  await page.getByRole('button', { name: 'Next page', exact: true }).click()
  await expect(rows).toHaveCount(rest.length)
  expect(reads).toBe(2)
  await page.getByRole('button', { name: 'Previous page', exact: true }).click()
  await expect(rows).toHaveCount(1)
  await expect(page.getByLabel('Posture counts')).toContainText(
    `Compliant: ${postureFleetFixture.counts.compliant}`,
  )
})

test('suggested links page through unresolved channels even when a page has no matches', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const background: string[] = []
  page.on('request', (request) => {
    const path = new URL(request.url()).pathname
    if (
      [
        '/api/v1/devices',
        '/api/v1/device-groups',
        '/api/v1/posture/devices',
      ].includes(path)
    )
      background.push(path)
  })
  const requests: string[] = []
  await page.route(
    '**/api/v1/mdm/device-correlations/suggestions*',
    (route) => {
      const query = new URL(route.request().url()).search
      requests.push(query)
      return route.fulfill({
        json:
          query === '?cursor=YXBsZQ'
            ? ownerReadResponseFixtures.getMDMLinkSuggestions
            : { items: [], nextCursor: 'YXBsZQ' },
      })
    },
  )
  await page.goto('/devices?suggestedLinks=1')
  await expect(page.getByText('No suggested links need review.')).toHaveCount(0)
  await page.getByRole('button', { name: 'Next page', exact: true }).click()
  await expect(
    page.getByRole('table', { name: 'Suggested links' }),
  ).toContainText(device.name)
  await page.getByRole('button', { name: 'Previous page', exact: true }).click()
  await expect(
    page.getByRole('button', { name: 'Next page', exact: true }),
  ).toBeVisible()
  expect(background).toEqual([])
  expect(requests).toEqual(['', '?cursor=YXBsZQ', ''])
})

test('confirm a suggested Mac link from the device list', async ({ page }) => {
  await installConsole(page, { signedInOwner: true })
  let confirmed = false
  const reads: string[] = []
  await page.route(
    '**/api/v1/mdm/device-correlations/suggestions*',
    (route) => {
      reads.push(new URL(route.request().url()).search)
      return route.fulfill({
        json: confirmed
          ? { items: [] }
          : ownerReadResponseFixtures.getMDMLinkSuggestions,
      })
    },
  )
  await page.route(
    '**/api/v1/mdm/device-correlations/review-mac/resolutions',
    async (route) => {
      const request = route.request()
      expect(request.method()).toBe('POST')
      expect(request.headers()['x-csrf-token']).toBe(csrf)
      expect(request.headers()['idempotency-key']).toBeTruthy()
      expect(request.postDataJSON()).toEqual({
        agentDeviceId: device.id,
        expectedAgentDeviceId: device.id,
      })
      confirmed = true
      await route.fulfill({ json: ownerReadResponseFixtures.reviewMDMLink })
    },
  )
  await page.goto('/devices')
  await page
    .locator('summary')
    .filter({ hasText: /^More actions$/u })
    .click()
  await page
    .getByRole('link', { name: 'Review suggested device links', exact: true })
    .click()
  await page
    .getByRole('table', { name: 'Suggested links' })
    .getByRole('link', { name: device.name })
    .click()
  await expect(
    page.getByRole('heading', { name: 'Suggested link', exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('table', { name: /Compare .* with the MDM enrolment/ }),
  ).toContainText('SYNTHETIC')
  expect(reads).toEqual(['', `?deviceId=${device.id}`])
  await page.getByRole('button', { name: 'Confirm this link' }).click()
  await expect(page.getByText('Link confirmed.', { exact: true })).toBeVisible()
  expect(confirmed).toBe(true)
  await page.reload()
  await expect(
    page.getByRole('heading', { name: device.name, exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Confirm this link' }),
  ).toHaveCount(0)
})

test('choose one of two agents on the MDM Mac record', async ({ page }) => {
  await installConsole(page, { signedInOwner: true })
  const base = ownerReadResponseFixtures.getMDMLinkSuggestions.items[0]!
  const first = base.agents[0]!
  const second = {
    ...first,
    name: 'Second agent',
    deviceId: '77777777-7777-4777-8777-777777777777',
    lastReportAt: '2026-10-12T11:00:00Z',
    lastContactAt: '2026-10-13T10:00:00Z',
    enrolledAt: '2026-09-01T09:00:00Z',
  }
  const enrolmentId = '88888888-8888-4888-8888-888888888888'
  const mac = {
    ...mdmDetailFixture,
    enrolment: {
      ...mdmDetailFixture.enrolment,
      enrolmentId,
      platform: 'macos',
      modelFamily: 'Mac',
      serialNumber: first.serialNumber,
      correlation: 'conflict',
    },
    inventory: { status: 'unavailable', items: [] },
    installedApplications: null,
  }
  await installMDMSoftwareFixture(page, [mac])
  const conflict = {
    ...base,
    enrolmentId,
    status: 'conflict',
    agents: [first, second],
  }
  const reads: string[] = []
  await page.route(
    '**/api/v1/mdm/device-correlations/suggestions*',
    (route) => {
      reads.push(new URL(route.request().url()).search)
      return route.fulfill({ json: { items: [conflict] } })
    },
  )
  const choices: unknown[] = []
  await page.route(
    '**/api/v1/mdm/device-correlations/review-mac/resolutions',
    async (route) => {
      choices.push(route.request().postDataJSON())
      await route.fulfill({ json: ownerReadResponseFixtures.reviewMDMLink })
    },
  )
  await page.goto('/devices?suggestedLinks=1')
  const review = page
    .getByRole('table', { name: 'Suggested links' })
    .getByRole('link', { name: first.name, exact: true })
  await expect(review).toHaveAttribute(
    'href',
    `/devices/enrolments/${enrolmentId}`,
  )
  await review.click()
  await expect(
    page.getByRole('heading', { name: 'Suggested link', exact: true }),
  ).toBeVisible()
  expect(reads).toEqual(['', `?enrolmentId=${enrolmentId}`])
  for (const agent of [first, second]) {
    const claim = page.getByRole('region', { name: agent.name, exact: true })
    await expect(claim).toBeVisible()
    await expect(claim).toContainText(agent.modelIdentifier)
    await expect(claim).toContainText('Last report')
    for (const value of [
      agent.enrolledAt,
      agent.lastContactAt,
      agent.lastReportAt,
    ]) {
      await expect(
        claim
          .locator(`time[datetime="${new Date(value!).toISOString()}"]`)
          .first(),
      ).toBeVisible()
    }
  }
  await page
    .getByRole('region', { name: second.name })
    .getByRole('button', { name: 'Confirm this link' })
    .click()
  await expect(page.getByText('Link confirmed.', { exact: true })).toBeVisible()
  expect(choices).toEqual([
    { agentDeviceId: second.deviceId, expectedAgentDeviceId: null },
  ])
})

test.describe('device script history', () => {
  const historyPath = `**/api/v1/devices/${device.id}/script-runs?*`

  async function openHistory(page: Page) {
    await page.goto('/')
    await openDeviceRecord(page)
    await page
      .getByRole('navigation', { name: 'Device record tabs' })
      .getByRole('link', { name: 'Activity', exact: true })
      .click()
    return page.getByRole('region', { name: 'Managed scripts', exact: true })
  }

  test('distinguishes an unavailable history from no reported runs', async ({
    page,
  }) => {
    let unavailable = true
    await installConsole(page, { signedInOwner: true })
    await page.route(historyPath, (route) =>
      unavailable
        ? route.fulfill({ status: 503 })
        : route.fulfill({ json: { items: [], waitingForUser: [] } }),
    )

    const history = await openHistory(page)
    await expect(
      history.getByRole('heading', {
        name: 'The script runs could not be loaded',
      }),
    ).toBeVisible()
    await expect(history.getByText(/No .*script runs yet/u)).toHaveCount(0)
    await expect(history.getByRole('table')).toHaveCount(0)

    unavailable = false
    await history.getByRole('button', { name: 'Try again' }).click()
    await expect(
      history.getByText('No reported script runs yet', { exact: true }),
      'An empty device history must say no runs were reported',
    ).toBeVisible()
    await expect(history.getByRole('table')).toHaveCount(0)
    await expect(
      history.getByRole('button', { name: 'Try again' }),
    ).toHaveCount(0)

    await history.getByRole('checkbox', { name: 'Failures only' }).check()
    await expect(
      history.getByText('No failed runs have been reported for this Mac.'),
    ).toBeVisible()
  })

  test('shows recorded output, filters failures, and retains results on a failed refresh', async ({
    page,
  }) => {
    const failed: ManagedScriptRun = {
      runId: '33333333-3333-4333-8333-333333333333',
      deviceId: device.id,
      deviceName: device.name,
      scriptId: '11111111-1111-4111-8111-111111111111',
      scriptName: 'Example script',
      scriptRevision: 1,
      trigger: 'assignment',
      runAs: 'root',
      startedAt: '2026-08-08T10:00:00.000Z',
      endedAt: '2026-08-08T10:00:01.500Z',
      durationMilliseconds: 1500,
      outcome: 'exited',
      exitCode: 7,
      signal: null,
      refusalReason: null,
      failed: true,
      mayStillBeRunning: false,
      stdout: { text: '[fixture stdout]', truncated: true },
      stderr: { text: '[fixture stderr]', truncated: false },
      receivedAt: '2026-08-08T10:00:02.000Z',
    }
    const succeeded: ManagedScriptRun = {
      ...failed,
      runId: '44444444-4444-4444-8444-444444444444',
      startedAt: '2026-08-08T09:00:00.000Z',
      endedAt: '2026-08-08T09:00:01.500Z',
      receivedAt: '2026-08-08T09:00:02.000Z',
      exitCode: 0,
      failed: false,
      stdout: { text: '', truncated: false },
      stderr: { text: '', truncated: false },
    }
    let unavailable = false
    await installConsole(page, { signedInOwner: true })
    await page.route(historyPath, (route) => {
      expect(route.request().method()).toBe('GET')
      if (unavailable) return route.fulfill({ status: 503 })
      const filter = new URL(route.request().url()).searchParams.get('failed')
      return route.fulfill({
        json: {
          items: filter === 'true' ? [failed] : [failed, succeeded],
          waitingForUser: [],
        },
      })
    })
    await page.route(`**/api/v1/scripts/${failed.scriptId}/runs?*`, (route) =>
      route.fulfill({ json: { items: [], waitingForUser: [] } }),
    )

    const history = await openHistory(page)
    const table = history.getByRole('table', { name: 'Managed scripts' })
    const failure = table.getByRole('row').filter({
      has: page.getByRole('cell', { name: 'Exited 7', exact: true }),
    })
    const success = table.getByRole('cell', { name: 'Exited 0', exact: true })
    await expect(success).toBeVisible()
    await expect(
      failure.locator(`time[datetime="${failed.startedAt}"]`),
    ).toBeVisible()
    await expect(
      failure.locator(`time[datetime="${failed.endedAt}"]`),
    ).toBeVisible()
    await failure.getByRole('button', { name: 'View output' }).click()
    const dialog = page.getByRole('dialog', {
      name: `${failed.scriptName} (r1)`,
    })
    const output = dialog.getByRole('region', { name: 'Standard output' })
    const error = dialog.getByRole('region', { name: 'Standard error' })
    await expect(output.locator('pre')).toHaveText('[fixture stdout]')
    await expect(
      output.getByText('Truncated at cap', { exact: true }),
    ).toBeVisible()
    await expect(error.locator('pre')).toHaveText('[fixture stderr]')
    await expect(
      error.getByText('Truncated at cap', { exact: true }),
    ).toHaveCount(0)
    await dialog.getByRole('button', { name: 'Close', exact: true }).click()

    await history.getByRole('checkbox', { name: 'Failures only' }).check()
    await expect(failure).toBeVisible()
    await expect(success).toHaveCount(0)

    unavailable = true
    await history.getByRole('button', { name: 'Refresh', exact: true }).click()
    await expect(
      history.getByRole('heading', { name: 'Refresh is partial' }),
    ).toBeVisible()
    await expect(failure).toBeVisible()
    await expect(success).toHaveCount(0)

    await failure.getByRole('link', { name: failed.scriptName }).click()
    await expect(page).toHaveURL(
      new RegExp(`/library/scripts/${failed.scriptId}$`, 'u'),
    )
    await expect(
      page.getByRole('heading', { name: failed.scriptName, level: 1 }),
    ).toBeVisible()
  })
})

for (const fleetReadDenied of [true, false]) {
  const grant = fleetReadDenied ? 'without' : 'with'
  test(`Devices and Library have one page title ${grant} fleet.read`, async ({
    page,
  }) => {
    await installConsole(page, { fleetReadDenied })
    if (!fleetReadDenied) {
      await page.route('**/api/v1/mdm/builder/library', (route) =>
        route.fulfill({
          json: { status: 'empty', readAt: activationAt, items: [] },
        }),
      )
    }
    await signIn(
      page,
      fleetReadDenied
        ? { path: '/software/admission', title: 'Admission' }
        : undefined,
    )
    const content = page.locator('#console-content')
    for (const { path, title, denial } of [
      {
        path: '/devices',
        title: 'All devices',
        denial: /current role does not include permission to view the fleet/u,
      },
      {
        path: '/library',
        title: 'Configuration',
        denial: /can't view MDM configuration/u,
      },
    ]) {
      await page.goto(path)
      if (fleetReadDenied) {
        await expect(content.getByText(denial)).toBeVisible()
      } else if (path === '/devices') {
        await expect(content.getByRole('table', { name: title })).toBeVisible()
      } else {
        await expect(content.getByText(/No configuration yet/u)).toBeVisible()
      }
      await expect
        .soft(page.getByRole('heading', { level: 1 }))
        .toHaveText([title])
      await expect(content.getByRole('heading', { level: 1 })).toHaveCount(0)
    }
    if (fleetReadDenied) {
      // This outlet supplies its own title even though it refuses the read.
      await page.goto('/settings/organisation')
      await expect(content.getByText(/Required permission:/u)).toBeVisible()
      await expect(page.getByRole('heading', { level: 1 })).toHaveText([
        'Organisation',
      ])
      await expect(content.getByRole('heading', { level: 1 })).toHaveText([
        'Organisation',
      ])
    }
  })
}

async function failReadOnReload(
  page: Page,
  url: string,
  checkPending: () => Promise<void>,
) {
  let release!: () => void
  const held = new Promise<void>((resolve) => {
    release = resolve
  })
  await page.route(
    url,
    async (route) => {
      expect(route.request().method()).toBe('GET')
      await held
      await route.fulfill({ status: 503, json: {} })
    },
    { times: 1 },
  )
  try {
    await Promise.all([page.waitForRequest(url), page.reload()])
    await checkPending()
  } finally {
    release()
  }
}

test.describe('Group detail searches', () => {
  const groupId = 'ab343434-3434-4434-8434-343434343434'
  const detailPath = `/devices/groups/${groupId}`
  const apiPath = `/api/v1/device-groups/${groupId}`
  const revision = (number: number) => ({
    groupId,
    revision: number,
    name: number === 2 ? 'Archived pilot' : 'Fixture roster',
    description: null,
    membershipDigest: 'a'.repeat(43),
    endpointIds: number === 1 ? [] : [device.id],
    mdmMembers: [],
    createdByUserId: owner.userId,
    createdAt: activationAt,
  })

  const group = {
    id: groupId,
    name: 'Fixture roster',
    description: null,
    kind: 'static',
    ownership: null,
    currentRevision: 22,
    memberCount: 1,
    endpointCount: 1,
    createdAt: activationAt,
    updatedAt: activationAt,
  }

  test.beforeEach(async ({ page }) => {
    await installConsole(page, { groupManager: true })
    await page.route(`**${apiPath}`, (route) =>
      route.fulfill({
        json: {
          result: {
            group,
            revision: revision(22),
            replayed: false,
          },
        },
      }),
    )
    await signIn(page)
  })

  test('Group search and sort survive browser Back and All groups from a filtered detail tab', async ({
    page,
  }) => {
    const older = {
      ...group,
      id: '40404040-4040-4040-8040-404040404040',
      name: 'Archive roster',
      createdAt: '2026-08-01T10:10:00.000Z',
      updatedAt: '2026-08-01T10:10:00.000Z',
    }
    const other = {
      ...group,
      id: '50505050-5050-4050-8050-505050505050',
      name: 'Shared tablets',
    }
    await page.route(
      (url) => url.pathname === '/api/v1/device-groups',
      (route) => {
        const term = new URL(route.request().url()).searchParams.get('search')
        const items = [older, group, other].filter((item) =>
          item.name.includes(term ?? ''),
        )
        return route.fulfill({ json: { items, nextCursor: null } })
      },
    )
    await page.route(`**${apiPath}/revisions/*`, (route) => {
      const number = Number(
        new URL(route.request().url()).pathname.split('/').at(-1),
      )
      return route.fulfill({ json: { revision: revision(number) } })
    })
    await openConsoleTab(page, 'Devices', 'Groups')
    const content = page.locator('#console-content')
    const table = content.getByRole('table', { name: 'Saved device groups' })
    const rows = table.locator('tbody').getByRole('row')
    const search = content.getByLabel('Search groups', { exact: true })
    const open = table.getByRole('link', { name: group.name, exact: true })
    async function expectRosterList() {
      await expect(search).toHaveValue('roster')
      await expect(rows).toHaveCount(2)
      await expect(rows.first()).toContainText(group.name)
      await expect(rows.last()).toContainText(older.name)
      await expect(
        table.getByRole('columnheader', { name: 'Updated' }),
      ).toHaveAttribute('aria-sort', 'descending')
    }
    await expect(rows).toHaveCount(3)
    await search.fill('roster')
    await expect(rows).toHaveCount(2)
    await expect(rows.first()).toContainText(older.name)
    await table.getByRole('button', { name: 'Updated', exact: true }).click()
    await expectRosterList()
    await open.click()
    const allGroups = content.getByRole('link', {
      name: 'All groups',
      exact: true,
    })
    await expect(allGroups).toBeVisible()
    await page.goBack()
    await expectRosterList()

    await open.click()
    await content.getByRole('link', { name: 'History', exact: true }).click()
    const revisions = content.getByRole('searchbox', {
      name: 'Search revisions',
    })
    await expect(revisions).toHaveValue('')
    await revisions.fill('unmatched revision')
    await expect(
      content.getByText('No loaded revisions match this search.'),
    ).toBeVisible()
    await allGroups.click()
    await expectRosterList()
    await search.fill('')
    await expect(rows).toHaveCount(3)
    await expect(
      table.getByRole('link', { name: other.name, exact: true }),
    ).toBeVisible()
  })

  test('Assigned items search preserves deletion rules and the return path', async ({
    page,
  }) => {
    let assigned = true
    let reads = 0
    await page.route(`**${apiPath}/assigned-items`, (route) => {
      reads++
      return route.fulfill({
        json: {
          groupId,
          restricted: false,
          truncated: false,
          items: assigned
            ? [
                {
                  id: '10101010-1010-4010-8010-101010101010',
                  kind: 'profile',
                  name: 'Laptop settings',
                  relation: 'included',
                },
                {
                  id: '20202020-2020-4020-8020-202020202020',
                  kind: 'app',
                  name: 'Meeting app',
                  relation: 'excluded',
                },
              ]
            : [],
        },
      })
    })
    await page.goto(detailPath)
    const content = page.locator('#console-content')
    await content
      .getByRole('link', { name: 'Assigned items', exact: true })
      .click()
    const table = content.getByRole('table', {
      name: 'Items assigned to this group',
    })
    const settings = table.getByRole('link', { name: 'Laptop settings' })
    const meeting = table.getByRole('row', { name: /Meeting app/u })
    const search = content.getByRole('searchbox', {
      name: 'Search assigned items',
    })
    const deleteGroup = content.getByRole('button', {
      name: 'Delete group',
      exact: true,
    })
    const revise = content.getByRole('link', { name: 'Revise assignments' })
    await expect(settings).toBeVisible()
    await expect(meeting).toContainText('Excluded')
    await expect(revise).toHaveAttribute('href', '/devices/groups/assignments')

    await search.fill('  EXCLUDED  ')
    await expect(meeting).toBeVisible()
    await expect(settings).toHaveCount(0)
    await expect(
      content.getByText('Showing 1 of 2 loaded assignments.'),
    ).toBeVisible()

    await search.fill('no matching synthetic assignment')
    await expect(
      table.getByText('No assigned items match this search.'),
    ).toBeVisible()
    await expect(deleteGroup).toHaveCount(0)
    await expect(revise).toBeVisible()
    await content
      .getByRole('button', { name: 'Clear search', exact: true })
      .click()
    await expect(search).toHaveValue('')
    await expect(settings).toBeVisible()
    await expect(meeting).toBeVisible()
    expect(reads).toBe(1)

    await search.fill('Laptop settings')
    await expect(meeting).toHaveCount(0)
    await settings.click()
    await expect(page).toHaveURL(`${localOrigin}/library`)
    await page.goBack()
    await expect(search).toHaveValue('Laptop settings')
    await expect(settings).toBeVisible()
    await expect(meeting).toHaveCount(0)

    assigned = false
    await page.reload()
    await expect(
      table.getByText('Nothing is assigned to this group.'),
    ).toBeVisible()
    await expect(deleteGroup).toBeVisible()

    await failReadOnReload(page, `**${apiPath}/assigned-items`, async () => {
      await expect(content.getByText('Loading assigned items…')).toBeVisible()
      await expect(table).toHaveCount(0)
      await expect(deleteGroup).toHaveCount(0)
    })
    await expect(
      content
        .getByRole('alert')
        .filter({ hasText: 'Assigned items could not be loaded.' }),
    ).toBeVisible()
    await expect(table).toHaveCount(0)
    await expect(deleteGroup).toHaveCount(0)
    await expect(revise).toBeVisible()
  })

  test('History search retains revision comparisons and can load earlier matches', async ({
    page,
  }) => {
    const readRevisions: number[] = []
    await page.route(`**${apiPath}/revisions/*`, (route) => {
      const number = Number(
        new URL(route.request().url()).pathname.split('/').at(-1),
      )
      readRevisions.push(number)
      return route.fulfill({ json: { revision: revision(number) } })
    })
    await page.goto(detailPath)
    const content = page.locator('#console-content')
    await content.getByRole('link', { name: 'History', exact: true }).click()
    const table = content.getByRole('table', { name: 'Group revisions' })
    const rows = table.locator('tbody').getByRole('row')
    const earlier = content.getByRole('button', {
      name: 'Show earlier revisions',
    })
    const search = content.getByRole('searchbox', { name: 'Search revisions' })

    await expect(rows).toHaveCount(20)
    await expect(rows.first().getByRole('cell').first()).toHaveText('22')
    await search.fill('22')
    await expect(rows).toHaveCount(1)
    await page.route(
      `**${apiPath}/revisions/1`,
      (route) => route.fulfill({ status: 503, json: {} }),
      { times: 1 },
    )
    await earlier.click()
    const earlierFailure = content
      .getByRole('alert')
      .filter({ hasText: 'Earlier revisions could not be loaded.' })
    await expect(earlierFailure).toBeVisible()
    await expect(search).toHaveValue('22')
    await expect(rows).toHaveCount(1)
    await expect(rows.first().getByRole('cell').first()).toHaveText('22')
    await expect(earlier).toBeEnabled()

    const initialReads = [...readRevisions].sort((left, right) => left - right)
    await search.fill('archived pilot')
    await expect(
      table.getByText('No loaded revisions match this search.'),
    ).toBeVisible()
    await expect(
      content.getByText('Showing 0 of 20 loaded revisions.'),
    ).toBeVisible()
    expect([...readRevisions].sort((left, right) => left - right)).toEqual(
      initialReads,
    )

    await earlier.click()
    const matched = table.getByRole('row', { name: /Archived pilot/u })
    await expect(matched).toBeVisible()
    await expect(earlierFailure).toHaveCount(0)
    await expect(rows).toHaveCount(1)
    await expect(matched.getByRole('cell').first()).toHaveText('2')
    await expect(matched).toContainText('1 added, 0 removed')
    await expect(matched).toContainText(owner.userId)
    await expect(
      content.getByText('Showing 1 of 22 loaded revisions.'),
    ).toBeVisible()
    await expect(earlier).toHaveCount(0)
    expect([...readRevisions].sort((left, right) => left - right)).toEqual([
      1,
      ...initialReads,
    ])

    await content
      .getByRole('button', { name: 'Clear search', exact: true })
      .click()
    await expect(rows).toHaveCount(22)
    await expect(rows.first().getByRole('cell').first()).toHaveText('22')
    await expect(rows.last().getByRole('cell').first()).toHaveText('1')

    await failReadOnReload(page, `**${apiPath}/revisions/22`, async () => {
      await expect(content.getByText('Loading revisions…')).toBeVisible()
      await expect(table).toHaveCount(0)
    })
    await expect(
      content
        .getByRole('alert')
        .filter({ hasText: 'The revision history could not be loaded.' }),
    ).toBeVisible()
    await expect(table).toHaveCount(0)
    await expect(earlier).toHaveCount(0)
  })
})

test('Devices and Enrolment retain one title and their controls', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await installConsole(page, { signedInOwner: true })
  const group = {
    id: 'ab121212-1212-4212-8212-121212121212',
    name: 'Fixture roster',
    kind: 'static',
    description: null,
    ownership: {
      state: 'suspended',
      resourceKey: 'fixture-roster',
      sourceRevision: 'a'.repeat(40),
      bundleDigest: 'b'.repeat(64),
      receiptId: '11111111-1111-4111-8111-111111111111',
      tokenId: '22222222-2222-4222-8222-222222222222',
      lastApply: activationAt,
      drift: 'suspended',
      version: 1,
    },
    currentRevision: 1,
    memberCount: 2,
    endpointCount: 2,
    createdAt: activationAt,
    updatedAt: activationAt,
  }
  const member = {
    endpointId: device.id,
    name: 'Fixture roster Mac',
    platform: 'macos',
    liveness: 'current',
  }
  const tabletId = 'a1234567-1234-4123-8123-123456789abc'
  const unresolvedId = 'b1234567-1234-4123-8123-123456789abc'
  const retiringId = 'c1234567-1234-4123-8123-123456789abc'
  const groupsPath = '/api/v1/device-groups'
  const detailPath = `${groupsPath}/${group.id}`
  let read: 'current' | 'empty' | 'failed' | 'platform' = 'current'
  let platformReads = 0
  // The list summary is older than either successful detail read.
  await page.route(
    (url) => url.pathname === groupsPath,
    (route) => route.fulfill({ json: { items: [group], nextCursor: null } }),
  )
  // All devices reads membership from the revision the list names.
  await page.route(
    (url) =>
      url.pathname === `${detailPath}/revisions/${group.currentRevision}`,
    (route) =>
      route.fulfill({
        json: {
          revision: {
            groupId: group.id,
            revision: group.currentRevision,
            name: group.name,
            description: group.description,
            endpointIds: [member.endpointId],
            mdmMembers: [],
            membershipDigest: 'A'.repeat(43),
            createdByUserId: owner.userId,
            createdAt: activationAt,
          },
        },
      }),
  )
  await page.route(
    (url) => url.pathname === detailPath,
    (route) => {
      if (read === 'failed')
        return route.fulfill({ status: 503, json: { error: 'unavailable' } })
      if (read === 'platform') platformReads++
      const revision = read === 'platform' ? 4 : read === 'current' ? 2 : 3
      const endpointMembers = read === 'empty' ? [] : [member]
      const mdmMembers =
        read === 'platform'
          ? [tabletId, unresolvedId, retiringId].map((enrolmentId) => ({
              enrolmentId,
              source: 'mdm',
            }))
          : []
      return route.fulfill({
        json: {
          result: {
            group: {
              ...group,
              currentRevision: revision,
              memberCount: endpointMembers.length + mdmMembers.length,
              endpointCount: endpointMembers.length,
            },
            revision: {
              groupId: group.id,
              revision,
              name: group.name,
              description: group.description,
              endpointIds: endpointMembers.map(({ endpointId }) => endpointId),
              mdmMembers,
              membershipDigest: (read === 'empty' ? 'E' : 'A').repeat(43),
              createdByUserId: owner.userId,
              createdAt: activationAt,
            },
            endpointMembers,
            ...(read === 'platform'
              ? {
                  mdmDisplay: {
                    [tabletId]: {
                      deviceName: 'Check-in tablet',
                      logicalName: null,
                      modelName: 'iPad',
                      serialNumber: null,
                      platform: 'ios',
                      modelFamily: 'iPad',
                    },
                    [unresolvedId]: {
                      deviceName: 'Spare iPad',
                      logicalName: null,
                      modelName: null,
                      serialNumber: null,
                      platform: null,
                      modelFamily: null,
                    },
                    [retiringId]: {
                      deviceName: 'Lobby display',
                      logicalName: null,
                      modelName: null,
                      serialNumber: null,
                      platform: 'tvos',
                      modelFamily: 'Apple TV',
                    },
                  },
                }
              : {}),
            replayed: false,
          },
        },
      })
    },
  )
  await page.goto('/devices')
  const tabs = page.getByRole('navigation', { name: 'Devices navigation' })
  const content = page.locator('#console-content')

  await test.step('the group link fits the All devices table before scrolling', async () => {
    const fleet = content.getByRole('table', { name: 'All devices' })
    await expect(
      fleet.getByRole('columnheader', { name: 'Groups', exact: true }),
    ).toBeVisible()
    const row = fleet.getByRole('row').filter({
      has: page.getByRole('link', { name: device.name, exact: true }),
    })
    await expectInitialTableContent(
      row.getByRole('link', { name: group.name, exact: true }),
      'All devices Groups link',
    )
  })

  await openConsoleTab(page, 'Devices', 'Add devices')
  await expect(
    content.getByRole('link', { name: 'Already in use', exact: true }),
  ).toBeVisible()
  const addTitle = page.getByRole('heading', {
    level: 1,
    name: 'Add a device',
    exact: true,
  })
  await expect.soft(addTitle).toHaveCount(1)
  await expect
    .soft(
      page
        .getByRole('navigation', { name: 'Devices navigation' })
        .getByRole('link', { name: 'Add devices', exact: true }),
    )
    .toBeVisible()

  await openConsoleTab(page, 'Devices', 'Groups')
  await expect(
    page.getByText('Static rosters and rules that every assignment targets.'),
  ).toBeVisible()
  const groupsTitle = page.getByRole('heading', {
    level: 1,
    name: 'Groups',
    exact: true,
  })
  await expect.soft(groupsTitle).toHaveCount(1)
  await expect
    .soft(tabs.getByRole('link', { name: 'Groups', exact: true }))
    .toBeVisible()
  await page.getByRole('button', { name: 'About this page' }).click()
  await expect(page.getByText('Immutable membership revisions.')).toBeVisible()
  await expect(
    content.getByRole('link', { name: 'Assign items to groups' }),
  ).toBeVisible()
  await page.keyboard.press('Escape')

  const groupLink = content.getByRole('link', { name: group.name, exact: true })
  await test.step('the ownership badge and details action fit before scrolling', async () => {
    const groups = content.getByRole('table', { name: 'Saved device groups' })
    await expect(
      groups.getByRole('columnheader', { name: 'Ownership', exact: true }),
    ).toBeVisible()
    const row = groups.getByRole('row').filter({
      has: page.getByRole('link', { name: group.name, exact: true }),
    })
    await expectInitialTableContent(
      row.getByText('Ownership suspended', { exact: true }),
      'Groups Ownership status',
    )
    await expectInitialTableContent(
      row.getByText('Ownership suspended Drift: suspended', { exact: true }),
      'Groups Ownership drift',
    )
    await expectInitialTableContent(
      row.getByRole('button', { name: `Ownership details for ${group.name}` }),
      'Groups Ownership details',
      'control',
    )
  })
  const allGroups = page.getByRole('link', { name: 'All groups', exact: true })
  const table = content.getByRole('table', { name: 'Group members' })
  const rows = table.locator('tbody').getByRole('row')
  const emptyMessage = 'This group has no members at its current revision.'
  const summary = content.locator('.group-record__summary')
  async function expectGroupSummary(members: number, revision: number) {
    await expect(
      summary.getByText('Members', { exact: true }).locator('..'),
    ).toHaveText(`Members${members}`)
    await expect(
      summary.getByText('Revision', { exact: true }).locator('..'),
    ).toHaveText(`Revision${revision}`)
  }
  const error = content
    .getByRole('alert')
    .filter({ hasText: 'Group unavailable.' })
  async function openGroup(status: number) {
    const [response] = await Promise.all([
      page.waitForResponse(
        (response) =>
          response.request().method() === 'GET' &&
          new URL(response.url()).pathname === detailPath,
      ),
      groupLink.click(),
    ])
    expect(response.status()).toBe(status)
    await expect(page).toHaveURL(
      new URL(`/devices/groups/${group.id}`, localOrigin).href,
    )
  }

  await test.step('Members shows the loaded revision and roster', async () => {
    await openGroup(200)
    await expect(
      content
        .getByRole('navigation', { name: 'Group sections' })
        .getByRole('link', { name: 'Members', exact: true }),
    ).toHaveAttribute('aria-current', 'page')
    await expectGroupSummary(1, 2)
    await expect(rows).toHaveCount(1)
    await expect(
      rows.getByRole('link', { name: member.name, exact: true }),
    ).toHaveAttribute('href', `/devices/${member.endpointId}`)
  })

  await test.step('Members acknowledges a successful empty revision', async () => {
    read = 'empty'
    await allGroups.click()
    await openGroup(200)
    await expectGroupSummary(0, 3)
    await expect(
      table.getByRole('cell', { name: emptyMessage, exact: true }),
    ).toBeVisible()
    await expect(rows).toHaveCount(1)
    await expect(error).toHaveCount(0)
  })

  await test.step('Members does not report an empty revision on load error', async () => {
    read = 'failed'
    await allGroups.click()
    await openGroup(503)
    await expect(error).toBeVisible()
    await expect(summary).toHaveCount(0)
    await expect(content.getByText(emptyMessage, { exact: true })).toHaveCount(
      0,
    )
    await expect(table).toHaveCount(0)
  })

  await test.step('Members shows the known MDM platform and keeps missing evidence unknown', async () => {
    read = 'platform'
    await page
      .getByRole('link', { name: 'Return to groups', exact: true })
      .click()
    await openGroup(200)
    const tablet = rows.filter({
      has: page.getByRole('link', { name: 'Check-in tablet', exact: true }),
    })
    await expect(
      tablet.getByRole('cell', { name: 'iPadOS', exact: true }),
      'the known tablet platform is visible in its group row',
    ).toBeVisible()
    await expect(
      tablet.getByRole('cell', { name: 'MDM only', exact: true }),
    ).toBeVisible()
    await expect(tablet.getByRole('link')).toHaveAttribute(
      'href',
      `/devices/enrolments/${tabletId}`,
    )
    const unresolved = rows.filter({
      has: page.getByRole('link', { name: 'Spare iPad', exact: true }),
    })
    await expect(
      unresolved.getByRole('cell', { name: 'Unknown', exact: true }),
    ).toBeVisible()
    await expect(
      rows.getByRole('link', { name: member.name, exact: true }),
    ).toBeVisible()
  })

  await test.step('Members keeps retained MDM display after a roster save', async () => {
    await page.route(
      (url) => url.pathname === `${detailPath}/app-removals`,
      (route) => {
        expect(route.request().postDataJSON()).toEqual({
          endpointIds: [member.endpointId],
          enrolmentIds: [tabletId, unresolvedId],
        })
        return route.fulfill({ json: { apps: [], atLeast: false } })
      },
    )
    await page.route(
      (url) => url.pathname === `${detailPath}/revisions`,
      (route) => {
        expect(route.request().method()).toBe('POST')
        expect(route.request().postDataJSON()).toEqual({
          name: group.name,
          endpointIds: [member.endpointId],
          enrolmentIds: [tabletId, unresolvedId],
          expectedRevision: 4,
        })
        // The write receipt contains the saved membership. Display comes from
        // the current detail read and is deliberately absent from the receipt.
        return route.fulfill({
          json: {
            result: {
              group: {
                ...group,
                currentRevision: 5,
                memberCount: 3,
                endpointCount: 1,
              },
              revision: {
                groupId: group.id,
                revision: 5,
                name: group.name,
                description: group.description,
                endpointIds: [member.endpointId],
                mdmMembers: [tabletId, unresolvedId].map((enrolmentId) => ({
                  enrolmentId,
                  source: 'mdm',
                })),
                membershipDigest: 'I'.repeat(43),
                createdByUserId: owner.userId,
                createdAt: activationAt,
              },
              replayed: false,
            },
          },
        })
      },
    )
    await table
      .getByRole('button', { name: 'Remove Lobby display', exact: true })
      .click()
    await expectGroupSummary(3, 5)
    await expect(
      rows.getByRole('link', { name: 'Lobby display', exact: true }),
    ).toHaveCount(0)
    const tablet = rows.filter({
      has: page.getByRole('link', { name: 'Check-in tablet', exact: true }),
    })
    await expect(
      tablet.getByRole('cell', { name: 'iPadOS', exact: true }),
      'the retained tablet keeps its name and platform after save',
    ).toBeVisible()
    const unresolved = rows.filter({
      has: page.getByRole('link', { name: 'Spare iPad', exact: true }),
    })
    await expect(
      unresolved.getByRole('cell', { name: 'Unknown', exact: true }),
    ).toBeVisible()
    await expect(
      rows.getByRole('link', { name: member.name, exact: true }),
    ).toBeVisible()
    expect(platformReads).toBe(1)
  })
})

test('Library opens the wide Apps catalogue and keeps retained licence evidence usable', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1920, height: 1080 })
  await installConsole(page, { assignedUsers: true })
  await page.route('**/api/v1/mdm/builder/library', (route) =>
    route.fulfill({
      json: { status: 'empty', readAt: activationAt, items: [] },
    }),
  )
  let read: 'retained' | 'failed' | 'empty' = 'retained'
  await page.route('**/api/v1/mdm/apps-catalogue', (route) =>
    read === 'failed'
      ? route.fulfill({ status: 503, json: { error: 'unavailable' } })
      : route.fulfill({
          json:
            read === 'empty'
              ? {
                  status: 'no-library',
                  asOf: activationAt,
                  libraries: [],
                  iosApps: [],
                }
              : {
                  ...retainedAppsFixture,
                  libraries: retainedAppsFixture.libraries.map((library) => ({
                    ...library,
                    displayName: 'Fixture Campus',
                  })),
                },
        }),
  )
  await page.route('**/api/v1/mdm/apps-catalogue/assignments', (route) =>
    route.fulfill({ json: { asOf: activationAt, items: [] } }),
  )
  await page.route(
    '**/api/v1/mdm/apps-catalogue/assignments/devices?*',
    (route) =>
      route.fulfill({
        json: {
          asOf: activationAt,
          devices: [],
          nextAfter: null,
          installedApps: { devices: 0, alwaysOn: 0 },
        },
      }),
  )

  await signIn(page)
  await openConsoleTab(page, 'Software', 'Catalogue')
  await expect(page).toHaveURL(/\/library\/apps$/u)
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(['Apps'])
  const content = page.locator('#console-content')
  const table = content.getByRole('table', {
    name: 'Recorded assets for Fixture Campus',
  })
  await expect(table).toBeVisible()
  // At this desktop width the workspace should extend beyond the reading column.
  await expect
    .poll(async () => (await content.boundingBox())?.width ?? 0)
    .toBeGreaterThan(1200)
  await expect(
    content.getByText('Latest refresh unavailable', { exact: true }),
  ).toBeVisible()
  await expect(content.getByText('Partial', { exact: true })).toBeVisible()
  await expect(
    content.getByRole('button', { name: 'Uninstall managed app' }),
  ).toHaveCount(0)
  for (const name of ['Add a managed app', 'Add a credential asset']) {
    await expect(content.getByRole('link', { name, exact: true })).toHaveCount(
      0,
    )
  }

  const search = content.getByRole('searchbox', { name: 'Search assets' })
  await search.fill('opaque-id')
  const asset = table.getByRole('row').filter({ hasText: 'STDQ' })
  await asset.getByRole('button', { name: /View details/u }).click()
  const detail = page.getByRole('dialog', { name: 'Asset opaque-id (STDQ)' })
  await expect(
    detail.getByText('No device licence targets on this page.'),
  ).toBeVisible()
  await expect(
    detail.getByLabel('Install mode for selected groups'),
  ).toBeDisabled()
  await detail
    .getByRole('button', { name: 'Close Asset opaque-id (STDQ)' })
    .click()
  await expect(search).toHaveValue('opaque-id')
  await expect(asset).toBeVisible()

  read = 'failed'
  await page.reload()
  await expect(
    content.getByText(
      'No catalogue conclusion can be drawn from this failure.',
    ),
  ).toBeVisible()
  await expect(table).toHaveCount(0)
  await expect(
    content.getByText(/No Apps and Books library is registered/u),
  ).toHaveCount(0)

  read = 'empty'
  await content.getByRole('button', { name: 'Refresh', exact: true }).click()
  await expect(
    content.getByText(/No Apps and Books library is registered/u),
  ).toBeVisible()
  await expect(
    content.getByRole('link', { name: 'Register an Apps and Books location' }),
  ).toHaveCount(0)
})

test('software surfaces show a known app name only on the matching App Store asset', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1280, height: 800 })
  await installConsole(page, { signedInOwner: true })
  const app = {
    id: '13500000-0000-4000-8000-000000000011',
    identifier: 'com.example.fixture.mobile',
    displayName: 'Fixture Workplace Collaboration Suite',
    source: 'app-store',
    appStoreId: '123456',
    bundleId: null,
  }
  const [library] = retainedAppsFixture.libraries
  const snapshot = library!.asset.snapshot!
  const sharedStoreId = snapshot.rows.map((row) => ({
    ...row,
    adamId: app.appStoreId,
  }))
  await page.route('**/api/v1/mdm/apps-catalogue', (route) =>
    route.fulfill({
      json: {
        ...retainedAppsFixture,
        iosApps: [app],
        libraries: [
          {
            ...library,
            displayName: 'Fixture Campus',
            asset: {
              ...library!.asset,
              snapshot: { ...snapshot, rows: sharedStoreId },
            },
          },
        ],
      },
    }),
  )
  await page.route('**/api/v1/mdm/apps-catalogue/assignments', (route) =>
    route.fulfill({ json: { asOf: activationAt, items: [] } }),
  )

  await page.goto('/')
  await openConsoleTab(page, 'Software', 'Catalogue')
  const assets = page.getByRole('table', {
    name: 'Recorded assets for Fixture Campus',
  })
  const appRow = assets.getByRole('row').filter({ hasText: 'STDQ' })
  const bookRow = assets.getByRole('row').filter({ hasText: 'PLUS' })
  await expect(appRow.getByText(app.displayName, { exact: true })).toBeVisible()
  await expect(appRow.getByText(app.appStoreId, { exact: true })).toBeVisible()
  await expect(bookRow.getByText(app.displayName, { exact: true })).toHaveCount(
    0,
  )
  await expect(bookRow.getByText(app.appStoreId, { exact: true })).toBeVisible()
  for (const width of [1280, 1440]) {
    await page.setViewportSize({ width, height: 800 })
    await expect(
      appRow.getByRole('button', { name: /View details/u }),
    ).toBeInViewport({ ratio: 1 })
  }
  const search = page.getByRole('searchbox', { name: 'Search assets' })
  await search.fill(app.displayName)
  await expect(appRow).toBeVisible()
  await expect(bookRow).toHaveCount(0)
  await search.fill(app.appStoreId)
  await expect(bookRow).toBeVisible()
  await appRow.getByRole('button', { name: /View details/u }).click()
  const detail = page.getByRole('dialog')
  await expect(detail).toContainText(app.appStoreId)
  await expect(detail).toContainText('Bundle ID')
})

test('Apps catalogue explains optional assignment blockers before group uninstall', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const group = {
    id: '11111111-1111-4111-8111-111111111111',
    name: 'Shared tablets',
    description: null,
    kind: 'static',
    ownership: null,
    currentRevision: 1,
    memberCount: 1,
    endpointCount: 0,
    createdAt: activationAt,
    updatedAt: activationAt,
  }
  const enrolmentId = '22222222-2222-4222-8222-222222222222'
  const requestId = '44444444-4444-4444-8444-444444444444'
  const path = '/api/v1/mdm/apps-catalogue/removals'
  const input = {
    bundleIdentifier: 'com.example.fixture-app',
    targetKind: 'group',
    targetId: group.id,
  }
  const confirmation = 'a'.repeat(64)
  const posts: unknown[] = []
  await page.route('**/api/v1/mdm/apps-catalogue', (route) =>
    route.fulfill({
      json: {
        status: 'no-library',
        asOf: activationAt,
        libraries: [],
        iosApps: [],
      },
    }),
  )
  await page.route('**/api/v1/mdm/apps-catalogue/assignments', (route) =>
    route.fulfill({ json: { asOf: activationAt, items: [] } }),
  )
  await page.route('**/api/v1/device-groups', (route) =>
    route.fulfill({ json: { items: [group], nextCursor: null } }),
  )
  await page.route(`**${path}`, (route) => {
    expect(route.request().method()).toBe('POST')
    const body = route.request().postDataJSON()
    posts.push(body)
    if (posts.length === 1) {
      expect(body).toEqual(input)
      return route.fulfill({
        json: { confirmation, enrolmentIds: [enrolmentId] },
      })
    }
    expect(body).toEqual({ ...input, confirmation })
    return route.fulfill({
      status: 202,
      json: { requestId, checksQueued: 1, skipped: 0 },
    })
  })
  await page.route(`**${path}/${requestId}`, (route) =>
    route.fulfill({
      json: [{ enrolmentId, state: 'checking', blocker: null }],
    }),
  )

  await page.goto('/')
  await openConsoleTab(page, 'Software', 'Catalogue')
  await page.getByRole('button', { name: 'Uninstall managed app' }).click()
  const drawer = page.getByRole('dialog', { name: 'Uninstall a managed app' })
  await expect(
    drawer,
    'Explain that optional assignments can block uninstall before review',
  ).toContainText(/required or optional assignments can block uninstall/iu)
  await drawer.getByLabel('App bundle identifier').fill(input.bundleIdentifier)
  await drawer.getByLabel('Target', { exact: true }).selectOption('group')
  const groupPicker = drawer.getByLabel('Device group', { exact: true })
  await groupPicker.selectOption({ label: group.name })
  await drawer.getByRole('button', { name: 'Review devices' }).click()
  const review = page.getByRole('dialog', {
    name: `Uninstall ${input.bundleIdentifier}?`,
  })
  await expect(review).toContainText(group.name)
  await expect.poll(() => posts).toEqual([input])
  await review.getByRole('button', { name: 'Request uninstall' }).click()
  await expect(
    page.getByRole('dialog', { name: 'Managed app removal results' }),
  ).toContainText('Checking whether this app is managed')
  expect(posts).toEqual([input, { ...input, confirmation }])
})

test('Apps catalogue opens both authoring actions in the initial 1440 × 900 viewport', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await installConsole(page, { signedInOwner: true })
  let result: 'populated' | 'absent' | 'failed' = 'populated'
  let releaseRead!: () => void
  const gate = new Promise<void>((resolve) => {
    releaseRead = resolve
  })
  const read = {
    ...multipleAppsLocations,
    libraries: multipleAppsLocations.libraries.map((library, index) => ({
      ...library,
      displayName: `Campus ${index + 1}`,
    })),
  }
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/apps-catalogue',
    async (route) => {
      expect(route.request().method()).toBe('GET')
      await gate
      return result === 'failed'
        ? route.fulfill({ status: 503, json: { error: 'unavailable' } })
        : route.fulfill({
            json:
              result === 'absent'
                ? {
                    status: 'no-library',
                    asOf: activationAt,
                    libraries: [],
                    iosApps: [],
                  }
                : read,
          })
    },
  )
  await page.route('**/api/v1/mdm/apps-catalogue/assignments', (route) =>
    route.fulfill({ json: { asOf: activationAt, items: [] } }),
  )
  const content = page.locator('#console-content')
  const managed = content.getByRole('link', {
    name: 'Add a managed app',
    exact: true,
  })
  const credential = content.getByRole('link', {
    name: 'Add a credential asset',
    exact: true,
  })
  const search = content.getByRole('searchbox', { name: 'Search assets' })
  try {
    await page.goto('/library/apps')
    await expect(
      content.getByRole('status', {
        name: 'Loading Apps catalogue observations',
      }),
    ).toBeVisible()
    await expect(managed).toHaveCount(0)
    await expect(credential).toHaveCount(0)
  } finally {
    releaseRead()
  }

  const asset = content
    .getByRole('table', { name: /Recorded assets for Campus 1/u })
    .getByText('opaque-id', { exact: true })
    .first()
  await expect(asset).toBeVisible()
  await expect(content.getByRole('heading', { name: 'Campus 2' })).toBeVisible()
  await expect(managed).toHaveCount(1)
  await expect(credential).toHaveCount(1)
  await page.evaluate(async () => {
    await document.fonts.ready
  })
  const frame = await page.evaluate(() => ({
    width: innerWidth,
    height: innerHeight,
    scrollY,
  }))
  stdout.write(
    `apps-catalogue-density ${JSON.stringify({
      ...frame,
      firstAsset: await asset.boundingBox(),
      managed: await managed.boundingBox(),
      credential: await credential.boundingBox(),
    })}\n`,
  )
  expect(frame).toEqual({ width: 1440, height: 900, scrollY: 0 })
  for (const control of [managed, credential, search, asset]) {
    await expect(control).toBeInViewport({ ratio: 0.999 })
  }
  await expect(managed).toHaveAttribute(
    'href',
    '/library/configuration/new?type=com.apple.configuration.app.managed',
  )
  await expect(credential).toHaveAttribute(
    'href',
    '/library/configuration/new?type=com.apple.asset.credential.',
  )

  result = 'failed'
  await page.reload()
  await expect(
    content.getByText(
      'No catalogue conclusion can be drawn from this failure.',
    ),
  ).toBeVisible()
  await expect(managed).toHaveCount(0)
  await expect(credential).toHaveCount(0)

  result = 'absent'
  await content.getByRole('button', { name: 'Refresh', exact: true }).click()
  await expect(
    content.getByText(/No Apps and Books library is registered/u),
  ).toBeVisible()
  await expect(managed).toBeInViewport()
  await expect(credential).toBeInViewport()
  await managed.click()
  await expect(page).toHaveURL(
    /\/library\/configuration\/new\?type=com\.apple\.configuration\.app\.managed$/u,
  )
})

for (const role of ['owner', 'admin'] as const) {
  test(`${role} saves, schedules and runs a Homebrew check from Library`, async ({
    page,
  }) => {
    await installConsole(page, { signedInOwner: true })
    const capabilities = roleCapabilities[role]
    const check = {
      id: '11111111-1111-4111-8111-111111111111',
      name: 'Workstation diagnosis',
      description: '',
      subcommand: 'doctor',
      target: null,
      createdAt: '2026-11-27T09:00:00Z',
      groups: [] as { groupId: string; revision: number }[],
      runs: [] as unknown[],
      scheduleIds: [] as string[],
    }
    const schedule = '22222222-2222-4222-8222-222222222222'
    const group = {
      id: '66666666-6666-4666-8666-666666666666',
      name: 'Pilot devices',
      description: null,
      kind: 'static',
      ownership: null,
      currentRevision: 3,
      memberCount: 1,
      endpointCount: 1,
      createdAt: activationAt,
      updatedAt: activationAt,
    }
    await page.route(
      (url) => url.pathname === '/api/v1/device-groups',
      (route) => route.fulfill({ json: { items: [group], nextCursor: null } }),
    )
    const session = {
      ...owner,
      role,
      displayName: role,
      ownerAuthority: role === 'owner',
      capabilities,
      assignments: [
        {
          id: '44444444-4444-4444-8444-444444444444',
          role,
          limited: false,
          capabilities,
        },
      ],
    }
    await page.route('**/api/v1/session', (route) =>
      route.fulfill({ headers: { 'Set-Cookie': csrfCookie }, json: session }),
    )
    let saved = false
    const base = '/api/v1/vetted-commands'
    await page.route(
      (url) => url.pathname === base || url.pathname.startsWith(`${base}/`),
      (route) => {
        const request = route.request()
        const path = new URL(request.url()).pathname
        if (request.method() === 'GET' && path === base)
          return route.fulfill({ json: { items: saved ? [check] : [] } })
        expect(request.headers()['x-csrf-token']).toBe(csrf)
        if (path === `${base}/${check.id}/groups`) {
          expect(request.method()).toBe('PUT')
          expect(request.postDataJSON()).toEqual({ groupIds: [group.id] })
          check.groups = [{ groupId: group.id, revision: 3 }]
          return route.fulfill({ json: { groups: check.groups } })
        }
        expect(request.method()).toBe('POST')
        if (path === base) {
          expect(request.postDataJSON()).toEqual({
            name: check.name,
            description: '',
            subcommand: 'doctor',
            target: null,
            targetEndpointIds: [device.id],
          })
          saved = true
          return route.fulfill({ status: 201, json: check })
        }
        expect(request.postDataJSON()).toEqual({})
        if (path === `${base}/${check.id}/schedules/${schedule}`) {
          check.scheduleIds = [schedule]
          return route.fulfill({ status: 204 })
        }
        expect(path).toBe(`${base}/${check.id}/runs`)
        const run = {
          id: '55555555-5555-4555-8555-555555555555',
          checkId: check.id,
          actorUserId: session.userId,
          trigger: 'on_demand',
          scheduleId: null,
          createdAt: check.createdAt,
          results: [
            {
              endpointId: device.id,
              outcome: 'passed',
              exitStatus: 0,
              change: 'no_previous_result',
            },
          ],
        }
        check.runs = [run]
        return route.fulfill({ status: 201, json: run })
      },
    )
    await page.goto('/')
    await openConsoleTab(page, 'Configuration', 'Commands')
    await expect(page).toHaveURL(/\/library\/commands$/u)
    await page.getByRole('button', { name: 'Save a vetted command' }).click()
    const create = page.getByRole('dialog', { name: 'Save a vetted command' })
    await create.getByLabel('Name', { exact: true }).fill(check.name)
    const devices = create.getByRole('group', { name: 'Target devices' })
    await devices.getByText('Paste identifiers').click()
    await devices.getByRole('textbox').fill(device.id)
    await devices.getByRole('button', { name: 'Validate and add' }).click()
    await create.getByRole('button', { name: 'Save check' }).click()
    await page.getByRole('button', { name: check.name, exact: true }).click()
    const detail = page.getByRole('dialog', { name: check.name })
    await detail.getByRole('checkbox', { name: group.name }).check()
    await detail.getByRole('button', { name: 'Save assignment' }).click()
    await expect(detail).toContainText('revision 3')
    const scheduleInput = detail.getByLabel('Existing schedule ID')
    await scheduleInput.fill(schedule)
    await page.keyboard.press('Escape')
    const discard = page.getByRole('dialog', {
      name: 'Discard unsaved changes?',
    })
    await discard.getByRole('button', { name: 'Keep editing' }).click()
    await expect(scheduleInput).toHaveValue(schedule)
    await detail.getByRole('button', { name: 'Close ' + check.name }).click()
    await discard.getByRole('button', { name: 'Discard', exact: true }).click()
    await expect(page).toHaveURL(/\/library\/commands$/u)
    await expect(discard).toHaveCount(0)
    await expect(detail).toHaveCount(0)
    await page.getByRole('button', { name: check.name, exact: true }).click()
    await expect(scheduleInput).toHaveValue('')
    await detail.getByLabel('Existing schedule ID').fill(schedule)
    await detail.getByRole('button', { name: 'Associate schedule' }).click()
    await expect(
      detail.getByRole('button', { name: 'Copy schedule ID' }),
    ).toBeVisible()
    await detail.getByRole('button', { name: 'Run now' }).click()
    await page
      .getByRole('dialog', { name: 'Run vetted command' })
      .getByRole('button', { name: 'Run now' })
      .click()
    await expect(
      detail.getByRole('row').filter({ hasText: 'Outcome: passed' }),
    ).toContainText('no previous result')
  })
}

test('Homebrew commands keeps large runs compact and preserves their results', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await installConsole(page, { commandRunner: true })
  const targetEndpointIds = [
    device.id,
    ...Array.from(
      { length: 35 },
      (_, index) =>
        `22222222-2222-4222-8222-${String(index).padStart(12, '0')}`,
    ),
  ]
  const invocation = {
    id: '55555555-5555-4555-8555-555555555555',
    subcommand: 'doctor',
    targetEndpointIds,
    results: targetEndpointIds.map((endpointId, index) => ({
      endpointId,
      exitStatus: index === 1 ? 1 : 0,
      targetState: index === 1 ? 'failed' : 'succeeded',
      outputManifestDigest: 'a'.repeat(64),
      truncated: index === 1,
      completedAt: activationAt,
      output: `Example captured output ${index + 1}`,
      ...(index === 1
        ? {
            outputSummary: {
              schemaId: 'urn:brewmdm:protocol:operation-output-summary:v1',
              protocolVersion: 1,
              stdoutCategories: [],
              stderrCategories: [],
              termination: 'exited-nonzero',
            },
          }
        : {}),
    })),
  }
  const waiting = {
    id: '66666666-6666-4666-8666-666666666666',
    subcommand: 'list',
    targetEndpointIds: [device.id],
    results: [],
  }
  let reads = 0
  let writes = 0
  let firstResponse!: () => void
  const firstReadHeld = new Promise<void>((resolve) => {
    firstResponse = resolve
  })
  await page.route('**/api/v1/commands', async (route) => {
    if (route.request().method() !== 'GET') {
      writes++
      return route.fulfill({ status: 405 })
    }
    reads++
    if (reads === 1) {
      await firstReadHeld
      return route.fulfill({ status: 503 })
    }
    if (reads === 3) return route.fulfill({ status: 503 })
    return route.fulfill({
      json: { items: reads === 2 ? [invocation, waiting] : [] },
    })
  })

  const content = page.locator('#console-content')
  const nothingRecorded = content.getByText('No command invocations yet', {
    exact: true,
  })
  const exportButton = content.getByRole('button', {
    name: 'Download visible CSV',
  })
  const create = content.getByRole('button', { name: 'New Homebrew command' })
  const search = content.getByRole('searchbox', { name: 'Search invocations' })
  try {
    await signIn(page)
    await openConsoleTab(page, 'Activity', 'Homebrew commands')
    await expect(page).toHaveURL(/\/activity\/commands$/u)
    await expect(create).toBeVisible()
    await expect(search).toBeVisible()
    await expect.poll(() => reads).toBe(1)
    await expect(
      nothingRecorded,
      'a pending read cannot establish that no invocations exist',
    ).toHaveCount(0)
    await expect(
      content.getByRole('status', { name: 'Loading command invocations' }),
    ).toHaveAttribute('aria-busy', 'true')
    await expect(exportButton).toBeDisabled()
  } finally {
    firstResponse()
  }

  await expect(
    content.getByRole('heading', {
      name: 'The command invocations could not be loaded',
    }),
  ).toBeVisible()
  await expect(nothingRecorded).toHaveCount(0)
  await expect(exportButton).toBeDisabled()
  await content.getByRole('button', { name: 'Try again', exact: true }).click()

  const table = content.getByRole('table', { name: 'Command invocations' })
  const row = table.getByRole('row', { name: /\bdoctor\b/u })
  await expect(row).toBeVisible()
  await page.evaluate(async () => {
    await document.fonts.ready
  })
  const initial = await table.locator('tbody tr').evaluateAll((rows) => ({
    width: window.innerWidth,
    height: window.innerHeight,
    scrollY: window.scrollY,
    firstRowHeight: rows[0]?.getBoundingClientRect().height,
    completeRows: rows.filter((entry) => {
      const bounds = entry.getBoundingClientRect()
      return bounds.top >= 0 && bounds.bottom <= window.innerHeight
    }).length,
  }))
  stdout.write(`command-history-density ${JSON.stringify(initial)}\n`)
  const review = row.getByRole('button', { name: /^View result/u })
  await expect(review, 'one result action per invocation').toHaveCount(1)
  expect(initial).toMatchObject({
    width: 1440,
    height: 900,
    scrollY: 0,
    completeRows: 2,
  })
  for (const control of [create, search, review])
    await expect(control).toBeInViewport({ ratio: 0.999 })
  await expect(row).not.toContainText(invocation.id)
  await expect(row.getByRole('cell', { name: '36', exact: true })).toBeVisible()
  await expect(row).toContainText('35 succeeded')
  await expect(row).toContainText('1 failed with result')
  await expect(exportButton).toBeEnabled()

  await create.click()
  const createDialog = page.getByRole('dialog', {
    name: 'New Homebrew command',
  })
  await expect(createDialog).toContainText('only on Macs')
  await expect(
    createDialog.getByRole('button', { name: 'Run command' }),
  ).toBeVisible()
  await createDialog.getByRole('button', { name: 'Cancel' }).click()
  await table.getByRole('button', { name: 'Subcommand' }).click()
  await expect(table.getByRole('row').nth(1)).toContainText('list')
  await search.fill(invocation.id)
  await expect(table.getByRole('row', { name: /\blist\b/u })).toHaveCount(0)
  await review.click()
  const details = page.getByRole('dialog', { name: 'Results for doctor' })
  const result = details.getByLabel('Device result')
  await expect(details).toContainText(invocation.id)
  await expect(
    details.getByRole('button', { name: 'Copy invocation ID' }),
  ).toBeVisible()
  await expect(result.locator('option')).toHaveCount(invocation.results.length)
  await expect(
    details.getByText(invocation.results[0]!.output, { exact: true }),
  ).toBeVisible()
  await result.selectOption(targetEndpointIds[1]!)
  const output = details.getByText(invocation.results[1]!.output, {
    exact: true,
  })
  await expect(output).toBeVisible()
  await expect(
    details.getByRole('button', { name: 'Copy device ID' }),
  ).toBeVisible()
  await expect(details).toContainText(targetEndpointIds[1]!)
  await expect(details).toContainText('Target: failed')
  await expect(details).toContainText('Process exit status')
  await expect(details.getByText('1', { exact: true })).toBeVisible()
  await expect(details).toContainText('Derived summary')
  await expect(details).toContainText('exited-nonzero')
  await expect(
    details.getByText('Output was truncated', { exact: false }),
  ).toBeVisible()
  const close = details.getByRole('button', {
    name: 'Close Results for doctor',
  })
  await close.click()
  await expect(search).toHaveValue(invocation.id)
  await expect(review).toBeFocused()

  await content.getByRole('button', { name: 'Refresh', exact: true }).click()
  await expect(
    content.getByRole('heading', { name: 'Refresh is partial' }),
  ).toBeVisible()
  await review.click()
  await expect(result).toHaveValue(targetEndpointIds[1]!)
  await expect(output).toBeVisible()
  await close.click()

  await search.fill('no matching synthetic invocation')
  await expect(
    content.getByText('No command invocations match this search', {
      exact: true,
    }),
  ).toBeVisible()
  await expect(row).toHaveCount(0)
  await expect(nothingRecorded).toHaveCount(0)
  await expect(exportButton).toBeDisabled()

  await content
    .getByRole('button', { name: 'Clear filters', exact: true })
    .click()
  await expect(search).toHaveValue('')
  await expect(table.getByRole('row').nth(1)).toContainText('list')
  await expect(exportButton).toBeEnabled()
  const waitingRow = table.getByRole('row', { name: /\blist\b/u })
  await waitingRow.getByRole('button', { name: 'View results' }).click()
  const noResults = page.getByRole('dialog', { name: 'Results for list' })
  await expect(noResults).toContainText(waiting.id)
  await expect(noResults).toContainText('No results recorded yet')
  await noResults
    .getByRole('button', { name: 'Close Results for list' })
    .click()
  expect(reads).toBe(3)

  await content.getByRole('button', { name: 'Try again', exact: true }).click()
  await expect(nothingRecorded).toBeVisible()
  await expect(table).toHaveCount(0)
  await expect(exportButton).toBeDisabled()
  expect(reads).toBe(4)
  expect(writes).toBe(0)
})

test('Command analytics keeps a sortable fleet table in view while drilling into a row', async ({
  page,
}) => {
  await installConsole(page, { commandAnalytics: true })
  const alpha = { ...device, name: 'Alpha Mac' }
  const zeta = {
    ...device,
    id: '98989898-9898-4898-8898-989898989898',
    name: 'Zeta Mac',
  }
  await page.route(/\/api\/v1\/devices(?:\?|$)/u, (route) =>
    route.fulfill({
      json: { ...ownerReadResponseFixtures.listDevices, items: [zeta, alpha] },
    }),
  )
  // The table names each device that it shows by reading that device.
  for (const { id, name } of [zeta, alpha])
    await page.route(`**/api/v1/devices/${id}`, (route) =>
      route.fulfill({
        json: { ...ownerReadResponseFixtures.getDevice, id, name },
      }),
    )
  await page.route('**/api/v1/command-analytics/user-origin/control', (route) =>
    route.fulfill({ json: { enabled: true } }),
  )
  const counter = {
    subcommand: 'install',
    argumentShape: 'single-package',
    invocationCount: 7,
    lastRunAt: activationAt,
  } as const
  const rollup: CommandAnalyticsFleet = {
    devices: [
      {
        deviceId: zeta.id,
        truncated: true,
        counters: [counter, { ...counter, subcommand: 'upgrade' }],
      },
      { deviceId: alpha.id, truncated: false, counters: [counter] },
    ],
  }
  let failInitialRead = true
  let finishFirstRead: (() => void) | undefined
  const firstReadHeld = new Promise<void>((resolve) => {
    finishFirstRead = resolve
  })
  await page.route(
    /\/api\/v1\/command-analytics\/fleet(?:\?|$)/u,
    async (route) => {
      if (failInitialRead) {
        await firstReadHeld
        return route.fulfill({ status: 503 })
      }
      return route.fulfill({
        json: new URL(route.request().url()).searchParams.has('deviceId')
          ? { devices: [] }
          : rollup,
      })
    },
  )
  await page.route(`**/api/v1/command-analytics/devices/${zeta.id}`, (route) =>
    route.fulfill({
      json: {
        deviceId: zeta.id,
        windows: [],
        userOrigin: {
          status: 'no-current-user-window',
          statusAcceptedAt: null,
          windowAcceptedAt: null,
          window: null,
        },
      },
    }),
  )
  try {
    await signIn(page)
    await openConsoleTab(page, 'Activity', 'Command analytics')
    await expect(page).toHaveURL(/\/activity\/command-analytics$/u)
    await expect(
      page.getByRole('status', { name: 'Loading command analytics' }),
    ).toHaveAttribute('aria-busy', 'true')
  } finally {
    finishFirstRead?.()
  }
  await expect(
    page.getByText('The command analytics could not be loaded'),
  ).toBeVisible()
  failInitialRead = false
  await page.getByRole('button', { name: 'Try again' }).click()

  const table = page.getByRole('table', { name: 'Fleet command analytics' })
  const alphaRow = table.getByRole('row', { name: /Alpha Mac/u })
  const zetaRow = table.getByRole('row', { name: /Zeta Mac/u })
  await expect(alphaRow).toBeInViewport({ ratio: 1 })
  await expect(table.getByRole('row').nth(1)).toContainText('Alpha Mac')
  await table.getByRole('button', { name: 'Counters' }).click()
  await expect(table.getByRole('row').nth(1)).toContainText('Zeta Mac')

  const search = page.getByRole('searchbox', { name: 'Search fleet rollup' })
  await search.fill('unknown mac')
  await expect(table).toContainText('No devices match this search.')
  await search.fill('zeta')
  await expect(alphaRow).toHaveCount(0)
  const rowAction = zetaRow.getByRole('button', { name: 'Zeta Mac' })
  await rowAction.click()
  const detail = page.getByRole('dialog', { name: 'Zeta Mac' })
  await expect(detail.getByText(zeta.id, { exact: true })).toBeVisible()
  await expect(
    detail.getByRole('button', { name: 'Copy device ID' }),
  ).toBeVisible()
  await expect(detail.getByText('Results are truncated.')).toBeVisible()
  await expect(
    detail.getByRole('row', { name: /install single-package 7/u }),
  ).toBeVisible()
  const download = page.waitForEvent('download')
  await detail.getByRole('button', { name: 'Download visible CSV' }).click()
  expect((await download).suggestedFilename()).toBe(
    `command-analytics-${zeta.id}-visible.csv`,
  )
  await page.keyboard.press('Escape')
  await expect(detail).toHaveCount(0)
  await expect(rowAction).toBeFocused()
  await expect(search).toHaveValue('zeta')
  await expect(
    table.getByRole('columnheader', { name: 'Counters' }),
  ).toHaveAttribute('aria-sort', 'descending')

  await page.getByRole('button', { name: 'Filter to device' }).click()
  const picker = page.getByRole('dialog', { name: 'Filter to device' })
  await picker.getByRole('checkbox', { name: /Select Zeta Mac/u }).check()
  await page.keyboard.press('Escape')
  await expect(table).toContainText(
    'No command analytics are available for this selection.',
  )
  await expect(
    page.getByRole('button', { name: 'Export command analytics' }),
  ).toBeVisible()
  await expect(
    page.getByText('No observed commands for this device.'),
  ).toBeVisible()
})

for (const colorScheme of ['light', 'dark'] as const) {
  test(`audited console controls have readable text, distinct edges and one search focus ring (${colorScheme})`, async ({
    page,
  }) => {
    await page.emulateMedia({ colorScheme, reducedMotion: 'reduce' })
    await installConsole(page, { signedPackages: true, operationCancel: true })
    await page.route(
      (url) => url.pathname === '/api/v1/catalogue/requests',
      (route) =>
        route.fulfill({
          json: {
            items: [],
            nextCursor: null,
            limits: {
              justificationUtf8BytesMaximum: 500,
              rejectionReasonUtf8BytesMaximum: 500,
            },
          },
        }),
    )
    await page.route(
      (url) => url.pathname === '/api/v1/mdm/self-service/requests',
      (route) => route.fulfill({ json: { items: [], nextCursor: null } }),
    )
    const observedAt = new Date().toISOString()
    await page.route('**/api/v1/dashboard', (route) =>
      route.fulfill({
        json: {
          liveness: {
            current: 1,
            stale: 0,
            neverSeen: 0,
            retired: 0,
            observedAt,
          },
          outdatedPackages: { count: 0, packages: [], observedAt },
          policyDeviation: { count: 0, observedAt },
          operations: { running: 0, queued: 0, recentlyFailed: 1, observedAt },
          dailyHistory: {
            asOf: '2026-01-31',
            items: [
              {
                day: '2026-01-31',
                metric: 'liveness',
                dimension: 'current',
                count: 1,
                observedAt: '2026-01-31T12:00:00Z',
              },
              {
                day: '2025-12-01',
                metric: 'liveness',
                dimension: 'current',
                count: 2,
                observedAt: '2025-12-01T12:00:00Z',
              },
            ],
          },
        },
      }),
    )
    await page.route('**/api/v1/mdm/credential-alarms', (route) =>
      route.fulfill({ json: { asOf: observedAt, alarms: [] } }),
    )
    await page.route('**/api/v1/session/step-up', (route) =>
      route.fulfill({
        json: {
          method: 'identity-provider',
          elevatedUntil: null,
          windowSeconds: 300,
        },
      }),
    )
    await page.route('**/api/v1/system/info', (route) =>
      route.fulfill({
        json: {
          service: 'control-plane',
          version: '0.1.0-fixture',
        },
      }),
    )
    const operation = {
      schemaVersion: 1,
      operationId: '55555555-5555-4555-8555-555555555555',
      operation: {
        kind: 'homebrew-install',
        target: { kind: 'formula', identity: 'example-package' },
      },
      createdAt: Math.floor(Date.parse(observedAt) / 1000),
      creator: { kind: 'console-user', userId: owner.userId },
      targetSnapshotDigest: 'a'.repeat(64),
      state: 'active',
      targetCounts: {
        queued: 1,
        offered: 0,
        acknowledged: 0,
        running: 0,
        succeeded: 0,
        failed: 0,
        cancelled: 0,
        expired: 0,
        targetAuthorityRevoked: 0,
      },
    }
    await page.route(
      (url) => url.pathname === '/api/v1/operations',
      (route) => {
        const state = new URL(route.request().url()).searchParams.get('state')
        return route.fulfill({
          json: {
            schemaVersion: 1,
            items:
              state === null || state === operation.state ? [operation] : [],
            nextCursor: null,
          },
        })
      },
    )
    await signIn(page)
    await expect(page.locator('html')).toHaveAttribute(
      'data-theme',
      colorScheme,
    )

    const search = page.getByRole('button', { name: /^Search/u })
    const help = page.getByRole('button', { name: 'Help', exact: true })
    await expectControlContrast(search)
    await expectControlContrast(help)
    await expectControlContrast(page.getByText('Review items', { exact: true }))
    const hoverFill = await page.evaluate(() => {
      const probe = document.createElement('span')
      probe.style.backgroundColor = 'var(--color-bg-hover)'
      document.body.append(probe)
      const fill = getComputedStyle(probe).backgroundColor
      probe.remove()
      return fill
    })
    await expect(search).not.toHaveCSS('background-color', hoverFill)
    await search.hover()
    await expect(search, 'Search trigger must show hover feedback').toHaveCSS(
      'background-color',
      hoverFill,
    )
    await expectControlContrast(search)
    await expect(help).not.toHaveCSS('background-color', hoverFill)
    await help.hover()
    await expect(help).toHaveCSS('background-color', hoverFill)

    await page.keyboard.press('Control+k')
    const dialog = page.getByRole('dialog', { name: 'Search BrewMDM' })
    const input = dialog.getByRole('combobox')
    await expect(input).toBeFocused()
    await expect(input).not.toHaveCSS('box-shadow', 'none')
    // An opaque computed outline colour does not paint when the style is none.
    await expect(input).toHaveCSS('outline-style', 'none')
    await page.keyboard.press('Escape')
    await expect(dialog).toBeHidden()

    const period = page.getByRole('combobox', { name: 'Period', exact: true })
    await expect(
      period,
      'Daily trends must not paint a legacy select arrow',
    ).toHaveCSS('background-image', 'none')
    await expectControlContrast(period)
    await period.focus()
    await expect(period).toBeFocused()
    await expect(period).not.toHaveCSS('box-shadow', 'none')
    await expect(period).toHaveCSS('outline-style', 'none')
    await page
      .locator('details.dashboard-breakdowns > summary')
      .filter({ hasText: 'Daily counts and source times' })
      .first()
      .click()
    const olderObservation = page
      .getByRole('table', { name: 'Device liveness by UTC day' })
      .getByRole('cell', { name: '2025-12-01', exact: true })
    await expect(olderObservation).toHaveCount(0)
    await period.selectOption('90')
    await expect(olderObservation).toBeVisible()

    const { menu, close } = await openConsoleSessionPanel(page)
    await openConsoleSessionMenu(menu)
    for (const name of ['Elevate', 'Refresh session', 'Sign out']) {
      const button = menu.getByRole('button', { name, exact: true })
      await expectControlContrast(button)
      await expect(button).toHaveCSS('background-color', 'rgba(0, 0, 0, 0)')
    }
    await close()

    await openConsoleSection(page, 'Activity')
    const switcher = page.getByRole('button', {
      name: 'Operations list',
      exact: true,
    })
    await expect(switcher).toHaveAttribute('aria-pressed', 'true')
    await expectControlContrast(switcher)
    const create = page
      .getByRole('button', { name: 'New operation', exact: true })
      .first()
    await expect(create).toBeVisible()
    const primaryFill = await create.evaluate(
      (element) => getComputedStyle(element).backgroundColor,
    )
    await expect(switcher).not.toHaveCSS('background-color', primaryFill)
    const state = page.getByRole('combobox', { name: 'State', exact: true })
    await expect(state).toBeEnabled()
    await expect(state).toHaveCSS('background-image', 'none')
    await expectControlContrast(state)
    const cancel = page
      .getByRole('table', { name: 'Recorded operations' })
      .getByRole('button', { name: 'Cancel', exact: true })
    await expect(cancel).toHaveAttribute('data-slot', 'button')
    await cancel.click()
    const cancellation = page.getByRole('dialog', { name: 'Cancel operation' })
    await expect(cancellation).toBeVisible()
    await page.keyboard.press('Escape')
    await expect(cancellation).toBeHidden()

    const outlineFill = await page
      .getByRole('button', { name: 'Scheduled operations', exact: true })
      .evaluate((element) => getComputedStyle(element).backgroundColor)
    const exportMenu = page.getByRole('button', {
      name: 'Export',
      exact: true,
    })
    await expect(exportMenu).toBeEnabled()
    await expect(exportMenu).toHaveCSS('background-color', outlineFill)
    await expectControlContrast(exportMenu)
    await exportMenu.hover()
    await expect(exportMenu).toHaveCSS('background-color', hoverFill)
    await expectControlContrast(exportMenu)
    await exportMenu.click()
    const csv = page.getByRole('menuitem', { name: /^Download visible CSV/u })
    const download = page.waitForEvent('download')
    await csv.click()
    expect((await download).suggestedFilename()).toBe('operations-visible.csv')

    await state.selectOption('cancelled')
    await expect(
      page.getByText('No operations match these filters', { exact: true }),
    ).toBeVisible()
    await exportMenu.click()
    await expect(csv).toBeDisabled()
    await page.keyboard.press('Escape')

    const savedViews = page
      .locator('#console-content summary')
      .filter({ hasText: /^Saved views$/u })
    await savedViews.click()
    const save = page.getByRole('button', { name: 'Save view', exact: true })
    await expect(save).toBeDisabled()
    await expect(save).toHaveAccessibleDescription(
      'Enter a name to save this view.',
    )
    await page.getByLabel('Save current view as').fill('Cancelled operations')
    await expectControlContrast(save)
    await save.hover()
    await expect(save).toHaveCSS('background-color', hoverFill)
    await save.click()
    await expect(save).toBeDisabled()
    await savedViews.click()
    await page
      .locator('.console-list-page__collection')
      .getByRole('button', { name: 'Clear filters', exact: true })
      .click()
    await expect(state).toHaveValue('')
    await savedViews.click()
    await page
      .getByRole('button', { name: 'Cancelled operations', exact: true })
      .click()
    await expect(state).toHaveValue('cancelled')

    await openConsoleTab(page, 'Settings', 'System')
    for (const name of ['Refresh', 'Copy version']) {
      const button = page.getByRole('button', { name, exact: true })
      await expectControlContrast(button)
      await button.hover()
      await expect(button).toHaveCSS('background-color', hoverFill)
    }
  })
}

for (const colorScheme of ['light', 'dark'] as const) {
  test(`audited device controls retain assignment and enrolment action states (${colorScheme})`, async ({
    page,
  }) => {
    await page.emulateMedia({ colorScheme, reducedMotion: 'reduce' })
    await installConsole(page, { signedInOwner: true })
    const enrolment = {
      ...mdmDetailFixture.enrolment,
      modelFamily: 'iPhone',
      logicalName: 'Audit fixture phone',
    }
    const unavailableReason = 'This enrolment cannot return to service.'
    await page.route('**/api/v1/**', async (route) => {
      const { pathname } = new URL(route.request().url())
      if (pathname === '/api/v1/mdm/enrolments')
        return route.fulfill({
          json: { enrolments: [enrolment], nextCursor: null },
        })
      if (pathname === `/api/v1/mdm/enrolments/${enrolment.enrolmentId}`)
        return route.fulfill({
          json: {
            ...mdmDetailFixture,
            enrolment,
            actions: mdmDetailFixture.actions.map((item) => {
              if (item.action === 'return-to-service')
                return { ...item, available: false, reason: unavailableReason }
              if (item.action === 'inventory')
                return { ...item, available: true, reason: null }
              return item
            }),
          },
        })
      if (!(await serveAssignedUsers(route, pathname))) await route.fallback()
    })

    await page.goto('/')
    await expect(page.locator('html')).toHaveAttribute(
      'data-theme',
      colorScheme,
    )
    await openConsoleSection(page, 'Devices')
    const devices = page.getByRole('table', { name: 'All devices' })
    await devices.getByRole('link', { name: device.name, exact: true }).click()
    await page
      .getByRole('navigation', { name: 'Device record tabs' })
      .getByRole('link', { name: 'Attributes', exact: true })
      .click()
    const assign = page.getByRole('button', {
      name: 'Assign to user',
      exact: true,
    })
    await expect(assign).toBeDisabled()
    await expect(
      assign,
      'Assign to user must use the shared control',
    ).toHaveAttribute('data-slot', 'button')
    await page
      .getByRole('textbox', { name: 'Directory user name' })
      .fill('example-user')
    await expect(assign).toBeEnabled()
    await expectControlContrast(
      page.getByRole('button', { name: 'Find directory user' }),
    )

    await openConsoleSection(page, 'Devices')
    await devices
      .getByRole('link')
      .and(
        devices.locator(
          `a[href^="/devices/enrolments/${enrolment.enrolmentId}"]`,
        ),
      )
      .click()
    await page.getByRole('button', { name: 'Actions', exact: true }).click()
    const actions = page.getByRole('region', { name: 'Device actions' })
    const returnToService = actions.getByRole('button', {
      name: 'Return to Service',
    })
    await expect(returnToService).toBeDisabled()
    await expect(returnToService).toHaveAttribute('data-slot', 'button')
    await expect(returnToService).toHaveAccessibleDescription(unavailableReason)
    const inventory = actions.getByRole('button', { name: 'Request inventory' })
    await expectControlContrast(inventory)
    const restingFill = await inventory.evaluate(
      (element) => getComputedStyle(element).backgroundColor,
    )
    await inventory.hover()
    await expect(inventory).not.toHaveCSS('background-color', restingFill)
    await expectControlContrast(inventory)
  })
}

const providerPath = '/api/v1/external-device-metadata/providers'
const metadataPath = `/api/v1/devices/${device.id}/external-device-metadata`

const gitReviewDocument = (value: object) =>
  Buffer.from(JSON.stringify(value)).toString('base64')
const gitReviewBefore = gitReviewDocument({
  spec: {
    name: 'Old café',
    active: null,
    owner: 'Original owner',
    password: 'brewmdm-masked-value',
    serialNumbers: ['EXAMPLE-OLD', 'EXAMPLE-STAYS'],
  },
})
const gitReviewAfter = gitReviewDocument({
  spec: {
    name: 'New café',
    active: false,
    password: 'brewmdm-masked-value',
    recoveryKey: 'brewmdm-masked-value',
    serialNumbers: ['EXAMPLE-STAYS'],
    description: '',
  },
})

async function openGitPlanReview(page: Page) {
  const bundle = { root: { path: 'fleet.json' }, files: [] }
  const sourceRevision = 'a'.repeat(40)
  const request = {
    ...bundle,
    sourceRevision,
    bundleDigest: 'b'.repeat(64),
    planDigest: 'c'.repeat(64),
    expiresAt: '2026-12-31T12:00:00.000000Z',
  }
  const removal = {
    bundleIdentifier: 'com.example.review-app',
    serialNumbers: ['EXAMPLE-OLD'],
    unidentified: 1,
  }
  await installConsole(page, { signedInOwner: true })
  await page.route('**/api/v1/fleet-config/plan', (route) =>
    route.fulfill({
      json: {
        repository: 'example/config',
        ref: 'main',
        environment: 'preprod',
        bundle,
        plan: {
          ...request,
          entries: [
            {
              kind: 'StaticGroup',
              key: 'studio-macs',
              action: 'update',
              before: gitReviewBefore,
              after: gitReviewAfter,
              members: { appRemovals: [removal] },
            },
            {
              kind: 'DynamicGroup',
              key: 'old-group',
              action: 'delete',
              before: gitReviewBefore,
              after: gitReviewDocument({ desiredState: 'absent' }),
            },
            {
              kind: 'DynamicGroup',
              key: 'new-group',
              action: 'create',
              before: null,
              after: gitReviewAfter,
            },
            {
              kind: 'StaticGroup',
              key: 'waiting-group',
              action: 'noop',
              before: gitReviewAfter,
              after: gitReviewAfter,
              members: { waiting: ['EXAMPLE-WAIT'] },
            },
            {
              kind: 'DynamicGroup',
              key: 'rule-change',
              action: 'adopt',
              before: gitReviewBefore,
              after: gitReviewAfter,
              notes: ['later-app-removals'],
            },
            {
              kind: 'ProfileAssignment',
              key: 'masked-change',
              action: 'update',
              before: gitReviewBefore,
              after: gitReviewBefore,
            },
          ],
        },
        environmentDifferences: [
          {
            kind: 'StaticGroup',
            key: 'studio-macs',
            preprod: gitReviewBefore,
            prod: gitReviewAfter,
          },
        ],
      },
    }),
  )
  await page.goto('/library/change-review#git-plan')
  await page.getByRole('button', { name: 'Prepare plan' }).click()
  return request
}

test('Git plan review shows changed fields and keeps warnings visible by default', async ({
  page,
}) => {
  await openGitPlanReview(page)
  const plan = page.getByRole('table', {
    name: 'Planned changes to this installation',
  })
  const studio = plan.getByRole('row', { name: /studio-macs/u })
  await expect(plan.getByText('old-group', { exact: true })).toBeVisible()
  await expect(studio.getByText('com.example.review-app')).toBeVisible()
  await expect(plan.getByText('EXAMPLE-WAIT')).toBeVisible()
  await expect(
    studio.getByText('6 fields changed (active, description, name and 3 more)'),
  ).toBeVisible()
  await expect(studio.getByRole('table', { includeHidden: true })).toHaveCount(
    0,
  )
  await studio.getByText('Before and after', { exact: true }).click()
  const fields = studio.getByRole('table', { name: 'Changed fields' })
  const valuesFor = (field: string) =>
    fields
      .getByRole('row')
      .filter({ has: page.getByText(field, { exact: true }) })
      .getByRole('cell')
  await expect(valuesFor('/spec/name')).toHaveText([
    '/spec/name',
    '"Old café"',
    '"New café"',
  ])
  await expect(valuesFor('/spec/active')).toHaveText([
    '/spec/active',
    'null',
    'false',
  ])
  await expect(valuesFor('/spec/description')).toHaveText([
    '/spec/description',
    'Not present',
    '""',
  ])
  await expect(valuesFor('/spec/owner')).toHaveText([
    '/spec/owner',
    '"Original owner"',
    'Not present',
  ])
  await expect(valuesFor('/spec/recoveryKey')).toHaveText([
    '/spec/recoveryKey',
    'Not present',
    '"brewmdm-masked-value"',
  ])
  await expect(valuesFor('/spec/serialNumbers')).toHaveText([
    '/spec/serialNumbers',
    '["EXAMPLE-OLD","EXAMPLE-STAYS"]',
    '["EXAMPLE-STAYS"]',
  ])
  await expect(fields.getByText('/spec/password')).toHaveCount(0)
  const documents = studio.getByText('Full documents', { exact: true })
  const fullBefore = studio.locator('pre').first()
  await expect(fullBefore).toBeHidden()
  await documents.click()
  await expect(fullBefore).toBeVisible()
  await expect(fullBefore).toContainText('"password": "brewmdm-masked-value"')

  const environments = page.getByRole('table', {
    name: 'Differences between preprod and prod in Git',
  })
  await environments.getByText('Preprod and prod', { exact: true }).click()
  const difference = environments.getByRole('table', { name: 'Changed fields' })
  await expect(difference.getByRole('columnheader')).toHaveText([
    'Field',
    'Preprod',
    'Prod',
  ])
  await expect(difference.getByText('"New café"')).toBeVisible()

  const filter = page.getByRole('combobox', { name: 'Show plan items' })
  for (const [option, keys] of [
    ['Creates', ['new-group']],
    ['Changes', ['studio-macs', 'rule-change', 'masked-change']],
    ['Deletions', ['old-group']],
    ['Warnings', ['studio-macs', 'waiting-group', 'rule-change']],
  ] as const) {
    await filter.selectOption({ label: option })
    await expect(
      plan.locator(':scope > tbody > tr > td:first-child'),
    ).toHaveText([...keys])
  }
})

test('Git plan review explains changes with no visible field differences', async ({
  page,
}) => {
  await openGitPlanReview(page)
  const item = page.getByRole('row', { name: /masked-change/u })
  await item.getByText('Before and after', { exact: true }).click()
  await expect(
    item.getByText(
      'No visible fields differ. A masked value may have changed.',
    ),
  ).toBeVisible()
  await expect(
    item.getByText('No field changes.', { exact: true }),
  ).toHaveCount(0)
})

test('Git plan apply confirms named deletions and app removals before submitting', async ({
  page,
}) => {
  const reviewed = await openGitPlanReview(page)
  const requests: { body: unknown; key?: string }[] = []
  await page.route('**/api/v1/fleet-config/git-apply', (route) => {
    requests.push({
      body: route.request().postDataJSON(),
      key: route.request().headers()['idempotency-key'],
    })
    return requests.length === 1
      ? route.fulfill({ status: 409, json: { error: 'apply-conflict' } })
      : route.fulfill({ json: { mutations: [{}] } })
  })
  const apply = page.getByRole('button', { name: 'Apply plan', exact: true })
  const dialog = page.getByRole('dialog', { name: 'Apply Git plan' })
  await apply.click()
  await expect(dialog.getByRole('button', { name: 'Cancel' })).toBeFocused()
  await expect(dialog.getByText('example/config · preprod')).toBeVisible()
  await expect(
    dialog.getByText(/1 to create, 3 to change and 1 to delete/u),
  ).toBeVisible()
  await expect(dialog.getByText('old-group', { exact: true })).toBeVisible()
  await expect(dialog.getByText('com.example.review-app')).toBeVisible()
  await expect(
    dialog.getByText('2 devices (EXAMPLE-OLD, 1 with no usable serial number)'),
  ).toBeVisible()
  await expect(dialog.getByText('What is not undone:')).toBeVisible()
  await expect(dialog.getByText('rule-change', { exact: true })).toBeVisible()
  await expect(dialog.getByText(/cannot list those devices/u)).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(dialog).toBeHidden()
  expect(requests).toHaveLength(0)

  await page
    .getByRole('combobox', { name: 'Show plan items' })
    .selectOption({ label: 'Creates' })
  const confirm = dialog.getByRole('button', { name: 'Apply', exact: true })
  await apply.click()
  await expect(dialog.getByText('old-group', { exact: true })).toBeVisible()
  await expect(dialog.getByText('com.example.review-app')).toBeVisible()
  await confirm.click()
  await expect(
    page.getByText(/Another change was being applied/u),
  ).toBeVisible()
  await apply.click()
  await confirm.click()
  await expect(
    page.getByText(/Applied\. 1 resources were written/u),
  ).toBeVisible()
  expect(requests[0]?.body).toEqual(reviewed)
  expect(requests[0]?.key).toBeTruthy()
  expect(requests[1]).toEqual(requests[0])
})

test('shell keyboard keeps fragment tools, draft and history intact', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  for (const width of [1280, 390]) {
    await page.setViewportSize({ width, height: 800 })
    await page.goto('/devices')
    for (const [fragment, label] of [
      ['compare-exports', 'Compare Git exports'],
      ['compare-groups', 'Compare groups from GitHub'],
    ] as const) {
      const url = '/library/change-review#' + fragment
      await page.goto(url)
      await expect(
        page.getByRole('heading', { name: label, exact: true }),
      ).toBeVisible()
      const skip = page.getByRole('link', { name: /^Skip to/ })
      await expect(skip).toHaveCount(1)
      const field = page.getByRole('textbox', { name: 'GitHub repository' })
      if (fragment === 'compare-groups') await field.fill('sample/fixture')
      await page.evaluate(() => {
        if (document.activeElement instanceof HTMLElement)
          document.activeElement.blur()
        window.getSelection()?.removeAllRanges()
      })
      if (fragment === 'compare-exports') {
        await page.keyboard.press('Tab')
        await expect(skip).toBeFocused()
      } else await skip.focus()
      await page.keyboard.press('Enter')
      await expect(page.getByRole('main')).toBeFocused()
      await expect(page).toHaveURL(url)
      await page.keyboard.press('Tab')
      await expect(page.getByRole('main').locator(':focus')).toHaveCount(1)
      if (fragment === 'compare-groups')
        await expect(field).toHaveValue('sample/fixture')
      await page.goBack()
      await expect(page).toHaveURL('/devices')
    }
  }
})

test('shell keyboard dismisses toolbar and account menus consistently', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  await page.goto('/devices')
  const account = page.locator('summary.session-menu__summary:visible')
  const menus = [
    'Filters',
    'Saved views',
    'Columns',
    'Export',
    'More actions',
  ].map((name) =>
    page
      .locator('#console-content summary:visible')
      .filter({ hasText: new RegExp('^' + name + '$', 'u') }),
  )
  menus.push(account)
  const closed = async (control: Locator) =>
    expect(control.locator('..')).toHaveJSProperty('open', false)
  for (const menu of menus) {
    await menu.click()
    await expect(menu.locator('..')).toHaveJSProperty('open', true)
    await page.keyboard.press('Escape')
    await closed(menu)
    await expect(menu).toBeFocused()
    await menu.click()
    await page
      .getByRole('heading', { name: 'All devices', exact: true })
      .click()
    await closed(menu)
    await menu.click()
    await page.keyboard.press('Shift+Tab')
    await closed(menu)
  }
  await menus[0].click()
  await account.click()
  await closed(menus[0])
  await expect(account.locator('..')).toHaveJSProperty('open', true)
})

test('shell keyboard keeps focus after refresh and moves to the searched page title', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  for (const path of ['/devices', '/activity', '/compliance']) {
    await page.goto(path)
    const refresh = page
      .getByRole('button', { name: 'Refresh', exact: true })
      .first()
    await expect(refresh).toBeEnabled()
    await refresh.focus()
    await page.keyboard.press('Enter')
    await expect(refresh).toBeEnabled()
    await expect(refresh).toBeFocused()
  }
  await page.keyboard.press('Control+k')
  const palette = page.getByRole('dialog', { name: 'Search BrewMDM' })
  await palette.getByRole('combobox').fill('compare git exports')
  await palette.getByRole('option', { name: /Change review/u }).click()
  await expect(
    page.getByRole('heading', { name: 'Change review', exact: true }),
  ).toBeFocused()
})

test('Change review lives in Library, is searchable and keeps old Git links', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await installConsole(page, { signedInOwner: true })
  await installCertificateWarningSetting(page)
  await page.goto('/settings/all')

  const finder = page.getByRole('searchbox', { name: 'Find a setting' })
  await expect(finder).toHaveValue('')
  const categories = page.getByRole('navigation', {
    name: 'Settings categories',
  })
  await expect(categories).toBeVisible()
  const exportLink = page.getByRole('link', {
    name: 'Compare Git exports',
    exact: true,
  })
  await expect(exportLink).toHaveCount(0)
  await finder.fill('APNs')
  await expect(
    page
      .locator('#console-content')
      .getByRole('link', { name: 'Push certificate', exact: true }),
  ).toHaveAttribute('href', '/settings/mdm-onboarding')
  await finder.fill('')
  await categories.getByRole('link', { name: /^Connections/ }).click()
  const table = page.getByRole('table', {
    name: 'Enrolment and Apple setup settings',
  })
  await expect(table.locator('tbody tr').first()).toBeInViewport()
  await page.evaluate(async () => {
    await document.fonts.ready
  })
  const initial = await table.locator('tbody tr').evaluateAll((rows) => ({
    scrollY: window.scrollY,
    completeRows: rows.filter((row) => {
      const bounds = row.getBoundingClientRect()
      return bounds.top >= 0 && bounds.bottom <= window.innerHeight
    }).length,
  }))
  stdout.write(`settings-directory-density ${JSON.stringify(initial)}
`)
  expect(initial.scrollY).toBe(0)
  expect(initial.completeRows).toBeGreaterThan(0)
  await expect(
    page.getByRole('heading', { name: 'Compare Git exports' }),
  ).toHaveCount(0)

  await finder.fill('certificate expiry')
  await expect(
    page.getByRole('link', { name: certificateWarningLabel, exact: true }),
  ).toBeVisible()
  await finder.fill('')
  await page.getByRole('link', { name: 'All categories', exact: true }).click()
  await expect(exportLink).toHaveCount(0)
  await finder.fill('download enrolment profile')
  await expect(
    page.getByRole('link', { name: 'Enrolment profiles', exact: true }),
  ).toHaveAttribute('href', '/devices/enrolment')

  await page.getByRole('button', { name: /^Search/ }).click()
  const palette = page.getByRole('dialog', { name: 'Search BrewMDM' })
  await palette.getByRole('combobox').fill('compare git exports')
  await palette.getByRole('option', { name: /Change review/u }).click()
  await expect(page).toHaveURL('/library/change-review')

  const tools = page.getByRole('navigation', { name: 'Change review tools' })
  await tools.getByRole('link', { name: 'Compare Git exports' }).click()
  const exportsHeading = page.getByRole('heading', {
    name: 'Compare Git exports',
    exact: true,
  })
  await expect(exportsHeading).toBeInViewport()
  await expect(page.getByLabel('Preprod export', { exact: true })).toBeVisible()
  await tools.getByRole('link', { name: 'Compare groups from GitHub' }).click()
  const repo = page.getByRole('textbox', { name: 'GitHub repository' })
  await repo.fill('fixture-owner/fixture-groups')
  await expect(exportsHeading).toBeHidden()
  await tools.getByRole('link', { name: 'Plan changes from Git' }).click()
  await expect(page.getByRole('button', { name: 'Prepare plan' })).toBeVisible()
  await expect(repo).toBeHidden()
  await page.goBack()
  await expect(repo).toHaveValue('fixture-owner/fixture-groups')
  await expect(repo).toBeVisible()

  for (const [fragment, name] of [
    ['compare-exports', 'Compare Git exports'],
    ['compare-groups', 'Compare groups from GitHub'],
    ['git-plan', 'Plan changes from Git'],
  ]) {
    await page.goto('/settings/all?q=github#' + fragment)
    await expect(page).toHaveURL('/library/change-review?q=github#' + fragment)
    await expect(page.getByRole('heading', { name, exact: true })).toBeVisible()
  }
})

test('Change review withholds Library tools and search results without planning access', async ({
  page,
}) => {
  await installConsole(page, { operatorPreset: true })
  await signIn(page)
  await page.goto('/settings/all#git-plan')
  await expect(page).toHaveURL('/library/change-review#git-plan')
  await expect(
    page.getByRole('heading', { name: 'Change review', exact: true }),
  ).toBeVisible()
  await expect(
    page.getByText('fleet-config:plan', { exact: true }),
  ).toBeVisible()
  await expect(page.getByRole('button', { name: 'Prepare plan' })).toHaveCount(
    0,
  )
  await page.getByRole('button', { name: /^Search/ }).click()
  const palette = page.getByRole('dialog', { name: 'Search BrewMDM' })
  await palette.getByRole('combobox').fill('plan changes from git')
  await expect(
    palette.getByRole('option', { name: /Change review/u }),
  ).toHaveCount(0)
})

test('a 2,000-device fleet scrolls and checks a row within 200 ms', async ({
  page,
}) => {
  test.setTimeout(90_000)
  await installConsole(page, { signedInOwner: true })
  await page.setViewportSize({ width: 1280, height: 800 })
  const devices = Array.from({ length: 2_000 }, (_, index) => {
    const suffix = String(index + 1).padStart(4, '0')
    return {
      ...device,
      id: `12345678-1234-4123-8123-00000000${suffix}`,
      name: `Synthetic Mac ${suffix}`,
      deviceName: null,
    }
  })
  const offsets: number[] = []
  await page.route(
    (url) => url.pathname === '/api/v1/devices',
    (route) => {
      const offset = Number(
        new URL(route.request().url()).searchParams.get('cursor') ?? 0,
      )
      offsets.push(offset)
      const next = offset + 50
      return route.fulfill({
        json: {
          ...ownerReadResponseFixtures.listDevices,
          items: devices.slice(offset, next),
          nextCursor: next < devices.length ? String(next) : null,
        },
      })
    },
  )
  await page.goto('/devices?status=active&agentPages=40')
  await expect(page.locator('.fleet-inventory__count')).toContainText(
    /2000 matching(?:$| ·)/u,
    { timeout: 75_000 },
  )
  expect(new Set(offsets).size).toBe(40)
  const table = page.getByRole('table', { name: 'All devices' })
  const frame = table.locator('..')
  const header = table.getByRole('columnheader', { name: 'Name' })
  await expect(header).toBeVisible()
  const scrollStarted = await frame.evaluate((element) => {
    const top = element.scrollTop
    element.addEventListener(
      'wheel',
      () => {
        const start = performance.now()
        const measure = () => {
          if (element.scrollTop <= top) {
            requestAnimationFrame(measure)
            return
          }
          element.setAttribute(
            'data-scroll-latency',
            String(performance.now() - start),
          )
        }
        requestAnimationFrame(measure)
      },
      { once: true, passive: true },
    )
    return top
  })
  const frameBox = (await frame.boundingBox())!
  const headerTop = (await header.boundingBox())!.y
  await page.mouse.move(frameBox.x + frameBox.width / 2, frameBox.y + 90)
  await page.mouse.wheel(0, 368)
  await expect(frame).toHaveAttribute('data-scroll-latency', /^\d/u)
  const scrolled = await frame.evaluate((element) => element.scrollTop)
  expect(scrolled).toBeGreaterThan(scrollStarted)
  expect((await header.boundingBox())!.y).toBeCloseTo(headerTop, 0)
  const scrollMs = Number(await frame.getAttribute('data-scroll-latency'))

  const checkboxName = await table
    .locator('tbody input[type=checkbox]')
    .evaluateAll((boxes) => {
      const frame = boxes[0]!
        .closest('table')!
        .parentElement!.getBoundingClientRect()
      return boxes
        .find((box) => {
          const rect = box.getBoundingClientRect()
          return rect.top > frame.top + 60 && rect.bottom < frame.bottom
        })
        ?.getAttribute('aria-label')
    })
  expect(checkboxName).toMatch(/^Select Synthetic Mac /u)
  const checkbox = table.getByRole('checkbox', {
    name: checkboxName!,
    exact: true,
  })
  await checkbox.evaluate((element) => {
    element.addEventListener(
      'click',
      () => {
        const start = performance.now()
        const observer = new MutationObserver(() => {
          const status = document.querySelector('.fleet-bulk-bar__count')
          if (!status?.textContent?.includes('1 device checked')) return
          observer.disconnect()
          requestAnimationFrame(() => {
            element.setAttribute(
              'data-selection-latency',
              String(performance.now() - start),
            )
          })
        })
        observer.observe(document.querySelector('#console-content')!, {
          childList: true,
          subtree: true,
        })
      },
      { once: true },
    )
  })
  await checkbox.check()
  await expect(checkbox).toBeChecked()
  await expect(checkbox).toHaveAttribute('data-selection-latency', /^\d/u)
  const selectionMs = Number(
    await checkbox.getAttribute('data-selection-latency'),
  )
  stdout.write(
    `fleet 2000 devices, ${offsets.length} reads, scroll ${scrollMs.toFixed(1)} ms, check ${selectionMs.toFixed(1)} ms\n`,
  )
  expect(scrollMs).toBeLessThan(200)
  expect(selectionMs).toBeLessThan(200)
  await expect(table.locator('tbody tr')).toHaveCount(100)
  await page.getByRole('button', { name: 'Next page', exact: true }).click()
  await expect(
    page.getByText('Showing 101 to 200 of 2000 loaded devices'),
  ).toBeVisible()
})

test('fleet keeps the device name and its checkbox pinned in wide tables', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1280, height: 800 })
  await installConsole(page, { signedInOwner: true })
  await page.goto('/devices')
  const table = page.getByRole('table', { name: 'All devices' })
  const name = table.getByRole('link', { name: 'Lab Mac', exact: true })
  await expect(name).toBeInViewport()
  await expect(
    table.getByRole('columnheader', { name: 'Compliance' }),
  ).toBeInViewport()

  await page.goto(
    '/devices?columns=name,platform,management,compliance,facts,sourceVersions,lastSeenAt,groups,model,mdmEnrolment,enrolmentMethod,supervision,serialNumber,policyAssignmentState,createdAt,placement,assignedUser,department,location',
  )
  const scroller = table.locator('..')
  const check = table.getByRole('checkbox', {
    name: 'Select Lab Mac',
    exact: true,
  })
  await expect(scroller).toHaveAttribute('data-overflowing', '')
  await expect(name).toBeVisible()
  await expect(check).toBeVisible()
  const scrollFrame = (await scroller.boundingBox())!
  const startX = (await name.boundingBox())!.x
  const checkX = (await check.boundingBox())!.x
  await scroller.evaluate((node) => {
    node.scrollLeft = node.scrollWidth
  })
  await expect
    .poll(() => scroller.evaluate((node) => node.scrollLeft))
    .toBeGreaterThan(0)
  expect((await name.boundingBox())!.x).toBeCloseTo(startX, 0)
  expect((await check.boundingBox())!.x).toBeCloseTo(checkX, 0)
  expect(startX).toBeGreaterThan(scrollFrame.x)
  expect(checkX).toBeGreaterThanOrEqual(scrollFrame.x)
})

test('row density selects three laptop heights from the list and account', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  await page.goto('/devices')
  const menu = page.getByRole('combobox', { name: 'Table density' })
  const row = page.getByRole('row').filter({ hasText: 'Lab Mac' }).first()
  const height = () =>
    row.evaluate((tr) => Math.round(tr.getBoundingClientRect().height))
  await expect(row).toBeVisible()
  await expect.poll(height).toBe(36)
  for (const [value, px] of [
    ['dense', 28],
    ['comfortable', 44],
    ['compact', 36],
  ] as const) {
    await menu.selectOption(value)
    await expect.poll(height).toBe(px)
    await page.reload()
    await expect(menu).toHaveValue(value)
    await expect.poll(height).toBe(px)
  }
  await page.locator('summary.session-menu__summary:visible').click()
  await page.getByRole('button', { name: 'Dense', exact: true }).click()
  await expect(menu).toHaveValue('dense')
  await expect.poll(height).toBe(28)
})

test('an operator signs in, moves through the shell and opens a device record', async ({
  page,
}) => {
  let metadataReads = 0
  page.on('request', (request) => {
    const { pathname } = new URL(request.url())
    if (pathname === providerPath || pathname === metadataPath) metadataReads++
  })
  await installConsole(page)
  const agentContactAt = '2026-08-08T10:20:00.000Z'
  const policyReceiptAt = '2026-08-08T10:30:00.000Z'
  const softwareObservedAt = '2026-08-08T10:55:00.000Z'
  let agentEvidence: 'unproven' | 'contact' | 'receipt' = 'unproven'
  let softwareProgress: 'acknowledged' | 'expired' | 'observed' = 'acknowledged'
  let disconnected = false
  await page.route(`**${setupProgressPath}`, (route) => {
    expect(route.request().method()).toBe('GET')
    expect(route.request().headers()['x-csrf-token']).toBe(csrf)
    if (disconnected) return route.fulfill({ status: 503, json: {} })
    return route.fulfill({
      json: {
        ...setupProgress,
        agentLastContactAt:
          agentEvidence === 'unproven' ? null : agentContactAt,
        tasks: setupProgress.tasks.map((task) => {
          if (task.task === 'agent' && agentEvidence !== 'unproven')
            return {
              ...task,
              state: 'done',
              reason: 'agent-contacted',
              nextStep: 'none',
              evidencedAt: agentContactAt,
              source: 'agent',
            }
          if (task.task === 'policy' && agentEvidence === 'receipt')
            return {
              ...task,
              state: 'done',
              reason: 'policy-acknowledged',
              nextStep: 'none',
              evidencedAt: policyReceiptAt,
              source: 'agent',
            }
          if (task.task !== 'software' || task.software === null) return task
          if (softwareProgress === 'expired')
            return {
              ...task,
              state: 'expired',
              reason: 'software-not-observed',
              nextStep: 'review-catalogue',
            }
          if (softwareProgress === 'observed')
            return {
              ...task,
              state: 'done',
              reason: 'software-observed',
              nextStep: 'none',
              evidencedAt: softwareObservedAt,
              software: {
                ...task.software,
                observedVersion: task.software.expectedVersion,
                observed: 1,
              },
            }
          return task
        }),
      },
    })
  })
  await signIn(page)
  await openDeviceRecord(page)
  await expect(page).toHaveTitle(`${device.name} - BrewMDM`)
  await expect(
    page
      .getByRole('navigation', { name: 'Breadcrumb' })
      .locator('[aria-current="page"]'),
  ).toHaveText(device.name)
  await expect(
    page
      .getByRole('navigation', { name: 'Devices navigation' })
      .getByRole('link', { name: 'All devices', exact: true }),
  ).toHaveAttribute('aria-current', 'page')

  const tasks = page.getByRole('table', { name: 'Setup tasks' })
  const taskRow = (name: string) =>
    tasks
      .getByRole('row')
      .filter({ has: page.getByText(name, { exact: true }) })
  for (const [name, state] of [
    ['Enrolment', 'Done'],
    ['BrewMDM agent', 'Unknown'],
    ['First policy', 'Unknown'],
    ['Required software', 'Waiting'],
  ] as const) {
    await expect(taskRow(name).getByText(state, { exact: true })).toBeVisible()
  }
  await expect(taskRow('Enrolment').locator('time')).toHaveAttribute(
    'datetime',
    activationAt,
  )

  const refreshTasks = page.getByRole('button', { name: 'Refresh setup tasks' })
  const agent = taskRow('BrewMDM agent')
  const policy = taskRow('First policy')
  agentEvidence = 'contact'
  await refreshTasks.click()
  await expect(
    agent.getByText('Done', { exact: true }),
    'authenticated agent contact should complete the agent task',
  ).toBeVisible()
  await expect(agent.locator('time')).toHaveAttribute(
    'datetime',
    agentContactAt,
  )
  await expect(policy.getByText('Unknown', { exact: true })).toBeVisible()
  await expect(policy.locator('time')).toHaveCount(0)

  disconnected = true
  await refreshTasks.click()
  const retryTasks = page.getByRole('button', { name: 'Retry setup tasks' })
  await expect(retryTasks).toBeVisible()
  disconnected = false
  agentEvidence = 'receipt'
  softwareProgress = 'expired'
  await retryTasks.click()
  await expect(policy.getByText('Done', { exact: true })).toBeVisible()
  await expect(policy.locator('time')).toHaveAttribute(
    'datetime',
    policyReceiptAt,
  )
  await expect(agent.locator('time')).toHaveAttribute(
    'datetime',
    agentContactAt,
  )
  await expect(taskRow('Enrolment').locator('time')).toHaveAttribute(
    'datetime',
    activationAt,
  )
  const expiredSoftware = taskRow('Required software')
  await expect(
    expiredSoftware.getByText('Expired', { exact: true }),
  ).toBeVisible()
  await expect(
    expiredSoftware.getByRole('link', { name: /before retrying/u }),
  ).toHaveAttribute('href', '/library/signed-packages')

  // An acknowledgement is not installation. A later read has inventory
  // evidence; refreshing the record must show that this evidence arrived.
  softwareProgress = 'observed'
  await page.getByRole('button', { name: 'Actions', exact: true }).click()
  await page
    .getByRole('button', { name: 'Refresh device', exact: true })
    .click()
  await page.keyboard.press('Escape')
  await expect(
    taskRow('Required software').getByText('Done', { exact: true }),
  ).toBeVisible()
  await expect(taskRow('Required software')).toContainText(
    'Inventory reported 1.2.3',
  )
  await expect(taskRow('Required software').locator('time')).toHaveAttribute(
    'datetime',
    softwareObservedAt,
  )

  await openDeviceAttributes(page)
  await expect(
    page.getByRole('region', { name: 'Device custodian and operator notes' }),
  ).toHaveCount(0)
  expect(metadataReads).toBe(0)

  await page.goto('/devices/enrolment/automated')
  await expect(
    page.getByRole('searchbox', { name: 'Search by serial number' }),
  ).toBeVisible()
  await page
    .getByRole('link', { name: 'Automated enrolment profiles', exact: true })
    .click()
  await expect(page).toHaveURL(/\/devices\/enrolment\/automated\/profiles$/u)
  await expect(
    page.getByRole('table', { name: 'Automated enrolment profiles' }),
  ).toBeVisible()

  await openConsoleTab(page, 'Devices', 'Certificates')
  await expect(page).toHaveURL(/\/devices\/certificates$/u)
  await expect(page.getByText(/Expiry warning: 14 days/u)).toBeVisible()
  const certificates = page.getByRole('table', { name: 'Fleet certificates' })
  const expectFullFingerprint = async (fingerprint: string) => {
    const references = certificates.locator('details').filter({
      has: page.getByText(fingerprint, { exact: true }),
    })
    await references.locator('summary').click()
    await expect(
      references.getByText(fingerprint, { exact: true }),
    ).toBeVisible()
  }
  await expectFullFingerprint('b'.repeat(64))
  await page.getByRole('button', { name: 'Next page', exact: true }).click()
  await expect(page).toHaveURL(/cursor=fixture-next/u)
  await expectFullFingerprint('c'.repeat(64))
  await page
    .getByRole('combobox', { name: 'Expiry state', exact: true })
    .selectOption('expiring')
  await page.getByLabel('Issuer', { exact: true }).fill('1'.repeat(64))
  await page
    .getByLabel('Certificate profile', { exact: true })
    .fill('2'.repeat(64))
  const [request] = await Promise.all([
    page.waitForRequest((candidate) => {
      const url = new URL(candidate.url())
      return (
        url.pathname === '/api/v1/mdm/fleet-certificates' &&
        url.searchParams.has('state')
      )
    }),
    page.getByRole('button', { name: 'Apply filters' }).click(),
  ])
  expect(Object.fromEntries(new URL(request.url()).searchParams)).toEqual({
    state: 'expiring',
    issuer: '1'.repeat(64),
    profile: '2'.repeat(64),
  })
  await expectFullFingerprint('a'.repeat(64))
  await expect(certificates.getByText('b'.repeat(64))).toHaveCount(0)
  await expect(certificates.getByText('c'.repeat(64))).toHaveCount(0)

  // The Mac detail contract has no InstalledApplicationList report. Keep
  // the separate iPhone Software fixture unchanged.
  const mdm = {
    ...mdmDetailFixture,
    enrolment: {
      ...mdmDetailFixture.enrolment,
      platform: 'macos',
      modelFamily: 'Mac',
      correlation: 'uncorrelated',
    },
    inventory: { status: 'unavailable', items: [] },
    installedApplications: null,
  }
  const { enrolmentId, lastSeenAt, modelFamily, serialNumber } = mdm.enrolment
  await installMDMSoftwareFixture(page, [mdm])
  const mdmPath = `/api/v1/mdm/enrolments/${enrolmentId}`
  await page.route(`**${mdmPath}/setup-progress`, (route) => {
    expect(route.request().method()).toBe('GET')
    expect(route.request().headers()['x-csrf-token']).toBe(csrf)
    return route.fulfill({
      json: {
        ...setupProgress,
        enrolmentId,
        generation: '99999999-9999-4999-8999-999999999999',
        generationStartedAt: '2026-10-12T08:00:00Z',
        readAt: '2026-10-15T11:00:00Z',
        lastContactAt: lastSeenAt,
        agentRequired: false,
        tasks: setupProgress.tasks.map((task) => {
          switch (task.task) {
            case 'enrolment':
              return { ...task, evidencedAt: '2026-10-12T08:10:00Z' }
            case 'agent':
              return {
                ...task,
                state: 'not-required',
                reason: 'agent-not-required',
                nextStep: 'none',
              }
            case 'policy':
              return {
                ...task,
                state: 'failed',
                reason: 'policy-refused',
                nextStep: 'review-configuration',
                evidencedAt: '2026-10-13T09:00:00Z',
                source: 'management',
              }
            case 'software':
              return {
                ...task,
                state: 'no-contact',
                reason: 'mac-not-in-contact',
                nextStep: 'check-connection',
                evidencedAt: lastSeenAt,
              }
          }
        }),
      } satisfies SetupProgress,
    })
  })
  await openConsoleTab(page, 'Devices', 'All devices')
  await page
    .getByRole('table', { name: 'All devices' })
    .getByRole('link', {
      name: `${modelFamily} · ${serialNumber}`,
      exact: true,
    })
    .click()
  await expect(page).toHaveURL(
    new URL(`/devices/enrolments/${enrolmentId}?tab=overview`, page.url()).href,
  )
  await expect(
    taskRow('Enrolment').getByText('Done', { exact: true }),
  ).toBeVisible()
  await expect(agent.getByText('Not required', { exact: true })).toBeVisible()
  await expect(policy.getByText('Failed', { exact: true })).toBeVisible()
  await expect(
    policy.getByRole('link', { name: /review the configuration/iu }),
  ).toHaveAttribute(
    'href',
    `/devices/enrolments/${enrolmentId}?tab=configuration`,
  )
  const silentSoftware = taskRow('Required software')
  await expect(
    silentSoftware.getByText('No contact', { exact: true }),
  ).toBeVisible()
  await expect(silentSoftware.locator('time')).toHaveAttribute(
    'datetime',
    new Date(lastSeenAt).toISOString(),
  )
  await expect(silentSoftware).toContainText(
    'Check that the Mac is awake and online',
  )
})

test('Managed administrator finds profiles and keeps the review action in view', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await installConsole(page, { signedInOwner: true })
  const engineering: MDMLocalAdminProfile = {
    serverId: 'fixture-ade-server',
    profileUuid: 'A1B2C3D4E5F60718293A4B5C6D7E8F90',
    profileName: 'Engineering Macs',
    awaitDeviceConfigured: true,
    policy: {
      adminShortName: 'fleetadmin',
      adminFullName: null,
      adminHidden: true,
      primaryAccount: 'standard',
      rotationIntervalDays: 30,
    },
    revision: 1,
    updatedAt: '2026-11-01T00:00:00Z',
    conflicts: [],
    lateReleaseCount: 2,
  }
  const profiles = [
    engineering,
    ...Array.from({ length: 15 }, (_, index): MDMLocalAdminProfile => ({
      ...engineering,
      profileUuid: `training-${index}`,
      profileName: `Training Macs ${index + 1}`,
    })),
  ]
  let releaseInitialRead: (() => void) | undefined
  const initialRead = new Promise<void>((resolve) => {
    releaseInitialRead = resolve
  })
  let state: 'failed' | 'ready' = 'failed'
  let reads = 0
  await page.route('**/api/v1/mdm/ade-local-admin-policies', async (route) => {
    expect(route.request().method()).toBe('GET')
    reads++
    if (state === 'failed') {
      await initialRead
      return route.fulfill({ status: 503, json: {} })
    }
    return route.fulfill({ json: { profiles } })
  })

  await page.goto('/')
  try {
    await openConsoleTab(page, 'Devices', 'Administrator passwords')
    await expect(page).toHaveURL(/\/devices\/enrolment\/local-admin$/u)
    await expect(
      page.getByRole('status', { name: 'Loading ADE profiles' }),
    ).toHaveAttribute('aria-busy', 'true')
  } finally {
    releaseInitialRead?.()
  }
  await expect(
    page.getByText('The ADE profiles could not be loaded'),
  ).toBeVisible()
  state = 'ready'
  await page.getByRole('button', { name: 'Retry ADE profiles' }).click()

  const table = page.getByRole('table', {
    name: 'ADE profiles and their managed administrator policy',
  })
  const firstRow = table.getByRole('row', { name: /Engineering Macs/u })
  const review = firstRow.getByRole('button', {
    name: 'Review policy for Engineering Macs',
  })
  await expect(firstRow).toContainText('fleetadmin')
  await expect(firstRow).toContainText('Standard account')
  await expect(firstRow).toContainText('30 days')
  await expect(firstRow).toContainText('Waits in Setup Assistant')
  await page.evaluate(() => document.fonts.ready.then(() => undefined))
  const firstScreen = await table.locator('tbody tr').evaluateAll((rows) => {
    const visible = rows.filter((row) => {
      const bounds = row.getBoundingClientRect()
      return bounds.top >= 0 && bounds.bottom <= window.innerHeight
    })
    return visible.length
  })
  stdout.write(
    `Managed administrator 1440 × 900: ${firstScreen} complete rows. First row ${JSON.stringify(await firstRow.boundingBox())}. Review action ${JSON.stringify(await review.boundingBox())}.\n`,
  )

  const search = page.getByRole('searchbox', { name: 'Search profiles' })
  await expect(search).toBeVisible()
  await expect(firstRow).toBeInViewport({ ratio: 1 })
  await expect(review).toBeInViewport({ ratio: 1 })
  await search.fill('  eNgInEeRiNg ')
  await expect(table.locator('tbody').getByRole('row')).toHaveCount(1)
  await expect(firstRow).toContainText('Engineering Macs')

  const drawerName = 'Managed administrator policy for Engineering Macs'
  const drawer = page.getByRole('dialog', { name: drawerName })
  await review.click()
  const shortName = drawer.getByLabel('Managed administrator short name')
  await expect(shortName).toHaveValue('fleetadmin')
  await expect(drawer).toContainText(engineering.profileUuid)
  await expect(
    drawer.getByRole('button', { name: 'Copy ADE profile ID' }),
  ).toBeVisible()
  await shortName.fill('deskadmin')
  await drawer.getByRole('button', { name: `Close ${drawerName}` }).click()
  await expect(search).toHaveValue('  eNgInEeRiNg ')
  await expect(firstRow).toContainText('fleetadmin')
  await review.click()
  await expect(shortName).toHaveValue('deskadmin')
  await drawer.getByRole('button', { name: `Close ${drawerName}` }).click()

  await search.fill('no matching profile')
  await expect(page.getByText('No profiles match these filters')).toBeVisible()
  await expect(review).toHaveCount(0)
  await page.getByRole('button', { name: 'Clear filters' }).click()
  await expect(search).toHaveValue('')
  await expect(table).toContainText('Training Macs 1')
  expect(reads).toBe(2)
})

test('Automated profiles assigns only the selected devices and opens that change', async ({
  page,
}) => {
  await installConsole(page, { adeProfileManager: true })
  const profile = adeProfileFixture.profiles[0]!
  const selected = adeChangeFixture.devices.map(({ id, serial }) => ({
    ...adePageFixture.devices[3]!,
    id,
    serial,
  }))
  await page.route('**/api/v1/mdm/ade-devices', (route) =>
    route.fulfill({
      json: {
        ...adePageFixture,
        devices: [adePageFixture.devices[0]!, ...selected],
      },
    }),
  )
  const writes: unknown[] = []
  let changeId = ''
  await page.route(
    `**/api/v1/mdm/ade-profiles/${profile.id}/assignments`,
    (route) => {
      const request = route.request()
      expect(request.method()).toBe('POST')
      expect(request.headers()['x-csrf-token']).toBe(csrf)
      const body = request.postDataJSON()
      writes.push(body)
      changeId = body.changeId
      if (writes.length === 1)
        return route.fulfill({
          status: 403,
          json: { error: 'step-up-required' },
        })
      return route.fulfill({
        status: 202,
        json: {
          ...adeProfileFixture.changes[0],
          id: changeId,
          outcome: 'pending',
          started: false,
          assignedCount: null,
          readback: null,
          resolvedAt: null,
        },
      })
    },
  )
  await page.route('**/api/v1/mdm/ade-profile-changes/*', (route) => {
    expect(new URL(route.request().url()).pathname).toBe(
      `/api/v1/mdm/ade-profile-changes/${changeId}`,
    )
    return route.fulfill({ json: { ...adeChangeFixture, id: changeId } })
  })
  await signIn(page)
  await page.goto('/devices/enrolment/automated')
  await page
    .getByRole('link', { name: 'Automated enrolment profiles', exact: true })
    .click()
  await page
    .getByRole('row')
    .filter({ hasText: profile.profileName })
    .getByRole('button', { name: 'Assign to devices' })
    .click()
  const drawer = page.getByRole('dialog', { name: 'Assign profile' })
  const assign = drawer.getByRole('button', {
    name: 'Assign profile',
    exact: true,
  })
  await expect(assign).toBeDisabled()
  for (const device of selected)
    await drawer
      .getByRole('checkbox', { name: new RegExp(device.serial) })
      .check()
  expect(writes).toEqual([])
  const review = drawer.getByRole('region', { name: 'Assignment review' })
  await expect(review).toContainText(profile.profileName)
  await expect(review).toContainText('2 selected')
  await assign.click()
  const prompt = page.getByRole('dialog', {
    name: 'Confirm with your identity provider',
  })
  await expect(prompt).toBeVisible()
  await prompt.getByRole('button', { name: 'Cancel', exact: true }).click()
  await expect(review).toBeVisible()
  await expect(assign).toBeEnabled()
  expect(writes).toHaveLength(1)
  await assign.click()
  const result = page.getByRole('dialog', { name: 'Change result' })
  await expect(result).toContainText('accepted 1 of 2 selected devices')
  await expect(
    result.getByRole('heading', { name: 'Assignment receipt' }),
  ).toBeVisible()
  await expect(
    result.getByRole('heading', { name: 'Device observation' }),
  ).toBeVisible()
  const request = { changeId, deviceIds: selected.map(({ id }) => id) }
  expect(writes).toEqual([request, request])
})

test('Automated profiles filters the current page without hiding enrolment evidence', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await installConsole(page, { adeProfileManager: true })
  const mac = adeProfileFixture.profiles[0]!
  const adeDevices = {
    ...adePageFixture,
    devices: adePageFixture.devices.map((device) =>
      device.serial === 'ACTIVE'
        ? { ...device, profileName: mac.profileName }
        : device,
    ),
  }
  const tablet = {
    ...mac,
    id: 'VEFCTEVU',
    profileUuid: 'PROFILE-TABLET',
    platform: 'ipados',
    profileName: 'Office Tablets',
  }
  const phone = {
    ...tablet,
    id: 'UEhPTkU',
    profileUuid: 'PROFILE-PHONE',
    platform: 'ios',
    profileName: 'Office Phones',
  }
  let state: 'observed' | 'empty' | 'no-token' | 'failed' = 'observed'
  let continuationStatus: 403 | 503 | null = null
  const path = '/api/v1/mdm/ade-profiles'
  await page.route(`**${path}*`, (route) => {
    expect(route.request().method()).toBe('GET')
    const cursor = new URL(route.request().url()).searchParams.get('cursor')
    if (state === 'failed') return route.fulfill({ status: 503, json: {} })
    if (cursor === phone.id && continuationStatus !== null)
      return route.fulfill({ status: continuationStatus, json: {} })
    if (state !== 'observed')
      return route.fulfill({
        json: {
          ...adeProfileFixture,
          status: state === 'no-token' ? 'no-token' : 'observed',
          profiles: [],
          unmatched: [],
          changes: [],
        },
      })
    return route.fulfill({
      json:
        cursor === phone.id
          ? {
              ...adeProfileFixture,
              profiles: [tablet],
              unmatched: [],
              changes: [],
            }
          : {
              ...adeProfileFixture,
              profiles: [mac, phone],
              nextCursor: phone.id,
            },
    })
  })
  await page.route(
    `**/api/v1/mdm/ade-profile-changes/${adeChangeFixture.id}`,
    (route) => route.fulfill({ json: adeChangeFixture }),
  )
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/ade-devices',
    (route) => {
      const query = new URL(route.request().url()).searchParams
      if (query.get('serial') === 'SYNTHETIC-NO-MATCH')
        return route.fulfill({
          json: {
            ...adePageFixture,
            devices: [],
            nextCursor: null,
            fleetNoProfileCount: 2,
          },
        })
      return route.fulfill({
        json:
          query.get('view') === 'filtered'
            ? { ...adeDevices, fleetNoProfileCount: 2 }
            : adeDevices,
      })
    },
  )
  await signIn(page)
  await page.goto('/devices/enrolment')
  await expect(
    page.getByRole('heading', { level: 1, name: 'Add a device' }),
  ).toBeVisible()
  await expect(
    page.locator('#console-content a[href="/devices/enrolment/automated"]'),
  ).toHaveCount(0)
  await openConsoleTab(page, 'Devices', 'Automated')
  await expect(page).toHaveURL(/\/devices\/enrolment\/automated$/u)
  const devices = page.getByRole('table', { name: 'ADE device records' })
  await expect(devices.getByRole('columnheader').first()).toHaveText('Select')
  const activeRow = devices.getByRole('row').filter({
    has: page.getByRole('link', { name: 'ACTIVE', exact: true }),
  })
  const selectActive = activeRow
    .getByRole('cell')
    .first()
    .getByRole('checkbox', { name: 'Select ACTIVE', exact: true })
  await test.step('the assigned profile and row selection fit before scrolling', async () => {
    await expect(
      devices.getByRole('columnheader', { name: 'Profile', exact: true }),
    ).toBeVisible()
    await expectInitialTableContent(
      activeRow.getByRole('cell', {
        name: `assigned · ${mac.profileName}`,
        exact: true,
      }),
      'Automated Profile value',
    )
    await expectInitialTableContent(
      selectActive,
      'Automated Select ACTIVE',
      'control',
    )
  })
  await selectActive.check()
  await page
    .getByRole('button', { name: 'Assign profile', exact: true })
    .click()
  const assignment = page.getByRole('dialog', { name: 'Assign an ADE profile' })
  await expect(
    assignment.getByRole('option', { name: /Office Macs/u }),
  ).toHaveCount(1)
  await assignment
    .getByRole('button', { name: 'Close Assign an ADE profile' })
    .click()
  await page
    .getByRole('link', { name: 'Automated enrolment profiles', exact: true })
    .click()
  const profiles = page.getByRole('table', {
    name: 'Automated enrolment profiles',
  })
  await expect(
    profiles.getByText(mac.profileName, { exact: true }),
  ).toBeVisible()
  await expect(
    profiles.getByText(phone.profileName, { exact: true }),
  ).toBeVisible()
  const search = page.getByRole('searchbox', { name: 'Search profiles' })
  const platform = page.getByRole('combobox', { name: 'Platform', exact: true })
  // Exact red: the existing route opens and renders Office Macs, but has no search box.
  await expect(search).toBeVisible()
  await search.fill('  profile-one  ')
  await expect(
    profiles.getByText(mac.profileUuid, { exact: true }),
  ).toBeVisible()
  await expect(
    profiles.getByText(phone.profileName, { exact: true }),
  ).toHaveCount(0)
  await platform.selectOption('ipados')
  await expect(page.getByText('No profiles match these filters')).toBeVisible()
  await expect(
    page.getByRole('table', { name: 'Profiles defined elsewhere' }),
  ).toContainText('FOREIGN-PROFILE')

  const changes = page.getByRole('table', { name: 'Recent profile changes' })
  state = 'failed'
  await changes
    .getByRole('row')
    .filter({ hasText: 'Assignment: Office Macs' })
    .getByRole('button', { name: 'Show result' })
    .click()
  const result = page.getByRole('dialog', { name: 'Change result' })
  await expect(result).toContainText('accepted 1 of 2 selected devices')
  await expect(result).toContainText('Defined elsewhere (FOREIGN-PROFILE)')
  await result.getByRole('button', { name: 'Close Change result' }).click()
  await expect(page.getByText(/this is the last one known/u)).toBeVisible()
  await page.getByRole('button', { name: 'Clear filters' }).click()
  await expect(profiles).toContainText(mac.profileName)
  state = 'observed'
  await page.getByRole('button', { name: 'Try again', exact: true }).click()
  await expect(page.getByText(/this is the last one known/u)).toHaveCount(0)
  await expect(
    page.locator(
      `time[datetime="${new Date(adeProfileFixture.asOf).toISOString()}"]`,
    ),
  ).toBeVisible()

  await page.getByRole('button', { name: 'New profile', exact: true }).click()
  const drawer = page.getByRole('dialog', { name: 'New profile' })
  await expect(drawer.getByLabel('Profile name', { exact: true })).toBeVisible()
  await drawer.getByRole('button', { name: 'Close New profile' }).click()
  await expect(
    profiles
      .getByRole('row', { name: /Office Macs/u })
      .getByRole('button', { name: 'Assign to devices' }),
  ).toBeVisible()

  await search.fill('office tablets')
  await platform.selectOption('ipados')
  const firstProfiles = page.getByRole('link', { name: 'First profiles' })
  const nextProfiles = page.getByRole('link', { name: 'Next profiles' })
  const retry = page.getByRole('button', { name: 'Try again', exact: true })
  const unmatched = page.getByRole('table', {
    name: 'Profiles defined elsewhere',
  })
  continuationStatus = 503
  await nextProfiles.click()
  await expect(retry).toBeVisible()
  await expect(firstProfiles).toBeVisible()
  await expect(nextProfiles).toHaveCount(0)
  await expect(page.getByText('No profiles match these filters')).toBeVisible()
  await expect(unmatched).toContainText('FOREIGN-PROFILE')
  await expect(changes).toBeVisible()
  await firstProfiles.click()
  await expect(page).not.toHaveURL(/[?&]cursor=/u)
  await expect(nextProfiles).toBeVisible()
  await expect(retry).toHaveCount(0)
  await expect(search).toHaveValue('office tablets')
  await expect(platform).toHaveValue('ipados')
  await expect(unmatched).toContainText('FOREIGN-PROFILE')
  await expect(changes).toBeVisible()

  await nextProfiles.click()
  await expect(retry).toBeVisible()
  continuationStatus = null
  await retry.click()
  await expect(profiles).toContainText(tablet.profileName)
  await expect(retry).toHaveCount(0)
  await expect(search).toHaveValue('office tablets')
  await firstProfiles.click()
  await expect(changes).toBeVisible()

  await search.fill('')
  await platform.selectOption('')
  const createProfile = page.getByRole('button', { name: 'New profile' })
  const assignProfile = page.getByRole('button', { name: 'Assign to devices' })
  const showResult = page.getByRole('button', { name: 'Show result' })
  await expect(profiles).toContainText(mac.profileName)
  await expect(unmatched).toContainText('FOREIGN-PROFILE')
  await expect(createProfile).toBeVisible()
  await expect(assignProfile.first()).toBeVisible()
  await expect(showResult.first()).toBeVisible()
  continuationStatus = 403
  await nextProfiles.click()
  const refused = page.getByText(
    'This session is not permitted to perform this action.',
  )
  const retained = page.getByText(/showing the last page read/iu)
  // Wait for either settled result, not the loading state which hides rows on both versions.
  await expect(refused.or(retained)).toBeVisible()
  await expect(profiles).toHaveCount(0)
  await expect(unmatched).toHaveCount(0)
  await expect(changes).toHaveCount(0)
  await expect(createProfile).toHaveCount(0)
  await expect(assignProfile).toHaveCount(0)
  await expect(showResult).toHaveCount(0)
  await expect(retry).toHaveCount(0)
  await expect(nextProfiles).toHaveCount(0)
  await expect(firstProfiles).toHaveCount(0)
  await expect(refused).toBeVisible()
  await expect(retained).toHaveCount(0)

  await page.getByRole('link', { name: 'Back to Automated' }).click()
  await expect(page.getByText(/Local sync:/u)).toContainText('current')
  await expect(
    page.locator(
      `time[datetime="${adePageFixture.devices[0]!.migrationDeadline}"]`,
    ),
  ).toBeVisible()

  const entry = page.getByRole('link', {
    name: 'Automated enrolment profiles',
    exact: true,
  })
  for (const [status, message] of [
    ['empty', 'No profile is recorded for this account.'],
    ['no-token', /No server token is stored/u],
    ['failed', 'The Automated enrolment profiles could not be loaded'],
  ] as const) {
    state = status
    await entry.click()
    await expect(page.getByText(message)).toBeVisible()
    await expect(
      page.getByRole('button', { name: 'New profile', exact: true }),
    ).toHaveCount(status === 'empty' ? 1 : 0)
    await page.getByRole('link', { name: 'Back to Automated' }).click()
  }
  await test.step('an empty filtered ADE table fits the desktop column', async () => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page
      .getByRole('searchbox', { name: 'Search by serial number' })
      .fill('SYNTHETIC-NO-MATCH')
    await page
      .getByRole('button', { name: 'Apply filters', exact: true })
      .click()
    const message = devices.getByRole('cell', {
      name: 'No ADE records match the filters.',
      exact: true,
    })
    await expect(message).toBeVisible()
    await page.evaluate(async () => {
      await document.fonts.ready
    })
    const width = await message.evaluate((cell) => {
      const scroller = cell.closest('table')!.parentElement!
      const frame = scroller.getBoundingClientRect()
      const range = document.createRange()
      range.selectNodeContents(cell)
      const lines = Array.from(range.getClientRects())
      return {
        clip: scroller.scrollWidth - scroller.clientWidth,
        messageFits:
          lines.length > 0 &&
          lines.every(
            (line) =>
              line.left >= Math.max(0, frame.left) &&
              line.right <= Math.min(frame.right, window.innerWidth),
          ),
      }
    })
    expect(width).toEqual({ clip: 0, messageFits: true })
    await page
      .getByRole('button', { name: 'Clear filters', exact: true })
      .click()
    await expect(
      devices.getByRole('link', { name: 'ACTIVE', exact: true }),
    ).toBeVisible()
  })
})

for (const viewport of [
  { width: 1440, height: 900, firstRowLimit: 200 },
  { width: 1280, height: 800, firstRowLimit: 220 },
]) {
  for (const fixture of [
    {
      path: '/devices/enrolment/automated/profiles',
      table: 'Automated enrolment profiles',
      filter: 'Search profiles',
    },
    {
      path: '/devices/certificates',
      table: 'Observed certificates',
      filter: 'Issuer',
    },
    {
      path: '/compliance',
      table: 'Compliance findings by rule',
      filter: 'Search rules',
    },
    {
      path: '/compliance/macos-baseline',
      table: 'Baseline controls',
      filter: 'Search supported controls',
    },
    {
      path: '/compliance/device-posture',
      table: 'Device posture',
      filter: 'Search devices',
    },
    {
      path: '/settings',
      table: 'Connector status',
      filter: 'Find a setting',
    },
  ]) {
    test(`secondary lists start in the first viewport: ${fixture.table} at ${viewport.width}`, async ({
      page,
    }) => {
      await page.setViewportSize(viewport)
      await installConsole(page, { signedInOwner: true })
      await page.goto(fixture.path)
      const row = page.locator('#console-content tbody tr').first()
      await expect(row).toBeVisible()
      await expect(
        page.getByLabel(fixture.filter, { exact: true }),
      ).toBeVisible()
      await page.evaluate(() => document.fonts.ready)
      const box = await row.boundingBox()
      stdout.write(`${fixture.table} ${viewport.width} first row ${box?.y}px\n`)
      expect(box!.y).toBeLessThan(viewport.firstRowLimit)
    })
  }
}

test('the Automated toolbar keeps the runbook and filters for a reader without sending Apple Business requests', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      headers: { 'Set-Cookie': csrfCookie },
      json: {
        ...owner,
        role: 'auditor',
        ownerAuthority: false,
        capabilities: ['fleet.read'],
      },
    }),
  )
  const activity: unknown[] = []
  await page.route(
    '**/api/v1/mdm/apple-business/device-activities',
    (route) => {
      activity.push(route.request().postDataJSON())
      return route.fulfill({ json: { connected: true } })
    },
  )
  await page.goto('/devices/enrolment/automated')
  await expect(
    page.getByRole('table', { name: 'ADE device records' }),
  ).toBeVisible()
  const toolbar = page.locator('.console-list-page__toolbar')
  await expect(
    toolbar.getByRole('link', { name: 'ADE token renewal runbook' }),
  ).toBeVisible()
  await toolbar.getByRole('button', { name: 'Additional filters' }).click()
  await expect(
    toolbar.getByLabel('Profile UUID', { exact: true }),
  ).toBeVisible()
  for (const name of [
    'Sync ADE devices',
    'Find Apple Business device',
    'Assign profile',
    'Add to migration wave',
  ]) {
    await expect(page.getByRole('button', { name, exact: true })).toHaveCount(0)
  }
  expect(activity).toEqual([])
})

for (const [width, height, limit] of [
  [1440, 900, 200],
  [1280, 800, 220],
] as const) {
  test(`automated enrolment filters keep the device table in place at ${width}px`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height })
    await installConsole(page, { signedInOwner: true })
    const activity: unknown[] = []
    await page.route(
      '**/api/v1/mdm/apple-business/device-activities',
      (route) => {
        activity.push(route.request().postDataJSON())
        return route.fulfill({ json: { connected: true } })
      },
    )
    await page.goto('/devices/enrolment/automated')
    const row = page.locator('#console-content tbody tr').first()
    await expect(row.getByRole('link').first()).toBeVisible()
    const toolbar = page.locator('.console-list-page__toolbar')
    const lookup = toolbar.getByRole('button', {
      name: 'Find Apple Business device',
    })
    await expect(lookup).toBeInViewport({ ratio: 0.99 })
    const assign = toolbar.getByRole('button', {
      name: 'Assign profile',
      exact: true,
    })
    await expect(assign).toBeDisabled()
    await page.evaluate(() => document.fonts.ready)
    const top = (await row.boundingBox())!.y
    stdout.write(`Automated enrolment at ${width}, first row ${top}px\n`)
    expect(top).toBeLessThan(limit)
    await page
      .getByRole('button', { name: 'Additional filters', exact: true })
      .click()
    await expect(page.getByLabel('Profile UUID', { exact: true })).toBeVisible()
    expect((await row.boundingBox())!.y).toBe(top)
    await toolbar.getByRole('button', { name: 'Additional filters' }).click()
    const device = page
      .getByRole('table', { name: 'ADE device records' })
      .getByRole('checkbox')
      .first()
    await device.check()
    await expect(assign).toBeEnabled()
    await expect(
      page.getByRole('button', { name: 'Add to migration wave' }),
    ).toBeEnabled()
    await lookup.click()
    await expect(
      page.getByRole('dialog', { name: 'Find Apple Business device' }),
    ).toBeVisible()
    await page.keyboard.press('Escape')
    await expect(lookup).toBeFocused()
    await expect(device).toBeChecked()
    expect(activity).toEqual([{ action: 'status' }])
  })
}

test('Automated profile density in the initial 1440 × 900 viewport', async ({
  page,
}, info) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.clock.setFixedTime(new Date('2026-08-08T12:05:00Z'))
  await installConsole(page, { adeProfileManager: true })
  const mac = adeProfileFixture.profiles[0]!
  const profiles = [
    mac,
    ...Array.from({ length: 11 }, (_, index) => ({
      ...mac,
      id: Buffer.from(`PROFILE-SAMPLE-${index}`).toString('base64url'),
      profileUuid: `PROFILE-SAMPLE-${index}`,
      profileName: `Office Setup ${index + 1}`,
      observedDevices: index + 2,
    })),
  ]
  let releaseProfiles!: () => void
  const responseReady = new Promise<void>((resolve) => {
    releaseProfiles = resolve
  })
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/ade-profiles',
    async (route) => {
      expect(route.request().method()).toBe('GET')
      await responseReady
      return route.fulfill({ json: { ...adeProfileFixture, profiles } })
    },
  )
  const table = page.getByRole('table', {
    name: 'Automated enrolment profiles',
    exact: true,
  })
  try {
    await signIn(page)
    await page.goto('/devices/enrolment/automated')
    await page
      .getByRole('link', { name: 'Automated enrolment profiles', exact: true })
      .click()
    await expect(page).toHaveURL(/\/devices\/enrolment\/automated\/profiles$/u)
    await expect(
      page.getByRole('status', {
        name: 'Loading automated enrolment profiles',
        exact: true,
      }),
    ).toBeVisible()
    await expect(table).toHaveCount(0)
  } finally {
    releaseProfiles()
  }

  const rows = table.locator('tbody tr')
  await expect(rows).toHaveCount(profiles.length)
  const first = rows.first()
  await expect(first).toContainText(mac.profileName)
  await page.evaluate(async () => {
    await document.fonts.ready
  })
  // Intersection ratios include clipping by the table's scroll container.
  const geometry = await rows.evaluateAll(
    (targets) =>
      new Promise<{
        top: number
        bottom: number
        height: number
        wholeRows: number
      }>((resolve) => {
        const firstRow = targets[0]!.getBoundingClientRect()
        const ratios = new Map<Element, number>()
        const observer = new IntersectionObserver(
          (entries) => {
            for (const entry of entries)
              ratios.set(entry.target, entry.intersectionRatio)
            if (ratios.size !== targets.length) return
            observer.disconnect()
            resolve({
              top: firstRow.top,
              bottom: firstRow.bottom,
              height: firstRow.height,
              wholeRows: [...ratios.values()].filter((ratio) => ratio >= 0.999)
                .length,
            })
          },
          { threshold: [0, 0.999] },
        )
        targets.forEach((row) => observer.observe(row))
      }),
  )
  const frame = await page.evaluate(() => ({
    width: innerWidth,
    height: innerHeight,
    scale: devicePixelRatio,
    scrollY,
  }))
  expect(frame).toEqual({ width: 1440, height: 900, scale: 1, scrollY: 0 })
  const evidence = JSON.stringify({ ...frame, ...geometry })
  stdout.write(`ade-density ${evidence}\n`)
  await info.attach('ade-density', {
    body: evidence,
    contentType: 'application/json',
  })
  await info.attach('ade-initial-viewport', {
    body: await page.screenshot({ animations: 'disabled', scale: 'css' }),
    contentType: 'image/png',
  })
  await expect(first).toBeInViewport({ ratio: 0.999 })
  for (const control of [
    page.getByRole('searchbox', { name: 'Search profiles' }),
    page.getByRole('combobox', { name: 'Platform', exact: true }),
    page.getByRole('button', { name: 'New profile', exact: true }),
    first.getByRole('button', { name: 'Assign to devices', exact: true }),
  ]) {
    await expect(control).toBeInViewport({ ratio: 0.999 })
  }
})

test('device attributes show current Intune metadata, retained values on failure and no values after unlink', async ({
  page,
}) => {
  await installConsole(page, { metadataRead: true })
  const providerId = '22222222-2222-4222-8222-222222222222'
  const providerKind = 'microsoft_intune_graph'
  const checkIn = '2026-08-08T10:45:00.000Z'
  const fetched = '2026-08-08T11:00:00.000Z'
  const imported = '2026-08-08T11:15:00.000Z'
  let state: 'current' | 'failed' | 'unmatched' | 'unlinked' = 'current'
  let reads = 0
  await page.route(`**${providerPath}`, (route) => {
    expect(route.request().method()).toBe('GET')
    expect(route.request().headers()['x-csrf-token']).toBe(csrf)
    return route.fulfill({
      json: {
        providers:
          state === 'unlinked'
            ? []
            : [
                {
                  id: providerId,
                  providerKind,
                  enabled: true,
                  secretReferenceConfigured: true,
                },
              ],
      },
    })
  })
  await page.route(
    (url) => url.pathname === metadataPath,
    (route) => {
      reads++
      expect(route.request().method()).toBe('GET')
      expect(
        new URL(route.request().url()).searchParams.get(
          'providerConfigurationId',
        ),
      ).toBe(providerId)
      expect(route.request().headers()['x-csrf-token']).toBe(csrf)
      return route.fulfill({
        json: {
          endpointId: device.id,
          agentObserved: null,
          correlation: null,
          external:
            state === 'unmatched'
              ? null
              : {
                  source: providerKind,
                  observedAt: fetched,
                  publishedAt: imported,
                  record: {
                    complianceState: 'noncompliant',
                    lastCheckInAt: checkIn,
                  },
                },
          provider: {
            providerConfigurationId: providerId,
            providerKind,
            state: state === 'failed' ? 'failed' : 'current',
            lastSuccessfulAt: imported,
            lastAttemptAt:
              state === 'failed' ? '2026-08-08T12:00:00.000Z' : imported,
            failureClass:
              state === 'failed'
                ? 'external-device-metadata-sync-failed'
                : null,
          },
        },
      })
    },
  )
  await signIn(page)
  await openDeviceRecord(page)
  await openDeviceAttributes(page)

  const panel = page.getByRole('region', {
    name: 'Device custodian and operator notes',
  })
  const compliance = panel.getByText('noncompliant', { exact: true })
  const timeField = (label: string) =>
    panel
      .locator('dl > div')
      .filter({ has: page.getByText(label, { exact: true }) })
      .locator('time')
  await expect(compliance).toBeVisible()
  await expect(timeField('Last device check-in')).toHaveAttribute(
    'datetime',
    checkIn,
  )
  await expect(timeField('Fetched from Intune')).toHaveAttribute(
    'datetime',
    fetched,
  )
  await expect(timeField('Snapshot imported')).toHaveAttribute(
    'datetime',
    imported,
  )
  await expect(
    panel.getByText(/do not decide sign-in or change access policy/u),
  ).toBeVisible()

  const refresh = panel.getByRole('button', { name: 'Refresh Intune metadata' })
  state = 'failed'
  await refresh.click()
  await expect(
    panel.getByText(/last provider sync failed.*earlier import/u),
  ).toBeVisible()
  await expect(compliance).toBeVisible()
  await expect(timeField('Snapshot imported')).toHaveAttribute(
    'datetime',
    imported,
  )

  state = 'unmatched'
  await refresh.click()
  await expect(
    panel.getByText('No imported snapshot is matched to this device.'),
  ).toBeVisible()
  await expect(panel.getByText('Unknown', { exact: true })).toHaveCount(4)
  await expect(compliance).toHaveCount(0)

  state = 'unlinked'
  const readsBeforeUnlink = reads
  await refresh.click()
  await expect(panel.getByText('No active Intune connection.')).toBeVisible()
  await expect(compliance).toHaveCount(0)
  expect(reads).toBe(readsBeforeUnlink)
})

test('People and roles labels verified SSO details without replacing account identity', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  const profile = {
    name: 'Example Provider Profile',
    email: 'provider-profile@example.test',
    recordedAt: activationAt,
  }
  let ssoProfile: AccessUserPage['items'][number]['ssoProfile'] = profile
  await installConsole(page, {
    authentication: true,
    people: () => ({
      items: [
        {
          id: '44444444-4444-4444-8444-444444444444',
          displayName: 'Example Account',
          email: 'account@example.test',
          ssoProfile,
          signInMethods: ['sso'],
          lastSignInAt: activationAt,
          lastSignInMethod: 'sso',
          protectedOwner: false,
          ownerProtectionReasons: [],
          lifecycle: {
            changeRoleOptions: ['operator', 'auditor'],
            disable: { allowed: true, reasons: [] },
            remove: { allowed: true, reasons: [] },
            reinstate: { allowed: false, reasons: ['invalid-state'] },
          },
          role: 'admin',
          roleSource: 'local',
          customRoleId: null,
          customRoleName: null,
          version: 'a'.repeat(64),
          assignments: [
            {
              id: '44444444-4444-4444-8444-444444444444',
              source: 'local',
              role: 'admin',
              scope: { kind: 'fleet' },
            },
          ],
          directoryManaged: false,
          removedAt: null,
          state: 'active',
          createdAt: activationAt,
          disabledAt: null,
        },
      ],
      nextCursor: null,
      roleCapabilities: [
        { role: 'owner', capabilities: ['access.read'] },
        { role: 'admin', capabilities: [] },
        { role: 'operator', capabilities: [] },
        { role: 'auditor', capabilities: [] },
      ],
    }),
  })
  await signIn(page)
  await openConsoleSection(page, 'Settings')
  await openConsoleTab(page, 'Settings', 'People and roles')
  await expect(page).toHaveURL(/\/settings\/people$/u)

  const table = page.getByRole('table', { name: 'People with console access' })
  const row = table.getByRole('row').filter({ hasText: 'Example Account' })
  await test.step('Created and Actions fit the desktop table without scrolling', async () => {
    const created = table.getByRole('columnheader', {
      name: 'Created',
      exact: true,
    })
    const actions = table.getByRole('columnheader', {
      name: 'Actions',
      exact: true,
    })
    const cellFor = async (header: Locator) =>
      row
        .getByRole('cell')
        .nth(
          await header.evaluate(
            (cell) => (cell as HTMLTableCellElement).cellIndex,
          ),
        )
    const createdTime = (await cellFor(created)).locator('time')
    await expect(createdTime).toHaveAttribute(
      'datetime',
      new Date(activationAt).toISOString(),
    )
    const actionCell = await cellFor(actions)
    const rolePicker = actionCell.getByRole('combobox', {
      name: 'Role for Example Account',
    })
    await expect(rolePicker).toHaveValue('admin')
    await page.evaluate(async () => {
      await document.fonts.ready
    })
    const measurements = []
    for (const [label, content] of [
      ['Created header', created.getByRole('button', { name: 'Created' })],
      ['Created timestamp', createdTime],
      ['Actions header', actions],
      ['Role selector', rolePicker],
      ...['Disable', 'Scope', 'Remove'].map(
        (name) =>
          [
            name,
            actionCell.getByRole('button', { name, exact: true }),
          ] as const,
      ),
    ] as const) {
      await expect(content).toBeVisible()
      const measured = await content.evaluate((element) => {
        const scroller = element.closest<HTMLElement>(
          '[data-slot="table-container"]',
        )!
        const frame = scroller.getBoundingClientRect()
        const cell = element.closest('td, th')!.getBoundingClientRect()
        const clipLeft = Math.max(
          0,
          cell.left,
          frame.left + scroller.clientLeft,
        )
        const clipRight = Math.min(
          document.documentElement.clientWidth,
          cell.right,
          frame.left + scroller.clientLeft + scroller.clientWidth,
        )
        const box = element.getBoundingClientRect()
        const range = document.createRange()
        range.selectNodeContents(element)
        const fragments = Array.from(range.getClientRects()).filter(
          ({ width, height }) => width > 0 && height > 0,
        )
        const bounds = [box, ...fragments]
        return {
          scrollLeft: scroller.scrollLeft,
          left: Math.min(...bounds.map(({ left }) => left)),
          right: Math.max(...bounds.map(({ right }) => right)),
          clipLeft,
          clipRight,
        }
      })
      measurements.push({ label, ...measured })
    }
    stdout.write(
      `people-column-width ${JSON.stringify({ ...page.viewportSize(), measurements })}\n`,
    )
    expect(await page.evaluate(() => window.scrollX)).toBe(0)
    for (const measure of measurements) {
      expect(measure.scrollLeft, measure.label).toBe(0)
      expect(measure.left, measure.label).toBeGreaterThanOrEqual(
        measure.clipLeft,
      )
      expect(measure.right, measure.label).toBeLessThanOrEqual(
        measure.clipRight,
      )
    }
  })
  const accountName = row.getByText('Example Account', { exact: true })
  const accountEmail = row.getByText('account@example.test', { exact: true })
  const nameCell = row.getByRole('cell').filter({ hasText: 'Example Account' })
  const emailCell = row
    .getByRole('cell')
    .filter({ hasText: 'account@example.test' })
  const nameDisclosure = nameCell.getByText('Sign-in provider', { exact: true })
  const emailDisclosure = emailCell.getByText('Sign-in provider', {
    exact: true,
  })
  const providerName = nameCell.getByText(profile.name, { exact: true })
  const providerEmail = emailCell.getByText(profile.email, { exact: true })
  await expect(accountName).toBeVisible()
  await expect(accountEmail).toBeVisible()
  await expect(providerName).toBeHidden()
  await expect(providerEmail).toBeHidden()
  await nameDisclosure.click()
  await emailDisclosure.click()
  await expect(providerName).toBeVisible()
  await expect(providerEmail).toBeVisible()
  await expect(accountName).toBeVisible()
  await expect(accountEmail).toBeVisible()

  // Simulate the next People read after the provider stops verifying the email.
  ssoProfile = { ...profile, email: null }
  await page.reload()
  await expect(accountName).toBeVisible()
  await expect(accountEmail).toBeVisible()
  await nameDisclosure.click()
  await expect(providerName).toBeVisible()
  await expect(emailCell).toHaveCount(1)
  await expect(emailDisclosure).toHaveCount(0)
  await expect(row.getByText(profile.email, { exact: true })).toHaveCount(0)
})

test('outbound email uses the Settings layout and keeps its connection states in place', async ({
  page,
}) => {
  await installConsole(page, { outboundMail: true })
  const sender = 'sender@example.test'
  const credential = 'synthetic-mail-credential'
  let view: OutboundMailView = {
    state: 'unconfigured',
    revision: 0,
    restartPending: false,
    transport: '',
    fromAddress: '',
    fromName: '',
    accountId: '',
  }
  let writes = 0
  await page.route('**/api/v1/settings/outbound-mail', (route) => {
    if (route.request().method() === 'PUT') {
      writes += 1
      if (writes < 3) {
        // The second response exercises the shared console prompt, not mail
        // server authority. All save and test requests stay in this fixture.
        return route.fulfill({
          status: 403,
          json: { error: writes === 1 ? 'forbidden' : 'step-up-required' },
        })
      }
      view = {
        ...view,
        state: 'not-tested',
        revision: writes - 2,
        restartPending: true,
        fromAddress: sender,
        transport: writes === 4 ? 'smtp' : 'cloudflare-api',
        accountId: writes === 4 ? '' : 'fixture-account',
      }
    }
    return route.fulfill({ json: view })
  })
  await page.route('**/api/v1/settings/outbound-mail/test', (route) => {
    view = { ...view, state: view.state === 'not-tested' ? 'usable' : 'failed' }
    return route.fulfill({ json: view })
  })

  await signIn(page)
  await page.goto('/settings/features#package-storage')
  await expect(
    page.getByText('Packages are stored in the server’s package directories.'),
  ).toBeVisible()
  await expect(
    page.getByRole('heading', { name: 'Outbound email' }),
  ).toHaveCount(0)
  await page
    .getByRole('main')
    .getByRole('link', { name: 'All settings', exact: true })
    .click()
  await page
    .getByRole('searchbox', { name: 'Find a setting' })
    .fill('outbound email')
  await page.getByRole('link', { name: 'Outbound email', exact: true }).click()
  await expect(page).toHaveURL(/\/settings\/features#outbound-email$/u)
  await expect(
    page.getByRole('heading', { name: 'Outbound email' }),
  ).toBeVisible()
  await expect(
    page.getByText('Packages are stored in the server’s package directories.'),
  ).toHaveCount(0)
  await expect(
    page.getByText('No outbound email connection is saved.'),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Send test email' }),
  ).toHaveCount(0)

  const transport = page.getByLabel('Transport', { exact: true })
  const address = page.getByLabel('Sender address')
  const label = page.getByText('Sender address', { exact: true })
  const save = page.getByRole('button', { name: 'Save connection' })
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 1000 })
    await expect
      .poll(
        async () => {
          const [selectBox, labelBox, addressBox, saveBox] = await Promise.all([
            transport.boundingBox(),
            label.boundingBox(),
            address.boundingBox(),
            save.boundingBox(),
          ])
          if (!selectBox || !labelBox || !addressBox || !saveBox) return false
          const fieldGap = labelBox.y - (selectBox.y + selectBox.height)
          const labelGap = addressBox.y - (labelBox.y + labelBox.height)
          return (
            fieldGap > labelGap &&
            addressBox.x >= 0 &&
            addressBox.x + addressBox.width <= width &&
            saveBox.width < addressBox.width &&
            saveBox.x + saveBox.width <= addressBox.x + addressBox.width
          )
        },
        { message: `Settings field spacing and action sizing at ${width}px` },
      )
      .toBe(true)
  }

  const password = page.getByLabel('New credential')
  await expect(password).toHaveAttribute('type', 'password')
  await address.fill(sender)
  await page.getByLabel('Cloudflare account ID').fill('fixture-account')
  await password.fill(credential)
  await save.click()
  const refusal = page
    .getByRole('alert')
    .filter({ hasText: 'The request could not be completed.' })
  await expect(refusal).toBeVisible()
  await expect(refusal).toHaveCSS('color', await failureTokenColour(page))
  await save.click()
  const prompt = page.getByRole('dialog', {
    name: 'Confirm with your identity provider',
  })
  await expect(prompt).toBeVisible()
  await expect(page).toHaveURL(/\/settings\/features#outbound-email$/u)
  await prompt.getByRole('button', { name: 'Cancel', exact: true }).click()
  await expect(refusal).toBeVisible()
  expect(writes).toBe(2)
  await expect(address).toHaveValue(sender)
  await expect(password).toHaveValue(credential)

  await save.click()
  await expect(page.getByText(`Saved sender: ${sender}`)).toBeVisible()
  await expect(
    page.getByText('Restart the server to apply the saved change', {
      exact: false,
    }),
  ).toBeVisible()
  await expect(
    page.getByRole('link', {
      name: 'Outbound email setup and restart instructions',
    }),
  ).toHaveAttribute('href', /\/brewmdm-control-plane\/operator-guide\/#email$/u)
  await page.getByRole('button', { name: 'Refresh connection' }).click()
  await expect(page.getByText(`Saved sender: ${sender}`)).toBeVisible()
  await expect(password).toHaveValue('')
  await expect(page.locator('#console-content')).not.toContainText(credential)
  const testMail = page.getByRole('button', { name: 'Send test email' })
  for (const message of [
    'The provider accepted the test email.',
    'Test delivery failed.',
  ]) {
    await page.getByLabel('Test recipient').fill('recipient@example.test')
    await testMail.click()
    await expect(page.getByText(message, { exact: false })).toBeVisible()
  }
  await transport.selectOption('smtp')
  await password.fill(credential)
  await save.click()
  await expect(password).toHaveValue('')
  expect(writes).toBe(4)
  await expect(transport).toHaveValue('smtp')
  const cancel = page.getByRole('button', { name: 'Cancel edit' })
  await expect(cancel).toHaveCount(0)
  await transport.selectOption('cloudflare-api')
  await cancel.click()
  await expect(transport).toHaveValue('smtp')
  expect(writes).toBe(4)
})

test('an Owner can reach and save the Intune connection from Settings', async ({
  page,
}) => {
  await installConsole(page, { intune: true })
  const tenantId = '11111111-1111-4111-8111-111111111111'
  const clientId = '22222222-2222-4222-8222-222222222222'
  const clientSecret = 'fixture-credential-value'
  let saved = false
  let available = true
  await page.route('**/api/v1/settings/intune', async (route) => {
    if (!available) return route.fulfill({ status: 503 })
    if (route.request().method() === 'PUT') {
      expect(route.request().postDataJSON()).toEqual({
        expectedConnectionId: null,
        tenantId,
        clientId,
        clientSecret,
        cadenceSeconds: 7200,
      })
      expect(route.request().headers()['x-csrf-token']).toBe(csrf)
      saved = true
    }
    return route.fulfill({
      json: {
        state: saved ? 'restart-required' : 'disconnected',
        connectionId: saved ? '33333333-3333-4333-8333-333333333333' : null,
        tenantId: saved ? tenantId : null,
        clientId: saved ? clientId : null,
        cadenceSeconds: saved ? 7200 : 3600,
        lastSuccessfulAt: null,
        failureClass: null,
      },
    })
  })
  await signIn(page)
  await openConsoleSection(page, 'Settings')
  const finder = page.getByRole('search', { name: 'Settings', exact: true })
  await finder.getByLabel('Find a setting').fill('Intune')
  await finder.getByRole('button', { name: 'Find', exact: true }).click()
  await page
    .getByRole('link', { name: 'Intune connection', exact: true })
    .click()
  await expect(page).toHaveURL(/\/settings\/features#intune-connection$/u)
  const panel = page.getByRole('region', { name: 'Intune connection' })
  await expect(panel.getByRole('heading')).toBeInViewport()
  await expect(panel.getByRole('status')).toHaveText('Disconnected')
  await panel.getByLabel('Tenant ID').fill(tenantId)
  await panel.getByLabel('Application ID').fill(clientId)
  await panel.getByLabel('Client secret').fill(clientSecret)
  await panel.getByLabel('Sync interval (seconds)').fill('7200')
  await panel.getByRole('button', { name: 'Connect Intune' }).click()
  await expect(panel.getByRole('status')).toHaveText('Saved - restart required')
  await expect(
    panel.getByRole('link', {
      name: 'Connection setup and restart instructions',
    }),
  ).toHaveAttribute(
    'href',
    /\/brewmdm-control-plane\/operator-guide\/#external-device-metadata$/u,
  )
  await expect(panel.getByLabel('Client secret')).toHaveValue('')
  available = false
  await page.getByRole('button', { name: 'Refresh', exact: true }).click()
  await expect(panel.getByRole('status')).toHaveText(
    'Connection status is unknown. Refresh to try again.',
  )
  await expect(
    panel.getByRole('button', { name: 'Connect Intune' }),
  ).toHaveCount(0)
})

test('signed packages show readiness only for the selected System View enrolment', async ({
  page,
}) => {
  await installConsole(page, { signedPackages: true })
  const item = packageItemFixture.item
  const base = '/api/v1/mdm/package-catalogue'
  const detail = `${base}/items/${item.id}`
  const offers = `${detail}/self-service-offers`
  const eligible = '00000000-0000-4000-8000-000000000001'
  const older = '00000000-0000-4000-8000-000000000002'
  const missing = '00000000-0000-4000-8000-000000000003'
  const probes: string[] = []
  const empty = { items: [], truncated: false }
  let releaseOlder!: () => void
  const olderReply = new Promise<void>((resolve) => {
    releaseOlder = resolve
  })
  await page.route(`**${base}`, (route) =>
    route.fulfill({ json: packageCatalogueFixture }),
  )
  await page.route(`**${detail}`, (route) =>
    route.fulfill({ json: packageItemFixture }),
  )
  await page.route(`**${offers}*`, async (route) => {
    const request = route.request()
    expect(request.method()).toBe('GET')
    const query = new URL(request.url()).searchParams
    if (query.size === 0) return route.fulfill({ json: empty })
    const id = query.get('systemViewEnrolmentId')
    expect([...query.keys()]).toEqual(['systemViewEnrolmentId'])
    probes.push(id ?? '')
    if (id !== eligible && id !== older) return route.fulfill({ status: 404 })
    if (id === older) await olderReply
    return route.fulfill({
      json: {
        ...empty,
        systemViewReadiness: {
          targetEligibility:
            id === eligible ? 'eligible' : 'system-view-unsupported',
          managementApp: 'not-configured',
        },
      },
    })
  })
  await signIn(page)
  await openConsoleTab(page, 'Software', 'Signed packages')
  await page.getByRole('link', { name: item.displayName, exact: true }).click()
  const section = page.getByRole('region', {
    name: `Self-service offers of ${item.displayName}`,
  })
  await expect(section.getByText('Not offered to any group.')).toBeVisible()
  await section
    .getByLabel('Version offered')
    .selectOption(item.activeRevision.id)
  await section
    .getByLabel('Approval', { exact: true })
    .selectOption('not-required')
  const target = section.getByLabel(
    'Mac enrolment ID for system install view (optional)',
  )
  const readiness = section.getByRole('status')
  await expect(target).toBeVisible()
  await target.fill(eligible.slice(0, -1))
  await expect(readiness).toHaveCount(0)
  await target.fill(eligible)
  await expect(readiness).toContainText(
    'This Mac meets the System View device requirements.',
  )
  await expect(readiness).toContainText(
    'No management app is named in Settings. Apple shows System View items only inside a management app.',
  )
  try {
    await target.fill(older)
    await expect(readiness).toHaveText('Checking System View readiness.')
  } finally {
    releaseOlder()
  }
  await expect(readiness).toContainText(
    'The Mac’s macOS version does not support the System View.',
  )
  await target.fill(missing)
  await expect(readiness).toHaveText(
    'System View readiness is unavailable for this enrolment.',
  )
  await expect(
    section.getByRole('button', { name: 'Offer in self-service' }),
  ).toBeEnabled()
  await target.clear()
  await expect(readiness).toHaveCount(0)
  expect([...new Set(probes)]).toEqual([eligible, older, missing])
})

test('signed package retirement confirms only the selected scope and retains history', async ({
  page,
}) => {
  await installConsole(page, { signedPackages: true })
  const { item, revisions } = packageItemFixture
  const active = revisions.find((revision) => revision.active)!
  const sibling = {
    ...revisions.find((revision) => !revision.active)!,
    approval: active.approval,
  }
  const base = '/api/v1/mdm/package-catalogue'
  const detail = `${base}/items/${item.id}`
  const revisionPath = `${detail}/revisions/${active.id}`
  const retiredAt = '2026-11-27T11:00:00Z'
  const originalOffer = offersFixture.items[0]!
  const pinnedOffer = {
    ...originalOffer,
    itemId: item.id,
    revisionId: active.id,
  }
  const pinnedAssignment = {
    id: '10000000-0000-4000-8000-000000000010',
    itemId: item.id,
    targetKind: 'group',
    targetId: pinnedOffer.groupId,
    versionPolicy: 'fixed',
    revisionId: active.id,
    mode: 'required',
    releaseDelayDays: 0,
    deadlineDays: 0,
    createdAt: pinnedOffer.createdAt,
    createdByUserId: pinnedOffer.createdByUserId,
    withdrawnAt: null,
    withdrawnByUserId: null,
  }
  const writes: { path: string; body: unknown }[] = []
  const reads = { offers: 0, assignments: 0 }
  page.on('request', (request) => {
    const path = new URL(request.url()).pathname
    if (request.method() === 'POST' && path.startsWith(`${base}/`))
      writes.push({ path, body: request.postDataJSON() })
  })
  let revisionRetired = false
  let itemRetired = false
  const readItem = () => ({
    ...item,
    activeRevision: revisionRetired || itemRetired ? null : item.activeRevision,
    ...(itemRetired ? { retiredAt } : {}),
  })
  const readRevision = () =>
    revisionRetired ? { ...active, active: false, retiredAt } : active
  await page.route(`**${base}`, (route) =>
    route.fulfill({
      json: { ...packageCatalogueFixture, items: [readItem()] },
    }),
  )
  await page.route(`**${detail}`, (route) =>
    route.fulfill({
      json: {
        ...packageItemFixture,
        item: readItem(),
        revisions: [sibling, readRevision()],
      },
    }),
  )
  await page.route(`**${detail}/self-service-offers`, (route) => {
    reads.offers += 1
    return route.fulfill({ json: { items: [pinnedOffer], truncated: false } })
  })
  await page.route(`**${detail}/assignments`, (route) => {
    reads.assignments += 1
    return route.fulfill({
      json: { items: [pinnedAssignment], truncated: false },
    })
  })
  await page.route(`**${detail}/assignment-status`, (route) =>
    route.fulfill({
      json: {
        itemId: item.id,
        delivery: 'available',
        targets: [],
        nextAfter: null,
      },
    }),
  )
  await page.route(
    (url) =>
      [`${detail}/retirement`, `${revisionPath}/retirement`].includes(
        url.pathname,
      ),
    async (route) => {
      const request = route.request()
      expect(request.method()).toBe('POST')
      expect(request.headers()['x-csrf-token']).toBe(csrf)
      expect(request.headers()['idempotency-key']).toBeUndefined()
      if (new URL(request.url()).pathname === `${revisionPath}/retirement`) {
        revisionRetired = true
        return route.fulfill({ json: readRevision() })
      }
      itemRetired = true
      return route.fulfill({ json: readItem() })
    },
  )
  await page.route(`**${revisionPath}/package`, (route) =>
    route.fulfill({
      contentType: 'application/octet-stream',
      body: 'original synthetic bytes',
    }),
  )
  const mac = {
    ...mdmDetailFixture,
    enrolment: {
      ...mdmDetailFixture.enrolment,
      platform: 'macos',
      modelFamily: 'Mac',
      correlation: 'uncorrelated',
    },
    inventory: { status: 'unavailable', items: [] },
    installedApplications: null,
  }
  const { enrolmentId } = mac.enrolment
  await installMDMSoftwareFixture(page, [mac])
  await page.route(
    `**/api/v1/mdm/enrolments/${enrolmentId}/applications`,
    (route) =>
      route.fulfill({ json: { enrolmentId, items: [], truncated: false } }),
  )
  const macConfiguration = `/devices/enrolments/${enrolmentId}?tab=configuration`

  await signIn(page)
  await openConsoleTab(page, 'Software', 'Signed packages')
  const button = (name: string) =>
    page.getByRole('button', { name, exact: true })
  await page.getByRole('link', { name: item.displayName, exact: true }).click()
  await expect(
    page.getByRole('heading', { name: item.displayName, exact: true }),
  ).toBeVisible()
  await expect(button(`Download revision ${active.number}`)).toBeVisible()
  await expect(button(`Retire revision ${active.number}`)).toBeVisible()
  await expect(button('Retire item')).toBeVisible()
  const assignment = page.getByRole('region', {
    name: `Assignments of ${item.displayName}`,
  })
  const offers = page.getByRole('region', {
    name: `Self-service offers of ${item.displayName}`,
  })
  const fixed = `Fixed to revision ${active.number}`
  // The assignment row also states its mode, delay and deadline, so match the
  // version clause, ending at its full stop, within that sentence list.
  await expect(assignment.getByText(`${fixed}.`)).toBeVisible()
  await expect(offers.getByText(fixed, { exact: true })).toBeVisible()
  const baselineReads = { ...reads }
  const offer = offers.getByLabel('Version offered')
  await offer.selectOption(active.id)
  await assignment.getByLabel('Version', { exact: true }).selectOption('fixed')
  const pin = assignment.getByLabel('Approved revision')
  await pin.selectOption(active.id)

  const review = async (label: string) => {
    await button(label).click()
    const dialog = page.getByRole('dialog', { name: `${label}?`, exact: true })
    await expect(dialog).toContainText(/only pending deliveries/i)
    await expect(dialog).toContainText(/already sent.*not recalled/i)
    await expect(dialog).toContainText(/installed software is left alone/i)
    return dialog
  }
  const revisionLabel = `Retire revision ${active.number}`
  const revisionDialog = await review(revisionLabel)
  await expect(revisionDialog).toContainText(item.displayName)
  await expect(revisionDialog).toContainText(/wait for an explicit promotion/i)
  await revisionDialog
    .getByRole('button', { name: 'Cancel', exact: true })
    .click()
  await expect(revisionDialog).not.toBeVisible()
  expect(writes).toEqual([])
  await review(revisionLabel)
  await revisionDialog
    .getByRole('button', { name: 'Retire revision', exact: true })
    .click()
  await expect(
    page.getByText('Active catalogue version: none promoted', { exact: true }),
  ).toBeVisible()
  const retiredRow = page
    .getByRole('row')
    .filter({ has: button(`Download revision ${active.number}`) })
  await expect(retiredRow).toContainText('Retired')
  await expect(retiredRow).toContainText('Approved')
  await expect(button(revisionLabel)).toHaveCount(0)
  await expect(button(`Promote revision ${sibling.number}`)).toBeVisible()
  await expect(button(`Promote revision ${active.number}`)).toHaveCount(0)
  await expect(offer.locator(`option[value="${active.id}"]`)).toHaveCount(0)
  await expect(offer.locator(`option[value="${sibling.id}"]`)).toHaveCount(1)
  await expect(offer).not.toHaveValue('')
  await expect(button('Offer in self-service')).toBeDisabled()
  await expect(pin).toHaveValue('')
  await expect(pin.locator(`option[value="${active.id}"]`)).toHaveCount(0)
  await expect(pin.locator(`option[value="${sibling.id}"]`)).toHaveCount(1)
  await expect(button('Assign')).toBeDisabled()
  for (const history of [assignment, offers]) {
    const row = history.getByRole('row').filter({ hasText: fixed })
    await expect(
      row.getByText('Disabled by retirement', { exact: true }),
    ).toBeVisible()
    await expect(row.getByRole('button', { name: /^Withdraw/u })).toBeEnabled()
  }
  await expect.poll(() => reads.offers).toBeGreaterThan(baselineReads.offers)
  await expect
    .poll(() => reads.assignments)
    .toBeGreaterThan(baselineReads.assignments)
  await expect(
    page.getByText(`revision ${active.number} became active`, { exact: false }),
  ).toBeVisible()
  expect(writes).toEqual([
    {
      path: `${revisionPath}/retirement`,
      body: { packageSha256: active.packageSha256 },
    },
  ])

  await page.goto(macConfiguration)
  await page
    .getByRole('navigation', { name: 'Configuration sections' })
    .getByRole('link', { name: 'Mac packages' })
    .click()
  const picker = page.getByRole('region', {
    name: 'Install from catalogue',
    exact: true,
  })
  await picker.getByLabel('Catalogue title').selectOption(item.id)
  const installRevision = picker.getByLabel('Approved revision')
  await expect(installRevision).toHaveValue('')
  await expect(
    installRevision.locator(`option[value="${active.id}"]`),
  ).toHaveCount(0)
  await expect(installRevision.locator('option[value="latest"]')).toHaveCount(0)
  await expect(button('Review catalogue install')).toBeDisabled()
  await installRevision.selectOption(sibling.id)
  await expect(button('Review catalogue install')).toBeEnabled()

  await openConsoleTab(page, 'Software', 'Signed packages')
  await page.getByRole('link', { name: item.displayName, exact: true }).click()
  const itemDialog = await review('Retire item')
  await expect(itemDialog).toContainText(/all revisions/i)
  await itemDialog
    .getByRole('button', { name: 'Retire item', exact: true })
    .click()
  await expect(button('Retire item')).toHaveCount(0)
  await expect(button('Rename item')).toBeVisible()
  await expect(button('Offer in self-service')).toHaveCount(0)
  await expect(button('Upload and verify')).toHaveCount(0)
  await expect(button('Reconcile now')).toHaveCount(0)
  await expect(button(`Promote revision ${sibling.number}`)).toHaveCount(0)
  const download = page.waitForEvent('download')
  await button(`Download revision ${active.number}`).click()
  const stream = await (await download).createReadStream()
  const chunks = []
  for await (const chunk of stream) chunks.push(Buffer.from(chunk))
  expect(Buffer.concat(chunks).toString()).toBe('original synthetic bytes')
  await page.goto(macConfiguration)
  await page
    .getByRole('navigation', { name: 'Configuration sections' })
    .getByRole('link', { name: 'Mac packages' })
    .click()
  await expect(
    picker.getByText(
      'No signed catalogue titles are eligible for a new install.',
    ),
  ).toBeVisible()
  await expect(picker.getByLabel('Catalogue title')).toHaveCount(0)
  expect(writes).toEqual([
    {
      path: `${revisionPath}/retirement`,
      body: { packageSha256: active.packageSha256 },
    },
    { path: `${detail}/retirement`, body: {} },
  ])
})

test('an operator reaches the reviewed package check from Library', async ({
  page,
}) => {
  await installConsole(page, { signedPackages: true })
  const item = packageItemFixture.item
  const base = '/api/v1/mdm/package-catalogue'
  await page.route(`**${base}`, (route) =>
    route.fulfill({ json: packageCatalogueFixture }),
  )
  await page.route(`**${base}/items/${item.id}`, (route) =>
    route.fulfill({ json: packageItemFixture }),
  )
  await page.route(`**${base}/items/${item.id}/curated-policy`, (route) =>
    route.fulfill({
      json: { policy: 'manual', curatedTitleId: null, policyChangeId: null },
    }),
  )
  const revisions = `${base}/items/${item.id}/revisions`
  await page.route(`**${revisions}`, (route) =>
    route.fulfill({ status: 422, json: { error: 'source-unavailable' } }),
  )
  await signIn(page)
  await openConsoleTab(page, 'Software', 'Signed packages')
  await expect(page).toHaveURL(/\/library\/signed-packages$/u)
  const content = page.locator('#console-content')
  await content
    .getByRole('link', { name: item.displayName, exact: true })
    .click()
  const request = page.waitForRequest(
    (request) =>
      new URL(request.url()).pathname === revisions &&
      request.method() === 'POST',
  )
  await content
    .getByRole('button', { name: 'Check and import latest release' })
    .click()
  expect((await request).postDataJSON()).toEqual({
    curatedTitleId: 'example-tool',
  })
  await expect(content.getByText(/No package could be imported/)).toBeVisible()

  const observedRequest = managedRequestsFixture.items[0]!
  let requestState = 'awaiting-approval'
  let managedReadUnavailable = false
  let approvals = 0
  await page.route(
    `**/api/v1/mdm/self-service/requests/${observedRequest.id}/approval`,
    (route) => {
      expect(route.request().method()).toBe('POST')
      expect(route.request().headers()['x-csrf-token']).toBe(csrf)
      expect(route.request().postDataJSON()).toEqual({})
      approvals++
      requestState = 'awaiting-confirmation'
      return route.fulfill({ json: { ...observedRequest, state: 'queued' } })
    },
  )
  await page.route('**/api/v1/mdm/self-service/requests', (route) => {
    if (managedReadUnavailable) return route.fulfill({ status: 503 })
    return route.fulfill({
      json: {
        ...managedRequestsFixture,
        items: [
          {
            ...observedRequest,
            state: requestState,
            decidedByUserId:
              requestState === 'awaiting-approval'
                ? null
                : observedRequest.decidedByUserId,
            deliveryId:
              requestState === 'awaiting-approval'
                ? null
                : observedRequest.deliveryId,
          },
        ],
      },
    })
  })
  // The older request feeds are unavailable in this fixture. Managed package
  // requests should still load and refresh through their own endpoint.
  await content.getByRole('link', { name: 'View managed app requests' }).click()
  await expect(page).toHaveURL(/\/software\/requests\?view=tools$/u)
  const requests = page.getByRole('table', { name: 'Managed app requests' })
  const requestRow = requests
    .getByRole('row')
    .filter({ hasText: 'Example Tool' })
  await expect(requestRow.getByText('Awaiting approval')).toBeVisible()
  await expect(
    requestRow.getByRole('button', { name: 'Approve' }),
  ).toBeEnabled()

  const refresh = page.getByRole('button', { name: 'Refresh', exact: true })
  managedReadUnavailable = true
  await refresh.click()
  await expect(
    page.getByText('The requests shown are from the last successful read.'),
  ).toBeVisible()
  await expect(
    requestRow.getByRole('button', { name: 'Approve' }),
  ).toBeDisabled()

  managedReadUnavailable = false
  await refresh.click()
  const approve = requestRow.getByRole('button', { name: 'Approve' })
  await expect(approve).toBeEnabled()
  expect(approvals).toBe(0)
  await approve.click()
  await expect(page.getByText(/^Approved\. /u)).toBeVisible()
  await expect(
    requestRow.getByText('Awaiting device confirmation'),
  ).toBeVisible()
  expect(approvals).toBe(1)
  await expect(requestRow.getByText('Confirmed installed')).toHaveCount(0)

  requestState = 'confirmed'
  await refresh.click()
  await expect(requestRow.getByText('Confirmed installed')).toBeVisible()
  await expect(requestRow.getByText('Installed app inventory')).toBeVisible()
  await expect(
    requestRow.getByText(observedRequest.id, { exact: true }),
  ).toBeVisible()
})

const assignedName = 'Example Directory User'
const renamedName = 'Renamed Directory User'
const directoryUsers = [
  '55555555-5555-4555-8555-555555555555',
  '66666666-6666-4666-8666-666666666666',
].map((id, index) => ({
  id,
  provider: 'https://issuer.example.test',
  subjectId: `subject-${index}`,
  userName: `directory-${index}@example.test`,
  displayName: assignedName,
  directoryActive: true,
  currentDevices: index === 0 ? 1 : 0,
}))
const [currentPerson, earlierPerson] = [directoryUsers[0]!, directoryUsers[1]!]
const assignments = directoryUsers.map((person, index) => ({
  id: person.id,
  deviceId: device.id,
  kind: 'user',
  provider: person.provider,
  subjectId: person.subjectId,
  userName: person.userName,
  displayName: person.displayName,
  directoryUserId: person.id,
  label: null,
  source: index === 0 ? 'enrolment' : 'manual',
  verified: true,
  startedAt: index === 0 ? '2026-08-08T10:00:00Z' : '2026-07-08T10:00:00Z',
  endedAt: index === 0 ? null : '2026-08-08T10:00:00Z',
  endReason: index === 0 ? null : 'reassigned',
}))

async function serveAssignedUsers(
  route: Route,
  path: string,
): Promise<boolean> {
  const method = route.request().method()
  if (method === 'POST' && path === '/api/v1/directory-users/search') {
    await route.fulfill({ json: { items: directoryUsers, nextCursor: null } })
  } else if (method === 'GET' && path.startsWith('/api/v1/directory-users/')) {
    const index = directoryUsers.findIndex(
      ({ id }) => path === `/api/v1/directory-users/${id}`,
    )
    const person = directoryUsers[index]
    const assignment = assignments[index]
    if (person === undefined || assignment === undefined) return false
    // The directory can change the display name between reads, not the link.
    await route.fulfill({
      json: {
        user: index === 0 ? { ...person, displayName: renamedName } : person,
        items: [
          {
            id: assignment.id,
            deviceId: assignment.deviceId,
            deviceName: device.name,
            deviceRetired: false,
            source: assignment.source,
            verified: assignment.verified,
            startedAt: assignment.startedAt,
            endedAt: assignment.endedAt,
            endReason: assignment.endReason,
          },
        ],
        nextCursor: null,
      },
    })
  } else if (
    method === 'GET' &&
    path === `/api/v1/devices/${device.id}/custodians`
  ) {
    await route.fulfill({
      json: {
        deviceId: device.id,
        items: [],
        nextCursor: null,
        directory: {
          holder: 'user',
          current: { ...assignments[0], displayName: renamedName },
          history: [assignments[1]],
        },
      },
    })
  } else if (
    method === 'POST' &&
    path === `/api/v1/devices/${device.id}/notes/search`
  ) {
    await route.fulfill({
      json: { deviceId: device.id, items: [], nextCursor: null },
    })
  } else {
    return false
  }
  return true
}

test('software readers compare two version locks from the real navigation', async ({
  page,
}) => {
  await installConsole(page)
  const from = 'a'.repeat(64)
  const to = 'b'.repeat(64)
  const reads: string[] = []
  let releaseFirstResponse: () => void = () => undefined
  const firstResponse = new Promise<void>((resolve) => {
    releaseFirstResponse = resolve
  })
  let listState: 'failed' | 'empty' | 'populated' = 'failed'
  await page.route(/\/api\/v1\/version-locks(?:[/?]|$)/u, async (route) => {
    const request = route.request()
    const url = new URL(request.url())
    expect(request.method()).toBe('GET')
    expect(await request.headerValue('x-csrf-token')).toBe(csrf)
    reads.push(`${url.pathname}${url.search}`)
    if (url.pathname !== '/api/v1/version-locks')
      return route.fulfill({ json: { items: [] } })
    if (url.search === '') {
      if (listState === 'failed') {
        await firstResponse
        return route.fulfill({ status: 503 })
      }
      if (listState === 'empty') return route.fulfill({ json: { items: [] } })
      const createdAt = '2026-08-08T10:00:00Z'
      return route.fulfill({
        json: {
          items: [
            {
              manifestId: '55555555-5555-4555-8555-555555555555',
              manifestDigest: to,
              snapshotId: 'snapshot-to',
              createdAt,
            },
            {
              manifestId: '66666666-6666-4666-8666-666666666666',
              manifestDigest: from,
              snapshotId: 'snapshot-from',
              createdAt,
            },
          ],
        },
      })
    }
    expect([...url.searchParams]).toEqual([
      ['from', from],
      ['to', to],
    ])
    return route.fulfill({
      json: {
        items: [
          {
            identity: 'homebrew/core/added',
            kind: 'added',
            from: null,
            to: { version: '2.0', revision: '0' },
          },
          {
            identity: 'homebrew/core/removed',
            kind: 'removed',
            from: { version: '3.0', revision: '0' },
            to: null,
          },
          {
            identity: 'homebrew/core/revision',
            kind: 'changed',
            from: { version: '1.0', revision: '0' },
            to: { version: '1.0', revision: '18446744073709551615' },
          },
        ],
      },
    })
  })
  await signIn(page)
  try {
    await openConsoleTab(page, 'Software', 'Version locks')
    await expect(
      page.getByRole('status', { name: 'Loading version-lock visibility' }),
    ).toBeVisible()
  } finally {
    releaseFirstResponse()
  }
  await expect(page).toHaveURL(/\/software\/version-locks$/u)
  await expect(page.getByRole('heading', { level: 1 })).toHaveText([
    'Version locks',
  ])
  await expect(
    page.getByRole('heading', { name: 'Generate a manifest' }),
  ).toHaveCount(0)
  await expect(
    page.getByRole('button', { name: 'Generate a manifest' }),
  ).toHaveCount(0)
  await expect(
    page.getByText('The version-lock visibility could not be loaded'),
  ).toBeVisible()
  listState = 'empty'
  await page.getByRole('button', { name: 'Try again' }).click()
  await expect(page.getByText('No manifests', { exact: true })).toBeVisible()
  listState = 'populated'
  await page.getByRole('button', { name: 'Refresh', exact: true }).click()
  const manifests = page.locator('#console-content').getByRole('table').first()
  await expect(manifests).toHaveAccessibleName(
    'Immutable advisory version-lock manifests',
  )
  const firstRow = manifests.locator('tbody').getByRole('row').first()
  await expect(firstRow).toContainText('snapshot-to')
  await expect(firstRow).toBeVisible()
  const row = await firstRow.boundingBox()
  stdout.write(
    `Version locks first row: ${JSON.stringify({ viewport: page.viewportSize(), row })}\n`,
  )
  const compare = page.getByRole('button', {
    name: 'Compare manifests',
    exact: true,
  })
  await expect(compare).toBeEnabled()
  await expect(firstRow).toBeInViewport({ ratio: 1 })
  await compare.click()
  const compareDialog = page.getByRole('dialog', { name: 'Compare manifests' })
  await expect(compareDialog).toBeVisible()
  await expect(page.getByText('No assignments', { exact: true })).toBeVisible()
  await expect(
    page.getByText('No drift evidence', { exact: true }),
  ).toBeVisible()
  await page.getByLabel('From manifest').selectOption(from)
  await page.getByLabel('To manifest').selectOption(to)
  const comparison = page.waitForResponse(
    (response) => new URL(response.url()).searchParams.get('from') === from,
  )
  await page.getByRole('button', { name: 'Compare', exact: true }).click()
  expect((await comparison).status()).toBe(200)
  const rows = page.getByRole('table', { name: 'Manifest formula differences' })
  const cells = (name: RegExp) =>
    rows.getByRole('row', { name }).getByRole('cell')
  await expect(cells(/homebrew\/core\/added/u)).toHaveText([
    'homebrew/core/added',
    'Added',
    'Not in manifest',
    '2.0 (revision 0)',
  ])
  await expect(cells(/homebrew\/core\/removed/u)).toHaveText([
    'homebrew/core/removed',
    'Removed',
    '3.0 (revision 0)',
    'Not in manifest',
  ])
  await expect(cells(/homebrew\/core\/revision/u)).toHaveText([
    'homebrew/core/revision',
    'Changed',
    '1.0 (revision 0)',
    '1.0 (revision 18446744073709551615)',
  ])
  await expect(page.getByText('No assignments', { exact: true })).toBeVisible()
  expect(reads.filter((path) => path.includes('?'))).toEqual([
    `/api/v1/version-locks?from=${from}&to=${to}`,
  ])
  await page.getByLabel('To manifest').selectOption(from)
  await expect(rows).toHaveCount(0)
  await compareDialog
    .getByRole('button', { name: 'Close Compare manifests' })
    .click()
  await expect(compareDialog).toHaveCount(0)
  await manifests.getByRole('button', { name: 'Snapshot', exact: true }).click()
  await expect(firstRow).toContainText('snapshot-from')
  await compare.click()
  await expect(compareDialog.getByLabel('From manifest')).toHaveValue(from)
})

test('inventory upgrade carries the selected cask into a new operation', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const item = {
    kind: 'cask',
    tap: 'homebrew/cask',
    token: 'sample-app',
    installedVersions: ['1.3'],
    currentVersion: '2.0',
    outdated: true,
  }
  await page.route(/\/inventory\/homebrew(?:\?|$)/u, (route) =>
    route.fulfill({
      json: {
        ...ownerReadResponseFixtures.getHomebrewInventory,
        deviceId: device.id,
        items: [item],
      },
    }),
  )
  await page.goto('/devices/' + device.id + '?tab=software')
  await page
    .getByRole('row')
    .filter({ hasText: item.token })
    .getByRole('link', { name: 'Upgrade', exact: true })
    .click()
  const form = page.getByRole('dialog', { name: 'New operation' })
  await expect(form.getByLabel('Package kind')).toHaveValue('cask')
  await expect(form.getByLabel('Operation', { exact: true })).toHaveValue(
    'homebrew-upgrade',
  )
  await expect(form.getByLabel('Package identity')).toHaveValue(
    'homebrew/cask/sample-app',
  )
  await expect(form.getByLabel('Self-updating applications')).toHaveValue('')
  await expect(form.getByText(/Installed: 1\.3.*Target: 2\.0/u)).toBeVisible()
  await form.getByLabel('Package identity').fill('different-app')
  await expect(form.getByText(/Installed: 1\.3/u)).toHaveCount(0)
})

test('version lock drift links to the device inventory without treating a receipt as evidence', async ({
  page,
}) => {
  await installConsole(page, { versionLockAuthor: true })
  const headless = '99999999-9999-4999-8999-999999999999'
  const inventory = ownerReadResponseFixtures.getHomebrewInventory
  const { observationId } =
    ownerReadResponseFixtures.getHomebrewInventoryHistory.items[0]!
  const { collectedAt } = inventory
  const comparator = { manifestDigest: 'a'.repeat(64), effectiveRevision: 4 }
  const brewfileId = '77777777-7777-4777-8777-777777777777'
  const snapshot = '{"signed":"test fixture"}'
  const manifest = {
    manifestId: '55555555-5555-4555-8555-555555555555',
    manifestDigest: comparator.manifestDigest,
    snapshotId: 'snapshot-a',
    createdAt: collectedAt,
  }
  await page.route('**/api/v1/brewfiles', (route) =>
    route.fulfill({
      json: {
        items: [
          {
            id: brewfileId,
            name: 'Example Brewfile',
            source: 'brew "tree"',
            authoritative: false,
            targetGroup: null,
            targetDeviceId: null,
            compiledPolicyRevision: null,
            configurationRevision: 4,
            currentPolicyRevision: 0,
            createdAt: collectedAt,
            updatedAt: collectedAt,
            ownership: null,
          },
        ],
      },
    }),
  )
  await page.route(
    `**/api/v1/version-locks/brewfiles/${brewfileId}/revisions/4`,
    (route) => {
      expect(route.request().method()).toBe('POST')
      expect(route.request().postData()).toBe(snapshot)
      return route.fulfill({ json: manifest })
    },
  )
  await page.route('**/api/v1/version-locks/assignments', (route) =>
    route.fulfill({
      json: {
        items: [
          {
            ...comparator,
            endpointId: device.id,
            snapshotId: 'snapshot-a',
            appliedReceiptAt: null,
          },
          {
            ...comparator,
            endpointId: headless,
            snapshotId: 'snapshot-a',
            appliedReceiptAt: collectedAt,
          },
        ],
      },
    }),
  )
  await page.route('**/api/v1/version-locks/drift', (route) =>
    route.fulfill({
      json: {
        items: [
          {
            ...comparator,
            groupId: null,
            endpointId: device.id,
            identity: 'homebrew/core/tree',
            status: 'exact',
            observationId,
            collectedAt,
            observedAt: collectedAt,
          },
          {
            ...comparator,
            groupId: null,
            endpointId: headless,
            identity: 'homebrew/core/tree',
            status: 'unproven',
            observationId: null,
            collectedAt: null,
            observedAt: null,
          },
        ],
      },
    }),
  )
  await page.route('**/api/v1/version-locks/group-locks', (route) =>
    route.fulfill({
      json: {
        items: [
          {
            groupId: '88888888-8888-4888-8888-888888888888',
            groupName: 'Design laptops',
            revision: 1,
            manifestDigest: comparator.manifestDigest,
            snapshotId: 'snapshot-a',
            sourceStale: false,
            changedAt: collectedAt,
            memberCount: 2,
            conflictCount: 0,
          },
        ],
      },
    }),
  )
  await page.route('**/api/v1/version-locks', (route) =>
    route.fulfill({
      json: { items: [manifest] },
    }),
  )
  await page.route(/\/inventory\/homebrew(?:\?|$)/u, (route) =>
    route.fulfill({ json: inventory }),
  )
  await signIn(page)
  await openConsoleTab(page, 'Software', 'Version locks')

  const assignments = page.getByRole('table', {
    name: 'Current advisory version-lock assignments',
  })
  const exactAssignment = assignments
    .getByRole('row')
    .filter({ hasText: device.id })
  const unknownAssignment = assignments
    .getByRole('row')
    .filter({ hasText: headless })
  await expect(
    exactAssignment.getByText('No receipt', { exact: true }),
  ).toBeVisible()
  await expect(unknownAssignment.locator('time')).toHaveAttribute(
    'datetime',
    '2026-08-08T10:00:00.000Z',
  )

  const drift = page.getByRole('table', { name: 'Observed version-lock drift' })
  const exact = drift.getByRole('row').filter({ hasText: device.id })
  const unknown = drift.getByRole('row').filter({ hasText: headless })
  await expect(exact.getByText('Drift: exact', { exact: true })).toBeVisible()
  await expect(exact.getByText(observationId)).toBeVisible()
  await expect(
    unknown.getByText('Drift: unproven', { exact: true }),
  ).toBeVisible()
  await expect(
    unknown.getByText('No observation', { exact: true }),
  ).toBeVisible()
  await expect(
    page
      .getByRole('table', { name: 'Device group version locks' })
      .getByRole('row')
      .filter({ hasText: 'Design laptops' }),
  ).toBeVisible()

  const inventoryPath = `/devices/${device.id}?tab=software`
  await expect(
    exactAssignment.getByRole('link', { name: /view inventory/i }),
  ).toHaveAttribute('href', inventoryPath)
  const search = page.getByRole('searchbox', { name: 'Search version locks' })
  await search.fill(device.id)
  await expect(unknown).toHaveCount(0)
  await page
    .getByRole('button', { name: 'Generate a manifest', exact: true })
    .click()
  const authorDialog = page.getByRole('dialog', { name: 'Generate a manifest' })
  await authorDialog
    .getByRole('combobox', { name: 'Brewfile', exact: true })
    .selectOption(brewfileId)
  await authorDialog.getByLabel('Signed packages document').setInputFiles({
    name: 'packages.jws.json',
    mimeType: 'application/json',
    buffer: Buffer.from(snapshot),
  })
  await authorDialog
    .getByRole('button', { name: 'Generate manifest', exact: true })
    .click()
  await expect(authorDialog).toHaveCount(0)
  await expect(
    page
      .getByRole('status')
      .filter({ hasText: 'Manifest saved. No device policy was changed.' }),
  ).toBeVisible()
  await expect(search).toHaveValue(device.id)
  await exact.getByRole('link', { name: /view inventory/i }).click()
  await expect(page).toHaveURL(inventoryPath)
  await expect(
    page.getByRole('heading', { name: device.name, exact: true }),
  ).toBeVisible()
  await expect(
    page
      .getByRole('table', { name: 'Homebrew inventory', exact: true })
      .getByRole('row', { name: /\btree\b/u }),
  ).toBeVisible()
  await page.goBack()
  await expect(search).toHaveValue(device.id)
  await expect(exact).toBeVisible()
  await expect(unknown).toHaveCount(0)
})

for (const maySearch of [true, false]) {
  test(`device assignment ${maySearch ? 'offers active directory search before explicit save' : 'keeps manual entry without directory access'}`, async ({
    page,
  }) => {
    await installConsole(
      page,
      maySearch ? { signedInOwner: true } : { operatorPreset: true },
    )
    if (!maySearch) await signIn(page)
    const writes: unknown[] = []
    const searches: string[] = []
    const userName = 'Unassigned.Test@fixture.example.test'
    let release = () => {}
    const held = new Promise<void>((resolve) => {
      release = resolve
    })
    await page.route('**/api/v1/**', async (route: Route) => {
      const { pathname, searchParams } = new URL(route.request().url())
      if (
        pathname === '/api/v1/access/users' &&
        searchParams.has('directory')
      ) {
        const search = searchParams.get('search') ?? ''
        searches.push(search)
        if (
          searchParams.get('directory') !== 'active' ||
          searchParams.get('state') !== 'active' ||
          search === 'Unavailable'
        )
          return route.fulfill({ status: 403, json: {} })
        if (search === 'Earlier') await held
        return route.fulfill({
          json: {
            items: [
              {
                id: '44444444-4444-4444-8444-444444444444',
                displayName:
                  search === 'Earlier' ? 'Earlier fixture' : 'Search fixture',
                directoryUsername:
                  search === 'Earlier' ? 'earlier@example.test' : userName,
                directoryManaged: true,
                email: null,
                ssoProfile: null,
                signInMethods: [],
                lastSignInAt: null,
                lastSignInMethod: null,
                protectedOwner: false,
                ownerProtectionReasons: [],
                lifecycle: {
                  changeRoleOptions: [],
                  disable: { allowed: true, reasons: [] },
                  remove: { allowed: true, reasons: [] },
                  reinstate: { allowed: false, reasons: ['invalid-state'] },
                },
                role: null,
                roleSource: null,
                customRoleId: null,
                customRoleName: null,
                version: 'b'.repeat(64),
                assignments: [],
                removedAt: null,
                state: 'active',
                createdAt: activationAt,
                disabledAt: null,
              },
            ],
            nextCursor: null,
            roleCapabilities: ['owner', 'admin', 'operator', 'auditor'].map(
              (role) => ({ role, capabilities: [] }),
            ),
          },
        })
      }
      if (pathname === `/api/v1/devices/${device.id}/directory`) {
        writes.push(route.request().postDataJSON())
        return route.fulfill({ status: 422, json: {} })
      }
      if (!(await serveAssignedUsers(route, pathname))) await route.fallback()
    })
    await page.goto(`/devices/${device.id}?tab=attributes`)
    const manual = page.getByRole('textbox', { name: 'Directory user name' })
    await expect(manual).toBeVisible()
    const find = page.getByRole('button', { name: 'Find directory user' })
    await manual.fill('manual')
    expect(searches).toEqual([])
    if (maySearch) {
      await find.click()
      const search = page.getByRole('textbox', { name: 'Search directory' })
      await expect(search).toBeVisible()
      expect(searches).toEqual([])
      await search.fill('Unavailable')
      await expect(
        page.getByText(
          'Directory search failed. Enter a user name or try again.',
        ),
      ).toBeVisible()
      await expect(manual).toHaveValue('manual')
      const choice = page.getByRole('button', {
        name: `Search fixture (${userName})`,
      })
      const earlier = page.waitForResponse(
        (response) =>
          new URL(response.url()).searchParams.get('search') === 'Earlier',
      )
      try {
        await search.fill('Earlier')
        await expect.poll(() => searches).toContain('Earlier')
        await search.fill('Search')
        await expect(choice).toBeVisible()
      } finally {
        release()
      }
      await earlier
      await choice.click()
      await expect(manual).toHaveValue(userName)
      expect(searches).toEqual(['Unavailable', 'Earlier', 'Search'])
    } else {
      await expect(find).toHaveCount(0)
      await manual.fill(userName)
    }
    expect(writes).toEqual([])
    await expect(page.getByTestId('device-directory-holder')).toContainText(
      renamedName,
    )
    await page
      .getByRole('button', { name: 'Assign to user', exact: true })
      .click()
    await expect(page.getByTestId('device-directory-error')).toContainText(
      'No single active directory user matches',
    )
    expect(writes).toEqual([{ action: 'assign', userName }])
    await expect(page.getByTestId('device-directory-holder')).toContainText(
      renamedName,
    )
    if (!maySearch) expect(searches).toEqual([])
  })
}

test('Assigned users keeps private search and loaded sort on both returns within one session', async ({
  page,
}) => {
  await installConsole(page, { assignedUsers: true })
  const term = 'Example Directory'
  const reads: unknown[] = []
  let release!: () => void
  const held = new Promise<void>((resolve) => {
    release = resolve
  })
  let holdReturn = false
  await page.route('**/api/v1/directory-users/search', async (route) => {
    const body = route.request().postDataJSON()
    reads.push(body)
    if (holdReturn) await held
    if (body.search === 'unavailable')
      return route.fulfill({ status: 503, json: {} })
    return route.fulfill({
      json: {
        items: body.search === 'missing' ? [] : directoryUsers,
        nextCursor: null,
      },
    })
  })
  await signIn(page)
  await openConsoleTab(page, 'Devices', 'People')
  const search = page.getByRole('searchbox', { name: 'Search users' })
  const users = page.getByRole('table', { name: 'Assigned users' })
  const first = users.getByRole('row').nth(1)
  const open = async () => {
    await users
      .getByRole('row')
      .filter({ hasText: currentPerson.userName })
      .getByRole('link', { name: assignedName })
      .click()
    await expect(page).toHaveURL(
      `${localOrigin}/devices/users/${currentPerson.id}`,
    )
    await expect(
      page.getByRole('heading', { name: renamedName, exact: true }),
    ).toBeVisible()
  }
  await expect(first).toContainText(currentPerson.userName)
  await search.fill('missing')
  await expect(
    page.getByText('No matching assigned users', { exact: true }),
  ).toBeVisible()
  await search.fill('unavailable')
  await expect(
    page.getByText(/Assigned users could not be loaded/u),
  ).toBeVisible()
  await search.fill(term)
  await expect(first).toContainText(currentPerson.userName)
  await open()
  reads.length = 0
  holdReturn = true
  try {
    await page.goBack()
    await expect(search).toHaveValue(term)
    await expect(
      page.getByRole('status', { name: 'Loading assigned users' }),
    ).toBeVisible()
    await expect(users).toHaveCount(0)
  } finally {
    holdReturn = false
    release()
  }
  await expect(first).toContainText(currentPerson.userName)
  expect(reads).toEqual([{ search: term }])
  await users.getByRole('button', { name: 'Current devices' }).click()
  await expect(first).toContainText(earlierPerson.userName)
  for (const back of [false, true]) {
    await open()
    reads.length = 0
    if (back) await page.goBack()
    else
      await page
        .locator('header')
        .filter({
          has: page.getByRole('heading', { name: renamedName, exact: true }),
        })
        .getByRole('link', { name: 'Assigned users', exact: true })
        .click()
    await expect(page).toHaveURL(`${localOrigin}/devices/users`)
    await expect(search).toHaveValue(term)
    await expect(first).toContainText(earlierPerson.userName)
    expect(reads).toEqual([{ search: term }])
    expect(
      await page.evaluate(() =>
        JSON.stringify([history.state, localStorage, sessionStorage]),
      ),
    ).not.toContain(term)
  }

  await page.route('**/api/v1/session/refresh', (route) =>
    route.fulfill({
      json: { session: { ...owner, capabilities: roleCapabilities.owner } },
    }),
  )
  const panel = await openConsoleSessionPanel(page)
  await openConsoleSessionMenu(panel.menu)
  reads.length = 0
  await panel.menu.getByRole('button', { name: 'Refresh session' }).click()
  await expect(search).toHaveValue('')
  await expect(first).toContainText(currentPerson.userName)
  expect(reads).toEqual([{}])
})

test('an auditor follows current and earlier device assignments in both directions', async ({
  page,
}) => {
  await installConsole(page, { assignedUsers: true })
  await signIn(page)
  await openConsoleTab(page, 'Devices', 'People')
  const users = page.getByRole('table', { name: 'Assigned users' })
  await expect(
    users.getByRole('link', { name: assignedName, exact: true }),
  ).toHaveCount(2)
  await users
    .getByRole('row')
    .filter({ hasText: currentPerson.userName })
    .getByRole('link', { name: assignedName, exact: true })
    .click()
  await expect(page).toHaveURL(
    new RegExp(`/devices/users/${currentPerson.id}$`, 'u'),
  )
  await expect(
    page.getByRole('heading', { name: renamedName, exact: true }),
  ).toBeVisible()

  const openDevice = async (table: string, userId: string) => {
    await page
      .getByRole('table', { name: table, exact: true })
      .getByRole('link', { name: device.name, exact: true })
      .click()
    await expect(page).toHaveURL(
      new RegExp(
        `/devices/${device.id}\\?tab=attributes&returnTo=%2Fdevices%2Fusers%2F${userId}$`,
        'u',
      ),
    )
    await expect(page.getByTestId('device-directory-holder')).toBeVisible()
  }
  await openDevice('Current devices', currentPerson.id)
  await expect(page.getByTestId('device-directory-holder')).toContainText(
    renamedName,
  )
  await expect(page.getByTestId('device-directory-detail')).toContainText(
    'Source: enrolment.',
  )
  await expect(
    page.getByRole('button', { name: 'Assign to user' }),
  ).toHaveCount(0)

  await page.getByRole('link', { name: "Show this user's devices" }).click()
  await expect(page).toHaveURL(
    new RegExp(`/devices/users/${currentPerson.id}$`, 'u'),
  )
  await openDevice('Current devices', currentPerson.id)
  const history = page.getByRole('table', {
    name: 'Earlier directory assignments',
  })
  await expect(history).toContainText('Set by an admin')
  await history
    .getByRole('link', {
      name: `${assignedName} (${earlierPerson.userName})`,
      exact: true,
    })
    .click()
  await expect(page).toHaveURL(
    new RegExp(`/devices/users/${earlierPerson.id}$`, 'u'),
  )
  await expect(
    page.getByText('No current device', { exact: true }),
  ).toBeVisible()
  await openDevice('Earlier devices', earlierPerson.id)
})

test('Saved exports sorts the loaded history and keeps details and downloads with the job', async ({
  page,
  context,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await installConsole(page)
  const requester = '33333333-3333-4333-8333-333333333333'
  const recent = {
    id: '11111111-1111-4111-8111-111111111111',
    requestedByUserId: requester,
    model: 'devices',
    rowCount: 10,
    state: 'available',
    createdAt: '2026-11-01T12:00:00.120002Z',
    expiresAt: '2026-11-08T12:00:00.120002Z',
  }
  const earlier = {
    ...recent,
    id: '22222222-2222-4222-8222-222222222222',
    rowCount: 2,
    state: 'expired',
    createdAt: '2026-11-01T12:00:00.120001Z',
    expiresAt: '2026-11-08T12:00:00.120001Z',
  }
  const oldest = {
    ...recent,
    id: '44444444-4444-4444-8444-444444444444',
    model: 'installed-packages',
    rowCount: 6,
    createdAt: '2026-10-31T12:00:00Z',
    expiresAt: '2026-11-07T12:00:00Z',
  }
  const savedJob = {
    id: '55555555-5555-4555-8555-555555555555',
    model: 'devices',
    rowCount: 4,
    sourceAt: '2026-11-02T12:00:00Z',
    createdAt: '2026-11-02T12:15:00Z',
    expiresAt: '2026-11-09T12:15:00Z',
  }
  let items = [recent, earlier, oldest]
  let failHistory = false
  let reads = 0
  await page.route('**/api/v1/exports', (route) => {
    if (route.request().method() === 'POST') {
      expect(route.request().postDataJSON()).toEqual({ model: 'devices' })
      return route.fulfill({ status: 201, json: savedJob })
    }
    expect(route.request().method()).toBe('GET')
    expect(new URL(route.request().url()).search).toBe('')
    reads++
    return failHistory
      ? route.fulfill({ status: 503, json: {} })
      : route.fulfill({ json: { items } })
  })
  await page.route(`**/api/v1/exports/${recent.id}/csv`, (route) => {
    expect(route.request().method()).toBe('GET')
    return route.fulfill({ contentType: 'text/csv', body: 'name\nFixture\n' })
  })
  await signIn(page)
  await openConsoleTab(page, 'Activity', 'Exports')
  await expect(page).toHaveURL(/\/activity\/exports$/u)
  const table = page.getByRole('table', { name: 'Saved export history' })
  const rows = table.locator('tbody tr')
  const expectCreatedOrder = async (items: (typeof recent)[]) => {
    await expect(rows).toHaveCount(items.length)
    for (const [index, item] of items.entries()) {
      const row = rows.nth(index)
      await expect(row).toContainText(item.id)
      await expect(row.locator('time').first()).toHaveAttribute(
        'datetime',
        new Date(item.createdAt).toISOString(),
      )
    }
  }
  await expectCreatedOrder([recent, earlier, oldest])
  await page.evaluate(() => document.fonts.ready.then(() => undefined))
  const firstRow = await rows.first().boundingBox()
  stdout.write(`saved-exports-density ${JSON.stringify(firstRow)}\n`)

  const created = table.getByRole('button', { name: 'Created', exact: true })
  await expect(created).toBeVisible()
  await expect(rows.first()).toBeInViewport({ ratio: 1 })
  const search = page.getByRole('searchbox', { name: 'Search export history' })
  await search.fill(' DEVICES ')
  await expectCreatedOrder([recent, earlier])
  await rows.first().getByText('Identifiers', { exact: true }).click()
  await created.click()
  await expectCreatedOrder([earlier, recent])
  await expect(
    rows.first().getByRole('button', { name: 'JSON' }),
  ).toBeDisabled()
  await expect(rows.first().getByRole('button', { name: 'CSV' })).toBeDisabled()
  const kept = rows.nth(1)
  await context.grantPermissions(['clipboard-read', 'clipboard-write'], {
    origin: localOrigin,
  })
  await kept.getByRole('button', { name: 'Copy export ID' }).click()
  await expect
    .poll(() => page.evaluate(() => navigator.clipboard.readText()))
    .toBe(recent.id)

  const [download] = await Promise.all([
    page.waitForEvent('download'),
    kept.getByRole('button', { name: 'CSV' }).click(),
  ])
  expect(download.suggestedFilename()).toBe(`inventory-export-${recent.id}.csv`)

  const rowCount = table.getByRole('button', { name: 'Rows', exact: true })
  await rowCount.click()
  await expectCreatedOrder([earlier, recent])
  await rowCount.click()
  await expectCreatedOrder([recent, earlier])
  await search.clear()
  const model = table.getByRole('button', { name: 'Model', exact: true })
  await model.click()
  await expectCreatedOrder([recent, earlier, oldest])
  await model.click()
  await expectCreatedOrder([oldest, recent, earlier])
  const expiry = table.getByRole('button', {
    name: 'State and expiry',
    exact: true,
  })
  await expiry.click()
  await expectCreatedOrder([oldest, earlier, recent])

  await page.getByRole('button', { name: 'Create export', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Create export' })
  await expect(
    dialog.getByRole('combobox', { name: 'Read model' }),
  ).toBeVisible()
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
  await expect(dialog).toHaveCount(0)
  await expectCreatedOrder([oldest, earlier, recent])
  expect(reads).toBe(1)

  // Creating starts a history refresh. A failure must not reset the sorted,
  // expanded row while the history is still showing the previous result.
  await search.fill('devices')
  failHistory = true
  await page.getByRole('button', { name: 'Create export', exact: true }).click()
  await dialog
    .getByRole('button', { name: 'Create export', exact: true })
    .click()
  const retry = page.getByRole('button', { name: 'Try again', exact: true })
  await expect(retry).toBeVisible()
  await expectCreatedOrder([earlier, recent])
  await expect(search).toHaveValue('devices')
  await expect(
    rows.last().getByRole('button', { name: 'Copy export ID' }),
  ).toBeVisible()
  await expect(
    page.getByText(/jobs from the last successful read/u),
  ).toBeVisible()

  const savedHistoryItem = {
    ...recent,
    id: savedJob.id,
    rowCount: savedJob.rowCount,
    createdAt: savedJob.createdAt,
    expiresAt: savedJob.expiresAt,
  }
  items = [savedHistoryItem, recent, earlier, oldest]
  failHistory = false
  await retry.click()
  await expectCreatedOrder([earlier, recent, savedHistoryItem])
  await expect(
    rows.nth(1).getByRole('button', { name: 'Copy export ID' }),
  ).toBeVisible()
  await expect(retry).toHaveCount(0)

  await failReadOnReload(page, '**/api/v1/exports', async () => {
    await expect(
      page.getByRole('status', { name: 'Loading export history' }),
    ).toBeVisible()
    await expect(table).toHaveCount(0)
    await expect(page.getByText('No export jobs yet')).toHaveCount(0)
    await search.fill('installed-packages')
  })
  await expect(
    page.getByRole('heading', {
      name: 'The export history could not be loaded',
    }),
  ).toBeVisible()
  await expect(table).toHaveCount(0)
  await expect(page.getByText('No export jobs yet')).toHaveCount(0)
  await retry.click()
  await expectCreatedOrder([oldest])
  await expect(search).toHaveValue('installed-packages')

  items = []
  await page.reload()
  await expect(page.getByText('No export jobs yet')).toBeVisible()
  await expect(table).toHaveCount(0)
})

test('assigned user filters reach a capped CSV on Exports', async ({
  page,
}) => {
  await installConsole(page, { assignedUsers: true })
  const search = 'fixture-search'
  await page.route('**/api/v1/exports', (route) =>
    route.fulfill({ json: { items: [] } }),
  )
  await page.route('**/api/v1/directory-users/search', (route) => {
    if (route.request().headers().accept !== 'text/csv') return route.fallback()
    expect(route.request().method()).toBe('POST')
    expect(route.request().postDataJSON()).toEqual({ search })
    expect(route.request().headers()['x-csrf-token']).toBe(csrf)
    expect(route.request().headers()['brewmdm-export-columns']).toBe(
      'displayName,userName,directoryActive,currentDevices',
    )
    return route.fulfill({
      headers: {
        'content-type': 'text/csv',
        'brewmdm-export-rows': '1',
        'brewmdm-export-capped': 'true',
      },
      body: 'displayName,userName,directoryActive,currentDevices\nFixture,fixture,true,1\n',
    })
  })
  await signIn(page)
  await openConsoleTab(page, 'Devices', 'People')
  await Promise.all([
    page.waitForRequest(
      (request) =>
        request.url().endsWith('/api/v1/directory-users/search') &&
        request.postDataJSON()?.search === search,
    ),
    page.getByRole('searchbox', { name: 'Search users' }).fill(search),
  ])
  await page.getByRole('button', { name: 'Export all matching rows' }).click()
  await expect(page).toHaveURL(/\/activity\/exports$/u)
  await page.getByRole('button', { name: 'Prepare matching CSV' }).click()
  await expect(
    page.getByText('1 row ready to download. Capped:', { exact: false }),
  ).toBeVisible()
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('button', { name: 'Download matching CSV' }).click(),
  ])
  expect(download.suggestedFilename()).toBe('people-matching.csv')
})

test('agent Devices carries Show hidden and the selected columns to matching CSV', async ({
  page,
}) => {
  await installConsole(page)
  await page.route('**/api/v1/exports', (route) =>
    route.fulfill({ json: { items: [] } }),
  )
  await page.route(
    (url) => url.pathname === '/api/v1/devices',
    (route) => {
      const request = route.request()
      const query = new URL(request.url()).searchParams
      if (request.headers().accept !== 'text/csv') {
        expect(query.has('showHidden')).toBe(false)
        return route.fallback()
      }
      expect(query.get('showHidden')).toBe('1')
      expect(query.get('status')).toBe('active')
      expect(query.has('cursor')).toBe(false)
      expect(request.headers()['x-csrf-token']).toBe(csrf)
      expect(request.headers()['brewmdm-export-columns']).toBe('name')
      return route.fulfill({
        headers: {
          'content-type': 'text/csv',
          'brewmdm-export-rows': '2',
          'brewmdm-export-capped': 'false',
        },
        body: 'name\nFixture current device\nFixture inactive device\n',
      })
    },
  )
  await signIn(page)
  await page.goto('/devices?status=active&columns=name&showHidden=1')
  await page
    .locator('summary')
    .filter({ hasText: /^More actions$/u })
    .click()
  await expect(
    page.getByRole('checkbox', { name: /^Show hidden/ }),
  ).toBeChecked()
  await page
    .locator('summary')
    .filter({ hasText: /^Export$/u })
    .click()
  await page.getByRole('button', { name: 'Export all matching rows' }).click()
  await expect(page).toHaveURL(/\/activity\/exports$/u)
  await page.getByRole('button', { name: 'Prepare matching CSV' }).click()
  await expect(
    page.getByRole('status').filter({ hasText: '2 rows ready to download.' }),
  ).toContainText('Not capped.')
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('button', { name: 'Download matching CSV' }).click(),
  ])
  expect(download.suggestedFilename()).toBe('devices-matching.csv')
})

for (const colorScheme of ['light', 'dark'] as const) {
  test(`shared navigation focus and Help surface stay distinct (${colorScheme})`, async ({
    page,
  }) => {
    await page.emulateMedia({ colorScheme, reducedMotion: 'reduce' })
    await installConsole(page, { signedInOwner: true })
    await page.goto('/')
    await expect(page.locator('html')).toHaveAttribute(
      'data-theme',
      colorScheme,
    )

    const { menu } = await openConsoleSessionPanel(page)
    await openConsoleSessionMenu(menu)
    const refresh = menu.getByRole('button', { name: 'Refresh session' })
    await refresh.press('Tab')
    await page.keyboard.press('Shift+Tab')
    await expect(refresh).toBeFocused()
    await expect
      .soft(refresh, 'Refresh session has a visible keyboard focus outline')
      .toHaveCSS('outline-style', 'solid')

    await openConsoleSection(page, 'Devices')
    await page.getByRole('button', { name: 'Help', exact: true }).click()
    const help = page.getByRole('dialog', { name: 'Help', exact: true })
    await expect(
      help.getByRole('link', { name: 'API reference' }),
    ).toBeVisible()
    const { boundary, distinct, text } = await help.evaluate((element) => {
      const canvas = document.createElement('canvas')
      canvas.width = canvas.height = 1
      const context = canvas.getContext('2d')!
      const luminance = (...colours: string[]) => {
        context.clearRect(0, 0, 1, 1)
        for (const colour of colours) {
          context.fillStyle = colour
          context.fillRect(0, 0, 1, 1)
        }
        const [r, g, b] = context.getImageData(0, 0, 1, 1).data
        const linear = (channel: number) => {
          const v = channel / 255
          return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4
        }
        return 0.2126 * linear(r!) + 0.7152 * linear(g!) + 0.0722 * linear(b!)
      }
      const ratio = (a: number, b: number) =>
        (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05)
      const style = getComputedStyle(element)
      const workspace = getComputedStyle(document.body).backgroundColor
      const fill = luminance(workspace, style.backgroundColor)
      // Select the painted perimeter: no offset or blur, but positive spread.
      // Commas inside the browser's colour functions are not shadow separators.
      const edge = style.boxShadow
        .split(/,\s*(?![^()]*\))/u)
        .map(
          (shadow) => /^(.*?) 0px 0px 0px [1-9][0-9.]*px$/u.exec(shadow)?.[1],
        )
        .find(Boolean)
      const outside = luminance(workspace)
      const perimeter = edge ? luminance(workspace, edge) : outside
      return {
        boundary: Math.min(ratio(perimeter, outside), ratio(perimeter, fill)),
        distinct: fill !== outside,
        text: ratio(
          luminance(workspace, style.backgroundColor, style.color),
          fill,
        ),
      }
    })
    expect(boundary, 'Help popover edge contrast').toBeGreaterThanOrEqual(3)
    expect(distinct, 'Help popover fill differs from the workspace').toBe(true)
    expect(text, 'Help popover text contrast').toBeGreaterThanOrEqual(4.5)
  })
}

test('elevated access aligns with the sidebar session inset', async ({
  page,
}) => {
  await installConsole(page)
  let elevatedUntil: string | null = new Date(
    Date.now() + 300_000,
  ).toISOString()
  let endRefused = true
  const elevation = () => ({
    method: 'identity-provider',
    elevatedUntil,
    windowSeconds: 300,
  })
  await page.route('**/api/v1/session/step-up', async (route) => {
    if (route.request().method() !== 'GET') return route.fallback()
    return route.fulfill({ json: elevation() })
  })
  await page.route('**/api/v1/session/step-up/end', (route) => {
    if (route.request().method() !== 'POST') return route.fallback()
    if (endRefused) return route.fulfill({ status: 503 })
    elevatedUntil = null
    return route.fulfill({ json: elevation() })
  })
  await signIn(page)

  for (const [width, appearance] of [
    [1440, 'Light'],
    [390, 'Dark'],
  ] as const) {
    await page.setViewportSize({ width, height: 1000 })
    const panel = await openConsoleSessionPanel(page)
    // The drawer remounts the session panel. Choose appearance after opening
    // it so the mounted control, not a test-only DOM edit, sets the palette.
    await openConsoleSessionMenu(panel.menu)
    await panel.menu
      .getByRole('group', { name: 'Appearance preference' })
      .getByRole('button', { name: appearance, exact: true })
      .click()
    const root = page.locator('html')
    await expect(root).toHaveAttribute('data-theme', appearance.toLowerCase())
    await panel.menu.locator('summary').click()
    const failureColour = await failureTokenColour(page)
    const sidebar =
      width === 390
        ? page.getByRole('dialog', { name: 'BrewMDM navigation' })
        : page.getByRole('complementary')
    const indicator = sidebar.getByRole('region', { name: 'Elevated access' })
    const items = [
      indicator.getByText('Elevated access', { exact: true }),
      indicator.getByRole('timer'),
      indicator.getByRole('button', { name: 'End now', exact: true }),
    ]
    const identity = panel.menu.locator('.session-menu__identity')
    await expect
      .configure({ soft: true })
      .poll(
        async () => {
          const [inset, ...boxes] = await Promise.all([
            identity.boundingBox(),
            ...items.map((item) => item.boundingBox()),
          ])
          if (!inset) return null
          const right = inset.x + inset.width
          return boxes.map((box) =>
            box
              ? Math.round(
                  Math.max(
                    Math.abs(box.x - inset.x),
                    box.x + box.width - right,
                  ),
                )
              : null,
          )
        },
        {
          message: `Elevated access label, timer and action fit the session inset at ${width}px`,
        },
      )
      .toEqual([0, 0, 0])
    const endButton = indicator.getByRole('button', { name: 'End now' })
    await endButton.click()
    const alert = indicator.getByRole('alert')
    await expect(alert).toHaveText(
      'Elevated access could not be ended. Try again.',
    )
    await expect(alert).toHaveCSS('color', failureColour)
    await expect(indicator.getByRole('timer')).toBeVisible()
    await expect(endButton).toBeEnabled()
    if (width === 390) {
      endRefused = false
      await endButton.click()
      await expect(indicator).toBeHidden()
      await expect(panel.menu).toBeVisible()
    }
    await panel.close()
  }
})

test('a refused organisation sign-in returns to a generic console page', async ({
  page,
  context,
}) => {
  // Only the session read is stubbed in the browser. The actual OIDC entry and
  // callback requests reach the loopback wire fixture.
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({ json: anonymous }),
  )
  await gotoWithoutShell(page, '/devices')
  const signIn = page.getByRole('button', {
    name: 'Sign in with organisation account',
  })
  const callback = page.waitForResponse((response) => {
    const url = new URL(response.url())
    return (
      url.origin === localOrigin &&
      url.pathname === '/api/v1/auth/oidc/callback' &&
      response.request().isNavigationRequest()
    )
  })
  await signIn.click()
  expect((await callback).status()).toBe(303)
  await expect(page).toHaveURL(`${localOrigin}/sign-in/error`)
  await expect(
    page.getByRole('heading', { name: 'Could not sign in' }),
  ).toBeVisible()
  await expect(page.getByRole('main')).toContainText(
    'contact your administrator',
  )
  await expect(page.getByRole('main')).not.toContainText(
    /fixture-(state|code|fragment)|\/devices|assignment|authentication-unavailable/i,
  )
  expect(
    (await context.cookies()).some((cookie) =>
      /^__Host-brewmdm-(oidc-correlation|session|csrf)$/.test(cookie.name),
    ),
  ).toBe(false)
  expect(
    await page.evaluate(() =>
      sessionStorage.getItem('brewmdm.sign-in.return-to'),
    ),
  ).toBeNull()

  const back = page.getByRole('link', { name: 'Return to sign-in' })
  await expect(back).toHaveAttribute('href', '/')
  await back.click()
  await expect(page).toHaveURL(`${localOrigin}/`)
  await expect(signIn).toBeVisible()
})

test('an operator signs in from the root URL, signs out normally, and resumes a deep link safely', async ({
  page,
}) => {
  let logouts = 0
  await installConsole(page, { authentication: true })
  page.on('request', (request) => {
    if (
      request.method() === 'POST' &&
      new URL(request.url()).pathname === '/api/v1/session/logout'
    )
      logouts++
  })

  await signIn(page)
  const panel = await openConsoleSessionPanel(page)
  await expect(panel.menu).toContainText('Owner')
  await openConsoleSessionMenu(panel.menu)
  await panel.menu
    .getByRole('button', { name: 'Sign out', exact: true })
    .click()

  const signInButton = page.getByRole('button', {
    name: 'Sign in with organisation account',
  })
  await expect(signInButton).toBeVisible()
  await expect(
    page.getByRole('status').filter({ hasText: 'You are signed out.' }),
  ).toBeVisible()
  expect(logouts).toBe(1)

  await gotoWithoutShell(page, '/access?tab=authentication')
  await expect(signInButton).toBeVisible()
  await signInButton.click()
  await expect(page).toHaveURL(`${localOrigin}/settings/authentication`)
  await expect(
    page.getByRole('heading', { name: 'Single sign-on' }),
  ).toBeVisible()
  await expect(
    page.getByText(
      'The deployment sets this connection. It cannot be changed here.',
    ),
  ).toBeVisible()
  await expect(
    page.getByRole('heading', { name: 'Recovery address' }),
  ).toHaveCount(0)

  const authentication = page.getByRole('navigation', {
    name: 'Authentication tasks',
  })
  await authentication.getByRole('link', { name: 'Who may sign in' }).click()
  await expect(page).toHaveURL(/settings\/authentication#identity-admission$/u)
  await expect(
    page
      .locator('#identity-admission')
      .getByRole('heading', { name: 'Who may sign in' }),
  ).toBeVisible()
  await expect(
    authentication.getByRole('link', { name: 'Directory provisioning' }),
  ).toHaveCount(0)

  const secondPanel = await openConsoleSessionPanel(page)
  await openConsoleSessionMenu(secondPanel.menu)
  await secondPanel.menu
    .getByRole('button', { name: 'Sign out', exact: true })
    .click()
  await expect(signInButton).toBeVisible()
  expect(logouts).toBe(2)

  // A non-console path is never resumed after sign-in; the operator lands on root.
  await gotoWithoutShell(page, '/not-a-console-route')
  await expect(signInButton).toBeVisible()
  await signInButton.click()
  await expect(page).toHaveURL(`${localOrigin}/`)
  await expect(page).toHaveTitle('Dashboard - BrewMDM')
})

test.describe('Signed-out standalone appearance', () => {
  // Only the saved, browser-local preference crosses the document boundary.
  // Playwright creates a fresh context for each route, with no session cookies.
  test.use({
    colorScheme: 'light',
    storageState: {
      cookies: [],
      origins: [
        {
          origin: localOrigin,
          localStorage: [{ name: 'brewmdm.appearance', value: 'dark' }],
        },
      ],
    },
  })

  for (const { path, heading, action } of [
    { path: '/enrol', heading: 'Enrol your Mac', action: 'Sign in' },
    {
      path: '/sign-in/error',
      heading: 'Could not sign in',
      action: 'Return to sign-in',
    },
  ]) {
    test(path, async ({ page, context }) => {
      await page.route('**/api/v1/user-enrolment', (route) =>
        route.fulfill({
          json: {
            schemaVersion: 1,
            open: true,
            organisation: {},
            signedIn: false,
            expiresAt: null,
            profile: { offered: false, issued: false },
            agent: { offered: false, issued: false },
            agentVersion: null,
          },
        }),
      )
      await page.route('**/api/v1/session', (route) =>
        route.fulfill({ json: anonymous }),
      )
      expect(await context.cookies()).toEqual([])

      const root = page.locator('html')
      const link = page.getByRole('link', { name: action, exact: true })
      const canvas = page.locator('body')
      const readCanvas = () =>
        canvas.evaluate((body) => getComputedStyle(body).backgroundColor)
      const openDocument = async () => {
        await gotoWithoutShell(page, path)
        await expect(page).toHaveURL(`${localOrigin}${path}`)
        await expect(
          page.getByRole('heading', { name: heading, exact: true }),
        ).toBeVisible()
        await expect(link).toBeVisible()
      }
      const saveAppearance = (preference: 'light' | 'system') =>
        page.evaluate(
          (value) => localStorage.setItem('brewmdm.appearance', value),
          preference,
        )

      const dark =
        await test.step('explicit Dark overrides a light browser', async () => {
          await openDocument()
          await expect(root).toHaveCSS('color-scheme', 'dark')
          return readCanvas()
        })
      const light =
        await test.step('explicit Light overrides a dark browser', async () => {
          await saveAppearance('light')
          await page.emulateMedia({ colorScheme: 'dark' })
          await openDocument()
          await expect(root).toHaveCSS('color-scheme', 'light')
          const colour = await readCanvas()
          expect(colour).not.toBe(dark)
          return colour
        })
      await test.step('System follows a dark browser and its change to light', async () => {
        await saveAppearance('system')
        await openDocument()
        await expect(root).toHaveCSS('color-scheme', 'dark')
        expect(await readCanvas()).toBe(dark)
        await page.emulateMedia({ colorScheme: 'light' })
        await expect(root).toHaveCSS('color-scheme', 'light')
        expect(await readCanvas()).toBe(light)
      })
      if (path === '/sign-in/error') {
        await test.step('Return to sign-in opens the real signed-out landing page', async () => {
          await link.click()
          await expect(page).toHaveURL(`${localOrigin}/`)
          await expect(
            page.getByRole('button', {
              name: 'Sign in with organisation account',
            }),
          ).toBeVisible()
        })
      }
      expect(await context.cookies()).toEqual([])
    })
  }
})

for (const theme of ['light', 'dark'] as const) {
  test(`the first Owner opens Apple push setup and reads separate readiness states (${theme})`, async ({
    page,
  }) => {
    await page.emulateMedia({ colorScheme: theme })
    await installConsole(page, { applePushSetup: true })
    // All connector states are fixture reads; no Apple or signing service is called.
    const readAt = '2026-08-08T10:00:00Z'
    let pushState: 'first-run' | 'unavailable' | 'configured' = 'first-run'
    await page.route('**/api/v1/mdm/onboarding/status', (route) => {
      expect(route.request().method()).toBe('GET')
      if (pushState === 'unavailable')
        return route.fulfill({ status: 503, json: { error: 'unavailable' } })
      const configured = pushState === 'configured'
      return route.fulfill({
        json: {
          readAt,
          certificate: configured
            ? {
                status: 'active',
                topic:
                  'com.apple.mgmt.External.11111111-1111-4111-8111-111111111111',
                expiresAt: '2099-01-02T03:04:05Z',
                accountHint: 'Fixture certificate',
              }
            : null,
          pending: false,
          readiness: {
            assetOriginConfigured: true,
            hostedAssetKeyLoaded: configured,
            scepAuthorityReady: true,
            signingCredentialAvailable: configured,
            pushCredentialReady: configured,
          },
        },
      })
    })
    await page.route('**/api/v1/mdm/ade/token-status', (route) => {
      expect(route.request().method()).toBe('GET')
      return route.fulfill({ json: { asOf: readAt, token: null } })
    })
    await page.route(
      (url) => url.pathname === '/api/v1/mdm/ade-devices',
      (route) => {
        expect(route.request().method()).toBe('GET')
        const filtered =
          new URL(route.request().url()).searchParams.get('view') === 'filtered'
        return route.fulfill({
          json: {
            status: 'no-token',
            asOf: readAt,
            sync: { status: 'unknown', startedAt: null, completedAt: null },
            devices: [],
            nextCursor: null,
            ...(filtered ? { fleetNoProfileCount: null } : {}),
          },
        })
      },
    )

    await signIn(page)
    await openConsoleTab(page, 'Settings', 'Setup')
    await expect(page).toHaveURL(/\/settings$/u)
    await expect(page.locator('html')).toHaveCSS('color-scheme', theme)
    const finder = page.getByRole('searchbox', { name: 'Find a setting' })
    await finder.fill('push certificate')
    await page.getByRole('button', { name: 'Find', exact: true }).click()
    await expect(
      page.getByRole('row').filter({ hasText: 'Push certificate' }),
    ).toBeVisible()
    await page.getByRole('link', { name: 'Back to Setup', exact: true }).click()
    await expect(finder).toHaveValue('push certificate')
    const table = page.getByRole('table', { name: 'Connector status' })
    const connector = table
      .getByRole('row')
      .filter({ hasText: 'Apple push certificate' })
    await expect(
      connector.getByText('Not configured', { exact: true }),
    ).toBeVisible()
    await connector
      .getByRole('link', { name: 'Set up push certificate' })
      .click()
    await expect(page).toHaveURL(/\/settings\/mdm-onboarding$/u)
    await expect(
      page.getByRole('heading', { name: 'Apple MDM setup' }),
    ).toBeVisible()
    for (const [label, value] of [
      ['Asset origin (deployment)', 'Configured'],
      ['Hosted credential asset key (deployment)', 'Not loaded'],
      ['SCEP issuing authority (deployment)', 'Ready'],
      ['Customer signing credential (deployment)', 'Missing or unavailable'],
      ['Active push credential (this instance)', 'Not ready'],
    ] as const) {
      const definition = page
        .getByText(label, { exact: true })
        .locator('xpath=following-sibling::dd[1]')
      await expect(
        definition.filter({ hasText: new RegExp(`^${value}$`, 'u') }),
      ).toBeVisible()
    }
    await expect(
      page.getByText('No certificate metadata recorded.'),
    ).toBeVisible()

    pushState = 'unavailable'
    await page.getByRole('link', { name: 'Back to Setup', exact: true }).click()
    await expect(page).toHaveURL(
      /\/settings\?q=push\+certificate#connector-push-certificate$/u,
    )
    await expect(finder).toHaveValue('push certificate')
    await expect(connector).toBeInViewport()
    await expect(
      connector.getByText('Unavailable', { exact: true }),
    ).toBeVisible()
    const retry = connector.getByRole('button', { name: 'Retry status read' })
    await expect(retry).toBeVisible()
    pushState = 'configured'
    await retry.click()
    await expect(
      connector.getByText('Configured', { exact: true }),
    ).toBeVisible()
    await expect(retry).toHaveCount(0)

    const ade = table.getByRole('row').filter({ hasText: 'ADE server token' })
    await expect(ade.getByText('Not configured', { exact: true })).toBeVisible()
    await expect(ade.getByText(/host administrator/u)).toBeVisible()
    await expect(
      ade.getByRole('link', { name: 'Read setup guide' }),
    ).toBeVisible()
    await expect(
      ade.getByRole('link', { name: /renew|upload|connect/iu }),
    ).toHaveCount(0)
    await expect(ade.getByRole('button')).toHaveCount(0)
    await ade
      .getByRole('link', { name: 'Open automated enrolment status' })
      .click()
    await expect(page).toHaveURL(/\/devices\/enrolment\/automated$/u)
    await expect(
      page.getByText(/No ADE credential is registered/u),
    ).toBeVisible()
    await expect(
      page.getByRole('link', { name: 'ADE token setup instructions' }),
    ).toHaveAttribute(
      'href',
      /\/guide\/self-hosting\/apple\/#automated-device-enrolment-the-service-and-its-token$/u,
    )
    await page.getByRole('link', { name: 'Back to Setup', exact: true }).click()
    await expect(page).toHaveURL(
      /\/settings\?q=push\+certificate#connector-ade-token$/u,
    )
    await expect(ade).toBeInViewport()
  })
}

for (const theme of ['light', 'dark'] as const) {
  test(`Settings Setup keeps connector action text in view at desktop width (${theme})`, async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.emulateMedia({ colorScheme: theme })
    await installConsole(page, { signedInOwner: true })
    // All connector states are fixture reads; no Apple or signing service is called.
    const readAt = '2026-08-08T10:00:00Z'
    for (const [endpoint, json] of Object.entries({
      '/api/v1/oidc/connection': {
        connection: {
          issuer: 'https://issuer.example.test',
          clientId: 'brewmdm-console',
          redirectUri: 'https://console.example.test/api/v1/auth/oidc/callback',
          jitEnabled: false,
          revision: 1,
          secretReferenceConfigured: true,
        },
      },
      '/api/v1/mdm/service-certificates': {
        format: 'brewmdm.mdm-service-certificates.v1',
        configurations: [],
      },
      '/api/v1/policy/signing-key': {
        format: 'brewmdm.policy-signing-key.v1',
        keys: [
          {
            epoch: 1,
            fingerprint: 'a'.repeat(64),
            state: 'active',
            createdAt: '2026-12-01T09:00:00Z',
            opens: true,
            macs: 3,
          },
        ],
        macsAbleToMove: 0,
      },
      '/api/v1/mdm/enrolment-issuer': {
        format: 'brewmdm.mdm-enrolment-issuer.v1',
        newIdentities: { scep: 'built-in', acme: 'built-in' },
        expiryWarningDays: 30,
        chainWarnings: [],
      },
      '/api/v1/notifications/sinks': { items: [] },
      '/api/v1/mdm/ade/token-status': { asOf: readAt, token: null },
      '/api/v1/mdm/onboarding/status': {
        readAt,
        certificate: null,
        pending: false,
        readiness: {
          assetOriginConfigured: true,
          hostedAssetKeyLoaded: false,
          scepAuthorityReady: true,
          signingCredentialAvailable: false,
          pushCredentialReady: false,
        },
      },
      '/api/v1/mdm/apps-catalogue/locations': { asOf: readAt, locations: [] },
    })) {
      await page.route(
        (url) => url.pathname === endpoint,
        (route) => {
          expect(route.request().method()).toBe('GET')
          return route.fulfill({ json })
        },
      )
    }

    await page.goto('/')
    await openConsoleTab(page, 'Settings', 'Setup')
    await expect(page).toHaveURL(/\/settings$/u)
    await expect(page.locator('html')).toHaveCSS('color-scheme', theme)
    const table = page.getByRole('table', { name: 'Connector status' })
    const actionColumn = await table
      .getByRole('columnheader', { name: 'Action', exact: true })
      .evaluate((header) => (header as HTMLTableCellElement).cellIndex + 1)
    const actionCells = table.locator(`tbody td:nth-child(${actionColumn})`)
    for (const name of [
      'Set up push certificate',
      'Open identity provider',
      'Set up service certificates',
      'Open enrolment identity issuer',
      'Set up notification destinations',
      'Open automated enrolment status',
      'Set up Apps and Books',
    ]) {
      await expect(
        actionCells.getByRole('link', { name, exact: true }),
      ).toBeVisible()
    }
    await page.evaluate(async () => {
      await document.fonts.ready
    })
    const measurements = await actionCells
      .getByRole('link')
      .evaluateAll((actions) =>
        actions.map((link) => {
          const scroller = link.closest<HTMLElement>(
            '[data-slot="table-container"]',
          )!
          const frame = scroller.getBoundingClientRect()
          const cell = link.closest('td')!.getBoundingClientRect()
          const left = Math.max(0, cell.left, frame.left + scroller.clientLeft)
          const right = Math.min(
            document.documentElement.clientWidth,
            cell.right,
            frame.left + scroller.clientLeft + scroller.clientWidth,
          )
          const range = document.createRange()
          range.selectNodeContents(link)
          const lines = Array.from(range.getClientRects()).filter(
            ({ width, height }) => width > 0 && height > 0,
          )
          return {
            label: link.textContent,
            scrollLeft: scroller.scrollLeft,
            wholeLines:
              lines.length > 0 &&
              lines.every((line) => line.left >= left && line.right <= right),
          }
        }),
      )
    stdout.write(
      `setup-connector-width ${JSON.stringify({ theme, ...page.viewportSize(), links: measurements.length, clipped: measurements.filter(({ wholeLines }) => !wholeLines).length })}\n`,
    )
    expect(await page.evaluate(() => window.scrollX)).toBe(0)
    expect(
      measurements.filter(
        ({ scrollLeft, wholeLines }) => scrollLeft !== 0 || !wholeLines,
      ),
    ).toEqual([])
  })
}

for (const theme of ['light', 'dark'] as const) {
  test(`a fresh tenant starts from the Dashboard's next required step and returns to it (${theme})`, async ({
    page,
  }) => {
    await page.emulateMedia({ colorScheme: theme })
    await installConsole(page, { applePushSetup: true })
    // Fixture reads only; no Apple or signing service is called.
    let configured = false
    await page.route('**/api/v1/mdm/onboarding/status', (route) =>
      route.fulfill({
        json: {
          readAt: '2026-08-08T10:00:00Z',
          certificate: configured
            ? {
                status: 'active',
                topic:
                  'com.apple.mgmt.External.11111111-1111-4111-8111-111111111111',
                expiresAt: '2099-01-02T03:04:05Z',
                accountHint: 'Fixture certificate',
              }
            : null,
          pending: false,
          readiness: {
            assetOriginConfigured: true,
            hostedAssetKeyLoaded: configured,
            scepAuthorityReady: true,
            signingCredentialAvailable: configured,
            pushCredentialReady: configured,
          },
        },
      }),
    )

    await signIn(page)
    await expect(page.locator('html')).toHaveCSS('color-scheme', theme)
    const content = page.locator('#console-content')
    const setup = content.getByRole('heading', {
      name: 'Set up BrewMDM',
      exact: true,
    })
    await expect(setup).toBeVisible()
    await expect(
      content
        .getByRole('listitem')
        .filter({ hasText: 'Apple push certificate' })
        .getByText('Next required step', { exact: true }),
    ).toBeVisible()
    // The first actionable row is in view on the first paint.
    const next = content.getByRole('link', { name: 'Set up push certificate' })
    await expect(next).toBeInViewport()
    await next.click()
    await expect(page).toHaveURL(/\/settings\/mdm-onboarding$/u)
    await expect(
      page.getByRole('heading', { name: 'Apple MDM setup' }),
    ).toBeVisible()

    // Returning to the Dashboard with the step still open keeps it leading.
    await openConsoleSection(page, 'Home')
    await expect(page).toHaveURL(/\/$/u)
    await expect(setup).toBeVisible()

    // Once commissioning is complete the Setup card gives way to the findings.
    configured = true
    await page.reload()
    await expect(
      content.getByRole('heading', { name: 'Fleet health', exact: true }),
    ).toBeVisible()
    await expect(setup).toHaveCount(0)
  })
}

for (const [mode, hasClaims] of [
  ['pre-authorisation-required', true],
  ['pre-authorisation-required', false],
  ['interactive', true],
  ['pre-authorisation-unavailable', false],
  ['unrecognised', false],
] as const) {
  const queue = hasClaims ? 'existing claims' : 'empty queue'
  test(`Mac agent setup gives the Owner the supported path (${mode}, ${queue})`, async ({
    page,
  }) => {
    await installConsole(page, { applePushSetup: true })
    await page.route(/\/api\/v1\/device-enrollment\/claims(\?|$)/u, (route) => {
      expect(route.request().method()).toBe('GET')
      expect(route.request().headers()['x-csrf-token']).toBe(csrf)
      return route.fulfill({
        headers: { 'BrewMDM-Agent-Enrolment-Mode': mode },
        json: {
          items: hasClaims
            ? [
                {
                  claimId: '11111111-1111-4111-8111-111111111111',
                  keyFingerprint: 'fixture-fingerprint',
                  proposedDeviceName: 'Existing lab Mac',
                  proposedPlacement: null,
                  state: 'proof-verified',
                  refusalReason: null,
                  refusedAt: null,
                  createdAt: '2026-08-08T10:00:00Z',
                  expiresAt: '2099-08-08T10:00:00Z',
                },
              ]
            : [],
          nextCursor: null,
        },
      })
    })
    await page.route(
      '**/api/v1/device-enrollment/preauthorizations',
      (route) => {
        expect(route.request().method()).toBe('GET')
        return route.fulfill({
          json: {
            schemaVersion: 1,
            items: [],
            total: 0,
            nextAuthorizationId: null,
          },
        })
      },
    )
    await signIn(page)
    await openConsoleTab(page, 'Devices', 'Add devices')
    const content = page.locator('#console-content')
    const agentRequests = content.getByRole('link', {
      name: 'Agent enrolment requests',
      exact: true,
    })
    await agentRequests.click()
    const setup = content.getByRole('region', {
      name: 'Enrol a Mac with the agent',
    })
    if (hasClaims) {
      const existing = setup.getByRole('row', { name: /Existing lab Mac/u })
      await expect(existing).toBeVisible()
      await existing.getByRole('checkbox').check()
      await expect(
        setup.getByRole('button', { name: 'Reject claims' }),
      ).toBeEnabled()
    } else {
      await expect(setup.getByText('No enrolment claims yet')).toBeVisible()
      await expect(
        setup.getByText(/first secure connection creates/u),
      ).toHaveCount(0)
    }
    const waiting = setup.getByRole('heading', { name: 'Waiting for approval' })
    if (mode === 'interactive') {
      await expect(waiting).toBeVisible()
      await expect(setup.getByText(/Approve the claim below/u)).toBeVisible()
      return
    }
    await expect(
      waiting,
      'Do not direct a new Mac to the approval queue',
    ).toHaveCount(0)
    await expect(agentRequests).not.toHaveAccessibleDescription(
      /waits for approval/iu,
    )
    await expect(setup.getByText(/Approve the claim below/u)).toHaveCount(0)
    const preauthorisations = setup.getByRole('link', {
      name: 'Pre-authorisations',
      exact: true,
    })
    if (mode === 'pre-authorisation-required') {
      await expect(
        setup.getByText(
          /separate agent address.*does not accept interactive enrolment claims/u,
        ),
      ).toBeVisible()
      await expect(
        setup.getByText(/protected provisioning file/u),
      ).toBeVisible()
      await preauthorisations.click()
      await expect(page).toHaveURL(
        `${localOrigin}/devices/enrolment/pre-authorisations`,
      )
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        'Pre-authorisations',
      )
      await expect(
        content.getByRole('table', { name: 'Authorisations, newest first' }),
      ).toBeVisible()
      await page.getByRole('link', { name: 'Back to Add a device' }).click()
      await expect(setup).toBeVisible()
      await expect(
        content.getByRole('link', { name: 'Already in use' }),
      ).toHaveAttribute('aria-current', 'true')
    } else {
      await expect(preauthorisations).toHaveCount(0)
      await expect(
        setup.getByText(
          mode === 'pre-authorisation-unavailable'
            ? /pre-authorisations are not available/u
            : /cannot confirm how this deployment/u,
        ),
      ).toBeVisible()
    }
  })
}

test('Mac agent setup and Pre-authorisations stay out of a non-Owner session', async ({
  page,
}) => {
  await installConsole(page, { inventoryOperator: true })
  await page.route('**/api/v1/mdm/enrolments', (route) =>
    route.fulfill({ json: { enrolments: [], nextCursor: null } }),
  )
  const ownerReads: string[] = []
  await page.route(
    /\/api\/v1\/device-enrollment\/(claims|preauthorizations)(\?|$)/u,
    (route) => {
      ownerReads.push(new URL(route.request().url()).pathname)
      return route.fulfill({ status: 403 })
    },
  )
  await signIn(page)
  await openConsoleSection(page, 'Devices')
  const nav = page.getByRole('navigation', {
    name: 'Devices navigation',
    exact: true,
  })
  for (const label of ['Add devices', 'Pre-authorisations'])
    await expect(
      nav.getByRole('link', { name: label, exact: true }),
    ).toHaveCount(0)
  await nav.getByRole('button', { name: 'All devices pages' }).click()
  await expect(
    nav.getByRole('link', { name: 'MDM-only enrolments' }),
  ).toBeVisible()
  for (const path of [
    '/devices/enrolment?platform=mac&method=agent',
    '/devices/enrolment/pre-authorisations',
  ]) {
    await page.goto(path)
    await expect(page).toHaveURL(`${localOrigin}/devices/enrolment/mdm`)
    await expect(
      page.getByRole('heading', { name: 'MDM-only enrolments', exact: true }),
    ).toBeVisible()
  }
  // Fleet readers still need Automated when they cannot open the picker for a new device.
  await page.setViewportSize({ width: 390, height: 844 })
  const picker = nav.getByRole('button')
  await expect(picker).toHaveText('DevicesMDM-only enrolments')
  await picker.click()
  for (const name of ['Add devices', 'Pre-authorisations'])
    await expect(page.getByRole('menuitem', { name, exact: true })).toHaveCount(
      0,
    )
  await page.getByRole('menuitem', { name: 'Automated', exact: true }).click()
  await expect(page).toHaveURL(`${localOrigin}/devices/enrolment/automated`)
  await expect(
    page.getByRole('table', { name: 'ADE device records' }),
  ).toBeVisible()
  await expect(
    page.getByRole('link', { name: 'Back to Add a device' }),
  ).toHaveCount(0)
  expect(ownerReads).toEqual([])
})

test('Mac enrolment handoff keeps the platform and copies only the sign-in address', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      headers: { 'Set-Cookie': csrfCookie },
      json: {
        ...owner,
        capabilities: [
          ...owner.capabilities,
          'device.approve',
          'mdm.enrolment-links.manage',
        ],
      },
    }),
  )
  const writes: string[] = []
  await page.route('**/api/v1/mdm/enrolment-links*', (route) => {
    if (route.request().method() !== 'GET')
      writes.push(route.request().method())
    return route.fulfill({
      json: { items: [], next: null, observedAt: activationAt },
    })
  })
  await page.setViewportSize({ width: 360, height: 800 })
  await page.goto('/devices/enrolment')
  const content = page.locator('#console-content')
  await content
    .getByRole('link', { name: 'Already in use', exact: true })
    .click()
  await content.getByRole('link', { name: 'Mac', exact: true }).click()
  const copy = content.getByRole('button', { name: 'Copy address' })
  await expect(copy).toBeInViewport({ ratio: 1 })
  await page.evaluate(() => {
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: {
        writeText: async () => {
          throw new Error('Denied')
        },
      },
    })
  })
  await copy.click()
  await expect(
    content.getByText(localOrigin + '/enrol', { exact: true }),
  ).toBeVisible()
  const values: string[] = []
  await page.exposeFunction('captureAddress', (value: string) =>
    values.push(value),
  )
  await page.evaluate(() => {
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: Reflect.get(window, 'captureAddress') },
    })
  })
  await copy.click()
  await expect(
    content.getByText('Address copied.', { exact: true }),
  ).toBeVisible()
  expect(values).toEqual([localOrigin + '/enrol'])
  await content
    .getByRole('link', { name: 'Enrolment links', exact: true })
    .click()
  await expect(content.getByRole('combobox', { name: 'Platform' })).toHaveValue(
    'macOS',
  )
  await page.reload()
  await expect(content.getByRole('combobox', { name: 'Platform' })).toHaveValue(
    'macOS',
  )
  await page.getByRole('link', { name: 'Back to Add a device' }).click()
  await expect(copy).toBeInViewport({ ratio: 1 })
  await content
    .getByRole('link', { name: 'iPhone or iPad', exact: true })
    .click()
  await content
    .getByRole('link', { name: 'Enrolment links', exact: true })
    .click()
  await expect(content.getByRole('combobox', { name: 'Platform' })).toHaveValue(
    'iOS',
  )
  expect(writes).toEqual([])
})

test('Enrolment opens each enrolment work list without starting enrolment', async ({
  page,
}) => {
  await installConsole(page, { applePushSetup: true, groupManager: true })
  await page.route('**/api/v1/mdm/ade-devices', (route) => {
    expect(route.request().method()).toBe('GET')
    return route.fulfill({ json: adePageFixture })
  })
  await page.route('**/api/v1/mdm/enrolments', (route) => {
    expect(route.request().method()).toBe('GET')
    return route.fulfill({ json: { enrolments: [], nextCursor: null } })
  })
  await page.route('**/api/v1/device-enrollment/preauthorizations', (route) => {
    expect(route.request().method()).toBe('GET')
    return route.fulfill({
      json: {
        schemaVersion: 1,
        items: [],
        total: 0,
        nextAuthorizationId: null,
      },
    })
  })
  await signIn(page)
  const tabs = page.getByRole('navigation', {
    name: 'Devices navigation',
    exact: true,
  })
  const content = page.locator('#console-content')
  for (const [label, suffix] of [
    ['Automated', 'automated'],
    ['MDM-only enrolments', 'mdm'],
    ['Pre-authorisations', 'pre-authorisations'],
  ]) {
    await openConsoleTab(page, 'Devices', label)
    await expect(page).toHaveURL(`${localOrigin}/devices/enrolment/${suffix}`)
    await expect(page.getByRole('heading', { level: 1 })).toHaveText([label])
    if (suffix === 'mdm') {
      await expect(
        content.getByText(/No active MDM-only device enrolments/u),
      ).toBeVisible()
    } else {
      const tableName =
        suffix === 'automated'
          ? 'ADE device records'
          : 'Authorisations, newest first'
      await expect(
        content.getByRole('table', { name: tableName }),
      ).toBeVisible()
    }
    if (suffix === 'pre-authorisations') {
      await page.reload()
      await expect(
        tabs.getByRole('link', { name: 'Move from another MDM', exact: true }),
      ).toBeVisible()
      const current = tabs.getByRole('link', { name: label, exact: true })
      await expect(current).toHaveAttribute('aria-current', 'page')
      await expect(current).toBeInViewport({ ratio: 1 })
      const wideViewport = page.viewportSize()
      if (!wideViewport) throw new Error('Expected a browser viewport')
      await page.setViewportSize({ width: 390, height: 844 })
      const picker = tabs.getByRole('button')
      await expect(picker).toHaveText('DevicesPre-authorisations')
      await expect(picker).toBeInViewport({ ratio: 1 })
      await picker.click()
      await expect(page.getByRole('menuitem', { name: label })).toHaveAttribute(
        'aria-current',
        'page',
      )
      await page.keyboard.press('Escape')
      await page.setViewportSize(wideViewport)
    }
  }
  await openConsoleTab(page, 'Devices', 'Add devices')
  const enrolmentWork = content.getByRole('navigation', {
    name: 'Manage existing enrolment work',
  })
  await expect(
    enrolmentWork.getByRole('link', {
      name: 'MDM-only enrolments',
      exact: true,
    }),
  ).toHaveCount(0)
  await openConsoleTab(page, 'Devices', 'MDM-only enrolments')
  await expect(page).toHaveURL(`${localOrigin}/devices/enrolment/mdm`)
  await expect(
    content.getByRole('link', { name: 'Back to Add a device', exact: true }),
  ).toHaveCount(0)
  await openConsoleTab(page, 'Devices', 'Add devices')
  const situation = content.getByRole('link', {
    name: 'Bought through Apple or a reseller',
  })
  await situation.click()
  const mac = content.getByRole('link', { name: 'Mac', exact: true })
  await mac.click()
  await content
    .getByRole('link', { name: 'Automated enrolment status', exact: true })
    .click()
  await page
    .getByRole('link', { name: 'Back to Add a device', exact: true })
    .click()
  await expect(page).toHaveURL(
    /\/devices\/enrolment\?platform=mac&method=automated$/u,
  )
  await expect(mac).toHaveAttribute('aria-current', 'true')
  await expect(situation).toHaveAttribute('aria-current', 'true')

  // An operator's console sign-in is not an employee portal sign-in.
  await page.route('**/api/v1/user-enrolment', (route) => {
    expect(route.request().method()).toBe('GET')
    return route.fulfill({
      json: {
        schemaVersion: 1,
        open: true,
        organisation: {},
        signedIn: false,
        expiresAt: null,
        profile: { offered: false, issued: false },
        agent: { offered: false, issued: false },
        agentVersion: null,
      },
    })
  })
  await content
    .getByRole('link', { name: 'Already in use', exact: true })
    .click()
  await mac.click()
  await content
    .getByRole('link', { name: 'Open the Mac enrolment page', exact: true })
    .click()
  await expect(page).toHaveURL(`${localOrigin}/enrol`)
  await expect(content).toHaveCount(0)
  await expect(
    page.getByRole('link', { name: 'Sign in', exact: true }),
  ).toBeVisible()
  await expect(page.getByRole('button', { name: /download/i })).toHaveCount(0)
})

test('a signed-out user reaches Mac enrolment and sees offers only after sign-in', async ({
  page,
}) => {
  await installConsole(page)
  let admitted = false
  let split = false
  let enrolled = false
  let profileExpired = false
  let profileAvailable = true
  let contactSaved = true
  const [displayName, helpDeskName] = contactVectors.name.accepted
  const [supportEmail] = contactVectors.supportEmail.accepted
  const [supportPhone] = contactVectors.supportPhone.accepted
  const [supportLink] = contactVectors.supportLink.accepted
  await page.route('**/api/v1/user-enrolment', (route) =>
    route.fulfill({
      json: {
        schemaVersion: 1,
        open: true,
        organisation:
          admitted && contactSaved
            ? {
                displayName,
                supportEmail,
                ...(split ? { helpDeskName, supportPhone, supportLink } : {}),
              }
            : {},
        signedIn: admitted,
        expiresAt: admitted ? '2031-02-03T04:05:06Z' : null,
        profile: {
          offered: admitted && profileAvailable,
          issued: admitted && split && profileAvailable,
        },
        ...(admitted && enrolled ? { profileEnrolled: true } : {}),
        ...(admitted && profileExpired ? { profileExpired: true } : {}),
        agent: { offered: admitted && !split, issued: false },
        agentVersion: admitted && !split ? '1.2.3' : null,
        ...(admitted && split ? { agentAdministratorDelivery: true } : {}),
      },
    }),
  )
  await page.route('**/api/v1/user-enrolment/sign-in', (route) => {
    admitted = true
    return route.fulfill({
      status: 303,
      headers: { Location: '/enrol?result=signed-in' },
    })
  })

  await gotoWithoutShell(page, '/')
  await page.getByRole('link', { name: 'Enrol your Mac' }).click()
  await expect(page).toHaveURL(/\/enrol$/u)
  await expect(
    page.getByRole('heading', { name: 'Enrol your Mac', exact: true }),
  ).toBeVisible()
  const signIn = page.getByRole('link', { name: 'Sign in', exact: true })
  await expect(signIn).toBeVisible()
  await expect(page.getByRole('link', { name: /package/i })).toHaveCount(0)
  await expect(page.getByRole('button', { name: /download/i })).toHaveCount(0)
  await expect(page.getByRole('heading', { name: 'Support' })).toHaveCount(0)
  await signIn.click()
  const emailLink = page.getByRole('link', { name: supportEmail, exact: true })
  await expect(emailLink).toBeVisible()
  await expect(emailLink).toHaveAttribute('href', `mailto:${supportEmail}`)
  await expect(
    page.getByRole('button', { name: /download.*profile/i }),
  ).toBeVisible()
  await expect(page.getByRole('link', { name: /package/i })).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Download setup file' }),
  ).toBeVisible()
  await expect(
    page.getByRole('link', { name: 'Help and support' }),
  ).toHaveCount(0)
  await expect(
    page.getByRole('heading', { name: helpDeskName, exact: true }),
  ).toHaveCount(0)
  await expect(page.getByText(supportPhone, { exact: true })).toHaveCount(0)

  split = true
  // Record the document's actual requests after sign-in, including fonts.
  const portalRequests = new Set<string>()
  const readPortalRequest = (request: { url(): string }) => {
    const url = new URL(request.url())
    if (url.protocol !== 'data:')
      portalRequests.add(url.origin === localOrigin ? url.pathname : url.origin)
  }
  page.on('request', readPortalRequest)
  await gotoWithoutShell(page, '/enrol')
  await expect(
    page.getByRole('heading', {
      name: `Enrol your Mac with ${displayName}`,
      exact: true,
    }),
  ).toBeVisible()
  await page.evaluate(async () => {
    await document.fonts.ready
  })
  page.off('request', readPortalRequest)
  expect([...portalRequests]).toEqual(
    expect.arrayContaining([
      '/enrol',
      '/enrol-assets/portal.js',
      '/enrol-assets/portal.css',
      '/api/v1/user-enrolment',
    ]),
  )
  expect(
    [...portalRequests].filter(
      (path) =>
        ![
          '/enrol',
          '/enrol-assets/portal.js',
          '/enrol-assets/portal.css',
          '/enrol-assets/space-grotesk-latin.woff2',
          '/enrol-assets/space-grotesk-latin-ext.woff2',
          '/enrol-assets/space-grotesk-vietnamese.woff2',
          '/api/v1/user-enrolment',
        ].includes(path),
    ),
  ).toEqual([])
  await expect(emailLink).toBeVisible()
  await expect(
    page.getByRole('heading', { name: helpDeskName, exact: true }),
  ).toBeVisible()
  await expect(page.getByText(supportPhone, { exact: true })).toBeVisible()
  const helpLink = page.getByRole('link', { name: 'Help and support' })
  await expect(helpLink).toBeVisible()
  await expect(helpLink).toHaveAttribute('href', supportLink)
  await expect(
    page.getByRole('button', { name: /download.*profile/i }),
  ).toBeVisible()
  await expect(page.getByRole('link', { name: /package/i })).toHaveCount(0)
  const setup = page.getByRole('button', { name: 'Download setup file' })
  await expect(setup).toHaveCount(0)
  await expect(
    page.getByText('Mac enrolment is not yet confirmed.'),
  ).toBeVisible()
  const handoff = page.getByText(
    /contact your administrator for the agent package/i,
  )
  await expect(page.getByText(/finish enrolling this Mac first/i)).toBeVisible()
  await expect(handoff).toHaveCount(0)

  enrolled = true
  await page.getByRole('button', { name: 'Check enrolment status' }).click()
  await expect(page.getByText('Mac enrolment confirmed.')).toBeVisible()
  await expect(handoff).toBeVisible()
  await expect(page.getByRole('link', { name: /package/i })).toHaveCount(0)
  await expect(setup).toHaveCount(0)

  // A separate sign-in's profile was never installed before it expired.
  enrolled = false
  profileExpired = true
  await gotoWithoutShell(page, '/enrol')
  await expect(page.getByText(/enrolment profile expired/i)).toBeVisible()
  await expect(
    page.getByRole('button', { name: /download.*profile/i }),
  ).toHaveCount(0)
  await expect(
    page.getByRole('button', { name: 'Check enrolment status' }),
  ).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Sign out' })).toBeEnabled()

  profileExpired = false
  profileAvailable = false
  await gotoWithoutShell(page, '/enrol')
  await expect(
    page.getByText(/no enrolment profile is available on this page/i),
  ).toBeVisible()
  await expect(page.getByRole('button', { name: /download/i })).toHaveCount(0)
  await expect(handoff).toHaveCount(0)

  contactSaved = false
  await gotoWithoutShell(page, '/enrol')
  await expect(page.getByRole('button', { name: 'Sign out' })).toBeVisible()
  await expect(
    page.getByRole('heading', { name: 'Enrol your Mac', exact: true }),
  ).toBeVisible()
  await expect(emailLink).toHaveCount(0)
  await expect(helpLink).toHaveCount(0)
  await expect(
    page.getByRole('heading', { name: helpDeskName, exact: true }),
  ).toHaveCount(0)
  await expect(page.getByText(supportPhone, { exact: true })).toHaveCount(0)
  await expect(page.getByRole('heading', { name: 'Support' })).toHaveCount(0)
})

test('a paused notification destination stays in platform health without delivery history', async ({
  page,
}) => {
  await installConsole(page, { notificationSink: 'paused' })
  await page.route('**/api/v1/notifications/events', (route) =>
    route.fulfill({
      json: {
        items: [
          {
            eventType: 'mdm.push.token-dead',
            displayName: 'MDM push token is no longer valid',
          },
        ],
      },
    }),
  )
  await page.route('**/api/v1/notifications/subscriptions', (route) =>
    route.fulfill({
      json: {
        items: [
          {
            id: '55555555-5555-4555-8555-555555555555',
            sinkId: '44444444-4444-4444-8444-444444444444',
            eventType: 'mdm.push.token-dead',
            groupScoped: false,
            groupIds: [],
            createdAt: '2026-08-08T10:00:00Z',
          },
        ],
      },
    }),
  )
  await signIn(page)

  await page.getByRole('button', { name: /open alerts/ }).click()
  const alert = page
    .getByRole('dialog', { name: 'Platform alerts' })
    .getByRole('listitem')
    .filter({ hasText: /webhook notification destination.*paused/i })
  await expect(alert).toBeVisible()
  await alert.getByRole('link', { name: 'Review', exact: true }).click()
  await expect(page).toHaveURL(/\/settings\/notifications$/u)
  const sinks = page.getByRole('table', {
    name: 'Configured notification destinations',
  })
  await expect(
    sinks.getByRole('button', { name: 'Resume deliveries' }),
  ).toBeVisible()
  const subscription = sinks.getByRole('listitem').filter({
    hasText: 'mdm.push.token-dead',
  })
  await expect(subscription).toContainText(
    /^MDM push token is no longer valid\s+mdm\.push\.token-dead/u,
  )

  const search = page.getByRole('searchbox', { name: 'Search destinations' })
  await search.fill('no longer valid')
  await expect(subscription).toBeVisible()
  await search.fill('mdm.push.token-dead')
  await expect(subscription).toBeVisible()
})

test('Dashboard keeps notification failure evidence after closing the header list', async ({
  page,
}) => {
  await installConsole(page, { notificationSink: 'failing' })
  await signIn(page)

  const dashboard = page.locator('#console-content')
  const fleetHeading = dashboard.getByRole('heading', {
    name: 'Fleet health',
    exact: true,
  })
  const findings = dashboard.getByRole('table', {
    name: 'Attention findings',
    exact: true,
  })
  await expect(findings).toBeVisible()
  const sinkRow = findings.getByRole('row').filter({
    has: page.getByText('Notification destination', { exact: true }),
  })
  const state = sinkRow.getByText('Needs attention', { exact: true })
  const action = sinkRow.getByRole('link', {
    name: 'Notification destination',
    exact: true,
  })
  const observedAt = sinkRow.locator('time')
  await expect(state).toBeVisible()
  await expect(action).toHaveAttribute('href', '/settings/notifications')
  await expect(observedAt).toBeVisible()
  await expect(observedAt).toHaveAttribute(
    'datetime',
    '2026-08-08T11:00:00.000Z',
  )

  await expect(
    page.getByRole('region', { name: 'Platform health needs attention' }),
  ).toHaveCount(0)
  const headingTop = await fleetHeading.evaluate(
    (element) => element.getBoundingClientRect().top,
  )
  await page.getByRole('button', { name: /open alerts/ }).click()
  const banner = page.getByRole('dialog', { name: 'Platform alerts' })
  const alert = banner.getByRole('listitem').filter({
    hasText:
      'webhook notification destination has a delivery failure after its last success.',
  })
  await expect(alert).toBeVisible()
  await expect(
    alert.getByRole('link', { name: 'Review', exact: true }),
  ).toHaveAttribute('href', '/settings/notifications')

  await page.keyboard.press('Escape')
  await expect(banner).toBeHidden()
  expect(
    await fleetHeading.evaluate(
      (element) => element.getBoundingClientRect().top,
    ),
  ).toBe(headingTop)
  await expect(state).toBeVisible()
  await action.click()
  await expect(page).toHaveURL(/\/settings\/notifications$/u)
})

test('Dashboard daily finding coverage distinguishes zero, partial and missing', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const observation = (day: string, count: number | null) => ({
    day,
    metric: 'vulnerabilities',
    dimension: 'open',
    count,
    observedAt: `${day}T12:00:00Z`,
  })
  let state: 'populated' | 'empty' | 'failed' = 'populated'
  await page.route('**/api/v1/mdm/credential-alarms', (route) =>
    route.fulfill({ json: { asOf: '2026-01-31T12:00:00Z', alarms: [] } }),
  )
  await page.route('**/api/v1/dashboard', (route) => {
    if (state === 'failed')
      return route.fulfill({
        status: 503,
        json: { error: 'unavailable', retryable: true },
      })
    return route.fulfill({
      json: {
        ...ownerReadResponseFixtures.getFleetDashboard,
        dailyHistory: {
          asOf: '2026-01-31',
          items:
            state === 'empty'
              ? []
              : [
                  {
                    ...observation('2026-01-30', null),
                    completeness: 'missing',
                  },
                  {
                    ...observation('2026-01-29', null),
                    completeness: 'partial',
                    reportedCount: 2,
                  },
                  {
                    ...observation('2026-01-28', null),
                    completeness: 'partial',
                    reportedCount: 0,
                  },
                  {
                    ...observation('2026-01-27', 0),
                    completeness: 'complete',
                    reportedCount: 0,
                  },
                  observation('2026-01-26', 3),
                ],
        },
      },
    })
  })
  await page.goto('/devices')
  await openConsoleSection(page, 'Home')
  await page.getByLabel('Measure').selectOption('vulnerabilities')
  await page.getByText('Daily counts and source times (30 days)').click()
  const history = page.getByRole('table', {
    name: 'Open vulnerabilities by UTC day',
  })
  const row = (day: string) =>
    history
      .getByRole('row')
      .filter({ has: page.getByRole('cell', { name: day, exact: true }) })
  const count = (day: string) => row(day).getByRole('cell').nth(1)
  await expect(count('2026-01-31')).toHaveText('Not observed')
  await expect(count('2026-01-30')).toHaveText('Unknown (no evidence)')
  await expect(row('2026-01-30').locator('time')).toHaveAttribute(
    'datetime',
    '2026-01-30T12:00:00.000Z',
  )
  await expect(count('2026-01-29')).toHaveText('Unknown (2 reported)')
  await expect(count('2026-01-28')).toHaveText('Unknown (0 reported)')
  await expect(count('2026-01-27')).toHaveText('0')
  await expect(count('2026-01-26')).toHaveText('3')
  await expect(
    page.getByRole('status').filter({ hasText: '2026-01-30' }),
  ).toBeVisible()

  state = 'empty'
  await page.reload()
  await page.getByLabel('Measure').selectOption('vulnerabilities')
  await expect(
    page.getByText('No daily observations', { exact: true }),
  ).toBeVisible()
  await expect(history).toHaveCount(0)

  state = 'failed'
  await page.reload()
  await expect(
    page.getByText('Fleet observations unavailable.', { exact: false }),
  ).toBeVisible()
  await expect(history).toHaveCount(0)
})

test('Dashboard returns to the same policy evidence for a current Mac with stale posture', async ({
  page,
}) => {
  await installConsole(page)
  const now = new Date().toISOString()
  const observedAt = '2026-01-01T00:00:00Z'
  await page.route('**/api/v1/dashboard', (route) =>
    route.fulfill({
      json: {
        ...ownerReadResponseFixtures.getFleetDashboard,
        liveness: {
          current: 1,
          stale: 0,
          neverSeen: 0,
          retired: 3,
          observedAt: now,
        },
        policyDeviation: {
          count: 1,
          observedAt,
          stalePosture: 1,
          unknownPosture: 0,
          byManagement: { agentOnly: 0, mdmOnly: 0, dualChannel: 1 },
          devices: [
            {
              id: device.id,
              name: device.name,
              source: 'agent',
              homebrew: true,
              mdm: false,
              observedAt,
            },
          ],
        },
      },
    }),
  )
  await signIn(page)
  const findings = page.getByRole('table', { name: 'Attention findings' })
  await expect(findings).toContainText('Policy deviations')
  await expect(findings).not.toContainText('Retired devices')
  await expect(findings).not.toContainText('Revoked')
  await expect(page.getByText(/MDM posture: 1 stale, 0 unknown/)).toBeVisible()
  const history = page.getByRole('navigation', { name: 'Lifecycle history' })
  await expect(
    history.getByRole('link', { name: 'Revoked agents' }),
  ).toHaveAttribute('href', '/devices?status=revoked&showHidden=1')
  await findings.getByRole('link', { name: 'Review policy deviations' }).click()
  const review = page.getByRole('table', {
    name: 'Devices with recorded policy deviations',
  })
  await expect(review).toContainText('Older than 24 hours')
  const mac = review.getByRole('link', { name: device.name, exact: true })
  await mac.click()
  await expect(page).toHaveURL(
    (url) =>
      url.pathname === '/devices/' + device.id &&
      url.searchParams.get('tab') === 'compliance',
  )
  await expect(
    page.getByText('Homebrew operation boundary', { exact: true }),
  ).toBeVisible()
  await page.getByRole('link', { name: 'Back to results', exact: true }).click()
  await expect(page).toHaveURL(
    localOrigin + '/#policy-deviation-agent-' + device.id,
  )
  await expect(mac).toBeFocused()
  await expect(mac).toBeInViewport()
  await expect(review).toContainText('Homebrew')
})

for (const colorScheme of ['light', 'dark'] as const) {
  for (const viewport of [
    { width: 390, height: 844 },
    { width: 360, height: 800 },
  ]) {
    test(`phone starts with actionable Home, Devices and Security evidence (${viewport.width}, ${colorScheme})`, async ({
      page,
    }) => {
      await page.setViewportSize(viewport)
      await page.emulateMedia({ colorScheme, reducedMotion: 'reduce' })
      await installRetirementCandidateHandlers(page)
      const asOf = new Date().toISOString()
      await page.route('**/api/v1/mdm/credential-alarms', (route) =>
        route.fulfill({ json: { asOf, alarms: [] } }),
      )
      await page.route('**/api/v1/dashboard', (route) =>
        route.fulfill({
          json: {
            ...ownerReadResponseFixtures.getFleetDashboard,
            operations: {
              running: 0,
              queued: 0,
              recentlyFailed: 1,
              observedAt: asOf,
              latestFailure: { operationId: null, observedAt: asOf },
            },
          },
        }),
      )
      await page.route('**/api/v1/devices?*', (route) =>
        route.fulfill({
          json: {
            ...ownerReadResponseFixtures.listDevices,
            items: [
              device,
              ...['Office Mac', 'Design Mac', 'Review Mac'].map(
                (name, index) => ({
                  ...device,
                  id: `9d09a4e0-8170-465c-a0e4-a49cecef329${index}`,
                  name,
                }),
              ),
            ],
          },
        }),
      )
      await page.route('**/api/v1/posture/devices?*', (route) =>
        route.fulfill({ json: postureFleetFixture }),
      )

      await page.goto('/')
      const findings = page.getByRole('table', {
        name: 'Attention findings',
        exact: true,
      })
      const finding = findings.locator('tbody tr').first()
      await expect(finding).toBeVisible()
      const home = await finding.boundingBox()
      const health = await page.locator('.platform-health-slot').boundingBox()
      stdout.write(
        `phone ${viewport.width} ${colorScheme}: Home ${JSON.stringify(home)}, health ${health?.height ?? 0}\n`,
      )
      expect
        .soft(
          home?.y ?? viewport.height,
          'first Home finding starts in the working area',
        )
        .toBeLessThan(viewport.height * 0.65)
      expect
        .soft(health?.height ?? 0, 'the quiet header uses no extra alert row')
        .toBe(0)
      await expect(finding.getByRole('link').first()).toBeInViewport({
        ratio: 1,
      })

      let showWarning!: () => void
      const warningReady = new Promise<void>((resolve) => {
        showWarning = resolve
      })
      await page.route('**/api/v1/mdm/credential-alarms', async (route) => {
        await warningReady
        return route.fulfill({
          json: {
            asOf,
            alarms: [
              {
                kind: 'tls-chain',
                window: '7d',
                recordedAt: asOf,
                expiresAt: new Date(
                  Date.parse(asOf) + 6 * 86_400_000,
                ).toISOString(),
              },
            ],
          },
        })
      })
      await page.goto('/devices')
      const rows = page.locator('.fleet-inventory .fleet-table tbody tr')
      await expect(rows.filter({ hasText: 'Office Mac' })).toBeVisible()
      const devices = await rows.evaluateAll((items) =>
        items.map((row) => {
          const bounds = row.getBoundingClientRect()
          return { top: bounds.top, bottom: bounds.bottom }
        }),
      )
      stdout.write(
        `phone ${viewport.width} ${colorScheme}: Devices ${JSON.stringify(devices)}\n`,
      )
      expect
        .soft(
          devices.filter(
            ({ top, bottom }) => top >= 0 && bottom <= viewport.height,
          ).length,
          'two complete device rows are visible',
        )
        .toBeGreaterThanOrEqual(2)
      showWarning()
      const alerts = page.getByRole('button', {
        name: /needs attention, open alerts/,
      })
      await expect(alerts).toBeInViewport({ ratio: 1 })
      const firstDevice = await rows.first().boundingBox()
      expect(firstDevice?.y).toBe(devices[0]?.top)
      await alerts.click()
      const dialog = page.getByRole('dialog', { name: 'Platform alerts' })
      await expect(dialog).toContainText('TLS certificate chain')
      await expect(
        dialog.getByRole('link', { name: 'Renew server certificates' }),
      ).toBeVisible()
      await page.keyboard.press('Escape')
      await expect(dialog).toBeHidden()
      await expect(alerts).toBeFocused()

      await page
        .context()
        .grantPermissions(['clipboard-read', 'clipboard-write'], {
          origin: localOrigin,
        })
      const actions = rows
        .filter({ hasText: 'iPhone · SYNTHETIC-SERIAL' })
        .getByRole('button', { name: 'Device actions' })
      await expect(actions).toBeInViewport({ ratio: 1 })
      await actions.click()
      await page.getByRole('menuitem', { name: 'Copy enrolment ID' }).click()
      await expect
        .poll(() => page.evaluate(() => navigator.clipboard.readText()))
        .toBe(candidateEnrolmentId)

      await page.goto('/compliance')
      const evidence = page.getByRole('region', {
        name: 'Compliance findings by rule',
        exact: true,
      })
      await expect(evidence.getByRole('table')).toBeVisible()
      const security = await evidence
        .locator('[data-slot="table-container"]')
        .evaluate((element) => element.scrollWidth - element.clientWidth)
      stdout.write(
        `phone ${viewport.width} ${colorScheme}: Security ${security}px horizontal scroll\n`,
      )
      expect
        .soft(
          security,
          'rule findings and evidence fit without horizontal scrolling',
        )
        .toBe(0)
      await expect(
        evidence.getByRole('link', { name: /Inspect failing devices/ }).first(),
      ).toBeVisible()
    })
  }
}

test('home priority work queue keeps snoozes until expiry or worsening', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  let failed = 1
  const configuration = {
    id: 'd09a4e00-8170-465c-a0e4-a49cecef3290',
    configurationId: '78f98e29-2ce5-4697-9162-629ac54b83bc',
    configurationName: 'Canary Wi-Fi',
    kind: 'declaration',
    status: 'halted',
    progression: 'approval',
    advanceAfter: '2026-10-18T22:42:55Z',
    pilotPublicationId: '5aef106f-834d-452a-af1a-de500383cc12',
    haltReason: 'failure-rate',
  }
  await page.route(
    '**/api/v1/mdm/configuration-rollouts?status=halted',
    (route) =>
      route.fulfill({
        json: {
          items: [
            configuration,
            {
              ...configuration,
              id: '94ec51fd-130d-4658-a507-e7a1b0bf5f43',
              configurationName: 'Canary Restrictions',
            },
          ],
          haltedCount: 2,
          truncated: false,
        },
      }),
  )
  await page.route(
    `**/api/v1/mdm/configuration-rollouts/${configuration.id}`,
    (route) =>
      route.fulfill({
        json: {
          ...configuration,
          targets: [
            {
              deviceId: '7c55f5e4-425a-42b9-bf32-aa4950679dcd',
              enrolmentId: '7c55f5e4-425a-42b9-bf32-aa4950679dcd',
              name: 'Office canary',
              stage: 'canary',
              status: 'failed',
            },
          ],
        },
      }),
  )
  await page.route('**/api/v1/dashboard', (route) => {
    const observedAt = new Date().toISOString()
    return route.fulfill({
      json: {
        ...ownerReadResponseFixtures.getFleetDashboard,
        operations: {
          running: 0,
          queued: 0,
          recentlyFailed: failed,
          observedAt,
          latestFailure:
            failed === 0 ? null : { operationId: null, observedAt },
        },
      },
    })
  })
  await page.goto('/')
  const queue = page.getByRole('region', { name: 'Priority work queue' })
  const row = queue.getByRole('row', {
    name: /Recently failed operation targets/u,
  })
  await expect(queue).toBeVisible()
  const rollout = queue.getByRole('row', {
    name: /Halted configuration rollouts/u,
  })
  await expect(
    rollout.getByRole('link', { name: 'Review halted rollouts' }),
  ).toHaveAttribute('href', '/library/configuration/rollouts?status=halted')
  await expect(
    rollout.getByRole('cell', { name: '2', exact: true }),
  ).toBeVisible()
  await expect(row.getByRole('link')).toHaveAttribute('href', '/activity')
  await row
    .getByRole('button', { name: /Snooze recently failed operation targets/iu })
    .click()
  const snooze = row.getByLabel('Hidden until')
  const until = new Date()
  until.setDate(until.getDate() + 3)
  const dueDate = until.toISOString().slice(0, 10)
  await snooze.fill(dueDate)
  await row.getByRole('button', { name: 'Hide until date' }).click()
  await expect(row).toHaveCount(0)
  await page.reload()
  await expect(
    queue.getByText('Snoozed work (1)', { exact: true }),
  ).toBeVisible()
  await expect(row).toHaveCount(0)
  failed = 2
  await page.reload()
  await expect(row).toBeVisible()
  await expect(
    queue.getByText('Snoozed work (1)', { exact: true }),
  ).toHaveCount(0)
  failed = 1
  await page.reload()
  await expect(row).toBeVisible()
  await row
    .getByRole('button', { name: /Snooze recently failed operation targets/iu })
    .click()
  await snooze.fill(dueDate)
  await row.getByRole('button', { name: 'Hide until date' }).click()
  await expect(row).toHaveCount(0)
  await page.clock.setFixedTime(new Date(`${dueDate}T12:00:00`))
  await page.reload()
  await expect(row).toBeVisible()
  await expect(
    queue.getByText('Snoozed work (1)', { exact: true }),
  ).toHaveCount(0)
  await rollout.getByRole('link', { name: 'Review halted rollouts' }).click()
  await expect(page).toHaveURL(
    /\/library\/configuration\/rollouts\?status=halted$/u,
  )
  await page.getByRole('link', { name: 'Canary Wi-Fi' }).click()
  await expect(
    page.getByText('Halted. Canary failures exceeded the approved threshold.'),
  ).toBeVisible()
  await expect(
    page.getByRole('row', { name: /Office canary Canary Failed/u }),
  ).toBeVisible()
})

test('home priority work queue wakes a snoozed push certificate as expiry approaches', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const expiresAt = '2026-10-30T12:00:00Z'
  let observedAt = '2026-10-05T12:00:00Z'
  let window: '30d' | '7d' = '30d'
  await page.clock.setFixedTime(new Date(observedAt))
  await page.route('**/api/v1/mdm/credential-alarms', (route) =>
    route.fulfill({
      json: {
        asOf: observedAt,
        alarms: [
          {
            kind: 'push-certificate',
            window,
            expiresAt,
            recordedAt: observedAt,
          },
        ],
      },
    }),
  )
  await page.goto('/')
  const queue = page.getByRole('region', { name: 'Priority work queue' })
  const certificate = queue.getByRole('row', {
    name: /Apple push certificate/u,
  })
  await expect(certificate).toBeVisible()
  await certificate
    .getByRole('button', { name: 'Snooze Apple push certificate' })
    .click()
  await certificate.getByLabel('Hidden until').fill('2026-10-28')
  await certificate.getByRole('button', { name: 'Hide until date' }).click()

  observedAt = '2026-10-07T12:00:00Z'
  await page.clock.setFixedTime(new Date(observedAt))
  await page.reload()
  await expect(
    queue.getByText('Snoozed work (1)', { exact: true }),
  ).toBeVisible()
  await expect(certificate).toHaveCount(0)

  observedAt = '2026-10-24T12:00:00Z'
  window = '7d'
  await page.clock.setFixedTime(new Date(observedAt))
  await page.reload()
  await expect(certificate).toBeVisible()
  await expect(
    queue.getByText('Snoozed work (1)', { exact: true }),
  ).toHaveCount(0)
})

test('concurrent platform alerts leave all header controls in view', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  await page.route('**/api/v1/audit-events/emergency', (route) =>
    route.fulfill({
      json: {
        events: ['sign-in', 'confirmation'].map((kind, i) => ({
          eventId: '90909090-9090-4090-8090-90909090909' + i,
          kind,
          occurredAt: '2026-08-08T12:0' + i + ':00Z',
        })),
        hasMore: false,
      },
    }),
  )
  await page.route('**/api/v1/mdm/credential-alarms', (route) =>
    route.fulfill({
      json: {
        asOf: '2026-08-08T12:00:00Z',
        alarms: [
          {
            kind: 'tls-chain',
            window: '60d',
            recordedAt: '2026-08-08T12:00:00Z',
            expiresAt: '2026-09-28T12:00:00Z',
          },
        ],
      },
    }),
  )
  await page.goto('/')
  const chip = page.getByRole('button', {
    name: /3 need attention, open alerts/,
  })
  await expect(chip).toBeVisible()
  for (const colorScheme of ['light', 'dark'] as const) {
    await page.emulateMedia({ colorScheme })
    await expect(page.locator('html')).toHaveAttribute(
      'data-theme',
      colorScheme,
    )
    for (const width of [1280, 1024, 1440, 640, 390]) {
      await page.setViewportSize({ width, height: 800 })
      const header = page.locator('[data-slot="app-shell-search"]')
      const hidden = await header
        .locator('a:visible,button:visible')
        .evaluateAll((controls) =>
          controls
            .filter((e) => {
              const b = e.getBoundingClientRect()
              return (
                [b.left + 2, b.right - 2].some(
                  (x) =>
                    !e.contains(
                      document.elementFromPoint(x, b.top + b.height / 2),
                    ),
                ) ||
                b.right > innerWidth ||
                b.left < 0
              )
            })
            .map((e) => e.textContent),
        )
      expect.soft(hidden, String(width)).toEqual([])
      await chip.focus()
      await page.keyboard.press('Shift+Tab')
      await expect(page.locator(':focus')).toBeInViewport({ ratio: 1 })
      await chip.click()
      const sheet = page.getByRole('dialog', { name: 'Platform alerts' })
      await expect(sheet.getByRole('listitem')).toHaveCount(3)
      await expect(
        sheet.getByRole('link', { name: 'Renew server certificates' }),
      ).toBeVisible()
      await page.keyboard.press('Escape')
      await expect(sheet).toBeHidden()
    }
  }
})

test('home priority work queue sends an exact emergency acknowledgement only for the Owner', async ({
  page,
  isolatedPage: other,
}) => {
  const eventId = '90909090-9090-4090-8090-909090909090'
  const acknowledged: string[] = []
  const emergency = {
    eventId,
    kind: 'sign-in',
    occurredAt: '2026-08-08T12:00:00.123456Z',
  }
  const elevation = {
    eventId: '90909090-9090-4090-8090-909090909091',
    kind: 'confirmation',
    occurredAt: '2026-08-08T12:05:00Z',
  }
  const eventAt = Date.parse('2026-08-08T12:00:00.123Z') + 0.456
  const latestWindowStart = Date.parse('2026-08-09T00:00:00Z')
  async function installEmergency(target: Page, ownerSession: boolean) {
    await installConsole(target, { signedInOwner: true })
    if (!ownerSession) {
      await target.route('**/api/v1/session', (route) =>
        route.fulfill({
          headers: { 'Set-Cookie': csrfCookie },
          json: {
            ...owner,
            role: 'auditor',
            ownerAuthority: false,
            capabilities: ['audit.read', 'fleet.read'],
          },
        }),
      )
    }
    await target.route('**/api/v1/audit-events/emergency', (route) =>
      route.fulfill({
        json: {
          events:
            acknowledged.length === 0 ? [elevation, emergency] : [elevation],
          hasMore: false,
        },
      }),
    )
    await target.route('**/api/v1/audit-events/timeline*', (route) => {
      const { searchParams } = new URL(route.request().url())
      const from = Date.parse(searchParams.get('from') ?? '')
      const until = Date.parse(searchParams.get('until') ?? '')
      // An older event is available only if the request both includes it and
      // excludes the newer rows that would otherwise fill the raw window.
      const inWindow =
        from <= eventAt && eventAt < until && until <= latestWindowStart
      return route.fulfill({
        json: {
          items:
            inWindow && searchParams.get('eventId') === eventId
              ? [
                  {
                    id: eventId,
                    eventType: 'oidc.emergency.signed-in',
                    actorUserId: null,
                    actorDeviceId: null,
                    subjectId: null,
                    occurredAt: emergency.occurredAt,
                  },
                ]
              : [],
          hasMore: false,
          windowTruncated: !inWindow,
          windowToken: '',
          nextCursor: '',
        },
      })
    })
    await target.route(
      `**/api/v1/audit-events/emergency/${eventId}/acknowledge`,
      (route) => {
        if (route.request().method() !== 'POST' || !ownerSession)
          return route.fulfill({ status: 403 })
        acknowledged.push(eventId)
        return route.fulfill({ status: 204 })
      },
    )
    await target.goto('/')
  }
  await installEmergency(page, true)
  const queue = page.getByRole('region', { name: 'Priority work queue' })
  const row = queue.getByRole('row', { name: /Emergency sign-in/u })
  await expect(
    queue.getByRole('row', { name: /Emergency privilege elevation/u }),
  ).toBeVisible()
  await expect(row).toContainText('12:00:00 UTC')
  await expect(row.getByRole('button', { name: /Acknowledge/u })).toHaveCount(0)
  await expect(row).toBeVisible()
  await expect(row.getByRole('button', { name: /snooze/iu })).toHaveCount(0)
  const review = row.getByRole('link', { name: /Review event/u })
  await expect(review).toBeVisible()
  expect(await review.evaluate((link) => link.getClientRects().length)).toBe(1)
  await review.click()
  await expect(page).toHaveURL(/\/activity\/audit-export\?/u)
  const details = page.getByRole('dialog', { name: 'Audit event details' })
  await expect(details.getByRole('link', { name: eventId })).toBeVisible()
  await expect(
    details.getByText(emergency.occurredAt, { exact: true }),
  ).toBeVisible()
  await installEmergency(other, false)
  const otherRow = other
    .getByRole('region', { name: 'Priority work queue' })
    .getByRole('row', { name: /Emergency sign-in/u })
  await expect(otherRow).toBeVisible()
  await expect(
    otherRow.getByRole('button', { name: /Acknowledge/u }),
  ).toHaveCount(0)
  await otherRow.getByRole('link', { name: /Review event/u }).click()
  await expect(
    other.getByRole('dialog', { name: 'Audit event details' }),
  ).toBeVisible()
  await expect(other.getByRole('button', { name: /Acknowledge/u })).toHaveCount(
    0,
  )
  expect(acknowledged).toEqual([])
  await details.getByRole('button', { name: 'Acknowledge this event' }).click()
  await expect(details.getByRole('status')).toContainText('Acknowledged')
  expect(acknowledged).toEqual([eventId])
  await details.getByRole('link', { name: 'Back to Home' }).click()
  await expect(
    queue.getByRole('row', { name: /Emergency privilege elevation/u }),
  ).toBeVisible()
  await expect(row).toHaveCount(0)
  await other.goBack()
  await other.reload()
  await expect(
    other.getByRole('row', { name: /Emergency privilege elevation/u }),
  ).toBeVisible()
  await expect(otherRow).toHaveCount(0)
})

test('Dashboard opens only the matching declaration observation on the device record', async ({
  page,
}) => {
  await installConsole(page)
  await installMDMSoftwareFixture(page, [reportedMDM])
  const { enrolmentId } = reportedMDM.enrolment
  const aggregateAt = '2026-11-01T11:00:00Z'
  const factAt = '2026-11-01T10:00:00.123456Z'
  const focusKey = 'a'.repeat(64)
  const fragment = `ddm-invalid-${focusKey}`
  const saved = `/devices/enrolments/${enrolmentId}?tab=compliance&returnTo=%2F%23invalid-declarations#${fragment}`
  const detailReads: string[] = []
  const fleetReads: string[] = []
  let status = 200
  let replacement = false
  await page.route('**/api/v1/dashboard', (route) =>
    route.fulfill({
      json: {
        liveness: {
          current: 1,
          stale: 0,
          neverSeen: 0,
          retired: 0,
          observedAt: aggregateAt,
        },
        mdmDeclarations: {
          invalid: 2,
          observedAt: aggregateAt,
          firstName: 'Office Wi-Fi',
          firstIdentifier: 'test.invalid',
          firstInvalid: { enrolmentId, observedAt: factAt, focusKey },
        },
      },
    }),
  )
  await page.route('**/api/v1/dashboard?invalidDeclarations=*', (route) => {
    const offset = Number(
      new URL(route.request().url()).searchParams.get('invalidDeclarations'),
    )
    return route.fulfill({
      json: {
        total: 2,
        items: [
          {
            enrolmentId,
            device: 'Fixture tablet',
            class: offset === 0 ? 'configuration' : 'asset',
            name: offset === 0 ? 'Office Wi-Fi' : 'Office certificate',
            identifier: offset === 0 ? 'test.invalid' : 'test.asset',
            observedAt: factAt,
            ...(offset === 0 ? { focusKey } : {}),
          },
        ],
      },
    })
  })
  await page.route(`**/api/v1/posture/devices/${enrolmentId}*`, (route) => {
    const url = new URL(route.request().url())
    detailReads.push(`${url.pathname}${url.search}${url.hash}`)
    if (status !== 200) return route.fulfill({ status, json: {} })
    return route.fulfill({
      json: {
        ...postureDeviceFixture,
        device: { ...postureDeviceFixture.device, enrolmentId, deviceId: null },
        invalidDeclaration: {
          class: 'configuration',
          identifier: replacement ? 'test.replacement' : 'test.invalid',
          observedAt: factAt,
          focusKey: replacement ? 'b'.repeat(64) : focusKey,
        },
      },
    })
  })
  await signIn(page)
  page.on('request', (request) => {
    const { pathname } = new URL(request.url())
    if (
      [
        '/api/v1/devices',
        '/api/v1/mdm/enrolments',
        '/api/v1/posture/devices',
      ].includes(pathname)
    )
      fleetReads.push(pathname)
  })
  const listLink = page.getByRole('link', {
    name: 'View invalid items',
    exact: true,
  })
  const finding = page.getByRole('row').filter({ has: listLink })
  await expect(finding).toContainText('Office Wi-Fi and 1 more')
  await expect(
    finding.getByRole('cell', { name: '2', exact: true }),
  ).toBeVisible()
  await listLink.click()
  await expect(page).toHaveURL(/\/library\/declarations\?status=invalid$/)
  const table = page.getByRole('table', { name: 'Invalid declaration reports' })
  await expect(
    page.getByText('2 invalid items on active device enrolments'),
  ).toBeVisible()
  await expect(table).toContainText('Office Wi-Fi')
  await expect(
    table.getByRole('link', { name: 'Fixture tablet' }),
  ).toHaveAttribute('href', new RegExp(enrolmentId))
  const evidenceLink = table.getByRole('link', {
    name: 'Open declaration evidence',
  })
  await expect(evidenceLink).toHaveAttribute(
    'href',
    new RegExp('#' + fragment + '$'),
  )
  await evidenceLink.click()
  await expect(page.locator('#' + fragment)).toContainText(
    'configuration: test.invalid',
  )
  await page.getByRole('link', { name: 'Back to results' }).click()
  await page.getByRole('button', { name: 'Next page' }).click()
  await expect(table).toContainText('Office certificate')
  await expect(evidenceLink).toHaveCount(0)
  await expect(table).toContainText('Exact evidence unavailable')
  await table.getByRole('link', { name: 'Fixture tablet' }).click()
  await expect(
    page.getByRole('heading', { name: 'Declaration evidence' }),
  ).toHaveCount(0)
  await page.getByRole('link', { name: 'Back to results' }).click()
  await expect(table).toContainText('Office certificate')
  await expect(table).not.toContainText('Office Wi-Fi')
  await page.getByRole('link', { name: 'Back to Home', exact: true }).click()
  const action = page.getByRole('link', {
    name: 'Open declaration evidence',
    exact: true,
  })
  await expect(action).toHaveAttribute('href', saved)
  await expect(
    page.getByRole('row').filter({ has: action }).locator('time'),
  ).toHaveAttribute('datetime', new Date(factAt).toISOString())
  await action.click()
  await expect(page).toHaveURL(new URL(saved, page.url()).href)
  await expect(
    page
      .getByRole('navigation', { name: 'Device record tabs' })
      .getByRole('link', { name: 'Compliance' }),
  ).toHaveAttribute('aria-current', 'page')
  const evidence = page.locator(`#${fragment}`)
  await expect(evidence).toContainText('configuration: test.invalid')
  await expect(evidence).toContainText('MDM declaration status report')
  await expect(evidence.locator('time')).toHaveAttribute('datetime', factAt)
  const posture = page.getByRole('region', {
    name: 'Device posture',
    exact: true,
  })
  status = 503
  await posture.getByRole('button', { name: 'Refresh' }).click()
  await expect(
    posture.getByText(/refresh failed.*last successful/u),
  ).toBeVisible()
  await expect(evidence).toHaveCount(0)
  await expect(
    posture.getByText('This declaration observation is no longer available.'),
  ).toHaveCount(0)

  status = 200
  replacement = true
  // Reopen the saved URL with a fresh read. A goto to the current fragment
  // leaves the same document and its failed refresh state in place.
  await page.reload()
  await expect(
    posture.getByText('This declaration observation is no longer available.'),
  ).toBeVisible()
  await expect(evidence).toHaveCount(0)
  await expect(
    posture.getByText('test.replacement', { exact: false }),
  ).toHaveCount(0)
  status = 403
  await page.reload()
  await expect(
    posture.getByText(/not permitted to read this device/),
  ).toBeVisible()
  await expect(evidence).toHaveCount(0)
  expect(detailReads.length).toBeGreaterThan(0)
  expect(new Set(detailReads)).toEqual(
    new Set([`/api/v1/posture/devices/${enrolmentId}`]),
  )
  expect(fleetReads).toEqual([])
})

test('Dashboard opens the failed targets of a still-active operation', async ({
  page,
}) => {
  await installConsole(page)
  const observedAt = '2026-08-08T11:00:00Z'
  const failedAt = '2026-08-08T10:25:00Z'
  const operationId = '55555555-5555-4555-8555-555555555555'
  await page.route('**/api/v1/dashboard', (route) =>
    route.fulfill({
      json: {
        liveness: {
          current: 2,
          stale: 0,
          neverSeen: 0,
          retired: 0,
          observedAt,
        },
        operations: {
          running: 1,
          queued: 0,
          recentlyFailed: 2,
          observedAt,
          latestFailure: { operationId, observedAt: failedAt },
        },
      },
    }),
  )
  const mixed = {
    schemaVersion: 1,
    operationId,
    operation: {
      kind: 'homebrew-install',
      target: { kind: 'formula', identity: 'example-mixed' },
    },
    createdAt: Date.parse(observedAt) / 1000,
    creator: { kind: 'console-user', userId: owner.userId },
    targetSnapshotDigest: 'a'.repeat(64),
    state: 'active',
    targetCounts: {
      queued: 0,
      offered: 0,
      acknowledged: 0,
      running: 1,
      succeeded: 0,
      failed: 1,
      cancelled: 0,
      expired: 0,
      targetAuthorityRevoked: 0,
    },
  }
  const failedEndpoint = device.id
  const runningEndpoint = '22222222-2222-4222-8222-222222222222'
  const targets = [
    {
      endpointId: failedEndpoint,
      state: 'failed',
      terminalDisposition: 'failed',
    },
    {
      endpointId: runningEndpoint,
      state: 'running',
      terminalDisposition: null,
    },
  ].map((target) => ({
    ...target,
    attemptCount: 1,
    outputManifest: null,
    outputSummary: null,
  }))
  await page.route(`**/api/v1/operations/${operationId}*`, (route) => {
    const state = new URL(route.request().url()).searchParams.get('state')
    return route.fulfill({
      json: {
        operation: {
          ...mixed,
          targets: targets.filter(
            (target) => state === null || target.state === state,
          ),
          nextCursor: null,
        },
      },
    })
  })
  await signIn(page)
  const finding = page.getByRole('link', {
    name: 'Recently failed operation targets',
    exact: true,
  })
  await expect(
    page.getByRole('row').filter({ has: finding }).locator('time'),
  ).toHaveAttribute('datetime', new Date(failedAt).toISOString())
  const failedTargetPath = `/activity/operations/${operationId}?state=failed`
  const failedTargetsUrl = new URL(failedTargetPath, page.url()).href
  await finding.click()
  await expect(page).toHaveURL(failedTargetsUrl)
  const outcomes = page.getByRole('table', {
    name: 'Operation target outcomes',
  })
  const targetState = page.getByLabel('Target state', { exact: true })
  await expect(targetState).toHaveValue('failed')
  const failedActivityHref =
    `/devices/${failedEndpoint}?` +
    new URLSearchParams({
      tab: 'activity',
      deviceOperationsSearch: operationId,
      returnTo: failedTargetPath,
    })
  const failedDevice = outcomes.getByRole('link', {
    name: `View device activity for ${failedEndpoint}`,
  })
  const runningDevice = outcomes.getByRole('link', {
    name: `View device activity for ${runningEndpoint}`,
  })
  await expect(failedDevice).toBeVisible()
  await expect(failedDevice).toHaveAttribute('href', failedActivityHref)
  await expect(runningDevice).toHaveCount(0)

  await failedDevice.click()
  await expect(page).toHaveURL(
    new URL(failedActivityHref, failedTargetsUrl).href,
  )
  await expect(
    page
      .getByRole('navigation', { name: 'Device record tabs' })
      .getByRole('link', { name: 'Activity', exact: true }),
  ).toHaveAttribute('aria-current', 'page')
  await expect(
    page.getByRole('searchbox', { name: 'Search operations' }),
  ).toHaveValue(operationId)
  await expect(
    page.getByRole('link', { name: 'Back to results' }),
  ).toHaveAttribute('href', failedTargetPath)
  await page.goBack()
  await expect(page).toHaveURL(failedTargetsUrl)
  await expect(targetState).toHaveValue('failed')
  await expect(failedDevice).toBeVisible()

  await targetState.selectOption('running')
  await expect(runningDevice).toBeVisible()
  await expect(failedDevice).toHaveCount(0)
  await expect(page).toHaveURL(
    new RegExp(
      `/activity/operations/${operationId}\\?state=running(?:&|$)`,
      'u',
    ),
  )
})

test('Governance keeps a recovered interruption in history but not in platform attention', async ({
  page,
}) => {
  const settled = {
    receiptState: 'recorded',
    lastCompletedAt: '2026-08-08T10:00:00Z',
    cursorState: 'scheduled',
    leaseState: 'none',
    dueState: 'scheduled',
    lastErrorClass: 'none',
    lastErrorAt: null,
    backlogState: 'not-indicated',
  } as const
  await installConsole(page, {
    maintenance: [
      { ...settled, domain: 'external_device_metadata' },
      {
        ...settled,
        domain: 'quota',
        lastErrorClass: 'run-interrupted',
        lastErrorAt: '2026-08-08T09:00:00Z',
      },
      {
        ...settled,
        domain: 'retention',
        lastErrorClass: 'task-failed',
        lastErrorAt: '2026-08-08T11:00:00Z',
        cursorState: 'run-attached',
        dueState: 'due',
      },
      { ...settled, domain: 'transient' },
    ],
  })
  await signIn(page)
  await openConsoleTab(page, 'Settings', 'Governance')
  await expect(page).toHaveURL(/\/settings\/governance$/u)

  const history = page.getByRole('table', {
    name: 'Closed maintenance health projection',
  })
  const quota = history.getByRole('row').filter({ hasText: 'Quotas' })
  await expect(
    quota.getByRole('cell', { name: 'Run interrupted' }),
  ).toBeVisible()
  await expect(
    quota.locator('time[datetime="2026-08-08T09:00:00.000Z"]'),
  ).toBeVisible()
  await expect(
    quota.locator('time[datetime="2026-08-08T10:00:00.000Z"]'),
  ).toBeVisible()

  const banner = page.getByRole('region', {
    name: 'Platform health needs attention',
  })
  await expect(
    banner.getByText('retention maintenance needs attention.'),
  ).toBeVisible()
  await expect(
    banner.getByText('quota maintenance needs attention.'),
  ).toHaveCount(0)
})

const mdmDetailFixture = ownerReadResponseFixtures.getMDMEnrolment

const acmeReplacementChoice = 'Replace with ACME'
const otaIdentity = {
  expiresAt: '2027-02-01T00:00:00Z',
  state: 'current',
  acmeReplacementRevision: 'a'.repeat(64),
}

function openMDMOnlyEnrolment(page: Page, name: string) {
  return page
    .getByRole('table', { name: 'MDM-only device enrolments' })
    .getByRole('link', { name, exact: true })
    .click()
}

test('ACME replacement uses a confirmed OTA revision and reports only a queued command', async ({
  page,
}) => {
  const enrolment = { ...mdmDetailFixture.enrolment, ade: false }
  const { enrolmentId, modelFamily, serialNumber } = enrolment
  const detail = { ...mdmDetailFixture, enrolment, identity: otaIdentity }
  const nextRevision = 'b'.repeat(64)
  const commandId = '11111111-1111-4111-8111-111111111111'
  const writes: { key: string | undefined; body: unknown }[] = []
  let identity: Omit<typeof otaIdentity, 'acmeReplacementRevision'> & {
    acmeReplacementRevision?: string
  } = otaIdentity
  await installConsole(page, { signedInOwner: true })
  await installMDMSoftwareFixture(page, [detail])
  await page.route(`**/api/v1/mdm/enrolments/${enrolmentId}`, (route) => {
    expect(route.request().headers()['x-csrf-token']).toBe(csrf)
    return route.fulfill({ json: { ...detail, identity } })
  })
  await page.route(
    '**/api/v1/mdm/enrolment-identity-renewals',
    async (route) => {
      const request = route.request()
      const headers = request.headers()
      expect(request.method()).toBe('POST')
      expect(await request.headerValue('origin')).toBe(localOrigin)
      expect(headers['x-csrf-token']).toBe(csrf)
      expect(headers['content-type']).toBe('application/json')
      expect(headers['idempotency-key']).toMatch(/^[0-9a-f-]{36}$/u)
      writes.push({
        key: headers['idempotency-key'],
        body: request.postDataJSON(),
      })
      if (writes.length === 1) {
        identity = { ...otaIdentity, acmeReplacementRevision: nextRevision }
        return route.fulfill({ status: 409 })
      }
      if (writes.length === 2) {
        // A successful status without a valid receipt cannot prove queuing.
        return route.fulfill({ json: { schemaVersion: 1, commandId: '' } })
      }
      identity = { expiresAt: otaIdentity.expiresAt, state: 'pending' }
      return route.fulfill({ json: { schemaVersion: 1, commandId } })
    },
  )
  await page.goto('/')
  await openConsoleTab(page, 'Devices', 'MDM-only enrolments')
  await openMDMOnlyEnrolment(page, `${modelFamily} · ${serialNumber}`)

  const choice = page.getByRole('button', {
    name: acmeReplacementChoice,
    exact: true,
  })
  await expect(
    choice,
    'Eligible OTA enrolment offers ACME replacement',
  ).toBeVisible()
  const dialog = page.getByRole('dialog', {
    name: 'Replace enrolment identity with ACME?',
  })
  await expect(dialog).toHaveCount(0)
  await choice.click()
  await expect(dialog.getByRole('link', { name: /Apple/ })).toHaveAttribute(
    'href',
    'https://developer.apple.com/documentation/devicemanagement/deploying-device-management-enrollment-profiles',
  )
  expect(writes).toEqual([])
  await dialog.getByRole('button', { name: 'Queue ACME replacement' }).click()
  await expect(page.getByRole('alert')).toContainText(
    'ACME replacement was not queued',
  )
  await expect(dialog).toHaveCount(0)
  expect(writes.map(({ body }) => body)).toEqual([
    {
      enrolmentId,
      expectedIdentity: otaIdentity.acmeReplacementRevision,
      targetProtocol: 'acme',
    },
  ])

  await choice.click()
  await dialog.getByRole('button', { name: 'Queue ACME replacement' }).click()
  await expect(dialog.getByRole('alert')).toContainText('outcome is unknown')
  const receipt = page.getByRole('link', { name: 'View queued command' })
  await expect(receipt).toHaveCount(0)
  await dialog.getByRole('button', { name: 'Retry same request' }).click()
  await expect(receipt).toHaveAttribute(
    'href',
    `/devices/enrolments/${enrolmentId}?tab=activity&command=${commandId}`,
  )
  await expect(
    page.getByText(
      'ACME replacement queued. The new identity is not confirmed.',
    ),
  ).toBeVisible()
  await expect(page.getByText('Renewal pending', { exact: true })).toBeVisible()
  await expect(choice).toHaveCount(0)
  expect(writes[1]?.key).not.toBe(writes[0]?.key)
  expect(writes.slice(1).map(({ body }) => body)).toEqual([
    { enrolmentId, expectedIdentity: nextRevision, targetProtocol: 'acme' },
    { enrolmentId, expectedIdentity: nextRevision, targetProtocol: 'acme' },
  ])
  expect(writes[2]).toEqual(writes[1])
})

test('ACME replacement stays absent without an eligible OTA identity and Owner permission', async ({
  page,
}) => {
  const enrolment = { ...mdmDetailFixture.enrolment, ade: false }
  const ota = {
    ...mdmDetailFixture,
    enrolment,
    identity: otaIdentity,
  }
  const noRevision = {
    ...ota,
    identity: { expiresAt: otaIdentity.expiresAt, state: 'current' },
  }
  const ade = {
    ...ota,
    // Even a contradictory revision on an ADE record must not offer the choice.
    enrolment: {
      ...enrolment,
      ade: true,
      enrolmentId: '77777777-7777-4777-8777-777777777777',
      serialNumber: 'SYNTHETIC-ADE',
    },
  }
  await installConsole(page, { signedInOwner: true })
  await installMDMSoftwareFixture(page, [noRevision, ade])
  await page.goto('/')
  await openConsoleTab(page, 'Devices', 'MDM-only enrolments')
  const choice = page.getByRole('button', {
    name: acmeReplacementChoice,
    exact: true,
  })
  for (const target of [noRevision, ade]) {
    const name = `${target.enrolment.modelFamily} · ${target.enrolment.serialNumber}`
    await openMDMOnlyEnrolment(page, name)
    await expect(
      page.getByText('MDM identity renewal', { exact: true }),
    ).toBeVisible()
    await expect(choice).toHaveCount(0)
    await page
      .locator('#console-content')
      .getByRole('link', { name: 'MDM-only enrolments', exact: true })
      .click()
  }

  // The fixture still reports Owner authority, but not identity.manage.
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({ json: owner, headers: { 'Set-Cookie': csrfCookie } }),
  )
  await installMDMSoftwareFixture(page, [ota])
  await page.reload()
  await openMDMOnlyEnrolment(
    page,
    `${enrolment.modelFamily} · ${enrolment.serialNumber}`,
  )
  await expect(
    page.getByText('MDM identity renewal', { exact: true }),
  ).toBeVisible()
  await expect(choice).toHaveCount(0)
})

test('single-device Lock and Erase copy only the displayed enrolled serial', async ({
  page,
  context,
}) => {
  const serial = 'Synthetic-Enrolled-Serial-3047'
  const enrolment = {
    ...mdmDetailFixture.enrolment,
    platform: 'macos',
    modelFamily: 'Mac',
    osVersion: '27.0',
    supervised: true,
    serialNumber: serial,
  }
  const { enrolmentId } = enrolment
  const recordPath = `/devices/enrolments/${enrolmentId}`
  let serialNumber: string | null = serial
  const writes: string[] = []
  await installConsole(page)
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/enrolments',
    (route) =>
      route.fulfill({ json: { enrolments: [enrolment], nextCursor: null } }),
  )
  await page.route(`**/api/v1/mdm/enrolments/${enrolmentId}`, (route) =>
    route.fulfill({
      json: {
        ...mdmDetailFixture,
        enrolment: { ...enrolment, serialNumber },
        inventory: { status: 'unavailable', items: [] },
        installedApplications: null,
        channelHold: { state: 'open', heldUntil: null },
        actions: mdmDetailFixture.actions.map((action) => {
          if (
            action.action === 'lock' ||
            (action.action === 'erase' && serialNumber !== null)
          ) {
            return { ...action, available: true, reason: null }
          }
          return action
        }),
      },
    }),
  )
  await signIn(page)
  // Fail closed on any write, including a command or the start of step-up.
  await page.route('**/api/v1/**', (route) => {
    const request = route.request()
    if (request.method() === 'GET') return route.fallback()
    writes.push(`${request.method()} ${new URL(request.url()).pathname}`)
    return route.abort()
  })
  await openConsoleSection(page, 'Devices')
  await page
    .getByRole('table', { name: 'All devices' })
    .getByRole('link', { name: `Mac · ${serial}`, exact: true })
    .click()
  const actions = page.getByRole('region', { name: 'Device actions' })
  await expect(page).toHaveURL(
    new RegExp(`${recordPath}\\?.*\\btab=overview\\b`, 'u'),
  )
  const recordUrl = page.url()
  const launchActions = page
    .locator('header.device-record__summary')
    .getByRole('button', { name: 'Actions', exact: true })
  const openActions = async () => {
    await expect(launchActions).toHaveAttribute('aria-expanded', 'false')
    await expect(actions).toHaveCount(0)
    await launchActions.click()
    await expect(launchActions).toHaveAttribute('aria-expanded', 'true')
    await expect(actions).toBeVisible()
  }
  await openActions()

  const deviceName = `Mac · ${serial}`
  for (const verb of ['Lock', 'Erase']) {
    await actions.getByRole('button', { name: verb, exact: true }).click()
    const dialog = page.getByRole('dialog', {
      name: `${verb} ${deviceName}?`,
      exact: true,
    })
    const confirm = dialog.getByRole('button', { name: `${verb} device` })
    const confirmation = dialog.getByRole('textbox', { name: 'Confirmation' })
    const target = dialog.getByText(`${deviceName} enrolment ${enrolmentId}`, {
      exact: true,
    })
    await expect(target).toBeVisible()
    const copy = dialog.getByRole('button', {
      name: 'Copy serial',
      exact: true,
    })
    await expect(copy).toBeVisible()
    await expect(copy.locator('..')).toHaveText(`${serial} Copy serial`)
    await expect(confirmation).toHaveValue('')
    await expect(confirm).toBeDisabled()

    await context.grantPermissions(['clipboard-read', 'clipboard-write'], {
      origin: localOrigin,
    })
    await page.evaluate(() => navigator.clipboard.writeText('before copying'))
    await copy.click()
    await expect
      .poll(() => page.evaluate(() => navigator.clipboard.readText()))
      .toBe(serial)
    await expect(confirmation).toHaveValue('')
    await expect(confirm).toBeDisabled()
    await expect(target).toBeVisible()
    await expect(page).toHaveURL(recordUrl)

    await confirmation.fill(serial.toLowerCase())
    await expect(confirm).toBeDisabled()
    await confirmation.fill(serial)
    if (verb === 'Lock') {
      await expect(confirm).toBeDisabled()
      const pin = dialog.getByLabel('Six-digit unlock PIN')
      await expect(pin).toHaveValue('')
      await pin.fill('123456')
    }
    await expect(confirm).toBeEnabled()
    await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
    await expect(dialog).toBeHidden()
  }

  serialNumber = null
  await page.getByRole('button', { name: 'Refresh enrolment' }).click()
  await openActions()
  await expect(
    actions.getByRole('button', { name: 'Erase', exact: true }),
  ).toBeDisabled()
  await actions.getByRole('button', { name: 'Lock', exact: true }).click()
  const unavailable = page.getByRole('dialog', { name: 'Lock Mac?' })
  await expect(unavailable.getByRole('alert')).toContainText(
    'No usable serial number',
  )
  await expect(
    unavailable.getByRole('button', { name: 'Copy serial' }),
  ).toHaveCount(0)
  await expect(
    unavailable.getByRole('button', { name: 'Lock device' }),
  ).toBeDisabled()
  expect(writes).toEqual([])
})

test('device navigation guards the ADE Return to Service Wi-Fi choice', async ({
  page,
}) => {
  const enrolment = { ...mdmDetailFixture.enrolment, supervised: true }
  const { enrolmentId, serialNumber } = enrolment
  const path = `/api/v1/mdm/enrolments/${enrolmentId}`
  const commandUuid = '44444444-4444-4444-8444-444444444444'
  const retired = {
    id: '55555555-5555-4555-8555-555555555555',
    name: 'First network',
  }
  const first = {
    id: '66666666-6666-4666-8666-666666666666',
    name: 'Setup network',
  }
  const edited = {
    id: '77777777-7777-4777-8777-777777777777',
    name: 'Setup backup network',
  }
  const noProfiles = 'No eligible stored Wi-Fi profile is available.'
  const reads: (string | undefined)[] = []
  const writes: { body: unknown; key: string | undefined }[] = []
  let profiles = [retired, first, edited]
  let returnNonce: string | undefined
  let elevated = false
  await installConsole(page, { signedInOwner: true })
  // Keep the real console ceremony and replay, but do not contact an identity provider.
  await page.addInitScript(() => {
    Object.defineProperty(window, 'open', {
      value: () => {
        const popup = {
          closed: false,
          location: {
            set href(_url: string) {
              document.documentElement.dataset.fixtureStepUp = 'started'
            },
          },
          close() {
            popup.closed = true
          },
        }
        return popup
      },
    })
  })
  await page.route('**/api/v1/session/step-up', (route) =>
    route.fulfill({
      json: {
        method: 'identity-provider',
        elevatedUntil: elevated
          ? new Date(Date.now() + 300_000).toISOString()
          : null,
        windowSeconds: 300,
      },
    }),
  )
  await page.route(
    '**/api/v1/session/step-up/identity-provider/start',
    (route) => {
      const request = route.request()
      expect(request.method()).toBe('POST')
      expect(request.headers()['x-csrf-token']).toBe(csrf)
      returnNonce = request.postDataJSON().returnNonce
      return route.fulfill({
        json: {
          attemptRef: '88888888-8888-4888-8888-888888888888',
          authorizationUrl: 'https://idp.example.test/authorize',
        },
      })
    },
  )
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/enrolments',
    (route) =>
      route.fulfill({ json: { enrolments: [enrolment], nextCursor: null } }),
  )
  await page.route(`**${path}`, (route) => {
    const request = route.request()
    expect(request.method()).toBe('GET')
    expect(request.headers()['x-csrf-token']).toBe(csrf)
    const prefer = request.headers().prefer
    expect([undefined, 'return-to-service-choices']).toContain(prefer)
    reads.push(prefer)
    const available = prefer !== undefined && profiles.length > 0
    return route.fulfill({
      headers: prefer === undefined ? {} : { 'Preference-Applied': prefer },
      json: {
        ...mdmDetailFixture,
        enrolment,
        channelHold: { state: 'open', heldUntil: null },
        actions: mdmDetailFixture.actions.map((item) => {
          if (item.action === 'return-to-service')
            return {
              ...item,
              available,
              reason: available
                ? null
                : prefer === undefined
                  ? 'ADE qualification is required.'
                  : noProfiles,
              ...(available ? { wifiProfiles: profiles } : {}),
            }
          if (item.action === 'erase')
            return { ...item, available: true, reason: null }
          return item
        }),
      },
    })
  })
  await page.route(`**${path}/destructive-commands`, (route) => {
    const request = route.request()
    expect(request.method()).toBe('POST')
    expect(request.headers()['x-csrf-token']).toBe(csrf)
    writes.push({
      body: request.postDataJSON(),
      key: request.headers()['idempotency-key'],
    })
    if (!elevated)
      return route.fulfill({ status: 403, json: { error: 'step-up-required' } })
    if (writes.length === 2)
      return route.fulfill({ status: 503, json: { error: 'unavailable' } })
    return route.fulfill({
      status: 202,
      json: {
        enrolmentId,
        commandUuid,
        command: 'EraseDevice',
        state: 'queued',
        requestedAt: activationAt,
      },
    })
  })

  await page.goto('/devices')
  await page
    .getByRole('table', { name: 'All devices' })
    .getByRole('link', { name: `iPhone · ${serialNumber}`, exact: true })
    .click()
  await expect(page).toHaveURL(
    new RegExp(
      `/devices/enrolments/${enrolmentId}\\?.*\\btab=overview\\b`,
      'u',
    ),
  )
  const launchActions = page
    .locator('header.device-record__summary')
    .getByRole('button', { name: 'Actions', exact: true })
  await expect(launchActions).toBeVisible()
  expect(reads.length).toBeGreaterThan(0)
  expect(reads).not.toContain('return-to-service-choices')
  await launchActions.click()
  const actions = page.getByRole('region', { name: 'Device actions' })
  const launch = actions.getByRole('button', {
    name: 'Return to Service',
    exact: true,
  })
  await expect(
    launch,
    'Qualified ADE Return to Service must be enabled',
  ).toBeEnabled()
  expect(reads).toContain('return-to-service-choices')
  const recordUrl = page.url()
  const dialog = page.getByRole('dialog', { name: /^Return .* to Service\?/u })
  const picker = dialog.getByRole('combobox', { name: 'Wi-Fi profile' })
  const serial = dialog.getByRole('textbox', { name: 'Confirmation' })
  const confirm = dialog.getByRole('button', {
    name: 'Erase and return to service',
  })
  const cancel = dialog.getByRole('button', { name: 'Cancel', exact: true })
  await launch.click()
  await expect(
    dialog.getByText(`iPhone · ${serialNumber} enrolment ${enrolmentId}`, {
      exact: true,
    }),
  ).toBeVisible()
  await expect(dialog).toContainText('Automated Device Enrollment')
  await expect(picker).toHaveValue('')
  await expect(picker.getByRole('option')).toHaveText([
    'Choose a Wi-Fi profile',
    retired.name,
    first.name,
    edited.name,
  ])
  await expect(confirm).toBeDisabled()
  await picker.selectOption(retired.name)
  await serial.fill(serialNumber)
  await expect(confirm).toBeEnabled()
  await cancel.click()
  await expect(dialog).toBeHidden()
  expect(writes).toEqual([])

  await launch.click()
  await expect(picker).toHaveValue('')
  await expect(serial).toHaveValue('')
  await picker.selectOption(retired.name)
  await serial.fill(serialNumber)
  profiles = [first, edited]
  await confirm.click()
  await expect(dialog.getByRole('alert')).toContainText('Wi-Fi choices changed')
  await expect(picker.getByRole('option', { name: retired.name })).toHaveCount(
    0,
  )
  await expect(picker).toHaveValue('')
  await expect(serial).toHaveValue('')
  await expect(confirm).toBeDisabled()
  expect(writes).toEqual([])

  await picker.selectOption(first.name)
  await serial.fill(serialNumber.toLowerCase())
  await expect(confirm).toBeDisabled()
  await serial.fill(serialNumber)
  await confirm.click()
  const stepUp = page.getByRole('dialog', {
    name: 'Confirm with your identity provider',
  })
  await stepUp
    .getByRole('button', { name: 'Continue to identity provider' })
    .click()
  await expect(page.locator('html')).toHaveAttribute(
    'data-fixture-step-up',
    'started',
  )
  expect(returnNonce).toBeTruthy()
  elevated = true
  await page.evaluate((nonce) => {
    const channel = new BroadcastChannel('brewmdm-step-up')
    channel.postMessage({ type: 'brewmdm-step-up', result: 'confirmed', nonce })
    channel.close()
  }, returnNonce)
  await expect(stepUp).toBeHidden()
  await expect(dialog.getByRole('alert')).toContainText(
    'Could not confirm whether the command was queued',
  )
  await expect(page).toHaveURL(recordUrl)

  const expectedBody = (wifiProfileId: string) => ({
    command: 'EraseDevice',
    confirmation: `RETURN TO SERVICE ${enrolmentId}`,
    confirmationSerial: serialNumber,
    returnToService: { mode: 'ade', wifiProfileId },
  })
  expect(writes[0]?.key).toBeTruthy()
  expect(writes).toEqual([
    { body: expectedBody(first.id), key: writes[0]?.key },
    { body: expectedBody(first.id), key: writes[0]?.key },
  ])
  await picker.selectOption(edited.name)
  await expect(serial).toHaveValue('')
  await expect(confirm).toBeDisabled()
  expect(writes).toHaveLength(2)
  await serial.fill(serialNumber)
  await confirm.click()
  await expect(dialog).toBeHidden()
  await expect(
    actions.getByRole('link', { name: 'View queued command' }),
  ).toBeVisible()
  expect(writes).toHaveLength(3)
  expect(writes[2]?.key).toBeTruthy()
  expect(writes[2]?.key).not.toBe(writes[0]?.key)
  expect(writes[2]?.body).toEqual(expectedBody(edited.id))

  profiles = []
  await page.getByRole('button', { name: 'Refresh enrolment' }).click()
  await launchActions.click()
  await expect(launch).toBeDisabled()
  await expect(launch).toHaveAccessibleDescription(noProfiles)
  await expect(
    actions.getByRole('button', { name: 'Erase', exact: true }),
  ).toBeEnabled()
  expect(writes).toHaveLength(3)
})

test('profile Return to Service requires a deliberate current choice', async ({
  page,
}) => {
  const detail = mdmDetailFixture
  const enrolment = { ...detail.enrolment, ade: false, supervised: true }
  const { enrolmentId, serialNumber } = enrolment
  const path = `/api/v1/mdm/enrolments/${enrolmentId}`
  const wifi = {
    id: '11111111-1111-4111-8111-111111111112',
    name: 'Setup network',
  }
  const replacement = {
    id: '11111111-1111-4111-8111-111111111113',
    name: 'Backup network',
  }
  const commandUuid = '44444444-4444-4444-8444-444444444444'
  const reads: (string | undefined)[] = []
  const writes: unknown[] = []
  let profiles = [wifi]
  await installConsole(page, { signedInOwner: true })
  await page.route(
    (url) => url.pathname === '/api/v1/devices',
    (route) =>
      route.fulfill({
        json: {
          ...ownerReadResponseFixtures.listDevices,
          items: [],
          nextCursor: null,
        },
      }),
  )
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/enrolments',
    (route) =>
      route.fulfill({ json: { enrolments: [enrolment], nextCursor: null } }),
  )
  await page.route(`**${path}`, (route) => {
    const prefer = route.request().headers().prefer
    reads.push(prefer)
    const available =
      prefer === 'return-to-service-choices' && profiles.length > 0
    return route.fulfill({
      headers: prefer === undefined ? {} : { 'Preference-Applied': prefer },
      json: {
        ...detail,
        enrolment,
        channelHold: { state: 'open', heldUntil: null },
        actions: detail.actions.map((item) =>
          item.action === 'return-to-service'
            ? {
                ...item,
                available,
                reason: available
                  ? null
                  : 'No eligible stored Wi-Fi profile is available.',
                ...(available ? { profileWifiProfiles: profiles } : {}),
              }
            : item,
        ),
      },
    })
  })
  await page.route(`**${path}/destructive-commands`, (route) => {
    expect(route.request().headers()['x-csrf-token']).toBe(csrf)
    writes.push(route.request().postDataJSON())
    return route.fulfill({
      status: 202,
      json: {
        enrolmentId,
        commandUuid,
        command: 'EraseDevice',
        state: 'queued',
        requestedAt: enrolment.createdAt,
      },
    })
  })

  await page.goto('/devices')
  await page
    .getByRole('table', { name: 'All devices' })
    .getByRole('link', { name: `iPhone · ${serialNumber}`, exact: true })
    .click()
  await expect(page).toHaveURL(
    new RegExp(`/devices/enrolments/${enrolmentId}\\?`),
  )
  const actions = page
    .locator('header.device-record__summary')
    .getByRole('button', { name: 'Actions', exact: true })
  await expect(actions).toBeVisible()
  expect(reads).not.toContain('return-to-service-choices')
  await actions.click()
  const launch = page
    .getByRole('region', { name: 'Device actions' })
    .getByRole('button', { name: 'Return to Service', exact: true })
  await expect(
    launch,
    'Qualified profile-only Return to Service must be enabled',
  ).toBeEnabled()
  expect(reads).toContain('return-to-service-choices')
  const dialog = page.getByRole('dialog', { name: /^Return .* to Service\?/u })
  const mode = dialog.getByRole('combobox', { name: 'Re-enrolment method' })
  const picker = dialog.getByRole('combobox', { name: 'Wi-Fi profile' })
  const serial = dialog.getByRole('textbox', { name: 'Confirmation' })
  const confirm = dialog.getByRole('button', {
    name: 'Erase and return to service',
  })
  const startDraft = async () => {
    await launch.click()
    await expect(mode).toHaveValue('')
    await expect(
      mode.getByRole('option', { name: 'Automated Device Enrollment' }),
    ).toHaveCount(0)
    await expect(serial).toHaveValue('')
    await expect(picker).toBeDisabled()
    await expect(confirm).toBeDisabled()
    await mode.selectOption('profile')
    await expect(dialog).toContainText('fresh enrolment profile')
    await picker.selectOption(wifi.id)
    await serial.fill(serialNumber)
    await expect(confirm).toBeEnabled()
  }

  await startDraft()
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
  await expect(dialog).toBeHidden()
  expect(writes).toEqual([])

  await startDraft()
  profiles = [replacement]
  await confirm.click()
  await expect(dialog.getByRole('alert')).toContainText('Wi-Fi choices changed')
  await expect(picker.getByRole('option', { name: wifi.name })).toHaveCount(0)
  await expect(serial).toHaveValue('')
  await expect(confirm).toBeDisabled()
  expect(writes).toEqual([])

  await picker.selectOption(replacement.id)
  await serial.fill(serialNumber)
  await confirm.click()
  await expect(dialog).toBeHidden()
  await expect(
    page.getByRole('link', { name: 'View queued command' }),
  ).toBeVisible()
  expect(writes).toEqual([
    {
      command: 'EraseDevice',
      confirmation: `RETURN TO SERVICE ${enrolmentId}`,
      confirmationSerial: serialNumber,
      returnToService: { mode: 'profile', wifiProfileId: replacement.id },
    },
  ])
})

test('enrolment erase stays independent of an unavailable Return to Service', async ({
  page,
}) => {
  const enrolment = { ...mdmDetailFixture.enrolment, supervised: true }
  const { enrolmentId, serialNumber } = enrolment
  const path = `/api/v1/mdm/enrolments/${enrolmentId}`
  const commandUuid = '44444444-4444-4444-8444-444444444444'
  const serverRefusal =
    'Automated Device Enrollment alone does not confirm unattended re-enrolment.'
  // Even a positive readback cannot supply a qualified Wi-Fi profile choice.
  let returnReadback: { available: boolean; reason: string | null } = {
    available: false,
    reason: serverRefusal,
  }
  const writes: { body: unknown; key: string | undefined }[] = []
  let mayErase = true
  await installConsole(page, { signedInOwner: true })
  await page.route('**/api/v1/session', (route) =>
    mayErase
      ? route.fallback()
      : route.fulfill({
          headers: { 'Set-Cookie': csrfCookie },
          json: {
            ...owner,
            role: 'operator',
            ownerAuthority: false,
            capabilities: roleCapabilities.operator,
          },
        }),
  )
  await page.route(`**${path}`, (route) =>
    route.fulfill({
      json: {
        ...mdmDetailFixture,
        enrolment,
        channelHold: { state: 'open', heldUntil: null },
        actions: mdmDetailFixture.actions
          .filter(
            ({ action }) => mayErase || !['erase', 'lock'].includes(action),
          )
          .map((item) => {
            if (item.action === 'return-to-service')
              return { ...item, ...returnReadback }
            if (item.action === 'erase')
              return { ...item, available: true, reason: null }
            return item
          }),
      },
    }),
  )
  await page.route(`**${path}/destructive-commands`, (route) => {
    const request = route.request()
    expect(request.method()).toBe('POST')
    expect(request.headers()['x-csrf-token']).toBe(csrf)
    writes.push({
      body: request.postDataJSON(),
      key: request.headers()['idempotency-key'],
    })
    if (writes.length < 3)
      return route.fulfill({ status: 503, json: { error: 'unavailable' } })
    return route.fulfill({
      status: 202,
      json: {
        enrolmentId,
        commandUuid,
        command: 'EraseDevice',
        state: 'queued',
        requestedAt: activationAt,
      },
    })
  })

  const actions = page.getByRole('region', { name: 'Device actions' })
  const openActions = async () => {
    await page.goto(`/devices/enrolments/${enrolmentId}?tab=overview`)
    await page
      .locator('header.device-record__summary')
      .getByRole('button', { name: 'Actions', exact: true })
      .click()
    await expect(actions).toBeVisible()
  }
  const returnAction = actions.getByRole('button', {
    name: 'Return to Service',
    exact: true,
  })
  await openActions()
  await expect(returnAction).toBeDisabled()
  await expect(returnAction).toHaveAccessibleDescription(serverRefusal)
  await actions.getByRole('button', { name: 'Erase', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: /^Erase /u })
  const confirm = dialog.getByRole('button', { name: 'Erase device' })
  const serial = dialog.getByRole('textbox', { name: 'Confirmation' })
  await expect(confirm).toBeDisabled()
  await serial.fill(serialNumber)
  await expect(confirm).toBeEnabled()
  await dialog.getByLabel('Keep the eSIM data plan').check()
  await expect(
    confirm,
    'changing erase options requires fresh serial confirmation',
  ).toBeDisabled()
  await expect(serial).toHaveValue('')
  expect(writes).toEqual([])

  await serial.fill(serialNumber)
  await confirm.click()
  await expect(dialog.getByRole('alert')).toContainText(
    'Could not confirm whether the command was queued',
  )
  await confirm.click()
  await expect(dialog.getByRole('alert')).toContainText(
    'Could not confirm whether the command was queued',
  )
  const ordinaryErase = {
    command: 'EraseDevice',
    confirmation: `ERASE ${enrolmentId}`,
    confirmationSerial: serialNumber,
    preserveDataPlan: true,
  }
  expect(writes[0]?.key).toBeTruthy()
  expect(writes).toEqual([
    { body: ordinaryErase, key: writes[0]?.key },
    { body: ordinaryErase, key: writes[0]?.key },
  ])
  await dialog.getByLabel('Skip Proximity Setup after the erase').check()
  await expect(confirm).toBeDisabled()
  await serial.fill(serialNumber)
  await confirm.click()
  await expect(dialog).toBeHidden()
  await expect(
    actions
      .getByRole('status')
      .filter({ hasText: 'Request accepted into the queue.' }),
  ).toContainText(
    'Device acknowledgement is still pending and does not prove the effect.',
  )
  expect(writes).toHaveLength(3)
  expect(writes[2]?.key).toBeTruthy()
  expect(writes[2]?.key).not.toBe(writes[0]?.key)
  expect(writes[2]?.body).toEqual({
    ...ordinaryErase,
    disallowProximitySetup: true,
  })

  returnReadback = { available: true, reason: null }
  await openActions()
  await expect(returnAction).toBeDisabled()
  await expect(returnAction).toHaveAccessibleDescription(
    /stored Wi-Fi profile/u,
  )

  mayErase = false
  const permissionRefusal = 'Device erase permission is required.'
  returnReadback = { available: false, reason: permissionRefusal }
  await openActions()
  await expect(returnAction).toBeDisabled()
  await expect(returnAction).toHaveAccessibleDescription(permissionRefusal)
  await expect(
    actions.getByRole('button', { name: 'Erase', exact: true }),
  ).toHaveCount(0)
  expect(writes).toHaveLength(3)
})

test('saving a logical name during inventory releases the action on the same enrolment', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const { enrolmentId } = mdmDetailFixture.enrolment
  const path = `/api/v1/mdm/enrolments/${enrolmentId}`
  const overview = `/devices/enrolments/${enrolmentId}?tab=overview`
  let logicalName = 'Studio phone'
  const inventoryRequests: unknown[] = []
  let release!: () => void
  const held = new Promise<void>((resolve) => {
    release = resolve
  })
  await page.route(`**${path}`, (route) => {
    expect(route.request().method()).toBe('GET')
    return route.fulfill({
      json: {
        ...mdmDetailFixture,
        enrolment: { ...mdmDetailFixture.enrolment, logicalName },
      },
    })
  })
  await page.route(`**${path}/operator-metadata/details`, (route) => {
    expect(route.request().method()).toBe('POST')
    expect(route.request().headers()['x-csrf-token']).toBe(csrf)
    expect(route.request().postDataJSON()).toEqual({
      logicalName: 'Desk phone',
    })
    logicalName = 'Desk phone'
    return route.fulfill({
      json: {
        action: 'mdm.details.set',
        deviceId: enrolmentId,
        subjectId: enrolmentId,
        recordedAt: '2026-10-15T11:00:00Z',
        replayed: false,
      },
    })
  })
  await page.route('**/api/v1/mdm/inventory-queries', async (route) => {
    expect(route.request().method()).toBe('POST')
    inventoryRequests.push(route.request().postDataJSON())
    await held
    await route.fulfill({
      status: 202,
      json: {
        commandUuid: 'b0673f58-ddde-4932-bbea-afa68d49476b',
        requestType: 'DeviceInformation',
        expiresAt: '2026-10-16T11:00:00Z',
      },
    })
  })
  await page.goto(overview)
  const heading = page.getByRole('heading', { level: 1 })
  await expect(heading).toHaveText('Studio phone')
  await page.getByRole('button', { name: 'Actions', exact: true }).click()
  const actions = page.getByRole('region', { name: 'Device actions' })
  const inventory = actions.getByRole('button', {
    name: 'Request inventory',
    exact: true,
  })
  const refresh = page.getByRole('button', {
    name: 'Refresh enrolment',
    exact: true,
  })
  const editor = page.getByRole('region', { name: 'Logical name' })
  await editor.getByRole('button', { name: 'Edit name', exact: true }).click()
  try {
    await inventory.click()
    await expect
      .poll(() => inventoryRequests)
      .toEqual([{ enrolmentId, requestType: 'RefreshInventory' }])
    await expect(inventory).toBeDisabled()
    await editor
      .getByRole('textbox', { name: 'Logical name' })
      .fill('Desk phone')
    await editor.getByRole('button', { name: 'Save logical name' }).click()
    await expect(editor.getByRole('status')).toHaveText('Logical name saved.')
    // The new heading proves the quiet read completed before inventory did.
    await expect(heading).toHaveText('Desk phone')
    await expect(inventory).toBeDisabled()
    await expect(refresh).toBeDisabled()
  } finally {
    release()
  }
  await expect(inventory).toBeEnabled()
  await expect(refresh).toBeEnabled()
  await expect(
    actions.getByRole('button', { name: 'Request declarative sync' }),
  ).toBeDisabled()
  await expect(actions.getByRole('status')).toBeEmpty()
  await expect(heading).toHaveText('Desk phone')
  await expect(page).toHaveURL(`${localOrigin}${overview}`)
  expect(inventoryRequests).toHaveLength(1)
})

test('the endpoint and native Mac records queue a rename for the selected enrolment', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const { getDevice: summary, listDevices } = ownerReadResponseFixtures
  const { enrolmentId } = mdmDeviceEvidence.mdm.declarative.channels[0]!
  const devicePath = `/api/v1/devices/${summary.id}`
  const enrolmentPath = `/api/v1/mdm/enrolments/${enrolmentId}`
  const endpointDetails = `${devicePath}/details`
  const nativeDetails = `${enrolmentPath}/operator-metadata/details`
  const settingsPath = `${enrolmentPath}/settings-commands`
  const endpointName = 'Fixture studio Mac'
  const nativeName = 'Fixture workshop Mac'
  const reportedName = summary.name
  const linkedMac = {
    ...summary,
    deviceName: reportedName,
    mdmEnrolment: { status: 'enrolled', supervised: true, enrolmentId },
  }
  let logicalName: string | null = null
  const writes: { path: string; body: unknown }[] = []
  await page.route(
    (url) => url.pathname === '/api/v1/devices',
    (route) =>
      route.fulfill({
        json: {
          ...listDevices,
          items: [
            {
              ...listDevices.items[0],
              deviceName: reportedName,
              mdmEnrolment: linkedMac.mdmEnrolment,
            },
          ],
        },
      }),
  )
  await page.route(`**${devicePath}`, (route) =>
    route.fulfill({ json: { ...linkedMac, logicalName } }),
  )
  await page.route(`**${devicePath}/mdm`, (route) =>
    route.fulfill({
      json: {
        ...mdmDeviceEvidence,
        deviceId: summary.id,
        mdm: {
          ...mdmDeviceEvidence.mdm,
          correlation: {
            ...mdmDeviceEvidence.mdm.correlation,
            status: 'verified',
            confidence: 'verified',
          },
        },
      },
    }),
  )
  await page.route(`**${enrolmentPath}`, (route) =>
    route.fulfill({
      json: {
        ...mdmDetailFixture,
        enrolment: {
          ...mdmDetailFixture.enrolment,
          enrolmentId,
          platform: 'macos',
          modelFamily: 'Mac',
          correlation: 'verified',
          supervised: true,
          deviceName: reportedName,
          logicalName,
        },
        inventory: { status: 'unavailable', items: [] },
        installedApplications: null,
        lostMode: null,
        settingsCommands: {
          actions: [{ action: 'device-name', available: true, reason: null }],
        },
      },
    }),
  )
  for (const path of [endpointDetails, nativeDetails]) {
    await page.route(`**${path}`, (route) => {
      const request = route.request()
      if (request.method() === 'GET') return route.fallback()
      expect(request.method()).toBe('POST')
      expect(request.headers()['x-csrf-token']).toBe(csrf)
      const body = request.postDataJSON() as { logicalName: string | null }
      writes.push({ path, body })
      logicalName = body.logicalName
      const endpoint = path === endpointDetails
      const id = endpoint ? summary.id : enrolmentId
      return route.fulfill({
        json: {
          action: endpoint ? 'details.set' : 'mdm.details.set',
          deviceId: id,
          subjectId: id,
          recordedAt: activationAt,
          replayed: false,
        },
      })
    })
  }
  await page.route('**/api/v1/mdm/enrolments/*/settings-commands', (route) => {
    const request = route.request()
    const path = new URL(request.url()).pathname
    expect(path).toBe(settingsPath)
    expect(request.method()).toBe('POST')
    expect(request.headers()['x-csrf-token']).toBe(csrf)
    writes.push({ path, body: request.postDataJSON() })
    return route.fulfill({
      status: 202,
      json: {
        enrolmentId,
        commandUuid: 'b0673f58-ddde-4932-bbea-afa68d49476b',
        command: 'Settings',
        item: 'DeviceName',
        state: 'queued',
        requestedAt: activationAt,
      },
    })
  })

  await page.goto('/')
  await openDeviceRecord(page)
  const editor = page.getByRole('region', { name: 'Logical name' })
  const name = editor.getByRole('textbox', { name: 'Logical name' })
  const review = editor.getByRole('button', { name: 'Review device rename' })
  const confirm = page.getByRole('dialog', { name: 'Rename the device?' })
  const enterEdit = () =>
    editor.getByRole('button', { name: 'Edit name', exact: true }).click()
  const queueRename = async (proposed: string) => {
    await name.fill(proposed)
    const beforeReview = writes.length
    await review.click()
    await expect(confirm).toContainText(proposed)
    await expect(confirm).toContainText(enrolmentId)
    expect(writes).toHaveLength(beforeReview)
    await confirm
      .getByRole('button', { name: 'Save and queue rename', exact: true })
      .click()
  }
  const feedback = editor.getByRole('status')
  const reported = editor.getByText(`Reported name: ${reportedName}`, {
    exact: true,
  })
  const differs = editor.getByText(
    'The reported name differs from the logical name.',
  )
  const queued = 'Logical name saved. Rename queued, awaiting device inventory.'
  await expect(name).toHaveCount(0)
  await enterEdit()
  await expect(name).toHaveValue('')
  await expect(review).toBeDisabled()
  await queueRename(endpointName)
  await expect(feedback).toHaveText(queued)
  await expect(reported).toBeVisible()
  await expect(differs).toBeVisible()

  await name.fill('')
  await editor.getByRole('button', { name: 'Clear logical name' }).click()
  await expect(feedback).toHaveText('Logical name cleared.')
  await expect(differs).toHaveCount(0)
  await expect(name).toHaveValue('')

  await page.getByRole('button', { name: 'Actions', exact: true }).click()
  await page
    .getByRole('region', { name: 'Queued commands' })
    .getByRole('link', { name: 'Request MDM inventory', exact: true })
    .click()
  await expect(page).toHaveURL(
    `${localOrigin}/devices/enrolments/${enrolmentId}?tab=overview`,
  )
  await expect(name).toHaveCount(0)
  await enterEdit()
  await expect(name).toHaveValue('')
  await queueRename(nativeName)
  await expect(feedback).toHaveText(queued)
  await expect(reported).toBeVisible()
  await expect(differs).toBeVisible()
  expect(writes).toEqual([
    { path: endpointDetails, body: { logicalName: endpointName } },
    {
      path: settingsPath,
      body: {
        command: 'Settings',
        item: 'DeviceName',
        deviceName: endpointName,
        expectedDeviceId: summary.id,
      },
    },
    { path: endpointDetails, body: { logicalName: null } },
    { path: nativeDetails, body: { logicalName: nativeName } },
    {
      path: settingsPath,
      body: { command: 'Settings', item: 'DeviceName', deviceName: nativeName },
    },
  ])
})

test('an agent record keeps its saved logical name when an earlier refresh finishes', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const summary = ownerReadResponseFixtures.getDevice
  const compliance = ownerReadResponseFixtures.getHomebrewCompliance
  const path = `/api/v1/devices/${summary.id}`
  const compliancePath = `${path}/compliance/homebrew`
  const newName = 'Fixture logical Mac'
  const other = {
    ...device,
    id: '22222222-2222-4222-8222-222222222222',
    name: 'Fixture spare Mac',
    logicalName: 'Spare logical Mac',
    facts: null,
    ddmFacts: null,
    mdmEnrolment: { status: 'enrolled', supervised: true },
  }
  let logicalName = summary.name
  let status = 'compliant'
  let complianceExecutionId = compliance.latestExecutionId
  let heldCompliance: Promise<void> | undefined
  const holdCompliance = () => {
    let release!: () => void
    heldCompliance = new Promise<void>((resolve) => {
      release = resolve
    })
    return () => {
      heldCompliance = undefined
      release()
    }
  }
  await page.route(`**${path}`, (route) => {
    expect(route.request().method()).toBe('GET')
    return route.fulfill({ json: { ...summary, logicalName } })
  })
  await page.route(`**${path}/details`, (route) => {
    const request = route.request()
    if (request.method() === 'GET') return route.fallback()
    expect(request.method()).toBe('POST')
    expect(request.headers()['x-csrf-token']).toBe(csrf)
    expect(request.postDataJSON()).toEqual({ logicalName: newName })
    logicalName = newName
    return route.fulfill({
      json: {
        action: 'details.set',
        deviceId: summary.id,
        subjectId: summary.id,
        recordedAt: activationAt,
        replayed: false,
      },
    })
  })
  await page.route(`**${compliancePath}`, async (route) => {
    const json = {
      ...compliance,
      status,
      latestExecutionId: complianceExecutionId,
    }
    if (heldCompliance) await heldCompliance
    await route.fulfill({ json })
  })
  await page.route(`**/api/v1/devices/${other.id}`, (route) =>
    route.fulfill({
      json: {
        ...other,
        livenessEvaluation: summary.livenessEvaluation,
        mdmEnrolment: {
          ...other.mdmEnrolment,
          enrolmentId: setupProgress.enrolmentId,
        },
      },
    }),
  )
  await page.route(
    (url) =>
      url.pathname === '/api/v1/devices' &&
      url.searchParams.get('search') === other.name,
    (route) =>
      route.fulfill({
        json: { ...ownerReadResponseFixtures.listDevices, items: [other] },
      }),
  )

  await seedSearchProof(page)
  await page.goto(`/devices/${summary.id}?tab=overview`)
  const header = page.locator('header.device-record__summary')
  const editor = page.getByRole('region', { name: 'Logical name' })
  await editor.getByRole('button', { name: 'Edit name', exact: true }).click()
  const name = editor.getByRole('textbox', { name: 'Logical name' })
  const differs = editor.getByText(
    'The reported name differs from the logical name.',
  )
  const tabs = page.getByRole('navigation', { name: 'Device record tabs' })
  const refreshDevice = async () => {
    await header.getByRole('button', { name: 'Actions', exact: true }).click()
    await page
      .getByRole('button', { name: 'Refresh device', exact: true })
      .click()
    await page.keyboard.press('Escape')
  }
  await expect(name).toHaveValue(summary.name)
  await expect(differs).toHaveCount(0)
  await expect(header.getByText('Compliant', { exact: true })).toBeVisible()

  status = 'non-compliant'
  const releaseStaleRefresh = holdCompliance()
  try {
    const started = page.waitForRequest(`**${compliancePath}`)
    await refreshDevice()
    // A full refresh requests compliance only after it has read the old name.
    await started
    await name.fill(newName)
    await editor.getByRole('button', { name: 'Save logical name' }).click()
    await expect(editor.getByRole('status')).toHaveText('Logical name saved.')
    // This notice is from the quiet read, not from the unsaved input value.
    await expect(differs).toBeVisible()
    await expect(header.getByText('Compliant', { exact: true })).toBeVisible()
  } finally {
    releaseStaleRefresh()
  }
  await expect(header.getByText('Non-compliant', { exact: true })).toBeVisible()
  await expect(name).toHaveValue(newName)
  await tabs.getByRole('link', { name: 'Inventory', exact: true }).click()
  await expect(editor).toHaveCount(0)
  await tabs.getByRole('link', { name: 'Overview', exact: true }).click()
  await expect(
    editor.getByText(`Logical name: ${newName}`, { exact: true }),
  ).toBeVisible()
  await editor.getByRole('button', { name: 'Edit name', exact: true }).click()
  await expect(name).toHaveValue(newName)

  // A later ordinary refresh remains authoritative for the name and compliance.
  logicalName = 'Fixture name from another session'
  status = 'compliant'
  await refreshDevice()
  await expect(header.getByText('Compliant', { exact: true })).toBeVisible()
  await expect(name).toHaveValue(logicalName)

  const staleExecutionId = '66666666-6666-4666-8666-666666666666'
  complianceExecutionId = staleExecutionId
  await page.evaluate((executionId) => {
    const allSettled = Promise.allSettled
    Promise.allSettled = function (
      this: PromiseConstructor,
      values: Iterable<unknown>,
    ) {
      const settled = allSettled.call(this, values)
      void settled.then((reads) => {
        // Match the old workspace's fan-in, not the individual compliance read.
        if (
          reads.length !== 5 ||
          !reads.some(
            (read) =>
              read.status === 'fulfilled' &&
              typeof read.value === 'object' &&
              read.value !== null &&
              'latestExecutionId' in read.value &&
              read.value.latestExecutionId === executionId,
          )
        )
          return
        Promise.allSettled = allSettled
        // The next task follows the promise continuations that assemble the
        // workspace and decide whether to publish or discard it.
        const checkpoint = new MessageChannel()
        checkpoint.port1.onmessage = () => {
          document.documentElement.dataset.staleWorkspaceSettled = executionId
          checkpoint.port1.close()
          checkpoint.port2.close()
        }
        checkpoint.port2.postMessage(null)
      })
      return settled
    } as typeof Promise.allSettled
  }, staleExecutionId)
  let releaseOtherSetup!: () => void
  const heldOtherSetup = new Promise<void>((resolve) => {
    releaseOtherSetup = resolve
  })
  await page.route(
    `**/api/v1/devices/${other.id}/setup-progress`,
    async (route) => {
      await heldOtherSetup
      await route.fulfill({ json: setupProgress })
    },
  )
  const tasks = page.getByRole('table', { name: 'Setup tasks' })
  const releasePreviousRecord = holdCompliance()
  try {
    const started = page.waitForRequest(`**${compliancePath}`)
    await refreshDevice()
    await started
    await page.getByRole('button', { name: /^Search/ }).click()
    const search = page.getByRole('dialog', { name: 'Search BrewMDM' })
    await search.getByRole('combobox').fill(other.name)
    await search.getByRole('option').filter({ hasText: other.name }).click()
    await expect(
      editor.getByText(`Logical name: ${other.logicalName}`, { exact: true }),
    ).toBeVisible()
    await editor.getByRole('button', { name: 'Edit name', exact: true }).click()
    await expect(name).toHaveValue(other.logicalName)
    await expect(tasks).toHaveCount(0)
    releasePreviousRecord()
    await expect(page.locator('html')).toHaveAttribute(
      'data-stale-workspace-settled',
      staleExecutionId,
    )
    // Witness a later async render on the same record before checking it.
    // Publishing the old workspace would unmount this setup view.
    releaseOtherSetup()
    await expect(tasks).toBeVisible()
    await expect(header.getByRole('heading', { level: 1 })).toHaveText(
      other.name,
    )
    await expect(name).toHaveValue(other.logicalName)
  } finally {
    releasePreviousRecord()
    releaseOtherSetup()
  }
})

for (const latestRepliesFirst of [false, true]) {
  test(`an agent record keeps the latest saved name when the ${latestRepliesFirst ? 'latest' : 'earlier'} read replies first`, async ({
    page,
  }) => {
    await installConsole(page, { signedInOwner: true })
    const summary = ownerReadResponseFixtures.getDevice
    const path = `/api/v1/devices/${summary.id}`
    const holdRead = (name: string) => {
      let arrived!: () => void
      let release!: () => void
      const started = new Promise<void>((resolve) => {
        arrived = resolve
      })
      const held = new Promise<void>((resolve) => {
        release = resolve
      })
      return { name, started, arrived, held, release }
    }
    const earlier = holdRead('Fixture first Mac')
    const latest = holdRead('Fixture latest Mac')
    const writes: unknown[] = []
    let logicalName = summary.name
    // A network completion alone does not mean the page has consumed the
    // response. Observe when the marked body has been read by the browser.
    await page.addInitScript(() => {
      const readJson = Response.prototype.json
      Response.prototype.json = async function (this: Response) {
        const data: unknown = await readJson.call(this)
        const read = this.headers.get('x-fixture-name-read')
        if (read !== null)
          requestAnimationFrame(() => {
            document.documentElement.dataset.fixtureNameRead = read
          })
        return data
      }
    })
    await page.route(`**${path}`, async (route) => {
      expect(route.request().method()).toBe('GET')
      const json = { ...summary, logicalName }
      const read = [earlier, latest].find(
        ({ name }) => name === json.logicalName,
      )
      if (!read) return route.fulfill({ json })
      read.arrived()
      await read.held
      return route.fulfill({
        json,
        headers: { 'x-fixture-name-read': read.name },
      })
    })
    await page.route(`**${path}/details`, (route) => {
      const request = route.request()
      if (request.method() === 'GET') return route.fallback()
      expect(request.method()).toBe('POST')
      expect(request.headers()['x-csrf-token']).toBe(csrf)
      const target = writes.length === 0 ? earlier : latest
      const change: unknown = request.postDataJSON()
      expect(change).toEqual({ logicalName: target.name })
      writes.push(change)
      logicalName = target.name
      return route.fulfill({
        json: {
          action: 'details.set',
          deviceId: summary.id,
          subjectId: summary.id,
          recordedAt: activationAt,
          replayed: false,
        },
      })
    })

    await page.goto(`/devices/${summary.id}?tab=overview`)
    const editor = page.getByRole('region', { name: 'Logical name' })
    await editor.getByRole('button', { name: 'Edit name', exact: true }).click()
    const name = editor.getByRole('textbox', { name: 'Logical name' })
    const tabs = page.getByRole('navigation', { name: 'Device record tabs' })
    const save = async (read: ReturnType<typeof holdRead>) => {
      await name.fill(read.name)
      await editor.getByRole('button', { name: 'Save logical name' }).click()
      await expect(editor.getByRole('status')).toHaveText('Logical name saved.')
      await read.started
    }
    await expect(name).toHaveValue(summary.name)
    try {
      // Both saves and their follow-up GETs must have launched before either
      // GET is released, with each response holding its own name snapshot.
      await save(earlier)
      await save(latest)
      expect(writes).toEqual([
        { logicalName: earlier.name },
        { logicalName: latest.name },
      ])
      const replyOrder = latestRepliesFirst
        ? [latest, earlier]
        : [earlier, latest]
      for (const reply of replyOrder) {
        reply.release()
        await expect(page.locator('html')).toHaveAttribute(
          'data-fixture-name-read',
          reply.name,
        )
      }
      // Remount the editor so the submitted draft cannot hide an older name.
      await tabs.getByRole('link', { name: 'Inventory', exact: true }).click()
      await expect(editor).toHaveCount(0)
      await tabs.getByRole('link', { name: 'Overview', exact: true }).click()
      await expect(
        editor.getByText(`Logical name: ${latest.name}`, { exact: true }),
      ).toBeVisible()
      await editor
        .getByRole('button', { name: 'Edit name', exact: true })
        .click()
      await expect(name).toHaveValue(latest.name)
    } finally {
      earlier.release()
      latest.release()
    }
  })
}

async function installVerifiedMac(
  page: Page,
  options: {
    readonly ade?: boolean
    readonly inventoryAvailable?: boolean
    readonly shutdownAvailable?: boolean
    readonly syncAvailable?: boolean
    readonly declarationsAvailable?: boolean
    readonly enrolmentId?: string
  } = {},
) {
  const enrolmentId =
    options.enrolmentId ?? '90909090-9090-4090-8090-909090909090'
  const enrolment = {
    ...mdmDetailFixture.enrolment,
    enrolmentId,
    platform: 'macos',
    modelFamily: 'Mac',
    correlation: 'verified',
    ade: options.ade ?? mdmDetailFixture.enrolment.ade,
  }
  const detail = {
    ...mdmDetailFixture,
    enrolment,
    installedApplications: null,
    lostMode: null,
    settingsCommands: null,
    ...(options.declarationsAvailable
      ? {
          declarativeStatus: 'observed',
          declarativeChannel: {
            ...mdmDeviceEvidence.mdm.declarative.channels[0],
            enrolmentId,
          },
        }
      : {}),
    actions: mdmDetailFixture.actions.map((item) =>
      item.action === 'restart' ||
      (options.shutdownAvailable && item.action === 'shutdown') ||
      (options.syncAvailable && item.action === 'declarative-sync') ||
      (options.inventoryAvailable && item.action === 'inventory')
        ? { ...item, available: true, reason: null }
        : item,
    ),
  }
  const identities = `/api/v1/devices/${device.id}/mdm`
  const proof = {
    forward: enrolmentId as string | null,
    reverse: device.id as string | undefined,
    identityStatus: 200,
    detailStatus: 200,
    restartAvailable: true,
    enrolmentState: 'active' as 'active' | 'retired' | 'checked-out',
  }
  await page.route(
    (url) =>
      url.pathname === identities &&
      url.searchParams.get('view') === 'identity',
    (route) =>
      route.fulfill({
        status: proof.identityStatus,
        json: { deviceId: device.id, enrolmentId: proof.forward },
      }),
  )
  await page.route(
    (url) => url.pathname === `/api/v1/mdm/enrolments/${enrolmentId}`,
    (route) => {
      const eligibility =
        new URL(route.request().url()).searchParams.get('view') ===
        'eligibility'
      const observed = {
        ...enrolment,
        state: proof.enrolmentState,
        ...(proof.enrolmentState === 'active' ? {} : { inactivity: undefined }),
      }
      return route.fulfill({
        status: eligibility ? 200 : proof.detailStatus,
        json: eligibility
          ? {
              enrolment: observed,
              actions: detail.actions.map((item) =>
                item.action === 'restart' && !proof.restartAvailable
                  ? {
                      ...item,
                      available: false,
                      reason: 'Restart is no longer available.',
                    }
                  : item,
              ),
              lostMode: null,
              ...(proof.reverse
                ? { verifiedAgentDeviceId: proof.reverse }
                : {}),
            }
          : { ...detail, enrolment: observed },
      })
    },
  )
  return { proof, enrolmentId }
}

for (const scope of ['fleet', 'group'] as const) {
  test(`verified device workspace uses one address and keeps both connection IDs (${scope})`, async ({
    page,
  }) => {
    await installScopedLinkSession(page, scope === 'group')
    const { proof, enrolmentId } = await installVerifiedMac(page)
    const origin = '/devices?platform=macos&sort=name&direction=asc'
    const query = new URLSearchParams({
      tab: 'configuration',
      section: 'declarations',
      returnTo: origin,
    })
    const canonical = `/devices/${device.id}?${query}#declarative-management`
    const native = `/devices/enrolments/${enrolmentId}?${query}#declarative-management`
    await page.goto(native)
    await expect(page).toHaveURL(`${localOrigin}${canonical}`)
    const connections = page.getByRole('list', { name: 'Connections' })
    await expect(connections.getByRole('listitem')).toHaveText([
      'BrewMDM agent',
      'MDM',
    ])
    await expect(
      page.getByRole('region', { name: 'MDM record evidence' }),
    ).toBeVisible()
    await page.getByText('More device facts', { exact: true }).click()
    await expect(
      page.getByRole('button', { name: /Copy device ID/iu }),
    ).toBeVisible()
    await expect(
      page.getByRole('button', { name: /Copy enrolment ID/iu }),
    ).toBeVisible()
    await expect(page.locator('.device-record__identifiers')).toContainText(
      device.id,
    )
    await expect(page.locator('.device-record__identifiers')).toContainText(
      enrolmentId,
    )
    await expect(
      page.getByRole('link', { name: 'Back to results', exact: true }),
    ).toHaveAttribute('href', origin)
    await page.goto(canonical)
    await expect(connections.getByRole('listitem')).toHaveCount(2)

    if (scope === 'fleet') {
      const keys: string[] = []
      await page.route(
        '**/api/v1/mdm/enrolments/*/remote-operations',
        (route) => {
          keys.push(route.request().headers()['idempotency-key'] ?? '')
          return route.abort('failed')
        },
      )
      const poll = () =>
        page.evaluate(() =>
          document.dispatchEvent(new Event('visibilitychange')),
        )
      await page
        .getByRole('button', { name: 'MDM actions', exact: true })
        .click()
      await page
        .getByRole('region', { name: 'MDM record evidence' })
        .getByRole('button', { name: 'Restart', exact: true })
        .click()
      const dialog = page.getByRole('dialog', { name: 'Restart device?' })
      const restart = dialog.getByRole('button', {
        name: 'Restart',
        exact: true,
      })
      await restart.click()
      await expect(dialog.getByRole('status')).toContainText(
        'The queue result is unknown.',
      )
      proof.reverse = undefined
      await poll()
      await expect(connections).toHaveCount(0)
      await expect(dialog).toBeHidden()
      await expect(
        page.getByRole('region', { name: 'MDM record evidence' }),
      ).toHaveCount(0)
      proof.reverse = device.id
      await poll()
      await expect(connections).toBeVisible()
      await expect(dialog.getByRole('status')).toContainText(
        'The queue result is unknown.',
        { timeout: 3000 },
      )
      await restart.click()
      await expect.poll(() => keys.length).toBe(2)
      expect(keys[0]).toBeTruthy()
      expect(keys[1]).toBe(keys[0])
      // The native address is also usable while proof is unavailable.
      proof.reverse = undefined
      await page.goto(native)
      await expect(
        page.getByText(/No unique verified agent connection/u),
      ).toBeVisible()
      await page.getByRole('button', { name: 'Actions', exact: true }).click()
      await page
        .getByRole('region', { name: 'Device actions' })
        .getByRole('button', { name: 'Restart', exact: true })
        .click()
      // A delayed proof must not discard an unsubmitted native confirmation.
      proof.reverse = device.id
      const duringReview = page.waitForResponse((response) =>
        response.url().includes('/mdm?view=identity'),
      )
      await poll()
      await duringReview
      await expect(
        page.getByText(/No unique verified agent connection/u),
      ).toBeHidden()
      await expect(dialog).toBeVisible({ timeout: 2000 })
      await expect(page).toHaveURL(localOrigin + native)
      proof.reverse = undefined
      await poll()
      await expect(
        page.getByText(/No unique verified agent connection/u),
      ).toBeVisible()
      await restart.click()
      await expect(dialog.getByRole('status')).toContainText(
        'The queue result is unknown.',
      )
      proof.reverse = device.id
      const paired = page.waitForResponse((response) =>
        response.url().includes('/mdm?view=identity'),
      )
      await poll()
      await paired
      await expect(
        page.getByText(/No unique verified agent connection/u),
      ).toBeHidden()
      await expect(dialog.getByRole('status')).toContainText(
        'The queue result is unknown.',
        { timeout: 2500 },
      )
      await expect(page).toHaveURL(localOrigin + native)
      await restart.click()
      await expect.poll(() => keys.length).toBe(4)
      expect(keys[3]).toBeTruthy()
      expect(keys[3]).toBe(keys[2])
    }
    proof.forward = null
    if (scope === 'fleet') await page.reload()
    else await page.goto(native)
    await expect(page).toHaveURL(`${localOrigin}${native}`)
    await expect(
      page.getByText(/No unique verified agent connection/u),
    ).toBeVisible()
    await expect(connections).toHaveCount(0)
    proof.forward = enrolmentId
    proof.reverse = undefined
    await page.goto(canonical)
    await expect(
      page.getByText(/No unique verified MDM connection/u),
    ).toBeVisible()
    await expect(connections).toHaveCount(0)
    await expect(
      page.getByRole('region', { name: 'MDM record evidence' }),
    ).toHaveCount(0)

    proof.reverse = device.id
    proof.detailStatus = 503
    await page.goto(canonical)
    await expect(
      page.getByText(/No unique verified MDM connection/u),
    ).toBeVisible()
    await expect(connections).toHaveCount(0)
    await expect(
      page.getByRole('region', { name: 'MDM record evidence' }),
    ).toHaveCount(0)

    proof.detailStatus = 200
    proof.identityStatus = 404
    await page.goto(native)
    await expect(
      page.getByText(/No unique verified agent connection/u),
    ).toBeVisible()
    await expect(page).toHaveURL(`${localOrigin}${native}`)
    await expect(connections).toHaveCount(0)
  })
}

for (const action of ['retire', 'release'] as const) {
  test(`embedded MDM ${action} keeps a receipt after the pairing ends`, async ({
    page,
  }) => {
    await installConsole(page, { signedInOwner: true })
    const { proof, enrolmentId } = await installVerifiedMac(page, {
      ade: false,
    })
    const retired = action === 'retire'
    const path = retired
      ? 'enrolment-retirements'
      : 'enrolment-channel-releases'
    const responseMessage = retired ? 'Enrolment retired.' : 'Channel released.'
    let releaseResponse!: () => void
    const response = new Promise<void>((resolve) => {
      releaseResponse = resolve
    })
    let recordPost!: () => void
    const posted = new Promise<void>((resolve) => {
      recordPost = resolve
    })
    const keys: string[] = []
    let currentOwner = owner
    await page.route('**/api/v1/session', (route) =>
      route.fulfill({
        headers: { 'Set-Cookie': csrfCookie },
        json: { ...currentOwner, capabilities: roleCapabilities.owner },
      }),
    )
    await page.route('**/api/v1/session/refresh', (route) =>
      route.fulfill({
        json: {
          session: { ...currentOwner, capabilities: roleCapabilities.owner },
        },
      }),
    )
    await page.route(`**/api/v1/mdm/${path}`, async (route) => {
      expect(route.request().method()).toBe('POST')
      expect(route.request().postDataJSON()).toEqual({ enrolmentId })
      keys.push(route.request().headers()['idempotency-key'] ?? '')
      recordPost()
      if (!retired) await response
      return route.fulfill({
        json: {
          schemaVersion: 1,
          receipt: retired
            ? {
                retirementId: '55555555-5555-4555-8555-555555555555',
                retiredByOwnerUserId: owner.userId,
                retiredAt: '2026-10-25T09:00:00Z',
                targetEnrolmentId: enrolmentId,
                enrolmentIds: [enrolmentId],
                publicState: 'retired',
                identityDisposition: 'retired-enrolment-denied',
                identityCount: 1,
                lineageCount: 1,
                parkedCommandCount: 0,
              }
            : {
                releaseId: '55555555-5555-4555-8555-555555555555',
                releasedByOwnerUserId: owner.userId,
                releasedAt: '2026-10-25T09:00:00Z',
                targetEnrolmentId: enrolmentId,
                enrolmentCount: 1,
                publicState: 'released',
              },
        },
      })
    })
    const poll = () =>
      page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
    const connections = page.getByRole('list', { name: 'Connections' })
    const embedded = page.getByRole('region', { name: 'MDM record evidence' })
    const receipt = page.getByRole('status', { name: 'MDM lifecycle receipt' })
    try {
      await page.goto(`/devices/${device.id}?tab=overview&returnTo=%2Fdevices`)
      await expect(connections).toBeVisible()
      const lifecycle = embedded.getByRole('region', {
        name: 'Re-enrolment and retirement',
      })
      await lifecycle
        .getByRole('button', {
          name: retired ? 'Retire' : 'Release for re-enrolment',
          exact: true,
        })
        .click()
      const dialog = page.getByRole('dialog', {
        name: retired ? /^Retire /u : /^Release /u,
      })
      await expect(dialog).toContainText(enrolmentId)
      expect(keys).toHaveLength(0)
      const confirm = dialog.getByRole('button', {
        name: retired ? 'Retire enrolment' : 'Release channel',
        exact: true,
      })
      await confirm.click()
      await posted
      if (retired) {
        await expect(
          page.getByText(responseMessage, { exact: false }),
        ).toBeVisible()
      } else {
        await expect(confirm).toBeDisabled()
        await confirm.press('Enter')
        expect(keys).toHaveLength(1)
      }
      proof.enrolmentState = retired ? 'retired' : 'checked-out'
      proof.reverse = undefined
      await poll()
      await expect(connections).toHaveCount(0)
      await expect(embedded).toHaveCount(0)
      await expect(dialog).toBeHidden()
      releaseResponse()
      // The same successful response must be visible after an ended proof,
      // including one that arrived while the embedded workspace was hidden.
      await expect(
        page.getByText(responseMessage, { exact: false }),
      ).toBeVisible({ timeout: 2000 })
      await expect(receipt).toContainText(enrolmentId)
      await expect(receipt).toBeFocused()
      expect(keys).toHaveLength(1)
      expect(keys[0]).toMatch(/^[a-f0-9-]{36}$/u)
      await page
        .getByRole('navigation', { name: 'Device record tabs' })
        .getByRole('link', { name: 'Activity', exact: true })
        .click()
      await expect(receipt).toContainText(responseMessage)
      if (retired) {
        currentOwner = {
          ...owner,
          userId: '44334433-4433-4433-8433-443344334433',
        }
        const { menu } = await openConsoleSessionPanel(page)
        await openConsoleSessionMenu(menu)
        const refreshed = page.waitForResponse(
          (response) =>
            new URL(response.url()).pathname === '/api/v1/session/refresh',
        )
        await menu
          .getByRole('button', { name: 'Refresh session', exact: true })
          .click()
        await refreshed
        await expect(receipt).toHaveCount(0)
        await expect(page).toHaveURL(
          (url) =>
            url.pathname === `/devices/${device.id}` &&
            url.searchParams.get('tab') === 'activity',
        )
      } else {
        const other = {
          ...device,
          id: '22334455-2233-4233-8233-223344552233',
          name: 'Other synthetic Mac',
          deviceName: null,
          logicalName: null,
        }
        await page.route(
          (url) => url.pathname === '/api/v1/devices',
          (route) =>
            route.fulfill({
              json: {
                ...ownerReadResponseFixtures.listDevices,
                items: [device, other],
              },
            }),
        )
        await page.route(`**/api/v1/devices/${other.id}`, (route) =>
          route.fulfill({
            json: {
              ...other,
              livenessEvaluation:
                ownerReadResponseFixtures.listDevices.livenessEvaluation,
            },
          }),
        )
        await page
          .getByRole('link', { name: 'Back to results', exact: true })
          .click()
        const otherLink = page.getByRole('link', {
          name: other.name,
          exact: true,
        })
        await expect(otherLink).toBeVisible()
        await otherLink.click()
        await expect(page).toHaveURL(new RegExp(`/devices/${other.id}`, 'u'))
        await expect(receipt).toHaveCount(0)
      }
    } finally {
      releaseResponse()
    }
  })
}

for (const action of [
  'Restart',
  'Request inventory',
  'Retire',
  'Release for re-enrolment',
] as const) {
  test(`embedded MDM rechecks the pairing before ${action}`, async ({
    page,
  }) => {
    await installConsole(page, { signedInOwner: true })
    const { proof } = await installVerifiedMac(page, {
      ade: false,
      inventoryAvailable: true,
    })
    const writes: string[] = []
    await page.route(
      (url) => url.pathname.startsWith('/api/v1/mdm/'),
      (route) => {
        if (route.request().method() === 'GET') return route.fallback()
        writes.push(new URL(route.request().url()).pathname)
        return route.fulfill({ status: 409 })
      },
    )
    await page.goto(`/devices/${device.id}`)
    const embedded = page.getByRole('region', { name: 'MDM record evidence' })
    if (action === 'Restart' || action === 'Request inventory')
      await embedded
        .getByRole('button', { name: 'MDM actions', exact: true })
        .click()
    const open = embedded.getByRole('button', { name: action, exact: true })
    await expect(open).toBeEnabled()
    if (action === 'Request inventory') {
      proof.reverse = undefined
      await open.click()
      await expect(
        embedded.getByRole('status').filter({
          hasText: /could not be verified|Request was not accepted/u,
        }),
      ).toBeVisible()
    } else {
      await open.click()
      const dialog = page.getByRole('dialog', {
        name:
          action === 'Restart'
            ? /^Restart device/u
            : action === 'Retire'
              ? /^Retire /u
              : /^Release /u,
      })
      await expect(dialog).toBeVisible()
      proof.reverse = undefined
      const submit =
        action === 'Restart'
          ? 'Restart'
          : action === 'Retire'
            ? 'Retire enrolment'
            : 'Release channel'
      await dialog.getByRole('button', { name: submit, exact: true }).click()
      const feedback = dialog.getByRole(
        action === 'Restart' ? 'status' : 'alert',
      )
      await expect(feedback).not.toBeEmpty()
    }
    expect(writes).toEqual([])
  })
}

for (const [action, command] of [
  ['Restart', 'RestartDevice'],
  ['Shut down', 'ShutDownDevice'],
] as const) {
  test(`embedded power retains the ${action} request through agent refresh and tabs`, async ({
    page,
  }) => {
    await installConsole(page, { signedInOwner: true })
    const { proof, enrolmentId } = await installVerifiedMac(page, {
      shutdownAvailable: true,
    })
    let failRefresh = false
    await page.route(
      (url) => url.pathname === `/api/v1/devices/${device.id}`,
      (route) => {
        if (!failRefresh) return route.fallback()
        failRefresh = false
        return route.fulfill({ status: 503 })
      },
    )
    const posts: { key: string; body: unknown }[] = []
    await page.route(
      `**/api/v1/mdm/enrolments/${enrolmentId}/remote-operations`,
      (route) => {
        posts.push({
          key: route.request().headers()['idempotency-key'] ?? '',
          body: route.request().postDataJSON(),
        })
        return route.abort('failed')
      },
    )
    await page.goto(`/devices/${device.id}`)
    const embedded = page.getByRole('region', { name: 'MDM record evidence' })
    const menu = embedded.getByRole('button', {
      name: 'MDM actions',
      exact: true,
    })
    const dialog = page.getByRole('dialog', { name: `${action} device?` })
    const review = async () => {
      await expect(menu).toBeVisible()
      if ((await menu.getAttribute('aria-expanded')) === 'false')
        await menu.click()
      await embedded.getByRole('button', { name: action, exact: true }).click()
      await expect(dialog).toContainText(enrolmentId)
    }
    const submit = dialog.getByRole('button', { name: action, exact: true })
    await review()
    await submit.click()
    await expect(dialog.getByRole('status')).toContainText(
      'The queue result is unknown.',
    )
    await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
    const refreshDevice = async () => {
      await page
        .locator('header.device-record__summary')
        .getByRole('button', { name: 'Actions', exact: true })
        .click()
      await page
        .getByRole('button', { name: 'Refresh device', exact: true })
        .click()
      await page.keyboard.press('Escape')
    }
    failRefresh = true
    await refreshDevice()
    await expect(
      page.getByText(/Device refresh could not be completed/u),
    ).toBeVisible()
    await expect(embedded).toBeHidden()
    await refreshDevice()
    await expect(embedded).toBeVisible()
    const tabs = page.getByRole('navigation', { name: 'Device record tabs' })
    await tabs.getByRole('link', { name: 'Activity', exact: true }).click()
    await tabs.getByRole('link', { name: 'Overview', exact: true }).click()
    proof.reverse = undefined
    const poll = () =>
      page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
    await poll()
    await expect(embedded).toBeHidden()
    expect(posts).toHaveLength(1)
    proof.reverse = device.id
    await poll()
    await review()
    await submit.click()
    await expect(dialog.getByRole('status')).toContainText(
      'The queue result is unknown.',
    )
    expect(posts).toEqual([
      { key: expect.stringMatching(/^[a-f0-9-]{36}$/u), body: { command } },
      posts[0],
    ])
  })
}

test('embedded power isolates unresolved requests by enrolment and session and rechecks eligibility', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  let currentOwner = owner
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      headers: { 'Set-Cookie': csrfCookie },
      json: { ...currentOwner, capabilities: roleCapabilities.owner },
    }),
  )
  await page.route('**/api/v1/session/refresh', (route) =>
    route.fulfill({
      headers: { 'Set-Cookie': csrfCookie },
      json: {
        session: { ...currentOwner, capabilities: roleCapabilities.owner },
      },
    }),
  )
  const first = await installVerifiedMac(page)
  const other = await installVerifiedMac(page, {
    enrolmentId: '80808080-8080-4080-8080-808080808080',
  })
  other.proof.forward = first.enrolmentId
  const posts: { target: string; key: string }[] = []
  await page.route('**/api/v1/mdm/enrolments/*/remote-operations', (route) => {
    const request = route.request()
    expect(request.postDataJSON()).toEqual({ command: 'RestartDevice' })
    posts.push({
      target: new URL(request.url()).pathname.split('/').at(-2)!,
      key: request.headers()['idempotency-key'] ?? '',
    })
    return route.abort('failed')
  })
  await page.goto(`/devices/${device.id}`)
  const embedded = page.getByRole('region', { name: 'MDM record evidence' })
  const menu = embedded.getByRole('button', {
    name: 'MDM actions',
    exact: true,
  })
  const dialog = page.getByRole('dialog', { name: 'Restart device?' })
  const submit = dialog.getByRole('button', { name: 'Restart', exact: true })
  const review = async (enrolmentId: string) => {
    await expect(menu).toBeVisible()
    if ((await menu.getAttribute('aria-expanded')) === 'false')
      await menu.click()
    await embedded.getByRole('button', { name: 'Restart', exact: true }).click()
    await expect(dialog).toContainText(enrolmentId)
  }
  const submitAndClose = async () => {
    await submit.click()
    await expect(dialog.getByRole('status')).toContainText(
      'The queue result is unknown.',
    )
    await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
  }
  await review(first.enrolmentId)
  await submitAndClose()
  const selectPair = async (enrolmentId: string) => {
    other.proof.forward = enrolmentId
    const detail = page.waitForResponse((response) => {
      const url = new URL(response.url())
      return (
        url.pathname === `/api/v1/mdm/enrolments/${enrolmentId}` &&
        !url.searchParams.has('view')
      )
    })
    await page.evaluate(() =>
      document.dispatchEvent(new Event('visibilitychange')),
    )
    await detail
  }
  await selectPair(other.enrolmentId)
  await review(other.enrolmentId)
  other.proof.restartAvailable = false
  await submit.click()
  await expect(dialog.getByRole('status')).toContainText(
    'could not be verified',
  )
  expect(posts).toHaveLength(1)
  other.proof.restartAvailable = true
  await submitAndClose()
  await selectPair(first.enrolmentId)
  await review(first.enrolmentId)
  await submitAndClose()
  currentOwner = { ...owner, userId: '44334433-4433-4433-8433-443344334433' }
  const { menu: session } = await openConsoleSessionPanel(page)
  await openConsoleSessionMenu(session)
  const refreshed = page.waitForResponse(
    (response) =>
      new URL(response.url()).pathname === '/api/v1/session/refresh',
  )
  await session
    .getByRole('button', { name: 'Refresh session', exact: true })
    .click()
  await refreshed
  await review(first.enrolmentId)
  await submitAndClose()
  expect(posts.map(({ target }) => target)).toEqual([
    first.enrolmentId,
    other.enrolmentId,
    first.enrolmentId,
    first.enrolmentId,
  ])
  expect(posts[2]).toEqual(posts[0])
  expect(new Set(posts.map(({ key }) => key)).size).toBe(3)
})

for (const action of ['retire', 'release'] as const) {
  test(`embedded MDM recovers the original ${action} receipt after a lost reply`, async ({
    page,
  }) => {
    await installConsole(page, { signedInOwner: true })
    const { proof, enrolmentId } = await installVerifiedMac(page, {
      ade: false,
    })
    const retired = action === 'retire'
    const path = retired
      ? 'enrolment-retirements'
      : 'enrolment-channel-releases'
    const requests: { key: string; body: unknown }[] = []
    await page.route(`**/api/v1/mdm/${path}`, (route) => {
      requests.push({
        key: route.request().headers()['idempotency-key'] ?? '',
        body: route.request().postDataJSON(),
      })
      if (requests.length === 1) {
        proof.enrolmentState = retired ? 'retired' : 'checked-out'
        proof.reverse = undefined
        return route.abort('failed')
      }
      return route.fulfill({
        json: {
          schemaVersion: 1,
          receipt: retired
            ? {
                retirementId: '55555555-5555-4555-8555-555555555555',
                retiredByOwnerUserId: owner.userId,
                retiredAt: activationAt,
                targetEnrolmentId: enrolmentId,
                enrolmentIds: [enrolmentId],
                publicState: 'retired',
                identityDisposition: 'retired-enrolment-denied',
                identityCount: 1,
                lineageCount: 1,
                parkedCommandCount: 0,
              }
            : {
                releaseId: '55555555-5555-4555-8555-555555555555',
                releasedByOwnerUserId: owner.userId,
                releasedAt: activationAt,
                targetEnrolmentId: enrolmentId,
                enrolmentCount: 1,
                publicState: 'released',
              },
        },
      })
    })
    await page.goto(`/devices/${device.id}`)
    const embedded = page.getByRole('region', { name: 'MDM record evidence' })
    await embedded
      .getByRole('button', {
        name: retired ? 'Retire' : 'Release for re-enrolment',
        exact: true,
      })
      .click()
    const dialog = page.getByRole('dialog', {
      name: retired ? /^Retire /u : /^Release /u,
    })
    await dialog
      .getByRole('button', {
        name: retired ? 'Retire enrolment' : 'Release channel',
        exact: true,
      })
      .click()
    await expect(dialog.getByRole('alert')).toContainText(/outcome.*unknown/u)
    expect(requests).toEqual([
      { key: expect.stringMatching(/^[0-9a-f-]{36}$/u), body: { enrolmentId } },
    ])
    await page.evaluate(() =>
      document.dispatchEvent(new Event('visibilitychange')),
    )
    await expect(embedded).toBeHidden()
    await expect(dialog).toBeHidden()
    const recovery = page.getByRole('region', {
      name: retired
        ? 'Check MDM retirement receipt'
        : 'Check MDM release receipt',
    })
    await expect(recovery).toContainText(enrolmentId)
    await recovery
      .getByRole('button', { name: 'Check receipt', exact: true })
      .click()
    const receipt = page.getByRole('status', { name: 'MDM lifecycle receipt' })
    await expect(receipt).toContainText(
      retired ? 'Enrolment retired.' : 'Channel released.',
    )
    await expect(receipt).toContainText(enrolmentId)
    expect(requests).toEqual([
      { key: requests[0]!.key, body: { enrolmentId } },
      { key: requests[0]!.key, body: { enrolmentId, receiptOnly: true } },
    ])
    await expect(recovery).toHaveCount(0)
    await expect(embedded).toBeHidden()
    proof.enrolmentState = 'active'
    proof.reverse = device.id
    await page.evaluate(() =>
      document.dispatchEvent(new Event('visibilitychange')),
    )
    await expect(embedded).toBeVisible()
    await expect(dialog).toHaveCount(0)
  })
}

test('verified enrolment actions use the existing Lock review and refuse an ambiguous target', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const channel = mdmDeviceEvidence.mdm.declarative.channels[0]!
  const second = {
    ...channel,
    enrolmentId: '77777777-7777-4777-8777-777777777777',
  }
  const { enrolmentId } = channel
  const serial = 'SYNTHETIC-MDM-01'
  let channels = [channel]
  let reverse: string | undefined = device.id
  let retired = false
  let writes = 0
  await page.route(`**/api/v1/devices/${device.id}/mdm`, (route) =>
    route.fulfill({
      json: {
        ...mdmDeviceEvidence,
        deviceId: device.id,
        mdm: {
          ...mdmDeviceEvidence.mdm,
          correlation: {
            ...mdmDeviceEvidence.mdm.correlation,
            status: 'verified',
            confidence: 'verified',
          },
          declarative: { ...mdmDeviceEvidence.mdm.declarative, channels },
        },
      },
    }),
  )
  await page.route(
    (url) => url.pathname === `/api/v1/mdm/enrolments/${enrolmentId}`,
    (route) =>
      route.fulfill({
        json: {
          enrolment: {
            ...mdmDetailFixture.enrolment,
            enrolmentId,
            platform: 'macos',
            modelFamily: 'Mac',
            serialNumber: serial,
            state: retired ? 'retired' : 'active',
            ...(retired ? { inactivity: undefined } : {}),
            correlation: 'verified',
          },
          ...(reverse ? { verifiedAgentDeviceId: reverse } : {}),
          actions: mdmDetailFixture.actions
            .filter(({ action }) => action !== 'clear-passcode')
            .map((item) =>
              retired
                ? {
                    ...item,
                    available: false,
                    reason: 'Enrolment is not active.',
                  }
                : item.action === 'lock' || item.action === 'erase'
                  ? { ...item, available: true, reason: null }
                  : item,
            ),
          lostMode: null,
        },
      }),
  )
  await page.route(
    '**/api/v1/mdm/enrolments/*/destructive-commands',
    (route) => {
      writes += 1
      return route.fulfill({ status: 409, json: {} })
    },
  )

  const open = async () => {
    await page.goto(`/devices/${device.id}?tab=overview`)
    await page.getByRole('button', { name: 'Actions', exact: true }).click()
    return page.getByRole('region', { name: 'Device actions', exact: true })
  }
  let actions = await open()
  await expect(
    actions.getByRole('button', { name: 'Erase', exact: true }),
  ).toBeEnabled()
  await expect(
    actions.getByRole('button', { name: 'Retire', exact: true }),
  ).toBeEnabled()
  await actions.getByRole('button', { name: 'Lock', exact: true }).click()
  const lock = page.getByRole('dialog', { name: /^Lock /u })
  const confirm = lock.getByRole('button', { name: 'Lock device', exact: true })
  await expect(confirm).toBeDisabled()
  await lock.getByLabel('Six-digit unlock PIN').fill('012345')
  await expect(confirm).toBeDisabled()
  await lock.getByLabel('Confirmation', { exact: true }).fill(serial)
  await expect(confirm).toBeEnabled()
  expect(writes).toBe(0)
  reverse = undefined
  await confirm.click()
  await expect(lock.getByRole('alert')).toContainText(
    'Request was not accepted',
  )
  expect(writes).toBe(0)
  reverse = device.id
  channels = [channel, second]
  await confirm.click()
  await expect(lock.getByRole('alert')).toContainText(
    'Request was not accepted',
  )
  expect(writes).toBe(0)

  actions = await open()
  await expect(
    actions.getByText(/More than one MDM enrolment is linked/u),
  ).toBeVisible()
  await expect(
    actions.getByRole('link', { name: /MDM enrolment [0-9a-f]/u }),
  ).toHaveCount(2)
  await expect(
    actions.getByRole('button', { name: 'Lock', exact: true }),
  ).toHaveCount(0)
  channels = []
  actions = await open()
  await expect(
    actions.getByText(/No verified MDM enrolment is linked/u),
  ).toBeVisible()
  await expect(
    actions.getByRole('link', { name: 'View MDM enrolments', exact: true }),
  ).toBeVisible()

  channels = [channel]
  const retirementKeys: string[] = []
  await page.route('**/api/v1/mdm/enrolment-retirements', (route) => {
    expect(route.request().postDataJSON()).toEqual({
      enrolmentId,
      ...(retirementKeys.length > 0 ? { receiptOnly: true } : {}),
    })
    retired = true
    reverse = undefined
    retirementKeys.push(route.request().headers()['idempotency-key'] ?? '')
    if (retirementKeys.length === 1) return route.abort('failed')
    return route.fulfill({
      json: {
        schemaVersion: 1,
        receipt: {
          retirementId: '55555555-5555-4555-8555-555555555555',
          retiredByOwnerUserId: owner.userId,
          retiredAt: '2026-10-25T09:00:00Z',
          targetEnrolmentId: enrolmentId,
          enrolmentIds: [enrolmentId],
          publicState: 'retired',
          identityDisposition: 'retired-enrolment-denied',
          identityCount: 1,
          lineageCount: 1,
          parkedCommandCount: 0,
        },
      },
    })
  })
  actions = await open()
  await actions.getByRole('button', { name: 'Retire', exact: true }).click()
  const retire = page.getByRole('dialog', { name: /^Retire /u })
  await retire
    .getByRole('button', { name: 'Retire enrolment', exact: true })
    .click()
  await expect(retire.getByRole('alert')).toContainText(/outcome.*unknown/u)
  await retire
    .getByRole('button', { name: 'Retire enrolment', exact: true })
    .click()
  await expect(retire).toHaveCount(0)
  expect(retirementKeys).toHaveLength(2)
  expect(retirementKeys[0]).toBeTruthy()
  expect(retirementKeys[1]).toBe(retirementKeys[0])
  await expect(
    actions.getByRole('button', { name: 'Retire', exact: true }),
  ).toHaveCount(0)
  await expect(actions.getByText(/Enrolment retired\./u)).toBeVisible({
    timeout: 2000,
  })
  await expect(
    actions.getByText(/MDM eligibility could not be checked/u),
  ).toHaveCount(0)
})

test('verified enrolment actions place Lost Mode first on an eligible mobile record', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const { enrolmentId } = mdmDetailFixture.enrolment
  await page.route(
    (url) => url.pathname === `/api/v1/mdm/enrolments/${enrolmentId}`,
    (route) =>
      route.fulfill({
        json: {
          ...mdmDetailFixture,
          actions: mdmDetailFixture.actions.map((item) =>
            item.action === 'erase'
              ? { ...item, available: true, reason: null }
              : item,
          ),
          lostMode: {
            actions: [
              { action: 'enable-lost-mode', available: true, reason: null },
            ],
            parked: [],
          },
        },
      }),
  )
  await page.goto(`/devices/enrolments/${enrolmentId}?tab=overview`)
  await page.getByRole('button', { name: 'Actions', exact: true }).click()
  const actions = page.getByRole('region', {
    name: 'Device actions',
    exact: true,
  })
  const lost = actions.getByRole('button', {
    name: 'Enable Lost Mode',
    exact: true,
  })
  await expect(lost).toBeEnabled()
  const buttons = await actions.getByRole('button').allTextContents()
  const eraseIndex = buttons.findIndex((name) =>
    /^Erase(?: device)?$/u.test(name.trim()),
  )
  expect(eraseIndex).toBeGreaterThanOrEqual(0)
  expect(
    buttons.findIndex((name) => name.trim() === 'Enable Lost Mode'),
  ).toBeLessThan(eraseIndex)
  await lost.click()
  const review = page.getByRole('dialog', { name: /^Enable Lost Mode on/u })
  await expect(
    review.getByRole('button', { name: 'Enable Lost Mode', exact: true }),
  ).toBeDisabled()
  await review.getByRole('button', { name: 'Cancel', exact: true }).click()
  await expect(review).toBeHidden()
})

test('single-device and bulk inventory actions send the same refresh request', async ({
  page,
}) => {
  await installConsole(page, { inventoryOperator: true })
  const enrolmentId = mdmDeviceEvidence.mdm.declarative.channels[0]!.enrolmentId
  const secondEnrolmentId = '77777777-7777-4777-8777-777777777777'
  const mdmPath = `/api/v1/devices/${device.id}/mdm`
  const enrolmentPath = `/api/v1/mdm/enrolments/${enrolmentId}`
  const detail = {
    ...mdmDetailFixture,
    enrolment: {
      ...mdmDetailFixture.enrolment,
      enrolmentId,
      platform: 'macos',
      modelFamily: 'Mac',
      osVersion: '27.0',
      correlation: 'verified',
    },
    inventory: { status: 'unavailable', items: [] },
    installedApplications: null,
    lostMode: null,
    settingsCommands: null,
    actions: mdmDetailFixture.actions.filter(
      ({ action }) => !['lock', 'erase', 'clear-passcode'].includes(action),
    ),
  }
  // The linked Mac comes from the agent list. The MDM-only list must not
  // include the verified enrolment from its detail response.
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/enrolments',
    (route) =>
      route.fulfill({
        json: {
          enrolments: [
            {
              ...ownerReadResponseFixtures.getMDMEnrolments.enrolments[0]!,
              enrolmentId: secondEnrolmentId,
              platform: 'macos',
              modelFamily: 'Mac',
              osVersion: '27.0',
            },
          ],
          nextCursor: null,
        },
      }),
  )
  const inventoryRequests: unknown[] = []
  const commandUuid = 'b0673f58-ddde-4932-bbea-afa68d49476b'
  const deliveryReads: string[] = []
  await page.route(
    (url) =>
      [enrolmentId, secondEnrolmentId].some(
        (id) => url.pathname === `/api/v1/mdm/enrolments/${id}/commands`,
      ) && url.searchParams.get('commandUuid') === commandUuid,
    (route) => {
      const { pathname } = new URL(route.request().url())
      const id = pathname.split('/').at(-2)!
      deliveryReads.push(id)
      if (id === enrolmentId) return route.fulfill({ status: 503 })
      return route.fulfill({
        json: {
          commands: [
            {
              commandUuid,
              requestType: 'DeviceInformation',
              state: 'acknowledged',
              queuedAt: '2026-10-12T09:00:00.000Z',
              failure: null,
            },
          ],
          nextCursor: null,
        },
      })
    },
  )
  const lastSecurityAnswer = '2026-10-12T09:00:00.000Z'
  await page.route('**/api/v1/mdm/inventory-queries', (route) => {
    inventoryRequests.push(route.request().postDataJSON())
    return route.fulfill({
      status: 202,
      json: {
        commandUuid,
        requestType: 'DeviceInformation',
        expiresAt: '2026-10-13T09:00:00Z',
      },
    })
  })
  await page.route(
    (url) => url.pathname === mdmPath && url.search === '?view=identity',
    (route) => route.fulfill({ json: { deviceId: device.id, enrolmentId } }),
  )
  await page.route(`**${mdmPath}`, (route) =>
    route.fulfill({
      json: {
        ...mdmDeviceEvidence,
        deviceId: device.id,
        mdm: {
          ...mdmDeviceEvidence.mdm,
          osVersion: '27.0',
          supportFlags: [],
          correlation: {
            ...mdmDeviceEvidence.mdm.correlation,
            status: 'verified',
            confidence: 'verified',
          },
        },
      },
    }),
  )
  await page.route(`**${enrolmentPath}`, (route) =>
    route.fulfill({
      json:
        inventoryRequests.length === 0
          ? detail
          : {
              ...detail,
              inventoryAnswers: {
                SecurityInfo: lastSecurityAnswer,
                CertificateList: null,
              },
            },
    }),
  )
  await signIn(page)
  await openDeviceRecord(page)
  await page.getByRole('button', { name: 'Actions', exact: true }).click()
  await page
    .getByRole('region', { name: 'Queued commands' })
    .getByRole('link', { name: 'Request MDM inventory', exact: true })
    .click()
  await expect(page).toHaveURL(
    new RegExp(`/devices/enrolments/${enrolmentId}\\?tab=overview$`, 'u'),
  )
  const launchActions = page.getByRole('button', {
    name: 'Actions',
    exact: true,
  })
  const actions = page.getByRole('region', { name: 'Device actions' })
  await expect(launchActions).toHaveAttribute('aria-expanded', 'false')
  await expect(actions).toHaveCount(0)
  await launchActions.click()
  const requestInventory = actions.getByRole('button', {
    name: 'Request inventory',
    exact: true,
  })
  await expect(requestInventory).toBeEnabled()
  expect(inventoryRequests).toEqual([])
  await requestInventory.click()
  await expect
    .poll(() => inventoryRequests)
    .toEqual([{ enrolmentId, requestType: 'RefreshInventory' }])
  await expect(actions.getByRole('status')).toContainText('Inventory requested')
  await page
    .getByRole('button', { name: 'Refresh enrolment', exact: true })
    .click()
  await expect(launchActions).toHaveAttribute('aria-expanded', 'false')
  await launchActions.click()
  const answers = actions.getByRole('region', {
    name: 'Last inventory answers',
  })
  await expect(
    answers.locator(`time[datetime="${lastSecurityAnswer}"]`),
  ).toBeVisible()
  await expect(answers.getByText('Not yet received')).toBeVisible()

  await openConsoleSection(page, 'Devices')
  const rows = page.getByRole('table', { name: 'All devices' }).getByRole('row')
  const bulkIds = [enrolmentId, secondEnrolmentId]
  for (const href of [
    `/devices/${device.id}`,
    `/devices/enrolments/${secondEnrolmentId}`,
  ]) {
    await rows
      .filter({ has: page.locator(`a[href="${href}"]`) })
      .getByRole('checkbox')
      .check()
  }
  const bulkActions = page.getByRole('region', {
    name: 'Bulk actions for checked devices',
  })
  await bulkActions
    .getByRole('button', { name: 'Send MDM command', exact: true })
    .click()
  await bulkActions
    .getByRole('group', { name: 'MDM commands' })
    .getByRole('button', { name: 'Request inventory', exact: true })
    .click()
  const review = page.getByRole('dialog', {
    name: 'Request inventory on 2 devices?',
  })
  await expect(review).toBeVisible()
  expect(inventoryRequests).toHaveLength(1)
  await review
    .getByRole('button', { name: 'Request inventory', exact: true })
    .click()
  await expect(
    page
      .getByRole('status')
      .filter({ hasText: 'accepted into the queue for 2 of 2' }),
  ).toBeVisible()
  await page
    .locator('summary')
    .filter({ hasText: /^More actions$/u })
    .click()
  const showHidden = page.getByRole('checkbox', { name: /^Show hidden/ })
  // This controlled input follows the URL after the router commits the change.
  await showHidden.click()
  await expect(page).toHaveURL(
    (url) => url.searchParams.get('showHidden') === '1',
  )
  await expect(showHidden).toBeChecked()
  const receipts = page.getByRole('list', { name: 'Queued command receipts' })
  const receipt = receipts.getByRole('listitem').filter({
    hasText: secondEnrolmentId,
  })
  await expect(receipt).toBeVisible()
  await receipt.getByRole('button', { name: 'Refresh delivery' }).click()
  await expect(receipt).toContainText('Acknowledged')
  expect(deliveryReads).toEqual([secondEnrolmentId])
  await expect(
    bulkActions.getByText('2 devices checked', { exact: true }),
  ).toBeVisible()
  await bulkActions
    .getByRole('button', { name: 'Clear selection', exact: true })
    .click()
  await expect(bulkActions).toHaveCount(0)
  await expect(receipt).toBeVisible()

  const refreshAll = page.getByRole('button', {
    name: 'Refresh all delivery statuses',
  })
  await expect(
    refreshAll,
    'one action refreshes the whole receipt list',
  ).toBeVisible()
  await refreshAll.click()
  await expect(
    receipts.getByRole('listitem').filter({ hasText: enrolmentId }),
  ).toContainText('Delivery status unavailable.')
  await expect(refreshAll).toBeEnabled()
  await expect(receipt).toContainText('Acknowledged')
  expect(deliveryReads.slice(1).sort()).toEqual([...bulkIds].sort())
  const bulkRequests = inventoryRequests.slice(1)
  expect(bulkRequests).toHaveLength(2)
  expect(bulkRequests).toEqual(
    expect.arrayContaining(
      bulkIds.map((id) => ({
        enrolmentId: id,
        requestType: 'RefreshInventory',
      })),
    ),
  )
})

function mobilePowerDetail() {
  return {
    ...mdmDetailFixture,
    enrolment: {
      ...mdmDetailFixture.enrolment,
      modelFamily: 'iPad',
      supervised: true,
    },
    channelHold: { state: 'open', heldUntil: null },
    actions: mdmDetailFixture.actions
      .filter(({ action }) => action !== 'lock' && action !== 'erase')
      .map((item) => {
        if (item.action === 'restart')
          return { ...item, available: true, reason: null }
        if (item.action === 'shutdown')
          return { ...item, reason: 'Device shutdown permission is required.' }
        return item
      }),
  }
}

function holdBulkFixtureReply() {
  let resolve!: () => void
  const promise = new Promise<void>((release) => {
    resolve = release
  })
  return { promise, resolve }
}

async function selectBulkPhoneFixture(
  page: Page,
  count: number,
  beforeEligibility: (index: number) => Promise<void>,
) {
  await installConsole(page, { signedInOwner: true })
  const base = mdmDetailFixture
  const enrolments = Array.from({ length: count }, (_, index) => ({
    ...base.enrolment,
    enrolmentId: `30303030-3030-4030-8030-${String(index).padStart(12, '0')}`,
    serialNumber: `BULK-FIXTURE-${String(index).padStart(2, '0')}`,
    lastSeenAt: new Date().toISOString(),
  }))
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/enrolments',
    (route) => {
      const search =
        new URL(route.request().url()).searchParams
          .get('search')
          ?.toLowerCase() ?? ''
      return route.fulfill({
        json: {
          enrolments: enrolments.filter(({ serialNumber }) =>
            serialNumber.toLowerCase().includes(search),
          ),
          nextCursor: null,
        },
      })
    },
  )
  await page.route(
    (url) =>
      url.pathname.startsWith('/api/v1/mdm/enrolments/') &&
      url.searchParams.get('view') === 'eligibility',
    async (route) => {
      const id = new URL(route.request().url()).pathname.split('/').at(-1)
      const index = enrolments.findIndex(
        ({ enrolmentId }) => enrolmentId === id,
      )
      if (index === -1) return route.fallback()
      await beforeEligibility(index)
      return route.fulfill({
        json: {
          enrolment: enrolments[index],
          actions: base.actions.map((item) =>
            item.action === 'restart'
              ? { ...item, available: true, reason: null }
              : item,
          ),
          lostMode: null,
        },
      })
    },
  )
  await page.goto('/')
  await openConsoleSection(page, 'Devices')
  const rows = page.getByRole('table', { name: 'All devices' }).getByRole('row')
  for (const { enrolmentId } of enrolments) {
    await rows
      .filter({
        has: page.locator(`a[href="/devices/enrolments/${enrolmentId}"]`),
      })
      .getByRole('checkbox')
      .check()
  }
}

test('a refused fleet read drops the bulk selection and all retained names', async ({
  page,
}) => {
  await selectBulkPhoneFixture(page, 2, async () => {})
  const bar = page.getByRole('region', {
    name: 'Bulk actions for checked devices',
  })
  await expect(bar).toBeVisible()
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/enrolments',
    (route) => route.fulfill({ status: 403, json: {} }),
  )
  await page
    .getByRole('searchbox', { name: 'Search', exact: true })
    .fill('BULK-FIXTURE-00')
  await expect(
    page.getByText('The fleet could not be loaded', { exact: true }),
  ).toBeVisible()
  await expect(bar).toHaveCount(0, { timeout: 2500 })
  await expect(page.getByText('BULK-FIXTURE-01', { exact: true })).toHaveCount(
    0,
  )
})

test('reviewed bulk bar keeps filtered selections visible and sends only reviewed devices', async ({
  page,
}) => {
  const writes: string[] = []
  await selectBulkPhoneFixture(page, 2, async () => {})
  await page.route('**/api/v1/mdm/enrolments/*/remote-operations', (route) => {
    const enrolmentId = new URL(route.request().url()).pathname
      .split('/')
      .at(-2)!
    writes.push(enrolmentId)
    return route.fulfill({
      status: 202,
      json: {
        enrolmentId,
        commandUuid: enrolmentId,
        command: 'RestartDevice',
        state: 'queued',
        requestedAt: activationAt,
      },
    })
  })
  const bar = page.getByRole('region', {
    name: 'Bulk actions for checked devices',
  })
  await expect(bar).toHaveCount(1)
  await expect(
    page.getByRole('region', { name: 'Bulk MDM actions' }),
  ).toHaveCount(0)
  await expect(
    bar.getByRole('button', { name: 'Restart', exact: true }),
  ).toBeVisible()
  await expect(
    bar.getByRole('button', { name: 'Lock', exact: true }),
  ).toBeHidden()
  await bar.getByRole('button', { name: 'More actions', exact: true }).click()
  await expect(
    bar.getByRole('button', { name: 'Lock', exact: true }),
  ).toBeVisible()

  await page
    .getByRole('searchbox', { name: 'Search', exact: true })
    .fill('BULK-FIXTURE-00')
  await expect(
    bar.getByText('1 checked device outside these results'),
  ).toBeVisible()
  await bar.getByRole('button', { name: 'Restart', exact: true }).click()
  const review = page.getByRole('dialog', {
    name: 'Restart on multiple devices?',
  })
  await expect(review.getByText(/Eligible: 1. Skipped: 1/u)).toBeVisible()
  await expect(
    review.getByText(/Skipped: Outside the current results/u),
  ).toBeVisible()
  expect(writes).toEqual([])
  await review
    .getByRole('button', { name: 'Queue Restart', exact: true })
    .click()
  await expect
    .poll(() => writes)
    .toEqual(['30303030-3030-4030-8030-000000000000'])
})

test('bulk restart shows review and sending progress from Devices', async ({
  page,
}) => {
  const firstReview = holdBulkFixtureReply()
  const secondReview = holdBulkFixtureReply()
  const firstSend = holdBulkFixtureReply()
  const secondSend = holdBulkFixtureReply()
  const requests: string[] = []
  await selectBulkPhoneFixture(page, 2, (index) =>
    index === 0 ? firstReview.promise : secondReview.promise,
  )
  await page.route(
    '**/api/v1/mdm/enrolments/*/remote-operations',
    async (route) => {
      const path = new URL(route.request().url()).pathname
      const enrolmentId = path.split('/').at(-2)!
      requests.push(enrolmentId)
      await (requests.length === 1 ? firstSend.promise : secondSend.promise)
      return route.fulfill({
        status: 202,
        json: {
          enrolmentId,
          commandUuid: enrolmentId,
          command: 'RestartDevice',
          state: 'queued',
          requestedAt: activationAt,
        },
      })
    },
  )
  const bulk = page.getByRole('region', {
    name: 'Bulk actions for checked devices',
  })
  try {
    await bulk.getByRole('button', { name: 'Restart', exact: true }).click()
    await expect(
      bulk.getByRole('status').filter({ hasText: 'Checking MDM enrolments' }),
      'review shows how many devices were checked',
    ).toContainText('0 of 2')
    firstReview.resolve()
    await expect(
      bulk.getByRole('status').filter({ hasText: 'Checking MDM enrolments' }),
    ).toContainText('1 of 2')
    secondReview.resolve()
    const review = page.getByRole('dialog', {
      name: 'Restart on multiple devices?',
    })
    await expect(review).toBeVisible()
    expect(requests).toEqual([])
    await review.getByRole('button', { name: 'Queue Restart' }).click()
    await expect(
      bulk.getByRole('status').filter({ hasText: 'Sending MDM commands' }),
    ).toContainText('0 of 2')
    await expect.poll(() => requests.length).toBe(1)
    firstSend.resolve()
    await expect(
      bulk.getByRole('status').filter({ hasText: 'Sending MDM commands' }),
    ).toContainText('1 of 2')
    await expect.poll(() => requests.length).toBe(2)
    secondSend.resolve()
    await expect(
      bulk.getByRole('link', { name: 'View queued command' }),
    ).toHaveCount(2)
  } finally {
    firstReview.resolve()
    secondReview.resolve()
    firstSend.resolve()
    secondSend.resolve()
  }
})

test('bulk lock shows verification and keeps a long target list scrollable', async ({
  page,
}) => {
  const verification = holdBulkFixtureReply()
  const count = 14
  await selectBulkPhoneFixture(page, count, () => verification.promise)
  const writes: string[] = []
  await page.route(
    '**/api/v1/mdm/enrolments/*/destructive-commands',
    (route) => {
      writes.push(route.request().url())
      return route.fulfill({ status: 400 })
    },
  )
  const bulk = page.getByRole('region', {
    name: 'Bulk actions for checked devices',
  })
  const dialog = page.getByRole('dialog', { name: `Lock ${count} devices?` })
  try {
    await bulk
      .getByRole('button', { name: 'More actions', exact: true })
      .click()
    await bulk.getByRole('button', { name: 'Lock', exact: true }).click()
    await expect(
      bulk.getByRole('status').filter({ hasText: 'Verifying' }),
      'verification is visible before confirmation',
    ).toContainText(`0 of ${count}`)
    await expect(dialog).toHaveCount(0)
    verification.resolve()
    await expect(dialog).toBeVisible()
    const list = dialog.getByRole('list', {
      name: 'Exact MDM devices for this command',
    })
    await expect(list.getByRole('listitem')).toHaveCount(count)
    expect(
      await list.evaluate((node) => {
        node.scrollTop = node.scrollHeight
        return node.scrollTop > 0
      }),
    ).toBe(true)
    await expect(
      dialog.getByLabel('Confirmation', { exact: true }),
    ).toBeInViewport()
    await expect(
      dialog.getByRole('button', {
        name: `Lock ${count} devices`,
        exact: true,
      }),
    ).toBeInViewport()
    await expect(
      dialog.getByRole('button', {
        name: `Lock ${count} devices`,
        exact: true,
      }),
    ).toBeDisabled()
    await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
    await expect(dialog).toHaveCount(0)
    expect(writes).toEqual([])
  } finally {
    verification.resolve()
  }
})

test('Shared iPad analytics actions are reachable and send explicit booleans', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const base = mobilePowerDetail()
  const { enrolmentId, serialNumber } = base.enrolment
  const path = `/api/v1/mdm/enrolments/${enrolmentId}`
  const commandUuid = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
  const actions = [
    'device-name',
    'time-zone',
    'wallpaper',
    'data-roaming',
    'personal-hotspot',
    'bluetooth',
    'refresh-cellular-plans',
    'clear-restrictions-password',
    'shared-device-configuration',
    'log-out-user',
    'delete-user',
    'app-analytics',
    'diagnostic-submission',
  ].map((action) => ({
    action,
    available: action !== 'clear-restrictions-password',
    reason:
      action === 'clear-restrictions-password'
        ? 'Requires a regular iPad.'
        : null,
  }))
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/enrolments',
    (route) =>
      route.fulfill({
        json: { enrolments: [base.enrolment], nextCursor: null },
      }),
  )
  await page.route(`**${path}`, (route) =>
    route.fulfill({ json: { ...base, settingsCommands: { actions } } }),
  )
  const sent: unknown[] = []
  let allowDiagnostics = false
  await page.route('**/api/v1/mdm/enrolments/*/settings-commands', (route) => {
    const request = route.request()
    expect(new URL(request.url()).pathname).toBe(`${path}/settings-commands`)
    expect(request.method()).toBe('POST')
    const body = request.postDataJSON() as { item: string }
    sent.push(body)
    if (body.item === 'DiagnosticSubmission' && !allowDiagnostics)
      return route.fulfill({ status: 400, json: { error: 'invalid-request' } })
    return route.fulfill({
      status: 202,
      json: {
        enrolmentId,
        commandUuid,
        command: 'Settings',
        item: body.item,
        state: 'queued',
        requestedAt: activationAt,
      },
    })
  })

  await page.goto('/')
  await openConsoleSection(page, 'Devices')
  await page
    .getByRole('table', { name: 'All devices' })
    .getByRole('link', { name: `iPad · ${serialNumber}`, exact: true })
    .click()
  await page.getByRole('button', { name: 'Actions', exact: true }).click()
  const settings = page.getByRole('region', { name: 'Device settings' })
  const receipt = settings.getByRole('link', { name: 'View queued command' })
  const open = async (name: string) => {
    await settings.getByRole('button', { name, exact: true }).click()
    const dialog = page.getByRole('dialog')
    await expect(dialog).toBeVisible()
    return dialog
  }
  const analyticsLabel = 'Set app analytics sharing'
  const analytics = await open(analyticsLabel)
  const analyticsFlag = analytics.getByRole('checkbox', {
    name: 'Share app analytics with developers',
  })
  await expect(analyticsFlag).not.toBeChecked()
  expect(sent).toEqual([])
  await analytics
    .getByRole('button', { name: analyticsLabel, exact: true })
    .click()
  await expect(receipt).toHaveAttribute(
    'href',
    `/devices/enrolments/${enrolmentId}?tab=activity&command=${commandUuid}`,
  )

  const diagnosticsLabel = 'Set diagnostic submission'
  const diagnostics = await open(diagnosticsLabel)
  await diagnostics
    .getByRole('checkbox', { name: 'Send diagnostics to Apple' })
    .check()
  const submit = diagnostics.getByRole('button', {
    name: diagnosticsLabel,
    exact: true,
  })
  await submit.click()
  await expect(diagnostics.getByRole('alert')).toContainText(
    'Request was not accepted.',
  )
  await expect(receipt).toHaveCount(0)
  allowDiagnostics = true
  await submit.click()
  await expect(receipt).toBeVisible()
  expect(sent).toEqual([
    { command: 'Settings', item: 'AppAnalytics', enabled: false },
    { command: 'Settings', item: 'DiagnosticSubmission', enabled: true },
    { command: 'Settings', item: 'DiagnosticSubmission', enabled: true },
  ])
})

test('a mobile restart queues only after confirmation and links its receipt', async ({
  page,
}) => {
  await installConsole(page, { operatorPreset: true })
  const { enrolmentId } = mdmDetailFixture.enrolment
  const enrolmentPath = `/api/v1/mdm/enrolments/${enrolmentId}`
  const commandUuid = 'f5791a0d-7f62-42df-9ec5-260a1c58f1d9'
  await page.route(`**${enrolmentPath}`, (route) =>
    route.fulfill({ json: mobilePowerDetail() }),
  )
  const requests: { method: string; path: string; body: unknown }[] = []
  await page.route('**/api/v1/mdm/enrolments/*/remote-operations', (route) => {
    const request = route.request()
    requests.push({
      method: request.method(),
      path: new URL(request.url()).pathname,
      body: request.postDataJSON(),
    })
    return route.fulfill({
      status: 202,
      json: {
        enrolmentId,
        commandUuid,
        command: 'RestartDevice',
        state: 'queued',
        requestedAt: '2026-10-13T09:00:00Z',
      },
    })
  })
  await signIn(page)
  await page.goto(`/devices/enrolments/${enrolmentId}?tab=overview`)
  await page.getByRole('button', { name: 'Actions', exact: true }).click()
  const actions = page.getByRole('region', { name: 'Device actions' })
  const restart = actions.getByRole('button', { name: 'Restart', exact: true })
  await expect(
    actions.getByRole('button', { name: 'Shut down', exact: true }),
  ).toBeDisabled()
  const dialog = page.getByRole('dialog', { name: 'Restart device?' })
  const receipt = actions.getByRole('link', { name: 'View queued command' })
  await restart.click()
  await expect(dialog).toBeVisible()
  await expect(
    dialog.getByText(
      `iPad · ${mdmDetailFixture.enrolment.serialNumber} enrolment ${enrolmentId}`,
      { exact: true },
    ),
  ).toBeVisible()
  expect(requests).toEqual([])
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
  await expect(dialog).toHaveCount(0)
  await expect(receipt).toHaveCount(0)
  expect(requests).toEqual([])

  await restart.click()
  await expect(dialog).toBeVisible()
  expect(requests).toEqual([])
  await dialog.getByRole('button', { name: 'Restart', exact: true }).click()
  await expect(receipt).toHaveAttribute(
    'href',
    `/devices/enrolments/${enrolmentId}?tab=activity&command=${commandUuid}`,
  )
  await expect(dialog).toHaveCount(0)
  expect(requests).toEqual([
    {
      method: 'POST',
      path: `${enrolmentPath}/remote-operations`,
      body: { command: 'RestartDevice' },
    },
  ])
})

for (const interruption of ['Activity', 'Refresh enrolment'] as const) {
  test(`an uncertain mobile restart replays the same request after ${interruption}`, async ({
    page,
  }) => {
    await installConsole(page, { operatorPreset: true })
    const detail = mobilePowerDetail()
    const { enrolmentId } = detail.enrolment
    const enrolmentPath = `/api/v1/mdm/enrolments/${enrolmentId}`
    const recordPath = `/devices/enrolments/${enrolmentId}`
    let releaseRefresh!: () => void
    const refreshHeld = new Promise<void>((resolve) => {
      releaseRefresh = resolve
    })
    let holdRefresh = false
    await page.route(`**${enrolmentPath}`, async (route) => {
      if (holdRefresh) await refreshHeld
      return route.fulfill({ json: detail })
    })
    const requests: string[] = []
    const queued = new Map<string, string>()
    const requestedAt = '2026-10-13T09:00:00Z'
    await page.route(`**${enrolmentPath}/remote-operations`, (route) => {
      const request = route.request()
      const key = request.headers()['idempotency-key']
      if (
        !key ||
        request.method() !== 'POST' ||
        request.postDataJSON()?.command !== 'RestartDevice'
      )
        return route.fulfill({ status: 400 })
      requests.push(key)
      let commandUuid = queued.get(key)
      if (commandUuid === undefined) {
        commandUuid = `4c3ccbd3-4072-44f8-bbf1-${String(queued.size + 1).padStart(12, '0')}`
        queued.set(key, commandUuid)
      }
      // The receiver queued it before losing the reply, so only the exact key
      // can return the first receipt rather than adding a second queue entry.
      if (requests.length === 1) return route.abort('failed')
      return route.fulfill({
        status: 202,
        json: {
          enrolmentId,
          commandUuid,
          command: 'RestartDevice',
          state: 'queued',
          requestedAt,
        },
      })
    })
    await page.route(`**${enrolmentPath}/commands`, (route) =>
      route.fulfill({
        json: {
          commands: [...queued.values()].map((commandUuid) => ({
            commandUuid,
            requestType: 'RestartDevice',
            state: 'queued',
            queuedAt: requestedAt,
            failure: null,
          })),
          nextCursor: null,
        },
      }),
    )
    await signIn(page)
    await page.goto(`${recordPath}?tab=overview`)
    const launchActions = page.getByRole('button', {
      name: 'Actions',
      exact: true,
    })
    await launchActions.click()
    const actions = page.getByRole('region', { name: 'Device actions' })
    const restart = actions.getByRole('button', {
      name: 'Restart',
      exact: true,
    })
    const dialog = page.getByRole('dialog', { name: 'Restart device?' })
    const confirm = dialog.getByRole('button', { name: 'Restart', exact: true })
    const receipt = actions.getByRole('link', { name: 'View queued command' })
    await restart.click()
    await confirm.click()
    await expect(dialog.getByRole('status')).toContainText(
      'The queue result is unknown.',
    )
    expect(requests).toHaveLength(1)
    const originalKey = requests[0]!
    const originalReceipt = queued.get(originalKey)!
    await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
    await expect(dialog).toHaveCount(0)

    if (interruption === 'Activity') {
      const tabs = page.getByRole('navigation', { name: 'Device record tabs' })
      await tabs.getByRole('link', { name: 'Activity' }).click()
      await expect(actions).toHaveCount(0)
      await expect(
        page.getByRole('rowheader', { name: 'RestartDevice' }),
      ).toBeVisible()
      await tabs.getByRole('link', { name: 'Overview' }).click()
    } else {
      holdRefresh = true
      try {
        await page
          .getByRole('button', { name: 'Refresh enrolment', exact: true })
          .click()
        await expect(actions).toHaveCount(0)
      } finally {
        releaseRefresh()
      }
    }

    await expect(launchActions).toHaveAttribute('aria-expanded', 'false')
    await launchActions.click()
    await restart.click()
    expect(requests).toEqual([originalKey])
    await confirm.click()
    await expect(dialog).toHaveCount(0)
    expect(requests).toEqual([originalKey, originalKey])
    expect([...queued.values()]).toEqual([originalReceipt])
    await expect(receipt).toHaveAttribute(
      'href',
      `${recordPath}?tab=activity&command=${originalReceipt}`,
    )

    // After a valid replay receipt, a newly confirmed restart is new work.
    await restart.click()
    await confirm.click()
    await expect(dialog).toHaveCount(0)
    expect(requests).toHaveLength(3)
    expect(requests[2]).not.toBe(originalKey)
    expect(queued.size).toBe(2)
  })
}

// Deliberately earlier than lastSeenAt: a check-in does not refresh app evidence.
const observedAt = '2026-10-12T09:00:00Z'
const reportedMDM = {
  ...mdmDetailFixture,
  installedApplications: {
    ...mdmDetailFixture.installedApplications,
    observedAt,
  },
}
const mdmOnlyEnrolments = [
  reportedMDM,
  {
    ...reportedMDM,
    enrolment: {
      ...reportedMDM.enrolment,
      enrolmentId: '77777777-7777-4777-8777-777777777777',
      serialNumber: 'SYNTHETIC-EMPTY',
    },
    installedApplications: {
      status: 'observed',
      observedAt,
      observedCount: 0,
      items: [],
    },
  },
  {
    ...reportedMDM,
    enrolment: {
      ...reportedMDM.enrolment,
      enrolmentId: '88888888-8888-4888-8888-888888888888',
      serialNumber: 'SYNTHETIC-UNREPORTED',
    },
    installedApplications: {
      status: 'unavailable',
      observedAt: null,
      observedCount: 0,
      items: [],
    },
  },
]

async function installMDMSoftwareFixture(
  page: Page,
  details: readonly {
    enrolment: { enrolmentId: string }
  }[] = mdmOnlyEnrolments,
) {
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/enrolments',
    (route) =>
      route.fulfill({
        json: {
          enrolments: details.map(({ enrolment }) => enrolment),
          nextCursor: null,
        },
      }),
  )
  for (const detail of details) {
    const path = `/api/v1/mdm/enrolments/${detail.enrolment.enrolmentId}`
    await page.route(
      (url) => url.pathname === path,
      (route) => {
        if (route.request().method() !== 'GET') return route.fallback()
        return route.fulfill({ json: detail })
      },
    )
  }
}

test('retired fleet records stay outside the default count and carry status in search', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  await seedSearchProof(page)
  const name = 'Fixture shared Mac'
  const active = { ...device, name, deviceName: name, liveness: 'current' }
  const previousContact = '2026-08-01T08:00:00Z'
  const retiredAt = '2026-08-05T08:00:00Z'
  const retired = {
    ...active,
    id: '44444444-4444-4444-8444-444444444444',
    lastSeenAt: previousContact,
    authorityStatus: 'revoked',
    liveness: null,
    revokedAt: retiredAt,
    retiredAt,
    retiredByOwnerUserId: owner.userId,
  }
  await page.route(
    (url) => url.pathname === '/api/v1/devices',
    (route) => {
      const filter = new URL(route.request().url()).searchParams.get('retired')
      const items =
        filter === 'false'
          ? [active]
          : filter === 'true'
            ? [retired]
            : [retired, active]
      return route.fulfill({
        json: {
          ...ownerReadResponseFixtures.listDevices,
          items,
          nextCursor: null,
        },
      })
    },
  )
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/ade-devices',
    (route) => {
      const result = {
        ...ownerReadResponseFixtures['ade.list'],
        devices: [],
        nextCursor: null,
      }
      return route.fulfill({
        json:
          new URL(route.request().url()).searchParams.get('view') === 'filtered'
            ? { ...result, fleetNoProfileCount: 0 }
            : result,
      })
    },
  )
  await page.goto('/devices')
  const table = page.getByRole('table', { name: 'All devices' })
  await expect(table.getByRole('link', { name, exact: true })).toHaveCount(1)
  await expect(table.getByRole('link', { name, exact: true })).toHaveAttribute(
    'href',
    new RegExp(`^/devices/${active.id}`),
  )
  await expect(
    page.getByText('1 loaded · 1 matching', { exact: true }),
  ).toBeVisible()
  await page.getByRole('link', { name: 'Retired', exact: true }).first().click()
  await expect(table.getByRole('link', { name, exact: true })).toHaveAttribute(
    'href',
    new RegExp(`^/devices/${retired.id}`),
  )
  await expect(
    page.getByText('1 loaded · 1 matching', { exact: true }),
  ).toBeVisible()

  await page.getByRole('button', { name: /^Search/u }).click()
  const search = page.getByRole('dialog', { name: 'Search BrewMDM' })
  const field = search.getByRole('combobox')
  await field.fill(name)
  const rows = search.getByRole('option').filter({ hasText: name })
  await expect(rows).toHaveCount(2)
  await expect(rows.first()).toContainText('Current')
  await expect(rows.first().locator('time')).toHaveAttribute(
    'datetime',
    new Date(active.lastSeenAt).toISOString(),
  )
  await expect(rows.last()).toContainText('Retired')
  await expect(rows.last().locator('time')).toHaveAttribute(
    'datetime',
    new Date(previousContact).toISOString(),
  )
  await field.press('Enter')
  await expect(page).toHaveURL(
    (url) => url.pathname === `/devices/${active.id}`,
  )
})

test('list return polish keeps the device result address in the footer and after clearing a command', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  await installMDMSoftwareFixture(page, [reportedMDM])
  const enrolmentId = reportedMDM.enrolment.enrolmentId
  const commandUuid = '55555555-5555-4555-8555-555555555555'
  await page.route(
    (url) => url.pathname === `/api/v1/mdm/enrolments/${enrolmentId}/commands`,
    (route) =>
      route.fulfill({
        json: {
          commands: [
            {
              commandUuid,
              requestType: 'DeviceInformation',
              queuedAt: activationAt,
              state: 'acknowledged',
              failure: null,
            },
          ],
          nextCursor: null,
        },
      }),
  )
  const address = (row: string) =>
    `/devices?search=Fixture&platform=macos&sort=name&direction=asc&mdmPages=2#fleet-row-${encodeURIComponent(row)}`
  const agentReturn = address(`agent:${device.id}`)
  const mdmReturn = address(`mdm:${enrolmentId}`)
  const withReturn = (path: string, params: Record<string, string>) =>
    `${path}?${new URLSearchParams(params)}`
  await page.goto(
    withReturn(`/devices/${device.id}`, {
      tab: 'overview',
      returnTo: agentReturn,
    }),
  )
  const footer = page.getByRole('link', {
    name: 'Back to devices',
    exact: true,
  })
  await expect(
    page.getByRole('link', { name: 'Back to results', exact: true }),
  ).toHaveAttribute('href', agentReturn)
  await expect(footer).toHaveAttribute('href', agentReturn)
  await footer.click()
  await expect(page).toHaveURL(`${localOrigin}${agentReturn}`)

  await page.goto(
    withReturn(`/devices/enrolments/${enrolmentId}`, {
      tab: 'activity',
      command: commandUuid,
      returnTo: mdmReturn,
    }),
  )
  await expect(
    page.getByText('DeviceInformation', { exact: true }),
  ).toBeVisible()
  await page.getByRole('link', { name: 'All MDM commands' }).click()
  await expect(page).toHaveURL(
    (url) =>
      !url.searchParams.has('command') &&
      url.searchParams.get('returnTo') === mdmReturn,
  )
  await page
    .getByRole('navigation', { name: 'Device record tabs' })
    .getByRole('link', { name: 'Overview' })
    .click()
  await page.getByRole('link', { name: 'Back to results', exact: true }).click()
  await expect(page).toHaveURL(`${localOrigin}${mdmReturn}`)

  for (const returnTo of ['', '//external.invalid/devices']) {
    await page.goto(
      withReturn(`/devices/${device.id}`, { tab: 'overview', returnTo }),
    )
    await expect(footer).toHaveAttribute('href', '/devices')
    await expect(
      page.getByRole('link', { name: 'Back to results', exact: true }),
    ).toHaveCount(0)
  }
})

for (const density of ['compact', 'comfortable'] as const) {
  for (const theme of ['light', 'dark'] as const) {
    test(`list return polish keeps narrow record tabs in view (${density}, ${theme})`, async ({
      page,
    }) => {
      await installConsole(page, { signedInOwner: true })
      await installMDMSoftwareFixture(page, [reportedMDM])
      await page.addInitScript(
        ({ density, theme, userId }) => {
          localStorage.setItem('brewmdm.appearance', theme)
          localStorage.setItem(`brewmdm.console.density.v1:${userId}`, density)
        },
        { density, theme, userId: owner.userId },
      )
      await page.setViewportSize({ width: 390, height: 844 })
      await page.goto(
        `/devices/enrolments/${reportedMDM.enrolment.enrolmentId}?tab=activity`,
      )
      await expect(page.locator('html')).toHaveAttribute(
        'data-density',
        density,
      )
      await expect(page.locator('html')).toHaveAttribute('data-theme', theme)
      const tabs = page.getByRole('navigation', { name: 'Device record tabs' })
      const activity = tabs.getByRole('link', { name: 'Activity' })
      const assertFits = async () => {
        await expect(tabs.locator('[aria-current="page"]')).toBeInViewport({
          ratio: 1,
        })
        expect(
          await tabs.evaluate(
            (tabStrip) => tabStrip.scrollWidth <= tabStrip.clientWidth,
          ),
        ).toBe(true)
      }
      await expect(activity).toHaveAttribute('aria-current', 'page')
      await assertFits()
      await page.setViewportSize({ width: 1440, height: 900 })
      const headings = await tabs
        .getByRole('link')
        .evaluateAll((links) =>
          links.map((link) => link.getBoundingClientRect().top),
        )
      expect(new Set(headings).size).toBe(1)
      await page.setViewportSize({ width: 390, height: 844 })
      await assertFits()
      const compliance = tabs.getByRole('link', { name: 'Compliance' })
      await compliance.focus()
      await compliance.press('Enter')
      await expect(compliance).toHaveAttribute('aria-current', 'page')
      await assertFits()
      await page.goBack()
      await expect(activity).toHaveAttribute('aria-current', 'page')
      await assertFits()
    })
  }
}

test('Devices reloads server views in another browser and imports local views without replacing them', async ({
  page,
  isolatedPage,
}) => {
  let settings = {
    revision: 1,
    columns: 'name,platform',
    views: [{ name: 'Fleet Macs', query: 'platform=macos', shared: false }],
    sharedViews: [{ name: 'Team iPads', query: 'platform=ipados' }],
    canShare: true,
  }
  const initialRevision = settings.revision
  const install = async (tab: Page) => {
    await installConsole(tab, { deviceViewAdmin: true })
    await tab.route('**/api/v1/settings/device-views', async (route) => {
      const request = route.request()
      expect(request.headers()['x-csrf-token']).toBe(csrf)
      if (request.method() === 'PUT') {
        const { expectedRevision, columns, views } = request.postDataJSON() as {
          expectedRevision: number
          columns: string
          views: typeof settings.views
        }
        expect(expectedRevision).toBe(settings.revision)
        settings = {
          ...settings,
          columns,
          views,
          revision: settings.revision + 1,
        }
      }
      await route.fulfill({ json: settings })
    })
  }
  await install(page)
  await signIn(page)
  await page.evaluate((id) => {
    localStorage.setItem(
      `brewmdm.devices.saved-views.v1:${id}`,
      JSON.stringify([
        { name: 'Fleet Macs', query: 'platform=ipados' },
        { name: 'Local iPads', query: 'platform=ipados' },
      ]),
    )
    localStorage.setItem(`brewmdm.devices.columns.v1:${id}`, 'name')
  }, owner.userId)
  const savedViewsSummary = (tab: Page) =>
    tab
      .locator('#console-content summary')
      .filter({ hasText: /^Saved views$/u })
  const upload = (tab: Page) =>
    tab.getByRole('button', { name: 'Upload browser preferences' })
  await openConsoleSection(page, 'Devices')
  await savedViewsSummary(page).click()
  await expect(upload(page)).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Fleet Macs', exact: true }),
  ).toBeVisible()
  expect(settings.revision).toBe(initialRevision)
  await upload(page).click()
  await expect(
    page.getByRole('button', { name: 'Local iPads', exact: true }),
  ).toBeVisible()
  expect(settings.views.find(({ name }) => name === 'Fleet Macs')?.query).toBe(
    'platform=macos',
  )
  expect(settings.columns).toBe('name,platform')
  expect(settings.views.find(({ name }) => name === 'Local iPads')).toEqual({
    name: 'Local iPads',
    query: 'platform=ipados&columns=name',
    shared: false,
  })
  expect(settings.revision).toBe(initialRevision + 1)
  await page
    .getByRole('button', { name: 'Share Local iPads with admins' })
    .click()
  await expect(
    page.getByRole('button', { name: 'Unshare Local iPads' }),
  ).toBeVisible()
  expect(
    settings.views.find(({ name }) => name === 'Local iPads')?.shared,
  ).toBe(true)
  await page.getByText('Columns', { exact: true }).click()
  await page.getByRole('checkbox', { name: 'Model', exact: true }).check()
  await expect.poll(() => settings.columns).toBe('name,platform,model')
  const savedRevision = settings.revision

  await install(isolatedPage)
  await signIn(isolatedPage)
  await openConsoleSection(isolatedPage, 'Devices')
  await expect(
    isolatedPage.getByRole('columnheader', { name: 'Model' }),
  ).toBeVisible()
  await savedViewsSummary(isolatedPage).click()
  await expect(upload(isolatedPage)).toHaveCount(0)
  await expect(
    isolatedPage.getByRole('button', { name: 'Local iPads', exact: true }),
  ).toBeVisible()
  await isolatedPage
    .getByRole('button', { name: 'Team iPads', exact: true })
    .click()
  await expect(isolatedPage).toHaveURL(/platform=ipados/)
  expect(settings.revision).toBe(savedRevision)
  await page.reload()
  await savedViewsSummary(page).click()
  await expect(
    page.getByRole('button', { name: 'Local iPads', exact: true }),
  ).toBeVisible()
  await expect(upload(page)).toHaveCount(0)
  expect(settings.revision).toBe(savedRevision)
})

test('Devices distinguishes recorded agent activity from MDM contact and stale facts', async ({
  page,
}) => {
  const fleet = ownerReadResponseFixtures.listDevices
  const lastSeenAt = '2026-10-13T11:00:00Z'
  const checkInHours = '.'.repeat(fleetCheckInHours - 1) + '+'
  const { facts } = device
  const stale = {
    ...device,
    id: '22222222-2222-4222-8222-222222222222',
    name: 'Mac with stale facts',
    lastSeenAt,
    checkInHours,
    facts: {
      ...facts,
      status: 'stale',
      observationId: '33333333-3333-4333-8333-333333333333',
    },
  }
  const mdmPage = ownerReadResponseFixtures.getMDMEnrolments
  const mdm = mdmPage.enrolments[0]!
  await installConsole(page)
  await page.route('**/api/v1/settings/device-views', async (route) => {
    expect(route.request().method()).toBe('GET')
    await route.fulfill({ status: 404, json: { error: 'not-found' } })
  })
  await page.route(
    (url) => url.pathname === '/api/v1/devices',
    (route) =>
      route.fulfill({
        json: {
          ...fleet,
          livenessEvaluation: {
            ...fleet.livenessEvaluation,
            evaluatedAt: lastSeenAt,
            staleCutoff: '2026-10-12T11:00:00Z',
          },
          checkInWindow: { startsAt: '2026-10-06T12:00:00Z' },
          items: [
            {
              ...device,
              lastSeenAt,
              checkInHours,
              facts: {
                ...facts,
                collectedAt: lastSeenAt,
                acceptedAt: lastSeenAt,
              },
            },
            stale,
          ],
        },
      }),
  )
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/enrolments',
    (route) => route.fulfill({ json: mdmPage }),
  )
  await signIn(page)
  await openConsoleSection(page, 'Devices')
  const table = page.getByRole('table', { name: 'All devices' })
  const rows = table.getByRole('row')
  await page.getByText('Columns', { exact: true }).click()
  await expect(
    page.getByText(
      'Column changes apply to this URL only while preferences are unavailable.',
    ),
  ).toBeVisible()
  await page.getByRole('checkbox', { name: 'Model', exact: true }).check()
  await expect(table.getByRole('columnheader', { name: 'Model' })).toBeVisible()
  await expect(page).toHaveURL(/[?&]columns=[^&]*%2Cmodel(?:&|$)/u)
  expect(new URL(page.url()).pathname).toBe('/devices')
  const mdmRow = rows.filter({
    has: page.getByRole('link', {
      name: `${mdm.modelFamily} · ${mdm.serialNumber}`,
      exact: true,
    }),
  })
  await expect(mdmRow).toBeVisible()
  await expect(
    mdmRow.getByRole('cell', {
      name: `${mdm.modelFamily} (model family)`,
      exact: true,
    }),
  ).toBeVisible()
  const staleRow = rows.filter({
    has: page.getByRole('link', { name: stale.name, exact: true }),
  })
  await expect(
    staleRow.getByRole('cell', {
      name: `${facts.marketingName} (stale agent facts)`,
      exact: true,
    }),
  ).toBeVisible()
  await expect(
    mdmRow
      .getByRole('cell', { name: /Latest recorded MDM contact/ })
      .locator('time'),
  ).toHaveAttribute('datetime', new Date(mdm.lastSeenAt).toISOString())
  await expect(mdmRow.getByText(/agent check-in history/i)).toHaveCount(0)
  await expect(
    mdmRow.getByRole('img', { name: /observed agent activity/ }),
  ).toHaveCount(0)
  for (const [name, factStatus] of [
    [device.name, 'Current facts'],
    [stale.name, 'Stale facts'],
  ]) {
    const row = rows.filter({
      has: page.getByRole('link', { name, exact: true }),
    })
    await expect(
      row
        .getByRole('cell', { name: /Latest recorded agent contact/ })
        .locator('time'),
    ).toHaveAttribute('datetime', new Date(lastSeenAt).toISOString())
    await expect(row.getByText(factStatus, { exact: true })).toBeVisible()
    await expect(row.getByText('Not evaluated', { exact: true })).toBeVisible()
    await expect(
      row.getByRole('img', {
        name: `1 of ${fleetCheckInHours} hours with observed agent activity; other hours unknown`,
      }),
    ).toBeVisible()
  }
})

for (const colorScheme of ['light', 'dark'] as const) {
  test(`device records name their source, channels and identifier for agent, MDM-only and ADE-pending devices (${colorScheme})`, async ({
    page,
  }) => {
    await page.emulateMedia({ colorScheme, reducedMotion: 'reduce' })
    await installConsole(page)
    const shortMDMName = 'Fixture cart iPhone'
    const suppliedFacts = [
      { name: 'DeviceName', kind: 'string', value: shortMDMName },
      { name: 'ModelName', kind: 'string', value: 'Fixture phone hardware' },
      { name: 'DeviceCapacity', kind: 'gigabytes', value: 512 },
      {
        name: 'AvailableDeviceCapacity',
        kind: 'gigabytes',
        value: 491.66303232,
      },
    ]
    const namedMDM = {
      ...reportedMDM,
      inventory: {
        status: 'observed',
        items: [
          ...reportedMDM.inventory.items.filter(
            ({ name }) => !suppliedFacts.some((fact) => fact.name === name),
          ),
          ...suppliedFacts.map((fact) => ({
            ...fact,
            state: 'reported',
            observedAt,
          })),
        ],
      },
    }
    await installMDMSoftwareFixture(page, [namedMDM])
    const pending = adePageFixture.devices[2]!
    const { status, asOf, sync } = adePageFixture
    await page.route(
      (url) => url.pathname === '/api/v1/mdm/ade-devices',
      (route) =>
        route.fulfill({
          json: { status, asOf, sync, devices: [pending], nextCursor: null },
        }),
    )
    await page.route(`**/api/v1/mdm/ade-devices/${pending.id}`, (route) =>
      route.fulfill({ json: { status, asOf, sync, device: pending } }),
    )
    await signIn(page)
    await openConsoleSection(page, 'Devices')
    await expect(page.locator('html')).toHaveAttribute(
      'data-theme',
      colorScheme,
    )
    await test.step('keyboard navigation reaches both ends of the phone destination picker', async () => {
      const viewport = page.viewportSize()!
      await page.setViewportSize({ width: 390, height: viewport.height })
      const strip = page.getByRole('navigation', { name: 'Devices navigation' })
      const picker = strip.getByRole('button')
      await expect(picker).toHaveText('DevicesAll devices')
      expect(
        await strip.evaluate((nav) => nav.scrollWidth - nav.clientWidth),
      ).toBe(0)
      await picker.focus()
      await page.keyboard.press('ArrowDown')
      const links = page.getByRole('menuitem')
      await expect(links.first()).toHaveText('All devices')
      await expect(links.first()).toBeFocused()
      for (const [key, link] of [
        ['End', links.last()],
        ['Home', links.first()],
      ] as const) {
        await page.keyboard.press(key)
        await expect(link).toBeFocused()
        await expect(link).toBeInViewport({ ratio: 1 })
      }
      await page.keyboard.press('Escape')
      await expect(picker).toBeFocused()
      await expect(picker).toBeInViewport({ ratio: 1 })
      await page.setViewportSize(viewport)
    })
    const list = page.getByRole('table', { name: 'All devices' })
    const record = page.locator('#console-content')
    const channels = record.locator('.device-record__channels')
    const tabs = page.getByRole('navigation', { name: 'Device record tabs' })

    const compare = async (
      link: string,
      shortName: string,
      identifierLabel: string,
      identifier: string,
      present: readonly string[],
      absent: readonly string[],
    ) => {
      await openConsoleSection(page, 'Devices')
      const sectionTabs = page.getByRole('navigation', {
        name: 'Devices navigation',
      })
      await expect(sectionTabs).toBeVisible()
      await expect(page).toHaveTitle('All devices - BrewMDM')
      await list.getByRole('link', { name: link, exact: true }).click()
      await expect(record.getByRole('heading', { level: 1 })).toHaveText(
        shortName,
      )
      await expect(sectionTabs).toBeVisible()
      await expect(sectionTabs.locator('a[aria-current="page"]')).toHaveCount(1)
      const crumb = page
        .getByRole('navigation', { name: 'Breadcrumb' })
        .locator('[aria-current="page"]')
      await expect(crumb).toHaveText(shortName)
      await expect(page).toHaveTitle(`${shortName} - BrewMDM`)
      for (const badge of present)
        await expect(channels.getByText(badge, { exact: true })).toBeVisible()
      for (const badge of absent)
        await expect(channels.getByText(badge, { exact: true })).toHaveCount(0)
      await record.getByText('More device facts', { exact: true }).click()
      const identity = record
        .locator('dl.device-record__identifiers > div')
        .filter({ has: page.getByText(identifierLabel, { exact: true }) })
      await expect(
        identity.getByText(identifier, { exact: true }),
      ).toBeVisible()
      await expect(
        identity.getByRole('button', {
          name: `Copy ${identifierLabel}`,
          exact: true,
        }),
      ).toBeVisible()
      const before = new URL(page.url()).pathname
      const second = tabs.getByRole('link').nth(1)
      await second.click()
      await expect(second).toHaveAttribute('aria-current', 'page')
      expect(new URL(page.url()).pathname).toBe(before)
      await expect(crumb).toHaveText(shortName)
      await expect(page).toHaveTitle(`${shortName} - BrewMDM`)
    }

    await compare(
      device.name,
      device.name,
      'Device ID',
      device.id,
      ['BrewMDM agent'],
      ['ADE pending', 'MDM'],
    )
    await expect(record.locator('header.device-record__summary')).toContainText(
      '(agent activity)',
    )
    await compare(
      `${reportedMDM.enrolment.modelFamily} · ${reportedMDM.enrolment.serialNumber}`,
      shortMDMName,
      'Enrolment ID',
      reportedMDM.enrolment.enrolmentId,
      ['MDM'],
      ['BrewMDM agent', 'ADE pending'],
    )
    await expect(
      tabs.getByRole('link', { name: 'Attributes', exact: true }),
    ).toHaveCount(0)
    await expect(record.locator('header.device-record__summary')).toContainText(
      'Fixture phone hardware',
    )
    const storage = record.getByRole('region', {
      name: 'Available storage',
      exact: true,
    })
    await expect(storage).toContainText('491.7 GB of 512 GB')
    await expect(storage.locator('time')).toHaveAttribute(
      'datetime',
      new Date(observedAt).toISOString(),
    )
    await page.route(
      (url) =>
        url.pathname ===
        `/api/v1/mdm/enrolments/${reportedMDM.enrolment.enrolmentId}`,
      (route) => route.fulfill({ status: 503, json: {} }),
    )
    await record
      .getByRole('button', { name: 'Refresh enrolment', exact: true })
      .click()
    await expect(
      record.getByRole('button', { name: 'Retry enrolment' }),
    ).toBeVisible()
    await expect(page).toHaveTitle('MDM device enrolment - BrewMDM')
    await expect(
      page
        .getByRole('navigation', { name: 'Breadcrumb' })
        .locator('[aria-current="page"]'),
    ).toHaveText('MDM device enrolment')
    await compare(
      pending.serial,
      pending.serial,
      'ADE record ID',
      pending.id,
      ['ADE pending'],
      ['BrewMDM agent', 'MDM'],
    )
    expect(new URL(page.url()).pathname).toBe(
      `/devices/automated/${pending.id}`,
    )
    const header = record.locator('header.device-record__summary')
    const syncFact = header
      .locator('dd')
      .filter({ hasText: 'Last completed sync:' })
    await expect(syncFact).toContainText('Record change time unavailable')
    await expect(syncFact).toContainText('ADE sync, not device contact')
    const syncTime = syncFact.locator('time')
    await expect(syncTime).toBeVisible()
    await expect(syncTime).toHaveAttribute(
      'datetime',
      new Date(sync.completedAt).toISOString(),
    )
    await expect(
      record.getByRole('heading', { name: 'Inventory is not available yet' }),
    ).toBeVisible()
    await tabs.getByRole('link', { name: 'Overview' }).click()
    await expect(
      record.getByRole('region', { name: 'Enrolment pending' }),
    ).toBeVisible()
    await expect(header.getByRole('button', { name: 'Actions' })).toHaveCount(0)
    await expect(
      record.getByRole('link', {
        name: /View active enrolment|View correlated device/,
      }),
    ).toHaveCount(0)
  })

  test(`dual-managed Mac attributes activity and keeps operator actions scoped (${colorScheme})`, async ({
    page,
  }) => {
    await page.emulateMedia({ colorScheme, reducedMotion: 'reduce' })
    await installConsole(page, { inventoryOperator: true })
    await installVerifiedMac(page)
    await signIn(page)
    await openConsoleSection(page, 'Devices')
    await page
      .getByRole('table', { name: 'All devices' })
      .getByRole('link', { name: device.name, exact: true })
      .click()
    await expect(page.locator('html')).toHaveAttribute(
      'data-theme',
      colorScheme,
    )
    const header = page.locator('header.device-record__summary')
    await expect(header.getByRole('heading', { level: 1 })).toHaveText(
      device.name,
    )
    for (const badge of ['macOS', 'BrewMDM agent', 'MDM'])
      await expect(header.getByText(badge, { exact: true })).toBeVisible()
    await expect(header).toContainText('(agent activity)')
    await page
      .getByRole('navigation', { name: 'Device record tabs' })
      .getByRole('link', { name: 'Inventory' })
      .click()
    await expect(page).toHaveURL(
      new RegExp('/devices/' + device.id + '[?]tab=inventory'),
    )
    await expect(header.getByText('MDM', { exact: true })).toBeVisible()
    await header.getByRole('button', { name: 'Actions', exact: true }).click()
    await expect(
      page.getByRole('button', { name: 'Revoke device authority' }),
    ).toBeDisabled()
  })
}

for (const [journey, fleet, scoped, query, destination] of [
  [
    'mixed-a-cmdk-hides-fleet-pages',
    'policy.read',
    'fleet.read',
    'Admission',
    '/software/admission',
  ],
  [
    'mixed-b-cmdk-hides-scoped-pages',
    'fleet.read',
    'operations.read',
    'Operations',
    '/activity',
  ],
  ['owner-cmdk-admission', null, null, 'Admission', '/software/admission'],
] as const) {
  test(`global search: ${journey}`, async ({ page }) => {
    await installConsole(page, { signedInOwner: true })
    await seedSearchProof(page)
    if (fleet !== null) {
      const session = {
        ...owner,
        role: 'custom',
        ownerAuthority: false,
        deviceGroupScoped: true,
        capabilities: [fleet, scoped],
        assignments: [
          {
            id: '11111111-1111-4111-8111-111111111111',
            customRoleId: '22222222-2222-4222-8222-222222222222',
            limited: false,
            capabilities: [fleet],
          },
          {
            id: '44444444-4444-4444-8444-444444444444',
            customRoleId: '55555555-5555-4555-8555-555555555555',
            limited: true,
            capabilities: [scoped],
          },
        ],
      }
      await page.route('**/api/v1/session', (route) =>
        route.fulfill({ headers: { 'Set-Cookie': csrfCookie }, json: session }),
      )
    }
    await page.goto('/devices')
    await expect(
      page.getByRole('button', { name: /^Search/u }).first(),
    ).toBeVisible()
    await page.keyboard.press('Meta+k')
    const dialog = page.getByRole('dialog', { name: 'Search BrewMDM' })
    const requests: string[] = []
    page.on('request', (request) =>
      requests.push(new URL(request.url()).pathname),
    )
    const deviceRead = page.waitForResponse((response) => {
      const url = new URL(response.url())
      return (
        url.pathname === '/api/v1/devices' &&
        url.searchParams.get('search') === query
      )
    })
    await dialog.getByRole('combobox').fill(query)
    const response = await deviceRead
    expect(response.status()).toBe(200)
    expect(await response.json()).toMatchObject({ items: expect.any(Array) })
    await expect(dialog.getByRole('status')).not.toHaveText('Searching…')
    if (scoped === 'fleet.read') {
      expect(requests).not.toContain('/api/v1/mdm/ade-devices')
      expect(requests).not.toContain(
        '/api/v1/inventory/homebrew/package-rollups',
      )
    }
    if (scoped === 'operations.read')
      expect(requests).not.toContain('/api/v1/operations')
    const option = dialog.getByRole('option').getByText(query, { exact: true })
    await expect(option, `Missing search destination: ${query}`).toBeVisible()
    await option.click()
    await expect(page).toHaveURL(`${localOrigin}${destination}`)
  })
}

for (const width of [1440, 390]) {
  test(`repeat navigation links leave menus and search in reach at ${width}px`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height: 844 })
    await installConsole(page, { signedInOwner: true })
    await seedSearchProof(page)
    const content = page.locator('#console-content')

    await page.goto('/compliance')
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
    await expect(
      content.locator('a[href="/compliance/device-posture"]'),
    ).toHaveCount(0)
    await expect(
      content.locator('a[href="/compliance/benchmarks"]'),
    ).toHaveCount(0)
    await expect(
      content.locator(
        'a[href="/compliance/device-posture#posture-group-exceptions"]',
      ),
    ).toHaveCount(0)
    await openConsoleTab(page, 'Security', 'Exceptions')
    await expect(page).toHaveURL(
      `${localOrigin}/compliance/device-posture#posture-group-exceptions`,
    )
    await expect(
      content.locator('a[href="/compliance/benchmarks"]'),
    ).toHaveCount(0)
    await openConsoleTab(page, 'Security', 'Benchmarks')
    await expect(page).toHaveURL(`${localOrigin}/compliance/benchmarks`)
    await expect(
      content.locator('a[href="/compliance/device-posture"]'),
    ).toHaveCount(0)
    await openConsoleTab(page, 'Configuration', 'Check policies')
    await expect(page).toHaveURL(`${localOrigin}/compliance/check-policies`)

    const search = page.getByRole('button', { name: /^Search/u })
    await search.click()
    const palette = page.getByRole('dialog', { name: 'Search BrewMDM' })
    const query = palette.getByRole('combobox')
    for (const name of ['Benchmarks', 'Check policies', 'Exceptions']) {
      await query.fill(name)
      await expect(
        palette.getByRole('option').getByText(name, { exact: true }),
      ).toBeVisible()
    }
    await query.press('Escape')

    await page.goto('/software')
    await expect(
      page.getByRole('heading', { level: 1, name: 'Packages' }),
    ).toBeVisible()
    for (const href of [
      '/software/requests',
      '/software/admission',
      '/library/signed-packages',
    ])
      await expect(content.locator(`a[href="${href}"]`)).toHaveCount(0)
    await openConsoleTab(page, 'Software', 'Signed packages')
    await expect(page).toHaveURL(`${localOrigin}/library/signed-packages`)

    await page.goto('/devices/enrolment')
    await expect(
      page.getByRole('heading', { level: 1, name: 'Add a device' }),
    ).toBeVisible()
    await expect(
      content.locator('a[href="/devices/enrolment/automated"]'),
    ).toHaveCount(0)
    await openConsoleTab(page, 'Devices', 'Automated')
    await expect(page).toHaveURL(`${localOrigin}/devices/enrolment/automated`)
  })
}

test('search action review requires a device choice and opens existing MDM confirmations', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  await seedSearchProof(page)
  const name = 'Atlas lab Mac'
  const enrolment = {
    ...mdmDetailFixture.enrolment,
    enrolmentId: '90909090-9090-4090-8090-909090909090',
    deviceName: name,
    platform: 'macos',
    modelFamily: 'Mac',
  }
  const unavailable = {
    ...enrolment,
    enrolmentId: '80808080-8080-4080-8080-808080808080',
    deviceName: 'Atlas unsupported Mac',
  }
  const actions = mdmDetailFixture.actions
    .filter(({ action }) => action !== 'clear-passcode')
    .map((item) =>
      ['lock', 'erase', 'restart', 'declarative-sync'].includes(item.action)
        ? { ...item, available: true, reason: null }
        : item,
    )
  let writes = 0
  page.on('request', (request) => {
    if (
      request.method() !== 'GET' &&
      new URL(request.url()).pathname.startsWith('/api/v1/mdm/')
    )
      writes++
  })
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/enrolments',
    (route) =>
      route.fulfill({
        json: { enrolments: [unavailable, enrolment], nextCursor: null },
      }),
  )
  for (const item of [enrolment, unavailable]) {
    await page.route(
      (url) => url.pathname === `/api/v1/mdm/enrolments/${item.enrolmentId}`,
      (route) => {
        const eligible =
          item === enrolment
            ? actions
            : actions.map((action) => ({
                ...action,
                available: false,
                reason: 'Unsupported target.',
              }))
        const base = { enrolment: item, actions: eligible, lostMode: null }
        return route.fulfill({
          json:
            new URL(route.request().url()).searchParams.get('view') ===
            'eligibility'
              ? base
              : {
                  ...mdmDetailFixture,
                  ...base,
                  installedApplications: null,
                  settingsCommands: null,
                },
        })
      },
    )
  }
  await page.goto('/devices')
  const trigger = page.getByRole('button', { name: /^Search/u })
  const palette = page.getByRole('dialog', { name: 'Search BrewMDM' })
  const input = palette.getByRole('combobox')
  for (const [word, title] of [
    ['wipe', `Erase ${name}?`],
    ['erase', `Erase ${name}?`],
    ['lock', `Lock ${name}?`],
    ['retire', `Retire ${name}?`],
    ['restart', 'Restart device?'],
    ['sync', 'Request declarative sync?'],
  ]) {
    await trigger.click()
    await input.fill(word!)
    await expect(palette.getByText('Which device?')).toBeVisible()
    await input.press('Enter')
    await expect(palette).toBeVisible()
    await input.fill(`${word} ${word === 'wipe' ? 'Atlas' : name}`)
    const result = palette.getByRole('option').filter({ hasText: name })
    await expect(result).toBeVisible()
    if (word !== 'retire')
      await expect(
        palette.getByRole('option').filter({ hasText: unavailable.deviceName }),
      ).toHaveCount(0)
    await expect(palette.getByRole('option', { selected: true })).toHaveCount(0)
    await input.press('Enter')
    await expect(palette).toBeVisible()
    if (word === 'wipe') {
      await input.press('ArrowDown')
      await expect(result).toHaveAttribute('aria-selected', 'true')
      await input.press('Enter')
    } else {
      await result.click()
    }
    const review = page.getByRole('dialog', { name: title! })
    await expect(review).toBeVisible()
    await review.getByRole('button', { name: 'Cancel', exact: true }).click()
    await expect(review).toHaveCount(0)
    expect(writes).toBe(0)
  }
})

test('search action review continues eligibility past twelve and keeps an explicit keyboard choice', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  await seedSearchProof(page)
  const enrolments = Array.from({ length: 13 }, (_, index) => ({
    ...mdmDetailFixture.enrolment,
    enrolmentId: `90909090-9090-4090-8090-${String(index + 1).padStart(12, '0')}`,
    deviceName: `Lab ${String(index + 1).padStart(2, '0')}`,
    platform: 'macos',
    modelFamily: 'Mac',
  }))
  const candidate = enrolments[12]!
  const read = new Set<string>()
  let writes = 0
  page.on('request', (request) => {
    if (request.method() !== 'GET' && request.url().includes('/api/v1/mdm/'))
      writes++
  })
  await page.route(
    (url) =>
      url.pathname === '/api/v1/devices' &&
      url.searchParams.get('search') === 'Lab',
    (route) =>
      route.fulfill({
        json: {
          ...ownerReadResponseFixtures.listDevices,
          items: [],
          nextCursor: null,
        },
      }),
  )
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/enrolments',
    (route) => route.fulfill({ json: { enrolments, nextCursor: null } }),
  )
  await page.route(
    (url) =>
      enrolments.some(
        ({ enrolmentId }) =>
          url.pathname === `/api/v1/mdm/enrolments/${enrolmentId}`,
      ),
    (route) => {
      const url = new URL(route.request().url())
      const enrolment = enrolments.find(({ enrolmentId }) =>
        url.pathname.endsWith(enrolmentId),
      )!
      const actions = mdmDetailFixture.actions.map((item) =>
        item.action === 'restart'
          ? {
              ...item,
              available: enrolment === candidate,
              reason: enrolment === candidate ? null : 'Restart unavailable.',
            }
          : item,
      )
      const detail = { enrolment, actions, lostMode: null }
      if (url.searchParams.get('view') === 'eligibility') {
        read.add(enrolment.enrolmentId)
        return route.fulfill({ json: detail })
      }
      return route.fulfill({
        json: {
          ...mdmDetailFixture,
          ...detail,
          settingsCommands: null,
          installedApplications: null,
        },
      })
    },
  )
  await page.goto('/devices')
  await page.getByRole('button', { name: /^Search/u }).click()
  const palette = page.getByRole('dialog', { name: 'Search BrewMDM' })
  const input = palette.getByRole('combobox')
  await input.fill('restart Lab')
  await expect(
    palette.getByRole('button', { name: 'Check more devices', exact: true }),
  ).toBeVisible()
  await expect(palette.getByRole('status')).toContainText(
    'No eligible devices confirmed yet.',
  )
  expect(read.size).toBe(12)
  await palette
    .getByRole('button', { name: 'Check more devices', exact: true })
    .press('Enter')
  const result = palette
    .getByRole('option')
    .filter({ hasText: 'Restart Lab 13' })
  await expect(result).toBeVisible()
  await expect(palette.getByRole('status')).toHaveText('1 result')
  expect(read.size).toBe(13)
  await input.focus()
  await input.press('Enter')
  await expect(palette).toBeVisible()
  await input.press('ArrowDown')
  await expect(result).toHaveAttribute('aria-selected', 'true')
  await input.press('Enter')
  await expect(
    page.getByRole('dialog', { name: 'Restart device?' }),
  ).toContainText(candidate.enrolmentId)
  expect(writes).toBe(0)
})

test('search action review offers the FileVault failures view only within fleet scope', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  await seedSearchProof(page)
  await page.goto('/devices')
  const trigger = page.getByRole('button', { name: /^Search/u })
  await trigger.click()
  const palette = page.getByRole('dialog', { name: 'Search BrewMDM' })
  const input = palette.getByRole('combobox')
  await input.fill('filevault')
  const result = palette.getByRole('option', {
    name: /Macs with FileVault off/u,
  })
  await expect(result).toBeVisible()
  await result.click()
  await expect(page).toHaveURL(
    (url) =>
      url.pathname === '/devices' &&
      url.searchParams.get('platform') === 'macos' &&
      url.searchParams.get('compliance') ===
        'posture.storage-encryption:failing',
  )

  await installScopedLinkSession(page, true)
  await page.goto('/devices')
  await trigger.click()
  await input.fill('filevault')
  await expect(result).toHaveCount(0)
  await input.fill('wipe Atlas')
  await expect(palette.getByText('Which device?')).toHaveCount(0)
  await expect(
    palette.getByRole('option', { name: /Erase Atlas/u }),
  ).toHaveCount(0)
})

for (const action of ['inventory', 'sync'] as const) {
  test(`MDM ${action} distinguishes uncertain replies from refusal and confirms only a valid receipt`, async ({
    page,
  }) => {
    await installConsole(page, { signedInOwner: true })
    await seedSearchProof(page)
    const { enrolmentId } = await installVerifiedMac(page, {
      inventoryAvailable: true,
      syncAvailable: true,
    })
    await page.route(
      (url) => url.pathname === '/api/v1/mdm/enrolments',
      (route) => route.fulfill({ json: { enrolments: [], nextCursor: null } }),
    )
    const sync = action === 'sync'
    const routePath = sync
      ? `/api/v1/mdm/enrolments/${enrolmentId}/declarative-management/sync`
      : '/api/v1/mdm/inventory-queries'
    const commandUuid = '55555555-5555-4555-8555-555555555555'
    const success = sync
      ? {
          enrolmentId,
          commandUuid,
          requestedAt: activationAt,
          declarationsToken: 'a'.repeat(64),
          state: 'queued',
        }
      : {
          commandUuid,
          requestType: 'DeviceInformation',
          expiresAt: activationAt,
        }
    const keys: string[] = []
    await page.route(
      (url) => url.pathname === routePath,
      (route) => {
        expect(route.request().postDataJSON()).toEqual(
          sync ? {} : { enrolmentId, requestType: 'RefreshInventory' },
        )
        keys.push(route.request().headers()['idempotency-key'] ?? '')
        switch (keys.length) {
          case 1:
            return route.fulfill({ status: 403 })
          case 2:
            return route.abort('failed')
          case 3:
            return route.fulfill({ status: 202, json: { commandUuid } })
          case 4:
            return route.fulfill({ status: 204 })
          default:
            return route.fulfill({ status: 202, json: success })
        }
      },
    )
    const fromSearch = async () => {
      await page.getByRole('button', { name: /^Search/u }).click()
      const palette = page.getByRole('dialog', { name: 'Search BrewMDM' })
      await palette.getByRole('combobox').fill('sync ' + device.name)
      await palette
        .getByRole('option')
        .filter({ hasText: 'Sync ' + device.name })
        .click()
    }
    const embedded = page.getByRole('region', { name: 'MDM record evidence' })
    const controls = embedded.getByRole('region', { name: 'Device actions' })
    const openControls = async () => {
      const actions = embedded.getByRole('button', {
        name: 'MDM actions',
        exact: true,
      })
      if ((await actions.getAttribute('aria-expanded')) === 'false')
        await actions.click()
    }
    const syncReview = page.getByRole('dialog', {
      name: 'Request declarative sync?',
    })
    const submit = async (useSearch = false) => {
      const command = sync ? 'Request declarative sync' : 'Request inventory'
      if (useSearch) await fromSearch()
      else {
        await openControls()
        await controls
          .getByRole('button', { name: command, exact: true })
          .click()
      }
      if (sync)
        await syncReview
          .getByRole('button', { name: command, exact: true })
          .click()
    }
    await page.goto(sync ? '/devices' : `/devices/${device.id}`)
    await submit(sync)
    const feedback = controls.getByRole('status').filter({
      hasText:
        /Request was not accepted|queue result is unknown|Inventory requested|Request accepted into the queue/u,
    })
    await expect(feedback).toContainText('Request was not accepted.')
    for (const count of [2, 3, 4]) {
      await submit(sync && count === 3)
      await expect.poll(() => keys.length).toBe(count)
      await expect(feedback).toContainText('The queue result is unknown.')
      await expect(
        controls.getByRole('link', { name: 'View queued command' }),
      ).toHaveCount(0)
    }
    await submit()
    await expect(feedback).toContainText(
      sync ? 'Request accepted into the queue.' : 'Inventory requested.',
    )
    await expect(
      controls.getByRole('link', { name: 'View queued command' }),
    ).toHaveAttribute('href', expect.stringContaining(commandUuid))
    expect(keys).toHaveLength(5)
    if (sync) {
      expect(keys[1]).not.toBe(keys[0])
      expect(keys.slice(1)).toEqual(Array(4).fill(keys[1]))
    }
  })
}

test('MDM inventory ignores a late queue receipt after leaving the device', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  await installVerifiedMac(page, { inventoryAvailable: true })
  let releaseReply!: () => void
  const delay = new Promise<void>((resolve) => {
    releaseReply = resolve
  })
  const commandUuid = '55555555-5555-4555-8555-555555555555'
  await page.route('**/api/v1/mdm/inventory-queries', async (route) => {
    await delay
    await route.fulfill({
      status: 202,
      json: {
        commandUuid,
        requestType: 'DeviceInformation',
        expiresAt: activationAt,
      },
    })
  })
  try {
    await page.goto(`/devices/${device.id}?returnTo=%2Fdevices`)
    const embedded = page.getByRole('region', { name: 'MDM record evidence' })
    await embedded
      .getByRole('button', { name: 'MDM actions', exact: true })
      .click()
    const sent = page.waitForRequest('**/api/v1/mdm/inventory-queries')
    await embedded
      .getByRole('button', { name: 'Request inventory', exact: true })
      .click()
    await sent
    await page
      .getByRole('link', { name: 'Back to results', exact: true })
      .click()
    await expect(page).toHaveURL(`${localOrigin}/devices`)
    const reply = page.waitForResponse('**/api/v1/mdm/inventory-queries')
    releaseReply()
    expect((await reply).status()).toBe(202)
    await expect(
      page.getByText(/Inventory requested\.|The queue result is unknown\./u),
    ).toHaveCount(0)
    await expect(
      page.getByRole('link', { name: 'View queued command' }),
    ).toHaveCount(0)
  } finally {
    releaseReply()
  }
})

for (const entry of ['Actions menu', 'Declarations tab'] as const) {
  test(`agent-only Sync keeps its original key after an uncertain reply in the ${entry}`, async ({
    page,
  }) => {
    await installConsole(page, { signedInOwner: true })
    const offered = {
      ...mdmDeviceEvidence.mdm.declarative.channels[0]!,
      enabled: true,
      capabilities: 'advertised',
      manifestWithheld: false,
      preSyncRefusal: { refused: false, reason: null },
    }
    const { enrolmentId } = offered
    await page.route(
      (url) => url.pathname === `/api/v1/devices/${device.id}/mdm`,
      (route) => {
        const eligibility =
          new URL(route.request().url()).searchParams.get('view') === 'identity'
        return route.fulfill({
          json: eligibility
            ? { deviceId: device.id, enrolmentId: null }
            : {
                ...mdmDeviceEvidence,
                deviceId: device.id,
                mdm: {
                  ...mdmDeviceEvidence.mdm,
                  declarative: {
                    ...mdmDeviceEvidence.mdm.declarative,
                    channels: [offered],
                  },
                },
              },
        })
      },
    )
    const keys: string[] = []
    const commandUuid = '55555555-5555-4555-8555-555555555555'
    await page.route(
      `**/api/v1/mdm/enrolments/${enrolmentId}/declarative-management/sync`,
      (route) => {
        expect(route.request().postDataJSON()).toEqual({})
        keys.push(route.request().headers()['idempotency-key'] ?? '')
        if (keys.length === 1) return route.fulfill({ status: 403 })
        if (keys.length === 2) return route.abort('failed')
        if (keys.length === 3)
          return route.fulfill({ status: 202, json: { commandUuid } })
        return route.fulfill({
          status: 202,
          json: {
            commandUuid,
            enrolmentId,
            requestedAt: activationAt,
            declarationsToken: 'a'.repeat(64),
            state: 'queued',
          },
        })
      },
    )
    const menu = entry === 'Actions menu'
    const declarations = '?tab=configuration&section=declarations'
    await page.goto(`/devices/${device.id}${menu ? '' : declarations}`)
    if (menu)
      await page.getByRole('button', { name: 'Actions', exact: true }).click()
    const controls = menu
      ? page.getByRole('region', { name: 'MDM actions' })
      : page.getByRole('tabpanel')
    const button = menu
      ? 'DDM sync (device channel)'
      : 'Sync current declarations'
    await controls.getByRole('button', { name: button, exact: true }).click()
    await expect(
      controls.getByText(
        menu ? /DDM sync was not queued/u : /requires current authority/u,
      ),
    ).toBeVisible()
    await controls.getByRole('button', { name: button, exact: true }).click()
    await expect(
      controls.getByText(
        'The queue result is unknown. Retrying uses the same request.',
      ),
    ).toBeVisible()
    await expect(
      controls.getByRole('link', { name: 'View queued command' }),
    ).toHaveCount(0)
    if (menu)
      await page
        .getByRole('link', { name: 'Review MDM declarations', exact: true })
        .click()
    else
      await page
        .getByRole('button', { name: 'Refresh declarations', exact: true })
        .click()
    const channel = page.getByRole('tabpanel')
    const sync = channel.getByRole('button', {
      name: 'Sync current declarations',
      exact: true,
    })
    await sync.click()
    await expect(
      channel.getByText(
        'The queue result is unknown. Retrying uses the same request.',
      ),
    ).toBeVisible()
    await expect(
      channel.getByRole('link', { name: 'View queued command' }),
    ).toHaveCount(0)
    await sync.click()
    await expect(
      channel.getByRole('link', { name: 'View queued command' }),
    ).toHaveAttribute('href', new RegExp(commandUuid, 'u'))
    expect(keys[0]).toMatch(/^[0-9a-f-]{36}$/u)
    expect(keys[1]).not.toBe(keys[0])
    expect(keys.slice(1)).toEqual(Array(3).fill(keys[1]))
    if (menu) {
      await page.getByRole('button', { name: 'Actions', exact: true }).click()
      await controls.getByRole('button', { name: button, exact: true }).click()
      await expect(controls.getByText(/DDM sync queued/u)).toBeVisible()
      await expect(
        controls.getByRole('link', { name: 'View queued command' }),
      ).toHaveAttribute('href', new RegExp(commandUuid, 'u'))
      expect(keys).toHaveLength(5)
      expect(keys[4]).not.toBe(keys[1])
    }
  })
}

test('verified Declarations Sync checks the pair again before dispatch', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const { proof, enrolmentId } = await installVerifiedMac(page, {
    syncAvailable: true,
    declarationsAvailable: true,
  })
  let posted = 0
  await page.route(
    `**/api/v1/mdm/enrolments/${enrolmentId}/declarative-management/sync`,
    (route) => {
      posted++
      return route.fulfill({ status: 403 })
    },
  )
  await page.goto(
    `/devices/${device.id}?tab=configuration&section=declarations`,
  )
  const embedded = page.getByRole('region', { name: 'MDM record evidence' })
  const sync = embedded.getByRole('button', {
    name: 'Sync current declarations',
    exact: true,
  })
  await expect(sync).toBeVisible()
  proof.reverse = undefined
  await sync.click()
  await expect(
    embedded.getByText(/The MDM connection could not be verified/u),
  ).toBeVisible()
  expect(posted).toBe(0)
})

test('search action review uses the MDM remote operations permission for declarative sync', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  await seedSearchProof(page)
  const { enrolmentId } = await installVerifiedMac(page, {
    syncAvailable: true,
  })
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/enrolments',
    (route) => route.fulfill({ json: { enrolments: [], nextCursor: null } }),
  )
  let authority = 'mdm.remote-operations'
  await page.route('**/api/v1/session', (route) => {
    const capabilities = ['fleet.read', authority]
    return route.fulfill({
      headers: { 'Set-Cookie': csrfCookie },
      json: {
        ...owner,
        role: 'custom',
        ownerAuthority: false,
        capabilities,
        assignments: [
          {
            id: '11111111-1111-4111-8111-111111111111',
            customRoleId: '22222222-2222-4222-8222-222222222222',
            limited: false,
            capabilities,
          },
        ],
      },
    })
  })
  const sent: unknown[] = []
  const commandUuid = '55555555-5555-4555-8555-555555555555'
  await page.route(
    `**/api/v1/mdm/enrolments/${enrolmentId}/declarative-management/sync`,
    (route) => {
      sent.push(route.request().postDataJSON())
      return route.fulfill({
        status: 202,
        json: {
          enrolmentId,
          commandUuid,
          requestedAt: activationAt,
          declarationsToken: 'a'.repeat(64),
          state: 'queued',
        },
      })
    },
  )
  const chooseSync = async () => {
    await page.goto('/devices')
    await page.getByRole('button', { name: /^Search/u }).click()
    const palette = page.getByRole('dialog', { name: 'Search BrewMDM' })
    await palette.getByRole('combobox').fill('sync ' + device.name)
    return palette
      .getByRole('option')
      .filter({ hasText: 'Sync ' + device.name })
  }
  await (await chooseSync()).click()
  const dialog = page.getByRole('dialog', { name: 'Request declarative sync?' })
  await expect(dialog).toContainText(enrolmentId)
  expect(sent).toEqual([])
  await dialog
    .getByRole('button', { name: 'Request declarative sync', exact: true })
    .click()
  await expect(page.getByText(/Request accepted into the queue/u)).toBeVisible()
  expect(sent).toEqual([{}])

  authority = 'operations.create'
  const unavailable = await chooseSync()
  await expect(
    page.getByRole('dialog', { name: 'Search BrewMDM' }).getByRole('status'),
  ).toHaveText(/^\d+ results?/u)
  await expect(unavailable).toHaveCount(0)
  expect(sent).toEqual([{}])
})

test('global search polish resolves operator terms and ranks visible names above history', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  await seedSearchProof(page)
  await page.goto('/devices')
  const trigger = page.getByRole('button', { name: /^Search/u })
  await trigger.click()
  const palette = page.getByRole('dialog', { name: 'Search BrewMDM' })
  const input = palette.getByRole('combobox')
  for (const [query, label] of [
    ['device groups', 'Groups'],
    ['groups devices', 'Groups'],
    ['compliance overview', 'Overview'],
    ['activity audit log', 'Audit log'],
    ['inventory', 'All devices'],
    ['applications', 'Apps'],
    ['licenses', 'Licences'],
    ['enrollment', 'Add a device'],
    ['maintenance windows', 'Quiet hours'],
    ['ADE', 'Automated'],
    ['APNs', 'Push certificate'],
  ]) {
    await input.fill(query!)
    await expect(
      palette.getByRole('option').getByText(label!, { exact: true }),
      query,
    ).toBeVisible()
  }
  await input.fill('groups')
  const selection = palette.getByRole('option', { selected: true })
  await expect(selection).toContainText('Groups')
  await input.press('Escape')

  await page.evaluate(({ userId }) => {
    localStorage.setItem(
      `brewmdm.global-search.recent.v2:${userId}`,
      JSON.stringify([
        {
          kind: 'page',
          id: 'library-change-review',
          label: 'Change review',
          description: 'Library page',
          href: '/library/change-review',
          recent: true,
          selectedAt: Date.now(),
        },
      ]),
    )
  }, owner)
  await trigger.click()
  await input.fill('groups')
  await expect(
    palette.getByRole('option', { name: /Change review Recent/u }),
  ).toBeVisible()
  await expect(selection).toContainText('Groups')
  await input.press('Enter')
  await expect(page).toHaveURL(`${localOrigin}/devices/groups`)
  await trigger.click()
  await input.fill('groups')
  await selection.click()
  await expect(palette).toBeHidden()
  await expect(page).toHaveURL(`${localOrigin}/devices/groups`)
})

async function installSearchOperator(page: Page) {
  await installConsole(page, { signedInOwner: true })
  await seedSearchProof(page)
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      headers: { 'Set-Cookie': csrfCookie },
      json: {
        ...owner,
        role: 'operator',
        ownerAuthority: false,
        capabilities: [
          'device-groups.read',
          'operations.read',
          'fleet-config:plan',
        ],
      },
    }),
  )
  await page.route(
    (url) => url.pathname === '/api/v1/operations',
    (route) =>
      route.fulfill({
        json: { schemaVersion: 1, items: [], nextCursor: null },
      }),
  )
}

const searchGroup = {
  id: '22222222-2222-4222-8222-222222222222',
  name: 'Groups',
  description: null,
  ownership: null,
  currentRevision: 1,
  kind: 'static',
  memberCount: 0,
  endpointCount: 0,
  createdAt: activationAt,
  updatedAt: activationAt,
}

test('global search polish ranks the full group reply consistently before limiting', async ({
  page,
}) => {
  await installSearchOperator(page)
  const candidates = ['A', 'B', 'C', 'D', 'E', ''].map((suffix, index) => ({
    ...searchGroup,
    id: `22222222-2222-4222-8222-22222222222${index}`,
    name: `Synthetic group ${suffix}`.trim(),
  }))
  let reads = 0
  await page.route(
    (url) =>
      url.pathname === '/api/v1/device-groups' &&
      url.searchParams.get('search') === 'synthetic group',
    (route) =>
      route.fulfill({
        json: {
          items: reads++ === 0 ? candidates : [...candidates].reverse(),
          nextCursor: null,
        },
      }),
  )
  await page.goto('/activity')
  await page.getByRole('button', { name: /^Search/u }).click()
  const palette = page.getByRole('dialog', { name: 'Search BrewMDM' })
  const input = palette.getByRole('combobox')
  const groupRows = palette.getByRole('option', { name: /Device group ·/u })
  const expected = [
    'Synthetic group',
    'Synthetic group A',
    'Synthetic group B',
    'Synthetic group C',
    'Synthetic group D',
  ]
  await input.fill('synthetic group')
  await expect(groupRows.locator('strong')).toHaveText(expected)
  await input.fill('')
  await expect(groupRows).toHaveCount(0)
  await input.fill('synthetic group')
  await expect(groupRows.locator('strong')).toHaveText(expected)
})

test('global search keeps the offered page when a matching group arrives before Enter', async ({
  page,
}) => {
  await installSearchOperator(page)
  let resolve = () => {}
  const promise = new Promise<void>((done) => {
    resolve = done
  })
  await page.route(
    (url) =>
      url.pathname === '/api/v1/device-groups' &&
      url.searchParams.get('search') === 'groups',
    async (route) => {
      await promise
      return route.fulfill({ json: { items: [searchGroup], nextCursor: null } })
    },
  )
  await page.goto('/activity')
  await page.getByRole('button', { name: /^Search/u }).click()
  const palette = page.getByRole('dialog', { name: 'Search BrewMDM' })
  const input = palette.getByRole('combobox')
  const selected = palette.getByRole('option', { selected: true })
  try {
    await input.fill('groups')
    await expect(selected).toHaveText(/Groups.*Devices page/u)
  } finally {
    resolve()
  }
  await expect(
    palette.getByRole('option', { name: /Groups group Device group/u }),
  ).toBeVisible()
  await input.press('Enter')
  await expect(page).toHaveURL(`${localOrigin}/devices/groups`)
})

test('global search polish keeps the keyboard choice through a delayed reply and discards stale replies', async ({
  page,
}) => {
  await installSearchOperator(page)
  let releaseGroup = () => {}
  let releaseStale = () => {}
  const delayed = new Promise<void>((resolve) => {
    releaseGroup = resolve
  })
  const stale = new Promise<void>((resolve) => {
    releaseStale = resolve
  })
  await page.route(
    (url) =>
      url.pathname === '/api/v1/device-groups' &&
      url.searchParams.has('search'),
    async (route) => {
      const query = new URL(route.request().url()).searchParams.get('search')
      if (query === 'groups') await delayed
      if (query === 'older synthetic query') {
        await stale
        return route.fulfill({
          json: {
            items: [{ ...searchGroup, name: 'Stale group' }],
            nextCursor: null,
          },
        })
      }
      return route.fulfill({ json: { items: [searchGroup], nextCursor: null } })
    },
  )
  await page.goto('/activity')
  const trigger = page.getByRole('button', { name: /^Search/u })
  await trigger.click()
  const palette = page.getByRole('dialog', { name: 'Search BrewMDM' })
  const input = palette.getByRole('combobox')
  const destination = palette.getByRole('option', {
    name: 'Groups page Devices page',
  })
  const selected = palette.getByRole('option', { selected: true })
  const staleRequest = page.waitForRequest(
    (request) =>
      new URL(request.url()).searchParams.get('search') ===
      'older synthetic query',
  )
  try {
    await input.fill('older synthetic query')
    const oldRequest = await staleRequest
    const oldRequestAborted = page.waitForEvent(
      'requestfailed',
      (request) => request === oldRequest,
    )
    await input.fill('groups')
    await oldRequestAborted
    await expect(destination).toBeVisible()
    await input.press(
      (await destination.getAttribute('aria-selected')) === 'true'
        ? 'ArrowUp'
        : 'ArrowDown',
    )
    await expect(selected).toHaveText(/Groups.*Devices page/u)

    releaseGroup()
    const remote = palette.getByRole('option', {
      name: /Groups group Device group/u,
    })
    await expect(remote).toBeVisible()
    await expect(selected).toHaveText(/Groups.*Devices page/u)
    await expect(input).toHaveAttribute(
      'aria-activedescendant',
      (await destination.getAttribute('id'))!,
    )
    releaseStale()
    await expect(
      palette.getByRole('option', { name: /Stale group/u }),
    ).toHaveCount(0)
    await input.press('Enter')
    await expect(page).toHaveURL(`${localOrigin}/devices/groups`)
  } finally {
    releaseGroup()
    releaseStale()
  }
})

async function captureSearchDiagnostics(page: Page) {
  const collector =
    'https://faro-collector-synthetic.grafana.net/collect/fixture'
  const batches: string[] = []
  await page.exposeFunction('captureDiagnostics', (body: string) =>
    batches.push(body),
  )
  await page.addInitScript((url) => {
    const meta = document.createElement('meta')
    meta.name = 'brewmdm-faro'
    meta.content = url
    meta.dataset.environment = 'test'
    meta.dataset.replay = 'false'
    const observer = new MutationObserver(() => {
      if (!document.head) return
      document.head.append(meta)
      observer.disconnect()
    })
    observer.observe(document, { childList: true, subtree: true })

    const fetch = window.fetch.bind(window)
    window.fetch = async (input, init) => {
      if ((input instanceof Request ? input.url : String(input)) !== url)
        return fetch(input, init)
      const request = new Request(input, init)
      const gzip = request.headers.get('content-encoding') === 'gzip'
      const body =
        gzip && request.body
          ? await new Response(
              request.body.pipeThrough(new DecompressionStream('gzip')),
            ).text()
          : await request.text()
      const capture = (
        window as unknown as {
          captureDiagnostics: (value: string) => Promise<void>
        }
      ).captureDiagnostics
      await capture(body)
      return new Response(null, { status: 202 })
    }
  }, collector)
  const count = (action: string) =>
    batches
      .flatMap((batch) => JSON.parse(batch).events ?? [])
      .filter(
        (event: { name: string; attributes?: { action: string } }) =>
          event.name === 'console.action' &&
          event.attributes?.action === action,
      ).length
  return { batches, count }
}

test('global search polish separates a partial reply from a genuine miss and retries', async ({
  page,
}) => {
  await installSearchOperator(page)
  const diagnostics = await captureSearchDiagnostics(page)
  const miss = 'synthetic zero matches'
  const partial = 'synthetic partial page'
  let groupsAvailable = false
  await page.route(
    (url) =>
      url.pathname === '/api/v1/device-groups' &&
      url.searchParams.has('search'),
    (route) => {
      if (!groupsAvailable) return route.fulfill({ status: 503, json: {} })
      const query = new URL(route.request().url()).searchParams.get('search')
      return route.fulfill({
        json: {
          items: query === partial ? [{ ...searchGroup, name: partial }] : [],
          nextCursor: query === partial ? searchGroup.id : null,
        },
      })
    },
  )
  await page.goto('/activity')
  const trigger = page.getByRole('button', { name: /^Search/u })
  await trigger.click()
  const palette = page.getByRole('dialog', { name: 'Search BrewMDM' })
  const input = palette.getByRole('combobox')
  const status = palette.getByRole('status')
  const noResults = palette.getByText('No results match this search.')
  const retry = palette.getByRole('button', { name: 'Try again', exact: true })

  await input.fill(miss)
  await expect(status).toContainText('Some results may be missing')
  await expect(noResults).toHaveCount(0)
  await input.press('Escape')
  await trigger.click()
  // A later action has reached the synthetic collector, so any empty event
  // from the first search would already be visible.
  await expect.poll(() => diagnostics.count('search.open')).toBe(2)
  expect(diagnostics.count('search.empty')).toBe(0)

  await input.fill(miss)
  await expect(retry).toBeVisible()
  groupsAvailable = true
  await retry.click()
  await expect(noResults).toBeVisible()
  await expect.poll(() => diagnostics.count('search.empty')).toBe(1)

  await input.fill(partial)
  await expect(status).toContainText('Some results may be missing')
  await expect(
    palette.getByRole('option').getByText(partial, { exact: true }),
  ).toBeVisible()
  await expect(noResults).toHaveCount(0)
  await input.press('Escape')
  await trigger.click()
  await expect.poll(() => diagnostics.count('search.open')).toBe(3)
  expect(diagnostics.count('search.empty')).toBe(1)
  expect(diagnostics.batches.join('')).not.toContain(miss)
  expect(diagnostics.batches.join('')).not.toContain(partial)
})

test('Devices and global search open the same unlinked awaiting-enrolment record', async ({
  page,
}) => {
  await installConsole(page)
  const serial = device.facts!.serialNumber!
  const pending = {
    ...adePageFixture.devices[2]!,
    id: btoa(serial).replace(/=+$/u, ''),
    serial,
  }
  const { status, asOf, sync } = adePageFixture
  const searches: (string | null)[] = []
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/ade-devices',
    (route) => {
      const search = new URL(route.request().url()).searchParams.get('search')
      searches.push(search)
      return route.fulfill({
        json: {
          status,
          asOf,
          sync,
          devices: search === null || search === serial ? [pending] : [],
          nextCursor: null,
        },
      })
    },
  )
  await page.route(`**/api/v1/mdm/ade-devices/${pending.id}`, (route) =>
    route.fulfill({ json: { status, asOf, sync, device: pending } }),
  )
  await signIn(page)
  await openConsoleSection(page, 'Devices')
  const list = page.getByRole('table', { name: 'All devices' })
  await expect(
    list.getByRole('link', { name: device.name, exact: true }),
  ).toBeVisible()
  await list.getByRole('link', { name: serial, exact: true }).click()
  const record = page.locator('#console-content')
  const heading = record.getByRole('heading', { name: serial, exact: true })
  await expect(heading).toBeVisible()
  const url = page.url()
  expect(new URL(url).pathname).toBe(`/devices/automated/${pending.id}`)

  await openConsoleSection(page, 'Devices')
  await page.getByRole('button', { name: /^Search/ }).click()
  const search = page.getByRole('dialog', { name: 'Search BrewMDM' })
  await search.getByRole('combobox').fill(serial)
  await expect(
    search.getByRole('option').filter({ hasText: device.name }),
  ).toBeVisible()
  await search.getByRole('option', { name: /ADE pending/u }).click()
  expect(searches).toContain(serial)
  await expect(page).toHaveURL(url)
  await expect(heading).toBeVisible()
})

test('palette opens a configuration absent from the Library browse page', async ({
  page,
}) => {
  await installConsole(page)
  const id = '8af490c6-de1f-494b-86ab-8a92fd386201'
  const label = 'Synthetic later configuration'
  const searches: string[] = []
  const detail = {
    kind: 'declaration',
    id,
    identifier: 'com.example.later-config',
    name: label,
    class: 'configuration',
    type: 'com.apple.configuration.passcode.settings',
    payloadTypes: [],
    revisionId: id,
    revisionCount: 1,
    updatedAt: activationAt,
    targets: {
      total: 0,
      ok: 0,
      warn: 0,
      fail: 0,
      withdrawing: 0,
      unactivated: 0,
    },
    layerAssignments: null,
    worst: 'INFO',
  }
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/builder/library',
    (route) => {
      const exact =
        new URL(route.request().url()).searchParams.get('configurationId') ===
        id
      return route.fulfill({
        json: {
          status: exact ? 'complete' : 'partial',
          readAt: activationAt,
          items: exact
            ? [detail]
            : [
                {
                  ...detail,
                  id: '7bda5856-f857-40c2-a280-352a581278a0',
                  name: 'Browse page configuration',
                },
              ],
        },
      })
    },
  )
  await page.route('**/api/v1/mdm/builder/library/search', (route) => {
    const request = route.request()
    expect(request.method()).toBe('POST')
    expect(new URL(request.url()).search).toBe('')
    const { search } = request.postDataJSON() as { search: string }
    searches.push(search)
    return route.fulfill({
      json: {
        items: [{ kind: 'declaration', id, name: label }],
        truncated: false,
      },
    })
  })
  await signIn(page)
  await openConsoleSection(page, 'Devices')
  await page.getByRole('button', { name: /^Search/ }).click()
  const palette = page.getByRole('dialog', { name: 'Search BrewMDM' })
  await palette.getByRole('combobox').fill(label)
  await palette.getByRole('option', { name: new RegExp(label, 'u') }).click()
  expect(searches).toContain(label)
  await expect(page).toHaveURL(
    new RegExp(`/library/configuration/declaration/${id}$`, 'u'),
  )
  await expect(
    page
      .locator('#console-content')
      .getByRole('heading', { name: label, exact: true }),
  ).toBeVisible()
})

async function expectHorizontalScrollHint(scroller: Locator) {
  const hint = await scroller.evaluate((element) => {
    const wrapper = element.closest('.ui-table-wrap')!
    const style = getComputedStyle(wrapper, '::before')
    return style.visibility === 'visible' && parseFloat(style.height) > 0
      ? style.content
      : ''
  })
  expect(hint).toContain('Scroll horizontally for more columns')
}

async function expectLibraryColumnsInView(
  table: Locator,
  row: Locator,
  columns: readonly { heading: string; value: Locator }[],
  mayScroll = false,
) {
  await table.page().evaluate(() => document.fonts.ready.then(() => undefined))
  const scroller = table.locator('..')
  const initial = await scroller.evaluate((element) => ({
    left: element.scrollLeft,
    overflows: element.scrollWidth > element.clientWidth,
  }))
  expect(initial.left).toBe(0)
  if (!mayScroll) expect(initial.overflows).toBe(false)
  const scrolling = mayScroll && initial.overflows
  const primary = row.getByRole('cell').first()
  const primaryStart = await primary.boundingBox()
  expect(primaryStart).not.toBeNull()
  if (scrolling) {
    await expect(scroller).toHaveAttribute('tabindex', '0')
    await expectHorizontalScrollHint(scroller)
    await expect(primary).toHaveCSS('position', 'sticky')
    await expect(table.getByRole('columnheader').first()).toHaveCSS(
      'position',
      'sticky',
    )
  }
  for (const { heading, value } of columns) {
    for (const target of [
      table.getByRole('columnheader', { name: heading, exact: true }),
      value,
    ]) {
      await expect(target).toBeVisible()
      const layout = await target.evaluate((element, scrolling) => {
        const cell = element.closest('td, th')!
        const scroller = cell.closest('table')!.parentElement!
        const region = scroller.parentElement!.getBoundingClientRect()
        const bounds = scroller.getBoundingClientRect()
        const right = Math.min(
          bounds.left + scroller.clientWidth,
          region.right,
          innerWidth,
        )
        if (scrolling)
          scroller.scrollLeft += Math.max(
            0,
            Math.ceil(cell.getBoundingClientRect().right - right),
          )
        const primary = cell.parentElement!.firstElementChild!
        const left = Math.max(
          0,
          bounds.left,
          region.left,
          cell.getBoundingClientRect().left,
          scrolling ? primary.getBoundingClientRect().right : 0,
        )
        const cellRight = Math.min(right, cell.getBoundingClientRect().right)
        const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT)
        const range = document.createRange()
        const lines = []
        while (walker.nextNode()) {
          const node = walker.currentNode
          if (
            !node.textContent?.trim() ||
            node.parentElement?.closest('.sr-only')
          )
            continue
          range.selectNodeContents(node)
          lines.push(
            ...Array.from(range.getClientRects(), (line) => ({
              left: line.left,
              right: line.right,
            })),
          )
        }
        return { left, right: cellRight, lines }
      }, scrolling)
      expect(layout.lines.length, heading).toBeGreaterThan(0)
      for (const line of layout.lines) {
        expect(line.left, heading).toBeGreaterThanOrEqual(layout.left - 1)
        expect(line.right, heading).toBeLessThanOrEqual(layout.right + 1)
      }
    }
  }
  if (scrolling) {
    expect(
      await scroller.evaluate((element) => element.scrollLeft),
    ).toBeGreaterThan(0)
    expect((await primary.boundingBox())!.x).toBeCloseTo(primaryStart!.x, 0)
    await scroller.evaluate((element) => {
      element.scrollLeft = 0
    })
  }
}

for (const [width, height, scheme] of [
  [1440, 900, 'light'],
  [1280, 800, 'dark'],
] as const) {
  test(
    'compact work lists keep data visible at ' + width + 'px',
    async ({ page }) => {
      await page.setViewportSize({ width, height })
      await page.emulateMedia({ colorScheme: scheme })
      await installConsole(page, { signedInOwner: true })
      const groups = Array.from({ length: 28 }, (_, i) => ({
        id: `22222222-2222-4222-8222-${String(i).padStart(12, '0')}`,
        name: `Team ${String(i).padStart(3, '0')}`,
        kind: 'static',
        description: null,
        ownership: null,
        currentRevision: 1,
        memberCount: 1,
        endpointCount: 1,
        createdAt: activationAt,
        updatedAt: activationAt,
      }))
      await page.route(
        '**/api/v1/inventory/homebrew/package-rollups?*',
        (route) =>
          route.fulfill({
            json: {
              items: groups
                .map((g) => 'formula-' + g.name.slice(-3))
                .map((identity) => ({
                  kind: 'formula',
                  identity,
                  devicesInstalled: 5,
                  outdatedDevices: 1,
                  dependencyCount: 0,
                  dependentCount: 0,
                  installation: 'explicit',
                  asOf: activationAt,
                })),
              truncated: true,
            },
          }),
      )
      await page.route('**/api/v1/package-taxonomy/tags', (route) =>
        route.fulfill({
          json: { items: [{ tag: 'Office', installedDevices: 5 }] },
        }),
      )
      const operation = {
        schemaVersion: 1,
        operationId: '55555555-5555-4555-8555-555555555555',
        operation: {
          kind: 'homebrew-install',
          target: { kind: 'formula', identity: 'example-package' },
        },
        createdAt: Math.floor(Date.parse(activationAt) / 1000),
        creator: { kind: 'console-user', userId: owner.userId },
        targetSnapshotDigest: 'a'.repeat(64),
        state: 'active',
        targetCounts: {
          queued: 1,
          offered: 0,
          acknowledged: 0,
          running: 0,
          succeeded: 0,
          failed: 0,
          cancelled: 0,
          expired: 0,
          targetAuthorityRevoked: 0,
        },
      }
      await page.route(
        (url) => url.pathname === '/api/v1/operations',
        (route) => {
          const state = new URL(route.request().url()).searchParams.get('state')
          return route.fulfill({
            json: {
              schemaVersion: 1,
              items:
                state === null || state === operation.state
                  ? groups.map((g) => ({ ...operation, operationId: g.id }))
                  : [],
              nextCursor: null,
            },
          })
        },
      )
      await page.route('**/api/v1/device-groups*', (route) =>
        route.fulfill({ json: { items: groups, nextCursor: null } }),
      )
      await page.route('**/api/v1/mdm/builder/library*', (route) =>
        route.fulfill({
          json: {
            ...libraryFixture,
            items: groups.map((g, i) => ({
              ...libraryFixture.items[i % 5],
              ...(i === 0
                ? {
                    layerAssignments: {
                      groups: 3,
                      devices: 0,
                      groupNames: ['Workstations', 'Studio'],
                    },
                  }
                : {}),
              id: g.id,
              name: 'Workstation ' + g.name,
            })),
          },
        }),
      )
      for (const [route, caption] of [
        ['/devices/groups', 'Saved device groups'],
        ['/library', 'Configurations'],
        ['/software', 'Fleet packages'],
        ['/activity', 'Recorded operations'],
      ] as const) {
        await page.goto(route)
        const table = page.getByRole('table', { name: caption, exact: true })
        const rows = table.locator('tbody tr')
        await expect(rows).toHaveCount(28)
        if (route === '/library')
          await expect(
            rows
              .first()
              .getByRole('link', { name: /3 group layer assignments/ }),
          ).toHaveText('3 group layers')
        await page.evaluate(() => document.fonts.ready.then(() => undefined))
        const scroller = table.locator('..')
        const metrics = await rows.evaluateAll((list) => {
          const rects = list.map((r) => r.getBoundingClientRect())
          return {
            first: Math.round(rects[0]!.top),
            height: Math.round(rects[0]!.height),
            visible: rects.filter((r) => r.bottom <= innerHeight && r.top >= 0)
              .length,
          }
        })
        stdout.write(
          caption + ' ' + width + ' ' + JSON.stringify(metrics) + '\n',
        )
        expect
          .soft(metrics.first, caption)
          .toBeLessThan(width === 1440 ? 200 : 220)
        expect.soft(metrics.height, caption).toBe(36)
        if (width === 1440)
          expect.soft(metrics.visible, caption).toBeGreaterThanOrEqual(15)
        const controls = page.getByRole('group', {
          name: 'List controls',
          exact: true,
        })
        await expect(
          controls.getByRole('button', { name: 'Refresh', exact: true }),
        ).toBeVisible()
        await expect(controls.locator('..')).toHaveClass(
          /console-list-page__actions/u,
        )
        if (route !== '/devices/groups')
          await expect(
            controls.getByRole('button', { name: /columns/iu }),
          ).toBeVisible()
        if (route !== '/library')
          await expect(
            controls
              .getByRole('button', { name: /^(?:Export|Download visible)/u })
              .first(),
          ).toBeVisible()
        if (route === '/software') {
          const before = (await rows.first().boundingBox())!.y
          await page
            .getByRole('button', { name: 'More filters', exact: true })
            .click()
          await expect(
            page.getByLabel('Outdated installations only'),
          ).toBeVisible()
          expect((await rows.first().boundingBox())!.y).toBe(before)
          await page
            .getByRole('button', { name: 'More filters', exact: true })
            .click()
        }
        const header = table.getByRole('columnheader').first()
        const start = (await header.boundingBox())!.y
        await scroller.evaluate((node) => (node.scrollTop = node.scrollHeight))
        await expect
          .poll(() => scroller.evaluate((node) => node.scrollTop))
          .toBeGreaterThan(0)
        expect
          .soft(Math.abs((await header.boundingBox())!.y - start), caption)
          .toBeLessThan(2)
      }
    },
  )
}

for (const [width, height, limit] of [
  [1440, 900, 200],
  [1280, 800, 220],
] as const) {
  test(`software requests keep partial-source recovery and the first row visible at ${width}px`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height })
    await installConsole(page, { signedInOwner: true })
    let lifecycleAvailable = false
    await page.route('**/api/v1/catalogue/requests*', (route) =>
      lifecycleAvailable
        ? route.fulfill({
            json: {
              items: [],
              nextCursor: null,
              limits: {
                justificationUtf8BytesMaximum: 500,
                rejectionReasonUtf8BytesMaximum: 500,
              },
            },
          })
        : route.fulfill({ status: 503 }),
    )
    const offered = managedRequestsFixture.items[0]!
    await page.route('**/api/v1/mdm/self-service/requests*', (route) =>
      route.fulfill({
        json: {
          items: [
            {
              ...offered,
              state: 'awaiting-approval',
              decidedByUserId: null,
              deliveryId: null,
            },
          ],
          nextCursor: null,
        },
      }),
    )
    await page.goto('/software/requests')
    const row = page
      .getByRole('table', { name: 'Software requests' })
      .getByRole('row')
      .filter({ hasText: offered.itemDisplayName })
    await expect(row).toBeVisible()
    await page.evaluate(() => document.fonts.ready)
    const y = (await row.boundingBox())!.y
    stdout.write(`Software requests at ${width}, first row ${y}px\n`)
    expect(y).toBeLessThan(limit)
    await expect(
      page.getByText('Homebrew requests unavailable', { exact: true }),
    ).toBeVisible()
    await page
      .getByRole('button', {
        name: 'Homebrew requests unavailable',
        exact: true,
      })
      .click()
    await expect(
      page.getByRole('button', { name: 'Try again', exact: true }),
    ).toBeVisible()
    expect((await row.boundingBox())!.y).toBe(y)
    lifecycleAvailable = true
    await page.getByRole('button', { name: 'Try again', exact: true }).click()
    await expect(
      page.getByRole('button', { name: 'Homebrew requests unavailable' }),
    ).toHaveCount(0)
    await expect(row).toBeVisible()
  })
}

test('list return polish restores the Library row and scroll after the list refreshes', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  // Compact rows fit the former test selection without any scrolling.
  const rows = Array.from({ length: 64 }, (_, index) => ({
    ...libraryFixture.items[0]!,
    id: `11111111-1111-4111-8111-${String(index).padStart(12, '0')}`,
    name: `Fixture configuration ${String(index).padStart(2, '0')}`,
  }))
  const selected = rows[45]!
  let reads = 0
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/builder/library',
    (route) => {
      const id = new URL(route.request().url()).searchParams.get(
        'configurationId',
      )
      const items = id
        ? rows.filter((row) => row.id === id)
        : rows.map((row, index) =>
            index === 0 && reads > 0
              ? { ...row, name: `${row.name} refreshed` }
              : row,
          )
      if (!id) reads += 1
      return route.fulfill({ json: { ...libraryFixture, items } })
    },
  )
  await page.goto('/library?sort=name&direction=asc')
  const link = page.getByRole('link', { name: selected.name, exact: true })
  const scrollTop = () =>
    link.evaluate((anchor) => {
      let total = 0
      for (
        let ancestor = anchor.parentElement;
        ancestor && ancestor.tagName !== 'MAIN';
        ancestor = ancestor.parentElement
      )
        total += ancestor.scrollTop
      return total
    })
  await link.scrollIntoViewIfNeeded()
  const scroll = await scrollTop()
  expect(scroll).toBeGreaterThan(400)
  const row = page.getByRole('row').filter({ has: link })
  const height = (await row.boundingBox())!.height
  const before = reads
  await link.click()
  await expect(
    page.getByRole('heading', { name: selected.name, exact: true }),
  ).toBeVisible()
  await page.goBack()
  await expect(
    page.getByRole('link', {
      name: 'Fixture configuration 00 refreshed',
      exact: true,
    }),
  ).toBeAttached()
  expect(reads).toBeGreaterThan(before)
  await expect
    .poll(async () => Math.abs((await scrollTop()) - scroll))
    .toBeLessThanOrEqual(height)
  await expect(row).toHaveAttribute('data-returned-row', '')
})

for (const outcome of ['success', 'left page', 'changed session']) {
  test(`profile restore follows the saved record only in its active view (${outcome})`, async ({
    page,
  }) => {
    await installConsole(page, { signedInOwner: true })
    const priorId = '00000000-0000-4000-8000-000000000010'
    const newId = '00000000-0000-4000-8000-000000000011'
    const profile = {
      ...libraryFixture.items[4]!,
      libraryRevision: 2,
      worst: 'INFO',
    }
    const restored = {
      ...profile,
      id: newId,
      revisionId: newId,
      libraryRevision: 3,
      revisionCount: 3,
    }
    const libraryPath = '/library?sort=name&direction=asc'
    const profilePath = `/library/configuration/profile/${profile.id}`
    const savedPath = `/library/configuration/profile/${newId}`
    const restorePath = `/api/v1/mdm/profiles/library/${profile.id}/revisions`
    let saved = false
    let finishRestore!: () => void
    let finishLookup!: () => void
    const waitingToSave = new Promise<void>((resolve) => {
      finishRestore = resolve
    })
    const waitingToRead = new Promise<void>((resolve) => {
      finishLookup = resolve
    })
    await page.route('**/api/v1/mdm/builder/library*', async (route) => {
      const id = new URL(route.request().url()).searchParams.get(
        'configurationId',
      )
      if (saved) await waitingToRead
      const current = saved ? restored : profile
      const items = id === null || id === current.id ? [current] : []
      await route.fulfill({
        json: {
          ...libraryFixture,
          status: items.length ? 'complete' : 'empty',
          items,
        },
      })
    })
    await page.route(`**/api/v1/mdm/builder/profiles/*/revisions`, (route) => {
      const record = (id: string) => ({
        id,
        createdAt: activationAt,
        author: 'Fixture operator',
        reinstall: false,
      })
      const addressed = new URL(route.request().url()).pathname
        .split('/')
        .at(-2)!
      return route.fulfill({
        json: {
          status: 'complete',
          identifier: profile.identifier,
          profile: record(addressed),
          revisions: [
            ...(saved ? [record(newId)] : []),
            record(profile.id),
            record(priorId),
          ],
        },
      })
    })
    await page.route(`**${restorePath}`, async (route) => {
      expect(route.request().method()).toBe('POST')
      expect(route.request().postDataJSON()).toEqual({
        restoreProfileId: priorId,
        expectedRevision: 2,
        reinstall: false,
      })
      await waitingToSave
      saved = true
      await route.fulfill({
        status: 201,
        json: {
          profileId: newId,
          previousProfileId: profile.id,
          revision: 3,
          reinstall: false,
          workloads: [],
          standingAssignments: [],
        },
      })
    })
    await page.goto(libraryPath)
    await page.getByRole('link', { name: profile.name!, exact: true }).click()
    await expect(page).toHaveURL(localOrigin + profilePath)
    await page.getByRole('tab', { name: 'Revisions' }).click()
    await page
      .getByRole('checkbox', { name: `Compare revision ${profile.id}` })
      .check()
    await page
      .getByRole('checkbox', { name: `Compare revision ${priorId}` })
      .check()
    await page.getByRole('button', { name: 'Review restore' }).click()
    await expect(
      page.getByRole('region', { name: 'Restore impact' }),
    ).toContainText('No existing devices will reinstall')
    const submitted = page.waitForRequest(
      (request) => new URL(request.url()).pathname === restorePath,
    )
    try {
      await page.getByRole('button', { name: 'Restore as new version' }).click()
      await submitted
      if (outcome !== 'success') {
        if (outcome === 'left page') {
          await page.getByRole('link', { name: 'Home', exact: true }).click()
          await expect(
            page.getByRole('heading', { name: 'Fleet health', level: 1 }),
          ).toBeVisible()
        } else {
          await page.route('**/api/v1/session/refresh', (route) =>
            route.fulfill({
              json: {
                session: {
                  ...owner,
                  role: 'auditor',
                  ownerAuthority: false,
                  capabilities: roleCapabilities.auditor,
                },
              },
            }),
          )
          const panel = await openConsoleSessionPanel(page)
          await openConsoleSessionMenu(panel.menu)
          await panel.menu
            .getByRole('button', { name: 'Refresh session' })
            .click()
          await expect(
            page.getByRole('button', { name: 'Replace', exact: true }),
          ).toHaveCount(0)
        }
        const destination = page.url()
        const completed = page.waitForResponse(
          (response) => new URL(response.url()).pathname === restorePath,
        )
        finishRestore()
        await (await completed).finished()
        await page.evaluate(
          () =>
            new Promise<void>((resolve) => {
              requestAnimationFrame(() =>
                requestAnimationFrame(() => resolve()),
              )
            }),
        )
        await expect(page).toHaveURL(destination)
        await expect(
          page.getByText('Saved as a new revision.', { exact: true }),
        ).toHaveCount(0)
        return
      }
      const exactRead = page.waitForRequest((request) => {
        const url = new URL(request.url())
        return (
          url.pathname === '/api/v1/mdm/builder/library' &&
          url.searchParams.get('configurationId') === newId
        )
      })
      finishRestore()
      await expect(page).toHaveURL(localOrigin + savedPath)
      await exactRead
      await expect(
        page.getByRole('status', { name: 'Loading configuration' }),
      ).toBeVisible()
      await expect(
        page.getByText('Saved as a new revision.', { exact: true }),
      ).toBeVisible()
      finishLookup()
      await expect(
        page.getByRole('heading', { name: profile.name!, exact: true }),
      ).toBeVisible()
      await expect(
        page.getByRole('button', { name: 'Assign to a group', exact: true }),
      ).toBeVisible()
      await expect(
        page.getByRole('button', { name: 'Replace', exact: true }),
      ).toBeVisible()
      await expect(
        page.getByText('Edit assignments', { exact: true }),
      ).toBeVisible()
      await expect(
        page.getByText('Saved as a new revision.', { exact: true }),
      ).toBeVisible()
      const back = page.getByRole('link', {
        name: '‹ Configuration',
        exact: true,
      })
      await expect(back).toHaveAttribute('href', libraryPath)
      await back.click()
      await expect(page).toHaveURL(localOrigin + libraryPath)
    } finally {
      finishRestore()
      finishLookup()
    }
  })
}

test('Library lets an Owner import a profile in place', async ({ page }) => {
  await installConsole(page, { signedInOwner: true })
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/builder/library',
    (route) => route.fulfill({ json: libraryFixture }),
  )
  await page.goto('/library')
  const libraryUrl = page.url()
  await page.getByRole('button', { name: 'Import a profile' }).click()
  const importDialog = page.getByRole('dialog', { name: 'Import profile' })
  await expect(
    importDialog.getByLabel('Unsigned mobileconfig file'),
  ).toBeVisible()
  await expect(page).toHaveURL(libraryUrl)
  await importDialog.getByRole('button', { name: 'Cancel' }).click()
  await expect(importDialog).toHaveCount(0)
})

test('Library shows an Operator layered profile counts and declaration evidence without an import', async ({
  page,
}) => {
  const desktop = { width: 1440, height: 900 }
  await page.setViewportSize(desktop)
  await installConsole(page, { operatorPreset: true })
  const declaration = { ...libraryFixture.items[1]!, updatedAt: activationAt }
  const pilotId = '00000000-0000-4000-8000-000000000070'
  const profile = {
    ...libraryFixture.items[0]!,
    name: 'Fixture layered profile',
    worst: 'OK',
    targets: {
      total: 2,
      ok: 2,
      warn: 0,
      fail: 0,
      withdrawing: 0,
      unactivated: 0,
    },
    layerAssignments: {
      groups: 1,
      devices: 0,
      groupNames: ['Fixture pilot'],
      groupIds: [pilotId],
    },
    standingPlatforms: ['macos'],
  }
  const enrolmentId = '00000000-0000-4000-8000-000000000071'
  const deviceName = 'Fixture delivery device'
  const sentAt = '2026-08-08T10:15:00.000Z'
  const reportedAt = '2026-08-08T10:20:00.000Z'
  const readSelectors: (string | null)[] = []
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/builder/library',
    (route) =>
      route.fulfill({
        json: { ...libraryFixture, items: [profile, declaration] },
      }),
  )
  await page.route('**/api/v1/mdm/cohorts/sources', (route) =>
    route.fulfill({
      json: {
        asOf: activationAt,
        complete: true,
        sources: [],
        devices: [],
        groups: [
          {
            id: 'all-macos-devices',
            name: 'All devices (macOS)',
            memberCount: null,
          },
          { id: pilotId, name: 'Fixture pilot', memberCount: 2 },
        ],
        workloads: [],
      },
    }),
  )
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/declarations',
    (route) => {
      readSelectors.push(
        new URL(route.request().url()).searchParams.get('declarationId'),
      )
      return route.fulfill({
        json: {
          status: 'complete',
          readAt: reportedAt,
          items: [
            {
              id: declaration.id,
              identifier: declaration.identifier,
              class: declaration.class,
              type: declaration.type,
              origin: 'operator',
              revisionId: declaration.revisionId,
              configuredAt: declaration.updatedAt,
              assignmentsStatus: 'complete',
              assignments: [
                {
                  enrolmentId,
                  assignedAt: activationAt,
                  ownership: 'direct',
                  channel: 'device',
                  observationStatus: 'reported',
                  lastReportAt: reportedAt,
                  lastFullReportAt: null,
                  manifestRecomputeFailedAt: null,
                  evidenceDeviceId: null,
                  deviceName,
                  sentAt,
                  sentRevisionId: declaration.revisionId,
                  reported: {
                    state: 'invalid',
                    revisionId: declaration.revisionId,
                    active: false,
                    valid: 'invalid',
                    reasons: [
                      {
                        code: 'fixture-refusal',
                        description: 'Policy refused',
                        details: null,
                      },
                    ],
                    observedAt: reportedAt,
                  },
                },
              ],
            },
          ],
        },
      })
    },
  )
  await signIn(page)
  await openConsoleTab(page, 'Configuration', 'Profiles and declarations')
  const libraryUrl = page.url()
  const libraryTabs = page.getByRole('navigation', {
    name: 'Configuration navigation',
    exact: true,
  })
  const configurationTab = libraryTabs.getByRole('link', {
    name: 'Profiles and declarations',
    exact: true,
  })
  await page.getByRole('link', { name: 'Declaration diagnostics' }).click()
  await expect(page).toHaveURL(/\/library\/declarations$/u)
  await expect(page).toHaveTitle('Declarations - BrewMDM')
  await expect(configurationTab).toHaveAttribute('aria-current', 'page')
  await expect(
    libraryTabs.getByRole('link', { name: 'Declarations', exact: true }),
  ).toHaveCount(0)
  const diagnostics = page.getByRole('table', { name: 'Declarations' })
  await expect(
    diagnostics.getByText(declaration.identifier, { exact: true }),
  ).toBeVisible()
  await configurationTab.click()
  await expect(page).toHaveURL(libraryUrl)
  // An Operator uses what is in the library; only an Owner or Admin adds a file.
  await expect(
    page.getByRole('link', { name: 'New configuration' }),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Import a profile' }),
  ).toHaveCount(0)
  const configurations = page.getByRole('table', {
    name: 'Configurations',
    exact: true,
  })
  const profileRow = configurations
    .getByRole('row')
    .filter({ hasText: profile.name })
  await expect(profileRow).toContainText('2 assigned targets')
  await expect(profileRow).toContainText('2 deployed, 0 pending, 0 failed')
  await page
    .getByRole('button', { name: 'Detail columns', exact: true })
    .click()
  await test.step('the six trailing Configuration columns are readable at desktop width', async () => {
    const cells = profileRow.getByRole('cell')
    await expect(configurations.getByRole('columnheader')).toHaveText([
      'Name',
      'Kind',
      'Identifier',
      'Revision',
      'Targets',
      'Groups',
      'Assigned to',
      'State',
      'Updated',
    ])
    await expect(cells.nth(3)).toHaveText('rv 44444444')
    await expect(cells.nth(4).getByRole('link')).toHaveAccessibleName(
      'Delivery evidence for Fixture layered profile',
    )
    await expect(cells.nth(5)).toContainText('Fixture pilot')
    await expect(cells.nth(6)).toHaveText(
      '1 group layer assignment, All devices (standing), 2 assigned targets',
    )
    await expect(cells.nth(7)).toContainText('Success')
    await expect(cells.nth(7)).toContainText('2 of 2')
    const updated = cells.nth(8).locator('time')
    await expect(updated).toHaveAttribute(
      'datetime',
      new Date(profile.updatedAt).toISOString(),
    )
    await expectLibraryColumnsInView(
      configurations,
      profileRow,
      [
        { heading: 'Revision', value: cells.nth(3) },
        { heading: 'Targets', value: cells.nth(4) },
        { heading: 'Groups', value: cells.nth(5) },
        { heading: 'Assigned to', value: cells.nth(6) },
        { heading: 'State', value: cells.nth(7) },
        { heading: 'Updated', value: updated },
      ],
      true,
    )
  })
  await test.step('phone cards show all configuration details without scrolling sideways', async () => {
    await page.setViewportSize({ width: 320, height: desktop.height })
    const cells = profileRow.getByRole('cell')
    await expect(cells).toHaveCount(9)
    for (const cell of await cells.all()) {
      await expect(cell).toBeVisible()
      const box = await cell.boundingBox()
      expect(box!.x).toBeGreaterThanOrEqual(0)
      expect(box!.x + box!.width).toBeLessThanOrEqual(320)
    }
    const scroller = configurations.locator('..')
    expect(
      await scroller.evaluate((el) => el.scrollWidth - el.clientWidth),
    ).toBe(0)
    await expect(
      profileRow.getByRole('link', {
        name: 'Delivery evidence for Fixture layered profile',
      }),
    ).toBeVisible()
  })
  await test.step('the overflowing Configuration table shows the hint and right scroll cue', async () => {
    await page.setViewportSize({ width: 640, height: desktop.height })
    const scroller = configurations.locator('..')
    await expect(scroller).toHaveAttribute('tabindex', '0')
    await expectHorizontalScrollHint(scroller)
    await expect
      .poll(() =>
        scroller.evaluate((element) => {
          const cue = getComputedStyle(element.parentElement!, '::after')
          return (
            cue.visibility === 'visible' &&
            parseFloat(cue.width) > 0 &&
            parseFloat(cue.height) > 0 &&
            cue.backgroundImage !== 'none'
          )
        }),
      )
      .toBe(true)
    await page.setViewportSize(desktop)
  })
  await profileRow
    .getByRole('link', { name: profile.name, exact: true })
    .click()
  await expect(
    page.getByText('2 deployed, 0 pending, 0 failed', { exact: true }),
  ).toBeVisible()
  await page.getByText('Edit assignments', { exact: true }).click()
  const editor = page.getByRole('group', { name: 'Assigned groups' })
  await expect(
    editor.getByRole('checkbox', { name: /Fixture pilot/u }),
  ).toBeChecked()
  await expect(
    editor.getByRole('checkbox', { name: /^All devices/u }),
  ).toHaveCount(1)
  await expect(
    editor.getByRole('checkbox', { name: 'All devices', exact: true }),
  ).toBeChecked()
  await page.getByRole('link', { name: '‹ Configuration' }).click()
  await page
    .getByRole('link', {
      name: `Delivery evidence for ${declaration.identifier}`,
    })
    .click()
  const table = page.getByRole('table', {
    name: 'Per-enrolment delivery evidence',
  })
  const row = table.getByRole('row').filter({ hasText: deviceName })
  await expect(row.getByRole('link', { name: deviceName })).toHaveAttribute(
    'href',
    new RegExp(`/devices/enrolments/${enrolmentId}\\?tab=configuration`, 'u'),
  )
  await expect(row).toContainText(enrolmentId)
  await expect(
    row.getByRole('cell', { name: /Assigned directly/u }).locator('time'),
  ).toHaveAttribute('datetime', activationAt)
  await expect(
    row.getByRole('cell', { name: /Intended revision sent/u }).locator('time'),
  ).toHaveAttribute('datetime', sentAt)
  await expect(
    row.getByRole('cell', { name: /Policy refused/u }).locator('time'),
  ).toHaveAttribute('datetime', reportedAt)
  expect(readSelectors).toContain(declaration.id)
})

test('Library finds a sign-in policy by task and resumes the draft from the same results', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await installConsole(page)
  const envelope = {
    format: 'brewmdm.mdm-builder/v1',
    appleRevision: 'fixture',
  }
  const profile = {
    family: 'profile',
    schema: 'loginwindow',
    payloadType: 'com.apple.loginwindow',
    class: 'profile',
    title: 'Login Window',
    help: '',
    support: [{ OS: 'macOS', Introduced: '10.7', DeviceChannel: true }],
  }
  await page.route('**/api/v1/mdm/builder/library', (route) =>
    route.fulfill({
      json: { status: 'empty', readAt: activationAt, items: [] },
    }),
  )
  await page.route('**/api/v1/mdm/builder/types', (route) =>
    route.fulfill({
      json: { ...envelope, types: [{ ...profile, fieldCount: 0 }] },
    }),
  )
  await page.route('**/api/v1/mdm/builder/types/profile/loginwindow', (route) =>
    route.fulfill({ json: { ...envelope, type: { ...profile, fields: [] } } }),
  )

  await signIn(page)
  await openConsoleSection(page, 'Configuration')
  const content = page.locator('#console-content')
  await page.getByRole('link', { name: 'New configuration' }).first().click()
  const search = content.getByLabel('Search types')
  await search.fill('login screen')
  const results = content.getByRole('table', {
    name: 'Search results',
    exact: true,
  })
  const row = results.getByRole('row').filter({ hasText: profile.payloadType })
  await expect(row).toContainText('Profile payload')
  await expect(row).toContainText('macOS 10.7+')
  await test.step('the Eligible platforms column is readable at desktop width', async () => {
    await expect(results.getByRole('columnheader')).toHaveText([
      'Task or setting',
      'Configuration type',
      'Eligible platforms',
    ])
    const eligible = row.getByRole('cell', { name: /macOS 10\.7\+/u })
    await expect(eligible).toContainText('Schema channels: device')
    await expectLibraryColumnsInView(results, row, [
      { heading: 'Eligible platforms', value: eligible },
    ])
  })
  await row.getByRole('button', { name: /Customise sign-in/u }).click()

  const identifier = content.getByLabel('Identifier', { exact: true })
  await identifier.fill('com.example.sign-in')
  await content.getByRole('button', { name: '‹ Choose type' }).click()
  await expect(search).toHaveValue('login screen')
  await content.getByRole('button', { name: 'Resume draft' }).click()
  await expect(identifier).toHaveValue('com.example.sign-in')
})

test('Devices clears ADE rows on a no-token continuation and Refresh starts again', async ({
  page,
}) => {
  const firstADE = adePageFixture.devices[2]!
  const cursors: (string | null)[] = []
  await installConsole(page)
  await installMDMSoftwareFixture(page)
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/ade-devices',
    (route) => {
      const cursor = new URL(route.request().url()).searchParams.get('cursor')
      cursors.push(cursor)
      return route.fulfill({
        json:
          cursor === null
            ? {
                ...adePageFixture,
                devices: [firstADE],
                nextCursor: firstADE.id,
              }
            : {
                status: 'no-token',
                asOf: adePageFixture.asOf,
                sync: { status: 'unknown', startedAt: null, completedAt: null },
                devices: [],
                nextCursor: null,
              },
      })
    },
  )
  await signIn(page)
  await openConsoleSection(page, 'Devices')
  const list = page.getByRole('table', { name: 'All devices' })
  const adeRow = list.getByRole('link', { name: firstADE.serial, exact: true })
  const { serialNumber, modelFamily } = reportedMDM.enrolment
  const mdmRow = list.getByRole('link', {
    name: `${modelFamily} · ${serialNumber}`,
    exact: true,
  })
  const more = page.getByRole('button', { name: 'Load more ADE records' })
  await expect(adeRow).toBeVisible()
  await expect(mdmRow).toBeVisible()
  expect(cursors).toEqual([null])
  await more.click()
  await expect(
    adeRow,
    'no-token must remove the previous ADE page',
  ).toHaveCount(0)
  await expect(mdmRow).toBeVisible()
  await expect(more).toHaveCount(0)
  expect(cursors).toEqual([null, firstADE.id])

  await page.getByRole('button', { name: 'Refresh', exact: true }).click()
  await expect(adeRow).toBeVisible()
  await expect(mdmRow).toBeVisible()
  await expect(more).toBeEnabled()
  expect(cursors).toEqual([null, firstADE.id, null])
  await expect(page).toHaveURL(`${localOrigin}/devices`)

  // A new operator request can still follow the refreshed cursor.
  await more.click()
  await expect(adeRow).toHaveCount(0)
  await expect(mdmRow).toBeVisible()
  await expect(more).toHaveCount(0)
  expect(cursors).toEqual([null, firstADE.id, null, firstADE.id])
})

const fleetAssignmentPath = '/api/v1/policy-assignment-state'
const zeroFleetAssignments =
  /^0 devices with no policy assigned \(agent fleet, checked /u
const fleetEmptyMessage = /^No devices are enrolled yet\./u
const fleetAssignmentFailure = 'The policy assignments could not be loaded'

async function openDefaultFleet(page: Page, colorScheme: 'light' | 'dark') {
  await openConsoleSection(page, 'Devices')
  await expect(page).toHaveURL(/\/devices$/u)
  await expect(
    page
      .getByRole('navigation', { name: 'Devices navigation' })
      .getByRole('link', { name: 'All devices', exact: true }),
  ).toHaveAttribute('aria-current', 'page')
  await expect(page.locator('html')).toHaveAttribute('data-theme', colorScheme)
}

for (const colorScheme of ['light', 'dark'] as const) {
  test(`Fleet default navigation shows a legitimately empty fleet (${colorScheme})`, async ({
    page,
  }) => {
    await page.emulateMedia({ colorScheme, reducedMotion: 'reduce' })
    await installConsole(page)
    await page.route(
      (url) => url.pathname === '/api/v1/devices',
      (route) =>
        route.fulfill({
          json: {
            ...ownerReadResponseFixtures.listDevices,
            items: [],
            nextCursor: null,
          },
        }),
    )
    // An observed empty ADE page is not a missing token or a failed source.
    await page.route('**/api/v1/mdm/ade-devices', (route) =>
      route.fulfill({
        json: {
          ...ownerReadResponseFixtures['ade.list'],
          devices: [],
          nextCursor: null,
        },
      }),
    )
    await signIn(page)
    const [assignment] = await Promise.all([
      page.waitForResponse(
        (response) => new URL(response.url()).pathname === fleetAssignmentPath,
      ),
      openDefaultFleet(page, colorScheme),
    ])
    expect(assignment.request().method()).toBe('GET')
    expect(assignment.url()).toBe(
      new URL(fleetAssignmentPath, localOrigin).href,
    )
    expect(assignment.status()).toBe(200)

    const content = page.locator('#console-content')
    await expect(content.getByText(fleetEmptyMessage)).toBeVisible()
    await expect(
      content.getByRole('status').filter({ hasText: zeroFleetAssignments }),
    ).toBeVisible()
    await expect(
      content.getByRole('table', { name: 'All devices' }),
    ).toHaveCount(0)
    await expect(
      content.getByRole('heading', { name: fleetAssignmentFailure }),
    ).toHaveCount(0)
  })

  test(`Fleet default navigation retains devices and retries assignment 503 (${colorScheme})`, async ({
    page,
  }) => {
    await page.emulateMedia({ colorScheme, reducedMotion: 'reduce' })
    await installConsole(page)
    await installMDMSoftwareFixture(page, [reportedMDM])
    const assignmentTargets: string[][] = []
    let recoverAssignment = false
    await page.route(
      (url) => url.pathname === fleetAssignmentPath,
      (route) => {
        assignmentTargets.push(
          new URL(route.request().url()).searchParams.getAll('endpointId'),
        )
        if (recoverAssignment) return route.fallback()
        return route.fulfill({ status: 503, json: {} })
      },
    )
    await signIn(page)
    const fleetSources = new Set([
      '/api/v1/devices',
      '/api/v1/mdm/enrolments',
      '/api/v1/mdm/ade-devices',
      '/api/v1/posture/devices',
    ])
    const sourceReads: string[] = []
    page.on('request', (request) => {
      const { pathname } = new URL(request.url())
      if (request.method() === 'GET' && fleetSources.has(pathname))
        sourceReads.push(pathname)
    })
    await openDefaultFleet(page, colorScheme)

    const content = page.locator('#console-content')
    const list = content.getByRole('table', { name: 'All devices' })
    const agent = list.getByRole('link', { name: device.name, exact: true })
    const { serialNumber, modelFamily } = reportedMDM.enrolment
    const mdm = list.getByRole('link', {
      name: `${modelFamily} · ${serialNumber}`,
      exact: true,
    })
    const failure = content.getByRole('alert').filter({
      has: page.getByRole('heading', {
        name: fleetAssignmentFailure,
        exact: true,
      }),
    })
    await expect(failure).toBeVisible()
    await expect(agent).toBeVisible()
    await expect(mdm).toBeVisible()
    await expect(
      content.getByText(/\d+ devices? with no policy assigned/u),
    ).toHaveCount(0)
    expect(assignmentTargets).toEqual([[device.id]])
    await expect.poll(() => new Set(sourceReads)).toEqual(fleetSources)
    const readsBeforeRetry = [...sourceReads]

    recoverAssignment = true
    await failure
      .getByRole('button', { name: 'Try again', exact: true })
      .click()
    await expect(
      failure,
      'the assignment error clears after the scoped retry',
    ).toHaveCount(0)
    await expect(
      content.getByRole('status').filter({ hasText: zeroFleetAssignments }),
    ).toBeVisible()
    await expect(agent).toBeVisible()
    await expect(mdm).toBeVisible()
    expect(assignmentTargets).toEqual([[device.id], [device.id]])
    expect(sourceReads).toEqual(readsBeforeRetry)
  })
}

test.describe('Group member search', () => {
  const groupId = 'e3e3e3e3-e3e3-43e3-83e3-e3e3e3e3e3e3'
  const runnerId = 'f4f4f4f4-f4f4-44f4-84f4-f4f4f4f4f4f4'
  const detailPath = `/devices/groups/${groupId}`
  const apiPath = `/api/v1/device-groups/${groupId}`
  const members = [
    {
      endpointId: device.id,
      name: 'Hidden laboratory Mac',
      platform: 'macos',
      liveness: 'current',
    },
    {
      endpointId: runnerId,
      name: 'Office Linux',
      logicalName: 'Build runner',
      platform: 'linux',
      liveness: 'current',
    },
  ]
  function groupResult(endpointIds: string[], revision: number) {
    return {
      group: {
        id: groupId,
        name: 'Search fixture group',
        ownership: null,
        kind: 'static',
        description: null,
        currentRevision: revision,
        memberCount: endpointIds.length,
        endpointCount: endpointIds.length,
        createdAt: activationAt,
        updatedAt: activationAt,
      },
      revision: {
        groupId,
        revision,
        name: 'Search fixture group',
        description: null,
        membershipDigest: 'a'.repeat(43),
        endpointIds,
        mdmMembers: [],
        createdByUserId: owner.userId,
        createdAt: activationAt,
      },
      replayed: false,
    }
  }
  async function openMembers(page: Page, fleetReadDenied = false) {
    await page.setViewportSize({ width: 1440, height: 900 })
    await installConsole(page, { groupManager: true, fleetReadDenied })
    await page.route(`**${apiPath}`, (route) =>
      route.fulfill({
        json: {
          result: {
            ...groupResult(
              members.map((member) => member.endpointId),
              1,
            ),
            endpointMembers: members,
          },
        },
      }),
    )
    await signIn(
      page,
      fleetReadDenied
        ? { path: '/devices/groups', title: 'Groups' }
        : undefined,
    )
    await page.goto(detailPath)
    return page.getByRole('table', { name: 'Group members' })
  }

  async function linkedGroup(page: Page) {
    await installConsole(page, { signedInOwner: true })
    const { enrolmentId, proof } = await installVerifiedMac(page, {
      enrolmentId: device.ddmFacts!.enrolmentId,
    })
    const state = { revision: 1, proof }
    await page.route(`**${apiPath}`, (route) => {
      const base = groupResult([device.id, runnerId], state.revision)
      return route.fulfill({
        json: {
          result: {
            ...base,
            group: { ...base.group, memberCount: 3 },
            revision: {
              ...base.revision,
              mdmMembers: [{ enrolmentId, source: 'mdm' }],
            },
            endpointMembers: members,
            mdmDisplay: {
              [enrolmentId]: {
                deviceName: 'Hidden laboratory Mac',
                logicalName: null,
                modelName: null,
                serialNumber: null,
                platform: 'macos',
                modelFamily: 'Mac',
              },
            },
          },
        },
      })
    })
    await page.goto(detailPath)
    return { state, enrolmentId }
  }

  test('group review accounts for linked and unavailable records and stops on a new revision', async ({
    page,
  }) => {
    const { state, enrolmentId } = await linkedGroup(page)
    const sent: string[] = []
    await page.route(
      '**/api/v1/mdm/enrolments/*/remote-operations',
      (route) => {
        sent.push(route.request().url())
        return route.abort()
      },
    )
    await page.route(
      (url) => url.pathname === '/api/v1/devices',
      (route) => {
        const next = new URL(route.request().url()).searchParams.has('cursor')
        return route.fulfill({
          json: {
            ...ownerReadResponseFixtures.listDevices,
            items: next
              ? []
              : [
                  {
                    ...device,
                    mdmEnrolment: { status: 'enrolled', supervised: true },
                  },
                ],
            nextCursor: next ? null : 'unused-next-page',
          },
        })
      },
    )
    await page
      .getByRole('link', { name: /Review devices for bulk actions/ })
      .click()
    const coverage = page.getByRole('region', { name: 'Group coverage' })
    await expect(coverage).toContainText('Inventory incomplete')
    await expect(
      page.getByRole('button', { name: /Review full result for/ }),
    ).toBeDisabled()
    await page
      .getByRole('button', { name: 'Load more devices', exact: true })
      .click()
    await expect(coverage).toContainText('3 membership records')
    await expect(coverage).toContainText('1 matching device')
    await expect(coverage).toContainText('1 linked')
    await expect(coverage).toContainText('1 excluded')
    await coverage.locator('summary').click()
    await expect(coverage).toContainText(runnerId.slice(-8))
    await expect(coverage).toContainText(enrolmentId.slice(-8))
    await page.getByRole('button', { name: /Review 1 device in/ }).click()
    await page
      .getByRole('group', { name: /MDM commands for/ })
      .getByRole('button', { name: 'Restart', exact: true })
      .click()
    const dialog = page.getByRole('dialog', {
      name: 'Restart on multiple devices?',
    })
    await expect(dialog).toContainText(enrolmentId)
    await expect(dialog).toContainText('1 excluded')
    state.revision++
    await dialog.getByRole('button', { name: 'Queue Restart' }).click()
    await expect(
      page.getByText(/Could not confirm the reviewed group revision/),
    ).toBeVisible()
    expect(sent).toEqual([])
  })

  test('group member return restores search and the verified overview distinguishes its sources', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1280, height: 800 })
    const { state, enrolmentId } = await linkedGroup(page)
    const membersTable = page.getByRole('table', { name: 'Group members' })
    const field = page.getByRole('searchbox', { name: 'Search members' })
    await field.fill('laboratory')
    await expect(membersTable.getByRole('link')).toHaveCount(2)
    await expect(membersTable.getByText('Office Linux')).toHaveCount(0)
    await page.evaluate(() => document.fonts.ready)
    expect(
      await membersTable.evaluate(
        (table) =>
          table.parentElement!.scrollWidth - table.parentElement!.clientWidth,
      ),
    ).toBe(0)
    const origin = page.url()
    for (const route of [
      setupProgressPath,
      `/api/v1/mdm/enrolments/${enrolmentId}/setup-progress`,
    ]) {
      await page.route('**' + route, (r) =>
        r.fulfill({ json: { ...setupProgress, enrolmentId } }),
      )
    }
    await membersTable
      .locator(`a[href="/devices/enrolments/${enrolmentId}"]`)
      .click()
    await expect(page.getByRole('list', { name: 'Connections' })).toBeVisible()
    await expect(
      page.getByRole('region', { name: 'MDM record evidence' }),
    ).toBeVisible()
    const checks = page.getByRole('region', { name: 'Device checks' })
    await expect(checks).toHaveCount(1)
    await expect(checks).toContainText('Homebrew policy')
    await expect(checks).toContainText('Supervision')
    await expect(
      page.getByRole('region', { name: 'Recent activity' }),
    ).toHaveCount(1)
    await expect(page.getByRole('table', { name: 'Setup tasks' })).toHaveCount(
      1,
    )
    await expect(page.getByText(/OS versions differ/)).toBeVisible()
    const back = page.getByRole('link', { name: 'Back to group members' })
    await expect(back).toBeInViewport()
    await page
      .getByRole('navigation', { name: 'Device record tabs' })
      .getByRole('link', { name: 'Activity' })
      .click()
    await back.click()
    await expect(page).toHaveURL(origin)
    await expect(field).toHaveValue('laboratory')
    state.proof.reverse = undefined
    await membersTable.locator(`a[href="/devices/${device.id}"]`).click()
    await expect(
      page.getByText(/No unique verified MDM connection/),
    ).toBeVisible()
    await expect(checks).toContainText('Homebrew policy')
    await expect(checks).not.toContainText('Supervision')
    await expect(page.getByText(/OS versions differ/)).toHaveCount(0)
    await back.click()
    await expect(page).toHaveURL(origin)
  })

  test('Members search keeps the full roster for the editor and row action', async ({
    page,
  }) => {
    const table = await openMembers(page)
    const saved: unknown[] = []
    await page.route(`**${apiPath}/revisions`, (route) => {
      expect(route.request().method()).toBe('POST')
      saved.push(route.request().postDataJSON())
      return route.fulfill({ json: { result: groupResult([device.id], 2) } })
    })
    await page.route(`**${apiPath}/app-removals`, (route) =>
      route.fulfill({ json: { apps: [], atLeast: false } }),
    )
    const firstRow = table.getByRole('row', { name: /Hidden laboratory Mac/u })
    const runner = table.getByRole('row', { name: /Office Linux/u })
    await expect(firstRow).toBeVisible()
    await expect(runner).toContainText('Build runner')
    await page.evaluate(() => document.fonts.ready.then(() => undefined))
    const firstScreen = await table.locator('tbody tr').evaluateAll(
      (rows) =>
        rows.filter((row) => {
          const bounds = row.getBoundingClientRect()
          return bounds.top >= 0 && bounds.bottom <= window.innerHeight
        }).length,
    )
    stdout.write(
      `Group Members 1440 × 900: ${firstScreen} complete rows. First row ${JSON.stringify(await firstRow.boundingBox())}.\n`,
    )
    expect(
      firstScreen,
      'At least one complete member row fits on arrival',
    ).toBeGreaterThan(0)
    await expect(firstRow).toBeInViewport({ ratio: 1 })

    const content = page.locator('#console-content')
    const search = content.getByRole('searchbox', { name: 'Search members' })
    await search.fill('  bUiLd RUnNeR  ')
    await expect(runner).toBeVisible()
    await expect(firstRow).toHaveCount(0)
    await expect(
      content.getByText('Showing 1 of 2 loaded members.'),
    ).toBeVisible()
    const summary = content.locator('.group-record__summary')
    await expect(
      content.getByText(/Across all 2 membership records/),
    ).toBeVisible()
    await expect(
      summary.getByText('Members', { exact: true }).locator('..'),
    ).toHaveText('Members2')
    await expect(
      summary.getByText('Revision', { exact: true }).locator('..'),
    ).toHaveText('Revision1')
    await expect(
      content.getByRole('link', {
        name: 'Review devices for bulk actions',
      }),
    ).toHaveAttribute('href', new RegExp(groupId))

    await content
      .getByRole('button', { name: 'Add devices', exact: true })
      .click()
    const editor = page.getByRole('dialog', {
      name: 'Add devices',
      exact: true,
    })
    await editor
      .getByLabel('Paste serial numbers, one per line')
      .fill(device.facts!.serialNumber!)
    await editor.getByRole('button', { name: 'Select serial matches' }).click()
    await expect(editor.getByText('1 already in this group.')).toBeVisible()
    await expect(
      editor.getByRole('button', { name: 'Review membership' }),
    ).toBeDisabled()
    expect(saved).toEqual([])
    // The pasted serial numbers are still in the drawer, so closing it asks.
    await editor.getByRole('button', { name: 'Close Add devices' }).click()
    const discard = page.getByRole('dialog', {
      name: 'Discard unsaved changes?',
      exact: true,
    })
    await discard.getByRole('button', { name: 'Discard', exact: true }).click()
    await expect(editor).toBeHidden()

    await runner.getByRole('button', { name: 'Remove Office Linux' }).click()
    await expect(table.getByText('No members match this search.')).toBeVisible()
    await expect(
      summary.getByText('Members', { exact: true }).locator('..'),
    ).toHaveText('Members1')
    await expect(
      summary.getByText('Revision', { exact: true }).locator('..'),
    ).toHaveText('Revision2')
    expect(saved).toEqual([
      {
        name: 'Search fixture group',
        endpointIds: [device.id],
        enrolmentIds: [],
        expectedRevision: 1,
      },
    ])
    await content
      .getByRole('button', { name: 'Clear search', exact: true })
      .click()
    await expect(firstRow).toBeVisible()
    await expect(runner).toHaveCount(0)
  })

  test('Members search only matches device details permitted in the table', async ({
    page,
  }) => {
    const table = await openMembers(page, true)
    const unknown = table.getByRole('cell', {
      name: 'Unknown device',
      exact: true,
    })
    await expect(unknown).toHaveCount(2)
    const search = page.getByRole('searchbox', { name: 'Search members' })
    await search.fill('Build runner')
    await expect(table.getByText('No members match this search.')).toBeVisible()
    await expect(table.getByRole('link')).toHaveCount(0)
    await search.fill('unknown device')
    await expect(unknown).toHaveCount(2)
  })
})

test('a static group member can be added by serial and changed from its device record or group row', async ({
  page,
}) => {
  const groupId = 'acacacac-acac-4cac-8cac-acacacacacac'
  const path = `/api/v1/device-groups/${groupId}`
  const enrolment = {
    ...reportedMDM.enrolment,
    platform: 'ios',
    modelFamily: 'iPad',
    serialNumber: 'PILOT-TABLET',
  }
  const duplicates = [
    'bcbcbcbc-bcbc-4cbc-8cbc-bcbcbcbcbcbc',
    'cdcdcdcd-cdcd-4dcd-8dcd-cdcdcdcdcdcd',
  ].map((enrolmentId) => ({
    ...enrolment,
    enrolmentId,
    serialNumber: 'PILOT-DUPLICATE',
  }))
  const saved: {
    endpointIds: string[]
    enrolmentIds: string[]
    expectedRevision: number
  }[] = []
  let enrolmentIds: string[] = []
  let currentRevision = 1
  const at = '2026-08-08T12:00:00Z'
  const group = () => ({
    id: groupId,
    ownership: null,
    name: 'Tablet pilot',
    kind: 'static',
    description: null,
    currentRevision,
    memberCount: enrolmentIds.length,
    endpointCount: 0,
    createdAt: at,
    updatedAt: at,
  })
  const result = () => ({
    group: group(),
    replayed: false,
    revision: {
      groupId,
      revision: currentRevision,
      name: group().name,
      description: null,
      endpointIds: [],
      mdmMembers: enrolmentIds.map((enrolmentId) => ({
        enrolmentId,
        source: 'mdm',
      })),
      membershipDigest: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      createdByUserId: owner.userId,
      createdAt: at,
    },
  })
  await installConsole(page, { groupManager: true })
  const dynamicId = 'dededede-dede-4ded-8ded-dededededede'
  const dynamic = {
    ...group(),
    id: dynamicId,
    name: 'Reporting tablets',
    kind: 'dynamic',
    memberCount: 1,
  }
  await page.route(
    (url) => url.pathname === '/api/v1/device-groups',
    (route) =>
      route.fulfill({ json: { items: [group(), dynamic], nextCursor: null } }),
  )
  await page.route(
    (url) => url.pathname === path,
    (route) => route.fulfill({ json: { result: result() } }),
  )
  await page.route(
    (url) => url.pathname === `/api/v1/device-groups/${dynamicId}`,
    (route) =>
      route.fulfill({
        json: {
          result: {
            ...result(),
            group: dynamic,
            revision: {
              ...result().revision,
              groupId: dynamicId,
              revision: dynamic.currentRevision,
              name: dynamic.name,
              mdmMembers: [
                { enrolmentId: enrolment.enrolmentId, source: 'mdm' },
              ],
            },
          },
        },
      }),
  )
  // The device record reads each group's current revision.
  await page.route(
    (url) => url.pathname.startsWith(`${path}/revisions/`),
    (route) => route.fulfill({ json: { revision: result().revision } }),
  )
  await page.route(
    (url) =>
      url.pathname.startsWith(`/api/v1/device-groups/${dynamicId}/revisions/`),
    (route) =>
      route.fulfill({
        json: {
          revision: {
            ...result().revision,
            groupId: dynamicId,
            revision: dynamic.currentRevision,
            name: dynamic.name,
            mdmMembers: [{ enrolmentId: enrolment.enrolmentId, source: 'mdm' }],
          },
        },
      }),
  )
  const enrolmentPath = `/devices/enrolments/${enrolment.enrolmentId}`
  await page.route(
    (url) => url.pathname === `/api/v1/mdm/enrolments/${enrolment.enrolmentId}`,
    (route) =>
      route.fulfill({
        json: {
          ...reportedMDM,
          enrolment: { ...enrolment, correlation: 'uncorrelated' },
        },
      }),
  )
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/enrolments',
    (route) =>
      route.fulfill({
        json: { enrolments: [enrolment, ...duplicates], nextCursor: null },
      }),
  )
  await page.route(
    (url) => url.pathname === `${path}/revisions`,
    (route) => {
      const input = route.request().postDataJSON() as (typeof saved)[number]
      saved.push(input)
      enrolmentIds = input.enrolmentIds
      currentRevision += 1
      return route.fulfill({ json: { result: result() } })
    },
  )
  // Leaving the group takes an app off the tablet the first two times.
  let removalChecks = 0
  await page.route(
    (url) => url.pathname === `${path}/app-removals`,
    (route) => {
      removalChecks += 1
      return route.fulfill({
        json: {
          atLeast: false,
          apps:
            removalChecks > 2
              ? []
              : [
                  {
                    bundleIdentifier: 'com.example.notes',
                    setInGit: false,
                    deviceCount: 1,
                    devices: [],
                  },
                ],
        },
      })
    },
  )
  await signIn(page)
  await openConsoleTab(page, 'Devices', 'Groups')
  await page.getByRole('link', { name: 'Tablet pilot', exact: true }).click()
  await page.getByRole('button', { name: 'Add devices', exact: true }).click()
  await page
    .getByLabel('Paste serial numbers, one per line')
    .fill('pilot-tablet\nNO-MATCH\npilot-duplicate')
  await page.getByRole('button', { name: 'Select serial matches' }).click()
  await expect(page.getByText('NO-MATCH', { exact: true })).toBeVisible()
  await expect(page.getByText('pilot-duplicate', { exact: true })).toBeVisible()
  expect(saved).toEqual([])
  const addDevices = page.getByRole('dialog', { name: 'Add devices' })
  await addDevices.getByRole('button', { name: 'Review membership' }).click()
  await expect(
    addDevices.getByText(
      'Add 1 device to Tablet pilot at revision 1. Everyone already in this group stays.',
    ),
  ).toBeVisible()
  expect(saved).toEqual([])
  await addDevices.getByRole('button', { name: 'Edit selection' }).click()
  await expect(
    addDevices.getByLabel('Paste serial numbers, one per line'),
  ).toHaveValue('pilot-tablet\nNO-MATCH\npilot-duplicate')
  await addDevices.getByRole('button', { name: 'Review membership' }).click()
  await addDevices.getByRole('button', { name: 'Save membership' }).click()
  const table = page.getByRole('table', { name: 'Group members' })
  const row = table.getByRole('row').filter({
    has: page.locator(`a[href="/devices/enrolments/${enrolment.enrolmentId}"]`),
  })
  await expect(row).toBeVisible()
  await row.locator(`a[href="${enrolmentPath}"]`).click()
  const membership = page.locator('[data-enrolment-section="groups"]')
  const pilot = membership.getByRole('link', {
    name: group().name,
    exact: true,
  })
  await expect(pilot).toHaveAttribute('href', `/devices/groups/${groupId}`)
  await expect(
    membership.getByRole('link', { name: dynamic.name, exact: true }),
  ).toHaveAttribute('href', `/devices/groups/${dynamicId}`)
  await expect(
    membership.getByRole('button', { name: `Remove from ${dynamic.name}` }),
  ).toHaveCount(0)
  // The same membership is visible to the scoped reader, without a
  // route to the fleet-wide editor or any write controls.
  const scopedSession = async (route: import('@playwright/test').Route) => {
    const capabilities = ['fleet.read', 'device-groups.read']
    await route.fulfill({
      headers: { 'Set-Cookie': csrfCookie },
      json: {
        ...owner,
        role: 'custom',
        ownerAuthority: false,
        deviceGroupScoped: true,
        capabilities,
        assignments: [
          {
            id: '11111111-1111-4111-8111-111111111111',
            customRoleId: '22222222-2222-4222-8222-222222222222',
            limited: true,
            capabilities,
          },
        ],
      },
    })
  }
  await page.route('**/api/v1/session', scopedSession)
  await page.reload()
  await expect(membership).toContainText(dynamic.name)
  await expect(membership).toContainText(group().name)
  await expect(membership.locator('a[href^="/devices/groups/"]')).toHaveCount(0)
  await expect(
    membership.getByRole('button', { name: /^Remove from/ }),
  ).toHaveCount(0)
  await page.unroute('**/api/v1/session', scopedSession)
  await page.reload()
  await expect(pilot).toBeVisible()
  const removal = page.getByRole('dialog', { name: 'This change removes apps' })
  for (const choice of ['Cancel', 'Save and remove apps']) {
    await membership
      .getByRole('button', { name: `Remove from ${group().name}` })
      .click()
    await page
      .getByRole('dialog', { name: 'Remove device from group?' })
      .getByRole('button', { name: 'Remove from group', exact: true })
      .click()
    await expect(removal).toContainText('com.example.notes: 1 device')
    expect(saved).toHaveLength(1)
    await removal.getByRole('button', { name: choice, exact: true }).click()
    await expect(removal).toHaveCount(0)
  }
  await expect(
    membership.getByText(`Removed from ${group().name}.`, { exact: true }),
  ).toBeVisible()
  await expect(pilot).toHaveCount(0)
  await membership
    .getByLabel('Static group', { exact: true })
    .selectOption(groupId)
  await membership
    .getByRole('button', { name: 'Add to group', exact: true })
    .click()
  await page
    .getByRole('dialog', { name: 'Add device to group?' })
    .getByRole('button', { name: 'Add to group', exact: true })
    .click()
  await pilot.click()
  await expect(row).toBeVisible()
  await row.getByRole('button', { name: /^Remove/ }).click()
  await expect(row).toHaveCount(0)
  expect(saved).toEqual([
    {
      name: group().name,
      endpointIds: [],
      enrolmentIds: [enrolment.enrolmentId],
      expectedRevision: 1,
    },
    {
      name: group().name,
      endpointIds: [],
      enrolmentIds: [],
      expectedRevision: 2,
    },
    {
      name: group().name,
      endpointIds: [],
      enrolmentIds: [enrolment.enrolmentId],
      expectedRevision: 3,
    },
    {
      name: group().name,
      endpointIds: [],
      enrolmentIds: [],
      expectedRevision: 4,
    },
  ])
})

test('Devices clears the fleet and CSV on a late shared ADE refusal', async ({
  page,
}) => {
  const firstADE = adePageFixture.devices[2]!
  const lateADE = adePageFixture.devices[3]!
  const cursors: (string | null)[] = []
  let releaseRefusal!: () => void
  let releasePage!: () => void
  const refusal = new Promise<void>((resolve) => {
    releaseRefusal = resolve
  })
  const pendingPage = new Promise<void>((resolve) => {
    releasePage = resolve
  })
  await installConsole(page)
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/ade-devices',
    async (route) => {
      const cursor = new URL(route.request().url()).searchParams.get('cursor')
      cursors.push(cursor)
      if (cursor !== null) {
        await refusal
        return route.fulfill({ status: 403, json: {} })
      }
      if (cursors.length === 1)
        return route.fulfill({
          json: {
            ...adePageFixture,
            devices: [firstADE],
            nextCursor: firstADE.id,
          },
        })
      await pendingPage
      return route.fulfill({
        json: { ...adePageFixture, devices: [lateADE], nextCursor: null },
      })
    },
  )
  try {
    await signIn(page)
    await openConsoleSection(page, 'Devices')
    const list = page.getByRole('table', { name: 'All devices' })
    const agent = list.getByRole('link', { name: device.name, exact: true })
    await expect(
      list.getByRole('link', { name: firstADE.serial, exact: true }),
    ).toBeVisible()
    const more = page.getByRole('button', { name: 'Load more ADE records' })
    const refresh = page.getByRole('button', { name: 'Refresh', exact: true })
    await more.click()
    await expect.poll(() => [...cursors]).toEqual([null, firstADE.id])
    await refresh.click()
    await expect.poll(() => [...cursors]).toEqual([null, firstADE.id, null])
    await expect(refresh).toBeEnabled()
    await expect(agent).toBeVisible()
    await page
      .locator('summary')
      .filter({ hasText: /^Export$/u })
      .click()
    const csv = page.getByRole('button', { name: 'Download visible CSV' })
    await expect(csv).toBeVisible()
    const error = page.getByText('The fleet could not be loaded', {
      exact: true,
    })
    await expect(error).toHaveCount(0)

    // The refreshed read is still held. The old refusal alone must retire the fleet.
    releaseRefusal()
    await expect(
      error,
      'the refusal must render without another action',
    ).toBeVisible()
    await expect(page.getByRole('button', { name: 'Try again' })).toHaveCount(0)
    await expect(more).toHaveCount(0)
    await expect(list).toHaveCount(0)
    await expect(csv).toHaveCount(0)

    const lateResponse = page.waitForResponse((response) => {
      const url = new URL(response.url())
      return url.pathname === '/api/v1/mdm/ade-devices' && response.ok()
    })
    releasePage()
    expect(await (await lateResponse).finished()).toBeNull()
    // Observe the browser after it has had a chance to paint the delivered page.
    await page.evaluate(
      () =>
        new Promise<void>((resolve) => {
          requestAnimationFrame(() => requestAnimationFrame(() => resolve()))
        }),
    )
    await expect(error).toBeVisible()
    await expect(
      list.getByRole('link', { name: lateADE.serial, exact: true }),
    ).toHaveCount(0)
    await expect(agent).toHaveCount(0)
    await expect(list).toHaveCount(0)
    await expect(csv).toHaveCount(0)
    expect(cursors).toEqual([null, firstADE.id, null])
  } finally {
    releaseRefusal()
    releasePage()
  }
})

test('Certificates distinguishes pending, empty and failed reads', async ({
  page,
}) => {
  await installConsole(page, { certificateWarningAccess: true })
  await installCertificateWarningSetting(page)
  await signIn(page)
  const fixture = await installFleetCertificateFixture(
    page,
    mdmDetailFixture.enrolment.enrolmentId,
    'empty',
  )
  const content = page.locator('#console-content')
  const loading = content
    .getByRole('status')
    .filter({ hasText: 'Loading certificates' })
  const empty = content.getByText('No matching certificates.', { exact: true })
  const failure = content
    .getByRole('alert')
    .filter({ hasText: 'Could not load certificates.' })
  const table = content.getByRole('table', { name: 'Fleet certificates' })
  const expectPending = async () => {
    await expect(loading).toBeVisible()
    await expect(empty).toHaveCount(0)
    await expect(failure).toHaveCount(0)
    await expect(table).toHaveCount(0)
  }

  try {
    await test.step('loading to an empty success', async () => {
      await page.goto(certificateListHref)
      await expectPending()
      fixture.release()
      await expect(
        table.getByText('No matching certificates.', { exact: true }),
      ).toBeVisible()
      await expect(loading).toHaveCount(0)
      await expect(failure).toHaveCount(0)
    })
    await test.step('loading to a failed request, not an empty list', async () => {
      fixture.hold('failed')
      await page.reload()
      await expectPending()
      fixture.release()
      await expect(failure).toBeVisible()
      await expect(loading).toHaveCount(0)
      await expect(empty).toHaveCount(0)
      await expect(table).toHaveCount(0)
      for (const request of fixture.requests)
        expect(request).toEqual(fixture.filters)
    })
    await test.step('an authorised reader can open the expiry warning setting', async () => {
      await content
        .getByRole('link', { name: 'Expiry warning setting' })
        .click()
      await expect(page).toHaveURL(
        new URL(
          `/settings/features#setting-${certificateWarningKey}`,
          localOrigin,
        ).href,
      )
      await expect(
        content.getByLabel(certificateWarningLabel, { exact: true }),
      ).toHaveValue(String(certificateWarningDays))
    })
  } finally {
    fixture.release()
  }
})

for (const { name, colorScheme, width, height } of [
  { name: 'wide light', colorScheme: 'light', width: 1440, height: 1000 },
  { name: 'narrow dark', colorScheme: 'dark', width: 375, height: 812 },
] as const) {
  test(`Certificates returns from its enrolment with the same query (${name})`, async ({
    page,
  }, info) => {
    await installConsole(page, { operatorPreset: true })
    await installMDMSoftwareFixture(page, [mdmDetailFixture])
    await signIn(page)
    await page.setViewportSize({ width, height })
    await page.emulateMedia({ colorScheme, reducedMotion: 'reduce' })
    const { enrolmentId } = mdmDetailFixture.enrolment
    const fixture = await installFleetCertificateFixture(
      page,
      enrolmentId,
      'populated',
    )
    const content = page.locator('#console-content')
    const loading = content
      .getByRole('status')
      .filter({ hasText: 'Loading certificates' })
    const warning = content.getByText(
      `Expiry warning: ${certificateWarningDays} days.`,
      { exact: false },
    )
    const table = content.getByRole('table', { name: 'Fleet certificates' })
    const rows = table.locator('tbody').getByRole('row')
    const row = rows.first()
    const issuerFilter = row.getByRole('button', {
      name: certificateRow.issuerCommonName,
      exact: true,
    })
    const recordLink = row.getByRole('link', {
      name: `${mdmDetailFixture.enrolment.modelFamily} · ${mdmDetailFixture.enrolment.serialNumber}`,
      exact: true,
    })
    const toolbar = content.getByRole('form', {
      name: 'Certificate filters',
      exact: true,
    })
    const state = content.getByRole('combobox', {
      name: 'Expiry state',
      exact: true,
    })
    const issuer = content.getByLabel('Issuer', { exact: true })
    const profile = content.getByLabel('Certificate profile', { exact: true })
    const nextPage = content.getByRole('button', {
      name: 'Next page',
      exact: true,
    })
    const savedHref = new URL(certificateListHref, localOrigin).href

    async function assertList() {
      await expect(page).toHaveURL(savedHref)
      await expect(page.getByRole('heading', { level: 1 })).toHaveText([
        'Certificates',
      ])
      await expect(state).toHaveValue(fixture.filters.state)
      await expect(issuer).toHaveValue(fixture.filters.issuer)
      await expect(profile).toHaveValue(fixture.filters.profile)
      await expect(warning).toBeVisible()
      await expect(
        content
          .getByRole('form', { name: 'Certificate filters', exact: true })
          .getByText(`Expiry warning: ${certificateWarningDays} days.`, {
            exact: true,
          }),
        'the expiry threshold belongs in the filter toolbar, not in prose above the table',
      ).toBeVisible()
      await expect(recordLink).toBeVisible()
      await expect(recordLink).toHaveAttribute(
        'href',
        `/devices/enrolments/${enrolmentId}`,
      )
      await expect(row.getByText('Expiring', { exact: true })).toBeVisible()
      await expect(issuerFilter).toBeVisible()
      await expect(
        row.getByRole('cell', {
          name: certificateRow.subjectCommonName,
          exact: true,
        }),
      ).toBeVisible()
      await expect(
        rows.nth(1).getByRole('button', {
          name: 'Common name unavailable',
          exact: true,
        }),
      ).toBeVisible()
      await expect(
        row.getByRole('button', { name: certificateRow.profile, exact: true }),
      ).toBeVisible()
      await expect(row.locator('time').first()).toHaveAttribute(
        'datetime',
        certificateRow.expiresAt,
      )
      await expect(row.locator('time').last()).toHaveAttribute(
        'datetime',
        certificateRow.observedAt,
      )
      // This only covers the Operator's certificate view, not Settings access.
      await expect(
        content.getByRole('link', { name: 'Expiry warning setting' }),
      ).toHaveCount(0)
    }

    // Preserve the main fixture's viewports and geometry fields for comparison.
    async function measureFirstRow() {
      await page.evaluate(async () => {
        await document.fonts.ready
      })
      const box = await row.boundingBox()
      const warningBox = await warning.boundingBox()
      const contentBox = await content.boundingBox()
      if (!box || !warningBox || !contentBox)
        throw new Error('Certificate measurement targets are not rendered')
      return {
        firstRowViewportTop: box.y,
        firstRowContentOffset: box.y - contentBox.y,
        firstRowHeight: box.height,
        warningViewportBottom: warningBox.y + warningBox.height,
      }
    }

    try {
      await openConsoleTab(page, 'Devices', 'Certificates')
      await expect(loading).toBeVisible()
      await expect(table).toHaveCount(0)
      fixture.release()
      await expect(
        row.getByRole('cell', { name: 'Not reported', exact: true }),
      ).toHaveCount(2)
      await state.selectOption(fixture.filters.state)
      await issuer.fill(fixture.filters.issuer)
      await profile.fill(fixture.filters.profile)
      await toolbar.getByRole('button', { name: 'Apply filters' }).click()
      await nextPage.click()
      await assertList()
      const root = page.locator('html')
      if (colorScheme === 'dark') await expect(root).toHaveClass(/\bdark\b/u)
      else await expect(root).not.toHaveClass(/\bdark\b/u)
      async function recordMeasurement(phase: 'loaded' | 'returned') {
        const measurement = JSON.stringify({
          phase,
          colorScheme,
          width,
          height,
          ...(await measureFirstRow()),
        })
        await info.attach(`certificates-first-row-${phase}`, {
          body: measurement,
          contentType: 'application/json',
        })
        stdout.write(`certificates-first-row ${measurement}\n`)
      }
      await expect(recordLink).toBeInViewport()
      await recordMeasurement('loaded')

      await recordLink.click()
      await expect(page).toHaveURL(
        new URL(`/devices/enrolments/${enrolmentId}?tab=overview`, localOrigin)
          .href,
      )
      await expect(
        content.getByRole('navigation', { name: 'Device record tabs' }),
      ).toBeVisible()
      await expect(table).toHaveCount(0)
      const readsBeforeBack = fixture.requests.length
      await page.goBack()
      await assertList()
      expect(fixture.requests.slice(readsBeforeBack)).toContainEqual(
        fixture.filters,
      )
      expect(fixture.requests[0]).toEqual({})
      expect(fixture.requests[1]).toEqual(fixture.firstPageFilters)
      for (const request of fixture.requests.slice(2))
        expect(request).toEqual(fixture.filters)
      await recordMeasurement('returned')

      const references = row.locator('details')
      await references.locator('summary').click()
      for (const value of [
        certificateRow.fingerprint,
        enrolmentId,
        certificateRow.issuer,
        certificateRow.profile,
      ]) {
        await expect(references.getByText(value, { exact: true })).toBeVisible()
      }
      await references.locator('summary').click()
      await issuerFilter.click()
      await expect(nextPage).toBeVisible()
      expect(fixture.requests.at(-1)).toEqual(fixture.firstPageFilters)
    } finally {
      fixture.release()
    }
  })
}

test('MDM-only Software shows the app report through record navigation and typed deep links', async ({
  page,
}) => {
  await installConsole(page)
  await installMDMSoftwareFixture(page)
  await signIn(page)
  await openConsoleSection(page, 'Devices')

  const { enrolmentId, modelFamily } = reportedMDM.enrolment
  const softwareHref = (id: string) => `/devices/enrolments/${id}?tab=software`
  const recordLink = page
    .getByRole('table', { name: 'All devices' })
    .getByRole('link', {
      name: `${modelFamily} · ${reportedMDM.enrolment.serialNumber}`,
      exact: true,
    })
  await recordLink.click()
  const softwareLink = page
    .getByRole('navigation', { name: 'Device record tabs' })
    .getByRole('link', { name: 'Software' })
  await expect(softwareLink).toHaveAttribute('href', softwareHref(enrolmentId))
  await softwareLink.click()
  await expect(page).toHaveURL(
    new URL(softwareHref(enrolmentId), page.url()).href,
  )

  const panel = page.getByRole('region', { name: 'Installed applications' })
  const table = panel.getByRole('table', {
    name: 'Installed application entries',
  })
  const expectReportedApps = async () => {
    await expect(panel).toContainText(
      'last acknowledged InstalledApplicationList report',
    )
    for (const app of reportedMDM.installedApplications.items) {
      const row = table.getByRole('row').filter({ hasText: app.Identifier })
      await expect(
        row.getByRole('cell', { name: app.Name, exact: true }),
      ).toBeVisible()
      await expect(
        row.getByRole('cell', { name: app.Identifier, exact: true }),
      ).toBeVisible()
      const version =
        'Version' in app
          ? `${app.ShortVersion} (${app.Version})`
          : app.ShortVersion
      await expect(
        row.getByRole('cell', { name: version, exact: true }),
      ).toBeVisible()
    }
    await expect(panel.locator('time')).toHaveAttribute(
      'datetime',
      new Date(observedAt).toISOString(),
    )
  }
  await expectReportedApps()
  await page.goto(softwareHref(enrolmentId))
  await expectReportedApps()

  await page.goto(softwareHref(mdmOnlyEnrolments[1]!.enrolment.enrolmentId))
  await expect(
    panel.getByText('Reported empty list.', { exact: true }),
  ).toBeVisible()
  await expect(panel.locator('time')).toHaveAttribute(
    'datetime',
    new Date(observedAt).toISOString(),
  )

  await page.goto(softwareHref(mdmOnlyEnrolments[2]!.enrolment.enrolmentId))
  await expect(
    panel.getByText(
      'No acknowledged installed-application report is available.',
    ),
  ).toBeVisible()
  await expect(panel.locator('time')).toHaveCount(0)
  await expect(
    panel.getByText('Reported empty list.', { exact: true }),
  ).toHaveCount(0)
})

test('limited readers see the import and observed taps without unusable cross-domain links', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  let capabilities = ['fleet.metadata.read']
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      headers: { 'Set-Cookie': csrfCookie },
      json: { ...owner, role: 'custom', ownerAuthority: false, capabilities },
    }),
  )
  const main = page.getByRole('main')
  await page.goto('/devices/details')
  await expect(
    main.getByRole('heading', { name: 'Device details', exact: true }),
  ).toBeVisible()
  await expect(page.locator('#console-content a[href="/devices"]')).toHaveCount(
    0,
  )
  capabilities = ['fleet.read']
  await page.goto('/software/taps')
  const open = main.getByRole('button', { name: 'About this page' })
  await open.click()
  await expect(
    page.getByText(/This list shows observed package sources/u),
  ).toBeVisible()
  await expect(
    page.getByRole('link', { name: 'Admission', exact: true }),
  ).toHaveCount(0)
  capabilities = ['fleet.read', 'policy.read', 'fleet.metadata.read']
  await page.reload()
  await open.click()
  await expect(
    page.getByRole('link', { name: 'Admission', exact: true }).last(),
  ).toHaveAttribute('href', '/software/admission')
  await page.goto('/devices/details')
  await expect(
    page
      .locator('#console-content')
      .getByRole('link', { name: 'All devices', exact: true }),
  ).toHaveAttribute('href', '/devices')
})

async function installScopedLinkSession(page: Page, scoped: boolean) {
  await installConsole(page, { signedInOwner: true })
  if (!scoped) return
  const capabilities = ['fleet.read', 'operations.create', 'scripts.run']
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      headers: { 'Set-Cookie': csrfCookie },
      json: {
        ...owner,
        role: 'custom',
        ownerAuthority: false,
        deviceGroupScoped: true,
        capabilities,
        assignments: [
          {
            id: '11111111-1111-4111-8111-111111111111',
            customRoleId: '22222222-2222-4222-8222-222222222222',
            limited: true,
            capabilities,
          },
        ],
      },
    }),
  )
}

for (const scope of ['group', 'fleet'] as const) {
  test(`console scope links: enrolment Software (${scope})`, async ({
    page,
  }) => {
    const scoped = scope === 'group'
    await installScopedLinkSession(page, scoped)
    await installMDMSoftwareFixture(page)
    const { enrolmentId } = reportedMDM.enrolment
    const unitId = '11111111-1111-4111-8111-111111111111'
    const bundleIdentifier = 'com.example.optional'
    await page.route('**/api/v1/mdm/apps-catalogue/installs?*', (route) => {
      const selected = new URL(route.request().url()).searchParams.get(
        'enrolmentId',
      )
      return route.fulfill({
        json: {
          asOf: observedAt,
          managementApp: 'not-configured',
          installs:
            selected === enrolmentId
              ? [
                  {
                    unitId,
                    adamId: '1234',
                    pricingParam: 'STDQ',
                    bundleIdentifier,
                    installMode: 'Optional',
                    state: 'declaration-assigned',
                    reason: null,
                    at: observedAt,
                  },
                ]
              : [],
        },
      })
    })
    await page.route('**/api/v1/mdm/apps-catalogue', (route) =>
      route.fulfill({ json: retainedAppsFixture }),
    )
    await page.route('**/api/v1/settings/runtime', (route) =>
      route.fulfill({
        json: { settings: [], features: [], writeAvailable: true },
      }),
    )

    const openSoftware = async (
      enrolment: (typeof reportedMDM)['enrolment'],
    ) => {
      await openConsoleSection(page, 'Devices')
      await page
        .getByRole('table', { name: 'All devices' })
        .getByRole('link', {
          name: `${enrolment.modelFamily} · ${enrolment.serialNumber}`,
          exact: true,
        })
        .click()
      await page
        .getByRole('navigation', { name: 'Device record tabs' })
        .getByRole('link', { name: 'Software', exact: true })
        .click()
      await expect(page).toHaveURL(
        `/devices/enrolments/${enrolment.enrolmentId}?tab=software`,
      )
    }
    await page.goto('/devices')
    await openSoftware(reportedMDM.enrolment)
    const content = page.locator('#console-content')
    const apps = content.getByRole('region', {
      name: 'Apps and Books installs',
    })
    const inventory = content.getByRole('region', {
      name: 'Installed applications',
      exact: true,
    })
    const firstApp = reportedMDM.installedApplications.items[0]!
    await expect(
      inventory.getByText(firstApp.Name, { exact: true }),
    ).toBeVisible()
    await expect(
      apps.getByText(bundleIdentifier, { exact: true }),
    ).toBeVisible()
    await expect(apps.getByText(/Settings names none/u)).toBeVisible()
    const fleetLinks = content.locator(
      'a[href^="/library/apps"], a[href^="/library/configuration/new"], a[href^="/settings/features"]',
    )
    if (scoped) {
      await expect
        .soft(fleetLinks, 'Software must not link to fleet-only routes')
        .toHaveCount(0)
    } else {
      const browse = content.getByRole('link', {
        name: 'Browse Apps catalogue',
      })
      const settings = apps.getByRole('link', {
        name: 'Name the management app in Settings',
      })
      await expect(browse).toHaveAttribute('href', '/library/apps')
      await expect(
        apps.getByRole('link', { name: 'Assign an app to this device' }),
      ).toHaveAttribute('href', `/library/apps?assignDevice=${enrolmentId}`)
      await expect(
        apps.getByRole('link', { name: bundleIdentifier }),
      ).toHaveAttribute(
        'href',
        `/library/apps?unit=${unitId}&asset=1234&pricing=STDQ&assignDevice=${enrolmentId}`,
      )
      const block = apps.getByRole('link', { name: 'Block app' })
      const draftPath = `/library/configuration/new?blockApp=${bundleIdentifier}&enrolment=${enrolmentId}`
      await expect(block).toHaveAttribute('href', draftPath)
      await expect(
        inventory
          .getByRole('row')
          .filter({ hasText: firstApp.Identifier })
          .getByRole('link', { name: 'Block app' }),
      ).toHaveAttribute(
        'href',
        `/library/configuration/new?blockApp=${firstApp.Identifier}&enrolment=${enrolmentId}`,
      )
      await expect(settings).toHaveAttribute(
        'href',
        '/settings/features#setting-mdm.managementApp.bundleId',
      )
      await browse.click()
      await expect(page).toHaveURL('/library/apps')
      await expect(
        content.getByText('Latest refresh unavailable', { exact: true }),
      ).toBeVisible()
      await page.goBack()
      await block.click()
      await expect(page).toHaveURL(draftPath)
      await expect(
        content.getByRole('heading', { name: 'Block app', exact: true }),
      ).toBeVisible()
      await page.goBack()
      await settings.click()
      await expect(page).toHaveURL(
        '/settings/features#setting-mdm.managementApp.bundleId',
      )
      await expect(
        content.getByText('No runtime settings', { exact: true }),
      ).toBeVisible()
    }

    await openSoftware(mdmOnlyEnrolments[1]!.enrolment)
    await expect(
      apps.getByText(/No Apps and Books install outcome is recorded/u),
    ).toBeVisible()
    if (scoped) {
      await expect(
        fleetLinks,
        'Empty Software must not link to fleet-only routes',
      ).toHaveCount(0)
    } else {
      await expect(
        apps.getByRole('link', { name: 'Assign apps in the Apps catalogue' }),
      ).toHaveAttribute('href', '/library/apps')
    }
  })

  test(`console scope links: script group assignments (${scope})`, async ({
    page,
  }) => {
    const scoped = scope === 'group'
    await installScopedLinkSession(page, scoped)
    const group = {
      id: '22222222-2222-4222-8222-222222222222',
      name: 'Pilot Macs',
      kind: 'static',
      ownership: null,
      description: null,
      currentRevision: 1,
      memberCount: 0,
      endpointCount: 0,
      createdAt: activationAt,
      updatedAt: activationAt,
    }
    const summary: ManagedScriptSummary = {
      id: '11111111-1111-4111-8111-111111111111',
      name: 'Assignment fixture script',
      description: '',
      latestRevision: 1,
      interpreter: 'zsh',
      executionContext: 'root',
      createdAt: activationAt,
      archivedAt: null,
      runs: 0,
      failedRuns: 0,
      assignments: 1,
      latestRevisionApproved: true,
    }
    const detail: ManagedScriptDetail = {
      ...summary,
      revisions: [
        {
          revision: 1,
          createdAt: activationAt,
          interpreter: 'zsh',
          executionContext: 'root',
          ...(scoped ? {} : { body: ':\n' }),
          parameters: [],
          timeoutMilliseconds: 10_000,
          outputBytesPerStream: 4_096,
        },
      ],
      assignmentList: [
        {
          id: '33333333-3333-4333-8333-333333333333',
          groupId: group.id,
          groupName: group.name,
          frequency: 'once',
          intervalSeconds: null,
          retryCount: 0,
          assignedAt: activationAt,
        },
      ],
      agentUpdateNeeded: 0,
      waitingForRoom: 0,
    }
    await page.route('**/api/v1/scripts', (route) =>
      route.fulfill({ json: { items: [summary] } }),
    )
    await page.route(`**/api/v1/scripts/${summary.id}`, (route) =>
      route.fulfill({ json: detail }),
    )
    await page.route(`**/api/v1/device-groups/${group.id}`, (route) =>
      route.fulfill({
        json: {
          result: {
            group,
            revision: {
              groupId: group.id,
              revision: group.currentRevision,
              name: group.name,
              description: group.description,
              endpointIds: [],
              mdmMembers: [],
              membershipDigest: 'A'.repeat(43),
              createdByUserId: owner.userId,
              createdAt: activationAt,
            },
            replayed: false,
            endpointMembers: [],
          },
        },
      }),
    )
    await page.goto('/devices')
    await openConsoleTab(page, 'Configuration', 'Scripts and checks')
    await page.getByRole('link', { name: summary.name, exact: true }).click()
    await expect(page).toHaveURL(`/library/scripts/${summary.id}`)
    const assignments = page.getByRole('region', { name: 'Group assignments' })
    await expect(
      assignments.getByText(group.name, { exact: true }),
    ).toBeVisible()
    const link = assignments.getByRole('link', {
      name: group.name,
      exact: true,
    })
    if (scoped) {
      await expect(
        link,
        'Scoped script group names must be plain text',
      ).toHaveCount(0)
    } else {
      await expect(link).toHaveAttribute('href', `/devices/groups/${group.id}`)
      await link.click()
      await expect(
        page.getByRole('heading', { name: group.name, exact: true }),
      ).toBeVisible()
    }
  })
}

test('installed application rows fit at desktop width with reported fields collapsed', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await installConsole(page, { signedInOwner: true })
  const { enrolmentId } = reportedMDM.enrolment
  const flags = {
    AdHocCodeSigned: false,
    AppStoreVendable: true,
    BetaApp: false,
    DeviceBasedVPP: true,
    ExternalVersionIdentifier: 123,
    Installing: false,
    IsAppClip: false,
    IsValidated: true,
  }
  const app = {
    Identifier: 'com.example.notes',
    Name: 'Fixture Notes',
    ShortVersion: '2.4.0',
    Version: '72',
    ...flags,
  }
  const detail = {
    ...reportedMDM,
    installedApplications: {
      ...reportedMDM.installedApplications,
      observedCount: 1,
      items: [app],
    },
  }
  await installMDMSoftwareFixture(page, [detail])
  await page.goto(`/devices/enrolments/${enrolmentId}?tab=overview`)
  await page
    .getByRole('navigation', { name: 'Device record tabs' })
    .getByRole('link', { name: 'Software' })
    .click()

  const region = page.getByRole('region', {
    name: 'Installed application entries',
  })
  const table = region.getByRole('table')
  await expect(table.getByRole('columnheader')).toHaveText([
    'Name',
    'Bundle ID',
    'Version',
    'Managed / source',
    'Actions',
  ])
  const row = table.getByRole('row').filter({ hasText: app.Identifier })
  const cells = row.getByRole('cell')
  await expect(cells).toHaveCount(5)
  const disclosure = row.locator('summary')
  const singleLineValues = [
    row.getByText(app.Name, { exact: true }),
    row.getByText(app.Identifier, { exact: true }),
    row.getByText('2.4.0 (72)', { exact: true }),
    disclosure,
    row.getByRole('link', { name: 'Block app' }),
  ]
  await page.evaluate(async () => {
    await document.fonts.ready
  })
  const bounds = await region.boundingBox()
  expect(bounds).not.toBeNull()
  for (const value of singleLineValues) {
    await expect(value).toBeVisible()
    const lines = await value.evaluate((element) => {
      const range = document.createRange()
      range.selectNodeContents(element)
      return Array.from(range.getClientRects())
        .filter((rect) => rect.width > 0)
        .map(({ top, left, right }) => ({ top, left, right }))
    })
    expect(new Set(lines.map(({ top }) => top)).size).toBe(1)
    for (const { left, right } of lines) {
      expect(left).toBeGreaterThanOrEqual(bounds!.x)
      expect(right).toBeLessThanOrEqual(bounds!.x + bounds!.width)
    }
  }
  for (const flag of Object.keys(flags)) {
    await expect(row.getByText(flag, { exact: true })).toBeHidden()
  }
  await disclosure.click()
  for (const flag of Object.keys(flags)) {
    await expect(row.getByText(flag, { exact: true })).toBeVisible()
  }
  expect(
    await cells.evaluateAll((elements) =>
      elements.every(
        (cell) => window.getComputedStyle(cell).verticalAlign === 'top',
      ),
    ),
  ).toBe(true)
})

test('long reported app values do not cover the row action at desktop width', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await installConsole(page, { signedInOwner: true })
  const { enrolmentId } = reportedMDM.enrolment
  const app = {
    Identifier: `com.example.${'longcomponent.'.repeat(14)}app`,
    Name: 'SyntheticApplication'.repeat(18),
    ShortVersion: '2.4.0',
    Version: `00${'7'.repeat(80)}`,
    IsValidated: false,
  }
  const detail = {
    ...reportedMDM,
    installedApplications: {
      ...reportedMDM.installedApplications,
      observedCount: 1,
      items: [app],
    },
  }
  await installMDMSoftwareFixture(page, [detail])
  await page.goto(`/devices/enrolments/${enrolmentId}?tab=overview`)
  await page
    .getByRole('navigation', { name: 'Device record tabs' })
    .getByRole('link', { name: 'Software' })
    .click()
  const region = page.getByRole('region', {
    name: 'Installed application entries',
  })
  const row = region.getByRole('row').filter({ hasText: app.Identifier })
  const name = row.getByRole('cell', { name: app.Name, exact: true })
  await expect(name).toBeVisible()
  expect(
    await name.evaluate((cell) => cell.getBoundingClientRect().width),
  ).toBeLessThan(await region.evaluate((element) => element.clientWidth))
  await page.evaluate(async () => {
    await document.fonts.ready
  })
  for (const value of [
    app.Name,
    app.Identifier,
    `${app.ShortVersion} (${app.Version})`,
  ]) {
    const cell = row.getByRole('cell', { name: value, exact: true })
    await expect(cell).toBeVisible()
    await cell.scrollIntoViewIfNeeded()
    const frame = await region.boundingBox()
    if (!frame) throw new Error('Installed application table is not visible')
    const layout = await cell.evaluate((element, frame) => {
      const range = document.createRange()
      range.selectNodeContents(element)
      const bounds = element.getBoundingClientRect()
      const lines = Array.from(range.getClientRects())
        .filter((rect) => rect.width > 0)
        .map(({ left, right }) => ({ left, right }))
      return {
        left: Math.max(frame.x, 0, bounds.left),
        right: Math.min(
          frame.x + frame.width,
          document.documentElement.clientWidth,
          bounds.right,
        ),
        lines,
      }
    }, frame)
    expect(layout.lines.length, value).toBeGreaterThan(0)
    for (const line of layout.lines) {
      expect(line.left, value).toBeGreaterThanOrEqual(layout.left)
      expect(line.right, value).toBeLessThanOrEqual(layout.right)
    }
  }
  const action = row.getByRole('link', { name: 'Block app' })
  const draftPath = `/library/configuration/new?blockApp=${app.Identifier}&enrolment=${enrolmentId}`
  await expect(action).toHaveAttribute('href', draftPath)
  await action.click({ trial: true })
  const flag = row.getByText('IsValidated', { exact: true })
  await expect(flag).toBeHidden()
  await row.locator('summary').click()
  await expect(flag).toBeVisible()
  await expect(row.getByText('false', { exact: true })).toBeVisible()

  await action.click()
  await expect(page).toHaveURL(new URL(draftPath, localOrigin).href)
  const draft = page.locator('#console-content')
  await expect(
    draft.getByRole('heading', { name: 'Block app', exact: true }),
  ).toBeVisible()
  await expect(draft.getByText(app.Identifier, { exact: true })).toBeVisible()
  const target = draft.getByRole('combobox', { name: 'Target', exact: true })
  await target.selectOption({ label: 'This device' })
  const targets = draft.getByRole('table', { name: 'App block targets' })
  await expect(
    targets.getByRole('cell', { name: enrolmentId, exact: true }),
  ).toBeVisible()
})

test('security baseline refresh removes stale observations and retries for the same device', async ({
  page,
}) => {
  await installConsole(page)
  let state: 'observed' | 'failed' | 'unavailable' = 'observed'
  await page.route(
    `**/api/v1/devices/${device.id}/mdm/security-baseline`,
    (route) => {
      expect(route.request().method()).toBe('GET')
      if (state === 'failed') return route.fulfill({ status: 503 })
      return route.fulfill({
        json:
          state === 'observed'
            ? { ...securityBaselineFixture, deviceId: device.id }
            : { deviceId: device.id, status: 'unavailable', channels: [] },
      })
    },
  )
  await signIn(page)
  await openDeviceRecord(page)
  await page
    .getByRole('navigation', { name: 'Device record tabs' })
    .getByRole('link', { name: 'Configuration' })
    .click()
  await page.getByRole('link', { name: 'Baseline checks' }).click()
  const panel = page.getByRole('region', {
    name: 'Security baseline resulting state',
  })
  const firewall = panel.getByRole('region', { name: 'Firewall inventory' })
  await expect(firewall).toHaveCount(2)
  const reported = firewall.filter({ hasText: 'Availability: reported' })
  await expect(reported).toContainText(/Firewall enabled\s*No/u)
  await expect(reported).toContainText(/Stealth mode\s*Yes/u)
  await expect(
    firewall.filter({ hasText: 'Availability: unreported' }),
  ).toContainText('No resulting-state observation is available.')

  state = 'failed'
  await panel.getByRole('button', { name: 'Refresh security baseline' }).click()
  await expect(panel).toContainText('No stale observations are shown.')
  await expect(firewall).toHaveCount(0)

  state = 'unavailable'
  await panel.getByRole('button', { name: 'Try again' }).click()
  await expect(panel).toContainText('No correlated MDM readback is available.')
  await expect(panel).not.toContainText('No stale observations are shown.')
  await expect(firewall).toHaveCount(0)
})

test('agent posture opens in the device record from Compliance and saved links', async ({
  page,
}) => {
  await installConsole(page)
  await page.route(`**/api/v1/posture/devices/${device.id}`, (route) =>
    route.fulfill({
      json: {
        ...postureDeviceFixture,
        device: { ...postureDeviceFixture.device, deviceId: device.id },
      },
    }),
  )
  await signIn(page)
  await openDeviceRecord(page)
  const tabs = page.getByRole('navigation', { name: 'Device record tabs' })
  const compliance = tabs.getByRole('link', { name: 'Compliance' })
  await compliance.click()
  await page.getByRole('link', { name: 'View device posture' }).click()
  const origin = new URL(page.url()).origin
  await expect(page).toHaveURL(
    `${origin}/devices/${device.id}?tab=compliance#device-posture`,
  )

  const verdict = page
    .getByRole('region', { name: 'Device posture detail' })
    .getByRole('heading', { name: 'Non-compliant', exact: true })
  await expect(verdict).toBeVisible()

  await page.goto(
    `/fleet/mdm-posture/${device.id}?source=agent&from=report#posture-device-heading`,
  )
  await expect(page).toHaveURL(
    `${origin}/devices/${device.id}?source=agent&from=report&tab=compliance#posture-device-heading`,
  )
  await expect(compliance).toHaveAttribute('aria-current', 'page')
  await expect(verdict).toBeVisible()
})

test('Policy terms distinguishes an unmatched search from an empty policy', async ({
  page,
}) => {
  const tap = 'sample/tools'
  const unrestricted =
    'No policy terms are set. With no allowed taps, every tap is unrestricted.'
  const admission = {
    admission: 'open',
    required: [],
    allowed: [],
    prohibited: [],
  }
  let allowedTaps = [tap]
  await installConsole(page, { policyCeilings: true })
  await page.route('**/api/v1/policy', (route) => {
    expect(route.request().method()).toBe('GET')
    return route.fulfill({
      json: {
        policy: {
          id: '44444444-4444-4444-8444-444444444444',
          revision: 3,
          activatedAt: activationAt,
          activatedByOwnerUserId: owner.userId,
          administratorContact: null,
          formulae: admission,
          casks: admission,
          forbiddenLicences: [],
          forbiddenPackages: [],
          allowedTaps,
          tapTrustTerms: [],
        },
      },
    })
  })
  await signIn(page)
  await openConsoleTab(page, 'Software', 'Policy terms')
  const terms = page.getByRole('table', { name: 'Policy terms', exact: true })
  const row = terms.getByRole('row', { name: /sample\/tools.*Allowed tap/ })
  const search = page.getByRole('searchbox', { name: 'Search terms' })
  await expect(row).toBeVisible()
  await search.fill('nonmatching tap')
  await expect(row).toHaveCount(0)
  await expect(terms.getByText(unrestricted, { exact: true })).toHaveCount(0)
  await expect(
    terms.getByText('No policy terms match the search.', { exact: true }),
  ).toBeVisible()
  await search.clear()
  await expect(row).toBeVisible()

  allowedTaps = []
  await page.reload()
  await expect(terms.getByText(unrestricted, { exact: true })).toBeVisible()
})

test('Software policy terms separates ceiling evidence from advertised enforcement support', async ({
  page,
}) => {
  await installConsole(page, { policyCeilings: true })
  const admission = {
    admission: 'open',
    required: [],
    allowed: [],
    prohibited: [],
  }
  const ceiling = {
    package: { kind: 'formula', identity: 'homebrew/core/example' },
    maximumVersion: '1.4',
  }
  await page.route('**/api/v1/policy', (route) =>
    route.fulfill({
      json: {
        policy: {
          id: '44444444-4444-4444-8444-444444444444',
          revision: 3,
          activatedAt: activationAt,
          activatedByOwnerUserId: owner.userId,
          administratorContact: null,
          formulae: admission,
          casks: admission,
          forbiddenLicences: [],
          forbiddenPackages: [],
          allowedTaps: [],
          tapTrustTerms: [],
        },
      },
    }),
  )
  await page.route('**/api/v1/policy/version-ceilings', (route) =>
    route.fulfill({
      json: {
        revision: 3,
        ceilings: [ceiling],
        items: [
          {
            ...ceiling,
            scope: { kind: 'fleet', id: null, name: null, policyRevision: 3 },
            devices: {
              covered: 3,
              advertisedSupport: 0,
              installed: 1,
              heldBack: 1,
              unproven: 0,
              aboveCeiling: 0,
              installAboveCeiling: 1,
              installUnproven: 1,
            },
            installed: [{ version: '1.3', relation: 'within', devices: 1 }],
            newestAvailable: {
              state: 'observed',
              version: '1.5_1',
              revisionOmitted: false,
              hasIncomparableReports: false,
            },
          },
        ],
        truncated: false,
      },
    }),
  )
  await signIn(page)
  await openConsoleTab(page, 'Software', 'Policy terms')
  const ceilings = page.getByRole('region', { name: 'Version ceilings' })
  const row = ceilings
    .getByRole('row')
    .filter({ hasText: ceiling.package.identity })
  await expect(
    row.getByRole('cell', { name: '1.4', exact: true }),
  ).toBeVisible()
  await expect(
    row.getByRole('cell', { name: '1.3 (1)', exact: true }),
  ).toBeVisible()
  await expect(
    row.getByRole('cell', { name: '1.5_1', exact: true }),
  ).toBeVisible()
  await expect(row).toContainText('1 reporting an update above the ceiling')
  await expect(row).toContainText(
    '1 with a catalogue install above the ceiling',
  )
  await expect(row).toContainText(
    '1 with an unproven catalogue install version',
  )
  await expect(row).toContainText('0 of 3 devices advertise support')
  await ceilings.getByRole('button', { name: 'Edit version ceilings' }).click()
  await expect(page.getByLabel('Fleet version ceilings')).toHaveValue(
    'formula homebrew/core/example 1.4',
  )
})

test('Settings renders and saves the device identity renewal window, and enrolment detail shows renewal state', async ({
  page,
}) => {
  const key = 'mdm.enrolment.identityRenewalDays'
  const label = 'Renew the device management identity (days before expiry)'
  let renewal: RuntimeSetting = {
    key,
    group: 'mdm-enrolment',
    groupLabel: 'MDM enrolment',
    label,
    description:
      "How many days before a Mac, iPhone or iPad's management identity certificate expires BrewMDM sends it a replacement enrolment profile with a new identity. The device stays enrolled and keeps its settings. A longer window gives a device that is often offline more daily attempts. Each enrolment record shows its identity's expiry and renewal state.",
    effect: null,
    scope: 'Every enrolled Mac, iPhone and iPad except User Enrollment',
    applies:
      'At the next maintenance sweep, within about a minute. A replacement already queued is still delivered.',
    kind: 'integer',
    unit: null,
    minimum: 30,
    maximum: 180,
    maxItems: null,
    maxLength: null,
    atMostSetting: null,
    atLeastSetting: null,
    default: 90,
    value: 90,
    isDefault: true,
    followsDefault: true,
    savedValueIgnored: false,
    revision: 0,
    updatedAt: null,
    updatedBy: null,
  }
  const identityExpiry = '2027-01-15T12:00:00.000Z'
  const { enrolmentId } = mdmDetailFixture.enrolment
  let savedBody: unknown = null

  await installConsole(page, { outboundMail: true })
  await page.route(
    (url) => url.pathname === '/api/v1/settings/runtime',
    (route) =>
      route.fulfill({
        json: { settings: [renewal], features: [], writeAvailable: true },
      }),
  )
  await page.route(
    (url) => url.pathname === `/api/v1/settings/runtime/${key}`,
    (route) => {
      expect(route.request().method()).toBe('PUT')
      expect(route.request().headers()['x-csrf-token']).toBe(csrf)
      savedBody = route.request().postDataJSON()
      renewal = {
        ...renewal,
        value: 120,
        isDefault: false,
        followsDefault: false,
        revision: 1,
        updatedAt: '2026-12-12T12:00:00Z',
      }
      return route.fulfill({ json: { setting: renewal } })
    },
  )
  await page.route(`**/api/v1/mdm/enrolments/${enrolmentId}`, (route) =>
    route.fulfill({
      json: {
        ...mdmDetailFixture,
        identity: { expiresAt: identityExpiry, state: 'failed' },
      },
    }),
  )

  await signIn(page)
  await page.goto('/settings/all?q=identity+renewal')
  const enrolmentDomain = page.getByRole('region', {
    name: 'Enrolment and Apple setup',
  })
  const directoryLink = enrolmentDomain.getByRole('link', {
    name: label,
    exact: true,
  })
  await expect(directoryLink).toBeVisible()
  await directoryLink.click()
  await expect(page).toHaveURL(
    new URL(`/settings/features#setting-${key}`, localOrigin).href,
  )

  const group = page.getByRole('region', { name: 'MDM enrolment' })
  await expect(
    group.getByRole('heading', { name: 'MDM enrolment', exact: true }),
  ).toBeVisible()
  const row = group.locator(`[data-setting-key="${key}"]`)
  const input = row.getByLabel(label, { exact: true })
  const save = row.getByRole('button', { name: 'Save', exact: true })
  const reset = row.getByRole('button', {
    name: 'Reset to default',
    exact: true,
  })
  await expect(input).toHaveValue('90')
  await expect(row).toContainText('In force: 90')
  await expect(row).toContainText('Default: 90')
  await expect(row).toContainText('Allowed: 30 to 180')
  await expect(row).toContainText('Following the shipped default')
  await expect(save).toBeDisabled()
  await expect(reset).toBeDisabled()

  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 1000 })
    await expect
      .poll(async () => {
        const [rowBox, inputBox] = await Promise.all([
          row.boundingBox(),
          input.boundingBox(),
        ])
        return (
          rowBox !== null &&
          inputBox !== null &&
          rowBox.x >= 0 &&
          rowBox.x + rowBox.width <= width &&
          inputBox.x >= 0 &&
          inputBox.x + inputBox.width <= width
        )
      })
      .toBe(true)
  }

  await input.fill('29')
  await expect(row).toContainText('Enter a value from 30 to 180.')
  await expect(save).toBeDisabled()

  await input.fill('120')
  await expect(save).toBeEnabled()
  await save.click()
  await expect(page.getByTestId('runtime-settings-notice')).toHaveText(
    `${label} saved.`,
  )
  expect(savedBody).toEqual({ value: 120, expectedRevision: 0 })
  await expect(row).toContainText('In force: 120')
  await expect(row).toContainText('Set explicitly')
  await expect(reset).toBeEnabled()

  await page.goto(`/devices/enrolments/${enrolmentId}`)
  const details = page.locator('[data-enrolment-section="details"]')
  await expect(
    details.getByText('MDM identity expiry', { exact: true }),
  ).toBeVisible()
  await expect(
    details.locator(`time[datetime="${identityExpiry}"]`),
  ).toBeVisible()
  await expect(
    details.getByText('MDM identity renewal', { exact: true }),
  ).toBeVisible()
  await expect(
    details.getByText('Renewal failed', { exact: true }),
  ).toBeVisible()
})

for (const theme of ['light', 'dark'] as const) {
  test(`Dashboard keeps the first available action in view after successful and failed reads (${theme})`, async ({
    page,
  }) => {
    await page.emulateMedia({ colorScheme: theme })
    await installConsole(page, { notificationSink: 'failing' })
    const observedAt = '2026-08-08T11:00:00Z'
    const operationId = '55555555-5555-4555-8555-555555555555'
    let failed = false
    await page.route('**/api/v1/dashboard', (route) =>
      route.fulfill(
        failed
          ? { status: 503, json: {} }
          : {
              json: {
                liveness: {
                  current: 2,
                  stale: 1,
                  neverSeen: 0,
                  retired: 0,
                  observedAt,
                },
                mdmDeclarations: {
                  invalid: 1,
                  firstIdentifier: 'test.invalid',
                  observedAt,
                },
                operations: {
                  running: 0,
                  queued: 0,
                  recentlyFailed: 1,
                  observedAt,
                  latestFailure: { operationId, observedAt },
                },
              },
            },
      ),
    )
    await signIn(page)
    const content = page.locator('#console-content')
    await expect(
      page.getByRole('region', { name: 'Platform health needs attention' }),
    ).toHaveCount(0)
    await page.getByRole('button', { name: /open alerts/ }).click()
    const alerts = page.getByRole('dialog', { name: 'Platform alerts' })
    await expect(
      alerts.getByRole('link', { name: 'Review', exact: true }).first(),
    ).toHaveAttribute('href', '/settings/notifications')
    await page.keyboard.press('Escape')
    await expect(alerts).toBeHidden()
    const first = content
      .getByRole('table', { name: 'Attention findings' })
      .getByRole('link')
      .first()
    const side = content
      .locator('aside')
      .filter({ hasText: 'Observation sources' })
    await expect(side).toHaveCSS('background-color', 'rgba(0, 0, 0, 0)')
    await expect(page.locator('.console-v2-shell > div > aside')).not.toHaveCSS(
      'background-color',
      'rgba(0, 0, 0, 0)',
    )
    await expect(page.locator('html')).toHaveCSS('color-scheme', theme)
    await expect(first).toHaveAttribute(
      'href',
      `/activity/operations/${operationId}?state=failed`,
    )
    await expect(first).toBeInViewport()
    failed = true
    await page.reload()
    await expect(
      content.getByText('Fleet read failed', { exact: true }),
    ).toBeVisible()
    await expect(first).toHaveAttribute('href', '/settings/notifications')
    await expect(first).toBeInViewport()
    await first.click()
    await expect(page).toHaveURL(/\/settings\/notifications$/u)
  })
}

test('configuration rollout distinguishes duplicate choices and reviews frozen devices from the library', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const item = libraryFixture.items[3]
  const profile = libraryFixture.items[0]
  const [device] = cohortsChoicesFixture.devices
  const other = '3194c562-b043-4463-8c38-c7979ca56d19'
  const canary = '3625b0af-f9b6-4e4a-bbf8-328c150673a1'
  const expansion = 'f3c6947c-2a68-4f11-b50b-333da4181419'
  const firstGroup = '824130be-8efa-411a-bbba-19214cdb00ea'
  const nextGroup = 'ac58bfda-e841-46f2-bcb0-e2cc472762f3'
  const sources = [profile, libraryFixture.items[4], item].map((row) => ({
    id: row.id,
    kind: row.kind,
    name: 'Example policy',
    updatedAt: row.updatedAt,
    revisionId: row.revisionId,
  }))
  const groups = [firstGroup, nextGroup].map((id) => ({
    id,
    name: 'Pilot',
    memberCount: 1,
  }))
  const cohorts = '/api/v1/mdm/cohorts'
  await page.route('**/api/v1/mdm/builder/library', (route) =>
    route.fulfill({ json: libraryFixture }),
  )
  await page.route(`**${cohorts}/sources`, (route) =>
    route.fulfill({
      json: {
        ...cohortsChoicesFixture,
        complete: false,
        sources,
        groups,
        workloads: [],
        devices: [
          { ...device, name: 'Pilot Mac' },
          { ...device, id: other, name: 'Office Mac' },
        ],
      },
    }),
  )
  let changed = false
  const selected: string[] = []
  await page.route(`**${cohorts}/previews`, (route) => {
    const [workload] = route.request().postDataJSON().workloads
    selected.push(workload.sourceId)
    const pilot = workload.includeGroups[0] === nextGroup
    return route.fulfill({
      json: {
        id: pilot ? canary : expansion,
        sourceRevisionId:
          !pilot && changed ? profile.revisionId : item.revisionId,
        asOf: cohortsPageFixture.asOf,
        expiresAt: '2026-10-18T21:57:55Z',
        total: 2,
        publishable: true,
        counts: {
          included: 1,
          excluded: 1,
          add: 1,
          unchanged: 1,
          unknown: 0,
          conflicting: 0,
          change: 0,
          withdraw: 0,
        },
      },
    })
  })
  await page.route(`**${cohorts}/previews/**`, (route) => {
    const url = new URL(route.request().url())
    const pilot = url.pathname.endsWith(canary)
    const more = url.searchParams.get('cursor') === 'next'
    const enrolmentId = pilot !== more ? device.id : other
    return route.fulfill({
      json: {
        ...cohortsPageFixture,
        total: 2,
        complete: more,
        nextCursor: more ? '' : 'next',
        items: [
          {
            ...cohortsPageFixture.items[0],
            enrolmentId,
            deviceId: enrolmentId,
            class: more ? 'excluded' : 'included',
            delta: more ? 'unchanged' : 'add',
            reasons: more
              ? [
                  {
                    code: 'excluded',
                    sourceId: nextGroup,
                    revision: '1',
                    detail: 'Outside the selected stage.',
                  },
                ]
              : [],
          },
        ],
      },
    })
  })
  await page.goto('/library')
  await page
    .getByRole('row', { name: /com.example.passcode.eng/u })
    .getByRole('link', { name: /Plan a rollout/u })
    .click()
  const config = page.getByRole('combobox', {
    name: 'Configuration',
    exact: true,
  })
  await expect(config).toHaveValue(item.id)
  const group = page.getByRole('combobox', { name: 'Canary group' })
  for (const [picker, count] of [
    [config, 3],
    [group, 2],
  ] as const) {
    const options = await picker
      .locator('option[value]:not([value=""])')
      .allTextContents()
    expect(new Set(options).size).toBe(count)
  }
  await group.selectOption(nextGroup)
  await page
    .getByRole('spinbutton', { name: 'Minimum wait in minutes' })
    .fill('45')
  await page.getByRole('button', { name: 'Preview stages' }).click()
  const review = page.getByRole('region', { name: 'Review rollout' })
  await expect(review).toContainText(item.revisionId)
  await expect(review).toContainText('45 minutes')
  expect(selected).toEqual([item.id, item.id])
  for (const [name, member, excluded] of [
    ['Canary devices', 'Pilot Mac', 'Office Mac'],
    ['Expansion devices', 'Office Mac', 'Pilot Mac'],
  ]) {
    await review.getByText(name, { exact: true }).click()
    const list = review.getByRole('list', { name })
    await expect(
      list.getByRole('listitem').filter({ hasText: member }),
    ).toContainText('Included')
    await expect(
      list.getByRole('listitem').filter({ hasText: excluded }),
    ).toHaveCount(0)
    await review.getByRole('button', { name: 'Load more' }).click()
    await expect(
      list.getByRole('listitem').filter({ hasText: excluded }),
    ).toContainText('Outside the selected stage.')
  }
  await expect(page.getByRole('button', { name: 'Start canary' })).toBeEnabled()
  await page.getByRole('button', { name: 'Edit plan' }).click()
  await expect(config).toHaveValue(item.id)
  await expect(group).toHaveValue(nextGroup)
  changed = true
  await page.getByRole('button', { name: 'Preview stages' }).click()
  await expect(review.getByRole('alert')).toContainText(/revision/iu)
  await expect(
    page.getByRole('button', { name: 'Start canary' }),
  ).toBeDisabled()
})

test('configuration rollout previews both stages before starting a canary', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const path = '/library/configuration/rollouts'
  const cohortPath = '/api/v1/mdm/cohorts'
  const rolloutPath = '/api/v1/mdm/configuration-rollouts'
  const [source] = cohortsChoicesFixture.sources
  const groupId = '824130be-8efa-411a-bbba-19214cdb00ea'
  const expansion = '0ec1f9be-a699-4489-ae14-c998041bf208'
  const pilotPreviewId = '15d9e15d-e97a-4afd-aaf8-4458b5e2a287'
  const finalPreviewId = 'be04d819-2203-4773-a1b2-ef94adfea9b9'
  const id = '4b719aff-ca60-4725-9db2-24ed353726d8'
  const receipt = {
    id,
    configurationId: source.id,
    configurationName: 'Office Wi-Fi',
    kind: 'declaration',
    status: 'monitoring',
    progression: 'scheduled',
    advanceAfter: '2026-10-18T22:42:55Z',
    pilotPublicationId: 'e4382cc7-8a8b-482e-b8ee-0f16659326e5',
  }
  const previews: Array<{
    id: string
    sourceId: string
    includeGroups: string[]
    excludeGroups: string[]
  }> = []
  let start: unknown = null
  await page.route(`**${cohortPath}/sources`, (route) =>
    route.fulfill({
      json: {
        ...cohortsChoicesFixture,
        sources: [{ ...source, name: 'Office Wi-Fi' }],
        groups: [{ id: groupId, name: 'Office canary', memberCount: 1 }],
        workloads: [],
      },
    }),
  )
  await page.route(`**${cohortPath}/previews`, (route) => {
    const [workload] = route.request().postDataJSON().workloads
    previews.push(workload)
    const canary = workload.includeGroups[0] === groupId
    const count = canary ? 1 : 12
    return route.fulfill({
      json: {
        id: canary ? pilotPreviewId : finalPreviewId,
        sourceRevisionId: libraryFixture.items[3].revisionId,
        asOf: '2026-10-18T21:42:55Z',
        expiresAt: '2026-10-18T21:57:55Z',
        total: count,
        publishable: true,
        counts: {
          included: count,
          add: count,
          excluded: 0,
          unknown: 0,
          conflicting: 0,
          change: 0,
          withdraw: 0,
          unchanged: 0,
        },
        deadlineExtensions: [],
      },
    })
  })
  await page.route(`**${rolloutPath}**`, (route) => {
    const request = route.request()
    if (request.method() === 'POST') {
      start = request.postDataJSON()
      return route.fulfill({ json: receipt })
    }
    if (request.url().includes(`/${id}`))
      return route.fulfill({
        json: {
          ...receipt,
          targets: [
            {
              deviceId: groupId,
              enrolmentId: groupId,
              name: 'Canary Mac',
              stage: 'canary',
              status: 'applied',
            },
            {
              deviceId: expansion,
              enrolmentId: expansion,
              name: 'Expansion Mac',
              stage: 'expansion',
              status: 'waiting',
            },
          ],
        },
      })
    const halted =
      new URL(request.url()).searchParams.get('status') === 'halted'
    return route.fulfill({
      json: {
        items: halted
          ? [{ ...receipt, status: 'halted', haltReason: 'failure-rate' }]
          : [],
        haltedCount: 1,
        truncated: false,
      },
    })
  })
  await page.goto('/fleet/mdm-configuration')
  await expect(page).toHaveURL(localOrigin + '/library')
  await openConsoleTab(page, 'Configuration', 'Configuration rollouts')
  await expect(page).toHaveURL(localOrigin + path)
  const navigation = page.getByRole('navigation', {
    name: 'Configuration navigation',
  })
  await expect(
    navigation.getByRole('button', { name: 'Profiles and declarations pages' }),
  ).toHaveAttribute('aria-expanded', 'true')
  await expect(
    navigation.getByRole('link', { name: 'Configuration rollouts' }),
  ).toHaveAttribute('aria-current', 'page')
  const wideViewport = page.viewportSize()
  if (!wideViewport) throw new Error('Expected a browser viewport')
  await page.setViewportSize({ width: 390, height: 844 })
  const picker = navigation.getByRole('button')
  await expect(picker).toHaveText('ConfigurationConfiguration rollouts')
  await picker.click()
  await expect(
    page.getByRole('menuitem', { name: 'Configuration rollouts' }),
  ).toHaveAttribute('aria-current', 'page')
  await page.keyboard.press('Escape')
  await page.setViewportSize(wideViewport)
  await expect(
    page.getByRole('heading', { name: 'Configuration rollouts' }),
  ).toBeVisible()
  await expect(page.getByText('No configuration rollouts.')).toBeVisible()
  expect(start).toBeNull()
  await page.getByRole('link', { name: 'Halted rollouts (1)' }).click()
  await expect(
    page.getByRole('heading', { name: 'Halted rollouts' }),
  ).toBeVisible()
  await expect(
    page.getByRole('row', { name: /Office Wi-Fi Halted/u }),
  ).toBeVisible()
  await page.getByRole('link', { name: 'All rollouts' }).click()
  await page.getByRole('link', { name: 'Plan a rollout' }).click()
  await page
    .getByRole('combobox', { name: 'Configuration', exact: true })
    .selectOption(source.id)
  await page
    .getByRole('combobox', { name: 'Canary group' })
    .selectOption(groupId)
  await expect(
    page.getByRole('combobox', { name: 'Expansion approval' }),
  ).toHaveValue('approval')
  await page
    .getByRole('combobox', { name: 'Expansion approval' })
    .selectOption('scheduled')
  const wait = page.getByRole('spinbutton', { name: 'Minimum wait in minutes' })
  const tolerance = page.getByRole('spinbutton', {
    name: 'Maximum canary failure percentage',
  })
  await expect(wait).toHaveAttribute(
    'min',
    String(cohortLimits.rolloutWaitMinutesMinimum),
  )
  await expect(wait).toHaveAttribute(
    'max',
    String(cohortLimits.rolloutWaitMinutesMaximum),
  )
  await expect(tolerance).toHaveAttribute(
    'min',
    String(cohortLimits.rolloutFailurePercentMinimum),
  )
  await expect(tolerance).toHaveAttribute(
    'max',
    String(cohortLimits.rolloutFailurePercentMaximum),
  )
  await page.getByRole('button', { name: 'Preview stages' }).click()
  await expect(
    page.getByText('1 canary device in Office canary.'),
  ).toBeVisible()
  await expect(
    page.getByText('12 additional devices in expansion.'),
  ).toBeVisible()
  expect(previews).toHaveLength(2)
  expect(
    previews.find((item) => item.includeGroups[0] === groupId)?.excludeGroups,
  ).toEqual([])
  expect(
    previews.find((item) => item.includeGroups[0] === 'all-macos-devices')
      ?.excludeGroups,
  ).toEqual([groupId])
  expect(previews[0].id).not.toBe(previews[1].id)
  expect(previews.every((item) => item.sourceId === source.id)).toBe(true)
  expect(start).toBeNull()
  await page.getByRole('button', { name: 'Start canary' }).click()
  await expect(
    page.getByRole('table', { name: 'Device rollout progress' }),
  ).toBeVisible()
  await expect(
    page.getByRole('row', { name: /Canary Mac Canary Applied/u }),
  ).toBeVisible()
  await expect(
    page.getByRole('row', { name: /Expansion Mac Expansion Waiting/u }),
  ).toBeVisible()
  await page.route(
    `**${rolloutPath}/${id}`,
    (route) => route.fulfill({ status: 503, json: {} }),
    { times: 1 },
  )
  await page.getByRole('button', { name: 'Refresh progress' }).click()
  await expect(
    page.getByText('Could not read configuration rollouts.'),
  ).toBeVisible()
  const progress = page.getByRole('table', { name: 'Device rollout progress' })
  await expect(progress).toHaveCount(0)
  await page.getByRole('button', { name: 'Try again' }).click()
  await expect(progress).toBeVisible()
  expect(start).toEqual({
    pilotPreviewId,
    finalPreviewId,
    waitMinutes: 60,
    maximumFailurePercent: 0,
    progression: 'scheduled',
  })
})

test('Settings saves and reopens an attested built-in ACME configuration', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const certificateAPI = '/api/v1/mdm/service-certificates'
  const slug = 'attested-network'
  const input = {
    displayName: 'Attested network',
    builtIn: true,
    issuerOwner: 'BrewMDM',
    caUrl: '',
    subject: [{ type: 'CN', value: '{{serial_number}}' }],
    subjectAltName: {},
    keySize: 384,
    keyUsage: 1,
    validityDays: 90,
    renewalWindowDays: 14,
    soleManagementRoute: false,
    channel: 'device',
    issuer: 'acme',
    acme: {
      keyType: 'ECSECPrimeRandom',
      hardwareBound: true,
      attest: true,
    },
  }
  const summary = {
    id: '22222222-2222-4222-8222-222222222222',
    slug,
    revision: 1,
    profileIdentifier: `com.brewmdm.service-cert.${slug}`,
    channel: 'device',
    settings: {
      ...input,
      caUrl: 'https://devices.example.test/mdm/v1/service-ca/acme/directory',
    },
    challengeConfigured: false,
    updatedAt: activationAt,
    deliveries: [],
  }
  let saved = false
  await page.route(
    (url) => url.pathname === certificateAPI,
    (route) =>
      route.fulfill({
        json: {
          format: 'brewmdm.mdm-service-certificates.v1',
          configurations: saved ? [summary] : [],
        },
      }),
  )
  await page.route(
    (url) => url.pathname === `${certificateAPI}/${slug}`,
    (route) => {
      expect(route.request().method()).toBe('PUT')
      expect(route.request().postDataJSON()).toEqual({
        ...input,
        recoveryBoundaryAcknowledged: false,
      })
      saved = true
      return route.fulfill({ json: summary })
    },
  )

  const armour = '-'.repeat(5)
  const pem = (body: string) =>
    `${armour}BEGIN CERTIFICATE${armour}\n${body}\n${armour}END CERTIFICATE${armour}\n`
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/service-ca',
    (route) =>
      route.fulfill({
        json: {
          state: 'active',
          active: {
            id: '33333333-3333-4333-8333-333333333333',
            subject: 'CN=BrewMDM Service Issuing CA',
            notBefore: activationAt,
            notAfter: '2030-01-01T00:00:00Z',
            sha256Fingerprint: 'a'.repeat(64),
            rootSubject: 'CN=Example Lab Root',
            rootNotAfter: '2035-01-01T00:00:00Z',
            rootSha256Fingerprint: 'b'.repeat(64),
            activatedAt: activationAt,
            chain: pem('MIIB') + pem('MIIC'),
            crlUrl:
              'https://devices.example.test/mdm/v1/service-ca/issuers/33333333-3333-4333-8333-333333333333/crl',
          },
        },
      }),
  )

  await page.goto('/')
  await openConsoleTab(page, 'Settings', 'Setup')
  await page
    .getByRole('table', { name: 'Connector status' })
    .getByRole('link', { name: 'Set up service certificates' })
    .click()
  await expect(page).toHaveURL(/\/settings\/service-certificates$/u)
  await expect(
    page.getByRole('button', { name: 'Download chain' }),
  ).toBeVisible()
  await page.setViewportSize({ width: 390, height: 844 })
  await page.getByRole('button', { name: 'Configure certificate' }).click()
  const dialog = page.getByRole('dialog', { name: 'Configure certificate' })
  const issuer = dialog.getByRole('combobox', { name: 'Issuer', exact: true })
  await expect(issuer).toHaveValue('external-scep')
  await issuer.selectOption('external-acme')
  await dialog
    .getByRole('textbox', { name: 'ACME directory URL' })
    .fill('https://ca.example.test/directory')
  await dialog.getByLabel('Client identifier').fill('stale-external-identifier')
  await issuer.selectOption('built-in-acme')
  await expect(
    dialog.getByRole('textbox', { name: 'ACME directory URL' }),
  ).toHaveCount(0)
  await expect(dialog.getByLabel('Client identifier')).toHaveCount(0)
  await dialog.getByRole('textbox', { name: 'Name', exact: true }).fill(slug)
  await dialog
    .getByRole('textbox', { name: 'Display name' })
    .fill(input.displayName)
  await expect(dialog.getByRole('heading', { name: 'Purpose' })).toBeVisible()
  await expect(
    dialog.getByRole('textbox', { name: 'Common name (CN)' }),
  ).toHaveCount(0)
  await dialog.getByRole('button', { name: 'Continue', exact: true }).click()
  await expect(
    dialog.getByRole('heading', { name: 'Subject and scope' }),
  ).toBeFocused()
  await dialog
    .getByRole('textbox', { name: 'Common name (CN)' })
    .fill(input.subject[0]!.value)
  await dialog.getByRole('button', { name: 'Continue', exact: true }).click()
  await expect(
    dialog.getByRole('heading', { name: 'Advanced settings' }),
  ).toBeFocused()
  await dialog.getByRole('combobox', { name: 'Key size' }).selectOption('384')
  await dialog
    .getByRole('textbox', { name: 'Certificate validity (days)' })
    .fill('90')
  await dialog
    .getByRole('textbox', { name: 'Renewal window (days)' })
    .fill('14')
  await dialog.getByRole('button', { name: 'Continue', exact: true }).click()
  await expect(dialog.getByRole('heading', { name: 'Review' })).toBeFocused()
  const review = dialog.locator('dl[aria-label="Configuration review"]')
  await expect(review).toContainText(input.displayName)
  await expect(review).toContainText('14 days before expiry')
  await expect(review).not.toContainText('stale-external-identifier')
  await expect(dialog.locator('input[type=password]')).toHaveCount(0)
  await dialog
    .getByRole('button', { name: 'Advanced settings', exact: true })
    .click()
  await expect(dialog.getByRole('combobox', { name: 'Key size' })).toHaveValue(
    '384',
  )
  await dialog.getByRole('button', { name: 'Review', exact: true }).click()
  await dialog.getByRole('button', { name: 'Save configuration' }).click()
  await expect(page.getByText(`Saved ${slug} as revision 1.`)).toBeVisible()
  await page.getByRole('button', { name: `Edit ${slug}` }).click()
  const edit = page.getByRole('dialog', { name: `Edit ${slug}` })
  await expect(
    edit.getByRole('combobox', { name: 'Issuer', exact: true }),
  ).toHaveValue('built-in-acme')
  await edit
    .getByRole('button', { name: 'Advanced settings', exact: true })
    .click()
  await expect(edit.getByRole('combobox', { name: 'Key size' })).toHaveValue(
    '384',
  )
})

test('service certificate configurations use the initial 1440 × 900 viewport', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await installConsole(page, { signedInOwner: true })
  const certificateAPI = '/api/v1/mdm/service-certificates'
  const configurations = ['Office network', 'Staff VPN', 'Training Wi-Fi'].map(
    (displayName, index) => {
      const slug = displayName.toLowerCase().replaceAll(' ', '-')
      return {
        id: `22222222-2222-4222-8222-22222222222${index}`,
        slug,
        revision: index + 1,
        profileIdentifier: `com.brewmdm.service-cert.${slug}`,
        channel: 'device',
        settings: {
          displayName,
          issuerOwner: 'Example Lab PKI',
          caUrl: 'https://ca.example.test/scep',
          subject: [{ type: 'CN', value: '{{serial_number}}' }],
          subjectAltName: {},
          keySize: 2048,
          keyUsage: 5,
          validityDays: 90,
          renewalWindowDays: 14,
          soleManagementRoute: false,
        },
        challengeConfigured: true,
        updatedAt: activationAt,
        deliveries: [],
      }
    },
  )
  let failRefresh = false
  let firstRun = false
  await page.route(
    (url) => url.pathname === certificateAPI,
    (route) => {
      expect(route.request().method()).toBe('GET')
      if (failRefresh) return route.fulfill({ status: 503 })
      return route.fulfill({
        json: {
          format: 'brewmdm.mdm-service-certificates.v1',
          configurations: firstRun ? [] : configurations,
        },
      })
    },
  )
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/service-ca',
    (route) => {
      expect(route.request().method()).toBe('GET')
      const armour = '-'.repeat(5)
      return route.fulfill({
        json: firstRun
          ? { state: 'unconfigured' }
          : {
              state: 'pending',
              pending: {
                id: '33333333-3333-4333-8333-333333333333',
                requestedAt: activationAt,
                csr: `${armour}BEGIN CERTIFICATE REQUEST${armour}\nAQ==\n${armour}END CERTIFICATE REQUEST${armour}\n`,
              },
            },
      })
    },
  )
  await page.goto('/settings/service-certificates')
  const table = page.getByRole('table', {
    name: 'Service certificate configurations',
  })
  const rows = table.getByRole('row').filter({ has: page.getByRole('cell') })
  const officeNetwork = table.getByRole('link', {
    name: 'Office network (office-network)',
    exact: true,
  })
  const search = page.getByRole('searchbox', { name: 'Search configurations' })
  const create = page.getByRole('button', { name: 'Configure certificate' })
  await expect(rows).toHaveCount(configurations.length)
  await expect(
    page.getByText('Waiting for the signed certificate'),
  ).toBeVisible()
  await expect(officeNetwork).toBeVisible()
  await page.evaluate(async () => {
    await document.fonts.ready
  })
  const geometry = await rows.evaluateAll((elements) => {
    const positions = elements.map((row) => row.getBoundingClientRect())
    return {
      width: innerWidth,
      height: innerHeight,
      scrollY,
      firstRowTop: positions[0]!.top,
      wholeRows: positions.filter(
        (row) => row.top >= 0 && row.bottom <= innerHeight,
      ).length,
    }
  })
  const edit = page.getByRole('button', {
    name: 'Edit office-network',
    exact: true,
  })
  const editTop = (await edit.boundingBox())?.y
  stdout.write(
    `service-certificate-density ${JSON.stringify({ ...geometry, editTop })}\n`,
  )
  expect(geometry).toMatchObject({ width: 1440, height: 900, scrollY: 0 })
  await expect(rows.first()).toBeInViewport({ ratio: 0.999 })
  await expect(search).toBeInViewport({ ratio: 0.999 })
  await expect(create).toBeInViewport({ ratio: 0.999 })

  await page.setViewportSize({ width: 390, height: 844 })
  const officeRow = rows.filter({
    has: page.getByRole('link', {
      name: 'Office network (office-network)',
      exact: true,
    }),
  })
  await expect(officeRow).toBeVisible()
  await expect(table.getByRole('button', { name: 'Revision' })).toBeVisible()
  await expect(officeRow.locator('td').nth(1)).toHaveAttribute(
    'data-label',
    'Revision',
  )
  await expect(edit).toBeVisible()
  expect(
    await table.evaluate((el) => el.getBoundingClientRect().right),
  ).toBeLessThanOrEqual(390)
  await page.setViewportSize({ width: 1440, height: 900 })

  const caLink = page.getByRole('link', { name: 'Built-in CA', exact: true })
  await expect(caLink).toBeInViewport({ ratio: 0.999 })
  await caLink.click()
  await expect(
    page.getByRole('heading', {
      name: 'Built-in service certificate authority',
    }),
  ).toBeInViewport()
  await expect(
    page.getByRole('button', { name: 'Download request' }),
  ).toBeVisible()
  await expect(
    page.getByRole('textbox', { name: 'Root certificate (PEM)' }),
  ).toBeVisible()
  await expect(page.getByRole('button', { name: 'Activate CA' })).toBeDisabled()

  await search.fill('Office network')
  const challenge = page.getByRole('combobox', { name: 'Challenge status' })
  await challenge.selectOption('set')
  const revision = table.getByRole('columnheader', {
    name: 'Revision',
    exact: true,
  })
  await revision.getByRole('button', { name: 'Revision' }).click()
  await expect(rows).toHaveCount(1)
  await expect(
    rows.getByRole('button', { name: 'Edit office-network' }),
  ).toBeInViewport()
  await edit.click()
  const dialog = page.getByRole('dialog', { name: 'Edit office-network' })
  const name = dialog.getByRole('textbox', { name: 'Display name' })
  await expect(name).toHaveValue('Office network')
  await name.fill('Discard this change')
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
  await expect(name).toHaveValue('Discard this change')
  await page
    .getByRole('dialog', { name: 'Discard unsaved changes?' })
    .getByRole('button', { name: 'Discard', exact: true })
    .click()
  await expect(dialog).toHaveCount(0)
  await expect(edit).toBeFocused()
  await expect(edit).toBeInViewport()
  await expect(search).toHaveValue('Office network')
  await expect(challenge).toHaveValue('set')
  await expect(revision).toHaveAttribute('aria-sort', 'ascending')
  await expect(rows).toHaveCount(1)
  await officeNetwork.click()
  await expect(
    page.getByRole('heading', { name: 'Office network', exact: true }),
  ).toBeInViewport()
  await expect(
    page.getByText('https://ca.example.test/scep', { exact: true }).first(),
  ).toBeVisible()

  failRefresh = true
  await page.getByRole('button', { name: 'Refresh status' }).click()
  await expect(
    page.getByText(/Showing the last recorded configurations/),
  ).toBeVisible()
  await expect(officeNetwork).toBeVisible()
  await officeNetwork.click()
  await expect(
    page.getByRole('heading', { name: 'Office network', exact: true }),
  ).toBeInViewport()
  await expect(
    page.getByText('https://ca.example.test/scep', { exact: true }).first(),
  ).toBeVisible()
  await expect(edit).toBeDisabled()
  await expect(create).toBeDisabled()
  failRefresh = false
  await page.getByRole('button', { name: 'Try again', exact: true }).click()
  await expect(edit).toBeEnabled()
  await expect(create).toBeEnabled()

  firstRun = true
  await page.reload()
  await expect(
    table.getByText('No service certificate is configured.'),
  ).toBeVisible()
  await caLink.click()
  await expect(
    page.getByRole('button', { name: 'Set up built-in CA' }),
  ).toBeVisible()

  firstRun = false
  const loading = page
    .locator('#console-content')
    .getByRole('status', { name: 'Loading', exact: true })
  await failReadOnReload(page, `**${certificateAPI}`, async () => {
    // The independent CA read has finished. Only the configurations are pending.
    await expect(
      page.getByText('Waiting for the signed certificate'),
    ).toBeVisible()
    await expect(loading).toBeVisible()
    await expect(table).toHaveCount(0)
    await search.fill('Office network')
  })
  const failure = page
    .getByRole('alert')
    .filter({ hasText: 'The server is temporarily unavailable.' })
  await expect(failure).toBeVisible()
  await expect(loading).toHaveCount(0)
  await expect(table).toHaveCount(0)
  await expect(search).toHaveValue('Office network')
  await failure.getByRole('button', { name: 'Try again' }).click()
  await expect(officeNetwork).toBeVisible()
  await expect(rows).toHaveCount(1)
  await expect(search).toHaveValue('Office network')
  await expect(failure).toHaveCount(0)
})

const candidateGroupId = '11111111-1111-4111-8111-111111111111'
const candidateOperationId = '22222222-2222-4222-8222-222222222222'
const candidateReleaseId = '55555555-5555-4555-8555-555555555555'
const candidateDeclarationId = '11111111-1111-4111-8111-111111111111'
const candidateEnrolmentId =
  ownerReadResponseFixtures.getMDMEnrolments.enrolments[0]!.enrolmentId

async function installRetirementCandidateHandlers(page: Page) {
  await installConsole(page, { signedInOwner: true, maintenance: [] })
  await page.route('**/api/v1/**', async (route: Route) => {
    const url = new URL(route.request().url())
    const path = url.pathname

    if (path === '/api/v1/access/users') {
      return route.fulfill({
        json: { items: [], nextCursor: null, roleCapabilities: [] },
      })
    }
    if (path === '/api/v1/system/info') {
      return route.fulfill({
        json: {
          version: '0.1.0-candidate',
          commitSha: '627c5f0b500a9b1a8561b598428891a3d07bd381',
        },
      })
    }
    if (path === '/api/v1/advisory/health') {
      return route.fulfill({ json: { providers: [] } })
    }
    if (path === '/api/v1/mdm/credential-alarms') {
      return route.fulfill({ json: { items: [], alarms: [] } })
    }
    if (path === '/api/v1/access/roles') {
      return route.fulfill({ json: { items: [] } })
    }
    if (path === '/api/v1/access/api-tokens') {
      return route.fulfill({ json: { items: [] } })
    }
    if (path === '/api/v1/oidc/connection') {
      return route.fulfill({ json: { connection: null } })
    }
    if (path === '/api/v1/oidc/admission') {
      return route.fulfill({ json: { items: [] } })
    }
    if (path === '/api/v1/settings/runtime') {
      return route.fulfill({
        json: { settings: [], features: [], writeAvailable: true },
      })
    }
    if (
      path === '/api/v1/settings/git-credential' ||
      path === '/api/v1/settings/git-proposal-token' ||
      path === '/api/v1/settings/git-webhook'
    ) {
      return route.fulfill({ json: { revision: 0, saved: false } })
    }
    if (path === '/api/v1/fleet-config/git-refresh') {
      return route.fulfill({ json: { connected: false, refresh: null } })
    }
    if (path === '/api/v1/settings/outbound-mail') {
      return route.fulfill({
        json: { configured: false, host: null, fromAddress: null },
      })
    }
    if (path === '/api/v1/settings/package-storage') {
      return route.fulfill({ json: directoryStorage })
    }
    if (path === '/api/v1/settings/intune') {
      return route.fulfill({
        json: {
          state: 'disconnected',
          connectionId: null,
          tenantId: null,
          clientId: null,
          cadenceSeconds: 3600,
          lastSuccessfulAt: null,
          failureClass: null,
        },
      })
    }
    if (path === '/api/v1/settings/third-party-patcher') {
      return route.fulfill({ json: patcherFixture.view })
    }
    if (path === '/api/v1/governance/retention-policy') {
      return route.fulfill({ json: { policy: null } })
    }
    if (path === '/api/v1/admission/quotas') {
      return route.fulfill({ json: { maxFormulae: 100, maxCasks: 100 } })
    }
    if (path === '/api/v1/mdm/onboarding/status') {
      return route.fulfill({
        json: {
          readAt: activationAt,
          certificate: null,
          pending: false,
        },
      })
    }
    if (path === '/api/v1/mdm/service-certificates') {
      return route.fulfill({
        json: {
          format: 'brewmdm.mdm-service-certificates.v1',
          configurations: [],
        },
      })
    }
    if (path === '/api/v1/policy/signing-key') {
      return route.fulfill({
        json: {
          format: 'brewmdm.policy-signing-key.v1',
          keys: [
            {
              epoch: 1,
              fingerprint: 'a'.repeat(64),
              state: 'active',
              createdAt: '2026-12-01T09:00:00Z',
              opens: true,
              macs: 3,
            },
          ],
          macsAbleToMove: 0,
        },
      })
    }
    if (path === '/api/v1/mdm/enrolment-issuer') {
      return route.fulfill({
        json: {
          format: 'brewmdm.mdm-enrolment-issuer.v1',
          newIdentities: { scep: 'built-in', acme: 'built-in' },
          expiryWarningDays: 30,
          chainWarnings: [],
        },
      })
    }
    if (path === '/api/v1/mdm/enrolment-issuer/external/revocations-due') {
      return route.fulfill({ json: { items: [] } })
    }
    if (path === '/api/v1/mdm/service-ca') {
      return route.fulfill({ json: { configured: false } })
    }
    if (path === '/api/v1/mdm/apps-catalogue/locations') {
      return route.fulfill({ json: { asOf: activationAt, locations: [] } })
    }
    if (path === '/api/v1/mdm/ade/token-status') {
      return route.fulfill({ json: { configured: false } })
    }
    if (path === '/api/v1/mdm/enrolments') {
      return route.fulfill({
        json: ownerReadResponseFixtures.getMDMEnrolments,
      })
    }
    if (path === `/api/v1/mdm/enrolments/${candidateEnrolmentId}`) {
      return route.fulfill({
        json: ownerReadResponseFixtures.getMDMEnrolment,
      })
    }
    if (path === `/api/v1/posture/devices/${candidateEnrolmentId}`) {
      return route.fulfill({ json: postureDeviceFixture })
    }
    if (path === '/api/v1/device-groups') {
      return route.fulfill({
        json: {
          items: [
            {
              ownership: null,
              id: candidateGroupId,
              name: 'Canary endpoints',
              description: 'Canary fleet',
              kind: 'static',
              currentRevision: 1,
              memberCount: 0,
              endpointCount: 0,
              createdAt: activationAt,
              updatedAt: activationAt,
            },
          ],
          nextCursor: null,
        },
      })
    }
    if (path === `/api/v1/device-groups/${candidateGroupId}`) {
      return route.fulfill({
        json: {
          result: {
            group: {
              ownership: null,
              id: candidateGroupId,
              name: 'Canary endpoints',
              description: 'Canary fleet',
              kind: 'static',
              currentRevision: 1,
              memberCount: 0,
              endpointCount: 0,
              createdAt: activationAt,
              updatedAt: activationAt,
            },
            revision: {
              groupId: candidateGroupId,
              revision: 1,
              name: 'Canary endpoints',
              description: 'Canary fleet',
              membershipDigest: 'a'.repeat(43),
              endpointIds: [],
              mdmMembers: [],
              createdByUserId: owner.userId,
              createdAt: activationAt,
            },
            replayed: false,
          },
        },
      })
    }
    if (path === `/api/v1/device-groups/${candidateGroupId}/assigned-items`) {
      return route.fulfill({
        json: {
          groupId: candidateGroupId,
          restricted: false,
          truncated: false,
          items: [],
        },
      })
    }
    if (path === `/api/v1/device-groups/${candidateGroupId}/revisions`) {
      return route.fulfill({ json: { items: [], nextCursor: null } })
    }
    if (path === '/api/v1/mdm/cohorts/choices') {
      return route.fulfill({ json: cohortsChoicesFixture })
    }
    if (
      path === '/api/v1/mdm/cohorts' ||
      path === '/api/v1/mdm/layer-assignments'
    ) {
      return route.fulfill({ json: cohortsPageFixture })
    }
    if (path === '/api/v1/mdm/builder/library') {
      return route.fulfill({ json: libraryFixture })
    }
    if (path === '/api/v1/mdm/builder/types') {
      return route.fulfill({
        json: {
          format: 'brewmdm.mdm-builder/v1',
          appleRevision: '9e7fdbe23990b2551c4b29b39bc8b0de956805eb',
          types: [
            {
              family: 'declaration',
              schema: 'screensharing.host.settings',
              payloadType:
                'com.apple.configuration.screensharing.host.settings',
              class: 'configuration',
              title: 'Screen Sharing Host Settings',
              help: 'Configure Screen Sharing host settings.',
              support: [
                { OS: 'macOS', Introduced: '14.0', DeviceChannel: true },
              ],
              fieldCount: 1,
            },
          ],
        },
      })
    }
    if (
      path ===
      '/api/v1/mdm/builder/types/declaration/screensharing.host.settings'
    ) {
      return route.fulfill({
        json: {
          format: 'brewmdm.mdm-builder/v1',
          appleRevision: '9e7fdbe23990b2551c4b29b39bc8b0de956805eb',
          type: {
            family: 'declaration',
            schema: 'screensharing.host.settings',
            payloadType: 'com.apple.configuration.screensharing.host.settings',
            class: 'configuration',
            title: 'Screen Sharing Host Settings',
            help: 'Configure Screen Sharing host settings.',
            support: [{ OS: 'macOS', Introduced: '14.0', DeviceChannel: true }],
            fields: [
              {
                path: 'DisableRemoteEvents',
                wireKey: 'DisableRemoteEvents',
                title: 'Disable remote events',
                help: 'Prevent remote events.',
                valueType: 'boolean',
                required: false,
                support: [
                  { OS: 'macOS', Introduced: '14.0', DeviceChannel: true },
                ],
              },
            ],
          },
        },
      })
    }
    if (
      path === `/api/v1/mdm/declarations/${candidateDeclarationId}/document`
    ) {
      return route.fulfill({
        json: {
          declarationId: candidateDeclarationId,
          revisionId: '0b8e44d1-0000-4000-8000-000000000003',
          identifier: 'com.example.screenshare.host',
          type: 'com.apple.configuration.screensharing.host.settings',
          payload: { DisableRemoteEvents: false },
        },
      })
    }
    if (path === '/api/v1/mdm/declarations') {
      return route.fulfill({
        json: { status: 'empty', readAt: activationAt, items: [] },
      })
    }
    if (
      path ===
      `/api/v1/mdm/builder/declarations/${candidateDeclarationId}/revisions`
    ) {
      return route.fulfill({
        json: {
          declarationId: candidateDeclarationId,
          revisions: [],
        },
      })
    }
    if (
      path ===
      `/api/v1/mdm/builder/declarations/${candidateDeclarationId}/dependencies`
    ) {
      return route.fulfill({
        json: {
          declarationId: candidateDeclarationId,
          uses: [],
          usedBy: [],
        },
      })
    }
    if (path === `/api/v1/mdm/enrolments/${candidateEnrolmentId}/profiles`) {
      return route.fulfill({ json: { items: [] } })
    }
    if (path.startsWith('/api/v1/mdm/ade-devices/')) {
      return route.fulfill({ json: ownerReadResponseFixtures['ade.detail'] })
    }
    if (path === '/api/v1/mdm/ade-device-sync') {
      return route.fulfill({ json: { status: 'idle', lastSyncedAt: null } })
    }
    if (path === '/api/v1/mdm/profile-editors/pppc') {
      return route.fulfill({
        json: {
          ...pppcDescriptor,
          target: {
            OS: 'macOS',
            OSVersion: '26.0',
            Channel: 'device',
            Enrollment: 'device',
            Scope: 'system',
          },
          fields: pppcDescriptor.fields.map((field) => ({
            ...field,
            available: true,
          })),
        },
      })
    }
    if (path === '/api/v1/mdm/profile-editors/sysext') {
      return route.fulfill({
        json: {
          ...sysextDescriptor,
          target: {
            OS: 'macOS',
            OSVersion: '26.0',
            Channel: 'device',
            Enrollment: 'device',
            Scope: 'system',
          },
          fields: sysextDescriptor.fields.map((field) => ({
            ...field,
            available: true,
          })),
        },
      })
    }
    if (path === '/api/v1/mdm/profile-editors/filevault') {
      return route.fulfill({
        json: {
          ...fileVaultDescriptor,
          mode: 'create',
          payloadTypes: ['com.apple.MCX.FileVault2'],
          target: {
            OS: 'macOS',
            OSVersion: '26.0',
            Channel: 'device',
            Enrollment: 'device',
            Scope: 'system',
          },
          fields: fileVaultDescriptor.fields.map((field) => ({
            ...field,
            available: true,
          })),
        },
      })
    }
    if (path === '/api/v1/mdm/profiles') {
      return route.fulfill({ json: { items: [] } })
    }
    if (path === '/api/v1/mdm/package-catalogue') {
      return route.fulfill({ json: packageCatalogueFixture })
    }
    if (path === '/api/v1/mdm/apps-catalogue') {
      return route.fulfill({
        json: ownerReadResponseFixtures['appsCatalogue.read'],
      })
    }
    if (path === '/api/v1/brewfiles') {
      return route.fulfill({ json: { items: [], truncated: false } })
    }
    if (path === '/api/v1/vetted-commands') {
      return route.fulfill({ json: { items: [] } })
    }
    if (path === '/api/v1/inventory/homebrew/package-rollups') {
      return route.fulfill({
        json: {
          items: [
            {
              kind: 'formula',
              identity: 'openssl@3',
              devicesInstalled: 1,
              outdatedDevices: 0,
              dependencyCount: 0,
              dependentCount: 0,
              installation: 'explicit',
              asOf: activationAt,
            },
          ],
          truncated: false,
        },
      })
    }
    if (path.startsWith('/api/v1/inventory/homebrew/packages')) {
      return route.fulfill({
        json: {
          kind: 'formula',
          identity: 'openssl@3',
          devices: [],
          truncated: false,
        },
      })
    }
    if (path === '/api/v1/inventory/homebrew/lifecycle-deadlines') {
      return route.fulfill({ json: lifecycleDeadlineFixture })
    }
    if (path === '/api/v1/vulnerabilities') {
      return route.fulfill({
        json: {
          refresh: null,
          coverage: {
            seedCoverage: 'partial',
            assessedInstallations: 0,
            mappedInstallations: 0,
            unmappedInstallations: 0,
            caskAssessedInstallations: 0,
            caskMappedInstallations: 0,
            caskUnmappedInstallations: 0,
            catalogueVersion: '2026-08-28.1',
            catalogueApprovedFormulae: 0,
            cataloguePendingFormulae: 0,
            catalogueAmbiguousFormulae: 0,
            catalogueRejectedFormulae: 0,
            catalogueStaleFormulae: 0,
          },
          states: {
            unmapped: 0,
            providerUnavailable: 0,
            zeroFindings: 0,
            findings: 0,
            disabled: 0,
          },
          findings: [],
          truncated: false,
          providers: [],
        },
      })
    }
    if (
      path === '/api/v1/vulnerabilities/packages' ||
      path === '/api/v1/vulnerabilities/risk-acceptances' ||
      path === '/api/v1/vulnerabilities/trend'
    ) {
      return route.fulfill({
        json: { items: [], points: [], truncated: false },
      })
    }
    if (
      path === '/api/v1/inventory/homebrew/licence-rollups' ||
      path === '/api/v1/taps' ||
      path === '/api/v1/version-locks' ||
      path === '/api/v1/version-locks/assignments' ||
      path === '/api/v1/version-locks/drift' ||
      path === '/api/v1/version-locks/group-locks'
    ) {
      return route.fulfill({ json: { items: [], truncated: false } })
    }
    if (path === '/api/v1/policy/revisions') {
      return route.fulfill({
        json: {
          items: [
            {
              id: candidateGroupId,
              revision: 1,
              activatedAt: activationAt,
              activatedByOwnerUserId: owner.userId,
            },
          ],
          nextCursor: null,
        },
      })
    }
    if (path === '/api/v1/policy/revisions/1') {
      const emptyAdmission = {
        mode: 'unrestricted',
        entries: [],
      }
      const emptyDiff = { added: [], removed: [], modified: [] }
      return route.fulfill({
        json: {
          id: candidateGroupId,
          revision: 1,
          activatedAt: activationAt,
          activatedByOwnerUserId: owner.userId,
          formulae: emptyAdmission,
          casks: emptyAdmission,
          comparedToRevision: 0,
          changes: { formulae: emptyDiff, casks: emptyDiff },
        },
      })
    }
    if (path === '/api/v1/policy/upgrade-deferrals') {
      return route.fulfill({
        json: { items: [], truncated: false, asOf: activationAt },
      })
    }
    if (
      path === '/api/v1/policy/terms' ||
      path === '/api/v1/policy/version-ceilings'
    ) {
      return route.fulfill({ json: { items: [] } })
    }
    if (
      path === '/api/v1/catalogue' ||
      path === '/api/v1/catalogue/requests' ||
      path === '/api/v1/brew-configuration' ||
      path === '/api/v1/brew-configuration/effective'
    ) {
      return route.fulfill({ json: { items: [] } })
    }
    if (path === '/api/v1/conformance') {
      return route.fulfill({
        json: {
          items: [],
          candidateEvidence: [],
          assessedDeviceIds: [],
          truncated: false,
        },
      })
    }
    if (path === '/api/v1/mdm/update-latest') {
      return route.fulfill({ json: updateLatestViewFixture })
    }
    if (path === '/api/v1/mdm/baseline/bindings') {
      return route.fulfill({
        json: { format: 'brewmdm.macos-baseline.bindings.v1', revisions: [] },
      })
    }
    if (path === '/api/v1/mdm/baseline/revisions') {
      return route.fulfill({
        json: {
          format: 'brewmdm.macos-baseline.revisions.v1',
          revisions: [],
        },
      })
    }
    if (path === '/api/v1/remediation') {
      return route.fulfill({
        json: {
          globalEnabled: false,
          minimumSeverity: 'high',
          minimumConfidence: 0.5,
          minimumDwellSeconds: 3600,
          maximumEvidenceAgeSeconds: 86400,
          remediateKnownExploited: false,
          manualHalted: false,
          failureHalted: false,
          revision: 1,
          items: [],
          promotedRings: [],
          excludedPackages: [],
          excludedGroupIds: [],
        },
      })
    }
    if (path === '/api/v1/maintenance-windows') {
      return route.fulfill({ json: { items: [] } })
    }
    if (path === '/api/v1/operations') {
      return route.fulfill({
        json: {
          items: [
            {
              schemaVersion: 1,
              operationId: candidateOperationId,
              operation: {
                kind: 'homebrew-upgrade',
                target: { kind: 'formula', identity: 'openssl@3' },
              },
              createdAt: 1786183200,
              creator: { kind: 'console-user', userId: owner.userId },
              targetSnapshotDigest: 'a'.repeat(64),
              state: 'terminal',
              targetCounts: {
                queued: 0,
                offered: 0,
                acknowledged: 0,
                running: 0,
                succeeded: 1,
                failed: 0,
                cancelled: 0,
                expired: 0,
                targetAuthorityRevoked: 0,
              },
            },
          ],
          nextCursor: null,
        },
      })
    }
    if (path === `/api/v1/operations/${candidateOperationId}`) {
      return route.fulfill({
        json: {
          schemaVersion: 1,
          operationId: candidateOperationId,
          operation: {
            kind: 'homebrew-upgrade',
            target: { kind: 'formula', identity: 'openssl@3' },
          },
          createdAt: 1786183200,
          creator: { kind: 'console-user', userId: owner.userId },
          targetSnapshotDigest: 'a'.repeat(64),
          state: 'terminal',
          targetCounts: {
            queued: 0,
            offered: 0,
            acknowledged: 0,
            running: 0,
            succeeded: 1,
            failed: 0,
            cancelled: 0,
            expired: 0,
            targetAuthorityRevoked: 0,
          },
          targets: [],
          nextCursor: null,
        },
      })
    }
    if (path === '/api/v1/endpoint-update/releases') {
      return route.fulfill({
        json: {
          items: [
            {
              id: candidateReleaseId,
              version: '1.2.3',
              endpointUpdateVariant: 'production',
              state: 'complete',
              createdAt: activationAt,
            },
          ],
          nextCursor: null,
        },
      })
    }
    if (path === `/api/v1/endpoint-update/releases/${candidateReleaseId}`) {
      const ring = {
        state: 'complete',
        counts: { assigned: 1, staged: 0, applied: 1, failed: 0 },
        failureRatio: {
          basisPoints: 0,
          limitBasisPoints: 1000,
          denominator: 1,
        },
        terminalFailureCauses: [],
        lastRefusalCauses: [],
        stuckCount: 0,
      }
      return route.fulfill({
        json: {
          id: candidateReleaseId,
          version: '1.2.3',
          endpointUpdateVariant: 'production',
          state: 'complete',
          createdAt: activationAt,
          rings: { canary: ring, early: ring, broad: ring },
          transitionHistory: [],
        },
      })
    }
    if (
      path === '/api/v1/commands' ||
      path === '/api/v1/command-analytics' ||
      path === '/api/v1/reports' ||
      path === '/api/v1/report-recipients' ||
      path === '/api/v1/report-schedules' ||
      path === '/api/v1/exports' ||
      path === '/api/v1/audit-events/exports' ||
      path === '/api/v1/audit-events/timeline' ||
      path === '/api/v1/endpoint-secrets' ||
      path === '/api/v1/diagnostics-levels' ||
      path === '/api/v1/notifications/sinks' ||
      path === '/api/v1/notifications/events' ||
      path === '/api/v1/notifications/subscriptions' ||
      path === '/api/v1/custom-attributes' ||
      path === '/api/v1/mdm/ade-local-admin-policies' ||
      path === '/api/v1/device-enrollment/preauthorizations'
    ) {
      return route.fulfill({ json: { items: [], nextCursor: null } })
    }
    if (path === '/api/v1/audit-events/export-event-types') {
      return route.fulfill({ json: { eventTypes: [] } })
    }
    if (path === '/api/v1/posture/check-policies') {
      return route.fulfill({ json: { policies: [], checks: [] } })
    }
    if (path === '/api/v1/posture/benchmarks') {
      return route.fulfill({
        json: {
          releases: [],
          refusedReleases: [],
          imports: [],
          nextCursor: null,
        },
      })
    }
    return route.fallback()
  })
}

test('check policy editor retries a failed approved script list', async ({
  page,
}) => {
  const scriptsPath = '/api/v1/scripts'
  const policiesPath = '/api/v1/posture/check-policies'
  const policyName = 'Disk encryption check'
  const ruleId = 'storage-encryption'
  const script: ManagedScriptSummary = {
    id: '11111111-1111-4111-8111-111111111111',
    name: 'Example remediation',
    description: '',
    latestRevision: 2,
    interpreter: 'zsh',
    executionContext: 'signed-in-user',
    createdAt: activationAt,
    archivedAt: null,
    assignments: 1,
    runs: 0,
    failedRuns: 0,
    latestRevisionApproved: true,
  }
  const assignment = {
    id: '22222222-2222-4222-8222-222222222222',
    groupId: '44444444-4444-4444-8444-444444444444',
    groupName: 'Pilot Macs',
    frequency: 'on-demand',
    intervalSeconds: null,
    retryCount: 0,
    assignedAt: activationAt,
  } as const
  let scriptListStatus = 500
  let policy: CheckPolicy | undefined
  await installConsole(page, { signedInOwner: true })
  await page.route(`**${scriptsPath}`, (route) =>
    scriptListStatus === 500
      ? route.fulfill({ status: 500 })
      : route.fulfill({ json: { items: [script] } }),
  )
  await page.route(`**${scriptsPath}/${script.id}`, (route) =>
    route.fulfill({ json: { ...script, assignmentList: [assignment] } }),
  )
  await page.route(`**${policiesPath}`, (route) => {
    if (route.request().method() === 'POST') {
      const input = route.request().postDataJSON() as Pick<
        CheckPolicy,
        'name' | 'ruleIds' | 'remediationScript'
      >
      expect(input.remediationScript).toEqual({
        scriptId: script.id,
        scriptRevision: script.latestRevision,
        approvalAssignmentId: assignment.id,
        retryCap: 0,
      })
      policy = {
        id: '55555555-5555-4555-8555-555555555555',
        name: input.name,
        platform: 'macos',
        revision: 1,
        ruleIds: input.ruleIds,
        graceDays: 0,
        notifyUserDuringGrace: false,
        remediationScript: input.remediationScript,
        groups: [],
        retired: false,
        createdAt: activationAt,
        updatedAt: activationAt,
      }
      return route.fulfill({ json: { schemaVersion: 1, policy } })
    }
    return route.fulfill({
      json: {
        schemaVersion: 1,
        platforms: [
          {
            platform: 'macos',
            checks: [{ id: ruleId, fact: 'filevault', collected: true }],
          },
        ],
        policies: policy === undefined ? [] : [policy],
        limits: {
          nameMaxChars: 100,
          maxChecks: 10,
          maxGroups: 10,
          maxPolicies: 10,
          osVersionMaxChars: 20,
          maxGraceDays: 30,
          maxRestrictedBundleIds: 10,
          bundleIdMaxChars: 100,
        },
      },
    })
  })

  const scriptListResponse = () =>
    page.waitForResponse((response) => response.url().endsWith(scriptsPath))
  await page.goto('/compliance/device-posture')
  const initialRead = scriptListResponse()
  await openConsoleTab(page, 'Configuration', 'Check policies')
  expect((await initialRead).status()).toBe(500)
  await page.getByRole('button', { name: 'New check policy' }).click()
  const dialog = page.getByRole('dialog')
  const scriptSelect = dialog.getByLabel('Approved remediation script')
  const approvalSelect = dialog.getByLabel('Pinned approval assignment')
  const alert = dialog
    .getByRole('alert')
    .filter({ hasText: 'Approved scripts could not be loaded' })
  const retry = alert.getByRole('button', { name: 'Try again' })

  await expect(
    alert,
    'a failed script read is not an empty library',
  ).toBeVisible()
  scriptListStatus = 200
  await retry.click()
  await expect(alert).toBeHidden()
  await scriptSelect.selectOption(script.id)
  await expect(approvalSelect).toHaveValue(assignment.id)
  await dialog.getByLabel('Name', { exact: true }).fill(policyName)
  await dialog.getByRole('checkbox', { name: 'FileVault on' }).check()

  scriptListStatus = 500
  const postSaveRefresh = scriptListResponse()
  await dialog.getByRole('button', { name: 'Create policy' }).click()
  expect((await postSaveRefresh).status()).toBe(500)
  const row = page.getByRole('row').filter({ hasText: policyName })
  await expect(
    row.getByRole('cell', { name: /Example remediation/ }),
  ).toBeVisible()
  await row.getByRole('button', { name: 'Edit', exact: true }).click()
  await expect(alert).toBeVisible()
  await expect(scriptSelect).toHaveValue('') // A new revision still requires opt-in.
  await scriptSelect.selectOption(script.id)
  await expect(approvalSelect).toHaveValue(assignment.id)

  const failedRetry = scriptListResponse()
  await retry.click()
  expect((await failedRetry).status()).toBe(500)
  await expect(retry).toBeEnabled()
  await expect(scriptSelect).toHaveValue(script.id)
  await expect(approvalSelect).toHaveValue(assignment.id)

  scriptListStatus = 200
  await retry.click()
  await expect(alert).toBeHidden()
  await expect(scriptSelect).toHaveValue(script.id)
  await expect(approvalSelect).toHaveValue(assignment.id)
})

for (const action of ['create', 'revise', 'failed refresh'] as const) {
  const failedRefresh = action === 'failed refresh'
  const title = failedRefresh
    ? 'managed scripts keeps the saved root revision after a failed refresh'
    : `managed scripts ${action} submits without changing the output cap`
  test(title, async ({ page }) => {
    const scriptId = '11111111-1111-4111-8111-111111111111'
    const outputCap = 16_384
    const revision = {
      revision: 1,
      createdAt: activationAt,
      interpreter: 'zsh',
      executionContext: 'daemon-non-root',
      body: ':\n',
      parameters: [],
      timeoutMilliseconds: 10_000,
      outputBytesPerStream: outputCap,
    } as const
    const script: ManagedScriptDetail = {
      id: scriptId,
      name: 'Example script',
      description: '',
      latestRevision: revision.revision,
      interpreter: revision.interpreter,
      executionContext: revision.executionContext,
      createdAt: revision.createdAt,
      archivedAt: null,
      assignments: 0,
      runs: 0,
      failedRuns: 0,
      latestRevisionApproved: false,
      revisions: [revision],
      assignmentList: [],
      agentUpdateNeeded: 0,
      waitingForRoom: 0,
    }
    const detailPath = `/library/scripts/${scriptId}`
    const detailAPI = `/api/v1/scripts/${scriptId}`
    const create = action === 'create'
    const submitAPI = create ? '/api/v1/scripts' : `${detailAPI}/revisions`
    const submissions: unknown[] = []
    await installConsole(page, { signedInOwner: true })
    await page.route(`**${detailAPI}`, (route) => {
      if (failedRefresh && submissions.length > 0) {
        return route.fulfill({ status: 503 })
      }
      return route.fulfill({ json: script })
    })
    await page.route(`**${submitAPI}`, (route) => {
      if (route.request().method() !== 'POST') return route.fallback()
      submissions.push(route.request().postDataJSON())
      if (failedRefresh) {
        const saved = {
          ...revision,
          revision: 2,
          executionContext: 'root',
        } as const
        const updated: ManagedScriptDetail = {
          ...script,
          executionContext: saved.executionContext,
          latestRevision: saved.revision,
          revisions: [saved, revision],
        }
        return route.fulfill({ status: 201, json: updated })
      }
      return route.fulfill({
        status: 201,
        json: { ...script, latestRevision: create ? 1 : 2 },
      })
    })

    await page.goto(create ? '/library/scripts' : detailPath)
    const run = page.getByRole('button', { name: 'Run now' })
    const review = page.getByRole('button', { name: 'Review assignments' })
    if (!create) {
      await expect(
        page.getByText('Macs no longer run this script.'),
      ).toBeVisible()
      await expect(review).toHaveCount(0)
      await expect(run).toHaveCount(0)
    }
    await page
      .getByRole('button', { name: create ? 'Upload script' : 'New revision' })
      .click()
    const dialog = page.getByRole('dialog', {
      name: create ? 'Upload script' : `New revision for ${script.name}`,
    })
    if (create) {
      await dialog.getByLabel('Name', { exact: true }).fill(script.name)
      await dialog.getByLabel('Script body').fill(revision.body)
    }
    await expect(
      dialog.getByLabel('Output cap per stream (bytes)'),
    ).toHaveValue(String(outputCap))
    // An older revision names a user that no Mac runs scripts as any more, so
    // its author chooses again.
    const runAs = dialog.getByLabel('Run as')
    await expect(runAs).toHaveValue(create ? 'root' : '')
    await expect(runAs.locator('option:not([disabled])')).toHaveText([
      'Root',
      'Signed-in user',
    ])
    if (!create) await runAs.selectOption('root')
    const refresh = failedRefresh
      ? page.waitForResponse(
          (response) =>
            response.url().endsWith(detailAPI) &&
            response.request().method() === 'GET',
        )
      : null
    await dialog
      .getByRole('button', {
        name: create ? 'Create script' : 'Publish revision',
      })
      .click()
    await expect
      .poll(() => submissions)
      .toEqual([
        expect.objectContaining({
          body: revision.body,
          executionContext: 'root',
          outputBytesPerStream: outputCap,
        }),
      ])
    await expect(dialog).toBeHidden()
    if (refresh !== null) {
      expect((await refresh).status()).toBe(503)
      await expect(
        page.getByText('Published immutable revision r2.'),
      ).toBeVisible()
      const latest = page
        .locator('details[open] summary')
        .filter({ hasText: 'Revision 2' })
      await expect(latest).toContainText('Root')
      await expect(review).toBeVisible()
      await expect(
        page
          .getByRole('alert')
          .filter({ hasText: 'The script could not be refreshed.' }),
      ).toBeVisible()
      await expect(page.getByText('r2', { exact: true })).toBeVisible()
      await expect(run).toBeVisible()
      await expect(
        page.getByRole('button', { name: 'New revision' }),
      ).toBeEnabled()
    }
  })
}

test('managed scripts approves the exact revision and clears assignments', async ({
  page,
}) => {
  const scriptId = '11111111-1111-4111-8111-111111111111'
  const detailPath = `/library/scripts/${scriptId}`
  const detailAPI = `/api/v1/scripts/${scriptId}`
  const revision = {
    revision: 2,
    createdAt: activationAt,
    interpreter: 'zsh',
    executionContext: 'root',
    body: '# Library fixture\n',
    parameters: [],
    timeoutMilliseconds: 10_000,
    outputBytesPerStream: 4_096,
  } as const
  const summary = {
    id: scriptId,
    name: 'Library script with inherited assignments',
    description: '',
    latestRevision: revision.revision,
    interpreter: revision.interpreter,
    executionContext: revision.executionContext,
    createdAt: revision.createdAt,
    archivedAt: null,
    runs: 0,
    failedRuns: 0,
    latestRevisionApproved: false,
  }
  const assignment = {
    id: '33333333-3333-4333-8333-333333333333',
    groupId: '22222222-2222-4222-8222-222222222222',
    groupName: 'Pilot Macs',
    frequency: 'once',
    intervalSeconds: null,
    retryCount: 0,
    assignedAt: activationAt,
  } as const
  let assignmentList: ManagedScriptDetail['assignmentList'] = [assignment]
  await installConsole(page, { signedInOwner: true })
  await page.route('**/api/v1/scripts', (route) =>
    route.fulfill({
      json: { items: [{ ...summary, assignments: assignmentList.length }] },
    }),
  )
  await page.route(`**${detailAPI}`, (route) => {
    const detail: ManagedScriptDetail = {
      ...summary,
      assignments: assignmentList.length,
      revisions: [
        revision,
        { ...revision, revision: 1, executionContext: 'signed-in-user' },
      ],
      assignmentList,
      agentUpdateNeeded: 0,
      waitingForRoom: 0,
    }
    return route.fulfill({ json: detail })
  })
  let approved = false
  await page.route(`**${detailAPI}/assignments`, (route) => {
    expect(route.request().method()).toBe('PUT')
    if (!approved) {
      expect(route.request().postDataJSON()).toEqual({
        assignments: [
          {
            groupId: assignment.groupId,
            frequency: 'once',
            intervalSeconds: 0,
            retryCount: 0,
            approvedRevision: 2,
          },
        ],
      })
      approved = true
      return route.fulfill({ json: { assignments: assignmentList } })
    }
    expect(route.request().postDataJSON()).toEqual({ assignments: [] })
    assignmentList = []
    return route.fulfill({ json: { assignments: assignmentList } })
  })
  await page.route(
    (url) => url.pathname === `${detailAPI}/runs`,
    (route) => {
      expect(route.request().method()).toBe('GET')
      return route.fulfill({ json: { items: [], waitingForUser: [] } })
    },
  )

  await page.goto('/library/scripts')
  const record = page.getByRole('link', { name: summary.name, exact: true })
  await record.click()
  await expect(page).toHaveURL(detailPath)
  const editor = page.getByRole('region', { name: 'Group assignments' })
  const group = editor.getByRole('link', { name: assignment.groupName })
  const review = editor.getByRole('button', { name: 'Review assignments' })
  const add = editor.getByRole('button', { name: 'Add group' })
  const run = page.getByRole('button', { name: 'Run now', exact: true })
  const empty = editor.getByText('No groups are assigned yet.')

  await expect(group).toBeVisible()
  await expect(run).toBeVisible()
  await review.click()
  await expect(editor.getByLabel('Retries')).toBeEnabled()
  await editor.getByRole('button', { name: 'Approve revision 2' }).click()
  await expect.poll(() => approved).toBe(true)
  await review.click()
  await editor.getByRole('button', { name: 'Remove', exact: true }).click()
  await expect(add).toBeEnabled()
  await expect(editor.getByLabel('Group', { exact: true })).toHaveCount(0)
  await editor.getByRole('button', { name: 'Save assignments' }).click()
  await expect(empty).toBeVisible()
  await expect(run).toBeVisible()

  await page.goto('/library/scripts')
  const [reopened] = await Promise.all([
    page.waitForResponse(
      (response) =>
        response.url().endsWith(detailAPI) &&
        response.request().method() === 'GET',
    ),
    record.click(),
  ])
  expect(reopened.status()).toBe(200)
  await expect(page).toHaveURL(detailPath)
  await expect(empty).toBeVisible()
  await expect(group).toHaveCount(0)
  await expect(review).toBeVisible()
  await expect(add).toHaveCount(0)
  await expect(run).toBeVisible()
})

test('recurring script assignments keep the interval draft until save', async ({
  page,
}) => {
  const scriptId = '11111111-1111-4111-8111-111111111111'
  const groupId = '22222222-2222-4222-8222-222222222222'
  const writes: unknown[] = []
  await installConsole(page, { signedInOwner: true })
  await page.route('**/api/v1/device-groups', (route) =>
    route.fulfill({
      json: {
        items: [
          {
            id: groupId,
            ownership: null,
            name: 'Pilot Macs',
            kind: 'static',
            description: null,
            currentRevision: 1,
            memberCount: 0,
            endpointCount: 0,
            createdAt: activationAt,
            updatedAt: activationAt,
          },
        ],
        nextCursor: null,
      },
    }),
  )
  await page.route(`**/api/v1/scripts/${scriptId}/assignments`, (route) => {
    expect(route.request().method()).toBe('PUT')
    writes.push(route.request().postDataJSON())
    return route.fulfill({ json: { assignments: [] } })
  })

  await page.goto(`/library/scripts/${scriptId}`)
  const editor = page.getByRole('region', { name: 'Group assignments' })
  await editor.getByRole('button', { name: 'Review assignments' }).click()
  await editor.getByRole('button', { name: 'Add group' }).click()
  await editor.getByLabel('Group', { exact: true }).selectOption(groupId)
  await editor.getByLabel('Frequency').selectOption('recurring')
  const interval = editor.getByRole('spinbutton', {
    name: 'Interval',
  })
  const unit = editor.getByLabel('Interval unit')
  const save = editor.getByRole('button', { name: 'Approve revision 1' })
  const error = editor.getByRole('alert')

  await interval.fill('')
  await expect(interval).toHaveValue('')
  await save.click()
  await expect(error).toContainText('Recurring interval')
  expect(writes).toEqual([])

  await unit.selectOption('seconds')
  await interval.fill('7200.5')
  await expect(interval).toHaveValue('7200.5')
  await save.click()
  await expect(error).toContainText('Recurring interval')
  expect(writes).toEqual([])

  await unit.selectOption('minutes')
  await interval.fill('')
  await interval.pressSequentially('1')
  await expect(interval).toHaveValue('1')
  await interval.pressSequentially('20')
  await expect(interval).toHaveValue('120')
  await save.click()
  await expect(
    editor.getByRole('button', { name: 'Review assignments' }),
  ).toBeVisible()
  expect(writes).toEqual([
    {
      assignments: [
        {
          groupId,
          frequency: 'recurring',
          intervalSeconds: 7200,
          retryCount: 0,
          approvedRevision: 1,
        },
      ],
    },
  ])
})

test.describe('Table-first exceptions', () => {
  const admission = {
    admission: 'open',
    required: [],
    allowed: [],
    prohibited: [],
  }
  const packageIdentity = 'homebrew/core/example'
  const report = {
    deferralId: candidateOperationId,
    deviceId: device.id,
    deviceName: 'Design Mac',
    packageKind: 'formula',
    packageIdentity,
    targetVersion: '2.0',
    state: 'deferred-blocking-process',
    deadlineAt: null,
    deadlineDisposition: 'not-reached',
    deferralCount: 3,
    blockingProcessEvidence: 'present',
    offerLeaseElapsed: null,
    acceptedAt: activationAt,
  }
  const setting: RuntimeSetting = {
    key: 'advisory.providersEnabled',
    group: 'vulnerabilities',
    groupLabel: 'Vulnerabilities',
    label: 'Look up vulnerability advisories',
    description: 'Checks installed packages.',
    effect: null,
    kind: 'boolean',
    unit: null,
    minimum: null,
    maximum: null,
    maxItems: null,
    maxLength: null,
    default: true,
    value: true,
    isDefault: true,
    revision: 0,
    updatedAt: null,
    updatedBy: null,
  }
  const feature = {
    id: 'advisory-providers',
    name: 'Vulnerability advisories',
    state: 'on',
    detail: 'Checks installed packages.',
    settingKey: setting.key,
    issue: null,
  }
  const cases = [
    {
      path: '/software/upgrade-safety',
      endpoint: 'policy/upgrade-deferrals',
      label: 'Search upgrade safety reports',
      subject: 'upgrade safety reports',
      empty: 'No upgrade safety reports',
      failed: 'The upgrade safety reports could not be loaded',
      emptyBody: { items: [], truncated: false, asOf: activationAt },
      body: { items: [report], truncated: false, asOf: activationAt },
      caption: 'Last accepted upgrade safety reports',
      match: report.deviceName,
    },
    {
      path: '/settings/governance',
      endpoint: 'admission/quotas',
      label: 'Search admission quota state',
      subject: 'admission quota state',
      empty: 'No admission quota state',
      failed: 'Admission quota state unavailable',
      emptyBody: { items: [], usage: [] },
      body: ownerReadResponseFixtures.getAdmissionQuota,
      caption: 'Current authentication admission quota state',
      match: 'oidc',
    },
    {
      path: '/settings/features',
      endpoint: 'settings/runtime',
      label: 'Search features',
      subject: 'runtime settings',
      empty: 'No runtime settings',
      failed: 'The runtime settings could not be loaded',
      emptyBody: { settings: [], features: [], writeAvailable: true },
      body: {
        settings: [setting],
        features: [
          feature,
          {
            ...feature,
            id: 'sample-unavailable',
            name: 'Unavailable sample',
            state: 'unavailable',
            settingKey: null,
          },
        ],
        writeAvailable: true,
      },
      caption: 'Features on this server',
      match: 'advisories',
    },
  ]

  for (const entry of cases) {
    test(`${entry.path} keeps query state and its first useful row in view`, async ({
      page,
    }) => {
      await page.setViewportSize({ width: 1440, height: 1000 })
      await page.emulateMedia({ colorScheme: 'light' })
      await installRetirementCandidateHandlers(page)
      await page.route('**/api/v1/policy', (route) =>
        route.fulfill({
          json: {
            policy: {
              id: candidateGroupId,
              revision: 3,
              activatedAt: activationAt,
              activatedByOwnerUserId: owner.userId,
              administratorContact: null,
              formulae: { ...admission, required: [packageIdentity] },
              casks: admission,
              forbiddenLicences: [],
              forbiddenPackages: [],
              allowedTaps: [],
              tapTrustTerms: [],
            },
          },
        }),
      )
      await page.route('**/api/v1/retention/policy', (route) =>
        route.fulfill({ json: ownerReadResponseFixtures.getRetentionPolicy }),
      )
      await page.route('**/api/v1/retention/preview', (route) =>
        route.fulfill({ json: ownerReadResponseFixtures.getRetentionPreview }),
      )
      let releasePendingRead: (() => void) | undefined
      const pendingRead = new Promise<void>((resolve) => {
        releasePendingRead = resolve
      })
      let state: 'empty' | 'failed' | 'populated' = 'empty'
      await page.route(`**/api/v1/${entry.endpoint}`, async (route) => {
        await pendingRead
        return route.fulfill(
          state === 'failed'
            ? { status: 503, json: {} }
            : { json: state === 'empty' ? entry.emptyBody : entry.body },
        )
      })

      const content = page.locator('#console-content')
      const search = content.getByRole('searchbox', { name: entry.label })
      try {
        await page.goto(entry.path)
        await expect(
          content.getByRole('status', {
            name: `Loading ${entry.subject}`,
            exact: true,
          }),
        ).toBeVisible()
        await expect(search).toBeEditable()
      } finally {
        releasePendingRead?.()
      }
      await expect(
        content.getByText(entry.empty, { exact: true }),
      ).toBeVisible()
      state = 'failed'
      await page.reload()
      await expect(
        content.getByText(entry.failed, { exact: false }),
      ).toBeVisible()
      await expect(content.getByText(entry.empty, { exact: true })).toBeHidden()
      await search.fill(entry.match)
      state = 'populated'
      await content
        .getByRole('button', { name: 'Refresh', exact: true })
        .first()
        .click()
      const table = content.getByRole('table', { name: entry.caption })
      const row = table
        .getByRole('row')
        .filter({ hasText: new RegExp(entry.match, 'i') })
      await expect(row).toBeVisible()
      await expect(search).toHaveValue(entry.match)
      // Measure the populated first screen on a fresh entry, not after a click
      // that may have scrolled the page to a control.
      await page.goto(entry.path)
      const firstRow = table.getByRole('row').nth(1)
      await expect(firstRow).toBeInViewport({ ratio: 1 })
      await search.fill(entry.match)

      if (entry.endpoint === 'policy/upgrade-deferrals') {
        const edit = content.getByRole('button', {
          name: 'Edit upgrade safety rules',
        })
        await expect(edit).toBeInViewport()
        await edit.click()
        const editor = page.getByRole('dialog', {
          name: 'Fleet upgrade safety rules',
        })
        await editor.getByLabel('Time zone').fill('Europe/London')
        await editor
          .getByRole('button', { name: 'Close Fleet upgrade safety rules' })
          .click()
        await expect(edit).toBeFocused()
        await edit.click()
        await expect(editor.getByLabel('Time zone')).toHaveValue(
          'Europe/London',
        )
        await editor
          .getByRole('button', { name: 'Close Fleet upgrade safety rules' })
          .click()
        const details = row.getByRole('button', { name: 'Report details' })
        await details.click()
        const drawer = page.getByRole('dialog', { name: 'Upgrade report' })
        await expect(
          drawer.getByRole('button', { name: 'Copy report ID' }),
        ).toBeVisible()
        await drawer
          .getByRole('button', { name: 'Close Upgrade report' })
          .click()
        await expect(details).toBeFocused()
      } else if (entry.endpoint === 'admission/quotas') {
        const controls = content.getByRole('region', {
          name: `${entry.caption} controls`,
        })
        await expect(
          controls.getByRole('button', { name: 'Download visible CSV' }),
        ).toBeEnabled()
        await controls.getByRole('link', { name: 'Retention policy' }).click()
        await expect(
          content.getByRole('heading', {
            name: 'Retention policy',
            exact: true,
          }),
        ).toBeInViewport()
        await page.goBack()
      } else {
        await expect(
          content.getByRole('link', { name: 'Edit runtime settings' }),
        ).toBeInViewport()
        await content.getByLabel('Feature status').selectOption('unavailable')
        await expect(
          table.getByText('No features match these filters.'),
        ).toBeVisible()
        await content.getByLabel('Feature status').selectOption('on')
        await row.getByRole('link', { name: 'Change the setting' }).click()
        await expect(content.getByLabel(setting.label)).toBeInViewport()
        await page.goBack()
        await expect(content.getByLabel('Feature status')).toHaveValue('on')
      }
      await expect(search).toHaveValue(entry.match)
      await expect(row).toBeVisible()
    })
  }
})

test.describe('Settings journeys', () => {
  const { enrolmentId, lastSeenAt } =
    ownerReadResponseFixtures.getMDMEnrolment.enrolment
  const enrolmentList = '/devices/enrolment/mdm'
  const enrolmentRecord = `/devices/enrolments/${enrolmentId}?tab=overview`

  async function findFromSetup(page: Page, query: string) {
    await page.goto('/')
    await openConsoleSection(page, 'Settings')
    await expect(page).toHaveURL(`${localOrigin}/settings`)
    const finder = page.getByRole('search', { name: 'Settings', exact: true })
    await finder.getByRole('searchbox', { name: 'Find a setting' }).fill(query)
    await finder.getByRole('button', { name: 'Find', exact: true }).click()
    await expect(page).toHaveURL(
      `${localOrigin}/settings/all?${new URLSearchParams({ q: query })}`,
    )
    return page.locator('#console-content')
  }

  for (const colorScheme of ['light', 'dark'] as const) {
    test.describe(colorScheme, () => {
      test.beforeEach(async ({ page }) => {
        await page.emulateMedia({ colorScheme, reducedMotion: 'reduce' })
        const expiresAt = '2099-01-01T12:00:00Z'
        const reads = new Map<string, unknown>([
          ['/api/v1/dashboard', ownerReadResponseFixtures.getFleetDashboard],
          [
            '/api/v1/settings/runtime',
            { settings: [], features: [], writeAvailable: true },
          ],
        ])
        await page.route('**/*', (route) => {
          const request = route.request()
          const { origin, pathname } = new URL(request.url())
          if (origin !== localOrigin || request.method() !== 'GET')
            return route.abort()
          if (pathname === '/api/v1/session')
            return route.fulfill({
              headers: { 'Set-Cookie': csrfCookie },
              json: {
                ...owner,
                capabilities: roleCapabilities.owner,
                idleExpiresAt: expiresAt,
                absoluteExpiresAt: expiresAt,
              },
            })
          if (reads.has(pathname))
            return route.fulfill({ json: reads.get(pathname) })
          // The shared wire server serves the captured MDM enrolment list and detail.
          return route.continue()
        })
      })

      test('find an MDM-only enrolment and read its device-channel contact', async ({
        page,
      }) => {
        const content = await findFromSetup(page, 'mdm only enrolments')
        await content
          .getByRole('link', { name: 'MDM-only enrolments', exact: true })
          .click()
        await expect(page).toHaveURL(`${localOrigin}${enrolmentList}`)

        const records = content.getByRole('table', {
          name: 'MDM-only device enrolments',
        })
        const device = 'iPhone · SYNTHETIC-SERIAL'
        await records.getByRole('link', { name: device, exact: true }).click()
        await expect(page).toHaveURL(`${localOrigin}${enrolmentRecord}`)
        await expect(
          content.getByRole('heading', { name: device, exact: true }),
        ).toBeVisible()
        const contact = content
          .getByRole('definition')
          .filter({ hasText: 'MDM device channel contact:' })
        await expect(contact.locator('time')).toHaveAttribute(
          'datetime',
          new Date(lastSeenAt).toISOString(),
        )
        await expect(page.locator('html')).toHaveCSS(
          'color-scheme',
          colorScheme,
        )
        await content
          .getByRole('link', { name: 'MDM-only enrolments', exact: true })
          .click()
        await expect(page).toHaveURL(`${localOrigin}${enrolmentList}`)
        await expect(
          records.getByRole('link', { name: device, exact: true }),
        ).toBeVisible()
      })

      test('find the post-enrolment profile import without choosing a delivery target', async ({
        page,
      }) => {
        const content = await findFromSetup(page, 'platform sso enrolled macs')
        const entry = content.getByRole('link', {
          name: 'Platform SSO for enrolled Macs',
          exact: true,
        })
        await entry.click()
        await expect(page).toHaveURL(
          `${localOrigin}/library/configuration/import`,
        )
        await expect(
          content.getByRole('heading', {
            name: 'Import a configuration profile',
            exact: true,
          }),
        ).toBeVisible()
        await content
          .getByRole('button', { name: 'Import profile', exact: true })
          .click()
        const dialog = page.getByRole('dialog', { name: 'Import profile' })
        await expect(
          dialog.getByLabel('Unsigned mobileconfig file'),
        ).toBeEnabled()
        await expect(
          dialog.getByRole('button', { name: 'Save to library' }),
        ).toBeDisabled()
        await expect(page.locator('html')).toHaveCSS(
          'color-scheme',
          colorScheme,
        )

        await dialog
          .getByRole('button', { name: 'Cancel', exact: true })
          .click()
        await page.goBack()
        await expect(
          content.getByRole('searchbox', { name: 'Find a setting' }),
        ).toHaveValue('platform sso enrolled macs')
        await expect(entry).toBeVisible()
      })
    })
  }
})

const redirectTargets = new Map([
  ['patch-report', '/activity/reports?type=title-patch'],
  [
    'mdm-posture-device',
    '/devices/enrolments/11111111-1111-4111-8111-111111111111?tab=compliance',
  ],
  [
    'fleet-device-effective-policy',
    '/devices/11111111-1111-4111-8111-111111111111?tab=configuration#effective-policy',
  ],
  [
    'fleet-device-effective-configuration',
    '/devices/11111111-1111-4111-8111-111111111111?tab=configuration#effective-configuration',
  ],
])

for (const theme of ['light', 'dark'] as const) {
  for (const { id, testPath, navigation, tab } of consoleRoutes) {
    test(`manifest route ${id} in ${theme}`, async ({ page }) => {
      const errors: string[] = []
      page.on('pageerror', (error) => errors.push(error.message))
      await page.emulateMedia({ colorScheme: theme })
      await installRetirementCandidateHandlers(page)
      await page.goto(testPath)
      const target = redirectTargets.get(id)
      if (target) await expect(page).toHaveURL(localOrigin + target)
      else
        await expect(page).toHaveURL(
          (url) => url.origin === localOrigin && url.pathname === testPath,
        )
      const content = page.locator('#console-content')
      await expect(content).toBeVisible()
      await expect(content).toContainText(/\S/u)
      const headings = page.getByRole('heading', { level: 1 })
      if (navigation && tab !== null && target === undefined) {
        const tabs = page.getByRole('navigation', {
          name: `${operatorHome({ id })?.section} navigation`,
        })
        await expect(headings).toHaveCount(1)
        await expect(
          tabs
            .locator(
              'a[aria-current="page"], button.console-navigation__trigger',
            )
            .first(),
        ).toBeVisible()
      } else {
        await expect(headings.last()).toBeVisible()
      }
      await expect(page.locator('html')).toHaveCSS('color-scheme', theme)
      const motion = await page.evaluate(() => {
        const root = getComputedStyle(document.documentElement)
        return ['--press-scale', '--ease-standard'].filter(
          (name) => !root.getPropertyValue(name).trim(),
        )
      })
      expect(motion).toEqual([])
      expect(errors).toEqual([])
    })
  }
}

test('posture results open the matching MDM observation and survive a tab change', async ({
  page,
}) => {
  const { enrolmentId, platform, modelFamily } = postureDeviceFixture.device
  await page.setViewportSize({ width: 1440, height: 900 })
  await installConsole(page)
  const mac = {
    ...mdmDetailFixture,
    enrolment: {
      ...mdmDetailFixture.enrolment,
      enrolmentId,
      platform,
      modelFamily,
      correlation: 'uncorrelated',
    },
    inventory: { status: 'unavailable', items: [] },
    installedApplications: null,
  }
  await installMDMSoftwareFixture(page, [mac])
  await page.route(`**/api/v1/posture/devices/${enrolmentId}*`, (route) =>
    route.fulfill({ json: postureDeviceFixture }),
  )
  const names = [
    'Ops Studio',
    'Field Mac',
    'Field Spare',
    'Offline Mac',
    'Reception iPhone',
    'Loan iPad',
  ]
  const latest = '2026-10-30T11:45:00Z'
  let emptyPosture = false
  await page.route(
    (url) => url.pathname === '/api/v1/posture/devices',
    (route) =>
      route.fulfill({
        json: {
          ...postureFleetFixture,
          complete: emptyPosture,
          counts: emptyPosture
            ? {
                compliant: 0,
                nonCompliant: 0,
                stale: 0,
                unknown: 0,
                evaluationError: 0,
              }
            : postureFleetFixture.counts,
          devices: emptyPosture
            ? []
            : postureFleetFixture.devices.map((device, index) => ({
                ...device,
                deviceName: names[index],
                verdict: {
                  ...device.verdict,
                  lastSeenAt:
                    device.enrolmentId === enrolmentId
                      ? latest
                      : index === 5
                        ? null
                        : device.verdict.lastSeenAt,
                },
              })),
        },
      }),
  )
  await signIn(page)
  await openConsoleSection(page, 'Security')
  await openConsoleTab(page, 'Security', 'Device posture')
  const result = page.locator(
    `a[href^="/compliance/devices/${enrolmentId}?"][href$="#posture-result-storage-encryption"]`,
  )
  await expect(result).toBeVisible()
  const table = page.getByRole('table', { name: 'Devices', exact: true })
  const rows = table.locator('tbody tr')
  await expect(rows).toHaveCount(names.length)
  await page.evaluate(async () => {
    await document.fonts.ready
  })
  const geometry = await rows.evaluateAll((elements) => {
    const frame = elements[0]!.closest('table')!.parentElement!
    const bounds = frame.getBoundingClientRect()
    const visibleTop = Math.max(0, bounds.top)
    const visibleBottom = Math.min(innerHeight, bounds.bottom)
    const inside = elements.filter((element) => {
      const row = element.getBoundingClientRect()
      return row.top >= visibleTop && row.bottom <= visibleBottom
    })
    return {
      width: innerWidth,
      height: innerHeight,
      firstRowTop: elements[0]!.getBoundingClientRect().top,
      lastRowBottom: elements.at(-1)!.getBoundingClientRect().bottom,
      rowsInViewport: inside.length,
      tableOverflow: frame.scrollWidth - frame.clientWidth,
    }
  })
  stdout.write(`posture-density ${JSON.stringify(geometry)}\n`)
  // All six fixture rows fit without scrolling the page or the table.
  expect(geometry.rowsInViewport).toBe(names.length)
  expect(geometry.tableOverflow).toBe(0)

  const search = page.getByRole('searchbox', { name: 'Search devices' })
  await expect(search).toBeVisible()
  const state = page.getByRole('combobox', { name: 'Posture state' })
  await table.getByRole('button', { name: 'Device', exact: true }).click()
  await expect(rows.first()).toContainText('Field Mac')
  await table.getByRole('button', { name: 'Posture', exact: true }).click()
  await expect(rows.first()).toContainText('Ops Studio')
  const seen = table.getByRole('button', { name: 'Last seen', exact: true })
  await seen.click()
  await expect(rows.first()).toContainText('Offline Mac')
  await seen.click()
  await expect(rows.first()).toContainText('Field Mac')
  const lastSeen = rows.first().locator('time')
  await expect(lastSeen).toHaveAttribute(
    'datetime',
    new Date(latest).toISOString(),
  )
  await lastSeen.scrollIntoViewIfNeeded()
  await expect(lastSeen).toBeInViewport({ ratio: 1 })
  await expect(rows.last()).toContainText('Loan iPad')
  await expect(rows.last().getByRole('cell', { name: 'Never' })).toBeVisible()

  await search.fill('  FIELD  ')
  await expect(rows).toHaveCount(2)
  await expect(rows.last()).toContainText('Field Spare')
  await state.selectOption({ label: 'Compliant' })
  await expect(
    table.getByText('No loaded devices match the filters.'),
  ).toBeVisible()
  await page.getByRole('button', { name: 'Clear filters', exact: true }).click()
  await expect(rows).toHaveCount(names.length)
  await search.fill('Field')
  await state.selectOption({ label: 'Non-compliant' })
  await expect(rows).toHaveCount(1)
  await expect(rows.first()).toContainText('Field Mac')
  await expect(
    page.getByText(/search, filters and sort cover only the loaded devices/i),
  ).toBeVisible()
  await rows
    .first()
    .getByRole('button', { name: /Details for Field Mac/u })
    .click()
  const details = page.getByRole('dialog', { name: 'Posture details for Mac' })
  await expect(details).toBeVisible()
  await expect(
    details.getByText('Non-compliant', { exact: true }),
  ).toBeVisible()
  await details
    .getByRole('button', { name: 'Close Posture details for Mac' })
    .click()
  await expect(details).toHaveCount(0)
  await expect(rows).toHaveCount(1)
  const origin = page.url()
  await result.click()
  await expect(
    page.locator('#posture-result-storage-encryption'),
  ).toContainText('MDM security query reported off')
  await expect(
    page.locator('#posture-result-storage-encryption'),
  ).toContainText('MDM channel')
  await page
    .getByRole('navigation', { name: 'Device record tabs' })
    .getByRole('link', { name: 'Inventory' })
    .click()
  await expect(page.locator('header.device-record__summary')).toContainText(
    'Observation unavailable',
  )
  await page.getByRole('link', { name: 'Back to results' }).click()
  await expect(page).toHaveURL(origin)
  await expect(search).toHaveValue('Field')
  await expect(state).toHaveValue('non-compliant')
  await expect(
    table.getByRole('columnheader', { name: 'Last seen', exact: true }),
  ).toHaveAttribute('aria-sort', 'descending')
  await expect(rows).toHaveCount(1)
  await expect(result).toBeVisible()

  const fleetAPI = '**/api/v1/posture/devices'
  await page.route(
    fleetAPI,
    (route) => route.fulfill({ status: 503, json: {} }),
    { times: 1 },
  )
  await page.getByRole('button', { name: 'Refresh', exact: true }).click()
  const stale = page.getByText(
    /showing device posture from the last successful read/iu,
  )
  await expect(stale).toBeVisible()
  await expect(result).toBeVisible()
  await expect(search).toHaveValue('Field')
  const retry = page.getByRole('button', { name: 'Try again', exact: true })
  await retry.click()
  await expect(stale).toHaveCount(0)
  await expect(result).toBeVisible()

  const pending = page.getByRole('status', { name: 'Loading device posture' })
  const empty = table.getByText(
    'No MDM device with a posture policy is enrolled.',
  )
  await failReadOnReload(page, fleetAPI, async () => {
    await expect(pending).toBeVisible()
    await expect(search).toHaveValue('Field')
    await expect(state).toHaveValue('non-compliant')
    await expect(table).toHaveCount(0)
  })
  await expect(
    page.getByText('Device posture could not be loaded.'),
  ).toBeVisible()
  await expect(pending).toHaveCount(0)
  await expect(table).toHaveCount(0)
  await expect(empty).toHaveCount(0)
  await retry.click()
  await expect(result).toBeVisible()
  await expect(search).toHaveValue('Field')
  await expect(state).toHaveValue('non-compliant')
  await expect(rows).toHaveCount(1)

  emptyPosture = true
  await page.reload()
  await expect(empty).toBeVisible()
  await expect(retry).toHaveCount(0)
})

test('Mac inventory shows the reported Command Line Tools evidence', async ({
  page,
}) => {
  const legacy = ownerReadResponseFixtures.getDeviceFacts
  const { path, version } = macDeviceFactsV4.commandLineTools
  const installed = `Installed · Receipt version ${version} · ${path}`
  const v4 = { ...macDeviceFactsV4, collectedAt: legacy.collectedAt }
  let facts: object = v4
  let status = 200
  await installConsole(page)
  await page.route(`**/api/v1/devices/${device.id}/facts`, (route) => {
    expect(route.request().method()).toBe('GET')
    return route.fulfill({
      status,
      json: status === 200 ? { ...legacy, facts } : {},
    })
  })
  await signIn(page)
  await openDeviceRecord(page)
  const tabs = page.getByRole('navigation', { name: 'Device record tabs' })
  const inventory = tabs.getByRole('link', { name: 'Inventory', exact: true })
  await inventory.click()
  await expect(page).toHaveURL(/\?tab=inventory$/u)
  await expect(
    page.getByText('/opt/homebrew present · /usr/local present', {
      exact: true,
    }),
  ).toBeVisible()
  const tools = page.locator('dt:text-is("Command Line Tools") + dd')
  await expect(
    tools,
    'Mac inventory should show reported Command Line Tools',
  ).toHaveText(installed)

  const refresh = page.getByRole('button', { name: 'Refresh facts' })
  status = 503
  await refresh.click()
  const partial = page.getByText('Refresh is partial', { exact: true })
  await expect(partial).toBeVisible()
  await expect(tools).toHaveText(installed)
  await expect(page.getByText(/^Collected /u).locator('time')).toHaveAttribute(
    'datetime',
    new Date(legacy.collectedAt).toISOString(),
  )

  status = 200
  await page.getByRole('button', { name: 'Try again', exact: true }).click()
  await expect(partial).toHaveCount(0)
  for (const [observation, expected] of [
    [
      { state: 'installed', version: null, path },
      `Installed · Version unavailable · ${path}`,
    ],
    [{ state: 'not-installed', version: null, path: null }, 'Not installed'],
    [{ state: 'incomplete', version: null, path: null }, 'Incomplete'],
    [{ state: 'undetermined', version: null, path: null }, 'Undetermined'],
  ] as const) {
    facts = { ...v4, commandLineTools: observation }
    await refresh.click()
    await expect(tools).toHaveText(expected)
  }

  facts = legacy.facts
  await refresh.click()
  await expect(tools).toHaveText('Not collected')
  await expect(page.getByText('26.0 (25A100)', { exact: true })).toBeVisible()

  status = 404
  await refresh.click()
  await expect(
    page.getByText('This device has not reported facts yet.'),
  ).toBeVisible()
  await expect(tools).toHaveCount(0)

  status = 503
  await tabs.getByRole('link', { name: 'Overview', exact: true }).click()
  await inventory.click()
  await expect(
    page.getByText('The device facts could not be loaded', { exact: true }),
  ).toBeVisible()
  await expect(tools).toHaveCount(0)
})

test('profile deployment results survive a device evidence round trip', async ({
  page,
}) => {
  const profile = libraryFixture.items.find(
    ({ name }) => name === 'Legacy VPN',
  )!
  const { enrolmentId, modelFamily, platform } = reportedMDM.enrolment
  const receipt = {
    id: '10101010-1010-4010-8010-101010101010',
    profileId: profile.revisionId,
    profileIdentifier: profile.identifier,
    profileUuid: '20202020-2020-4020-8020-202020202020',
    displayName: profile.name,
    commandUuid: '30303030-3030-4030-8030-303030303030',
    source: 'raw_upload',
    payloadTypes: profile.payloadTypes,
    requestedAt: '2026-10-12T06:00:00.000Z',
    sentAt: '2026-10-12T07:00:00.000Z',
    state: 'acknowledged',
    status: 'Acknowledged',
    resultReceivedAt: '2026-10-12T08:00:00.000Z',
  }
  await installConsole(page)
  await installMDMSoftwareFixture(page, [reportedMDM])
  await page.route('**/api/v1/mdm/builder/library*', (route) =>
    route.fulfill({ json: { ...libraryFixture, items: [profile] } }),
  )
  await page.route(
    `**/api/v1/mdm/profile-targets/${profile.revisionId}*`,
    (route) =>
      route.fulfill({
        json: {
          profileId: profile.revisionId,
          profileIdentifier: profile.identifier,
          readAt: activationAt,
          items: [
            {
              enrolmentId,
              modelFamily,
              platform,
              deviceName: null,
              deliveryId: receipt.id,
              revisionId: receipt.profileId,
              requestedAt: receipt.requestedAt,
              sentAt: receipt.sentAt,
              queueState: receipt.state,
              resultStatus: receipt.status,
              resultReceivedAt: receipt.resultReceivedAt,
              transitionState: null,
            },
          ],
          nextCursor: null,
        },
      }),
  )
  await page.route(
    `**/api/v1/mdm/profiles/enrolments/${enrolmentId}`,
    (route) => route.fulfill({ json: { deliveries: [receipt] } }),
  )
  await signIn(page)
  await openConsoleSection(page, 'Configuration')
  await page
    .getByRole('link', { name: 'Delivery evidence for Legacy VPN' })
    .click()
  const targets = page.getByRole('table', {
    name: 'Devices this profile was delivered to',
  })
  await targets.getByRole('button', { name: 'View receipts' }).click()
  await expect(page.getByLabel('MDM enrolment ID')).toHaveValue(enrolmentId)
  await expect(page).toHaveURL(new RegExp(`[?]enrolment=${enrolmentId}$`, 'u'))
  const origin = page.url()
  const result = targets.getByRole('cell', { name: /Acknowledged/u })
  await expect(result.locator('time')).toHaveAttribute(
    'datetime',
    receipt.resultReceivedAt,
  )
  await targets
    .getByRole('link', { name: modelFamily ?? platform ?? 'MDM enrolment' })
    .click()
  await expect(
    page.getByRole('heading', { name: 'Profile delivery', exact: true }),
  ).toBeVisible()
  await expect(page.locator('header.device-record__summary')).toContainText(
    'MDM device channel contact',
  )
  await page
    .getByRole('navigation', { name: 'Device record tabs' })
    .getByRole('link', { name: 'Inventory' })
    .click()
  expect(new URL(page.url()).pathname).toBe(
    `/devices/enrolments/${enrolmentId}`,
  )
  await page.getByRole('link', { name: 'Back to results' }).click()
  await expect(page).toHaveURL(origin)
  await expect(result).toBeVisible()
  await expect(page.getByLabel('MDM enrolment ID')).toHaveValue(enrolmentId)
  await expect(
    page.getByRole('table', { name: 'Profile delivery receipts' }),
  ).toContainText(receipt.status)
})

test('task navigation opens the ten regular jobs in two clicks and reveals a direct bookmark', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1280, height: 800 })
  await installConsole(page, { signedInOwner: true })
  await page.goto('/software/homebrew-settings?source=bookmark#settings')
  const rail = page.getByRole('navigation', { name: 'Sections', exact: true })
  const current = rail.getByRole('link', {
    name: 'Homebrew settings',
    exact: true,
  })
  await expect(current).toHaveAttribute('aria-current', 'page')
  await expect(current).toBeInViewport({ ratio: 1 })
  await expect(
    rail.getByRole('link', { name: 'Requests', exact: true }),
  ).toBeInViewport({ ratio: 1 })
  await expect(page).toHaveURL(
    /\/software\/homebrew-settings\?source=bookmark#settings$/u,
  )
  expect(
    await rail
      .locator('.console-navigation__tabs')
      .evaluate((node) => node.scrollHeight <= node.clientHeight + 1),
  ).toBe(true)
  for (const [section, task, path] of [
    ['Devices', 'All devices', '/devices'],
    ['Configuration', 'Scripts and checks', '/library/scripts'],
    [
      'Activity',
      'Failed operations',
      '/activity?state=completed-with-failures',
    ],
    ['Software', 'Requests', '/software/requests'],
    ['Security', 'Vulnerabilities', '/software/vulnerabilities'],
    ['Devices', 'Add devices', '/devices/enrolment'],
    ['Configuration', 'Profiles and declarations', '/library'],
    ['Security', 'OS updates', '/compliance/os-updates'],
    ['Activity', 'Audit log', '/activity/audit-export'],
    ['Settings', 'Push certificate', '/settings/mdm-onboarding'],
  ] as const) {
    await rail.getByRole('link', { name: section, exact: true }).click()
    const link = rail.getByRole('link', { name: task, exact: true })
    await expect(link).toBeInViewport({ ratio: 1 })
    await link.click()
    await expect(page).toHaveURL(localOrigin + path)
  }
})

test('the longest software navigation keeps every section accessible on a laptop', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1280, height: 720 })
  await installConsole(page, { signedInOwner: true })
  await page.goto('/software')
  const nav = page.getByRole('navigation', { name: 'Sections', exact: true })
  const active = nav.getByRole('link', { name: 'Installed', exact: true })
  const last = nav.getByRole('link', { name: 'Homebrew settings', exact: true })
  await expect(active).toHaveAttribute('aria-current', 'page')
  await nav.getByRole('button', { name: 'Rules pages' }).click()
  await expect(last).toHaveCount(1)
  for (const label of ['Home', 'Activity', 'Settings']) {
    await expect(
      nav.getByRole('link', { name: label, exact: true }),
    ).toBeInViewport({ ratio: 1 })
  }
  await last.focus()
  await expect(last).toBeInViewport({ ratio: 1 })
  await expect(
    nav.getByRole('link', { name: 'Home', exact: true }),
  ).toBeInViewport({ ratio: 1 })
  await expect(
    page.locator('#console-session-panel .session-menu__summary'),
  ).toBeInViewport({
    ratio: 0.99,
  })
})

test('the side rail changes section without reloading the console', async ({
  page,
}) => {
  await installConsole(page)
  await signIn(page)
  const rail = page.getByRole('complementary').getByRole('navigation')
  const sameDocument = () =>
    page.evaluate(() => 'railMarker' in window && window.railMarker === true)
  await page.evaluate(() => Object.assign(window, { railMarker: true }))

  const devices = rail.getByRole('link', { name: 'Devices', exact: true })
  await devices.click()
  await expect(page).toHaveURL(/\/devices$/u)
  await expect(page.getByRole('table', { name: 'All devices' })).toBeVisible()
  await expect(devices).toHaveAttribute('aria-current', 'page')
  expect(await sameDocument(), 'the section link reloaded the console').toBe(
    true,
  )

  const stale = rail.getByRole('link', { name: 'Stale devices', exact: true })
  await stale.click()
  await expect(page).toHaveURL(/\/devices\?liveness=stale$/u)
  await expect(page.getByText('Liveness: Stale')).toBeVisible()
  await expect(stale).toHaveAttribute('aria-current', 'page')
  expect(await sameDocument(), 'the saved view reloaded the console').toBe(true)

  // A modified click stays the browser's, so the link can open a new tab. Read
  // what the console did with it, then stop it here instead of opening one.
  const kept = await rail
    .getByRole('link', { name: 'Configuration', exact: true })
    .evaluate((link) => {
      let untouched = false
      window.addEventListener(
        'click',
        (event) => {
          untouched = !event.defaultPrevented
          event.preventDefault()
        },
        { once: true },
      )
      link.dispatchEvent(
        new MouseEvent('click', {
          bubbles: true,
          cancelable: true,
          ctrlKey: true,
        }),
      )
      return untouched
    })
  expect(kept, 'the console took over a modified click').toBe(true)
  await expect(page).toHaveURL(/\/devices\?liveness=stale$/u)
})

test('the device list and its columns menu stay on a narrow screen', async ({
  page,
}) => {
  await installConsole(page)
  await signIn(page)
  await page.setViewportSize({ width: 375, height: 812 })
  await page.goto('/devices')
  await expect(page.getByRole('table', { name: 'All devices' })).toBeVisible()
  const sideways = () =>
    page.locator('main').evaluate((main) => main.scrollWidth - main.clientWidth)
  expect(await sideways()).toBe(0)

  await page
    .locator('#console-content summary')
    .filter({ hasText: /^Columns$/u })
    .click()
  const menu = await page.locator('.fleet-column-picker__menu').boundingBox()
  expect(menu!.x).toBeGreaterThanOrEqual(0)
  expect(menu!.x + menu!.width).toBeLessThanOrEqual(375)
})

test('Secrets sets and rotates a device value and deletes only the confirmed row', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const path = '/api/v1/endpoint-secrets'
  const selected = {
    id: '44444444-4444-4444-8444-444444444444',
    revisionId: '55555555-5555-4555-8555-555555555555',
    displayName: 'Training marker',
    environmentVariableName: 'TRAINING_MARKER',
    targets: { endpointIds: [device.id], groupIds: [] },
    createdAt: activationAt,
    rotatedAt: null,
    deletedAt: null,
  }
  const other = {
    ...selected,
    id: '66666666-6666-4666-8666-666666666666',
    revisionId: '88888888-8888-4888-8888-888888888888',
    displayName: 'Other marker',
    environmentVariableName: 'OTHER_MARKER',
  }
  const initial = crypto.randomUUID()
  const replacement = crypto.randomUUID()
  const writes: string[] = []
  const rotated = {
    ...selected,
    revisionId: '77777777-7777-4777-8777-777777777777',
    rotatedAt: activationAt,
  }
  let items: unknown[] = [other]
  await page.route(`**${path}`, (route) => {
    const request = route.request()
    if (request.method() === 'GET') return route.fulfill({ json: { items } })
    expect(request.method()).toBe('POST')
    const { value, ...metadata } = request.postDataJSON()
    expect(value === initial).toBe(true)
    expect(metadata).toEqual({
      displayName: selected.displayName,
      environmentVariableName: selected.environmentVariableName,
      targets: selected.targets,
    })
    items = [other, selected]
    writes.push(path)
    return route.fulfill({ status: 201, json: selected })
  })
  await page.route(`**${path}/${selected.id}/rotate`, (route) => {
    const request = route.request()
    expect(request.method()).toBe('POST')
    const { value, ...extra } = request.postDataJSON()
    expect(value === replacement).toBe(true)
    expect(extra).toEqual({})
    writes.push(new URL(request.url()).pathname)
    items = [other, rotated]
    return route.fulfill({ json: rotated })
  })
  await page.route(`**${path}/*`, (route) => {
    const request = route.request()
    expect(request.method()).toBe('DELETE')
    expect(request.postData()).toBeNull()
    writes.push(new URL(request.url()).pathname)
    items = [other, { ...rotated, deletedAt: activationAt }]
    return route.fulfill({ status: 204 })
  })
  await page.goto('/')
  await openConsoleTab(page, 'Settings', 'Secrets')
  await page.getByRole('button', { name: 'Set secret', exact: true }).click()
  const create = page.getByRole('dialog', { name: 'Set secret' })
  await create.getByLabel('Display name').fill(selected.displayName)
  await create
    .getByLabel('Environment variable')
    .fill(selected.environmentVariableName)
  await create.getByLabel('Value', { exact: true }).fill(initial)
  const devices = create.getByRole('group', { name: 'Target devices' })
  await devices.getByText('Paste identifiers').click()
  await devices.getByRole('textbox').fill(device.id)
  await devices.getByRole('button', { name: 'Validate and add' }).click()
  await expect(create.getByText(/has no automatic expiry/u)).toBeVisible()
  const scope = create.locator('[aria-label="Device secret scope"]')
  await expect(scope.getByText('Direct device targets')).toBeVisible()
  await expect(scope.locator('dd').first()).toHaveText('1')
  await expect(create.getByLabel('Value', { exact: true })).toHaveAttribute(
    'type',
    'password',
  )
  await create.getByRole('button', { name: 'Set secret', exact: true }).click()
  const row = page.getByRole('row').filter({ hasText: selected.displayName })
  await row.getByRole('button', { name: 'Rotate', exact: true }).click()
  const rotate = page.getByRole('dialog', { name: 'Rotate secret' })
  await rotate.getByLabel('New value').fill(replacement)
  await rotate
    .getByRole('button', { name: 'Rotate secret', exact: true })
    .click()
  await expect(rotate).toHaveCount(0)
  await row.getByRole('button', { name: 'Delete', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Delete secret?' })
  const confirm = dialog.getByRole('button', {
    name: 'Delete secret',
    exact: true,
  })
  await dialog.getByRole('textbox').fill(other.displayName)
  await expect(confirm).toBeDisabled()
  await dialog.getByRole('textbox').fill(selected.displayName)
  expect(writes).toEqual([path, `${path}/${selected.id}/rotate`])
  await confirm.click()
  await expect(row).toContainText('Secret: deleted')
  expect(writes).toEqual([
    path,
    `${path}/${selected.id}/rotate`,
    `${path}/${selected.id}`,
  ])
  await expect(
    page
      .getByRole('row')
      .filter({ hasText: other.displayName })
      .getByRole('button', { name: 'Delete', exact: true }),
  ).toBeEnabled()
})

test('Policy signing key changes the epoch confirmed by the owner', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const path = '/api/v1/policy/signing-key'
  const writes: unknown[] = []
  await page.route(`**${path}`, (route) =>
    route.fulfill({
      json: {
        format: 'brewmdm.policy-signing-key.v1',
        macsAbleToMove: 0,
        keys: [
          {
            epoch: writes.length ? 8 : 7,
            fingerprint: (writes.length ? 'c' : 'a').repeat(64),
            state: 'active',
            createdAt: activationAt,
            opens: true,
            macs: 0,
          },
        ],
      },
    }),
  )
  await page.route(`**${path}/change`, (route) => {
    expect(route.request().method()).toBe('POST')
    writes.push(route.request().postDataJSON())
    return route.fulfill({ json: {} })
  })
  await page.goto('/settings/policy-signing-key')
  const change = page.getByRole('button', { name: 'Change key', exact: true })
  await change.click()
  const dialog = page.getByRole('dialog', {
    name: 'Change the policy signing key',
  })
  await expect(dialog).toContainText('epoch 7')
  await dialog.getByRole('button', { name: 'Cancel' }).click()
  await change.click()
  expect(writes).toEqual([])
  await dialog.getByRole('button', { name: 'Change key' }).click()
  await expect(
    page.getByText('New devices now get the new key. Take a backup now.'),
  ).toBeVisible()
  expect(writes).toEqual([{ epoch: 7 }])
  await change.click()
  await expect(dialog).toContainText('epoch 8')
})

function retentionFixture() {
  return {
    revision: 3,
    updatedAt: activationAt,
    items: [
      'raw-inventory-evidence',
      'command-output',
      'normalized-inventory-history',
      'audit-events',
      'transient-auth-device-state',
      'operation-delivery-attempts',
      'operations',
      'command-analytics',
      'endpoint-log-diagnostic',
      'endpoint-log-audit',
    ].map((name) => ({
      class: name,
      displayName: name.replaceAll('-', ' '),
      retentionDays: name === 'audit-events' ? 365 : 30,
      minimumDays: name === 'audit-events' ? 365 : 1,
      maximumDays: 36500,
      auditFloorDays: name === 'audit-events' ? 365 : 0,
      unboundedAllowed: true,
    })),
  }
}

test('Governance saves class windows and maintenance cadence against their own revisions', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const writes: unknown[] = []
  const policy = retentionFixture()
  const runtime = ownerReadResponseFixtures.getRetentionPolicy.policy
  await page.route('**/api/v1/governance/retention-policy', (route) => {
    const request = route.request()
    if (request.method() === 'GET')
      return route.fulfill({ json: { policy, writeAvailable: true } })
    expect(request.method()).toBe('PUT')
    writes.push(request.postDataJSON())
    return route.fulfill({
      json: {
        policy: {
          ...policy,
          revision: 4,
          items: policy.items.map((item) =>
            item.class === 'raw-inventory-evidence'
              ? { ...item, retentionDays: 45 }
              : item,
          ),
        },
      },
    })
  })
  await page.route('**/api/v1/retention/policy', (route) => {
    const request = route.request()
    if (request.method() === 'GET')
      return route.fulfill({ json: { policy: runtime } })
    expect(request.method()).toBe('POST')
    writes.push(request.postDataJSON())
    return route.fulfill({
      json: {
        status: 'updated',
        policy: {
          ...runtime,
          revision: runtime.revision + 1,
          maintenanceCadenceSeconds: 7200,
        },
      },
    })
  })
  await page.goto('/')
  await openConsoleTab(page, 'Settings', 'Governance')
  const days = page.getByLabel('raw inventory evidence retention days')
  const cadence = page
    .getByRole('group', { name: 'Maintenance cadence' })
    .getByLabel('Duration amount')
  await days.fill('45')
  await cadence.fill('7200')
  const reason = 'Longer inventory evidence window'
  await page.getByLabel('Change reason').fill(reason)
  const save = page.getByRole('button', { name: 'Save retention changes' })
  expect(writes).toEqual([])
  await save.click()
  await expect(
    page.getByText(/Saved the selected retention changes/u),
  ).toBeVisible()
  expect(writes).toEqual([
    {
      expectedRevision: 3,
      reason,
      confirmShortening: false,
      changes: { 'raw-inventory-evidence': 45 },
    },
    {
      expectedRevision: runtime.revision,
      rawEvidenceRetentionDays: runtime.rawEvidenceRetentionDays,
      historyRetentionDays: runtime.historyRetentionDays,
      maintenanceCadenceSeconds: 7200,
      maintenanceBatchSize: runtime.maintenanceBatchSize,
    },
  ])
  await expect(days).toHaveValue('45')
  await expect(cadence).toHaveValue('7200')
  await expect(save).toBeDisabled()
})

test('Agent releases confirms promotion and then halts the same release', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const path = `/api/v1/endpoint-update/releases/${candidateReleaseId}`
  const writes: string[] = []
  const ring = (state: string) => ({
    state,
    counts: { assigned: 1, staged: 0, applied: 1, failed: 0 },
    failureRatio: { basisPoints: 0, limitBasisPoints: 1000, denominator: 1 },
    terminalFailureCauses: [],
    lastRefusalCauses: [],
    stuckCount: 0,
  })
  const release = {
    id: candidateReleaseId,
    version: '1.2.3',
    endpointUpdateVariant: 'production',
    createdAt: activationAt,
  }
  let states = { canary: 'active', early: 'pending', broad: 'pending' }
  await page.route(`**${path}`, (route) =>
    route.fulfill({
      json: {
        release: {
          ...release,
          state: states.early === 'halted' ? 'halted' : 'active',
          rings: {
            canary: ring(states.canary),
            early: ring(states.early),
            broad: ring(states.broad),
          },
          transitionHistory: [],
        },
      },
    }),
  )
  await page.route(`**${path}/*`, (route) => {
    const request = route.request()
    expect(request.method()).toBe('POST')
    expect(request.postDataJSON()).toEqual({})
    const action = new URL(request.url()).pathname
    writes.push(action)
    states = action.endsWith('/promote')
      ? { canary: 'complete', early: 'active', broad: 'pending' }
      : { canary: 'complete', early: 'halted', broad: 'halted' }
    return route.fulfill({
      json: {
        release: {
          id: release.id,
          version: release.version,
          endpointUpdateVariant: release.endpointUpdateVariant,
          rings: states,
        },
      },
    })
  })
  await page.goto(`/activity/releases/${release.id}`)
  const confirm = async (name: string, count: number) => {
    await page.getByRole('button', { name, exact: true }).click()
    const dialog = page.getByRole('dialog', { name })
    await expect(dialog).toContainText(release.version)
    expect(writes).toHaveLength(count)
    await dialog.getByRole('button', { name, exact: true }).click()
  }
  await confirm('Promote release', 0)
  await expect(
    page.getByText('Release state now matches the requested promotion.'),
  ).toBeVisible()
  await confirm('Halt release', 1)
  await expect(page.getByText('Release is now halted.')).toBeVisible()
  expect(writes).toEqual([`${path}/promote`, `${path}/halt`])
  await expect(
    page.getByRole('button', { name: 'Promote release' }),
  ).toHaveCount(0)
})

test('the agent overview leaves enrolment and effective configuration bundles for their tabs', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const { enrolmentId } = mdmDetailFixture.enrolment
  await page.route(`**/api/v1/devices/${device.id}`, (route) =>
    route.fulfill({
      json: {
        ...ownerReadResponseFixtures.getDevice,
        mdmEnrolment: { status: 'enrolled', supervised: true, enrolmentId },
      },
    }),
  )
  await page.route(`**/api/v1/mdm/enrolments/${enrolmentId}`, (route) =>
    route.fulfill({ json: mdmDetailFixture }),
  )
  const scripts: string[] = []
  page.on('request', (request) => {
    const path = new URL(request.url()).pathname
    if (
      /^\/assets\/(MDMEnrolmentDetailPage|EffectiveConfigurationPage)-.*\.js$/u.test(
        path,
      )
    )
      scripts.push(path)
  })
  await page.goto('/')
  await openDeviceRecord(page)
  expect(scripts).toEqual([])
  const tabs = page.getByRole('navigation', { name: 'Device record tabs' })
  await tabs.getByRole('link', { name: 'Inventory', exact: true }).click()
  await expect(
    page.getByRole('heading', { name: 'MDM inventory', exact: true }),
  ).toBeVisible()
  await tabs.getByRole('link', { name: 'Configuration', exact: true }).click()
  await page
    .getByRole('link', { name: 'Effective settings', exact: true })
    .click()
  await expect(page.locator('#effective-configuration')).toBeVisible()
})

test('the Configuration tab renders value-free sources, overlaps and read failures', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const { enrolmentId } = mdmDetailFixture.enrolment
  const record = `/devices/enrolments/${enrolmentId}`
  const api = `/api/v1/mdm/enrolments/${enrolmentId}`
  await page.route(`**${api}`, (route) =>
    route.fulfill({ json: mdmDetailFixture }),
  )
  // No catalogue titles: unknown Apple types fall back to their identifiers.
  await page.route('**/api/v1/mdm/builder/types', (route) =>
    route.fulfill({ status: 404 }),
  )
  const initial = { ...configurationFixture, enrolmentId }
  let configuration: object | null = initial
  let releaseInitialRead!: () => void
  const initialRead = new Promise<void>((resolve) => {
    releaseInitialRead = resolve
  })
  await page.route(`**${api}/configuration`, async (route) => {
    await initialRead
    return configuration === null
      ? route.fulfill({ status: 503 })
      : route.fulfill({ json: configuration })
  })
  await page.goto(record)
  const tab = page
    .getByRole('navigation', { name: 'Device record tabs' })
    .getByRole('link', { name: 'Configuration', exact: true })
  await expect(tab).toHaveAttribute('href', `${record}?tab=configuration`)
  const section = page.getByRole('region', {
    name: 'Effective configuration',
    exact: true,
  })
  try {
    await tab.click()
    await page
      .getByRole('link', { name: 'Effective settings', exact: true })
      .click()
    await expect(
      section.getByRole('heading', {
        name: 'Effective configuration',
        exact: true,
      }),
    ).toBeVisible()
    await expect(
      section.getByRole('status', { name: 'Loading effective configuration' }),
    ).toBeVisible()
  } finally {
    releaseInitialRead()
  }
  const sources = section.getByRole('table', {
    name: 'Effective configuration sources',
  })
  await expect(
    sources.getByRole('columnheader', { name: 'Source assignment' }),
  ).toBeVisible()
  await expect(sources).toContainText('Direct login window')
  await expect(sources).toContainText('Cohort')
  await expect(sources).toContainText('Passcode baseline')
  await expect(sources).toContainText(
    'com.apple.configuration.passcode.settings',
  )
  await expect(sources).toContainText('com.apple.loginwindow')
  await expect(sources).toContainText('00000000-0000-4000-8000-0000000000b3')
  await expect(sources).not.toContainText('not reported')
  await expect(section).toContainText(
    '0 FAIL, 1 WARN, 1 OK of 4 recorded sources',
  )
  await expect(section).toContainText('2 with no reported state')
  await expect(section).not.toContainText(/payload|secret/iu)
  const overlaps = section
    .getByRole('region', {
      name: 'Overlapping settings',
      exact: true,
    })
    .filter({
      has: page.getByRole('heading', {
        name: 'Overlapping settings',
        exact: true,
      }),
    })
  await expect(sources).toContainText('overlapping setting: MinimumLength')
  await expect(overlaps).toContainText(
    '1 setting is set by more than one assigned',
  )
  await expect(overlaps).toContainText('no assignment was refused')
  await expect(overlaps).toContainText(
    'com.apple.mobiledevice.passwordpolicy minLength',
  )

  const source = initial.conflicts[0]!.claimants[0]!
  const refresh = section.getByRole('button', { name: 'Refresh evidence' })
  configuration = {
    ...initial,
    intents: [{ ...initial.intents[0], desired: 'absent' }],
    withheld: [{ ...initial.withheld[0], key: 'filevault', kind: 'grant' }],
    conflicts: [
      {
        key: `pppc/SystemPolicyDownloadsFolder/bundleID/com.example.app/${'a'.repeat(64)}`,
        claimants: [
          { ...source, assignmentId: 'first-import', revision: 2 },
          { ...source, assignmentId: 'second-import', revision: 5 },
        ],
      },
    ],
    settingOverlaps: [],
  }
  await refresh.click()
  await expect(sources).toContainText('Removal requested')
  await expect(sources).toContainText(/filevault/iu)
  await expect(sources).toContainText(/withheld grant/iu)
  const conflict = section.getByRole('region', {
    name: 'Profile layer conflicts',
  })
  await expect(conflict).toContainText(
    /profile layer conflict blocked this evaluation/iu,
  )
  await expect(conflict).toContainText('SystemPolicyDownloadsFolder')
  await expect(conflict).toContainText(/first-import.*revision 2/u)
  await expect(conflict).toContainText(/second-import.*revision 5/u)
  await expect(section).toContainText('Accepted generation 7')
  await expect(overlaps).toContainText(
    'No setting is set by more than one assigned',
  )
  await expect(sources).not.toContainText('overlapping setting:')

  configuration = {
    ...initial,
    evaluation: { ...initial.evaluation, status: 'selected' },
    conflicts: [],
    withheld: [],
    settingOverlaps: [],
    singleCopyClashes: [
      {
        payloadType: 'com.apple.notificationsettings',
        sources: [
          {
            kind: 'profile',
            id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
            identifier: 'com.example.notifications.one',
            name: 'Kiosk notifications',
          },
          {
            kind: 'profile',
            id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
            identifier: 'com.example.notifications.two',
            name: null,
          },
        ],
      },
    ],
  }
  await refresh.click()
  await expect(section).toContainText('evaluation or delivery work is pending')
  await expect(section).not.toContainText(
    /first-import|second-import|layer conflict/iu,
  )
  await expect(overlaps).toContainText(
    'Kiosk notifications and com.example.notifications.two each carry the com.apple.notificationsettings payload. An iPhone or iPad takes only one, so only one of these profiles can install. Put both in one profile.',
  )
  await expect(overlaps).not.toContainText('No setting is set by more than one')

  configuration = null
  await refresh.click()
  await expect(section.getByRole('alert')).toContainText('could not be loaded')
  await expect(section).not.toContainText(/payload|secret/iu)
  await expect(sources).toHaveCount(0)
})

test('the Configuration tab explains when there is no persisted MDM device channel', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  await page.route(`**/api/v1/devices/${device.id}/mdm`, (route) =>
    route.fulfill({ status: 404 }),
  )
  await page.goto('/')
  await openDeviceRecord(page)
  await page
    .getByRole('navigation', { name: 'Device record tabs' })
    .getByRole('link', { name: 'Configuration', exact: true })
    .click()
  await page
    .getByRole('link', { name: 'Effective settings', exact: true })
    .click()
  await expect(
    page.getByRole('region', { name: 'Effective configuration', exact: true }),
  ).toContainText(
    'Effective configuration is unavailable: this device has no persisted MDM device channel.',
  )
})

test('Groups waits for New group before reading the roster and retains the draft on reopen', async ({
  page,
}) => {
  await installRetirementCandidateHandlers(page)
  const reads: string[] = []
  page.on('request', (request) => {
    const { pathname } = new URL(request.url())
    if (pathname === '/api/v1/devices' || pathname === '/api/v1/mdm/enrolments')
      reads.push(pathname)
  })
  await page.goto('/devices/groups')
  await expect(
    page.getByRole('link', { name: 'Canary endpoints', exact: true }),
  ).toBeVisible()
  await expect(page.locator('#device-group-endpoints-search')).toHaveCount(0)
  expect(reads).toEqual([])
  const create = page.getByRole('button', { name: 'New group', exact: true })
  await create.click()
  const member = page.getByRole('checkbox', {
    name: 'Select Lab Mac',
    exact: true,
  })
  await member.check()
  expect(reads).toContain('/api/v1/devices')
  await page.getByRole('button', { name: 'Close New group' }).click()
  await create.click()
  await expect(member).toBeChecked()
})

test.describe('paged fleet lists', () => {
  const groups = Array.from({ length: 400 }, (_, i) => ({
    id: `22222222-2222-4222-8222-${String(i).padStart(12, '0')}`,
    name: `Team ${String(i).padStart(3, '0')}`,
    kind: 'static',
    description: null,
    ownership: null,
    currentRevision: 1,
    memberCount: 1,
    endpointCount: 1,
    createdAt: activationAt,
    updatedAt: activationAt,
  }))

  async function installGroups(page: Page) {
    await installRetirementCandidateHandlers(page)
    const revisions: string[] = []
    await page.route('**/api/v1/device-groups*', (route) => {
      const query = new URL(route.request().url()).searchParams
      if (query.has('search')) return route.fulfill({ status: 503 })
      const start = Number(query.get('cursor'))
      const end = start + 50
      return route.fulfill({
        json: {
          items: groups.slice(start, end),
          nextCursor: end < groups.length ? String(end) : null,
        },
      })
    })
    await page.route('**/api/v1/device-groups/*/revisions/1', (route) => {
      const groupId = new URL(route.request().url()).pathname.split('/').at(-3)!
      revisions.push(groupId)
      const group = groups.find((item) => item.id === groupId)!
      return route.fulfill({
        json: {
          revision: {
            groupId,
            name: group.name,
            revision: 1,
            description: null,
            membershipDigest: 'a'.repeat(43),
            endpointIds: [device.id],
            mdmMembers: [],
            createdByUserId: owner.userId,
            createdAt: activationAt,
          },
        },
      })
    })
    return revisions
  }

  test('a failed group search cannot export or extend the previous list', async ({
    page,
  }) => {
    await installGroups(page)
    await page.goto('/devices/groups')
    const csv = page.getByRole('button', {
      name: 'Download visible groups CSV',
    })
    await expect(csv).toBeEnabled()
    await expect(
      page.getByRole('button', { name: 'Load more groups' }),
    ).toBeVisible()
    await page.locator('#device-group-search').fill('New search')
    await expect(
      page.getByText(/Saved groups (are partial|unavailable)/u).first(),
    ).toBeVisible()
    await expect(csv).toBeDisabled()
    await expect(
      page.getByRole('link', { name: 'Team 000', exact: true }),
    ).toHaveCount(0)
    await expect(
      page.getByRole('button', { name: 'Load more groups' }),
    ).toHaveCount(0)
  })

  test('the fleet filter and bulk target include groups beyond five pages', async ({
    page,
  }) => {
    await installGroups(page)
    await page.goto('/devices')
    await expect(page.locator('#fleet-group option')).toHaveCount(
      groups.length + 1,
    )
    await page.getByLabel('Select Lab Mac', { exact: true }).check()
    await page
      .getByRole('button', { name: 'Add to group', exact: true })
      .click()
    await expect(page.locator('#devices-bulk-group option')).toHaveCount(
      groups.length + 1,
    )
    await page
      .locator('#devices-bulk-group')
      .selectOption({ label: 'Team 399' })
    await expect(page.locator('#devices-bulk-group')).toHaveValue(
      groups.at(-1)!.id,
    )
  })

  test('a fleet view without Groups needs names but no membership revisions', async ({
    page,
  }) => {
    const revisions = await installGroups(page)
    await page.goto('/devices?columns=name')
    await expect(page.locator('#fleet-group option').nth(1)).toHaveText(
      'Team 000',
    )
    expect(revisions).toEqual([])
    await page.goto('/devices?columns=name,groups')
    await expect(page.locator('#fleet-group option').nth(1)).toHaveText(
      'Team 000',
    )
    expect(revisions.length).toBeGreaterThan(0)
  })

  async function installPackages(page: Page) {
    await installRetirementCandidateHandlers(page)
    await page.route(
      '**/api/v1/inventory/homebrew/package-rollups?*',
      (route) =>
        route.fulfill({
          json: {
            items: ['tool-1', 'tool-2'].map((identity) => ({
              kind: 'formula',
              identity,
              devicesInstalled: 5,
              outdatedDevices: 1,
              dependencyCount: 0,
              dependentCount: 0,
              installation: 'explicit',
              asOf: activationAt,
            })),
            truncated: true,
          },
        }),
    )
    await page.route('**/api/v1/package-taxonomy/tags', (route) =>
      route.fulfill({
        json: { items: [{ tag: 'Office', installedDevices: 5 }] },
      }),
    )
  }

  for (const path of ['/devices', '/library', '/software', '/compliance']) {
    test(`late platform alerts preserve the first row and layout on ${path}`, async ({
      page,
    }) => {
      await installPackages(page)
      let releaseAlarms!: () => void
      const alarms = new Promise<void>((resolve) => {
        releaseAlarms = resolve
      })
      let releaseAdvisory!: () => void
      const advisory = new Promise<void>((resolve) => {
        releaseAdvisory = resolve
      })
      const asOf = '2026-12-01T00:00:00Z'
      await page.route('**/api/v1/mdm/credential-alarms', async (route) => {
        await alarms
        await route.fulfill({
          json: {
            asOf,
            alarms: [
              {
                kind: 'tls-chain',
                window: '7d',
                recordedAt: asOf,
                expiresAt: '2026-12-07T00:00:00Z',
              },
            ],
          },
        })
      })
      await page.route('**/api/v1/advisory/health', async (route) => {
        await advisory
        await route.fulfill({
          json: {
            items: [
              {
                provider: 'osv',
                status: 'failing',
                lastAttemptAt: asOf,
                lastSuccessAt: null,
                advisoriesSeen: 0,
                remedyPath: '/software/vulnerabilities',
              },
            ],
          },
        })
      })
      await page.addInitScript(() => {
        let total = 0
        new PerformanceObserver((entries) => {
          for (const entry of entries.getEntries()) {
            const shift = entry as PerformanceEntry & {
              hadRecentInput: boolean
              value: number
            }
            if (!shift.hadRecentInput) total += shift.value
          }
        }).observe({ type: 'layout-shift', buffered: true })
        Object.defineProperty(window, 'alertShift', { get: () => total })
      })
      await page.goto(path)
      const first = page.locator('#console-content tbody tr').first()
      await expect(first).toBeVisible()
      const top = async () =>
        first.evaluate((element) => element.getBoundingClientRect().top)
      const before = await top()
      releaseAlarms()
      const strip = page.getByRole('region', {
        name: 'Platform health needs attention',
      })
      await expect(strip).toContainText('TLS certificate chain')
      expect((await strip.boundingBox())?.height).toBe(32)
      expect(await top()).toBe(before)
      releaseAdvisory()
      const button = page.getByRole('button', {
        name: /2 need attention, open alerts/,
      })
      await expect(button).toBeVisible()
      await page.evaluate(
        () =>
          new Promise<void>((resolve) =>
            requestAnimationFrame(() => requestAnimationFrame(() => resolve())),
          ),
      )
      expect(await top()).toBe(before)
      const cls = await page.evaluate(() =>
        Number(Reflect.get(window, 'alertShift')),
      )
      stdout.write(`${path} CLS ${cls}, first row ${before}px\n`)
      expect(cls).toBeLessThan(0.1)
      await button.click()
      const dialog = page.getByRole('dialog', { name: 'Platform alerts' })
      await expect(dialog.getByRole('listitem')).toHaveCount(2)
      await expect(
        dialog.getByRole('link', { name: 'Renew server certificates' }),
      ).toHaveAttribute('href', /renewal-calendar\/#tls-chain-expiry-alarm$/)
      await expect(dialog).toContainText('OSV advisory provider')
    })
  }

  for (const theme of ['light', 'dark'] as const) {
    test(`software surfaces fit package decisions and name both export scopes in ${theme}`, async ({
      page,
    }) => {
      await page.emulateMedia({ colorScheme: theme })
      await page.setViewportSize({ width: 1280, height: 800 })
      await installPackages(page)
      const identity =
        'fixture-workplace/productivity/managed-development-platform-kit'
      const version = '4.32.105-20261221.2-universal'
      await page.route(
        '**/api/v1/inventory/homebrew/package-rollups?*',
        (route) =>
          route.fulfill({
            json: {
              items: [
                {
                  kind: 'formula',
                  identity,
                  devicesInstalled: 12345,
                  outdatedDevices: 87,
                  dependencyCount: 25,
                  dependentCount: 103,
                  installation: 'explicit',
                  asOf: activationAt,
                  versionSummary: {
                    installed: [{ version: '4.30.901', endpointCount: 87 }],
                    current: [{ version, endpointCount: 12300 }],
                    unknownCurrentEndpoints: 45,
                    truncated: true,
                  },
                },
                {
                  kind: 'formula',
                  identity:
                    'fixture-workplace/tools/dependency-with-no-catalogue-version',
                  devicesInstalled: 32,
                  outdatedDevices: 0,
                  dependencyCount: 3,
                  dependentCount: 764,
                  installation: 'transitive',
                  asOf: activationAt,
                },
              ],
              truncated: true,
            },
          }),
      )

      await page.goto('/')
      await openConsoleSection(page, 'Software')
      await expect(page.locator('html')).toHaveAttribute('data-theme', theme)
      const table = page.getByRole('table', { name: 'Fleet packages' })
      const packageRow = table.getByRole('row').filter({ hasText: identity })
      await expect(packageRow.getByText(version, { exact: true })).toBeVisible()
      await expect(packageRow).toContainText('12345')
      await expect(packageRow.locator('time')).toHaveAttribute(
        'datetime',
        new Date(activationAt).toISOString(),
      )
      for (const width of [1280, 1440]) {
        await page.setViewportSize({ width, height: 800 })
        await expect
          .poll(
            () =>
              table.evaluate((element) => {
                const scroller = element.closest(
                  '[data-slot="table-container"]',
                )!
                return scroller.scrollWidth - scroller.clientWidth
              }),
            { message: `default table fits at ${width}px` },
          )
          .toBeLessThanOrEqual(1)
        await expect(
          packageRow.getByRole('link', { name: '87 outdated' }),
        ).toBeInViewport({ ratio: 1 })
      }

      // The full technical view remains available as a saved choice.
      await page.getByRole('button', { name: 'Columns' }).click()
      const versionSpread = page.getByRole('menuitemcheckbox', {
        name: 'Version spread',
      })
      await expect(versionSpread).not.toBeChecked()
      await versionSpread.click()
      await expect(
        table.getByRole('columnheader', { name: 'Version spread' }),
      ).toBeVisible()
      await page.keyboard.press('Escape')
      const savedViews = page
        .locator('summary')
        .filter({ hasText: /^Saved views$/u })
      await savedViews.click()
      await page
        .getByLabel('Save current view as')
        .fill('Package troubleshooting')
      await page.getByRole('button', { name: 'Save view', exact: true }).click()
      await page.goto('/software')
      await expect(
        table.getByRole('columnheader', { name: 'Version spread' }),
      ).toHaveCount(0)
      await savedViews.click()
      await page
        .getByRole('button', { name: 'Package troubleshooting', exact: true })
        .click()
      await expect(
        table.getByRole('columnheader', { name: 'Version spread' }),
      ).toBeVisible()
      await expect(
        packageRow.getByText('4.30.901', { exact: true }),
      ).toBeVisible()

      const exportMenu = page.getByRole('button', {
        name: 'Export CSV',
        exact: true,
      })
      await exportMenu.click()
      const visible = page.getByRole('menuitem', {
        name: /Download visible CSV/u,
      })
      const matching = page.getByRole('menuitem', {
        name: /Export all matching rows/u,
      })
      // Read the visible text as well as the accessible name. The old scope
      // labels were visually hidden.
      expect(await visible.innerText()).toContain('Download visible CSV')
      expect(await matching.innerText()).toContain('Export all matching rows')
      const [download] = await Promise.all([
        page.waitForEvent('download'),
        visible.click(),
      ])
      expect(download.suggestedFilename()).toBe('packages-visible.csv')
      const chunks: Buffer[] = []
      for await (const chunk of await download.createReadStream())
        chunks.push(chunk)
      expect(Buffer.concat(chunks).toString('utf8')).toContain(identity)
      await exportMenu.click()
      await matching.click()
      await expect(
        page.getByRole('dialog', { name: 'Matching rows CSV' }),
      ).toBeVisible()
    })
  }

  test('the visible package CSV cannot include other categories when the category read fails', async ({
    page,
  }) => {
    await installPackages(page)
    await page.route('**/api/v1/package-taxonomy/packages?*', (route) =>
      route.fulfill({ status: 503 }),
    )
    await page.goto('/software')
    const exportMenu = page.getByRole('button', {
      name: 'Export CSV',
      exact: true,
    })
    const csv = page.getByRole('menuitem', { name: /Download visible CSV/u })
    const matching = page.getByRole('menuitem', {
      name: /Export all matching rows/u,
    })
    await exportMenu.click()
    await expect(csv).toBeEnabled()
    await expect(matching).toBeVisible()
    await page.keyboard.press('Escape')
    await page
      .getByRole('button', { name: 'More filters', exact: true })
      .click()
    await page.locator('#package-taxonomy-tag').selectOption('Office')
    await expect(
      page.getByText('The package category could not be loaded'),
    ).toBeVisible()
    await exportMenu.click()
    await expect(csv).toBeDisabled()
    await expect(matching).toHaveCount(0)
    await page.keyboard.press('Escape')
    await page.locator('#package-taxonomy-tag').selectOption('')
    await exportMenu.click()
    await expect(csv).toBeEnabled()
  })

  test('changing a package filter keeps the search typed before its debounce', async ({
    page,
  }) => {
    await installPackages(page)
    await page.clock.install({ time: new Date('2026-08-08T10:00:00Z') })
    await page.clock.pauseAt(new Date('2026-08-08T10:01:00Z'))
    await page.goto('/software')
    const search = page.locator('#package-search')
    await search.fill('tool-2')
    await page
      .getByLabel('Outdated installations only')
      .evaluate((el: HTMLInputElement) => el.click())
    await expect(page).toHaveURL(/outdated=true/u)
    await page.clock.fastForward(500)
    await expect(page).toHaveURL(/search=tool-2/u)
    await expect(search).toHaveValue('tool-2')
  })
})

test.describe('fleet edge states', () => {
  test('a malformed or deleted group link never widens the device list', async ({
    page,
  }) => {
    await installRetirementCandidateHandlers(page)
    const deleted = '33333333-3333-4333-8333-333333333333'
    await page.route(`**/api/v1/device-groups/${deleted}`, (route) =>
      route.fulfill({ status: 404 }),
    )
    const row = page.getByLabel('Select Lab Mac', { exact: true })
    for (const query of [
      'group=retired-id',
      'groupId=invalid',
      'group=',
      `group=${deleted}`,
    ]) {
      await page.goto(`/devices?${query}`)
      await expect(
        page.getByText(/No unscoped devices are shown/u),
      ).toBeVisible()
      await expect(row).toHaveCount(0)
      await page
        .locator('summary')
        .filter({ hasText: /^Export$/u })
        .click()
      await expect(
        page.getByRole('button', { name: 'Download visible CSV' }),
      ).toBeDisabled()
      await page.locator('#fleet-search').fill('Lab')
      await expect(page).toHaveURL(/search=Lab/u)
      await expect(
        page.getByText(/No unscoped devices are shown/u),
      ).toBeVisible()
      await page.getByRole('button', { name: 'Clear group filter' }).click()
      await expect(row).toBeVisible()
    }
  })
})

test.describe('fleet edge states after a new read', () => {
  test('retirement does not present a never-seen enrolment timestamp as agent contact', async ({
    page,
  }) => {
    await installRetirementCandidateHandlers(page)
    const unseen = {
      ...device,
      liveness: 'never-seen',
      name: 'Unseen Mac',
      facts: null,
    }
    const { livenessEvaluation } = ownerReadResponseFixtures.listDevices
    await page.route(
      (url) => url.pathname === '/api/v1/devices',
      (route) =>
        route.fulfill({
          json: { ...ownerReadResponseFixtures.listDevices, items: [unseen] },
        }),
    )
    await page.route(`**/api/v1/devices/${device.id}`, (route) =>
      route.fulfill({ json: { ...unseen, livenessEvaluation } }),
    )
    await page.goto('/devices?liveness=never-seen')
    await page.getByLabel('Select Unseen Mac', { exact: true }).check()
    await page
      .getByRole('region', { name: 'Bulk actions for checked devices' })
      .getByRole('button', { name: 'More actions', exact: true })
      .click()
    await page.getByRole('button', { name: 'Retire', exact: true }).click()
    const dialog = page.getByRole('dialog', {
      name: 'Retire selected devices?',
    })
    await expect(dialog).toContainText('Never seen')
    await expect(dialog).toContainText('No authoritative agent activity')
    await expect(dialog.locator('time')).toHaveCount(0)
  })

  test('a group deleted in another tab cannot still be edited or deleted', async ({
    page,
    isolatedPage,
  }) => {
    const path = `/api/v1/device-groups/${candidateGroupId}`
    let deleted = false
    for (const tab of [page, isolatedPage]) {
      await installRetirementCandidateHandlers(tab)
      await tab.route(
        (url) => url.pathname === path,
        (route) => {
          if (deleted) return route.fulfill({ status: 404 })
          if (route.request().method() !== 'DELETE') return route.fallback()
          deleted = true
          return route.fulfill({ status: 204 })
        },
      )
      await tab.goto(`/devices/groups/${candidateGroupId}/assigned`)
      await tab
        .getByRole('button', { name: 'Delete group', exact: true })
        .click()
    }
    const confirm = { name: 'Confirm delete group', exact: true }
    await isolatedPage.getByRole('button', confirm).click()
    await expect(isolatedPage).toHaveURL(/\/devices\/groups$/u)
    await page.getByRole('button', confirm).click()
    await expect(
      page.getByRole('link', { name: 'Return to groups' }),
    ).toBeVisible()
    await expect(page.getByRole('button', confirm)).toHaveCount(0)
    await expect(
      page.getByRole('link', { name: 'Members', exact: true }),
    ).toHaveCount(0)
  })

  test('an empty operation report directs the admin to the report window', async ({
    page,
  }) => {
    await installRetirementCandidateHandlers(page)
    await page.route('**/api/v1/reports', (route) =>
      route.fulfill({
        json: {
          types: ['operation-outcomes'],
          limits: {
            maximumWindowSeconds: 31536000,
            maximumRowsPerReport: 100000,
            maximumExportBytes: 10485760,
            scheduleCadenceMinimumSeconds: 3600,
            maximumRecipientsPerSchedule: 50,
            defaultWindowSeconds: 604800,
            defaultScheduleCadenceSeconds: 86400,
          },
        },
      }),
    )
    await page.route('**/api/v1/report-schedules*', (route) =>
      route.fulfill({ json: { available: true, items: [], nextCursor: null } }),
    )
    await page.route('**/api/v1/reports/operation-outcomes?*', (route) => {
      const params = new URL(route.request().url()).searchParams
      if (params.get('format') === 'csv')
        return route.fulfill({
          contentType: 'text/csv',
          body: 'kind,packageKind,package,targetID,outcome,operationCount,totalOperationCount,rate\n',
        })
      return route.fulfill({
        json: {
          type: 'operation-outcomes',
          window: { start: params.get('start'), end: params.get('end') },
          generatedAt: params.get('end'),
          availability: { complete: true, notice: '' },
          rows: [],
        },
      })
    })
    await page.goto('/activity/reports')
    await page.getByRole('button', { name: 'View report', exact: true }).click()
    await expect(page.getByText(/No .*rows/u).first()).toBeVisible()
    await expect(page.getByText(/longer window/iu)).toBeVisible()
    await expect(page.getByText(/broader search/iu)).toHaveCount(0)
    await expect(
      page.getByRole('button', { name: 'Download visible CSV' }),
    ).toHaveCount(0)
    await expect(page.locator('#report-full-export-scope')).toContainText(
      'CSV uses every export field',
    )
    const [download] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('button', { name: 'Export full report CSV' }).click(),
    ])
    const chunks: Buffer[] = []
    for await (const chunk of await download.createReadStream())
      chunks.push(chunk)
    expect(Buffer.concat(chunks).toString('utf8').trimEnd()).toBe(
      '"Record type","Package type","Package","Target ID","Outcome","Operations","Total operations","Rate"',
    )
  })

  test('an expired device exception explains that the rule applies again', async ({
    page,
  }) => {
    await installRetirementCandidateHandlers(page)
    const { enrolmentId } = postureDeviceFixture.device
    const detail = {
      ...mdmDetailFixture,
      enrolment: {
        ...mdmDetailFixture.enrolment,
        enrolmentId,
        platform: 'macos',
        modelFamily: 'Mac',
        correlation: 'uncorrelated',
      },
      inventory: { status: 'unavailable', items: [] },
      installedApplications: null,
    }
    await installMDMSoftwareFixture(page, [detail])
    await page.route(`**/api/v1/posture/devices/${enrolmentId}*`, (route) =>
      route.fulfill({
        json: {
          ...postureDeviceFixture,
          asOf: '2026-11-01T12:00:00Z',
          exceptions: postureDeviceFixture.exceptions.map((e) => ({
            ...e,
            state: 'expired',
            revokedAt: null,
            revokedBy: null,
          })),
        },
      }),
    )
    await page.goto(`/devices/enrolments/${enrolmentId}?tab=compliance`)
    const list = page.getByRole('list', { name: 'Exceptions', exact: true })
    await expect(list).toContainText(/Firewall on: expired/iu)
    await expect(list).not.toContainText('expired, expires')
    await expect(list).toContainText(/no longer sets aside/iu)
    await expect(list.getByRole('button', { name: /Revoke/u })).toHaveCount(0)
  })
})

async function linuxFormulaConsole(
  page: Page,
  executor: boolean,
  admin = false,
) {
  await installConsole(
    page,
    admin ? { signedInOwner: true } : { inventoryOperator: true },
  )
  const linux = {
    ...device,
    platform: 'linux',
    name: 'Build Linux',
    facts: null,
    mdmEnrolment: null,
    ddmFacts: null,
    runtimeSurfaceStatus: null,
  }
  const list = ownerReadResponseFixtures.listDevices
  const inventory = ownerReadResponseFixtures.getHomebrewInventory
  const formula = 'homebrew/core/tree'
  const operationId = '55555555-5555-4555-8555-555555555555'
  const requests: unknown[] = []
  let finished = false
  let installed = true
  let refusal = ''
  let operation = {
    kind: 'homebrew-upgrade',
    target: { kind: 'formula', identity: formula },
  }
  const result = (done: boolean) => ({
    schemaVersion: 1,
    operationId,
    operation,
    createdAt: Date.parse(activationAt) / 1000,
    creator: { kind: 'console-user', userId: owner.userId },
    targetSnapshotDigest: 'a'.repeat(64),
    state: done ? 'terminal' : 'active',
    targetCounts: {
      queued: done ? 0 : 1,
      offered: 0,
      acknowledged: 0,
      running: 0,
      succeeded: done ? 1 : 0,
      failed: 0,
      cancelled: 0,
      expired: 0,
      targetAuthorityRevoked: 0,
    },
    targets: [
      {
        endpointId: linux.id,
        state: done ? 'succeeded' : 'queued',
        attemptCount: done ? 1 : 0,
        terminalDisposition: done ? 'succeeded' : null,
        outputManifest: null,
        outputSummary: null,
      },
    ],
    nextCursor: null,
  })
  await page.route('**/api/v1/**', async (route) => {
    const request = route.request()
    const path = new URL(request.url()).pathname
    if (path === '/api/v1/version-locks/drift')
      return route.fulfill({
        json: {
          items: [
            {
              manifestDigest: 'a'.repeat(64),
              effectiveRevision: 4,
              groupId: null,
              endpointId: linux.id,
              identity: formula,
              status: 'different',
              observationId:
                ownerReadResponseFixtures.getHomebrewInventoryHistory.items[0]!
                  .observationId,
              collectedAt: activationAt,
              observedAt: activationAt,
            },
          ],
        },
      })
    if (path === '/api/v1/policy/upgrade-deferrals')
      return route.fulfill({
        json: {
          items: [
            {
              deferralId: '77777777-7777-4777-8777-777777777777',
              deviceId: linux.id,
              deviceName: linux.name,
              packageKind: 'formula',
              packageIdentity: formula,
              targetVersion: '2.1.0',
              state: 'deferred-quiet-hours',
              deadlineAt: null,
              deadlineDisposition: 'not-reached',
              deferralCount: 1,
              blockingProcessEvidence: 'not-known',
              offerLeaseElapsed: false,
              acceptedAt: activationAt,
            },
          ],
          truncated: false,
          asOf: activationAt,
        },
      })
    if (path === '/api/v1/devices') {
      const platform = new URL(request.url()).searchParams.get('platform')
      return route.fulfill({
        json: { ...list, items: platform === 'macos' ? [] : [linux] },
      })
    }
    if (path === '/api/v1/devices/' + linux.id)
      return route.fulfill({
        json: {
          ...linux,
          livenessEvaluation: list.livenessEvaluation,
          linuxFormulaExecutor: executor,
        },
      })
    if (path === '/api/v1/devices/' + linux.id + '/inventory/homebrew')
      return route.fulfill({
        json: {
          ...inventory,
          items: installed
            ? [
                {
                  ...inventory.items[0],
                  outdated: true,
                  currentVersion: '2.1.0',
                },
              ]
            : [],
          catalogueMetadata: [
            {
              ...inventory.catalogueMetadata[0],
              availability: {
                platform: 'linux',
                architecture: 'arm64',
                status: 'bottle',
                bottleTag: 'arm64_linux',
              },
            },
          ],
        },
      })
    if (path === '/api/v1/inventory/homebrew/package-rollups')
      return route.fulfill({
        json: {
          items: [
            {
              kind: 'formula',
              identity: formula,
              devicesInstalled: 1,
              outdatedDevices: 1,
              dependencyCount: 0,
              dependentCount: 0,
              installation: 'explicit',
              asOf: activationAt,
            },
          ],
          truncated: false,
        },
      })
    if (path === '/api/v1/inventory/homebrew/package-rollups/detail')
      return route.fulfill({
        json: {
          kind: 'formula',
          identity: formula,
          devices: [],
          truncated: false,
        },
      })
    if (path === '/api/v1/operations' && request.method() === 'POST') {
      expect(request.headers()['x-csrf-token']).toBe(csrf)
      expect(request.headers()['idempotency-key']).toBeTruthy()
      const body = request.postDataJSON()
      requests.push(body)
      operation = body.operation
      if (refusal)
        return route.fulfill({ status: 409, json: { error: refusal } })
      return route.fulfill({ status: 201, json: { operation: result(false) } })
    }
    if (path === '/api/v1/operations/' + operationId)
      return route.fulfill({ json: { operation: result(finished) } })
    if (path === '/api/v1/operations') {
      const {
        targets: _targets,
        nextCursor: _cursor,
        ...summary
      } = result(finished)
      return route.fulfill({
        json: {
          schemaVersion: 1,
          items: requests.length ? [summary] : [],
          nextCursor: null,
        },
      })
    }
    return route.fallback()
  })
  if (admin) await gotoWithoutShell(page, '/')
  else await signIn(page)
  return {
    requests,
    formula,
    operationId,
    finish() {
      finished = true
    },
    absent() {
      installed = false
    },
    refuse(code: string) {
      refusal = code
    },
    async device(menu = false) {
      await openConsoleSection(page, 'Devices')
      await page
        .getByRole('table', { name: 'All devices' })
        .getByRole('link', { name: linux.name, exact: true })
        .click()
      if (menu) {
        await page.getByRole('button', { name: 'Actions', exact: true }).click()
        await page.getByRole('link', { name: 'Manage formulae' }).click()
        return
      }
      await page
        .getByRole('navigation', { name: 'Device record tabs' })
        .getByRole('link', { name: 'Software' })
        .click()
    },
    async package() {
      await openConsoleTab(page, 'Software', 'Installed')
      await page
        .getByRole('table', { name: 'Fleet packages' })
        .getByRole('row')
        .filter({ hasText: formula })
        .getByRole('link')
        .first()
        .click()
      await page.getByRole('checkbox', { name: 'Select Build Linux' }).check()
    },
    async confirm(label: string, verb: string, identity = formula) {
      const before = requests.length
      await page.getByRole('button', { name: label, exact: true }).click()
      const dialog = page.getByRole('dialog', { name: label })
      await expect(dialog).toContainText(linux.name)
      await expect(dialog).toContainText(identity)
      if (verb === 'upgrade' && admin) {
        await expect(dialog).toContainText(
          'The last version lock comparison was different.',
        )
        await expect(dialog).toContainText('Deferred during quiet hours')
      }
      expect(requests).toHaveLength(before)
      await dialog.getByRole('button', { name: label, exact: true }).click()
      await expect.poll(() => requests.length).toBe(before + 1)
      expect(requests[before]).toEqual({
        schemaVersion: 1,
        operation: {
          kind: 'homebrew-' + verb,
          target: { kind: 'formula', identity },
        },
        targetEndpointIds: [linux.id],
      })
    },
  }
}

test('a Linux-only fleet sees why it cannot schedule a formula change', async ({
  page,
}) => {
  await linuxFormulaConsole(page, true, true)
  await page.route('**/api/v1/operation-schedules*', (route) =>
    route.fulfill({ json: { items: [], nextCursor: null } }),
  )
  await openConsoleSection(page, 'Activity')
  await page.getByRole('button', { name: 'Scheduled operations' }).click()
  await page.getByRole('button', { name: 'New scheduled operation' }).click()
  const drawer = page.getByRole('dialog', { name: 'New scheduled operation' })
  await expect(drawer).toContainText('No active Macs found')
  await expect(drawer).toContainText(
    'Linux formula changes cannot be scheduled',
  )
  await expect(drawer).not.toContainText('enrol a device')
})

test('Linux formula actions from Devices open the ordinary operation result and history', async ({
  page,
}) => {
  const app = await linuxFormulaConsole(page, true)
  await app.device(true)
  await expect(page.getByRole('button', { name: 'Remove tree' })).toBeVisible()
  await app.confirm('Upgrade tree', 'upgrade')
  await expect(page).toHaveURL(
    new RegExp('/activity/operations/' + app.operationId),
  )
  await expect(page.getByText('Target: Queued', { exact: true })).toBeVisible()
  app.finish()
  await page.getByRole('button', { name: 'Refresh', exact: true }).click()
  await expect(
    page.getByText('Target: Completed', { exact: true }),
  ).toBeVisible()
  await app.device()
  await page
    .getByRole('navigation', { name: 'Device record tabs' })
    .getByRole('link', { name: 'Activity' })
    .click()
  await expect(
    page
      .locator('a[href*="/activity/operations/' + app.operationId + '"]')
      .first(),
  ).toBeVisible()
})

test('Linux formula actions from Software pick just one device for removal or installation', async ({
  page,
}) => {
  const app = await linuxFormulaConsole(page, true)
  await app.package()
  await expect(page.getByRole('button', { name: 'Upgrade tree' })).toBeVisible()
  await app.confirm('Remove tree', 'uninstall')
  await expect(page).toHaveURL(
    new RegExp('/activity/operations/' + app.operationId),
  )
  app.absent()
  await app.package()
  await app.confirm('Install tree', 'install')
  await expect(page).toHaveURL(
    new RegExp('/activity/operations/' + app.operationId),
  )
})

test('Linux formula actions explain an unavailable executor on both menu routes', async ({
  page,
}) => {
  const app = await linuxFormulaConsole(page, false)
  for (const open of [app.device, app.package]) {
    await open()
    await expect(
      page.getByText(/Update the Linux agent and let it check in/u),
    ).toBeVisible()
    await expect(
      page.getByRole('button', {
        name: /^(Install|Upgrade|Remove) (tree|formula)$/u,
      }),
    ).toHaveCount(0)
  }
  expect(app.requests).toEqual([])
})

test('Linux formula actions explain ceiling and bottle refusals without claiming success', async ({
  page,
}) => {
  const app = await linuxFormulaConsole(page, true, true)
  await app.device()
  app.refuse('version-ceiling')
  await app.confirm('Upgrade tree', 'upgrade')
  await expect(page.getByText(/version ceiling/u).first()).toBeVisible()
  app.refuse('missing-bottle')
  await page.getByLabel('Formula to install').fill('homebrew/core/wget')
  await app.confirm('Install wget', 'install', 'homebrew/core/wget')
  await expect(page.getByText(/no current Linux bottle/u).first()).toBeVisible()
})

test.describe('settings truth', () => {
  test('a shorter retention window needs fresh consent after edits and conflicts', async ({
    page,
  }) => {
    await installConsole(page, { signedInOwner: true })
    const policy = retentionFixture()
    await page.route('**/api/v1/governance/retention-policy', (route) => {
      if (route.request().method() === 'PUT') {
        policy.revision++
        policy.items[0]!.retentionDays = 60
        return route.fulfill({ status: 409 })
      }
      return route.fulfill({ json: { policy, writeAvailable: true } })
    })
    await page.goto('/settings/governance#governance-retention-policy')
    const views = page.getByRole('navigation', { name: 'Governance views' })
    await expect(
      page.getByRole('heading', { name: 'Admission quotas' }),
    ).toHaveCount(0)
    const days = page.getByLabel('raw inventory evidence retention days')
    await days.fill('25')
    await page.getByLabel('Change reason').fill('Shorter inventory window')
    await views.getByRole('link', { name: 'Operational health' }).click()
    await expect(
      page.getByRole('heading', { name: 'Admission quotas' }),
    ).toBeVisible()
    await expect(days).toBeHidden()
    await views.getByRole('link', { name: 'Policy and limits' }).click()
    await expect(days).toHaveValue('25')
    await expect(page.getByLabel('Change reason')).toHaveValue(
      'Shorter inventory window',
    )
    const consent = page.getByLabel(/I confirm any shorter window/u)
    await consent.check()
    await days.fill('1')
    const save = page.getByRole('button', { name: 'Save retention changes' })
    await expect(consent).not.toBeChecked()
    await expect(save).toBeDisabled()
    await consent.check()
    await save.click()
    await expect(page.getByText('Stored: 60 days')).toBeVisible()
    await expect(days).toHaveValue('1')
    await expect(consent).not.toBeChecked()
    await expect(save).toBeDisabled()
  })
  test('an Intune conflict preserves public inputs and clears the secret', async ({
    page,
  }) => {
    await installConsole(page, { signedInOwner: true, intune: true })
    const tenant = crypto.randomUUID()
    const application = crypto.randomUUID()
    const stored = crypto.randomUUID()
    let conflict = false
    await page.route('**/api/v1/settings/intune', (route) => {
      if (route.request().method() === 'PUT') {
        conflict = true
        return route.fulfill({ status: 409 })
      }
      return route.fulfill({
        json: {
          state: conflict ? 'restart-required' : 'disconnected',
          connectionId: conflict ? crypto.randomUUID() : null,
          tenantId: conflict ? stored : null,
          clientId: conflict ? crypto.randomUUID() : null,
          cadenceSeconds: conflict ? 7200 : 3600,
          lastSuccessfulAt: null,
          failureClass: null,
        },
      })
    })
    await page.goto('/settings/features#intune-connection')
    const panel = page.getByRole('region', { name: 'Intune connection' })
    await panel.getByLabel('Tenant ID').fill(tenant)
    await panel.getByLabel('Application ID').fill(application)
    await panel.getByLabel('Sync interval (seconds)').fill('900')
    const secret = panel.getByLabel('Client secret')
    await secret.fill(crypto.randomUUID())
    await panel.getByRole('button', { name: 'Connect Intune' }).click()
    await expect(panel).toContainText('The connection changed')
    await expect(
      panel.getByRole('button', { name: 'Save and rotate credentials' }),
    ).toBeVisible()
    await expect(panel.getByLabel('Tenant ID')).toHaveValue(tenant)
    await expect(panel.getByLabel('Application ID')).toHaveValue(application)
    await expect(panel.getByLabel('Sync interval (seconds)')).toHaveValue('900')
    await expect(secret).toBeEmpty()
    await expect(panel).toContainText(stored)
    await panel.getByRole('button', { name: 'Discard Intune draft' }).click()
    await expect(panel.getByLabel('Tenant ID')).toHaveValue(stored)
  })
  test('leaving package storage protects the unsaved draft after a failed save', async ({
    page,
  }) => {
    await installRetirementCandidateHandlers(page)
    await page.route('**/api/v1/settings/package-storage', (route) =>
      route.request().method() === 'GET'
        ? route.fulfill({ json: directoryStorage })
        : route.fulfill({ status: 503 }),
    )
    await page.goto('/settings/features#package-storage')
    const bucket = page.locator('#package-bucket-name')
    await bucket.fill('draft-bucket')
    await page.locator('#package-bucket-region').fill('west')
    await page
      .locator('#package-bucket-endpoint')
      .fill('https://storage.example.test')
    await page.locator('#package-bucket-key-id').fill(crypto.randomUUID())
    await page.locator('#package-bucket-secret').fill(crypto.randomUUID())
    const failed = page.waitForResponse(
      (r) =>
        r.url().endsWith('/settings/package-storage') && r.status() === 503,
    )
    await page.getByRole('button', { name: 'Test and save bucket' }).click()
    await failed
    await expect(bucket).toHaveValue('draft-bucket')
    await openConsoleTab(page, 'Settings', 'Setup')
    const dialog = page.getByRole('dialog', {
      name: 'Discard unsaved changes?',
    })
    await expect(dialog).toBeVisible()
    await dialog.getByRole('button', { name: 'Keep editing' }).click()
    await expect(bucket).toHaveValue('draft-bucket')
  })
  test('keeping a draft and clearing it at once does not break the page', async ({
    page,
  }) => {
    await installRetirementCandidateHandlers(page)
    await page.goto('/settings/features#git-credential')
    const input = page.locator('#git-token')
    await input.fill(crypto.randomUUID())
    await openConsoleTab(page, 'Settings', 'Setup')
    const keep = page
      .getByRole('dialog', { name: 'Discard unsaved changes?' })
      .getByRole('button', { name: 'Keep editing' })
    await expect(keep).toBeVisible()
    // One browser task: the form is clean before the router's own update renders.
    await keep.evaluate((button: HTMLButtonElement) => {
      const field = document.querySelector<HTMLInputElement>('#git-token')
      if (field === null) throw new Error('the token field is missing')
      button.click()
      // React ignores a value written through the element it tracks.
      Object.getOwnPropertyDescriptor(
        HTMLInputElement.prototype,
        'value',
      )?.set?.call(field, '')
      field.dispatchEvent(new Event('input', { bubbles: true }))
    })
    await expect(keep).toBeHidden()
    await expect(input).toBeVisible()
    await expect(page).toHaveURL(/\/settings\/features#git-credential$/u)
  })
  for (const selector of [
    '#mail-credential',
    '#git-token',
    '#git-proposal-token-input',
  ]) {
    test(
      'leaving an edited credential requires confirmation for ' + selector,
      async ({ page }) => {
        await installRetirementCandidateHandlers(page)
        await page.route('**/api/v1/settings/outbound-mail', (route) =>
          route.fulfill({
            json: {
              revision: 0,
              state: 'unconfigured',
              restartPending: false,
              transport: '',
              fromAddress: '',
              fromName: '',
              accountId: '',
            },
          }),
        )
        const editor =
          selector === '#mail-credential'
            ? 'outbound-email'
            : selector === '#git-token'
              ? 'git-credential'
              : 'git-proposal-token'
        await page.goto('/settings/features#' + editor)
        const input = page.locator(selector)
        await input.fill(crypto.randomUUID())
        await openConsoleTab(page, 'Settings', 'Setup')
        const dialog = page.getByRole('dialog', {
          name: 'Discard unsaved changes?',
        })
        await expect(dialog).toBeVisible()
        await dialog.getByRole('button', { name: 'Keep editing' }).click()
        await expect(input).not.toBeEmpty()
        await input.fill('')
        await openConsoleTab(page, 'Settings', 'Setup')
        await expect(page).toHaveURL(/\/settings$/u)
      },
    )
  }
  test('storage names a saved location without claiming it is in use before restart', async ({
    page,
  }) => {
    await installRetirementCandidateHandlers(page)
    const view = {
      ...directoryStorage,
      revision: 2,
      location: 'bucket',
      bucket: 'packages',
      endpoint: 'https://storage.example.test',
      region: 'west',
      restartPending: true,
    }
    await page.route('**/api/v1/settings/package-storage', (route) =>
      route.fulfill({ json: view }),
    )
    await page.goto('/settings/features#package-storage')
    await expect(
      page.getByText(/This change is saved but not in use/u),
    ).toBeVisible()
    await expect(
      page.getByText(/Packages are stored in the bucket/u),
    ).toHaveCount(0)
    await expect(
      page.getByText(/Saved package storage: bucket packages/u),
    ).toBeVisible()
    await expect(page.locator('#package-bucket-secret')).toBeEmpty()
    view.restartPending = false
    await page.reload()
    await expect(
      page.getByText(/Packages are stored in the bucket packages/u),
    ).toBeVisible()
    Object.assign(view, directoryStorage, { revision: 3, restartPending: true })
    await page.reload()
    await expect(
      page.getByText(/Saved package storage: server directories/u),
    ).toBeVisible()
  })
  test('the audit timeline distinguishes saved connectors by name', async ({
    page,
  }) => {
    await installRetirementCandidateHandlers(page)
    const items = [
      'mail.connection',
      'fleet.git.credential',
      'fleet.git.proposal',
      'fleet.git.webhook',
      'packages.storage',
    ].map((field) => ({
      id: crypto.randomUUID(),
      eventType: 'settings.runtime.changed',
      actorUserId: owner.userId,
      actorDeviceId: null,
      subjectId: null,
      occurredAt: activationAt,
      changes: { field, before: 'unconfigured', after: 'configured' },
    }))
    await page.route('**/api/v1/audit-events/timeline*', (route) =>
      route.fulfill({
        json: {
          items,
          hasMore: false,
          windowTruncated: false,
          windowToken: '0',
          nextCursor: '',
        },
      }),
    )
    await page.goto('/activity/audit-export')
    for (const name of [
      'Outbound email',
      'Configuration repository token',
      'Configuration proposal token',
      'GitHub webhook',
      'Package storage',
    ]) {
      await expect(
        page.getByText(name + ' changed', { exact: true }).first(),
      ).toBeVisible()
    }
  })
})

test.describe('cross-domain links follow destination access', () => {
  const endpointId = '88888888-8888-4888-8888-888888888888'
  const recordId = '66666666-6666-4666-8666-666666666666'
  const devicePath = `/devices/${endpointId}`
  const main = (page: Page) => page.locator('#console-content')

  for (const fullAccess of [false, true]) {
    test.describe(fullAccess ? 'Owner' : 'limited role', () => {
      async function enter(
        page: Page,
        capabilities: ConsoleCapability[],
        responses: Record<string, object>,
      ) {
        await installConsole(page, { signedInOwner: true })
        if (!fullAccess) {
          await page.route('**/api/v1/session', (route) =>
            route.fulfill({
              headers: { 'Set-Cookie': csrfCookie },
              json: {
                ...owner,
                role: 'custom',
                ownerAuthority: false,
                capabilities,
              },
            }),
          )
        }
        await page.route(
          (url) => Object.hasOwn(responses, url.pathname),
          (route) =>
            route.fulfill({
              json: responses[new URL(route.request().url()).pathname],
            }),
        )
        await page.goto('/')
      }

      async function checkLink(
        scope: Locator,
        name: string,
        href: string | RegExp,
      ) {
        await expect(scope.getByText(name, { exact: true })).toBeVisible()
        const link = scope.getByRole('link', { name, exact: true })
        if (fullAccess) await expect(link).toHaveAttribute('href', href)
        else
          await expect
            .soft(link, 'Limited role must not see a cross-domain link')
            .toHaveCount(0)
      }

      test('Ubuntu request list and detail', async ({ page }) => {
        const endpointName = 'Fixture Ubuntu host'
        const request = {
          runId: recordId,
          deviceId: endpointId,
          deviceName: endpointName,
          observationId: recordId,
          state: 'cancelled',
          closedReason: null,
          refusalReason: null,
          requestedCount: 1,
          linkedCount: 0,
          packageCount: 1,
          requestedByUserId: owner.userId,
          requestedByDisplayName: 'Fixture requester',
          viaAgentCredential: false,
          createdAt: activationAt,
          expiresAt: activationAt,
          deliveredAt: null,
          finishedAt: activationAt,
          rebootRequiredBefore: null,
          rebootRequiredAfter: null,
          dpkgExitCode: null,
          canCancel: false,
        }
        const api = '/api/v1/ubuntu-security-updates'
        await enter(page, ['operations.read'], {
          [api]: { items: [request], nextCursor: null },
          [`${api}/${recordId}`]: {
            ...request,
            indexExpiresAt: activationAt,
            signingKeyEpoch: null,
            issuedAt: null,
            packages: [],
            transactionResult: null,
            latestInventory: null,
          },
        })
        await openConsoleTab(page, 'Activity', 'Operations')
        await page
          .getByRole('link', { name: 'Ubuntu security updates', exact: true })
          .click()
        const table = main(page).getByRole('table', {
          name: 'Authorised Ubuntu 24.04 security update requests',
        })
        await checkLink(table, endpointName, devicePath)
        await table
          .getByRole('link', { name: 'View details', exact: true })
          .click()
        await expect(page).toHaveURL(
          `${localOrigin}/activity/ubuntu-security-updates/${recordId}`,
        )
        await checkLink(
          main(page).locator('dl[aria-label="Ubuntu security update summary"]'),
          endpointName,
          devicePath,
        )
      })

      test('Campaign detail', async ({ page }) => {
        const operation = {
          kind: 'homebrew-install',
          target: { kind: 'formula', identity: 'jq' },
        }
        const api = '/api/v1/operation-campaigns'
        const item = {
          campaignId: recordId,
          operation,
          state: 'completed',
          createdAt: 1,
          currentStage: 1,
        }
        await enter(page, ['operations.read'], {
          [api]: { items: [{ ...item, stageCount: 1 }], nextCursor: null },
          [`${api}/${recordId}`]: {
            campaign: {
              ...item,
              schemaVersion: 1,
              updatedAt: 2,
              stages: [],
              targets: [{ endpointId, ordinal: 0, stageNumber: 1 }],
              children: [],
              targetCounts: {
                pending: 0,
                queued: 0,
                offered: 0,
                acknowledged: 0,
                running: 0,
                succeeded: 1,
                failed: 0,
                cancelled: 0,
                expired: 0,
                targetAuthorityRevoked: 0,
              },
            },
          },
        })
        await openConsoleTab(page, 'Activity', 'Operations')
        await page.getByRole('link', { name: 'Campaigns', exact: true }).click()
        await main(page)
          .getByRole('table', { name: 'Campaigns' })
          .getByRole('link', { name: 'Install jq', exact: true })
          .and(page.locator('.console-table__row-link'))
          .click()
        await expect(page).toHaveURL(
          `${localOrigin}/activity/campaigns/${recordId}`,
        )
        await main(page)
          .getByText('Eligible devices (1 device)', { exact: true })
          .click()
        await checkLink(main(page), endpointId, devicePath)
      })

      test('Group assigned items', async ({ page }) => {
        const group = {
          id: recordId,
          name: 'Fixture rollout group',
          description: null,
          kind: 'static',
          ownership: null,
          currentRevision: 1,
          memberCount: 0,
          endpointCount: 0,
          createdAt: activationAt,
          updatedAt: activationAt,
        }
        const api = '/api/v1/device-groups'
        await enter(page, ['device-groups.read', 'operations.read'], {
          [api]: { items: [group], nextCursor: null },
          [`${api}/${recordId}`]: {
            result: {
              group,
              revision: {
                groupId: recordId,
                revision: 1,
                name: group.name,
                description: null,
                membershipDigest: 'a'.repeat(43),
                endpointIds: [],
                mdmMembers: [],
                createdByUserId: owner.userId,
                createdAt: activationAt,
              },
              replayed: false,
            },
          },
          [`${api}/${recordId}/assigned-items`]: {
            groupId: recordId,
            restricted: false,
            truncated: false,
            items: [
              {
                id: endpointId,
                kind: 'profile',
                name: 'Fixture Wi-Fi profile',
                relation: 'included',
              },
              {
                id: endpointId,
                kind: 'app',
                name: 'Fixture calendar app',
                relation: 'included',
              },
            ],
          },
        })
        await openConsoleTab(page, 'Devices', 'Groups')
        await main(page)
          .getByRole('table', { name: 'Saved device groups' })
          .getByRole('link', { name: group.name, exact: true })
          .click()
        await main(page)
          .getByRole('link', { name: 'Assigned items', exact: true })
          .click()
        await expect(page).toHaveURL(
          `${localOrigin}/devices/groups/${recordId}/assigned`,
        )
        const table = main(page).getByRole('table', {
          name: 'Items assigned to this group',
        })
        await checkLink(table, 'Fixture Wi-Fi profile', '/library')
        await checkLink(table, 'Fixture calendar app', '/library/apps')
      })

      test('Reports enrolment row', async ({ page }) => {
        await enter(page, ['reports.read'], {
          '/api/v1/reports': {
            types: ['software-inventory', 'title-patch'],
            limits: {
              maximumWindowSeconds: 172800,
              maximumRowsPerReport: 10,
              maximumExportBytes: 8192,
              scheduleCadenceMinimumSeconds: 3600,
              maximumRecipientsPerSchedule: 10,
              defaultWindowSeconds: 86400,
              defaultScheduleCadenceSeconds: 86400,
            },
          },
          '/api/v1/report-schedules': {
            available: true,
            items: [],
            nextCursor: null,
          },
        })
        await page.route('**/api/v1/reports/title-patch?*', (route) => {
          const query = new URL(route.request().url()).searchParams
          return route.fulfill({
            json: {
              type: 'title-patch',
              window: { start: query.get('start'), end: query.get('end') },
              generatedAt: query.get('end'),
              availability: { complete: true, notice: '' },
              rows: [
                {
                  kind: 'ios-app-device',
                  bundleId: 'com.example.calendar',
                  app: 'Fixture calendar app',
                  enrolmentId: recordId,
                  installedVersion: '1.0',
                  updateState: 'unknown',
                  observedAt: activationAt,
                },
              ],
            },
          })
        })
        await openConsoleTab(page, 'Activity', 'Reports')
        await main(page).locator('#report-type').selectOption('title-patch')
        await main(page)
          .getByRole('button', { name: 'View report', exact: true })
          .click()
        await main(page)
          .getByLabel('Record type', { exact: true })
          .selectOption('ios-app-device')
        await checkLink(
          main(page).getByRole('table', { name: /^Mac app patch report/u }),
          recordId,
          new RegExp(`^/devices/enrolments/${recordId}[?]`),
        )
      })

      test('Signed package attached script', async ({ page }) => {
        const item = packageItemFixture.item
        const scriptName = 'Fixture install check'
        const api = '/api/v1/mdm/package-catalogue'
        await enter(page, ['fleet.read'], {
          [api]: packageCatalogueFixture,
          [`${api}/items/${item.id}`]: {
            ...packageItemFixture,
            scripts: {
              preInstall: {
                scriptId: recordId,
                name: scriptName,
                approvedRevision: 1,
                latestRevision: 1,
                state: 'approved',
              },
              postInstall: null,
              uninstall: null,
            },
          },
        })
        await openConsoleTab(page, 'Software', 'Signed packages')
        await main(page)
          .getByRole('link', { name: item.displayName, exact: true })
          .click()
        const scripts = main(page).getByRole('region', {
          name: 'Scripts',
          exact: true,
        })
        // The version and approval remain visible alongside the script name.
        await expect(scripts).toContainText('version 1 Approved')
        const link = scripts.getByRole('link', {
          name: scriptName,
          exact: true,
        })
        await expect(scripts).toContainText(scriptName)
        if (fullAccess)
          await expect(link).toHaveAttribute(
            'href',
            `/library/scripts/${recordId}`,
          )
        else
          await expect(
            link,
            'Limited role must not see a cross-domain link',
          ).toHaveCount(0)
      })

      test('Vulnerabilities without an assessment', async ({ page }) => {
        const api = '/api/v1/vulnerabilities'
        await enter(page, ['vulnerabilities.read'], {
          [api]: {
            refresh: null,
            coverage: {
              seedCoverage: 'partial',
              assessedInstallations: 0,
              mappedInstallations: 0,
              unmappedInstallations: 0,
              caskAssessedInstallations: 0,
              caskMappedInstallations: 0,
              caskUnmappedInstallations: 0,
              catalogueVersion: '2026-08-28.1',
              catalogueApprovedFormulae: 0,
              cataloguePendingFormulae: 0,
              catalogueAmbiguousFormulae: 0,
              catalogueRejectedFormulae: 0,
              catalogueStaleFormulae: 0,
            },
            states: {
              unmapped: 0,
              providerUnavailable: 0,
              zeroFindings: 0,
              findings: 0,
              disabled: 0,
            },
            findings: [],
            truncated: false,
            providers: [],
          },
          [`${api}/packages`]: { items: [], truncated: false },
          [`${api}/changes`]: { items: [], truncated: false },
          [`${api}/trend`]: { items: [] },
        })
        await openConsoleTab(page, 'Security', 'Vulnerabilities')
        await expect(
          main(page).getByText('No advisory assessment is available yet', {
            exact: true,
          }),
        ).toBeVisible()
        const name = 'Review managed devices'
        if (fullAccess)
          await expect(
            main(page).getByRole('link', { name, exact: true }),
          ).toHaveAttribute('href', '/devices')
        else
          await expect(
            main(page).getByText(name, { exact: true }),
            'Limited role must not see a cross-domain link',
          ).toHaveCount(0)
      })

      test('Version lock group row', async ({ page }) => {
        const groupName = 'Fixture locked group'
        const api = '/api/v1/version-locks'
        await enter(page, ['fleet.read'], {
          [api]: { items: [] },
          [`${api}/assignments`]: { items: [] },
          [`${api}/drift`]: { items: [] },
          [`${api}/group-locks`]: {
            items: [
              {
                groupId: recordId,
                groupName,
                revision: 1,
                manifestDigest: 'a'.repeat(64),
                snapshotId: 'fixture-snapshot',
                sourceStale: false,
                changedAt: activationAt,
                memberCount: 1,
                conflictCount: 0,
              },
            ],
          },
        })
        await openConsoleTab(page, 'Software', 'Version locks')
        await checkLink(
          main(page).getByRole('table', { name: 'Device group version locks' }),
          groupName,
          `/devices/groups/${recordId}`,
        )
      })
    })
  }
})

test('package categories explain absent data and retry service failures without losing the package filter', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const base = '/api/v1/inventory/homebrew/package-rollups'
  let categoryStatus = 404
  await page.route(
    (url) => url.pathname === base || url.pathname === `${base}/detail`,
    (route) => {
      const url = new URL(route.request().url())
      const kind = url.searchParams.get('kind') === 'cask' ? 'cask' : 'formula'
      const identity = `homebrew/${kind === 'cask' ? 'cask' : 'core'}/fixture-${kind}`
      if (url.pathname.endsWith('/detail'))
        return route.fulfill({
          json: { kind, identity, devices: [], truncated: false },
        })
      return route.fulfill({
        json: {
          items: [
            {
              kind,
              identity,
              devicesInstalled: 2,
              outdatedDevices: 1,
              installation: 'explicit',
              dependencyCount: 0,
              dependentCount: 0,
              asOf: activationAt,
            },
          ],
          truncated: false,
        },
      })
    },
  )
  await page.route('**/api/v1/package-taxonomy/tags', (route) =>
    route.fulfill({ json: { items: [] } }),
  )
  await page.route('**/api/v1/package-taxonomy/packages/*/*', (route) => {
    const segments = new URL(route.request().url()).pathname.split('/')
    const kind = segments.at(-2)
    const identity = decodeURIComponent(segments.at(-1) ?? '')
    if (categoryStatus === 404)
      return route.fulfill({
        status: 404,
        json: {
          error: 'not-found',
          cause: 'The requested resource was not found.',
          retryable: false,
        },
      })
    if (categoryStatus === 503)
      return route.fulfill({
        status: 503,
        json: {
          error: 'unavailable',
          cause: 'A required service is unavailable.',
          retryable: true,
        },
      })
    return route.fulfill({
      json: {
        kind,
        identity,
        automaticTags: ['fixture-category'],
        tags: ['fixture-category'],
        overridden: false,
      },
    })
  })

  for (const kind of ['formula', 'cask']) {
    categoryStatus = 404
    const list = `/software?kind=${kind}&search=fixture&outdated=true&sort=asOf&direction=desc#results`
    await page.goto(list)
    const inventory = page.getByRole('table', { name: 'Fleet packages' })
    await inventory
      .getByRole('link', { name: new RegExp(`fixture-${kind}`, 'u') })
      .click()
    const categories = page
      .getByRole('heading', { name: 'Categories', exact: true })
      .locator('..')
    await expect(
      categories.getByText('No category record is available for this package.'),
      'a documented taxonomy 404 is an empty category state',
    ).toBeVisible()
    await expect(
      categories.getByRole('button', { name: 'Try again' }),
    ).toHaveCount(0)
    await expect(
      page.getByRole('heading', { name: 'Installed versions' }),
    ).toBeVisible()

    categoryStatus = 503
    await page.reload()
    await expect(
      categories.getByText('The package categories could not be loaded'),
    ).toBeVisible()
    await expect(
      page.getByRole('heading', { name: 'Installed versions' }),
    ).toBeVisible()
    categoryStatus = 200
    await categories.getByRole('button', { name: 'Try again' }).click()
    await expect(
      categories.getByRole('list', { name: 'Package categories' }),
    ).toContainText('fixture-category')
    await page.getByRole('link', { name: 'Back to packages' }).click()
    await expect(page).toHaveURL(new URL(list, localOrigin).href)
    await expect(page.locator('#package-search')).toHaveValue('fixture')
  }
})

test('software workflows show configured apps before observations and open independent signed package records', async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await installConsole(page, { signedInOwner: true })
  const app = {
    id: '13500000-0000-4000-8000-000000000011',
    identifier: 'com.example.fixture.mobile',
    displayName: 'Fixture mobile app',
    source: 'app-store',
    appStoreId: '123456',
    bundleId: null,
  }
  const [library] = retainedAppsFixture.libraries
  const source = library!.asset.snapshot!
  let firstUse = true
  await page.route('**/api/v1/mdm/apps-catalogue', (route) =>
    route.fulfill({
      json: firstUse
        ? {
            status: 'no-library',
            asOf: activationAt,
            libraries: [],
            iosApps: [],
          }
        : {
            ...retainedAppsFixture,
            iosApps: [app],
            libraries: [
              {
                ...library,
                asset: {
                  ...library!.asset,
                  snapshot: {
                    ...source,
                    rows: source.rows.map((row, index) =>
                      index === 0
                        ? {
                            ...row,
                            adamId: app.appStoreId,
                            bundleIdentifier: null,
                          }
                        : row,
                    ),
                  },
                },
              },
            ],
          },
    }),
  )
  const item = packageItemFixture.item
  const signedPath = '/api/v1/mdm/package-catalogue'
  let listTruncated = false
  let promoted = false
  await page.route(`**${signedPath}`, (route) =>
    route.fulfill({
      json: {
        ...packageCatalogueFixture,
        truncated: listTruncated,
        items: listTruncated
          ? [
              {
                ...item,
                id: '13500000-0000-4000-8000-000000000012',
                displayName: 'Other signed tool',
              },
            ]
          : [item],
      },
    }),
  )
  await page.route(`**${signedPath}/items/${item.id}`, (route) => {
    const replacement = packageItemFixture.revisions[0]!
    return route.fulfill({
      json: !promoted
        ? packageItemFixture
        : {
            ...packageItemFixture,
            item: {
              ...item,
              activeRevision: {
                id: replacement.id,
                number: replacement.number,
                targetVersion: replacement.targetVersion,
                packageSha256: replacement.packageSha256,
                minimumMacOS: replacement.minimumMacOS,
                minimumMacOSSource: replacement.minimumMacOSSource,
              },
            },
            revisions: packageItemFixture.revisions.map((revision) => ({
              ...revision,
              active: revision.id === replacement.id,
              approval:
                revision.id === replacement.id
                  ? packageItemFixture.revisions[1]!.approval
                  : revision.approval,
            })),
          },
    })
  })
  await page.goto('/')
  await openConsoleSection(page, 'Software')
  const relatedSoftware = page.getByRole('button', {
    name: 'Related software',
    exact: true,
  })
  await expect(relatedSoftware).toHaveAttribute('aria-expanded', 'false')
  await relatedSoftware.click()
  await expect(relatedSoftware).toHaveAttribute('aria-expanded', 'true')
  const workflows = page.getByRole('navigation', { name: 'Software workflows' })
  await expect(
    workflows.getByRole('link', { name: 'Software requests' }),
  ).toHaveCount(0)
  await expect(
    workflows.getByRole('link', { name: 'Homebrew policy', exact: true }),
  ).toHaveCount(0)
  await workflows.getByRole('link', { name: 'Updates', exact: true }).click()
  await expect(page).toHaveURL(
    new URL('/software?outdated=true', localOrigin).href,
  )
  await expect(
    workflows.getByRole('link', { name: 'All installed packages' }),
  ).toHaveAttribute('href', '/software')
  await openConsoleTab(page, 'Software', 'Catalogue')
  await expect(
    page.getByText(
      'No managed app declarations are assigned to iPhone or iPad.',
    ),
  ).toBeVisible()
  await expect(
    page.getByText(/No Apps and Books library is registered/u),
  ).toBeVisible()
  firstUse = false
  await page.getByRole('button', { name: 'Refresh', exact: true }).click()
  const apps = page.getByRole('table', {
    name: 'Configured iPhone and iPad apps',
  })
  const configured = apps.getByRole('row').filter({ hasText: app.displayName })
  await expect(configured).toContainText('Assigned declaration')
  await expect(configured).toContainText('App Store')
  await expect(page.locator('table').first()).toHaveAccessibleName(
    'Configured iPhone and iPad apps',
  )
  await expect(configured.locator('time:visible')).toHaveAttribute(
    'datetime',
    new Date(source.recordedAt).toISOString(),
  )
  await configured.getByText('Licence records (1)', { exact: true }).click()
  await expect(configured).toContainText('Available 0')
  await expect(configured).not.toContainText('Installed')

  await expect(
    page
      .locator('#console-content')
      .getByRole('link', { name: 'Browse signed Mac packages', exact: true }),
  ).toHaveCount(0)
  await openConsoleTab(page, 'Software', 'Signed packages')
  const search = page.getByLabel('Search catalogue items')
  await search.fill('Example')
  const catalogue = page.getByRole('table', { name: 'Catalogue items' })
  const entry = catalogue.getByRole('link', { name: item.displayName })
  await expect(entry).toHaveAttribute(
    'href',
    new RegExp(`search=Example&item=${item.id}`, 'u'),
  )
  await expect(
    page.locator('#console-content').getByRole('link', {
      name: 'Search managed apps and licences',
      exact: true,
    }),
  ).toHaveAttribute('href', '/library/apps?search=Example')
  const filtered = page.url()
  await entry.click()
  await expect(
    page.getByRole('heading', { name: item.displayName, level: 1 }),
  ).toBeVisible()
  await expect(catalogue).toHaveCount(0)
  const recordViews = page.getByRole('navigation', {
    name: 'Signed package record',
  })
  await recordViews
    .getByRole('link', { name: 'Assignments', exact: true })
    .click()
  await expect(page).toHaveURL(/#signed-package-assignments$/u)
  await expect(
    page.getByRole('heading', { name: 'Assignments', exact: true }),
  ).toBeInViewport()
  await recordViews
    .getByRole('link', { name: 'Self-service', exact: true })
    .click()
  await expect(page).toHaveURL(/#signed-package-self-service$/u)
  await expect(
    page.getByRole('heading', { name: 'Self-service', exact: true }),
  ).toBeInViewport()
  await recordViews
    .getByRole('link', { name: 'Revisions', exact: true })
    .click()
  await expect(page).toHaveURL(/#signed-package-revisions$/u)
  await expect(page.locator('#signed-package-revisions')).toBeVisible()
  await expect(
    page.getByText('Active catalogue version: 1.2.3 (revision 1)', {
      exact: true,
    }),
  ).toBeVisible()

  listTruncated = true
  promoted = true
  await page.reload()
  await expect(
    page.getByRole('heading', { name: item.displayName, level: 1 }),
  ).toBeVisible()
  await expect(
    page.getByText('Active catalogue version: 1.2.3 (revision 2)', {
      exact: true,
    }),
  ).toBeVisible()
  await expect(
    page.getByText('Active catalogue version: 1.2.3 (revision 1)', {
      exact: true,
    }),
  ).toHaveCount(0)
  await page.getByRole('link', { name: 'Back to signed packages' }).click()
  await expect(page).toHaveURL(filtered)
  await expect(search).toHaveValue('Example')
})

test('compliance investigates evidence, returns to a finding and opens management separately', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  const [failed, stale] = postureFleetFixture.devices.slice(1, 3)
  const contact = '2026-10-30T11:50:00Z'
  const record = (enrolmentId: string, deviceName: string) => ({
    ...mdmDetailFixture,
    enrolment: {
      ...mdmDetailFixture.enrolment,
      enrolmentId,
      deviceName,
      lastSeenAt: contact,
      correlation: 'uncorrelated',
    },
  })
  await installMDMSoftwareFixture(page, [
    record(failed!.enrolmentId, 'Fixture failed Mac'),
    record(stale!.enrolmentId, 'Fixture stale Mac'),
  ])
  await page.route(
    (url) => url.pathname === '/api/v1/posture/devices',
    (route) => route.fulfill({ json: postureFleetFixture }),
  )
  await page.route(`**/api/v1/posture/devices/${stale!.enrolmentId}`, (route) =>
    route.fulfill({
      json: {
        ...postureDeviceFixture,
        device: {
          ...postureDeviceFixture.device,
          ...stale,
          deviceName: 'Fixture stale Mac',
        },
        exceptions: [],
      },
    }),
  )
  await page.route('**/api/v1/mdm/declaration-drift', (route) =>
    route.fulfill({
      json: { readAt: postureFleetFixture.asOf, items: [], nextCursor: null },
    }),
  )
  const groupId = '13500000-0000-4000-8000-000000000001'
  await page.route('**/api/v1/device-groups', (route) =>
    route.fulfill({
      json: {
        items: [
          {
            id: groupId,
            name: 'Fixture lab',
            ownership: null,
            description: null,
            kind: 'static',
            currentRevision: 3,
            memberCount: 2,
            endpointCount: 0,
            createdAt: activationAt,
            updatedAt: activationAt,
          },
        ],
        nextCursor: null,
      },
    }),
  )
  let previewRevision = 3
  await page.route(
    `**/api/v1/posture/cohort-exceptions/preview/${groupId}`,
    (route) =>
      route.fulfill({
        json: {
          schemaVersion: 1,
          groupId,
          groupRevision: previewRevision,
          memberCount: previewRevision - 1,
        },
      }),
  )
  const firstRevision = '2026.10.1'
  const nextRevision = '2026.11.1'
  const digest = `sha256:${'a'.repeat(64)}`
  await page.route('**/api/v1/mdm/baseline/bindings', (route) =>
    route.fulfill({
      json: { format: 'brewmdm.macos-baseline.bindings.v1', revisions: [] },
    }),
  )
  await page.route('**/api/v1/mdm/baseline/revisions', (route) =>
    route.fulfill({
      json: {
        format: 'brewmdm.macos-baseline.revisions.v1',
        revisions: [
          { revision: firstRevision, digest },
          { revision: nextRevision, digest },
        ],
      },
    }),
  )
  const diff =
    '{"changes":[{"control":"fixture-firewall","before":false,"after":true}]}'
  await page.route(
    `**/api/v1/mdm/baseline/revisions/${firstRevision}/diff/${nextRevision}`,
    (route) =>
      route.fulfill({
        headers: {
          'Content-Type': 'application/json',
          'Content-Disposition': `attachment; filename="brewmdm-macos-baseline-diff-${firstRevision}-to-${nextRevision}.json"`,
        },
        body: diff,
      }),
  )

  await page.goto('/')
  await openConsoleSection(page, 'Security')
  const findings = page.getByRole('table', {
    name: 'Compliance findings by rule',
  })
  const search = page.getByRole('searchbox', { name: 'Search rules' })
  await search.fill('FileVault')
  await page
    .getByRole('combobox', { name: 'Show rules' })
    .selectOption('failing')
  const rule = findings.getByRole('row').filter({ hasText: 'FileVault on' })
  await expect(findings.locator('tbody tr')).toHaveCount(1)
  await expect(rule).toContainText('1 failed')
  await expect(rule).toContainText('1 stale')
  await expect(rule.locator('time')).toHaveAttribute(
    'datetime',
    '2026-10-30T12:00:00.000Z',
  )
  const filtered = page.url()
  await rule
    .getByRole('link', { name: 'Inspect unknown devices for FileVault on' })
    .click()
  const drill = page.getByRole('table', {
    name: 'Unknown devices for FileVault on',
  })
  const staleDevice = drill
    .getByRole('row')
    .filter({ hasText: 'Fixture stale Mac' })
  await expect(staleDevice.getByRole('cell', { name: /^Stale/u })).toBeVisible()
  await expect(staleDevice.locator('time').first()).toHaveAttribute(
    'datetime',
    new Date(contact).toISOString(),
  )
  await expect(staleDevice.locator('time').last()).toHaveAttribute(
    'datetime',
    '2026-10-29T06:00:00.000Z',
  )
  const affected = page.getByRole('searchbox', {
    name: 'Search affected devices',
  })
  await affected.fill('unmatched')
  await expect(drill).toContainText('No affected devices match')
  await expect(findings).toHaveCount(0)
  await affected.fill('stale Mac')
  await expect(staleDevice).toBeVisible()
  await expect(page).toHaveURL(/device=stale\+Mac/)
  const drillHref = page.url()
  await staleDevice.getByRole('link', { name: 'Fixture stale Mac' }).click()
  await expect(page).toHaveURL(
    new RegExp(
      `/devices/enrolments/${stale!.enrolmentId}\\?.*#posture-result-storage-encryption$`,
      'u',
    ),
  )
  await page.getByRole('link', { name: 'Back to results' }).click()
  await expect(page).toHaveURL(drillHref)
  await expect(affected).toHaveValue('stale Mac')
  await expect(staleDevice).toBeVisible()
  await page.getByRole('link', { name: 'Back to findings' }).click()
  await expect(page).toHaveURL(filtered)
  await expect(search).toHaveValue('FileVault')
  await search.fill('No policy deviation')
  await page
    .getByRole('link', {
      name: 'Inspect failing devices for No policy deviation',
    })
    .click()
  await expect(
    page.getByRole('table', {
      name: 'Failing devices for No policy deviation',
    }),
  ).toContainText('Homebrew')
  await affected.fill('unmatched')
  await expect(
    page.getByRole('heading', { name: 'No policy deviation' }),
  ).toBeVisible()
  await page.getByRole('link', { name: 'Back to findings' }).click()
  await expect(search).toHaveValue('No policy deviation')
  await openConsoleTab(page, 'Security', 'macOS baseline')
  await page.getByRole('link', { name: 'Published revisions' }).click()
  await page.getByRole('button', { name: 'Show diff' }).click()
  await expect(page.getByTestId('baseline-diff')).toHaveText(diff)
  await page.getByLabel('From revision').selectOption(nextRevision)
  await expect(page.getByTestId('baseline-diff')).toHaveCount(0)

  await page.goto('/compliance?rules=failing')
  await openConsoleTab(page, 'Security', 'Exceptions')
  await expect(
    page.getByRole('table', { name: 'Devices', exact: true }),
  ).toHaveCount(0)
  await page
    .getByRole('button', { name: 'Grant exception', exact: true })
    .click()
  const exception = page.getByRole('dialog', {
    name: 'Grant a device group exception',
  })
  await exception
    .getByLabel('Device group', { exact: true })
    .selectOption({ label: 'Fixture lab' })
  await expect(exception).toContainText(
    /revision 3.*2 distinct MDM enrolments/u,
  )
  previewRevision = 4
  await exception.getByRole('button', { name: 'Refresh membership' }).click()
  await expect(exception).toContainText(
    /revision 4.*3 distinct MDM enrolments/u,
  )
  await exception.getByRole('button', { name: 'Cancel', exact: true }).click()
  await page
    .getByRole('dialog', { name: 'Discard unsaved changes?' })
    .getByRole('button', { name: 'Discard', exact: true })
    .click()
  await openConsoleTab(page, 'Security', 'Device posture')
  await expect(
    page.getByRole('table', { name: 'Devices', exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Grant exception' }),
  ).toHaveCount(0)
})

test('quiet hours reviews named current members and requires review after a membership change', async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await page.emulateMedia({ colorScheme: 'dark' })
  await installConsole(page, { signedInOwner: true })
  const groupIds = [
    '13500000-0000-4000-8000-000000000001',
    '13500000-0000-4000-8000-000000000002',
  ]
  const names = ['Fixture phones', 'Fixture lab Macs']
  const enrolmentId = '13500000-0000-4000-8000-000000000003'
  let currentRevision = 1
  let restricted = false
  const group = (index: number) => ({
    id: groupIds[index],
    name: names[index],
    ownership: null,
    description: null,
    kind: 'static',
    currentRevision: index === 1 ? currentRevision : 1,
    memberCount: index === 1 ? currentRevision : 1,
    endpointCount: index === 1 ? currentRevision : 0,
    createdAt: activationAt,
    updatedAt: activationAt,
  })
  await page.route('**/api/v1/device-groups', (route) =>
    route.fulfill({
      json: { items: [group(0), group(1)], nextCursor: null },
    }),
  )
  for (const [index, id] of groupIds.entries()) {
    await page.route(`**/api/v1/device-groups/${id}`, (route) => {
      if (restricted)
        return route.fulfill({ status: 403, json: { error: 'forbidden' } })
      const details = group(index)
      return route.fulfill({
        json: {
          result: {
            group: details,
            replayed: false,
            revision: {
              groupId: id,
              revision: details.currentRevision,
              name: details.name,
              description: null,
              membershipDigest: 'A'.repeat(43),
              endpointIds:
                index === 0
                  ? []
                  : currentRevision === 1
                    ? [device.id]
                    : [device.id, '13500000-0000-4000-8000-000000000004'],
              mdmMembers: index === 0 ? [{ enrolmentId, source: 'mdm' }] : [],
              createdByUserId: owner.userId,
              createdAt: activationAt,
            },
          },
        },
      })
    })
  }
  let saved:
    | {
        name: string
        scope: { fleetWide: boolean; groupIds: string[] }
      }
    | undefined
  let writes = 0
  let items: unknown[] = []
  await page.route('**/api/v1/maintenance-windows', async (route) => {
    if (route.request().method() === 'GET')
      return route.fulfill({ json: { items } })
    writes++
    saved = route.request().postDataJSON() as typeof saved
    const window = {
      fixedTimezone: '',
      fixedStart: '',
      fixedEnd: '',
      localStart: '',
      localEnd: '',
      ...route.request().postDataJSON(),
      id: '13500000-0000-4000-8000-000000000005',
      enabled: true,
      createdAt: activationAt,
      updatedAt: activationAt,
    }
    items = [window]
    return route.fulfill({ status: 201, json: { window } })
  })
  await page.goto('/')
  await openConsoleTab(page, 'Security', 'Quiet hours')
  await page.getByRole('button', { name: 'Create quiet hours' }).click()
  const dialog = page.getByRole('dialog', { name: 'Create quiet hours' })
  const submit = dialog.getByRole('button', {
    name: 'Create quiet hours',
    exact: true,
  })
  const review = dialog.getByRole('region', { name: 'Quiet hours impact' })
  await expect(review).toContainText('All current and future devices')
  await dialog.getByLabel('Name', { exact: true }).fill('Fixture freeze')
  await dialog.getByRole('radio', { name: 'Selected device groups' }).check()
  await dialog.getByRole('checkbox', { name: 'Select Fixture phones' }).check()
  await expect(review).toContainText('0 distinct agent-managed devices')
  await expect(review).toContainText('1 MDM-only group member is outside')
  await dialog
    .getByRole('checkbox', { name: 'Select Fixture lab Macs' })
    .check()
  await expect(review).toContainText(
    '1 distinct agent-managed device in the selected groups now',
  )
  await expect(review).toContainText('09:00 to 17:00')

  restricted = true
  await dialog.getByRole('button', { name: 'Refresh group coverage' }).click()
  await expect(review).toContainText('Device coverage is unknown')
  await expect(submit).toBeDisabled()
  expect(writes).toBe(0)

  restricted = false
  await dialog.getByRole('button', { name: 'Refresh group coverage' }).click()
  await expect(review).toContainText('Fixture lab Macs (revision 1)')
  currentRevision = 2
  await submit.click()
  await expect(dialog.getByRole('alert')).toContainText(
    'Group membership changed',
  )
  await expect(review).toContainText('2 distinct agent-managed devices')
  expect(writes).toBe(0)

  await submit.click()
  await expect(dialog).toHaveCount(0)
  await expect(
    page.getByRole('table', { name: 'Configured quiet hours' }),
  ).toContainText('Fixture freeze')
  expect(writes).toBe(1)
  expect(saved?.scope).toEqual({ fleetWide: false, groupIds })
})

test('operation targets use the authorised device name and copy the original ID from a menu', async ({
  page,
  context,
}) => {
  await installConsole(page)
  const operationId = '55555555-5555-4555-8555-555555555555'
  const endpointId = device.id
  await page.route(`**/api/v1/operations/${operationId}*`, (route) =>
    route.fulfill({
      json: {
        operation: {
          schemaVersion: 1,
          operationId,
          operation: {
            kind: 'homebrew-install',
            target: { kind: 'formula', identity: 'example-package' },
          },
          createdAt: Math.floor(Date.parse('2027-01-01T18:22:00Z') / 1000),
          creator: { kind: 'console-user', userId: owner.userId },
          targetSnapshotDigest: 'a'.repeat(64),
          state: 'active',
          targetCounts: {
            queued: 1,
            offered: 0,
            acknowledged: 0,
            running: 0,
            succeeded: 0,
            failed: 0,
            cancelled: 0,
            expired: 0,
            targetAuthorityRevoked: 0,
          },
          targets: [
            {
              endpointId,
              endpointName: 'Reception Mac',
              state: 'queued',
              attemptCount: 0,
              terminalDisposition: null,
              outputManifest: null,
              outputSummary: null,
            },
          ],
          nextCursor: null,
        },
      },
    }),
  )
  await signIn(page)
  await page.goto('/activity/operations/' + operationId)
  const targets = page.getByRole('table', { name: 'Operation target outcomes' })
  const link = targets.getByRole('link', {
    name: 'View device activity for Reception Mac',
  })
  await expect(link).toHaveText('Reception Mac')
  await expect(link).toHaveAttribute('href', new RegExp(endpointId))
  await expect(targets).not.toContainText(endpointId)
  await context.grantPermissions(['clipboard-read', 'clipboard-write'], {
    origin: new URL(page.url()).origin,
  })
  await targets.getByRole('button', { name: 'Device actions' }).click()
  await page.getByRole('menuitem', { name: 'Copy device ID' }).click()
  await expect
    .poll(() => page.evaluate(() => navigator.clipboard.readText()))
    .toBe(endpointId)
})

for (const theme of ['light', 'dark'] as const) {
  test(`page actions keep a single main action and neutral facts (${theme})`, async ({
    page,
  }) => {
    test.setTimeout(165_000)
    await page.emulateMedia({ colorScheme: theme, reducedMotion: 'reduce' })
    await page.setViewportSize(
      theme === 'light'
        ? { width: 1440, height: 900 }
        : { width: 1280, height: 800 },
    )
    await installRetirementCandidateHandlers(page)
    const violations: string[] = []
    const paths = new Set(consoleRoutes.map((r) => r.testPath))
    for (const path of paths) {
      await page.goto(path)
      const content = page.locator('#console-content')
      await expect(content).toBeVisible()
      await expect(page.getByRole('heading', { level: 1 }).last()).toBeVisible()
      await expect(page.locator('html')).toHaveCSS('color-scheme', theme)
      const { primary, utility, misleading } = await content.evaluate(
        async (root) => {
          await document.fonts.ready
          await new Promise((resolve) =>
            requestAnimationFrame(() => requestAnimationFrame(resolve)),
          )
          const shown = (element: Element) =>
            !!element.getClientRects().length &&
            !element.closest(
              '[role="dialog"],[role="alertdialog"],dialog,[hidden]',
            )
          const label = (element: Element) =>
            (element.getAttribute('aria-label') || element.textContent || '')
              .trim()
              .replace(/\s+/gu, ' ')
          const actions = [
            ...root.querySelectorAll('button,a,[role="button"]'),
          ].filter((el) => shown(el) && el.classList.contains('bg-action'))
          const primary = actions.map(label)
          const utility = actions
            .filter(
              (el) =>
                el.hasAttribute('aria-haspopup') ||
                /^(refresh|apply filters?|filter|clear filters?|more actions|columns|search|next page|previous page)(\b|$)/iu.test(
                  label(el),
                ),
            )
            .map(label)
          const misleading = [...root.querySelectorAll('.ui-badge--warn')]
            .filter(
              (el) =>
                shown(el) &&
                /^(Package: )?(canary|test device|production|formula|cask)$/iu.test(
                  label(el),
                ),
            )
            .map(label)
          return { primary, utility, misleading }
        },
      )
      if (primary.length > 1 || utility.length || misleading.length)
        violations.push(
          path + ' ' + JSON.stringify({ primary, utility, misleading }),
        )
    }
    expect(paths.size).toBeGreaterThan(40)
    expect(violations).toEqual([])
  })
}

for (const theme of ['light', 'dark'] as const) {
  test(`populated requests keep a single create action and outlined facts (${theme})`, async ({
    page,
  }) => {
    await page.emulateMedia({ colorScheme: theme, reducedMotion: 'reduce' })
    await installRetirementCandidateHandlers(page)
    const entries = ['cask', 'formula'].map((kind) => ({
      kind,
      identity: 'fixture/tools/' + kind,
      displayName: 'Fixture ' + kind,
      description: null,
      homepage: null,
      availableVersion: null,
      globalPopularity: null,
      required: false,
      selfInstallable: true,
      selfInstallUnavailableReason: null,
    }))
    await page.route(
      (url) => url.pathname === '/api/v1/catalogue',
      (route) => route.fulfill({ json: { items: entries, nextCursor: null } }),
    )
    await page.route(
      (url) => url.pathname === '/api/v1/catalogue/requests',
      (route) =>
        route.fulfill({
          json: {
            items: entries.map(({ identity, kind }) => ({
              requestId: 'request-' + kind,
              identity,
              kind,
              globalPopularity: null,
              creator: { kind: 'console-user', userId: owner.userId },
              justification: 'Fixture request',
              state: 'pending',
              createdAt: 1786064400,
              stateChangedAt: 1786064400,
              stateChangedByUserId: null,
              rejectionReason: null,
              proposedPolicyRevisionId: null,
              activatedPolicyRevision: null,
            })),
            nextCursor: null,
            limits: {
              justificationUtf8BytesMaximum: 500,
              rejectionReasonUtf8BytesMaximum: 500,
            },
          },
        }),
    )
    await page.route(
      (url) => url.pathname === '/api/v1/devices/' + device.id,
      (route) =>
        route.fulfill({
          json: {
            ...device,
            updateRing: 'canary',
            livenessEvaluation:
              ownerReadResponseFixtures.listDevices.livenessEvaluation,
          },
        }),
    )
    await page.goto('/software/requests')
    const main = page.locator('#console-content')
    for (const table of ['Software requests', 'Catalogue request lifecycle']) {
      if (table === 'Catalogue request lifecycle')
        await page.getByRole('link', { name: 'Catalogue and filters' }).click()
      await expect(
        page
          .getByRole('table', { name: table, exact: true })
          .getByRole('button', { name: 'Approve', exact: true }),
      ).toHaveCount(2)
      await expect
        .soft(main.locator('button.bg-action:visible'))
        .toHaveText(['New software request'], { timeout: 1500 })
    }
    const software = page.getByRole('table', {
      name: 'Eligible software',
      exact: true,
    })
    await expect(software).toContainText('Fixture cask')
    await expect
      .soft(software.locator('.ui-badge--outline'))
      .toHaveText(['Cask', 'Formula'], { timeout: 1500 })
    await page.goto('/devices/' + device.id)
    await expect(main.getByText('Test device', { exact: true })).toBeVisible()
    for (const fact of ['Test device', 'Canary'])
      await expect
        .soft(main.locator('.ui-badge--outline').filter({ hasText: fact }))
        .toHaveCount(1, { timeout: 1500 })
  })
}

test('search action review opens the verified Mac and rechecks the link before any command', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  await seedSearchProof(page)
  const { proof, enrolmentId } = await installVerifiedMac(page)
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/enrolments',
    (route) => route.fulfill({ json: { enrolments: [], nextCursor: null } }),
  )
  const keys: string[] = []
  const writes: string[] = []
  await page.route(
    (url) => url.pathname.startsWith('/api/v1/'),
    (route) => {
      const request = route.request()
      if (request.method() === 'GET') return route.fallback()
      writes.push(new URL(request.url()).pathname)
      keys.push(request.headers()['idempotency-key'] ?? '')
      return route.abort('failed')
    },
  )
  await page.goto('/devices')
  const search = async () => {
    await page.getByRole('button', { name: /^Search/u }).click()
    const palette = page.getByRole('dialog', { name: 'Search BrewMDM' })
    const input = palette.getByRole('combobox')
    await input.fill('restart ' + device.name)
    return {
      palette,
      input,
      result: palette
        .getByRole('option')
        .filter({ hasText: 'Restart ' + device.name }),
    }
  }
  const { palette, input, result } = await search()
  await expect(result).toBeVisible()
  await input.press('Enter')
  await expect(palette).toBeVisible()
  await result.click()
  const dialog = page.getByRole('dialog', { name: 'Restart device?' })
  await expect(dialog).toBeVisible()
  await expect(page).toHaveURL(
    (url) => url.pathname === '/devices/' + device.id,
  )
  await expect(
    page.getByRole('list', { name: 'Connections' }).getByRole('listitem'),
  ).toHaveCount(2)
  await expect(dialog).toContainText(enrolmentId)
  expect(writes).toEqual([])
  const submit = dialog.getByRole('button', { name: 'Restart', exact: true })
  proof.reverse = undefined
  await submit.click()
  await expect(dialog.getByRole('status')).toContainText(
    'could not be verified',
  )
  expect(writes).toEqual([])
  proof.reverse = device.id
  await submit.click()
  await expect(dialog.getByRole('status')).toContainText(
    'The queue result is unknown.',
  )
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
  await page
    .locator('header.device-record__summary')
    .getByRole('button', { name: 'Actions', exact: true })
    .click()
  await page
    .getByRole('button', { name: 'Refresh device', exact: true })
    .click()
  await page.keyboard.press('Escape')
  await expect(page.getByRole('list', { name: 'Connections' })).toBeVisible()
  await (await search()).result.click()
  await expect(dialog.getByRole('status')).toContainText(
    'The queue result is unknown. Retrying uses the same request.',
  )
  expect(keys).toHaveLength(1)
  await submit.click()
  await expect.poll(() => keys.length).toBe(2)
  expect(keys[0]).toBeTruthy()
  expect(keys[1]).toBe(keys[0])
  expect(writes).toEqual(
    Array(2).fill(
      '/api/v1/mdm/enrolments/' + enrolmentId + '/remote-operations',
    ),
  )
})

for (const result of ['immediate reply', 'late reply', 'lost reply'] as const) {
  test(`a search retirement review keeps its agent receipt and stays closed after pairing returns (${result})`, async ({
    page,
  }) => {
    await installConsole(page, { signedInOwner: true })
    await seedSearchProof(page)
    const { proof, enrolmentId } = await installVerifiedMac(page)
    await page.route(
      (url) => url.pathname === '/api/v1/mdm/enrolments',
      (route) => route.fulfill({ json: { enrolments: [], nextCursor: null } }),
    )
    const lostReply = result === 'lost reply'
    let releaseReceipt: () => void = () => {}
    const delayedReceipt = new Promise<void>((resolve) => {
      releaseReceipt = resolve
    })
    const keys: string[] = []
    await page.route('**/api/v1/mdm/enrolment-retirements', async (route) => {
      expect(route.request().method()).toBe('POST')
      const firstRequest = keys.length === 0
      expect(route.request().postDataJSON()).toEqual(
        firstRequest ? { enrolmentId } : { enrolmentId, receiptOnly: true },
      )
      keys.push(route.request().headers()['idempotency-key'] ?? '')
      proof.enrolmentState = 'retired'
      proof.reverse = undefined
      if (lostReply && firstRequest) return route.abort('failed')
      if (result === 'late reply') await delayedReceipt
      return route.fulfill({
        json: {
          schemaVersion: 1,
          receipt: {
            retirementId: '55555555-5555-4555-8555-555555555555',
            retiredByOwnerUserId: owner.userId,
            retiredAt: '2026-10-25T09:00:00Z',
            targetEnrolmentId: enrolmentId,
            enrolmentIds: [enrolmentId],
            publicState: 'retired',
            identityDisposition: 'retired-enrolment-denied',
            identityCount: 1,
            lineageCount: 1,
            parkedCommandCount: 0,
          },
        },
      })
    })
    const chooseDevice = async () => {
      await page.getByRole('button', { name: /^Search/u }).click()
      const palette = page.getByRole('dialog', { name: 'Search BrewMDM' })
      await palette.getByRole('combobox').fill('retire ' + device.name)
      await palette
        .getByRole('option')
        .filter({ hasText: 'Retire ' + device.name })
        .click()
    }
    await page.goto('/devices')
    await chooseDevice()
    const dialog = page.getByRole('dialog', { name: /^Retire /u })
    await expect(dialog).toContainText(enrolmentId)
    await expect(page).toHaveURL(
      (url) => url.pathname === '/devices/' + device.id,
    )
    expect(keys).toHaveLength(0)
    try {
      await dialog
        .getByRole('button', { name: 'Retire enrolment', exact: true })
        .click()
      if (result === 'late reply') {
        await expect.poll(() => keys.length).toBe(1)
        await page.evaluate(() =>
          document.dispatchEvent(new Event('visibilitychange')),
        )
        await expect(dialog).toBeHidden()
        await expect(
          page.getByRole('status', { name: 'MDM lifecycle receipt' }),
        ).toHaveCount(0)
      }
    } finally {
      releaseReceipt()
    }
    if (lostReply) {
      await expect(dialog.getByRole('alert')).toContainText(/outcome.*unknown/u)
      await page.evaluate(() =>
        document.dispatchEvent(new Event('visibilitychange')),
      )
      await expect(dialog).toBeHidden()
      const recovery = page.getByRole('region', {
        name: 'Check MDM retirement receipt',
      })
      await expect(recovery).toContainText(enrolmentId)
      expect(keys).toHaveLength(1)
      await recovery.getByRole('button', { name: 'Check receipt' }).click()
    }
    const receipt = page.getByRole('status', { name: 'MDM lifecycle receipt' })
    await expect(receipt).toContainText(enrolmentId)
    await expect(receipt).toContainText('Enrolment retired.')
    await expect(
      page.getByRole('region', { name: 'MDM record evidence' }),
    ).toHaveCount(0)
    await expect(dialog).toBeHidden()
    const requestCount = lostReply ? 2 : 1
    expect(keys).toHaveLength(requestCount)
    expect(keys[0]).toMatch(/^[a-f0-9-]{36}$/u)
    if (lostReply) expect(keys[1]).toBe(keys[0])
    const homebrewSummary = page
      .getByRole('complementary', { name: 'Device summary' })
      .filter({ hasText: 'Homebrew policy' })
    await expect(
      homebrewSummary.getByText('Homebrew inventory', { exact: true }),
    ).toBeVisible()

    proof.enrolmentState = 'active'
    proof.reverse = device.id
    await page.evaluate(() =>
      document.dispatchEvent(new Event('visibilitychange')),
    )
    await expect(page.getByRole('list', { name: 'Connections' })).toBeVisible()
    await expect(receipt).toContainText('Enrolment retired.')
    await expect(dialog).toHaveCount(0)
    await expect(
      homebrewSummary.getByText('Homebrew policy', { exact: true }),
    ).toBeVisible()
    expect(keys).toHaveLength(requestCount)
    await chooseDevice()
    await expect(dialog).toContainText(enrolmentId)
    expect(keys).toHaveLength(requestCount)
  })
}

test('search action review refuses missing or changed Mac proof and a role without the action', async ({
  page,
}) => {
  await installConsole(page, { signedInOwner: true })
  await seedSearchProof(page)
  const { proof } = await installVerifiedMac(page)
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/enrolments',
    (route) => route.fulfill({ json: { enrolments: [], nextCursor: null } }),
  )
  const writes: string[] = []
  page.on('request', (request) => {
    if (
      request.method() !== 'GET' &&
      new URL(request.url()).pathname.startsWith('/api/v1/')
    )
      writes.push(request.url())
  })
  const search = async () => {
    await page.goto('/devices')
    await page.getByRole('button', { name: /^Search/u }).click()
    const palette = page.getByRole('dialog', { name: 'Search BrewMDM' })
    await palette.getByRole('combobox').fill('restart ' + device.name)
    return palette
  }
  proof.reverse = undefined
  let palette = await search()
  await expect(palette.getByRole('status')).toHaveText(/^0 results/u)
  await expect(palette.getByRole('option')).toHaveCount(0)
  proof.reverse = device.id
  palette = await search()
  const result = palette
    .getByRole('option')
    .filter({ hasText: 'Restart ' + device.name })
  await expect(result).toBeVisible()
  proof.reverse = undefined
  await result.click()
  await expect(
    page.getByText(/No unique verified MDM connection/u),
  ).toBeVisible()
  await expect(
    page.getByRole('dialog', { name: 'Restart device?' }),
  ).toHaveCount(0)
  proof.reverse = device.id
  // A later successful poll restores the connection, never the stale choice.
  await page.evaluate(() =>
    document.dispatchEvent(new Event('visibilitychange')),
  )
  await expect(page.getByRole('list', { name: 'Connections' })).toBeVisible()
  await expect(
    page
      .getByRole('region', { name: 'MDM record evidence' })
      .getByRole('button', { name: 'MDM actions', exact: true }),
  ).toHaveAttribute('aria-expanded', 'false')
  await expect(
    page.getByRole('dialog', { name: 'Restart device?' }),
  ).toHaveCount(0)
  await installScopedLinkSession(page, true)
  palette = await search()
  await expect(palette.getByRole('status')).toHaveText(/\d+ results?/u)
  await expect(
    palette.getByRole('option').filter({ hasText: 'Restart ' + device.name }),
  ).toHaveCount(0)
  expect(writes).toEqual([])
})
