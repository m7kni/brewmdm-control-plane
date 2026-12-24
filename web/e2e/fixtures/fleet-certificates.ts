import { Buffer } from 'node:buffer'
import type { Page } from '@playwright/test'
import limits from '../../../internal/mdm/inventory/inventory-limits.v1.json' with { type: 'json' }
import {
  runtimeSettingsPath,
  type RuntimeSettingsView,
} from '../../src/features/runtime-settings/runtime-settings-api'

const issuer = '1234567890abcdef'.repeat(4)
const profile = 'fedcba0987654321'.repeat(4)
// The previous page ends at this synthetic key, before both returned rows.
// The server encodes UTC RFC3339Nano expiry, enrolment UUID and fingerprint.
const previousExpiry = '2026-10-19T14:15:16Z'
const previousEnrolment = '11111111-1111-4111-8111-111111111111'
const previousFingerprint = '0123456789abcdef'.repeat(4)
const previousPageKey = [
  previousExpiry,
  previousEnrolment,
  previousFingerprint,
].join('|')
const firstPageFilters = { state: 'expiring', issuer, profile }
const filters = {
  ...firstPageFilters,
  cursor: Buffer.from(previousPageKey, 'utf8').toString('base64url'),
}
export const certificateListHref = `/devices/certificates?${new URLSearchParams(filters)}`

export const certificateRow = {
  deviceName: null,
  logicalName: null,
  modelName: 'iPhone',
  serialNumber: 'SYNTHETIC-SERIAL',
  fingerprint: 'abcdef0123456789'.repeat(4),
  subjectCommonName: 'Fixture device certificate',
  issuerCommonName: 'Fixture issuing CA',
  issuer,
  profile,
  state: filters.state,
  expiresAt: '2026-10-20T14:15:16.000Z',
  observedAt: '2026-10-15T11:00:00.000Z',
}

export const certificateWarningDays = 14
export const certificateWarningKey =
  'mdm.inventory.certificateExpiryThresholdDays'
export const certificateWarningLabel = 'Certificate expiry warning (days)'

export async function installCertificateWarningSetting(page: Page) {
  await page.route(
    (url) => url.pathname === runtimeSettingsPath,
    (route) =>
      route.fulfill({
        json: {
          settings: [
            {
              key: certificateWarningKey,
              group: 'device-inventory',
              groupLabel: 'Device inventory',
              label: certificateWarningLabel,
              description:
                'How many days before expiry a fleet certificate shows as expiring.',
              effect: null,
              kind: 'integer',
              unit: null,
              minimum: limits.fleetCertificateExpiryThresholdMinimumDays,
              maximum: limits.fleetCertificateExpiryThresholdMaximumDays,
              maxItems: null,
              maxLength: null,
              default: limits.fleetCertificateExpiryThresholdDefaultDays,
              value: certificateWarningDays,
              isDefault: false,
              revision: 1,
              updatedAt: '2026-10-15T10:00:00Z',
              updatedBy: null,
            },
          ],
          features: [],
          writeAvailable: false,
        } satisfies RuntimeSettingsView,
      }),
  )
}

function matches(params: URLSearchParams, expected: Record<string, string>) {
  return (
    params.size === Object.keys(expected).length &&
    Object.entries(expected).every(([key, value]) => params.get(key) === value)
  )
}

type Result = 'populated' | 'empty' | 'failed'

export async function installFleetCertificateFixture(
  page: Page,
  enrolmentId: string,
  initial: Result,
) {
  let pending: Promise<void>
  let result: Result
  let release!: () => void

  function hold(next: Result) {
    result = next
    pending = new Promise<void>((resolve) => {
      release = resolve
    })
  }
  hold(initial)

  const requests: Record<string, string>[] = []
  const items = [
    { ...certificateRow, enrolmentId },
    {
      ...certificateRow,
      enrolmentId,
      fingerprint: '9876543210fedcba'.repeat(4),
      subjectCommonName: undefined,
      issuerCommonName: undefined,
      expiresAt: '2026-10-21T14:15:16.000Z',
    },
  ]
  const previous = {
    ...certificateRow,
    enrolmentId: previousEnrolment,
    fingerprint: previousFingerprint,
    expiresAt: previousExpiry,
  }
  const partial = {
    ...previous,
    subjectCommonName: undefined,
    issuerCommonName: undefined,
    issuer: null,
    profile: null,
  }
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/fleet-certificates',
    async (route) => {
      const params = new URL(route.request().url()).searchParams
      requests.push(Object.fromEntries(params))
      const firstPage = matches(params, firstPageFilters)
      const savedPage = matches(params, filters)
      const unfiltered = params.size === 0
      if (
        route.request().method() !== 'GET' ||
        !(firstPage || savedPage || unfiltered)
      ) {
        return route.fulfill({ status: 400, json: {} })
      }
      const response = result
      await pending
      if (response === 'failed') {
        return route.fulfill({ status: 503, json: {} })
      }
      return route.fulfill({
        json: {
          thresholdDays: certificateWarningDays,
          items:
            response === 'empty'
              ? []
              : savedPage
                ? items
                : firstPage
                  ? [previous]
                  : [partial],
          nextCursor:
            response === 'populated' && firstPage ? filters.cursor : null,
        },
      })
    },
  )
  return { filters, firstPageFilters, hold, release: () => release(), requests }
}
