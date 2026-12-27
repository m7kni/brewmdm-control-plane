import { useEffect, useMemo, useState } from 'react'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import {
  createOwnerApiClient,
  OwnerApiError,
  type OIDCConnectionView,
} from '../../admin-api'
import type { ConsoleCapability } from '../../auth-client'
import { consoleHref } from '../../lib/console-links'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  adeTokenRenewalRunbookHref,
  connectorGuideHrefs,
} from '../../lib/runbook-links'
import type {
  CredentialAlarm,
  CredentialAlarmRead,
} from '../../app/platform-health-api'
import {
  shellHealthReadCapabilities,
  useShellHealthReads,
} from '../../app/shell-health-reads'
import {
  getPushOnboardingStatus,
  type PushOnboardingStatus,
} from '../mdm-onboarding/mdm-onboarding-api'
import {
  listServiceCertificates,
  type DeliveryState,
  type ServiceCertificateSummary,
} from '../mdm-service-certificates/service-certificates-api'
import {
  readIssuerStatus,
  type IssuerStatus,
} from '../enrolment-issuer/enrolment-issuer-api'
import type { ADEPage, ADETokenStatus, ADETokenSync } from '../fleet/ade-api'
import {
  notificationSinkFailing,
  type NotificationSink,
} from '../notifications/notifications-api'
import {
  inCatalogue,
  type AppsLocationsRead,
  type AppsLocationState,
} from '../mdm-apps-locations/apps-locations-api'

export type ConnectorId =
  | 'push-certificate'
  | 'service-certificates'
  | 'enrolment-issuer'
  | 'identity-provider'
  | 'notification-sink'
  | 'ade-token'
  | 'apps-token'

/**
 * configured: read and nothing to do. attention: read and failing or expiring.
 * not-configured: read and absent. unavailable: the read was refused or failed, and
 * the row says why. unknown: this session does not or cannot read it here.
 */
export type ConnectorState =
  'configured' | 'attention' | 'not-configured' | 'unavailable' | 'unknown'

export interface ConnectorAction {
  readonly label: string
  readonly href: string
}

export interface ConnectorRow {
  readonly id: ConnectorId
  readonly name: string
  readonly state: ConnectorState
  readonly detail: string
  readonly expiresAt: string | null
  readonly action: ConnectorAction | null
  /** Where what the connector supplies is used, once there is something there. */
  readonly related?: ConnectorAction
  /** Existing instructions for work the console cannot perform. */
  readonly recovery?: ConnectorAction
  readonly evidence?: { readonly source: string; readonly at: string }
  /** Local device sync evidence, separate from ADE token registration or expiry. */
  readonly adeSync?: Pick<
    ADEPage['sync'] | ADETokenSync,
    'status' | 'completedAt'
  >
  readonly expiryState?: 'expiring' | 'expired'
  /**
   * The row keeps setup open: its state is known and needs doing (not
   * configured, or needs attention), on a connector this session can act on.
   * An unread or unavailable row never does.
   */
  readonly holdsSetup: boolean
}

/**
 * One connector read: absent capability, still loading, refused or failed with
 * its cause, not read on this surface, or a value.
 */
export type ConnectorRead<T> =
  | { readonly kind: 'denied' }
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed'; readonly cause: string }
  | { readonly kind: 'not-read' }
  | { readonly kind: 'ready'; readonly value: T }

export interface ConnectorReads {
  readonly push: ConnectorRead<PushOnboardingStatus>
  readonly alarms: ConnectorRead<CredentialAlarmRead>
  readonly serviceCertificates: ConnectorRead<
    readonly ServiceCertificateSummary[]
  >
  readonly enrolmentIssuer: ConnectorRead<IssuerStatus>
  readonly identityProvider: ConnectorRead<OIDCConnectionView>
  readonly notificationSinks: ConnectorRead<readonly NotificationSink[]>
  readonly adeToken: ConnectorRead<ADETokenStatus>
  /** Null when this server does not route location registration. */
  readonly appsLocations: ConnectorRead<AppsLocationsRead | null>
}

/** What this session may do beyond reading; the server remains the authority. */
export interface ConnectorSession {
  readonly registerAppsLocation: boolean
  /** Absent means it may: only a session known to be view-only loses the action. */
  readonly configureIdentityProvider?: boolean
}

/** What the single sign-on routes need to configure a connection. */
export const configureIdentityProviderCapability =
  'access.mutate' as const satisfies ConsoleCapability

/**
 * Registering a location needs the Owner: device.approve is reserved to the
 * immutable Owner preset, which is the authority the route requires.
 */
export const registerAppsLocationCapability =
  'device.approve' as const satisfies ConsoleCapability

/** The capability each connector read needs; the server remains the authority. */
export const connectorReadCapabilities = {
  push: 'device.approve',
  alarms: shellHealthReadCapabilities.alarms,
  serviceCertificates: 'endpoint-secrets.manage',
  enrolmentIssuer: 'endpoint-secrets.manage',
  identityProvider: 'access.read',
  notificationSinks: shellHealthReadCapabilities.notificationSinks,
  adeToken: 'fleet.read',
  appsLocations: 'fleet.read',
} as const satisfies Record<keyof ConnectorReads, ConsoleCapability>

const connectorDestinations = {
  'push-certificate': '/settings/mdm-onboarding',
  'service-certificates': '/settings/service-certificates',
  'enrolment-issuer': '/settings/enrolment-identity-issuer',
  'identity-provider': '/settings/authentication',
  'notification-sink': '/settings/notifications',
  'apps-token': '/settings/apps-and-books',
} as const

const failingDeliveryStates: ReadonlySet<DeliveryState> = new Set([
  'install-failed',
  'renewal-failed',
  'issuer-unavailable',
  'expired',
  'revoked',
])

/** The row for a read that produced no value. */
function unreadState(read: ConnectorRead<unknown>): ConnectorState {
  if (read.kind === 'failed') return 'unavailable'
  return 'unknown'
}

function unreadDetail(read: ConnectorRead<unknown>): string {
  if (read.kind === 'denied')
    return 'This role cannot read the status of this connector.'
  if (read.kind === 'failed')
    return `The status could not be read. ${read.cause}`
  if (read.kind === 'not-read') return 'Its status is on Settings > Setup.'
  return 'Reading status.'
}

/** A session can act on a connector whose read it holds the capability for. */
function actionable(read: ConnectorRead<unknown>): boolean {
  return read.kind !== 'denied'
}

function holdsSetup(read: ConnectorRead<unknown>, state: ConnectorState) {
  return (
    actionable(read) && (state === 'not-configured' || state === 'attention')
  )
}

function action(
  read: ConnectorRead<unknown>,
  state: ConnectorState,
  noun: string,
  href: string,
): ConnectorAction | null {
  if (!actionable(read)) return null
  const verb =
    state === 'not-configured'
      ? 'Set up'
      : state === 'attention'
        ? 'Review'
        : 'Open'
  return { label: `${verb} ${noun}`, href }
}

function row(
  base: { readonly id: ConnectorId; readonly name: string },
  read: ConnectorRead<unknown>,
  state: ConnectorState,
  detail: string,
  expiresAt: string | null,
  noun: string,
  href: string,
): ConnectorRow {
  return {
    ...base,
    state,
    detail,
    expiresAt,
    action:
      base.id === 'push-certificate' && read.kind !== 'ready'
        ? null
        : action(read, state, noun, href),
    holdsSetup: holdsSetup(read, state),
  }
}

function unreadRow(
  base: { readonly id: ConnectorId; readonly name: string },
  read: ConnectorRead<unknown>,
  noun: string,
  href: string,
): ConnectorRow {
  return row(
    base,
    read,
    unreadState(read),
    unreadDetail(read),
    null,
    noun,
    href,
  )
}

// Both API reads supply UTC timestamps; preserve their fractional precision.
function orderedTimestamp(value: string): string {
  return value.slice(0, 19) + value.slice(20, -1).padEnd(9, '0')
}

function pushRow(reads: ConnectorReads): ConnectorRow {
  const read = reads.push
  const base = {
    id: 'push-certificate',
    name: 'Apple push certificate',
  } as const
  const noun = 'push certificate'
  const href = connectorDestinations['push-certificate']
  // The expiry window is the one the recorded alarm states, never recomputed here.
  const alarm =
    reads.alarms.kind === 'ready'
      ? reads.alarms.value.alarms.find(
          (item) => item.kind === 'push-certificate',
        )
      : undefined
  // A recorded expiry alarm is evidence of a problem, not a custody read.
  const recordedRow = (
    recorded: CredentialAlarm,
    details: readonly string[],
  ): ConnectorRow => ({
    ...row(
      base,
      read,
      'attention',
      [alarmDetail(recorded), ...details].join(' '),
      recorded.expiresAt,
      noun,
      href,
    ),
    evidence: { source: 'Recorded expiry alarm', at: recorded.recordedAt },
    expiryState: recorded.window === 'expired' ? 'expired' : 'expiring',
  })
  if (read.kind !== 'ready')
    return alarm === undefined
      ? unreadRow(base, read, noun, href)
      : recordedRow(alarm, [unreadDetail(read)])
  const { certificate, pending, readiness, readAt } = read.value
  const deployment = [
    readiness?.assetOriginConfigured === false
      ? 'Asset origin is missing.'
      : '',
    readiness?.hostedAssetKeyLoaded === false
      ? 'The hosted asset key is not loaded. Apple push does not need this key.'
      : '',
    readiness?.scepAuthorityReady === false
      ? 'SCEP issuing authority is not ready.'
      : '',
    readiness?.signingCredentialAvailable === false
      ? 'Signing credential is missing or unavailable.'
      : '',
  ].filter(Boolean)
  const recovery =
    deployment.length > 0 ? { recovery: appleMdmInstructions } : {}
  // The alarm may have observed a replacement after the status read. Use its
  // own expiry and window rather than mixing them with the earlier custody read.
  if (
    alarm !== undefined &&
    alarm.expiresAt !== certificate?.expiresAt &&
    orderedTimestamp(alarm.recordedAt) > orderedTimestamp(readAt)
  )
    return { ...recordedRow(alarm, deployment), ...recovery }
  const observed = {
    evidence: { source: 'Push certificate status read', at: readAt },
    ...recovery,
  }
  if (certificate === null)
    return {
      ...row(
        base,
        read,
        'not-configured',
        [
          pending
            ? 'A signing request is pending; import the signed certificate.'
            : 'No push certificate is installed.',
          ...deployment,
        ].join(' '),
        null,
        noun,
        href,
      ),
      ...observed,
    }
  // The shell can retain an alarm from before renewal. Both reads report the
  // same UTC expiry for the same certificate, without rounding to milliseconds.
  const matchingAlarm =
    alarm?.expiresAt === certificate.expiresAt ? alarm : undefined
  const expired =
    certificate.status === 'expired' || matchingAlarm?.window === 'expired'
  const credentialUnavailable =
    !expired && readiness?.pushCredentialReady === false
  const expiryAlarm =
    certificate.status === 'expired' || credentialUnavailable
      ? undefined
      : matchingAlarm
  const detail = expired
    ? 'The push certificate has expired; devices cannot be reached until it is renewed.'
    : credentialUnavailable
      ? 'The push credential is unavailable. Review the installed certificate.'
      : expiryAlarm !== undefined
        ? alarmDetail(expiryAlarm)
        : `Topic ${certificate.topic}.`
  return {
    ...row(
      base,
      read,
      expired ||
        credentialUnavailable ||
        expiryAlarm !== undefined ||
        deployment.length > 0
        ? 'attention'
        : 'configured',
      [detail, ...deployment].join(' '),
      certificate.expiresAt,
      noun,
      href,
    ),
    ...observed,
    expiryState: expired
      ? 'expired'
      : expiryAlarm !== undefined
        ? 'expiring'
        : undefined,
    ...(expiryAlarm === undefined
      ? {}
      : {
          evidence: {
            source: 'Recorded expiry alarm',
            at: expiryAlarm.recordedAt,
          },
        }),
  }
}

function alarmDetail(alarm: CredentialAlarm): string {
  return alarm.window === 'expired'
    ? 'The push certificate has expired; devices cannot be reached until it is renewed.'
    : `The push certificate expires within ${alarm.window.replace('d', ' days')}.`
}

function serviceCertificateRow(reads: ConnectorReads): ConnectorRow {
  const read = reads.serviceCertificates
  const base = {
    id: 'service-certificates',
    name: 'Service certificates',
  } as const
  const noun = 'service certificates'
  const href = connectorDestinations['service-certificates']
  if (read.kind !== 'ready') return unreadRow(base, read, noun, href)
  const configurations = read.value
  if (configurations.length === 0)
    return row(
      base,
      read,
      'not-configured',
      'No service certificate configuration is saved.',
      null,
      noun,
      href,
    )
  const deliveries = configurations.flatMap(({ deliveries }) => deliveries)
  const failing = deliveries.filter(({ state }) =>
    failingDeliveryStates.has(state),
  ).length
  const expiries = deliveries
    .filter(({ state }) => state !== 'revoked')
    .flatMap(({ expiresAt }) => (expiresAt === undefined ? [] : [expiresAt]))
    .sort((left, right) => Date.parse(left) - Date.parse(right))
  const counted = `${configurations.length} ${configurations.length === 1 ? 'configuration' : 'configurations'}`
  return row(
    base,
    read,
    failing > 0 ? 'attention' : 'configured',
    failing > 0
      ? `${counted}; ${failing} ${failing === 1 ? 'delivery needs' : 'deliveries need'} attention.`
      : `${counted}; no failing deliveries.`,
    expiries[0] ?? null,
    noun,
    href,
  )
}

/** The built-in CA always works, so only a failing external CA needs action. */
function enrolmentIssuerRow(reads: ConnectorReads): ConnectorRow {
  const read = reads.enrolmentIssuer
  const base = {
    id: 'enrolment-issuer',
    name: 'Enrolment identity issuer',
  } as const
  const noun = 'enrolment identity issuer'
  const href = connectorDestinations['enrolment-issuer']
  if (read.kind !== 'ready') return unreadRow(base, read, noun, href)
  const { active, builtIn, health } = read.value
  const failing = active !== undefined && health?.unavailable === true
  const issuer =
    active === undefined ? 'Built-in CA' : `External: ${active.displayName}`
  return row(
    base,
    read,
    failing ? 'attention' : 'configured',
    failing
      ? `${issuer}. The CA is not issuing, so new devices cannot enrol.`
      : issuer,
    active?.trustNotAfter ?? builtIn?.notAfter ?? null,
    noun,
    href,
  )
}

function identityProviderRow(
  reads: ConnectorReads,
  session: ConnectorSession,
): ConnectorRow {
  const read = reads.identityProvider
  const base = { id: 'identity-provider', name: 'Identity provider' } as const
  const noun = 'identity provider'
  const href = connectorDestinations['identity-provider']
  if (read.kind !== 'ready') return unreadRow(base, read, noun, href)
  const { connection } = read.value
  const result = row(
    base,
    read,
    connection === null ? 'not-configured' : 'configured',
    connection === null
      ? 'No single sign-on connection is configured.'
      : `Single sign-on through ${connection.issuer}.`,
    null,
    noun,
    href,
  )
  if (connection !== null || session.configureIdentityProvider !== false)
    return result
  // Reading the connection is wider than configuring it.
  return {
    ...result,
    detail: `${result.detail} This account can read it but not configure one.`,
    action: { label: `Open ${noun}`, href },
    holdsSetup: false,
  }
}

export { notificationSinkFailing }

function notificationRow(reads: ConnectorReads): ConnectorRow {
  const read = reads.notificationSinks
  const base = {
    id: 'notification-sink',
    name: 'Notification destination',
  } as const
  const noun = 'notification destinations'
  const href = connectorDestinations['notification-sink']
  if (read.kind !== 'ready') return unreadRow(base, read, noun, href)
  const sinks = read.value
  if (sinks.length === 0)
    return row(
      base,
      read,
      'not-configured',
      'No notification destination is configured.',
      null,
      noun,
      href,
    )
  const paused = sinks.filter(({ pausedAt }) => pausedAt !== null).length
  const failing = sinks.filter(
    (sink) => sink.pausedAt === null && notificationSinkFailing(sink),
  ).length
  const states = [
    paused > 0 ? `${paused} paused` : '',
    failing > 0
      ? `${failing} failed after ${failing === 1 ? 'its' : 'their'} last success`
      : '',
  ].filter(Boolean)
  const counted = `${sinks.length} ${sinks.length === 1 ? 'destination' : 'destinations'}`
  return row(
    base,
    read,
    states.length > 0 ? 'attention' : 'configured',
    `${counted}; ${states.join('; ') || 'no delivery failure after the last success'}.`,
    null,
    noun,
    href,
  )
}

const appleMdmInstructions: ConnectorAction = {
  label: 'Open Apple MDM deployment instructions',
  href: connectorGuideHrefs.appleMdmDeployment,
}

function adeRow(read: ConnectorReads['adeToken']): ConnectorRow {
  // Fleet readers can check status. Only Owners and Admins can manage the token there.
  const base = {
    id: 'ade-token',
    name: 'ADE server token',
    action: null,
    holdsSetup: false,
    ...(read.kind === 'ready' || read.kind === 'failed'
      ? {
          related: {
            label: 'Open automated enrolment status',
            href: consoleHref('ade-devices'),
          },
        }
      : {}),
  } as const
  if (read.kind !== 'ready')
    return {
      ...base,
      state: unreadState(read),
      detail:
        read.kind === 'loading'
          ? 'Reading ADE token and local sync status.'
          : read.kind === 'failed'
            ? `ADE token and local sync status could not be read. ${read.cause}`
            : unreadDetail(read),
      expiresAt: null,
    }
  const { token, asOf } = read.value
  const evidence = { source: 'Recorded ADE token status', at: asOf }
  if (token === null)
    return {
      ...base,
      state: 'not-configured',
      detail:
        'No server token is registered. An Owner can open Automated and choose Manage ADE token. A host administrator can also import the token.',
      expiresAt: null,
      evidence,
    }
  const { serverName, expiresAt, expiryWindow, sync } = token
  const renewal =
    'An Owner can choose Manage ADE token on the Automated page to renew it on the same Apple service.'
  return {
    ...base,
    adeSync: sync ?? { status: 'unknown', completedAt: null },
    recovery: {
      label: 'Read the existing token renewal instructions',
      href: adeTokenRenewalRunbookHref,
    },
    state: expiryWindow === null ? 'configured' : 'attention',
    detail:
      expiryWindow === null
        ? `Server: ${serverName}.`
        : expiryWindow === 'expired'
          ? `Server: ${serverName}. The token has expired. ${renewal}`
          : `Server: ${serverName}. The token expires within ${expiryWindow.replace('d', ' days')}. ${renewal}`,
    expiresAt,
    evidence,
    expiryState:
      expiryWindow === null
        ? undefined
        : expiryWindow === 'expired'
          ? 'expired'
          : 'expiring',
  }
}

const appsAttention: Readonly<
  Record<Exclude<AppsLocationState, 'registered'>, string>
> = {
  incomplete: 'registration is incomplete',
  expired: 'token has expired',
  quarantined: 'token was withdrawn from use',
}

function appsRow(
  reads: ConnectorReads,
  session: ConnectorSession,
): ConnectorRow {
  const read = reads.appsLocations
  const base = { id: 'apps-token', name: 'Apps and Books token' } as const
  // Reading the status is wider than registering: only the Owner acts on it.
  const owned = (result: ConnectorRow): ConnectorRow =>
    session.registerAppsLocation
      ? result
      : { ...result, action: null, holdsSetup: false }
  const noun = 'Apps and Books'
  const href = connectorDestinations['apps-token']
  if (read.kind !== 'ready') return owned(unreadRow(base, read, noun, href))
  if (read.value === null)
    return {
      ...base,
      state: 'unavailable',
      detail:
        'This server does not offer Apps and Books registration. It needs Apple device management, which is set up when the server starts.',
      expiresAt: null,
      action: null,
      recovery: appleMdmInstructions,
      holdsSetup: false,
    }
  const { locations, asOf } = read.value
  const evidence = { source: 'Apps and Books locations read', at: asOf }
  if (locations.length === 0)
    return {
      ...owned(
        row(
          base,
          read,
          'not-configured',
          'No Apps and Books location is registered.',
          null,
          noun,
          href,
        ),
      ),
      evidence,
    }
  const problems = locations.flatMap(({ displayName, libraryUid, state }) => {
    if (state === 'registered') return []
    const name = displayName.trim()
    const label =
      name && name !== libraryUid
        ? `${name} (library ${libraryUid})`
        : `Library ${libraryUid}`
    return [`${label}: ${appsAttention[state]}.`]
  })
  const expiries = locations
    .flatMap(({ expiresAt }) => (expiresAt === null ? [] : [expiresAt]))
    .sort((left, right) => Date.parse(left) - Date.parse(right))
  const registered = locations.length - problems.length
  return {
    ...owned(
      row(
        base,
        read,
        problems.length > 0 ? 'attention' : 'configured',
        [
          ...problems,
          `${registered} ${registered === 1 ? 'location' : 'locations'} registered.`,
        ].join(' '),
        expiries[0] ?? null,
        noun,
        href,
      ),
    ),
    evidence,
    ...(locations.some(inCatalogue)
      ? { related: { label: 'Open Apps catalogue', href: '/library/apps' } }
      : {}),
  }
}

/** Every connector, in Setup order, derived only from what is supplied. */
export function connectorRows(
  reads: ConnectorReads,
  session: ConnectorSession,
): readonly ConnectorRow[] {
  return [
    pushRow(reads),
    serviceCertificateRow(reads),
    enrolmentIssuerRow(reads),
    identityProviderRow(reads, session),
    notificationRow(reads),
    adeRow(reads.adeToken),
    appsRow(reads, session),
  ]
}

/**
 * Setup is incomplete while a connector this session can act on is known to
 * be absent or failing. Connectors outside the session's grants, unread,
 * unavailable or awaiting identity confirmation never hold it open.
 */
export function setupIncomplete(rows: readonly ConnectorRow[]): boolean {
  return rows.some((row) => row.holdsSetup)
}

export const connectorStateLabels: Readonly<Record<ConnectorState, string>> = {
  configured: 'Configured',
  attention: 'Needs attention',
  'not-configured': 'Not configured',
  unavailable: 'Unavailable',
  unknown: 'Unknown',
}

export const connectorStateTones = {
  configured: 'success',
  attention: 'danger',
  'not-configured': 'warn',
  unavailable: 'neutral',
  unknown: 'neutral',
} as const satisfies Record<ConnectorState, string>

/** The console's own sentence for a refused or failed read. */
export function readFailureCause(error: unknown): string {
  const failure =
    error instanceof ConsoleAPIError
      ? error
      : error instanceof OwnerApiError
        ? (error.failure ??
          (error.status === null
            ? null
            : ConsoleAPIError.fromHTTPStatus(error.status)))
        : null
  return failure === null
    ? 'The response could not be read.'
    : consoleAPIErrorMessage(failure)
}

/** The push status read: the value, or a failure reported with its cause. */
export async function readPushStatus(
  status: () => Promise<PushOnboardingStatus>,
): Promise<ConnectorRead<PushOnboardingStatus>> {
  try {
    return { kind: 'ready', value: await status() }
  } catch (error) {
    return { kind: 'failed', cause: readFailureCause(error) }
  }
}

const ownerApi = createOwnerApiClient()

async function settledRead<T>(
  source: () => Promise<T>,
): Promise<ConnectorRead<T>> {
  try {
    return { kind: 'ready', value: await source() }
  } catch (error) {
    return { kind: 'failed', cause: readFailureCause(error) }
  }
}

interface OwnReads {
  readonly identityProvider: ConnectorRead<OIDCConnectionView>
  readonly serviceCertificates: ConnectorRead<
    readonly ServiceCertificateSummary[]
  >
  readonly enrolmentIssuer: ConnectorRead<IssuerStatus>
  readonly adeToken: ConnectorRead<ADETokenStatus>
  readonly appsLocations: ConnectorRead<AppsLocationsRead | null>
}

/**
 * Setup reads every connector. The dashboard card reads only what it needs on
 * every render: the health strip's alarm and sink reads, the identity provider
 * and the push status. Service certificates are left to Setup, because their
 * only read is the whole configuration list with every delivery, and so are
 * the enrolment identity issuer,
 * ADE token status and Apps and Books locations, which the card has no step for.
 */
export type ConnectorSurface = 'setup' | 'dashboard'

/**
 * Reads every connector this session may read on this surface. Every read
 * belongs to one session identity and grant set: a new session starts again
 * and an earlier session's response is dropped. A refused or failed
 * push status read is reported with its cause.
 */
export function useConnectorStatus(surface: ConnectorSurface): {
  readonly rows: readonly ConnectorRow[]
  readonly loading: boolean
  readonly retryPush: (() => void) | undefined
  readonly adeToken: ConnectorRead<ADETokenStatus>
} {
  const { hasCapability, capabilities, sessionIdentity, appleMDMDisabled } =
    useCapabilities()
  const shell = useShellHealthReads()
  const grantKey = [...capabilities].sort().join(' ')
  const scope = useMemo(
    () => ({ identity: sessionIdentity, grantKey }),
    [sessionIdentity, grantKey],
  )
  // device.approve is reserved to the immutable Owner preset, which is the
  // authority the server's push custody routes require.
  const canReadPush = hasCapability(connectorReadCapabilities.push)
  const canReadIdentity = hasCapability(
    connectorReadCapabilities.identityProvider,
  )
  const canReadServiceCertificates =
    !appleMDMDisabled &&
    surface === 'setup' &&
    hasCapability(connectorReadCapabilities.serviceCertificates)
  const canReadEnrolmentIssuer =
    !appleMDMDisabled &&
    surface === 'setup' &&
    hasCapability(connectorReadCapabilities.enrolmentIssuer)
  const canReadADEToken =
    !appleMDMDisabled &&
    surface === 'setup' &&
    hasCapability(connectorReadCapabilities.adeToken)
  const canReadAppsLocations =
    !appleMDMDisabled &&
    surface === 'setup' &&
    hasCapability(connectorReadCapabilities.appsLocations)
  const canRegisterAppsLocation = hasCapability(registerAppsLocationCapability)
  const canConfigureIdentity = hasCapability(
    configureIdentityProviderCapability,
  )

  const [own, setOwn] = useState<{
    readonly scope: object
    readonly reads: Partial<OwnReads>
  } | null>(null)
  const [attempt, setAttempt] = useState(0)
  const [push, setPush] = useState<{
    readonly scope: object
    readonly attempt: number
    readonly read: ConnectorRead<PushOnboardingStatus>
  } | null>(null)

  useEffect(() => {
    let active = true
    const settle = <K extends keyof OwnReads>(key: K, read: OwnReads[K]) => {
      if (!active) return
      setOwn((current) => ({
        scope,
        reads: {
          ...(current?.scope === scope ? current.reads : null),
          [key]: read,
        },
      }))
    }
    if (canReadIdentity)
      void settledRead(() => ownerApi.getOIDCConnection()).then((read) =>
        settle('identityProvider', read),
      )
    if (canReadServiceCertificates)
      void settledRead(listServiceCertificates).then((read) =>
        settle('serviceCertificates', read),
      )
    if (canReadEnrolmentIssuer)
      void settledRead(readIssuerStatus).then((read) =>
        settle('enrolmentIssuer', read),
      )
    if (canReadADEToken)
      void settledRead(() => ownerApi.ade.tokenStatus()).then((read) =>
        settle('adeToken', read),
      )
    if (canReadAppsLocations)
      void settledRead(() => ownerApi.appsLocations.read()).then((read) =>
        settle('appsLocations', read),
      )
    return () => {
      active = false
    }
  }, [
    scope,
    canReadIdentity,
    canReadServiceCertificates,
    canReadEnrolmentIssuer,
    canReadADEToken,
    canReadAppsLocations,
  ])

  useEffect(() => {
    if (!canReadPush) return
    let active = true
    void readPushStatus(getPushOnboardingStatus).then((read) => {
      if (active) setPush({ scope, attempt, read })
    })
    return () => {
      active = false
    }
  }, [scope, attempt, canReadPush])

  const ownRead = <K extends keyof OwnReads>(
    key: K,
    granted: boolean,
  ): OwnReads[K] =>
    !granted
      ? { kind: 'denied' }
      : ((own?.scope === scope ? own.reads[key] : undefined) ?? {
          kind: 'loading',
        })
  const pushRead: ConnectorRead<PushOnboardingStatus> = !canReadPush
    ? { kind: 'denied' }
    : push?.scope === scope && push.attempt === attempt
      ? push.read
      : { kind: 'loading' }
  const reads: ConnectorReads = {
    push: pushRead,
    alarms: shell.alarms,
    notificationSinks: shell.notificationSinks,
    identityProvider: ownRead('identityProvider', canReadIdentity),
    serviceCertificates:
      surface === 'dashboard'
        ? { kind: 'not-read' }
        : ownRead('serviceCertificates', canReadServiceCertificates),
    enrolmentIssuer:
      surface === 'dashboard'
        ? { kind: 'not-read' }
        : ownRead('enrolmentIssuer', canReadEnrolmentIssuer),
    adeToken:
      surface === 'dashboard'
        ? { kind: 'not-read' }
        : ownRead('adeToken', canReadADEToken),
    appsLocations:
      surface === 'dashboard'
        ? { kind: 'not-read' }
        : ownRead('appsLocations', canReadAppsLocations),
  }
  const rows = connectorRows(reads, {
    registerAppsLocation: canRegisterAppsLocation,
    configureIdentityProvider: canConfigureIdentity,
  })
  return {
    rows: appleMDMDisabled
      ? rows.filter(
          ({ id }) =>
            id === 'push-certificate' ||
            id === 'identity-provider' ||
            id === 'notification-sink',
        )
      : rows,
    loading: Object.values(reads).some(({ kind }) => kind === 'loading'),
    adeToken: reads.adeToken,
    retryPush:
      pushRead.kind === 'failed'
        ? () => setAttempt((count) => count + 1)
        : undefined,
  }
}
