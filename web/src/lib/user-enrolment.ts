/**
 * The enrolment page (issue 1574), where a person signs in and takes the
 * enrolment profile and the agent for their own Mac. It is public and outside
 * the console: its session is the page's own HttpOnly cookie, never a console
 * session.
 */
export const enrolPagePath = '/enrol'

export const enrolSignInPath = '/api/v1/user-enrolment/sign-in'
export const agentPackagePath = '/api/v1/user-enrolment/agent-package'
export const agentPackageName = 'BrewMDM-Agent.pkg'
export const agentSetupName = 'brewmdm-setup.sh'
export const profileName = 'BrewMDM-Enrolment.mobileconfig'

const organisationKeys = [
  'displayName',
  'helpDeskName',
  'supportEmail',
  'supportPhone',
  'supportLink',
] as const

export type EnrolmentOrganisation = Readonly<
  Partial<Record<(typeof organisationKeys)[number], string>>
>

export interface EnrolmentOffer {
  readonly offered: boolean
  readonly issued: boolean
}

export interface EnrolmentPage {
  readonly open: boolean
  readonly organisation: EnrolmentOrganisation
  readonly signedIn: boolean
  readonly expiresAt: string | null
  readonly profile: EnrolmentOffer
  readonly profileEnrolled?: true
  readonly profileExpired?: true
  readonly agent: EnrolmentOffer
  readonly agentVersion: string | null
  readonly agentAdministratorDelivery?: true
}

export type EnrolmentOutcome =
  'signed-in' | 'refused' | 'cancelled' | 'failed' | null

const outcomes = ['signed-in', 'refused', 'cancelled', 'failed'] as const

export function parseEnrolmentOutcome(value: string | null): EnrolmentOutcome {
  return outcomes.find((outcome) => outcome === value) ?? null
}

/** The outcome as the page says it. A refusal never says why. */
export function enrolmentOutcomeMessage(
  outcome: EnrolmentOutcome,
): string | null {
  switch (outcome) {
    case 'refused':
      return 'Your account cannot enrol a Mac here. Contact your support team if you think it should.'
    case 'cancelled':
      return 'Sign-in was cancelled.'
    case 'failed':
      return 'Sign-in did not complete. Try again.'
    default:
      return null
  }
}

function record(
  value: unknown,
  keys: readonly string[],
  optional: readonly string[] = [],
) {
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    throw new Error('Invalid enrolment page')
  const result = value as Record<string, unknown>
  if (
    Object.keys(result).some(
      (key) => !keys.includes(key) && !optional.includes(key),
    ) ||
    keys.some((key) => !(key in result))
  )
    throw new Error('Invalid enrolment page')
  return result
}

function offer(value: unknown): EnrolmentOffer {
  const item = record(value, ['offered', 'issued'])
  if (typeof item.offered !== 'boolean' || typeof item.issued !== 'boolean')
    throw new Error('Invalid enrolment page')
  return { offered: item.offered, issued: item.issued }
}

export function parseEnrolmentPage(value: unknown): EnrolmentPage {
  const page = record(
    value,
    [
      'schemaVersion',
      'open',
      'organisation',
      'signedIn',
      'expiresAt',
      'profile',
      'agent',
      'agentVersion',
    ],
    ['agentAdministratorDelivery', 'profileEnrolled', 'profileExpired'],
  )
  const organisation = record(page.organisation, [], organisationKeys)
  const contactValues = Object.values(organisation)
  if (
    page.schemaVersion !== 1 ||
    typeof page.open !== 'boolean' ||
    typeof page.signedIn !== 'boolean' ||
    !(page.expiresAt === null || typeof page.expiresAt === 'string') ||
    !(page.agentVersion === null || typeof page.agentVersion === 'string') ||
    page.signedIn !== (page.expiresAt !== null) ||
    contactValues.some((value) => typeof value !== 'string' || value === '')
  )
    throw new Error('Invalid enrolment page')
  const profile = offer(page.profile)
  const agent = offer(page.agent)
  if (
    'profileEnrolled' in page &&
    (page.profileEnrolled !== true || !page.signedIn || !profile.issued)
  )
    throw new Error('Invalid enrolment page')
  if (
    'profileExpired' in page &&
    (page.profileExpired !== true ||
      !page.signedIn ||
      !profile.issued ||
      page.profileEnrolled === true)
  )
    throw new Error('Invalid enrolment page')
  if (
    'agentAdministratorDelivery' in page &&
    (page.agentAdministratorDelivery !== true ||
      !page.signedIn ||
      agent.offered ||
      agent.issued ||
      page.agentVersion !== null)
  )
    throw new Error('Invalid enrolment page')
  if (
    !page.signedIn &&
    (contactValues.length !== 0 ||
      profile.offered ||
      profile.issued ||
      agent.offered ||
      agent.issued ||
      page.agentVersion !== null)
  )
    throw new Error('Invalid enrolment page')
  return {
    open: page.open,
    organisation: organisation as EnrolmentOrganisation,
    signedIn: page.signedIn,
    expiresAt: page.expiresAt,
    profile,
    ...(page.profileEnrolled === true ? { profileEnrolled: true } : {}),
    ...(page.profileExpired === true ? { profileExpired: true } : {}),
    agent,
    agentVersion: page.agentVersion,
    ...(page.agentAdministratorDelivery === true
      ? { agentAdministratorDelivery: true }
      : {}),
  }
}

export async function readEnrolmentPage(): Promise<EnrolmentPage> {
  const response = await fetch('/api/v1/user-enrolment', {
    credentials: 'same-origin',
    cache: 'no-store',
  })
  if (!response.ok) throw new Error('The enrolment page is unavailable')
  return parseEnrolmentPage(await response.json())
}

export type EnrolmentDownload = 'profile' | 'agent-setup'

export type EnrolmentDownloadResult =
  | { readonly status: 'issued'; readonly body: Blob }
  | { readonly status: 'signed-out' | 'refused' | 'already-issued' | 'failed' }

export async function issueEnrolmentDownload(
  kind: EnrolmentDownload,
): Promise<EnrolmentDownloadResult> {
  let response: Response
  try {
    response = await fetch(`/api/v1/user-enrolment/${kind}`, {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
    })
    if (response.ok) return { status: 'issued', body: await response.blob() }
  } catch {
    return { status: 'failed' }
  }
  switch (response.status) {
    case 401:
      return { status: 'signed-out' }
    case 403:
      return { status: 'refused' }
    case 409:
      return { status: 'already-issued' }
    default:
      return { status: 'failed' }
  }
}

export async function signOutOfEnrolment(): Promise<boolean> {
  try {
    const response = await fetch('/api/v1/user-enrolment/sign-out', {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
    })
    return response.ok
  } catch {
    return false
  }
}
