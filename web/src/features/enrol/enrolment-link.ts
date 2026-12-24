const pendingKey = 'brewmdm.enrolment-link.pending'
const bearerShape = /^[A-Za-z0-9_-]{43}$/u
const outcomes = ['sign-in', 'closed', 'refused', 'unavailable'] as const
const providerOutcomes = [
  'signed-in',
  'refused',
  'cancelled',
  'failed',
] as const

type PendingStage = 'download' | 'sign-in'
type TabStorage = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>

export interface EnrolmentLinkVisit {
  readonly token: string | null
  readonly outcome: (typeof outcomes)[number] | 'ready'
}

/** A new visit only accepts a fragment. Redirects resume the matching stage in this tab. */
export function readEnrolmentLinkVisit(
  { hash, search }: Pick<Location, 'hash' | 'search'>,
  storage: TabStorage | undefined,
): EnrolmentLinkVisit | null {
  if (hash.startsWith('#link=')) {
    const token = hash.slice('#link='.length)
    return bearerShape.test(token)
      ? { token, outcome: 'ready' }
      : { token: null, outcome: 'closed' }
  }
  const params = new URLSearchParams(search)
  const outcome = outcomes.find((value) => value === params.get('invitation'))
  const provider = providerOutcomes.find(
    (value) => value === params.get('result'),
  )
  if (outcome === undefined && provider === undefined) return null
  const stage = outcome === undefined ? 'sign-in' : 'download'
  const prefix = `${stage}:`
  let token: string | null = null
  try {
    const pending = storage?.getItem(pendingKey)
    if (
      pending?.startsWith(prefix) &&
      bearerShape.test(pending.slice(prefix.length))
    )
      token = pending.slice(prefix.length)
  } catch {
    // Without tab storage, a link that needs no sign-in still downloads.
  }
  if (outcome === 'closed') return { token: null, outcome }
  if (outcome !== undefined) return { token, outcome }
  if (token === null) return null
  return { token, outcome: provider === 'signed-in' ? 'ready' : 'sign-in' }
}

export function rememberEnrolmentLink(
  storage: TabStorage | undefined,
  token: string | null,
  stage?: PendingStage,
) {
  try {
    if (token === null || stage === undefined) storage?.removeItem(pendingKey)
    else storage?.setItem(pendingKey, `${stage}:${token}`)
  } catch {
    // The bearer is never placed in an OIDC URL as a fallback.
  }
}

export function enrolmentLinkTabStorage(): TabStorage | undefined {
  try {
    return window.sessionStorage
  } catch {
    return undefined
  }
}
