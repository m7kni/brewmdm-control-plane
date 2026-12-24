// Presentation of a device's directory assignment (#1587). Pure, so the
// wording the device record shows is unit-tested without a browser.

export type DirectoryHolder = 'user' | 'shared' | 'label' | 'unassigned'
export type DirectorySource = 'enrolment' | 'manual' | 'import'

export interface DirectoryAssignment {
  readonly id: string
  readonly deviceId: string
  readonly kind: 'user' | 'shared' | 'label'
  readonly provider: string | null
  readonly subjectId: string | null
  readonly userName: string | null
  readonly displayName: string | null
  /** The address of the user's own view; null when no one matches. */
  readonly directoryUserId: string | null
  readonly label: string | null
  readonly source: DirectorySource
  readonly verified: boolean
  readonly startedAt: string
  readonly endedAt: string | null
  readonly endReason: 'reassigned' | 'retired' | 'cleared' | null
}

export interface DirectoryView {
  readonly holder: DirectoryHolder
  readonly current: DirectoryAssignment | null
  readonly history: readonly DirectoryAssignment[]
}

export interface DirectorySummary {
  readonly title: string
  readonly detail: string
  readonly tone: 'success' | 'info' | 'neutral' | 'warn'
}

const sourceNames: Record<DirectorySource, string> = {
  enrolment: 'Enrolment',
  manual: 'Set by an admin',
  import: 'CSV import',
}

export function directorySourceName(source: DirectorySource): string {
  return sourceNames[source]
}

// A shared or unassigned device reads as such; the title is never empty.
export function summariseDirectory(view: DirectoryView): DirectorySummary {
  const current = view.current
  if (view.holder === 'shared' || current?.kind === 'shared') {
    return {
      title: 'Shared device',
      detail: 'Held by no single directory user.',
      tone: 'info',
    }
  }
  if (current === null || view.holder === 'unassigned') {
    return {
      title: 'Unassigned',
      detail: 'No directory user holds this device.',
      tone: 'neutral',
    }
  }
  if (current.kind === 'label') {
    return {
      title: nonEmpty(current.label, 'Unnamed label'),
      detail: 'Typed label. It is not a directory user.',
      tone: 'warn',
    }
  }
  const name = userTitle(current)
  return current.verified
    ? {
        title: name,
        detail: `Verified directory user. Source: ${directorySourceName(current.source).toLowerCase()}.`,
        tone: 'success',
      }
    : {
        title: name,
        detail: `Not matched to a directory user. Source: ${directorySourceName(current.source).toLowerCase()}.`,
        tone: 'warn',
      }
}

export function directoryEndReason(
  assignment: Pick<DirectoryAssignment, 'endedAt' | 'endReason'>,
): string {
  if (assignment.endedAt === null) return 'Current'
  switch (assignment.endReason) {
    case 'retired':
      return 'Device retired'
    case 'cleared':
      return 'Cleared by an admin'
    default:
      return 'Reassigned'
  }
}

export type DirectoryChange =
  | { readonly action: 'assign'; readonly userName: string }
  | { readonly action: 'shared' }
  | { readonly action: 'clear' }

export interface DirectoryActions {
  readonly assign: boolean
  readonly shared: boolean
  readonly clear: boolean
}

// Which controls make sense now: assigning is always possible, marking shared
// only when the device is not already shared, clearing only when something is
// assigned.
export function directoryActions(view: DirectoryView): DirectoryActions {
  return {
    assign: true,
    shared: view.holder !== 'shared',
    clear: view.holder !== 'unassigned',
  }
}

// A user name is assignable only when it has text; the server matches it to
// exactly one active directory user and refuses anything else.
export function directoryUserNameInput(value: string): string | null {
  const trimmed = value.trim()
  return trimmed === '' ? null : trimmed
}

export function directoryHolderName(assignment: DirectoryAssignment): string {
  return summariseDirectory({
    holder: assignment.kind,
    current: assignment,
    history: [],
  }).title
}

// Two people can share a display name, so the account is always beside it.
function userTitle(assignment: DirectoryAssignment): string {
  const account = nonEmpty(
    assignment.userName ?? assignment.subjectId,
    'Unknown user',
  )
  return assignment.displayName === null || assignment.displayName === ''
    ? account
    : `${assignment.displayName} (${account})`
}

function nonEmpty(value: string | null | undefined, fallback: string) {
  return value !== null && value !== undefined && value !== ''
    ? value
    : fallback
}
