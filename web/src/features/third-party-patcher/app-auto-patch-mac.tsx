import type { ReactNode } from 'react'
import { Timestamp } from '../../components'
import { appNotListedCheck, appNotListedHint } from '../../lib/app-list-hint'
import { deviceErrorText } from '../../lib/device-error-text'
import type {
  AssignmentMac,
  DefinitionFilesState,
  RolloutState,
} from './third-party-patcher-api'

const rolloutLabels: Record<RolloutState, string> = {
  '': 'Not started',
  held: 'Held',
  unassigned: 'Not assigned',
  eligible: 'In progress',
  'withdrawal-pending': 'Withdrawal pending',
  withdrawn: 'Withdrawn',
}

const rolloutReasons: Readonly<Record<string, string>> = {
  'independent-installation':
    'App Auto-Patch is already installed by another manager.',
  'inventory-required': 'Waiting for the Mac to report its apps.',
  'script-installation':
    'The older script version of App Auto-Patch (3.x) is on this Mac, so nothing is sent. To manage it here, run sudo appautopatch --uninstall on the Mac.',
  'consent-not-current':
    'The assignment conflicts, needs a new review or names a retired package.',
  'review-required':
    'The assignment needs a new review, so nothing new is sent. What this Mac already has stays. Preview it again and record a new assignment.',
  'package-not-approved':
    'The assignment was recorded before its packages were approved, so nothing new is sent. The Mac keeps ignoring every title. Approve the definitions package and the App Auto-Patch installer, then assign again.',
  'title-managed-elsewhere':
    'The assigned app is also delivered to this Mac by a catalogue, store or managed app assignment, so App Auto-Patch does not update it. End one of the two.',
  'profile-conflict': 'Another profile uses the same identifier.',
  'profile-unsupported': 'This Mac cannot take the preferences profile.',
  'profile-attempts-exhausted':
    'The preferences profile did not install after repeated attempts.',
  'title-pending':
    'App Auto-Patch is installed. Waiting for the Mac to take the preferences that start the assigned title.',
  'title-stopping':
    'Waiting for the Mac to go back to ignoring every title. Until then App Auto-Patch may still update the app.',
  'title-review-required':
    'App Auto-Patch is installed but updates no title, because the assignment does not cover that. Preview it again and record a new one.',
  'title-version-required':
    'App Auto-Patch is installed but updates no title. Approve a version of the assigned title in the catalogue and make it the active one.',
  'definitions-attempts-exhausted':
    'The definition files did not install after repeated attempts, and nothing more is sent.',
  'definitions-install-failed':
    'The Mac could not install the definition files. They are sent again until the attempts are used up.',
  'definitions-unconfirmed':
    'Waiting for the Mac to confirm the definition files.',
  'installer-pending': 'App Auto-Patch is being installed.',
  'installer-install-failed':
    'The Mac could not install App Auto-Patch. It is sent again until the attempts are used up.',
  'installer-not-seen':
    'The Mac accepted App Auto-Patch, but its app list does not show it. It is sent again until the attempts are used up.',
  'os-below-minimum':
    'The App Auto-Patch installer needs a later macOS version than this Mac has. It is sent once the Mac is updated.',
  'os-inventory-unavailable':
    'The App Auto-Patch installer needs a minimum macOS version, and this Mac has not reported its version. It is sent once the Mac does.',
  'installer-not-stored':
    'This server cannot read its stored copy of the reviewed App Auto-Patch package. Check the package storage, or upload the same package to the catalogue again.',
  'installer-attempts-exhausted':
    'App Auto-Patch did not install after repeated attempts, and nothing more is sent.',
  'delivery-open': 'A command is still with the Mac.',
  'patcher-installed':
    'App Auto-Patch is still on the Mac. Remove the app, and the preferences are removed after it.',
  'restrictions-remain':
    'Waiting for the Mac to show that the preferences profile has gone.',
  'profile-removal-refused':
    'The Mac refuses to remove the preferences profile. Removal is tried again each day.',
}

const failedReasons: ReadonlySet<string> = new Set([
  'definitions-attempts-exhausted',
  'definitions-install-failed',
  'installer-attempts-exhausted',
  'installer-install-failed',
  'installer-not-seen',
])

// What the Mac said of a failed install, and what the admin does next.
function failureText({
  rolloutReason: reason,
  rolloutFailure: failure,
}: AssignmentMac): string {
  const parts: string[] = []
  if (failure !== null)
    parts.push(
      'On the Mac, check /var/log/install.log for the package failure around the time shown.',
      failure.code === null
        ? failure.reason
        : `The Mac's error: ${deviceErrorText(failure.domain, failure.code)}.`,
    )
  else if (
    reason === 'installer-not-seen' ||
    reason === 'installer-attempts-exhausted'
  )
    parts.push(`${appNotListedHint}.`)
  if (reason.endsWith('-attempts-exhausted'))
    parts.push(
      'Correct the cause, then preview again and replace the assignment. The new assignment gives the Mac new attempts.',
    )
  return parts.map((part) => ` ${part}`).join('')
}

// An eligibility reason this page does not know is shown as the server sent it.
export function rolloutText(mac: AssignmentMac): string {
  const {
    state: scope,
    rolloutState: state,
    rolloutReason,
    patcherLeftBehind,
  } = mac
  // "Another manager" would be wrong for a copy BrewMDM sent.
  const reason =
    patcherLeftBehind && rolloutReason === 'independent-installation'
      ? ''
      : rolloutReason
  if (state === '' && scope === 'unassigned') return 'Nothing sent'
  if (failedReasons.has(reason))
    return `Failed. ${rolloutReasons[reason]}${failureText(mac)}`
  // A Mac that already has something keeps its state, but new work is held.
  const label = rolloutLabels[reason === 'review-required' ? 'held' : state]
  if (reason === '') return label
  if (
    reason === 'installer-pending' &&
    mac.observedInstallation === 'absent' &&
    mac.definitionFiles === 'installed' &&
    mac.definitionFilesCurrent
  )
    return `${label}. Updates wait for the Mac’s app list to confirm the App Auto-Patch build. ${appNotListedCheck}`
  return `${label}. ${rolloutReasons[reason] ?? reason.replaceAll('-', ' ')}`
}

// The rollout text with the time of the Mac's refusal, when it sent one.
export function rolloutCell(mac: AssignmentMac): ReactNode {
  const text = rolloutText(mac)
  const failure = mac.rolloutFailure
  if (failure === null || !failedReasons.has(mac.rolloutReason)) return text
  return (
    <>
      {text} Answered{' '}
      <Timestamp value={{ kind: 'rfc3339', value: failure.at }} />.
    </>
  )
}

export function installationText(
  mac: AssignmentMac & { readonly installedRelease?: string },
): string {
  if (mac.patcherLeftBehind)
    return "Still installed, without BrewMDM's preferences, so it can update every app it finds. BrewMDM sent it to this Mac earlier and will not remove or change it. To stop it, remove App Auto-Patch on the Mac. If the Mac is still assigned, BrewMDM then installs it again with the preferences."
  if (mac.rolloutReason === 'script-installation')
    return 'Version 3.x script installed'
  switch (mac.observedInstallation) {
    case 'managed':
      if (mac.installedBuild === '') return 'Installed'
      return mac.installedRelease
        ? `Installed, release ${mac.installedRelease} (build ${mac.installedBuild})`
        : `Installed, build ${mac.installedBuild}`
    case 'independent':
      return 'Installed by another manager'
    case 'absent':
      return 'Missing from the Mac’s app list'
    default:
      return 'Not known'
  }
}

const definitionFilesLabels: Record<DefinitionFilesState, string> = {
  '': 'Not sent',
  unreported: 'Sent. The Mac has not reported them yet',
  incomplete: 'Some files are missing',
  different: 'Files differ from the review',
  'helper-pending': 'In place, except the App Auto-Patch helper',
  installed: 'In place',
}

export function definitionFilesText(mac: AssignmentMac): ReactNode {
  const label = definitionFilesLabels[mac.definitionFiles]
  if (mac.definitionFilesObservedAt === null) return label
  return (
    <>
      {label}. Read{' '}
      <Timestamp
        value={{ kind: 'rfc3339', value: mac.definitionFilesObservedAt }}
      />
      {mac.definitionFilesCurrent ? null : ', too old to confirm'}
    </>
  )
}
