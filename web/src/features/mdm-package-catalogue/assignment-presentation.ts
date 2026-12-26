import type {
  AssignmentState,
  CatalogueTargetStatus,
  IneligibleReason,
  MacRequest,
  MacRequestState,
  ScriptStep,
} from './package-catalogue-api'

// Words for one assigned Mac's state (issue 1132 AC5). Acknowledged never
// reads as installed; only verified says the desired version was observed.

export const assignmentStateText: Record<AssignmentState, string> = {
  conflict:
    'Conflict: its assignments specify different revisions or update policies. Nothing is queued.',
  'no-approved-revision': 'Waiting for a promoted revision. Nothing is queued.',
  ineligible: 'Not eligible. Nothing is queued.',
  queued: 'Install queued. The Mac has not acknowledged it.',
  acknowledged:
    'The Mac acknowledged the install command. Installation is not verified yet.',
  verified: 'Verified: the desired version was observed.',
  'not-verified':
    'The last install was not verified. Waiting for fresh inventory before a retry.',
  'awaiting-inventory':
    'Waiting for fresh inventory before deciding. Nothing is queued.',
  'waiting-for-prerequisite': 'Waiting for prerequisite.',
  'install-pending': 'Not installed. Reconcile queues an install.',
  'update-pending':
    'An older version is installed. Reconcile queues an update.',
  'retry-pending': 'Still not installed. Reconcile queues a retry.',
  'retry-exhausted':
    'Retries for this revision are used up. Nothing more is queued.',
  'not-installed-update-only':
    'Fresh inventory did not find the app. Update-only will not install it.',
  'waiting-for-release-delay':
    'Waiting for the selected release delay. No older release is substituted.',
  'waiting-for-app-to-close':
    'Waiting for the app to close or the update deadline to pass.',
  'waiting-for-process-evidence':
    'No current app process observation. Waiting for a closed app report or the deadline.',
  'other-delivery-in-progress':
    'Another delivery of this app is in progress on the Mac. Nothing is queued beside it.',
  'newer-installed': 'A newer version is installed. It is not downgraded.',
  incomparable:
    'The installed version cannot be compared with the desired one. Nothing is queued.',
  'awaiting-hosted-delivery':
    'Waiting for hosted delivery: this server cannot serve the stored copy of this revision. Nothing is queued.',
  'pre-install-pending':
    'Waiting for the pre-install script to pass. The package has not been sent.',
  'pre-install-failed':
    'The pre-install script did not pass. The package was not sent.',
  'post-install-pending':
    'Installed. Waiting for the post-install script to pass.',
  'post-install-failed': 'Installed, but the post-install script did not pass.',
  'script-approval-needed':
    'A script changed. Approve the new version on this item. Nothing is queued.',
  'script-agent-needed':
    'This Mac cannot run scripts. It needs a current BrewMDM agent that trusts this server. Nothing is queued.',
}

const macRequestText: Readonly<Record<MacRequestState, string>> = {
  waiting: 'Waiting for the Mac. Nothing was sent.',
  'waiting-for-script': 'Waiting for a script.',
  'package-sent': 'The package was sent. Waiting for the Mac to report it.',
  done: 'Installed.',
  'script-failed': 'A script did not pass. Ask again to try again.',
  'not-installed': 'The Mac did not report the new version.',
  'still-installed': 'The script passed, but the Mac still reports the app.',
  changed:
    'Stopped: the item, its scripts, the offer or the Mac changed first.',
  expired: 'The Mac did not answer in 7 days.',
  'credential-ended':
    'Stopped: the requester or agent credential that asked for this ended or lost its access first.',
  'scope-ended':
    'Stopped: the Mac left the requester’s permitted device scope before release.',
  'offer-ended':
    'Stopped: the offer or assignment for this Mac ended before release.',
}

/** How an install or uninstall that someone asked for on one Mac stands. */
export function macRequestStateText({ kind, state }: MacRequest): string {
  if (kind === 'uninstall') {
    if (state === 'waiting') return 'Waiting for the Mac to report its apps.'
    if (state === 'done') return 'Removed. The Mac no longer reports the app.'
    if (state === 'changed')
      return 'Stopped: the item, its script, an assignment or the Mac changed first.'
  }
  return macRequestText[state]
}

/** What happened to one script on one Mac. Only exit code 0 is a pass. */
export function scriptStepText({ state, exitCode }: ScriptStep): string {
  switch (state) {
    case 'waiting':
      return 'Waiting for the Mac to come online.'
    case 'sent':
      return 'Sent to the Mac. No result yet.'
    case 'passed':
      return 'Passed (exit 0).'
    case 'not-issued':
      return 'The Mac did not collect the script in time, so it did not run. BrewMDM asks again.'
    case 'failed':
      return exitCode === null ? 'Failed.' : `Failed (exit ${exitCode}).`
    case 'timed-out':
      return 'The script timed out.'
    case 'signalled':
      return 'The script was stopped by a signal.'
    case 'interrupted':
      return 'The Mac stopped during the script. It may have finished.'
    case 'interpreter-unavailable':
      return 'The Mac does not have the program that runs this script.'
    case 'start-failed':
      return 'The Mac could not start the script.'
    case 'no-result':
      return 'No result from the Mac.'
  }
}

export const ineligibleText: Record<IneligibleReason, string> = {
  'enrolment-absent': 'the enrolment no longer exists',
  'enrolment-disabled': 'the enrolment is disabled or checked out',
  'user-channel': 'it is a user enrolment, not a device enrolment',
  'unsupported-platform': 'it is not a macOS device enrolment',
  'missing-issued-rights':
    'its enrolment profile did not grant app installation and app inventory',
  'authentication-unknown': 'the Mac has not authenticated with this server',
  'queue-refused': 'the delivery was refused when it was queued',
  'unsupported-update-owner': 'the update provider does not honour this policy',
}

// targetSummary is the one line a status row shows. It names the evidence
// behind a verified state and never calls an acknowledgement an install.
export function targetSummary(
  target: CatalogueTargetStatus,
  appName: (id: string) => string = (id) => id,
): string {
  if (
    target.state === 'queued' &&
    target.latestAttempt?.delivery.queued.command === 'sent'
  )
    return 'Install command sent. The Mac has not acknowledged it.'
  let text = assignmentStateText[target.state]
  if (target.state === 'verified')
    text +=
      target.verifiedBy === 'delivery'
        ? " The delivery's own inventory check reported it."
        : ' Fresh inventory reported it; no delivery was needed.'
  if (target.state === 'ineligible' && target.ineligibleReason !== null)
    text += ` Reason: ${ineligibleText[target.ineligibleReason]}.`
  const wait = target.prerequisite
  switch (wait?.reason) {
    case 'app-not-installed':
      return `${text} App inventory does not show ${appName(wait.itemId)} installed.`
    case 'app-script-unfinished':
      return `${text} The post-install script of ${appName(wait.itemId)} has not passed.`
    case 'app-inventory-unavailable':
      return `${text} No fresh, settled app inventory confirms ${appName(wait.itemId)} is installed.`
    case 'os-inventory-unavailable':
      return `${text} No current macOS observation confirms version ${wait.minimumOsVersion} or later.`
    case 'os-below-minimum':
      return `${text} Needs macOS ${wait.minimumOsVersion} or later; MDM reported ${wait.observedOsVersion}.`
    default:
      return text
  }
}
