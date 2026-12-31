import { deviceRecordHref } from '../device-record/device-record-addressing'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import type {
  SequenceReason,
  SequenceState,
  SequenceStep,
  SequenceStepName,
  SetupNextStep,
  SetupProgress,
  SetupReason,
  SetupSoftware,
  SetupTask,
  SetupTaskName,
  SetupTaskState,
} from './setup-progress-api'

// The console's words for the server's closed codes. The server decides every
// state; nothing here infers one.

export const taskLabels: Readonly<Record<SetupTaskName, string>> = {
  enrolment: 'Enrolment',
  agent: 'BrewMDM agent',
  policy: 'First policy',
  software: 'Required software',
}

export const stateLabels: Readonly<Record<SetupTaskState, string>> = {
  done: 'Done',
  waiting: 'Waiting',
  failed: 'Failed',
  expired: 'Expired',
  'no-contact': 'No contact',
  'not-required': 'Not required',
  unknown: 'Unknown',
}

export const stateTones: Readonly<
  Record<
    SetupTaskState,
    'neutral' | 'info' | 'success' | 'warn' | 'danger' | 'outline'
  >
> = {
  done: 'success',
  waiting: 'info',
  failed: 'danger',
  expired: 'warn',
  'no-contact': 'outline',
  'not-required': 'neutral',
  unknown: 'neutral',
}

export const reasonText: Readonly<Record<SetupReason, string>> = {
  enrolled: 'Enrolled for management.',
  'enrolled-in-setup-assistant':
    'Enrolled for management. The Mac reports that it is waiting in Setup Assistant.',
  'enrolment-awaiting-activation':
    'The Mac authenticated and has not finished enrolling.',
  'enrolment-disabled':
    'The enrolment was disabled after the Mac finished enrolling.',
  'enrolment-ended': 'The enrolment was checked out or retired.',
  'enrolment-generation-unproven':
    'There is not enough evidence to confirm this enrolment.',
  'waiting-for-enrolment': 'Starts once this Mac is enrolled.',
  'mac-not-in-contact': 'The Mac has not been in contact with management.',
  'agent-not-in-contact': 'The BrewMDM agent has not been in contact.',
  'agent-contacted': 'The BrewMDM agent authenticated for this enrolment.',
  'agent-not-required':
    'This Mac is managed through MDM only, so no agent is expected.',
  'agent-generation-unproven':
    'Agent contact cannot be confirmed for this enrolment.',
  'agent-match-conflict':
    'The Mac could not be matched with exactly one agent device.',
  'agent-revoked': 'The matched agent device was revoked.',
  'agent-package-not-sent':
    'No agent package has been sent since this enrolment began, and the agent has not been in contact.',
  'agent-package-waiting':
    'The agent package is on its way and not yet installed.',
  'agent-package-acknowledged':
    'The Mac accepted the agent package. Acknowledgement is not installation.',
  'agent-package-refused': 'The Mac refused or failed the agent package.',
  'agent-package-held': 'The agent package request is held in the queue.',
  'agent-package-expired':
    'The agent package request expired before the Mac answered it.',
  'agent-package-not-observed':
    'The time to confirm the agent package ended without inventory reporting the expected version.',
  'agent-package-unverifiable':
    'The Mac could not be asked whether the agent package installed.',
  'agent-not-connected':
    'The agent package is installed. Agent contact is not confirmed for this enrolment.',
  'agent-package-waiting-for-homebrew':
    'The agent package is held until the Mac reports Homebrew installed. The server sends it then.',
  'agent-package-homebrew-failed':
    'The agent package is held because the Mac reported that Homebrew failed to install.',
  'policy-not-assigned': 'No policy or configuration is assigned to this Mac.',
  'policy-acknowledged': 'The Mac acknowledged its first policy.',
  'policy-generation-unproven':
    'The agent’s policy acknowledgement cannot be confirmed for this enrolment.',
  'policy-waiting': 'The Mac has not answered its first policy.',
  'policy-waiting-for-agent': 'Homebrew policy starts once the agent arrives.',
  'policy-refused': 'The Mac refused or failed the policy.',
  'policy-expired': 'The policy expired before the Mac answered it.',
  'software-not-assigned': 'No signed package is required on this Mac.',
  'software-observed': 'Inventory reported the required version.',
  'software-waiting':
    'The install is queued or sent. The Mac has not answered.',
  'software-acknowledged':
    'The Mac accepted the install. Acknowledgement is not installation.',
  'software-not-queued':
    'The expected version is not installed and no install is queued.',
  'software-awaiting-inventory':
    'Waiting for the Mac to report its installed applications.',
  'software-awaiting-hosted-delivery':
    'The required revision is not available for delivery from this server.',
  'software-other-delivery':
    'Another delivery of the same application is in progress.',
  'software-no-approved-revision':
    'The assignment follows approved releases and none is promoted yet.',
  'software-refused': 'The Mac refused or failed the install.',
  'software-held': 'The install is held in the queue.',
  'software-expired': 'The install expired before the Mac answered it.',
  'software-not-observed':
    'The time to confirm the install ended without inventory reporting the expected version.',
  'software-unverifiable':
    'The Mac could not be asked whether the software installed.',
  'software-attempts-spent':
    'Every delivery attempt for this revision ended without the expected version.',
  'software-ineligible':
    'This Mac cannot take the package, for example because its enrolment lacks the install or inventory right.',
  'software-conflict': 'Two assignments name different revisions.',
  'software-incomparable':
    'The installed version cannot be compared with the required one.',
  'software-script-waiting':
    'A script that runs before or after the package has not finished.',
  'software-script-stopped':
    'A script that runs before or after the package failed, needs approval or cannot run on this Mac.',
}

export const nextStepText: Readonly<Record<SetupNextStep, string>> = {
  none: 'Nothing to do.',
  wait: 'Wait for new evidence from the Mac.',
  'finish-setup-assistant': 'Finish Setup Assistant on the Mac.',
  're-enrol': 'Enrol the Mac again.',
  'check-connection':
    'Check that the Mac is awake and online, then refresh this record.',
  'check-agent':
    'Check that the Mac is online and that the BrewMDM agent is running on it.',
  'review-match': 'Review this Mac’s enrolment and agent match.',
  'send-agent-package': 'Review package delivery for this Mac.',
  'review-agent-package': 'Review package delivery for this Mac.',
  'approve-agent': 'Check the agent’s enrolment status.',
  'review-configuration': 'Review the configuration assigned to this Mac.',
  'review-policy': 'Review the Homebrew policy.',
  'request-inventory': 'Open the enrolment record to check inventory options.',
  'review-delivery': 'Review the signed package delivery.',
  'review-catalogue': 'Check the package and its assignment in the library.',
}

export const sequenceStepLabels: Readonly<Record<SequenceStepName, string>> = {
  preparation: 'Preparation package',
  homebrew: 'Homebrew',
  agent: 'BrewMDM agent',
}

export const sequenceStateLabels: Readonly<Record<SequenceState, string>> = {
  'not-requested': 'Not requested',
  held: 'Held',
  sent: 'Sent',
  installed: 'Installed',
  failed: 'Failed',
}

export const sequenceStateTones: Readonly<
  Record<SequenceState, 'neutral' | 'info' | 'success' | 'warn' | 'danger'>
> = {
  'not-requested': 'neutral',
  held: 'warn',
  sent: 'info',
  installed: 'success',
  failed: 'danger',
}

export const sequenceReasonText: Readonly<Record<SequenceReason, string>> = {
  'waiting-for-preparation':
    'Waits for the Mac to report the preparation package installed.',
  'preparation-failed':
    'Waits because the Mac reported that the preparation package failed. Send it again.',
  'waiting-for-homebrew': 'Waits for the Mac to report Homebrew installed.',
  'homebrew-failed':
    'Waits because the Mac reported that Homebrew failed to install. Send it again.',
}

export function sequenceStepDetail(step: SequenceStep): string {
  if (step.reason !== null) return sequenceReasonText[step.reason]
  switch (step.state) {
    case 'installed':
      return step.installedVersion === null
        ? 'The Mac reports it installed.'
        : `The Mac reports version ${step.installedVersion} installed.`
    case 'sent':
      return step.requestedVersion === null
        ? 'Sent to the Mac and not yet reported installed.'
        : `Version ${step.requestedVersion} was sent to the Mac and is not yet reported installed.`
    case 'failed':
      return 'The Mac reported that the install failed.'
    default:
      return 'Not asked for since this enrolment began.'
  }
}

/** Where a next step is taken; null when it is taken at the Mac or here. */
export function nextStepHref(
  step: SetupNextStep,
  progress: Pick<SetupProgress, 'enrolmentId'>,
  session: Parameters<typeof consoleLinkVisible>[1],
): string | null {
  const record = (tab: 'configuration' | 'overview') =>
    consoleLinkVisible('mdm-enrolment-detail', session)
      ? consoleHref(
          'mdm-enrolment-detail',
          { enrolmentId: progress.enrolmentId },
          { tab },
        )
      : null
  switch (step) {
    case 're-enrol':
    case 'approve-agent':
      return consoleLinkVisible('fleet-enrollment', session)
        ? consoleHref('fleet-enrollment')
        : null
    case 'send-agent-package':
    case 'review-agent-package':
    case 'review-delivery':
      return deviceRecordHref(
        'enrolment',
        progress.enrolmentId,
        'configuration',
        {
          section: 'packages',
        },
      )
    case 'review-configuration':
      return record('configuration')
    case 'review-match':
    case 'request-inventory':
      return record('overview')
    case 'review-policy':
      return consoleLinkVisible('policy', session)
        ? consoleHref('policy')
        : null
    case 'review-catalogue':
      return consoleLinkVisible('mdm-package-catalogue', session)
        ? consoleHref('mdm-package-catalogue')
        : null
    default:
      return null
  }
}

export function softwareText(software: SetupSoftware): string {
  const expected =
    software.expectedVersion === null ? '' : ` ${software.expectedVersion}`
  const reported =
    software.observedVersion === null
      ? ''
      : ` Inventory reported ${software.observedVersion}.`
  const { observed, required, truncated } = software
  const more = truncated ? '; more are required than are shown' : ''
  const counted =
    required === 1 && !truncated
      ? ''
      : ` ${observed} of ${required} required items observed${more}.`
  return `${software.name}${expected}.${reported}${counted}`
}

export function taskDetail(task: SetupTask): string {
  const reason = reasonText[task.reason]
  return task.software === null
    ? reason
    : `${softwareText(task.software)} ${reason}`
}
