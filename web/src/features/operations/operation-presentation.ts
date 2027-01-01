import operationLimits from '../../../../api/operation-limits.v1.json' with { type: 'json' }
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { allLeftOutText } from '../../lib/left-out-macs'
import type {
  CampaignCreationRequestV1,
  CaskUpgradePolicy,
  ExplicitOperationCreationRequestV1,
  HomebrewOperationV1,
  OperationCreationRequestV1,
  OperationDetailV1,
  OperationKind,
  OperationOutputCategoryV1,
  OperationOutputManifestV1,
  OperationOutputSummaryV1,
  OperationOutputTerminationV1,
  OperationSummaryV1,
  OperationTargetCountsV1,
  OperationTargetState,
  OperationTargetV1,
  OperationsApiClient,
  PackageKind,
  TerminalDisposition,
} from './operations-api'

export type OperationsMutation = 'create' | 'cancel'

export interface OperationDraft {
  readonly packageKind: PackageKind
  readonly operationKind: OperationKind
  readonly caskUpgradePolicy?: CaskUpgradePolicy
  readonly packageIdentity: string
  readonly targetEndpointIds: readonly string[]
}

export function operationKindsForPackage(
  packageKind: PackageKind,
): readonly OperationKind[] {
  return packageKind === 'cask'
    ? ['homebrew-upgrade', 'homebrew-uninstall']
    : ['homebrew-install', 'homebrew-upgrade', 'homebrew-uninstall']
}

export function buildOperationCreationRequest(
  draft: OperationDraft,
): OperationCreationRequestV1 {
  if (draft.packageKind === 'cask') {
    if (draft.operationKind === 'homebrew-upgrade') {
      if (draft.caskUpgradePolicy === undefined)
        throw new Error('cask upgrade policy is required')
      return {
        schemaVersion: 1,
        operation: {
          kind: 'homebrew-upgrade',
          target: { kind: 'cask', identity: draft.packageIdentity },
          caskUpgradePolicy: draft.caskUpgradePolicy,
        },
        targetEndpointIds: draft.targetEndpointIds,
      }
    }
    return {
      schemaVersion: 1,
      operation: {
        kind: 'homebrew-uninstall',
        target: { kind: 'cask', identity: draft.packageIdentity },
      },
      targetEndpointIds: draft.targetEndpointIds,
    }
  }
  return {
    schemaVersion: 1,
    operation: {
      kind: draft.operationKind,
      target: { kind: 'formula', identity: draft.packageIdentity },
    },
    targetEndpointIds: draft.targetEndpointIds,
  }
}

/** The most devices one operation may name; more are sent as one campaign. */
export const singleOperationDeviceLimit = operationLimits.operationTargets

/** One stage that holds every device, so the work starts for all of them. */
export function buildCampaignCreationRequest(
  request: OperationCreationRequestV1,
): CampaignCreationRequestV1 {
  return {
    ...request,
    cumulativeStageBasisPoints: [
      operationLimits.campaignStageBasisPointsDenominator,
    ],
  }
}

export function canCancelOperation(operation: OperationDetailV1): boolean {
  return canCancelOperationSummary(operation)
}

export function canCancelOperationSummary(
  operation: OperationSummaryV1,
): boolean {
  return (
    operation.campaign === undefined &&
    operation.state === 'active' &&
    operation.targetCounts.running === 0
  )
}

export class OperationRetryError extends Error {}

export function isFinishedOperation(
  operation: Pick<OperationSummaryV1, 'state'>,
): boolean {
  return operation.state === 'terminal' || operation.state === 'cancelled'
}

export function canRetryOperation(
  operation: Pick<OperationSummaryV1, 'state' | 'targetCounts'>,
): boolean {
  return (
    isFinishedOperation(operation) &&
    operation.targetCounts.failed + operation.targetCounts.expired > 0
  )
}

export function canRetryOperationTarget(
  operation: Pick<OperationSummaryV1, 'state'>,
  target: Pick<OperationTargetV1, 'state'>,
): boolean {
  return (
    isFinishedOperation(operation) &&
    (target.state === 'failed' || target.state === 'expired')
  )
}

export function retryOperationActionLabel(
  counts: Pick<OperationTargetCountsV1, 'failed' | 'expired'>,
): string {
  if (counts.failed > 0 && counts.expired > 0)
    return 'Retry failed and expired targets'
  if (counts.expired > 0) return 'Retry expired targets'
  return 'Retry failed targets'
}

export function retryOperationBreakdown(
  counts: Pick<OperationTargetCountsV1, 'failed' | 'expired'>,
): string {
  const parts: string[] = []
  if (counts.failed > 0) parts.push(`${counts.failed} failed`)
  if (counts.expired > 0) parts.push(`${counts.expired} expired`)
  return parts.join(', ')
}

export function buildRetryOperationRequest(
  operation: HomebrewOperationV1,
  targetEndpointIds: readonly string[],
): ExplicitOperationCreationRequestV1 {
  if ('caskUpgradePolicy' in operation) {
    return {
      schemaVersion: 1,
      operation: {
        kind: 'homebrew-upgrade',
        target: { kind: 'cask', identity: operation.target.identity },
        caskUpgradePolicy: operation.caskUpgradePolicy,
      },
      targetEndpointIds,
    }
  }
  if (operation.target.kind === 'cask') {
    return {
      schemaVersion: 1,
      operation: {
        kind: 'homebrew-uninstall',
        target: { kind: 'cask', identity: operation.target.identity },
      },
      targetEndpointIds,
    }
  }
  return {
    schemaVersion: 1,
    operation: {
      kind: operation.kind,
      target: { kind: 'formula', identity: operation.target.identity },
    },
    targetEndpointIds,
  }
}

export async function collectRetryableOperationTargets(
  api: Pick<OperationsApiClient, 'getOperation'>,
  operation: Pick<OperationSummaryV1, 'operationId' | 'state' | 'targetCounts'>,
): Promise<readonly string[]> {
  if (!canRetryOperation(operation)) return []
  const states: OperationTargetState[] = []
  if (operation.targetCounts.failed > 0) states.push('failed')
  if (operation.targetCounts.expired > 0) states.push('expired')

  const seen = new Set<string>()
  const endpointIds: string[] = []

  for (const state of states) {
    let cursor: string | undefined
    const seenCursors = new Set<string>()
    for (;;) {
      const detail = await api.getOperation(operation.operationId, {
        state,
        sort: 'endpointId',
        direction: 'asc',
        ...(cursor === undefined ? {} : { cursor }),
      })
      for (const target of detail.targets) {
        if (target.state !== 'failed' && target.state !== 'expired') continue
        if (seen.has(target.endpointId)) continue
        seen.add(target.endpointId)
        endpointIds.push(target.endpointId)
        if (endpointIds.length > singleOperationDeviceLimit) {
          throw new OperationRetryError(
            `At most ${singleOperationDeviceLimit} devices can be retried in one operation.`,
          )
        }
      }
      if (detail.nextCursor === null) break
      if (detail.nextCursor === cursor || seenCursors.has(detail.nextCursor)) {
        throw ConsoleAPIError.invalidResponse()
      }
      seenCursors.add(detail.nextCursor)
      cursor = detail.nextCursor
    }
  }

  return endpointIds
}

export function operationRetryErrorMessage(
  error: unknown,
  operation: HomebrewOperationV1,
): string {
  if (error instanceof OperationRetryError) return error.message
  return (
    allLeftOutText(error) ??
    newTapRefusal(error, operation.kind, operation.target.identity) ??
    operationErrorMessage(error, 'create')
  )
}

export function campaignPresentation(
  campaign: NonNullable<OperationSummaryV1['campaign']>,
): string {
  return `Campaign-managed — stage ${campaign.stageNumber} · batch ${campaign.batchNumber}`
}

export const newTapHint =
  'A full name, such as owner/tap/package, installs only from a tap that is already set up. An Owner or Admin can add a tap.'

export function caskUpgradePolicyLabel(policy: CaskUpgradePolicy): string {
  return policy === 'include-self-updating'
    ? 'Include self-updating applications'
    : 'Skip self-updating applications'
}

/** A refusal of one action on many devices may be their number. */
export function tooManyDevicesRefusal(
  error: unknown,
  deviceCount: number,
): string | null {
  return error instanceof ConsoleAPIError &&
    error.cause.kind === 'http-status' &&
    (error.cause.status === 400 || error.cause.status === 413)
    ? `Nothing was started. The server did not accept one action on ${deviceCount.toLocaleString('en-GB')} devices. Check the package identity, or select fewer devices.`
    : null
}

/** Why the server refused an install that would add a new tap, if it did. */
export function newTapRefusal(
  error: unknown,
  kind: OperationKind,
  identity: string,
): string | null {
  return error instanceof ConsoleAPIError &&
    error.cause.kind === 'http-status' &&
    error.cause.status === 403 &&
    kind === 'homebrew-install' &&
    identity.trim().split('/').length === 3
    ? 'This tap is not set up. Only an Owner or Admin can add it.'
    : null
}

export function operationErrorMessage(
  error: unknown,
  mutation: OperationsMutation | 'read',
): string {
  if (!(error instanceof ConsoleAPIError))
    return 'The operation service is unavailable. Unexpected client failure. Try again.'
  if (error.cause.kind !== 'http-status')
    return `The operation service is unavailable. ${consoleAPIErrorMessage(error)} Try again.`
  if (error.cause.status === 400)
    return 'The operation request was invalid. Review the selected package and devices.'
  if (error.cause.status === 401)
    return 'Your session is no longer active. Sign in again before continuing.'
  if (error.cause.status === 403 && mutation !== 'read')
    return 'A recent sign-in confirmed with your identity provider is required before this action.'
  if (error.cause.status === 403)
    return 'This session is not permitted to read operations.'
  if (error.cause.status === 404)
    return 'The requested operation is not available.'
  if (mutation === 'create' && error.cause.status === 409) {
    switch (error.cause.code) {
      case 'version-ceiling':
        return 'A version ceiling holds this package or a dependency back, or its newest version could not be verified. Check the ceiling and refresh inventory.'
      case 'missing-bottle':
        return 'There is no current Linux bottle for this formula and architecture. Check package availability before trying again.'
    }
  }
  if (error.cause.status === 409)
    return mutation === 'cancel'
      ? 'This operation can no longer be cancelled because its state changed.'
      : 'The operation request conflicts with the current fleet state.'
  return `The operation service is unavailable. ${consoleAPIErrorMessage(error)} Try again.`
}

export function outputManifestPresentation(
  manifest: OperationOutputManifestV1 | null,
): string {
  if (manifest === null) return 'No output manifest has been recorded.'
  if (manifest.disposition === 'not-captured')
    return 'No output was captured for this target.'
  if (manifest.disposition === 'truncated')
    return 'Redacted operation output was truncated.'
  return 'Redacted operation output was captured.'
}

export function outputSummaryPresentation(
  summary: OperationOutputSummaryV1 | null,
  disposition?: TerminalDisposition | null,
): string {
  if (summary === null) return 'No diagnostic summary was recorded.'
  const stdout =
    summary.stdoutCategories.length === 0
      ? 'None'
      : summary.stdoutCategories.map(outputCategoryPresentation).join('; ')
  const stderr =
    summary.stderrCategories.length === 0
      ? 'None'
      : summary.stderrCategories.map(outputCategoryPresentation).join('; ')
  const termination =
    disposition === undefined
      ? `Termination: ${outputTerminationPresentation(summary.termination)}`
      : `Process exit: ${summary.termination === 'succeeded' ? 'status 0' : outputTerminationPresentation(summary.termination)}; target outcome: ${terminalDispositionPresentation(disposition)}`
  // A managed install takes only bottles. An agent that cannot name a missing
  // one reports the refusal as unclassified.
  const categories = [...summary.stdoutCategories, ...summary.stderrCategories]
  const bottle = categories.includes('failure-missing-bottle')
    ? ' This formula has no bottle for this device. Choose a formula or version that publishes a bottle for its operating system and architecture.'
    : categories.includes('failure-generic')
      ? ' One cause of an unclassified failure is a formula with no bottle for this Mac or Linux device. Check package availability for its architecture.'
      : ''
  return `${termination}. Stdout categories: ${stdout}. Stderr categories: ${stderr}.${bottle}`
}

export function operationStatePresentation(
  operation: Pick<OperationSummaryV1, 'state' | 'targetCounts'>,
): { label: string; tone: 'danger' | 'warn' | 'success' | 'neutral' | 'info' } {
  if (operation.state === 'terminal') {
    const { failed, targetAuthorityRevoked, expired, cancelled } =
      operation.targetCounts
    if (failed > 0) return { label: 'Completed with failures', tone: 'danger' }
    if (targetAuthorityRevoked + expired + cancelled > 0)
      return { label: 'Settled with targets not completed', tone: 'warn' }
    return { label: 'Complete', tone: 'success' }
  }
  if (operation.state === 'cancelled')
    return { label: 'Cancelled', tone: 'neutral' }
  return { label: 'Active', tone: 'info' }
}

/** Name the latest recorded outcome, independently of which times were recorded. */
export function targetOutcomeEvidence(target: OperationTargetV1): {
  readonly label: string
  readonly source: string
} {
  const disposition = target.terminalDisposition
  if (disposition === 'policy-changed' || disposition === 'policy-unavailable')
    return { label: 'Refused', source: 'Operation service policy outcome' }
  switch (target.state) {
    case 'queued':
      return { label: 'Queued', source: 'Operation service' }
    case 'offered':
      return { label: 'Offered, not accepted', source: 'Operation service' }
    case 'acknowledged':
      return { label: 'Accepted', source: 'Device agent acknowledgement' }
    case 'running':
      return { label: 'Running', source: 'Operation service execution state' }
    case 'succeeded':
      return { label: 'Completed', source: 'Operation service outcome' }
    case 'failed':
      return { label: 'Failed', source: 'Operation service outcome' }
    case 'cancelled':
      return { label: 'Cancelled', source: 'Operation service' }
    case 'expired':
      return { label: 'Expired', source: 'Operation service' }
    case 'target-authority-revoked':
      return { label: 'Target authority revoked', source: 'Operation service' }
  }
}

export function terminalDispositionPresentation(
  disposition: TerminalDisposition | null,
): string {
  if (disposition === null) return 'In progress'
  return terminalDispositionLabels[disposition]
}

export function outputCategoryPresentation(
  category: OperationOutputCategoryV1,
): string {
  return outputCategoryLabels[category]
}

function outputTerminationPresentation(
  termination: OperationOutputTerminationV1,
): string {
  return outputTerminationLabels[termination]
}

const terminalDispositionLabels: Record<TerminalDisposition, string> = {
  succeeded: 'Completed successfully',
  failed: 'Failed',
  'authority-revoked': 'Target authority was revoked',
  'requester-ended': 'Closed because the requester no longer has access',
  'authority-revoked-postcondition-unavailable':
    'Authority was revoked; the postcondition could not be verified',
  cancelled: 'Cancelled',
  expired: 'Expired before completion',
  'attempts-exhausted': 'Attempts exhausted',
  // One stored disposition covers both, so the text names both.
  'policy-changed':
    'Policy changed, or a version ceiling holds the package back',
  'policy-unavailable': 'Policy was unavailable',
}

const outputCategoryLabels: Record<OperationOutputCategoryV1, string> = {
  'progress-download': 'Download progress',
  'progress-install': 'Install progress',
  'progress-upgrade': 'Upgrade progress',
  'progress-uninstall': 'Uninstall progress',
  'progress-pour': 'Pour progress',
  'progress-link': 'Link progress',
  'progress-cleanup': 'Cleanup progress',
  'failure-package-unavailable': 'Package unavailable',
  'failure-not-installed': 'Package not installed',
  'failure-already-installed': 'Package already installed',
  'failure-dependency': 'Dependency failure',
  'failure-download': 'Download failure',
  'failure-checksum': 'Checksum failure',
  'failure-permission': 'Permission failure',
  'failure-network': 'Network failure',
  'failure-generic': 'Unclassified failure',
  'failure-missing-bottle': 'Formula has no bottle',
  warning: 'Warning',
  unrecognised: 'Unrecognised diagnostic category',
}

const outputTerminationLabels: Record<OperationOutputTerminationV1, string> = {
  succeeded: 'Completed successfully',
  'exited-nonzero': 'Exited with a non-zero status',
  terminated: 'Terminated',
  'timed-out': 'Timed out',
  cancelled: 'Cancelled',
  'io-failed': 'Output collection failed',
}
