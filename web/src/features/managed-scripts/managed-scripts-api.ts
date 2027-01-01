import type { SkippedTarget } from '../../lib/skipped-targets.ts'
import managedScriptLimits from '../../../../api/managed-script-limits.v1.json' with { type: 'json' }
import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'
import { sensitiveKeyName } from '../../lib/sensitive-key-name'

export { managedScriptLimits }

export type ManagedScriptInterpreter = 'zsh' | 'bash' | 'python3'
/** Who a Mac runs a script as. */
export type ScriptRunAs = 'root' | 'signed-in-user'
/** The older contexts are read-only history. */
export type ManagedScriptExecutionContext =
  ScriptRunAs | 'coordinator-root' | 'daemon-non-root'
export type ManagedScriptFrequency = 'once' | 'recurring' | 'on-demand'
export type ManagedScriptTrigger =
  'assignment' | 'run-now' | 'retry' | 'package'
export type ManagedScriptOutcome =
  | 'exited'
  | 'signalled'
  | 'timed-out'
  | 'interrupted'
  | 'interpreter-unavailable'
  | 'start-failed'
  | 'not-started'
  | 'cancelled'
  | 'output-unavailable'
  | 'refused'

export type ManagedScriptParameterSource =
  'device_name' | 'serial_number' | 'user_email'

export interface ManagedScriptParameter {
  readonly name: string
  readonly value: string
  /** The server fills the value in for each Mac, so value is empty here. */
  readonly source?: ManagedScriptParameterSource
}

export interface ManagedScriptDraftInput {
  readonly interpreter: ManagedScriptInterpreter
  readonly executionContext: ManagedScriptExecutionContext
  readonly body: string
  readonly parameters: readonly ManagedScriptParameter[]
  readonly timeoutMilliseconds: number
  readonly outputBytesPerStream: number
}

export interface CreateManagedScriptInput extends ManagedScriptDraftInput {
  readonly name: string
  readonly description: string
}

export interface ManagedScriptRevision extends Omit<
  ManagedScriptDraftInput,
  'body'
> {
  /** Omitted by the server for group-limited script runners. */
  readonly body?: string
  readonly revision: number
  readonly createdAt: string
}

export interface ManagedScriptAssignmentInput {
  readonly approvedRevision: number
  readonly groupId: string
  readonly frequency: ManagedScriptFrequency
  readonly intervalSeconds: number
  readonly retryCount: number
}

export interface ManagedScriptAssignment {
  readonly id: string
  readonly groupId: string
  readonly groupName: string
  readonly frequency: ManagedScriptFrequency
  readonly intervalSeconds: number | null
  readonly retryCount: number
  readonly assignedAt: string
  readonly skippedTargets?: readonly SkippedTarget[]
}

export interface ManagedScriptSummary {
  readonly id: string
  readonly name: string
  readonly description: string
  readonly latestRevision: number
  readonly interpreter: ManagedScriptInterpreter
  readonly executionContext: ManagedScriptExecutionContext
  readonly createdAt: string
  readonly archivedAt: string | null
  readonly assignments: number
  readonly runs: number
  readonly failedRuns: number
  /** A live assignment approves the latest revision. */
  readonly latestRevisionApproved: boolean
}

export interface ManagedScriptDetail extends ManagedScriptSummary {
  readonly revisions: readonly ManagedScriptRevision[]
  readonly assignmentList: readonly ManagedScriptAssignment[]
  /**
   * Most recent batch of assignments ended by publishing a revision, while
   * no live assignments exist and no later edit or archive replaced them.
   */
  readonly previousAssignments?: readonly ManagedScriptAssignment[]
  /** Assigned Macs whose agent has not reported a script runner. */
  readonly agentUpdateNeeded: number
  /** Assigned Macs whose work was full, so this script was left out. */
  readonly waitingForRoom: number
}

export interface ManagedScriptRunRequest {
  readonly id: string
  readonly deviceId: string
  readonly scriptRevision: number
  readonly startsAt?: string | null
  readonly expiresAt: string
  /** This Mac's agent has not reported a script runner, so nothing runs yet. */
  readonly agentUpdateNeeded: boolean
}

export interface ManagedScriptScheduledRun {
  readonly id: string
  readonly deviceId: string
  readonly deviceName: string
  readonly scriptId: string
  readonly scriptName: string
  readonly scriptRevision: number
  readonly requestedAt: string
  readonly startsAt: string
  readonly expiresAt: string
}

export interface ManagedScriptScheduledRunPage {
  readonly items: readonly ManagedScriptScheduledRun[]
}

export interface ManagedScriptScheduledRunQuery {
  readonly limit?: number
  readonly after?: string
  readonly afterId?: string
}

export interface ManagedScriptStream {
  readonly text: string
  readonly truncated: boolean
}

export interface ManagedScriptRun {
  readonly runId: string
  readonly deviceId: string
  readonly deviceName: string
  readonly scriptId: string
  readonly scriptName: string
  readonly scriptRevision: number
  readonly trigger: ManagedScriptTrigger
  /** Null for a run from before the Mac said who its scripts ran as. */
  readonly runAs: ScriptRunAs | null
  readonly startedAt: string
  readonly endedAt: string
  readonly durationMilliseconds: number
  readonly outcome: ManagedScriptOutcome
  readonly exitCode: number | null
  readonly signal: number | null
  readonly refusalReason: string | null
  readonly failed: boolean
  readonly mayStillBeRunning: boolean
  readonly stdout: ManagedScriptStream | null
  readonly stderr: ManagedScriptStream | null
  readonly receivedAt: string
}

/** A script that a Mac holds until someone signs in. It has not run. */
export interface ManagedScriptWaitingRun {
  readonly deviceId: string
  readonly deviceName: string
  readonly scriptId: string
  readonly scriptName: string
  readonly scriptRevision: number
  readonly trigger: ManagedScriptTrigger
  readonly reportedAt: string
}

export interface ClosedScriptRequest {
  readonly id: string
  readonly deviceId: string
  readonly deviceName: string
  readonly scriptId: string
  readonly scriptName: string
  readonly scriptRevision: number
  readonly closedAt: string
  readonly closedReason: string
}

export interface ManagedScriptRunPage {
  readonly closedRequests?: readonly ClosedScriptRequest[]
  readonly items: readonly ManagedScriptRun[]
  /** Listed with the first page of all runs, and empty on any other. */
  readonly waitingForUser: readonly ManagedScriptWaitingRun[]
}

export interface ManagedScriptRunQuery {
  readonly failed?: boolean
  readonly limit?: number
  readonly before?: string
  readonly beforeRunId?: string
  readonly beforeDeviceId?: string
}

export interface ManagedScriptsApiClient {
  readonly list: (
    signal?: AbortSignal,
  ) => Promise<{ readonly items: readonly ManagedScriptSummary[] }>
  readonly get: (
    scriptId: string,
    signal?: AbortSignal,
  ) => Promise<ManagedScriptDetail>
  readonly create: (
    input: CreateManagedScriptInput,
  ) => Promise<ManagedScriptDetail>
  readonly revise: (
    scriptId: string,
    draft: ManagedScriptDraftInput,
  ) => Promise<ManagedScriptDetail>
  readonly archive: (scriptId: string) => Promise<void>
  readonly setAssignments: (
    scriptId: string,
    assignments: readonly ManagedScriptAssignmentInput[],
  ) => Promise<{ readonly assignments: readonly ManagedScriptAssignment[] }>
  readonly runNow: (
    scriptId: string,
    deviceIds: readonly string[],
    approvedRevision: number,
    startsAt?: string,
  ) => Promise<{ readonly requests: readonly ManagedScriptRunRequest[] }>
  readonly scheduledRuns: (
    scriptId: string,
    query?: ManagedScriptScheduledRunQuery,
    signal?: AbortSignal,
  ) => Promise<ManagedScriptScheduledRunPage>
  readonly cancelScheduledRun: (
    scriptId: string,
    requestId: string,
  ) => Promise<void>
  readonly scriptRuns: (
    scriptId: string,
    query?: ManagedScriptRunQuery,
    signal?: AbortSignal,
  ) => Promise<ManagedScriptRunPage>
  readonly deviceRuns: (
    deviceId: string,
    query?: ManagedScriptRunQuery,
    signal?: AbortSignal,
  ) => Promise<ManagedScriptRunPage>
}

const encoder = new TextEncoder()
/** A shell evaluates a value given to a name it owns, and none starts PARAM_. */
export const parameterNamePrefix = 'PARAM_'
const parameterIdentifierPattern = /^PARAM_[A-Za-z0-9_]+$/u

/** What a parameter can take from each Mac, and which Macs have none. */
export const parameterSources: readonly {
  readonly value: ManagedScriptParameterSource
  readonly label: string
  readonly hint: string
}[] = [
  {
    value: 'device_name',
    label: 'Device name',
    hint: 'Each Mac gets its own name.',
  },
  {
    value: 'serial_number',
    label: 'Serial number',
    hint: 'Each Mac gets its own serial number. If BrewMDM does not know it, the variable is empty and the script still runs.',
  },
  {
    value: 'user_email',
    label: "Assigned user's email address",
    hint: 'If a Mac has no assigned user, or that person has never signed in to BrewMDM, the variable is empty and the script still runs. Do not print the address: script output is kept.',
  },
]

export function parameterSourceLabel(
  source: ManagedScriptParameterSource,
): string {
  return parameterSources.find((item) => item.value === source)?.label ?? source
}

export function utf8ByteLength(text: string): number {
  return encoder.encode(text).length
}

/** The first choice is the default. */
export const scriptRunAsChoices: readonly {
  readonly value: ScriptRunAs
  readonly label: string
}[] = [
  { value: 'root', label: 'Root' },
  { value: 'signed-in-user', label: 'Signed-in user' },
]

export function isScriptRunAs(value: string): value is ScriptRunAs {
  return scriptRunAsChoices.some((choice) => choice.value === value)
}

export function defaultScriptDraft(): ManagedScriptDraftInput {
  return {
    interpreter: 'zsh',
    executionContext: 'root',
    body: '',
    parameters: [],
    timeoutMilliseconds: Math.min(
      300_000,
      managedScriptLimits.protocol.timeoutMillisecondsMaximum,
    ),
    outputBytesPerStream:
      managedScriptLimits.protocol.outputBytesPerStreamMaximum,
  }
}

export function inferInterpreterFromFile(
  fileName: string,
  content: string,
): ManagedScriptInterpreter | null {
  const firstLine = content.split(/\r?\n/u, 1)[0] ?? ''
  if (firstLine.startsWith('#!')) {
    if (/\bpython3?\b/u.test(firstLine)) return 'python3'
    if (/\bbash\b/u.test(firstLine)) return 'bash'
    if (/\bzsh\b/u.test(firstLine)) return 'zsh'
  }
  const lower = fileName.toLowerCase()
  if (lower.endsWith('.py')) return 'python3'
  if (lower.endsWith('.bash')) return 'bash'
  if (lower.endsWith('.zsh') || lower.endsWith('.sh')) return 'zsh'
  return null
}

function hasDisallowedControlCharacters(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index)
    if ((code < 0x20 && code !== 0x09) || code === 0x7f) return true
  }
  return false
}

/** Whether this revision may run. The older contexts are kept as history. */
export function runsOnMacs(
  script: Pick<ManagedScriptSummary, 'executionContext'>,
): boolean {
  return isScriptRunAs(script.executionContext)
}

/** Why the server leaves a stored revision out of a Mac's work, or null. */
export function undeliverableReason(
  revision: Pick<ManagedScriptDraftInput, 'parameters'>,
): string | null {
  const refused = revision.parameters.filter(
    (parameter) =>
      !parameterIdentifierPattern.test(parameter.name) ||
      sensitiveKeyName(parameter.name),
  )
  if (refused.length === 0) return null
  return `Macs do not receive this revision: parameter ${refused.map((parameter) => parameter.name).join(', ')} is not allowed. Publish a new revision with names that start with PARAM_.`
}

export type ScriptDraftIssue = {
  readonly field:
    | 'name'
    | 'description'
    | 'runAs'
    | 'body'
    | 'timeout'
    | 'output'
    | 'parameters'
  readonly message: string
}

export function validateScriptDraft(
  draft: ManagedScriptDraftInput,
): string | null {
  return scriptDraftIssue(draft)?.message ?? null
}

export function validateCreateScript(
  input: CreateManagedScriptInput,
): string | null {
  return createScriptIssue(input)?.message ?? null
}

export function scriptDraftIssue(
  draft: ManagedScriptDraftInput,
): ScriptDraftIssue | null {
  const protocolLimits = managedScriptLimits.protocol
  if (!runsOnMacs(draft))
    return { field: 'runAs', message: 'Choose who this script runs as.' }
  if (draft.body.length === 0)
    return { field: 'body', message: 'Enter or upload a script body.' }
  // It hides the interpreter line from macOS.
  if (draft.body.charCodeAt(0) === 0xfeff)
    return {
      field: 'body',
      message: 'Remove the leading byte order mark before saving.',
    }
  if (utf8ByteLength(draft.body) > protocolLimits.bodyBytes)
    return {
      field: 'body',
      message: `The script body exceeds the ${protocolLimits.bodyBytes}-byte limit.`,
    }
  if (draft.body.includes('\u0000'))
    return {
      field: 'body',
      message: 'The script body cannot contain NUL bytes.',
    }
  if (
    !Number.isInteger(draft.timeoutMilliseconds) ||
    draft.timeoutMilliseconds < 1 ||
    draft.timeoutMilliseconds > protocolLimits.timeoutMillisecondsMaximum
  )
    return {
      field: 'timeout',
      message: `Time-out must be between 1 and ${Math.floor(protocolLimits.timeoutMillisecondsMaximum / 1000)} seconds.`,
    }
  if (
    !Number.isInteger(draft.outputBytesPerStream) ||
    draft.outputBytesPerStream < 1 ||
    draft.outputBytesPerStream > protocolLimits.outputBytesPerStreamMaximum
  )
    return {
      field: 'output',
      message: `Output cap per stream must be between 1 and ${protocolLimits.outputBytesPerStreamMaximum} bytes.`,
    }
  if (draft.parameters.length > managedScriptLimits.parameters)
    return {
      field: 'parameters',
      message: `At most ${managedScriptLimits.parameters} parameters are allowed.`,
    }
  const seen = new Set<string>()
  for (const parameter of draft.parameters) {
    if (!parameterIdentifierPattern.test(parameter.name))
      return {
        field: 'parameters',
        message: `Parameter "${parameter.name || '(blank)'}" must start with PARAM_ and then use only letters, digits and underscores.`,
      }
    if (utf8ByteLength(parameter.name) > managedScriptLimits.parameterNameBytes)
      return {
        field: 'parameters',
        message: `Parameter "${parameter.name}" exceeds ${managedScriptLimits.parameterNameBytes} bytes.`,
      }
    if (seen.has(parameter.name))
      return {
        field: 'parameters',
        message: `Parameter "${parameter.name}" is listed more than once.`,
      }
    if (sensitiveKeyName(parameter.name))
      return {
        field: 'parameters',
        message: `Parameter "${parameter.name}" looks like a secret name; secrets never travel as script parameters.`,
      }
    if (
      utf8ByteLength(parameter.value) > managedScriptLimits.parameterValueBytes
    )
      return {
        field: 'parameters',
        message: `Parameter "${parameter.name}" value exceeds ${managedScriptLimits.parameterValueBytes} bytes.`,
      }
    if (hasDisallowedControlCharacters(parameter.value))
      return {
        field: 'parameters',
        message: `Parameter "${parameter.name}" value cannot contain line breaks or control characters.`,
      }
    seen.add(parameter.name)
  }
  return null
}

export function createScriptIssue(
  input: CreateManagedScriptInput,
): ScriptDraftIssue | null {
  const trimmedName = input.name.trim()
  if (trimmedName.length === 0)
    return { field: 'name', message: 'Enter a script name.' }
  if (trimmedName !== input.name)
    return {
      field: 'name',
      message: 'Remove leading or trailing spaces from the script name.',
    }
  if (utf8ByteLength(input.name) > managedScriptLimits.nameBytes)
    return {
      field: 'name',
      message: `Script name must be at most ${managedScriptLimits.nameBytes} bytes.`,
    }
  if (hasDisallowedControlCharacters(input.name))
    return {
      field: 'name',
      message: 'Script name must be a single line of plain text.',
    }
  if (utf8ByteLength(input.description) > managedScriptLimits.descriptionBytes)
    return {
      field: 'description',
      message: `Description must be at most ${managedScriptLimits.descriptionBytes} bytes.`,
    }
  if (input.description.includes('\u0000'))
    return {
      field: 'description',
      message: 'Description cannot contain NUL bytes.',
    }
  return scriptDraftIssue(input)
}

export function validateAssignmentInputs(
  assignments: readonly ManagedScriptAssignmentInput[],
): string | null {
  if (assignments.length > managedScriptLimits.assignmentGroups)
    return `At most ${managedScriptLimits.assignmentGroups} groups may be assigned.`
  const seen = new Set<string>()
  const minInterval = managedScriptLimits.protocol.intervalSecondsMinimum
  const maxInterval = managedScriptLimits.protocol.intervalSecondsMaximum
  for (const assignment of assignments) {
    if (assignment.groupId === '') return 'Choose a group for every row.'
    if (seen.has(assignment.groupId))
      return 'Each group can appear only once per script.'
    seen.add(assignment.groupId)
    if (
      !Number.isInteger(assignment.retryCount) ||
      assignment.retryCount < 0 ||
      assignment.retryCount > managedScriptLimits.retryCountMaximum
    )
      return `Retry count must be between 0 and ${managedScriptLimits.retryCountMaximum}.`
    if (assignment.frequency === 'recurring') {
      if (
        !Number.isInteger(assignment.intervalSeconds) ||
        assignment.intervalSeconds < minInterval ||
        assignment.intervalSeconds > maxInterval
      )
        return `Recurring interval must be between ${minInterval} and ${maxInterval} seconds.`
    } else if (assignment.frequency === 'on-demand') {
      if (assignment.retryCount !== 0)
        return 'On-demand assignments do not run automatically, so retry count must be 0.'
    }
  }
  return null
}

export function executionContextLabel(
  context: ManagedScriptExecutionContext,
): string {
  switch (context) {
    case 'root':
      return 'Root'
    case 'coordinator-root':
      return 'Root, older format (no longer runs)'
    case 'signed-in-user':
      return 'Signed-in user'
    case 'daemon-non-root':
      return 'Service account (no longer runs)'
  }
}

export function runAsLabel(run: Pick<ManagedScriptRun, 'runAs'>): string {
  return run.runAs === null ? 'Not recorded' : executionContextLabel(run.runAs)
}

/**
 * Whether this person can run the script. Someone who manages scripts approves
 * the revision as they run it. Anyone else needs it approved already.
 */
export function canRunNowAs(
  script: Pick<
    ManagedScriptSummary,
    'executionContext' | 'latestRevisionApproved'
  >,
  canManage: boolean,
): boolean {
  return runsOnMacs(script) && (canManage || script.latestRevisionApproved)
}

export const agentUpdateNotice = 'Update the agent to run scripts.'

const runNowWindowHours = Math.round(
  managedScriptLimits.runNowWindowSeconds / 3600,
)

/** The context is undefined until someone chooses a script. */
export function runNowNotice(
  canManage: boolean,
  context: ManagedScriptExecutionContext | undefined,
): string {
  const approval = canManage
    ? 'This approves the revision for these Macs.'
    : 'An Owner or Admin has approved this revision.'
  switch (context) {
    case 'root':
      return `${approval} It runs as root on each Mac.`
    case 'signed-in-user':
      return `${approval} It runs as the signed-in user on each Mac, and waits up to ${runNowWindowHours} hours for someone to sign in. That person cannot change it, but can stop it or alter its output, so its result is not proof.`
    default:
      return approval
  }
}

export function parseFutureStartTime(
  localValue: string,
  nowMs = Date.now(),
): { readonly iso: string } | { readonly error: string } {
  const trimmed = localValue.trim()
  if (trimmed === '') {
    return { error: 'Choose a future start time.' }
  }
  const parsed = new Date(trimmed)
  const timestamp = parsed.getTime()
  if (!Number.isFinite(timestamp)) {
    return { error: 'Enter a valid start time.' }
  }
  if (timestamp <= nowMs) {
    return { error: 'Start time must be in the future.' }
  }
  return { iso: parsed.toISOString() }
}

// Run now locks the latest revision at submission and can reuse an existing
// request. Neither the revision on screen nor a fresh expiry is authoritative.
export function runRequestSummary(
  script: Pick<ManagedScriptSummary, 'name' | 'latestRevision'>,
  requests: readonly ManagedScriptRunRequest[],
): string {
  const first = requests[0]
  if (!first) return 'The server returned no run requests.'
  const revision = first.scriptRevision
  const changed =
    revision !== script.latestRevision
      ? ` The selection showed r${script.latestRevision}.`
      : ''
  const count = requests.length
  const receipt =
    count === 1 ? ` Request ${first.id} expires at ${first.expiresAt}.` : ''
  const outdated = requests.filter(
    (request) => request.agentUpdateNeeded,
  ).length
  const update =
    outdated === 0
      ? ''
      : count === 1
        ? ' This Mac needs a newer agent before it can run scripts.'
        : ` ${outdated} of these Macs ${outdated === 1 ? 'needs' : 'need'} a newer agent before ${outdated === 1 ? 'it' : 'they'} can run scripts.`
  const scheduled =
    first.startsAt !== undefined && first.startsAt !== null
      ? `Scheduled "${script.name}" (r${revision}) for ${count} ${count === 1 ? 'Mac' : 'Macs'} starting at ${first.startsAt}.`
      : `Queued "${script.name}" (r${revision}) for ${count} ${count === 1 ? 'Mac' : 'Macs'}.`
  return `${scheduled}${changed}${receipt}${update} This is not a run result.`
}

export function frequencyLabel(
  frequency: ManagedScriptFrequency,
  intervalSeconds: number | null,
): string {
  if (frequency === 'once') return 'Once'
  if (frequency === 'on-demand') return 'On demand'
  if (intervalSeconds === null) return 'Recurring'
  if (intervalSeconds % 86_400 === 0) {
    const days = intervalSeconds / 86_400
    return `Every ${days} ${days === 1 ? 'day' : 'days'}`
  }
  if (intervalSeconds % 3600 === 0) {
    const hours = intervalSeconds / 3600
    return `Every ${hours} ${hours === 1 ? 'hour' : 'hours'}`
  }
  if (intervalSeconds % 60 === 0) {
    const minutes = intervalSeconds / 60
    return `Every ${minutes} ${minutes === 1 ? 'minute' : 'minutes'}`
  }
  return `Every ${intervalSeconds}s`
}

export function triggerLabel(trigger: ManagedScriptTrigger): string {
  switch (trigger) {
    case 'assignment':
      return 'Scheduled'
    case 'run-now':
      return 'Run now'
    case 'retry':
      return 'Retry'
    case 'package':
      return 'Package'
  }
}

const refusalLabels: Readonly<Record<string, string>> = {
  'not-authorised': 'Refused (not authorised)',
  'interpreter-unavailable': 'Refused (interpreter unavailable)',
  'containment-unavailable': 'Refused (containment unavailable)',
}

export function runStatusSummary(run: ManagedScriptRun): {
  readonly label: string
  readonly tone: 'success' | 'danger' | 'warn' | 'neutral'
} {
  switch (run.outcome) {
    case 'exited':
      return run.exitCode === 0
        ? { label: 'Exited 0', tone: 'success' }
        : { label: `Exited ${run.exitCode ?? '?'}`, tone: 'danger' }
    case 'signalled':
      return { label: `Signal ${run.signal ?? '?'}`, tone: 'danger' }
    case 'timed-out':
      return { label: 'Timed out', tone: 'danger' }
    case 'interrupted':
      return { label: 'Interrupted', tone: 'danger' }
    case 'interpreter-unavailable':
      return { label: 'Interpreter unavailable', tone: 'danger' }
    case 'start-failed':
      return { label: 'Could not start', tone: 'danger' }
    case 'not-started':
      return {
        label: 'Not started',
        tone: run.runAs === 'signed-in-user' ? 'neutral' : 'warn',
      }
    case 'cancelled':
      return { label: 'Cancelled', tone: 'warn' }
    case 'output-unavailable':
      return { label: 'Output unavailable', tone: 'warn' }
    case 'refused':
      return {
        label:
          (run.refusalReason !== null
            ? refusalLabels[run.refusalReason]
            : undefined) ?? 'Refused',
        tone: 'danger',
      }
  }
}

/** What a Mac needs before it can run the interpreter, where that is not plain. */
export function interpreterHint(
  interpreter: ManagedScriptInterpreter,
): string | undefined {
  return interpreter === 'python3'
    ? "A Python script needs Apple's Command Line Tools on the Mac. Homebrew's Python is never used."
    : undefined
}

/** What an outcome means for the Mac, where the exit status does not say. */
export function runOutcomeDetail(
  run: Pick<ManagedScriptRun, 'outcome' | 'mayStillBeRunning' | 'runAs'>,
): string | null {
  const running = run.mayStillBeRunning
    ? ' Part of it may still be running.'
    : ''
  switch (run.outcome) {
    case 'interrupted':
      return `The Mac stopped during the script. It may have finished.${running}`
    case 'interpreter-unavailable':
      return "This Mac has no copy of the interpreter that is safe to use. If the script uses Python, check that Apple's Command Line Tools are installed. If it uses zsh, this Mac has its own /etc/zshenv. Use bash for this script."
    case 'start-failed':
      return 'The Mac could not start the script.'
    case 'not-started':
      return run.runAs === 'signed-in-user'
        ? 'The run expired before the Mac could start it. A script for the signed-in user waits until someone signs in, so this is not a failure.'
        : 'The Mac did not start the script.'
    case 'timed-out':
      return `The Mac stopped the script at its time-out.${running}`
    default:
      return running === '' ? null : running.trim()
  }
}

export function formatDurationMilliseconds(durationMs: number): string {
  if (durationMs < 1000) return `${durationMs} ms`
  const seconds = durationMs / 1000
  if (seconds < 60) return `${seconds.toFixed(seconds < 10 ? 1 : 0)} s`
  const minutes = Math.floor(seconds / 60)
  const remainder = Math.round(seconds % 60)
  return remainder === 0 ? `${minutes} m` : `${minutes} m ${remainder} s`
}

export function runEndedAt(
  run: Pick<ManagedScriptRun, 'startedAt' | 'endedAt' | 'durationMilliseconds'>,
): string {
  if (run.endedAt) return run.endedAt
  const started = Date.parse(run.startedAt)
  if (!Number.isFinite(started)) return run.startedAt
  return new Date(started + run.durationMilliseconds).toISOString()
}

function runQueryString(query?: ManagedScriptRunQuery): string {
  if (query === undefined) return ''
  const parameters = new URLSearchParams()
  if (query.failed !== undefined)
    parameters.set('failed', query.failed ? 'true' : 'false')
  if (query.limit !== undefined) parameters.set('limit', String(query.limit))
  if (query.before !== undefined) parameters.set('before', query.before)
  if (query.beforeRunId !== undefined)
    parameters.set('beforeRunId', query.beforeRunId)
  if (query.beforeDeviceId !== undefined)
    parameters.set('beforeDeviceId', query.beforeDeviceId)
  const serialized = parameters.toString()
  return serialized === '' ? '' : `?${serialized}`
}

function scheduledRunQueryString(
  query?: ManagedScriptScheduledRunQuery,
): string {
  if (query === undefined) return ''
  const parameters = new URLSearchParams()
  if (query.limit !== undefined) parameters.set('limit', String(query.limit))
  if (query.after !== undefined) parameters.set('after', query.after)
  if (query.afterId !== undefined) parameters.set('afterId', query.afterId)
  const serialized = parameters.toString()
  return serialized === '' ? '' : `?${serialized}`
}

export function createManagedScriptsApiClient(
  options: {
    readonly fetch?: typeof fetch
    readonly cookies?: () => string
  } = {},
): ManagedScriptsApiClient {
  const requestFetch = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)

  async function request<T>(
    path: string,
    method: 'GET' | 'POST' | 'PUT',
    body?: unknown,
    signal?: AbortSignal,
    expectEmpty = false,
  ): Promise<T> {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
    let response: Response
    try {
      response = await requestFetch(path, {
        method,
        credentials: 'same-origin',
        redirect: 'error',
        headers: {
          'X-CSRF-Token': csrf,
          ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
        ...(signal === undefined ? {} : { signal }),
      })
    } catch (error) {
      const failure = ConsoleAPIError.fromTransportFailure(error)
      if (failure !== null) throw failure
      throw error
    }
    if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
    if (expectEmpty || response.status === 204) return undefined as T
    try {
      return (await response.json()) as T
    } catch {
      throw ConsoleAPIError.invalidResponse()
    }
  }

  return {
    list: (signal) => request('/api/v1/scripts', 'GET', undefined, signal),
    get: (scriptId, signal) =>
      request(
        `/api/v1/scripts/${encodeURIComponent(scriptId)}`,
        'GET',
        undefined,
        signal,
      ),
    create: (input) => request('/api/v1/scripts', 'POST', input),
    revise: (scriptId, draft) =>
      request(
        `/api/v1/scripts/${encodeURIComponent(scriptId)}/revisions`,
        'POST',
        draft,
      ),
    archive: (scriptId) =>
      request(
        `/api/v1/scripts/${encodeURIComponent(scriptId)}/archive`,
        'POST',
        {},
        undefined,
        true,
      ),
    setAssignments: (scriptId, assignments) =>
      request(
        `/api/v1/scripts/${encodeURIComponent(scriptId)}/assignments`,
        'PUT',
        {
          assignments: assignments.map((item) => ({
            groupId: item.groupId,
            approvedRevision: item.approvedRevision,
            frequency: item.frequency,
            intervalSeconds:
              item.frequency === 'recurring' ? item.intervalSeconds : 0,
            retryCount: item.frequency === 'on-demand' ? 0 : item.retryCount,
          })),
        },
      ),
    runNow: (scriptId, deviceIds, approvedRevision, startsAt) =>
      request(`/api/v1/scripts/${encodeURIComponent(scriptId)}/runs`, 'POST', {
        deviceIds,
        approvedRevision,
        ...(startsAt === undefined ? {} : { startsAt }),
      }),
    scheduledRuns: (scriptId, query, signal) =>
      request(
        `/api/v1/scripts/${encodeURIComponent(scriptId)}/scheduled-runs${scheduledRunQueryString(query)}`,
        'GET',
        undefined,
        signal,
      ),
    cancelScheduledRun: (scriptId, requestId) =>
      request(
        `/api/v1/scripts/${encodeURIComponent(scriptId)}/scheduled-runs/${encodeURIComponent(requestId)}/cancel`,
        'POST',
        {},
        undefined,
        true,
      ),
    scriptRuns: (scriptId, query, signal) =>
      request(
        `/api/v1/scripts/${encodeURIComponent(scriptId)}/runs${runQueryString(query)}`,
        'GET',
        undefined,
        signal,
      ),
    deviceRuns: (deviceId, query, signal) =>
      request(
        `/api/v1/devices/${encodeURIComponent(deviceId)}/script-runs${runQueryString(query)}`,
        'GET',
        undefined,
        signal,
      ),
  }
}
