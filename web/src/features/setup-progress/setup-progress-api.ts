import { ConsoleAPIError } from '../../lib/console-api-error.ts'

// Strict client for the setup task reads (#1592). The server decides every
// state from evidence; this client only refuses a document it does not know.

export const setupTaskNames = [
  'enrolment',
  'agent',
  'policy',
  'software',
] as const
export const setupTaskStates = [
  'done',
  'waiting',
  'failed',
  'expired',
  'no-contact',
  'not-required',
  'unknown',
] as const
export const setupReasons = [
  'agent-contacted',
  'agent-generation-unproven',
  'agent-match-conflict',
  'agent-not-connected',
  'agent-not-in-contact',
  'agent-not-required',
  'agent-package-acknowledged',
  'agent-package-expired',
  'agent-package-held',
  'agent-package-not-observed',
  'agent-package-not-sent',
  'agent-package-refused',
  'agent-package-unverifiable',
  'agent-package-waiting',
  'agent-package-waiting-for-homebrew',
  'agent-package-homebrew-failed',
  'agent-revoked',
  'enrolled',
  'enrolled-in-setup-assistant',
  'enrolment-awaiting-activation',
  'enrolment-disabled',
  'enrolment-ended',
  'enrolment-generation-unproven',
  'mac-not-in-contact',
  'policy-acknowledged',
  'policy-expired',
  'policy-generation-unproven',
  'policy-not-assigned',
  'policy-refused',
  'policy-waiting',
  'policy-waiting-for-agent',
  'software-acknowledged',
  'software-attempts-spent',
  'software-awaiting-hosted-delivery',
  'software-awaiting-inventory',
  'software-conflict',
  'software-expired',
  'software-held',
  'software-incomparable',
  'software-ineligible',
  'software-no-approved-revision',
  'software-not-assigned',
  'software-not-observed',
  'software-not-queued',
  'software-observed',
  'software-other-delivery',
  'software-refused',
  'software-script-stopped',
  'software-script-waiting',
  'software-unverifiable',
  'software-waiting',
  'waiting-for-enrolment',
] as const
export const setupNextSteps = [
  'none',
  'wait',
  'finish-setup-assistant',
  're-enrol',
  'check-connection',
  'check-agent',
  'review-match',
  'send-agent-package',
  'review-agent-package',
  'approve-agent',
  'review-configuration',
  'review-policy',
  'request-inventory',
  'review-delivery',
  'review-catalogue',
] as const
export const setupSources = [
  'agent',
  'management',
  'catalogue',
  'delivery',
] as const

// The fresh-Mac sequence (#3418): preparation package, Homebrew, agent.
export const sequenceSteps = ['preparation', 'homebrew', 'agent'] as const
export const sequenceStates = [
  'not-requested',
  'held',
  'sent',
  'installed',
  'failed',
] as const
export const sequenceReasons = [
  'waiting-for-preparation',
  'preparation-failed',
  'waiting-for-homebrew',
  'homebrew-failed',
] as const

export type SetupTaskName = (typeof setupTaskNames)[number]
export type SetupTaskState = (typeof setupTaskStates)[number]
export type SetupReason = (typeof setupReasons)[number]
export type SetupNextStep = (typeof setupNextSteps)[number]
export type SetupSource = (typeof setupSources)[number]
export type SequenceStepName = (typeof sequenceSteps)[number]
export type SequenceState = (typeof sequenceStates)[number]
export type SequenceReason = (typeof sequenceReasons)[number]

export interface SequenceStep {
  readonly step: SequenceStepName
  readonly state: SequenceState
  readonly reason: SequenceReason | null
  readonly requestedVersion: string | null
  readonly installedVersion: string | null
  readonly requestedAt: string | null
  readonly observedAt: string | null
}

export interface SetupSoftware {
  readonly name: string
  readonly bundleIdentifier: string
  readonly expectedVersion: string | null
  readonly observedVersion: string | null
  readonly required: number
  readonly observed: number
  readonly truncated: boolean
}

export interface SetupTask {
  readonly task: SetupTaskName
  readonly state: SetupTaskState
  readonly reason: SetupReason
  readonly nextStep: SetupNextStep
  readonly evidencedAt: string | null
  readonly source: SetupSource | null
  readonly software: SetupSoftware | null
}

export interface SetupProgress {
  readonly enrolmentId: string
  readonly generation: string | null
  readonly generationStartedAt: string | null
  readonly readAt: string
  readonly lastContactAt: string
  readonly agentLastContactAt: string | null
  readonly agentRequired: boolean
  readonly tasks: readonly SetupTask[]
  /** Null when neither the preparation package nor Homebrew was asked for. */
  readonly homebrewSequence: readonly SequenceStep[] | null
}

/** Answers null when the server has no Mac enrolment for the identifier. */
export type SetupProgressRead = (path: string) => Promise<unknown>

export function createSetupProgressAPI(read: SetupProgressRead) {
  const progress = async (path: string): Promise<SetupProgress | null> => {
    const value = await read(path)
    return value === null ? null : parseSetupProgress(value)
  }
  return {
    async forEnrolment(enrolmentId: string): Promise<SetupProgress | null> {
      if (!isUUID(enrolmentId)) return fail()
      const result = await progress(
        `/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/setup-progress`,
      )
      if (result !== null && result.enrolmentId !== enrolmentId) return fail()
      return result
    },
    async forDevice(deviceId: string): Promise<SetupProgress | null> {
      if (!isUUID(deviceId)) return fail()
      return progress(
        `/api/v1/devices/${encodeURIComponent(deviceId)}/setup-progress`,
      )
    },
  }
}
export type SetupProgressAPI = ReturnType<typeof createSetupProgressAPI>

const rfc3339 =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/

function fail(): never {
  throw ConsoleAPIError.invalidResponse()
}
function exact(
  value: unknown,
  keys: readonly string[],
): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    return fail()
  const record = value as Record<string, unknown>
  if (
    Object.keys(record).length !== keys.length ||
    keys.some((key) => !Object.hasOwn(record, key))
  )
    return fail()
  return record
}
function isUUID(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value)
  )
}
function time(value: unknown): string {
  if (typeof value !== 'string' || !rfc3339.test(value)) return fail()
  return Number.isFinite(Date.parse(value)) ? value : fail()
}
function text(value: unknown): string {
  return typeof value === 'string' && value !== '' ? value : fail()
}
function count(value: unknown): number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
    ? value
    : fail()
}
function flag(value: unknown): boolean {
  return typeof value === 'boolean' ? value : fail()
}
function one<T extends string>(value: unknown, choices: readonly T[]): T {
  return choices.includes(value as T) ? (value as T) : fail()
}
function nullable<T>(value: unknown, parse: (value: unknown) => T): T | null {
  return value === null ? null : parse(value)
}

function parseSoftware(value: unknown): SetupSoftware {
  const s = exact(value, [
    'name',
    'bundleIdentifier',
    'expectedVersion',
    'observedVersion',
    'required',
    'observed',
    'truncated',
  ])
  const software: SetupSoftware = {
    name: text(s.name),
    bundleIdentifier: text(s.bundleIdentifier),
    expectedVersion: nullable(s.expectedVersion, text),
    observedVersion: nullable(s.observedVersion, text),
    required: count(s.required),
    observed: count(s.observed),
    truncated: flag(s.truncated),
  }
  if (software.required < 1 || software.observed > software.required)
    return fail()
  return software
}

function parseTask(value: unknown): SetupTask {
  const t = exact(value, [
    'task',
    'state',
    'reason',
    'nextStep',
    'evidencedAt',
    'source',
    'software',
  ])
  return {
    task: one(t.task, setupTaskNames),
    state: one(t.state, setupTaskStates),
    reason: one(t.reason, setupReasons),
    nextStep: one(t.nextStep, setupNextSteps),
    evidencedAt: nullable(t.evidencedAt, time),
    source: nullable(t.source, (source) => one(source, setupSources)),
    software: nullable(t.software, parseSoftware),
  }
}

function parseSequenceStep(value: unknown): SequenceStep {
  const s = exact(value, [
    'step',
    'state',
    'reason',
    'requestedVersion',
    'installedVersion',
    'requestedAt',
    'observedAt',
  ])
  const step: SequenceStep = {
    step: one(s.step, sequenceSteps),
    state: one(s.state, sequenceStates),
    reason: nullable(s.reason, (reason) => one(reason, sequenceReasons)),
    requestedVersion: nullable(s.requestedVersion, text),
    installedVersion: nullable(s.installedVersion, text),
    requestedAt: nullable(s.requestedAt, time),
    observedAt: nullable(s.observedAt, time),
  }
  // Only a held step says why it waits.
  if ((step.state === 'held') !== (step.reason !== null)) return fail()
  return step
}

function parseSequence(value: unknown): readonly SequenceStep[] {
  if (!Array.isArray(value)) return fail()
  const steps = value.map(parseSequenceStep)
  if (
    steps.length !== sequenceSteps.length ||
    steps.some((step, index) => step.step !== sequenceSteps[index])
  )
    return fail()
  return steps
}

export function parseSetupProgress(value: unknown): SetupProgress {
  const p = exact(value, [
    'enrolmentId',
    'generation',
    'generationStartedAt',
    'readAt',
    'lastContactAt',
    'agentLastContactAt',
    'agentRequired',
    'tasks',
    'homebrewSequence',
  ])
  if (!isUUID(p.enrolmentId) || !Array.isArray(p.tasks)) return fail()
  const tasks = p.tasks.map(parseTask)
  // Always the four tasks, in order: a missing task must not read as done.
  if (
    tasks.length !== setupTaskNames.length ||
    tasks.some((task, index) => task.task !== setupTaskNames[index])
  )
    return fail()
  return {
    enrolmentId: p.enrolmentId,
    generation: nullable(p.generation, (id) => (isUUID(id) ? id : fail())),
    generationStartedAt: nullable(p.generationStartedAt, time),
    readAt: time(p.readAt),
    lastContactAt: time(p.lastContactAt),
    agentLastContactAt: nullable(p.agentLastContactAt, time),
    agentRequired: flag(p.agentRequired),
    tasks,
    homebrewSequence: nullable(p.homebrewSequence, parseSequence),
  }
}
