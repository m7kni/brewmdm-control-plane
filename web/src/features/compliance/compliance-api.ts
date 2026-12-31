import adminLimits from '../../../../api/admin-api-limits.v1.json' with { type: 'json' }
import { useEffect, useState } from 'react'
import {
  createOwnerApiClient,
  type DeviceSummary,
  type MDMDeclarationDriftVerdict,
  type MDMFleetEnrolment,
  type OwnerApiClient,
} from '../../admin-api'
import type { ADEDevice } from '../fleet/ade-api'
import {
  mergeAllDevices,
  type AllDevicesRow,
  type ComplianceIndex,
} from '../fleet/all-devices-model'
import {
  complianceIndex,
  loadADERecords,
  loadMDMOnlyEnrolments,
} from '../fleet/all-devices-sources'
import {
  createConformanceApi,
  type ConformancePage,
} from '../conformance/conformance-api'
import {
  loadCompliancePosture,
  type PostureTarget,
  type Fleet,
} from '../mdm-posture/posture-api'
import {
  evidenceNeeds,
  noComplianceEvidence,
  type ComplianceEvidence,
} from './compliance-model'

// Compliance batches reads but stops at the same number of agents as
// the All devices filter. Keep the page guard too for short responses.
export const agentPageLimit = 40

// The All devices list reads agent endpoints newest first; the Overview reads
// them in the same order, so a read that stops at the bound stops at the same
// device and a count and the list its link opens cannot differ.
export const agentListOrder = {
  sort: 'createdAt',
  direction: 'desc',
} as const

export interface Bounded<T> {
  readonly items: readonly T[]
  readonly truncated: boolean
}

export async function loadAgentEndpoints(
  api: Pick<OwnerApiClient, 'listDevices'>,
  filters: Readonly<Record<string, string>> = {},
  pageLimit = agentPageLimit,
  roster?: Promise<Bounded<DeviceSummary>>,
): Promise<Bounded<DeviceSummary>> {
  const items: DeviceSummary[] = []
  let cursor: string | undefined
  for (let page = 0; page < pageLimit; page++) {
    const next = await api.listDevices({
      ...agentListOrder,
      filters,
      ...(cursor === undefined ? {} : { cursor }),
    })
    const remaining = pageLimit * adminLimits.pageItems - items.length
    if (next.items.length > remaining) {
      items.push(...next.items.slice(0, remaining))
      return { items, truncated: true }
    }
    items.push(...next.items)
    if (next.nextCursor === null) return { items, truncated: false }
    // The deviation filter is a subset in the same newest-first order.
    // Continue through ties, even when the timestamps differ by less than a ms.
    if (roster) {
      const covered = await roster
      const oldest = covered.items.at(-1)?.createdAt
      const last = next.items.at(-1)?.createdAt
      if (
        covered.truncated &&
        oldest &&
        last &&
        Date.parse(last) < Date.parse(oldest)
      )
        return { items, truncated: false }
    }
    if (next.items.length === remaining) return { items, truncated: true }
    cursor = next.nextCursor
  }
  return { items, truncated: true }
}

/** The endpoints the policy-deviation read lists. */
export async function loadPolicyDeviationIds(
  api: Pick<OwnerApiClient, 'listDevices'>,
  pageLimit = agentPageLimit,
  roster?: Promise<Bounded<DeviceSummary>>,
): Promise<{ readonly ids: ReadonlySet<string>; readonly truncated: boolean }> {
  const list = await loadAgentEndpoints(
    api,
    { view: 'compliance', policyDeviation: 'true' },
    pageLimit,
    roster,
  )
  return {
    ids: new Set(list.items.map((device) => device.id)),
    truncated: list.truncated,
  }
}

export function conformanceByDevice(
  page: Pick<ConformancePage, 'items'>,
): NonNullable<ComplianceEvidence['conformance']> {
  const byDevice = new Map<string, Map<string, 'forbidden' | 'unknown'>>()
  for (const item of page.items) {
    const findings = byDevice.get(item.deviceId) ?? new Map()
    // A forbidden outcome outranks an unknown one for the same finding.
    if (findings.get(item.finding) !== 'forbidden')
      findings.set(item.finding, item.outcome)
    byDevice.set(item.deviceId, findings)
  }
  return byDevice
}

function latestConformanceTimes(page: ConformancePage | null) {
  const latest = new Map<string, string>()
  for (const item of page?.items ?? []) {
    const previous = latest.get(item.finding)
    if (
      previous === undefined ||
      Date.parse(item.collectedAt) > Date.parse(previous)
    )
      latest.set(item.finding, item.collectedAt)
  }
  return latest
}

const partialConformance =
  'Conformance findings are incomplete. A device without a returned finding for a rule counts as unknown for that rule.'

// Limit console work across all pages, including user channels the table omits.
const declarationDriftPageLimit = 40
const partialDeclarationDrift =
  'Declaration drift results were cut short; Macs without a verdict are unknown.'

/** Read bounded verdict pages for the device channels represented in All devices. */
async function loadDeclarationDrift(
  api: Pick<OwnerApiClient, 'getMDMDeclarationDrift'>,
  pageLimit = declarationDriftPageLimit,
): Promise<{
  readonly verdicts: NonNullable<ComplianceEvidence['declarationDrift']>
  readonly truncated: boolean
  readonly readAt: string | null
}> {
  let readAt: string | null = null
  const verdicts = new Map<string, MDMDeclarationDriftVerdict>()
  let cursor: string | undefined
  for (let page = 0; page < pageLimit; page++) {
    const next = await api.getMDMDeclarationDrift(cursor)
    readAt ??= next.readAt
    for (const item of next.items) {
      if (item.channel === 'device')
        verdicts.set(item.enrolmentId, item.verdict)
    }
    if (next.nextCursor === null) return { verdicts, truncated: false, readAt }
    cursor = next.nextCursor
  }
  return { verdicts, truncated: true, readAt }
}

export interface EvidenceResult {
  readonly status: 'idle' | 'loading' | 'ready' | 'failed'
  readonly evidence: ComplianceEvidence
  /** What the evidence leaves out, worded for the page that shows it. */
  readonly notes: readonly string[]
}

const idleEvidence: EvidenceResult = {
  status: 'idle',
  evidence: noComplianceEvidence,
  notes: [],
}

/**
 * Loads only the evidence the selected rule needs. A posture rule needs none:
 * the All devices list already holds every device's posture verdict.
 */
export function useComplianceEvidence(
  key: string | undefined,
  enabled: boolean,
  api: Pick<OwnerApiClient, 'getMDMDeclarationDrift' | 'listDevices'>,
): EvidenceResult {
  const { conformance, deviations, declarationDrift } = evidenceNeeds(key)
  const required = conformance || deviations || declarationDrift
  const [result, setResult] = useState<{
    readonly key: string
    readonly api: typeof api
    readonly value: EvidenceResult
  } | null>(null)
  useEffect(() => {
    if (!enabled || !required || key === undefined) return
    let current = true
    const load = async (): Promise<EvidenceResult> => {
      if (declarationDrift) {
        const { verdicts, truncated } = await loadDeclarationDrift(api)
        return {
          status: 'ready',
          evidence: { ...noComplianceEvidence, declarationDrift: verdicts },
          notes: truncated ? [partialDeclarationDrift] : [],
        }
      }
      if (deviations) {
        const { ids, truncated } = await loadPolicyDeviationIds(api)
        return {
          status: 'ready',
          evidence: { ...noComplianceEvidence, deviating: ids },
          notes: truncated
            ? ['The policy-deviation list was cut short; counts are partial.']
            : [],
        }
      }
      const page = await createConformanceApi().conformance()
      return {
        status: 'ready',
        evidence: {
          ...noComplianceEvidence,
          conformance: conformanceByDevice(page),
          conformanceTruncated: page.truncated,
          assessed: new Set(page.assessedDeviceIds),
        },
        notes: page.truncated ? [partialConformance] : [],
      }
    }
    void load()
      .catch((): EvidenceResult => ({
        status: 'failed',
        evidence: noComplianceEvidence,
        notes: [],
      }))
      .then((value) => {
        if (current) setResult({ key, api, value })
      })
    return () => {
      current = false
      // A result read before the evidence was switched off, or for an earlier
      // load, is never shown as the next load's answer.
      setResult(null)
    }
  }, [api, enabled, key, deviations, declarationDrift, required])
  if (!enabled || !required || key === undefined) return idleEvidence
  if (result === null || result.key !== key || result.api !== api)
    return { status: 'loading', evidence: noComplianceEvidence, notes: [] }
  return result.value
}

export type ComplianceSourceName =
  'posture' | 'conformance' | 'deviations' | 'declaration-drift'

export interface ComplianceSources {
  readonly rows: readonly AllDevicesRow[]
  readonly index: ComplianceIndex | null
  readonly fleet: Fleet | null
  readonly conformanceTimes?: ReadonlyMap<string, string>
  readonly driftReadAt?: string | null
  readonly evidence: ComplianceEvidence
  /** Each source that could not provide counts, by name. */
  readonly unavailable: ReadonlySet<ComplianceSourceName>
  readonly notes: readonly string[]
}

/**
 * The device universe the Overview counts over: exactly the rows the default
 * All devices list shows (agent endpoints, MDM-only enrolments, pending ADE
 * records), each with the verdicts and findings the rule filters read.
 */
export async function loadComplianceSources(
  api: OwnerApiClient = createOwnerApiClient(),
  options: { readonly posturePolicyOnly?: boolean } = {},
): Promise<ComplianceSources> {
  // The per-control panel only needs posture. A pending ADE record has no
  // posture verdict, so it has no place in its counts.
  const evidence = options.posturePolicyOnly !== true
  const agentRead = loadAgentEndpoints(api, { view: 'compliance' })
  const mdmRead = loadMDMOnlyEnrolments(api, 'active')
  const roster = Promise.allSettled([agentRead, mdmRead]).then(
    ([agents, mdm]) => {
      const targets: PostureTarget[] = []
      if (agents.status === 'fulfilled')
        for (const item of agents.value.items)
          targets.push(['deviceId', item.id])
      if (mdm.status === 'fulfilled')
        for (const item of mdm.value.items)
          targets.push(['enrolmentId', item.enrolmentId])
      return targets
    },
  )
  const [agents, mdm, ade, posture, conformance, deviations, drift] =
    await Promise.allSettled([
      agentRead,
      mdmRead,
      evidence
        ? loadADERecords(api.ade)
        : Promise.resolve({ items: [], truncated: false } as const),
      loadCompliancePosture(roster),
      evidence ? createConformanceApi().conformance() : Promise.resolve(null),
      evidence
        ? loadPolicyDeviationIds(api, agentPageLimit, agentRead)
        : Promise.resolve(null),
      evidence ? loadDeclarationDrift(api) : Promise.resolve(null),
    ])
  const notes: string[] = []
  const unavailable = new Set<ComplianceSourceName>()
  const agentItems: readonly DeviceSummary[] =
    agents.status === 'fulfilled' ? agents.value.items : []
  if (agents.status === 'rejected') {
    // Conformance findings and policy deviations exist only for agent
    // endpoints, so without the agent list those sets would count zero.
    unavailable.add('conformance')
    unavailable.add('deviations')
    notes.push(
      'Agent-managed devices could not be loaded; they are not counted.',
    )
  }
  if (agents.status === 'fulfilled' && agents.value.truncated)
    notes.push(
      `Only the first ${agentItems.length} agent-managed devices were counted.`,
    )
  const mdmItems: readonly MDMFleetEnrolment[] =
    mdm.status === 'fulfilled' ? mdm.value.items : []
  if (mdm.status === 'rejected')
    notes.push('MDM-only devices could not be loaded; they are not counted.')
  if (mdm.status === 'fulfilled' && mdm.value.truncated)
    notes.push('More MDM-only devices exist than were counted.')
  const adeItems: readonly ADEDevice[] =
    ade.status === 'fulfilled' ? ade.value.items : []
  if (ade.status === 'fulfilled' && ade.value.truncated)
    notes.push('More ADE records exist than were counted.')
  if (posture.status === 'rejected') {
    unavailable.add('posture')
    notes.push('Device posture could not be loaded.')
  } else if (!posture.value.complete)
    notes.push(
      'Device posture covers part of the fleet only; devices outside it are not counted under posture rules.',
    )
  if (conformance.status === 'rejected') {
    unavailable.add('conformance')
    notes.push('Conformance findings could not be loaded.')
  } else if (conformance.value?.truncated === true)
    notes.push(partialConformance)
  if (deviations.status === 'rejected') {
    unavailable.add('deviations')
    notes.push('Policy deviations could not be loaded.')
  } else if (deviations.value?.truncated === true)
    notes.push('The policy-deviation list was cut short; counts are partial.')
  if (drift.status === 'rejected') {
    unavailable.add('declaration-drift')
    notes.push('Declaration drift verdicts could not be loaded.')
  } else if (drift.value !== null) {
    if (drift.value.truncated) notes.push(partialDeclarationDrift)
    if (posture.status === 'rejected' || !posture.value.complete)
      notes.push(
        'Some agent-managed Macs may lack their enrolment link; without it, declaration drift is unknown.',
      )
  }
  const index =
    posture.status === 'fulfilled' ? complianceIndex(posture.value) : null
  return {
    rows: mergeAllDevices({
      agents: agentItems,
      mdm: mdmItems,
      ade: adeItems,
      compliance: index,
      groups: null,
    }),
    index,
    conformanceTimes: latestConformanceTimes(
      conformance.status === 'fulfilled' ? conformance.value : null,
    ),
    driftReadAt: drift.status === 'fulfilled' ? drift.value?.readAt : null,
    fleet: posture.status === 'fulfilled' ? posture.value : null,
    evidence: {
      conformance:
        conformance.status === 'fulfilled' && conformance.value !== null
          ? conformanceByDevice(conformance.value)
          : null,
      conformanceTruncated:
        conformance.status === 'fulfilled' &&
        conformance.value?.truncated === true,
      assessed:
        conformance.status === 'fulfilled' && conformance.value !== null
          ? new Set(conformance.value.assessedDeviceIds)
          : null,
      deviating:
        deviations.status === 'fulfilled' && deviations.value !== null
          ? deviations.value.ids
          : null,
      declarationDrift:
        drift.status === 'fulfilled' ? (drift.value?.verdicts ?? null) : null,
    },
    unavailable,
    notes,
  }
}
