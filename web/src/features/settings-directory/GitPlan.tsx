import { useState, type ReactNode } from 'react'
import { NativeSelect } from '@m7kni/ui'
import { Link } from 'react-router'
import { useCapability } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  Field,
  FilterBar,
  Panel,
  Table,
  Timestamp,
  type BadgeProps,
} from '../../components'
import { downloadBlob } from '../../lib/download'
import { readCSRFCookie } from '../../lib/session-elevation'
import {
  removalTargets,
  type AppRemoval,
  ApplyGitPlan,
  laterAppRemovals,
} from './GitApply'
import { GitDocumentDiff } from './GitDocumentDiff'
import { GitRefresh } from './GitRefresh'
import { gitResourceKinds } from './git-resource-kinds'
import { settingHref } from '../runtime-settings/runtime-settings-model'

/** Serial numbers, for a static group that Git names devices in. */
export type Members = {
  joining?: string[]
  leaving?: string[]
  waiting?: string[]
  ambiguous?: string[]
  agentOnly?: string[]
  leavingUnidentified?: number
  appRemovals?: AppRemoval[]
}
type Entry = {
  kind: string
  key: string
  action: string
  before: string | null
  after: string | null
  members?: Members
  notes?: string[]
}
type GitPlanResult = {
  repository: string
  ref: string
  environment: string
  bundle: { root: unknown; files: unknown[] }
  plan: {
    sourceRevision: string
    bundleDigest: string
    planDigest: string
    expiresAt: string
    entries: Entry[]
  }
  adeDefinitions?: ADEDefinition[]
  environmentDifferences: EnvironmentDifference[]
  assignmentEffects?: AssignmentEffect[]
}
type AssignmentEffect = {
  kind: string
  key: string
  devices: number | null
  licencesShort: number | null
}
type EnvironmentDifference = {
  kind: string
  key: string
  preprod: string | null
  prod: string | null
}
type ADEDefinition = { key: string; state: string; cause?: string }
type AdoptableGroup = { key: string; name: string }
type View = {
  result?: GitPlanResult
  error?: string
  adoptable?: AdoptableGroup[]
}

const isDocument = (value: string | null) =>
  value === null || typeof value === 'string'
const isCount = (value: number | null) =>
  value === null || (Number.isSafeInteger(value) && value >= 0)

const serialLists = [
  'joining',
  'leaving',
  'waiting',
  'ambiguous',
  'agentOnly',
] as const

const isSerials = (serials: unknown) =>
  Array.isArray(serials) &&
  serials.every((serial) => typeof serial === 'string')

function validRemoval(removal: AppRemoval) {
  return (
    removal &&
    typeof removal.bundleIdentifier === 'string' &&
    isSerials(removal.serialNumbers ?? []) &&
    typeof (removal.unidentified ?? 0) === 'number'
  )
}

export function validMembers(members: Members | undefined) {
  return (
    members === undefined ||
    (typeof members === 'object' &&
      members !== null &&
      typeof (members.leavingUnidentified ?? 0) === 'number' &&
      Array.isArray(members.appRemovals ?? []) &&
      (members.appRemovals ?? []).every(validRemoval) &&
      serialLists.every((list) => isSerials(members[list] ?? [])))
  )
}

const planNotes = new Map([
  [
    'later-membership',
    'BrewMDM works out which devices belong to this group after you apply the plan.',
  ],
  [
    laterAppRemovals,
    'This plan cannot list the apps that the new rule may remove later. A device that no longer matches the rule can lose an App Store app assigned to this group.',
  ],
  [
    'requirement-added-again',
    'The package it needs first was retired and added again. This moves the requirement to the entry added again.',
  ],
])

function validEntry(entry: Entry) {
  return (
    entry &&
    typeof entry.kind === 'string' &&
    typeof entry.key === 'string' &&
    typeof entry.action === 'string' &&
    isDocument(entry.before) &&
    isDocument(entry.after) &&
    validMembers(entry.members) &&
    Array.isArray(entry.notes ?? []) &&
    (entry.notes ?? []).every((note) => planNotes.has(note))
  )
}

export async function prepareGitPlan(
  cookie: string,
  send: typeof fetch,
  adopt: string[] = [],
): Promise<View> {
  const csrf = readCSRFCookie(cookie)
  const denied = {
    error: 'Sign in with fleet planning permission to prepare a plan.',
  }
  if (!csrf) return denied
  try {
    const response = await send('/api/v1/fleet-config/plan', {
      method: 'POST',
      credentials: 'same-origin',
      redirect: 'error',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
      body: JSON.stringify({
        source: 'connection',
        ...(adopt.length > 0 ? { adopt } : {}),
      }),
    })
    if (response.status === 403) {
      const refusal = await response.json().catch(() => null)
      return refusal?.error === 'owner-required' &&
        typeof refusal.cause === 'string'
        ? { error: refusal.cause }
        : denied
    }
    if (response.status === 401) return denied
    if (response.status === 422) {
      const refusal = await response.json()
      const adoptable = Array.isArray(refusal?.adoptable)
        ? refusal.adoptable.filter(
            (group: AdoptableGroup) =>
              typeof group?.key === 'string' && typeof group.name === 'string',
          )
        : []
      return {
        ...(adoptable.length > 0 ? { adoptable } : {}),
        error:
          typeof refusal?.cause === 'string'
            ? refusal.cause
            : 'A group or assignment in Git cannot be planned on this installation.',
      }
    }
    if (!response.ok)
      return {
        error:
          response.status === 400
            ? 'Check the group and assignment files in Git for invalid or duplicate keys.'
            : response.status === 429
              ? 'Too many requests. Wait before trying again.'
              : 'Could not read the repository or the live groups. Check the saved branch and all three groups.json files. A private repository needs a saved token.',
      }
    const result: GitPlanResult = await response.json()
    if (
      !result.repository ||
      !result.environment ||
      !result.bundle?.root ||
      !Array.isArray(result.bundle.files) ||
      !result.plan?.sourceRevision ||
      !result.plan.bundleDigest ||
      !result.plan.planDigest ||
      !result.plan.expiresAt ||
      !Array.isArray(result.plan.entries) ||
      !result.plan.entries.every(validEntry) ||
      !(result.adeDefinitions ?? []).every(
        ({ key, state }) =>
          typeof key === 'string' && typeof state === 'string',
      ) ||
      !Array.isArray(result.environmentDifferences) ||
      !result.environmentDifferences.every(
        ({ kind, key, preprod, prod }) =>
          typeof kind === 'string' &&
          typeof key === 'string' &&
          isDocument(preprod) &&
          isDocument(prod),
      ) ||
      !(result.assignmentEffects ?? []).every(
        ({ kind, key, devices, licencesShort }) =>
          typeof kind === 'string' &&
          typeof key === 'string' &&
          isCount(devices) &&
          isCount(licencesShort),
      )
    )
      throw new Error('Invalid plan')
    return { result }
  } catch {
    return { error: 'Could not prepare the plan.' }
  }
}

/** The file brewmdm-fleet reads: exactly the bundle and plan the server sent. */
export function planFile({ bundle, plan }: GitPlanResult) {
  return JSON.stringify({ bundle, plan })
}

const actions = new Map<string, { label: string; tone?: BadgeProps['tone'] }>([
  ['create', { label: 'Create', tone: 'success' }],
  ['update', { label: 'Change', tone: 'warn' }],
  ['adopt', { label: 'Adopt existing', tone: 'warn' }],
  ['delete', { label: 'Delete', tone: 'danger' }],
  ['noop', { label: 'No change' }],
  ['unmanaged', { label: 'Not in Git, left alone' }],
])

const planFilters = new Map([
  ['all', 'All items'],
  ['create', 'Creates'],
  ['update', 'Changes'],
  ['delete', 'Deletions'],
  ['warnings', 'Warnings'],
])

const definitionStates = new Map([
  [
    'no-token',
    'left out of this plan, because no Automated Device Enrolment token is stored here.',
  ],
  [
    'waiting',
    'left out of this plan. Apple takes one ADE profile change at a time. Apply this plan, then prepare another.',
  ],
  ['publishing', 'applied, and waiting for Apple to publish it.'],
  ['failed', 'not published by Apple last time. This plan asks again.'],
  [
    'default-waiting',
    'left out until Apple publishes the ADE profile it names. Prepare another plan after that.',
  ],
])

const memberLists = new Map([
  ['joining', 'Joins the group'],
  ['leaving', 'Leaves the group'],
  ['waiting', 'Waiting, not enrolled here'],
  [
    'ambiguous',
    'More than one device matches. If two agents report this serial without an MDM enrolment, neither joins',
  ],
  ['agentOnly', 'Serial numbers reported by the agent only'],
] as const)

function membersChange(members?: Members) {
  return (
    (members?.joining?.length ?? 0) +
      (members?.leaving?.length ?? 0) +
      (members?.leavingUnidentified ?? 0) >
    0
  )
}

function hasPlanWarning(entry: Entry, effect?: AssignmentEffect) {
  const { members } = entry
  return Boolean(
    entry.notes?.length ||
    members?.appRemovals?.length ||
    members?.waiting?.length ||
    members?.ambiguous?.length ||
    members?.agentOnly?.length ||
    membersChange(members) ||
    (effect?.licencesShort ?? 0) > 0,
  )
}

export function MemberChanges({
  members,
  subject = 'plan',
}: {
  members?: Members
  subject?: 'plan' | 'comparison'
}) {
  if (!members) return null
  const lists = [...memberLists].filter(
    ([list]) => (members[list] ?? []).length > 0,
  )
  const unidentified = members.leavingUnidentified ?? 0
  const removals = members.appRemovals ?? []
  if (lists.length === 0 && unidentified === 0 && removals.length === 0)
    return <p>No device joins or leaves.</p>
  return (
    <>
      {lists.map(([list, label]) => (
        <p key={list}>
          {label} ({members[list]?.length}):{' '}
          <code className="break-all">{members[list]?.join(', ')}</code>
        </p>
      ))}
      {unidentified > 0 ? (
        <p>
          Leaves the group, with no usable serial number: {unidentified}. Git
          cannot name these devices.
        </p>
      ) : null}
      {removals.map((removal) => (
        <p key={removal.bundleIdentifier}>
          Removes the app <code>{removal.bundleIdentifier}</code> from{' '}
          <code className="break-all">{removalTargets(removal)}</code>
        </p>
      ))}
      {membersChange(members) ? (
        <p>
          This {subject} does not list apps that a dynamic group may remove
          later because its rule uses this group.
        </p>
      ) : null}
    </>
  )
}

function effectText({ kind, devices, licencesShort }: AssignmentEffect) {
  const reach =
    devices === null
      ? 'devices not known until this plan creates the group'
      : `${devices} ${devices === 1 ? 'device' : 'devices'}`
  if (kind !== 'AppStoreAssignment' || licencesShort === null) return reach
  return licencesShort === 0
    ? `${reach}, enough licences`
    : `${reach}, ${licencesShort} ${licencesShort === 1 ? 'licence' : 'licences'} short`
}

export function GitPlanResultView({
  result,
  error,
  applyAction,
}: View & { applyAction?: ReactNode }) {
  const [filter, setFilter] = useState('all')
  if (error) return <p role="alert">{error}</p>
  if (!result) return null
  const { plan } = result
  const declared = plan.entries.some(({ action }) => action !== 'unmanaged')
  const effects = new Map(
    (result.assignmentEffects ?? []).map((effect) => [
      `${effect.kind}:${effect.key}`,
      effect,
    ]),
  )
  const effectFor = (entry: Entry) => effects.get(`${entry.kind}:${entry.key}`)
  const rows = plan.entries.filter((entry) => {
    if (filter === 'all') return true
    if (filter === 'warnings') return hasPlanWarning(entry, effectFor(entry))
    return (
      entry.action === filter ||
      (filter === 'update' && entry.action === 'adopt')
    )
  })
  const name = `brewmdm-${result.environment}-${plan.sourceRevision.slice(0, 12)}.json`
  return (
    <>
      <p>
        {result.repository} · {result.ref} · {result.environment} · commit{' '}
        <code className="break-all">{plan.sourceRevision}</code> · expires{' '}
        <Timestamp value={{ kind: 'rfc3339', value: plan.expiresAt }} />
      </p>
      {plan.entries.length > 0 ? (
        <>
          <FilterBar label="Git plan filters">
            <Field id="git-plan-filter" label="Show plan items">
              <NativeSelect
                value={filter}
                onChange={(event) => setFilter(event.currentTarget.value)}
              >
                {[...planFilters].map(([value, label]) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </NativeSelect>
            </Field>
          </FilterBar>
          <Table
            caption="Planned changes to this installation"
            rowKey={(row) => `${row.kind}:${row.key}`}
            rows={rows}
            empty="No plan items match this filter."
            columns={[
              {
                key: 'key',
                header: 'Git key',
                primary: true,
                render: (row) => row.key,
              },
              {
                key: 'kind',
                header: 'Type',
                render: (row) => gitResourceKinds.get(row.kind) ?? row.kind,
              },
              {
                key: 'action',
                header: 'Change',
                render: (row) => {
                  const action = actions.get(row.action)
                  return (
                    <Badge tone={action?.tone}>
                      {action?.label ?? row.action}
                    </Badge>
                  )
                },
              },
              ...(effects.size === 0
                ? []
                : [
                    {
                      key: 'after' as const,
                      header: 'Affects',
                      render: (row: Entry) => {
                        const effect = effectFor(row)
                        return effect ? effectText(effect) : 'Not counted'
                      },
                    },
                  ]),
              {
                key: 'before',
                header: 'Details',
                render: (row) => (
                  <>
                    <MemberChanges members={row.members} />
                    {(row.notes ?? []).map((note) => (
                      <p key={note}>{planNotes.get(note)}</p>
                    ))}
                    <GitDocumentDiff
                      before={row.before}
                      after={row.after}
                      unchanged={
                        row.action === 'noop' || row.action === 'unmanaged'
                      }
                    />
                  </>
                ),
              },
            ]}
          />
        </>
      ) : null}
      {(result.adeDefinitions ?? []).map(({ key, state, cause }) => (
        <p key={`${state}:${key}`}>
          {state === 'default-waiting' ? 'Default ADE profile' : 'ADE profile'}{' '}
          {key}: {definitionStates.get(state) ?? state}
          {cause ? ` Reason: ${cause}.` : null}
        </p>
      ))}
      {result.environmentDifferences.length > 0 ? (
        <Table
          caption="Differences between preprod and prod in Git"
          rowKey={(row) => `${row.kind}:${row.key}`}
          rows={result.environmentDifferences}
          columns={[
            {
              key: 'key',
              header: 'Git key',
              primary: true,
              render: (row) => row.key,
            },
            {
              key: 'kind',
              header: 'Type',
              render: (row) => gitResourceKinds.get(row.kind) ?? row.kind,
            },
            {
              key: 'preprod',
              header: 'Details',
              render: (row) => (
                <GitDocumentDiff
                  before={row.preprod}
                  after={row.prod}
                  comparison
                />
              ),
            },
          ]}
        />
      ) : (
        <p>Preprod and prod are the same in Git at this commit.</p>
      )}
      {declared ? (
        <>
          {applyAction}
          <Button
            onClick={() =>
              downloadBlob(
                new Blob([planFile(result)], { type: 'application/json' }),
                name,
              )
            }
          >
            Download plan
          </Button>
          <p>
            Nothing has changed yet. Before this plan expires, an Owner or Admin
            can apply exactly it here, or run brewmdm-fleet with a token that
            has the fleet-config:apply scope. The server refuses it if a planned
            group or assignment changes first. Applied groups and assignments,
            including those with no change, are then edited in Git and read-only
            here until an Owner suspends their code ownership. An ADE profile is
            published to Apple as a new profile after the apply. Devices and the
            default keep the profile they use until you change them on the
            enrolment profiles page.
          </p>
          <pre className="overflow-x-auto">
            <code>{`brewmdm-fleet diff --plan-file ${name}
brewmdm-fleet apply --server ${globalThis.location?.origin ?? 'https://your-server'} --token-file apply.token --plan-file ${name} --plan-digest ${plan.planDigest} --idempotency-key-file apply.key`}</code>
          </pre>
        </>
      ) : (
        <p>
          This plan has no groups, ADE profiles or assignments for this
          environment.
        </p>
      )}
    </>
  )
}

/** Everything starts unticked: adoption is a choice, never a name match. */
export function AdoptGroups({
  groups,
  chosen,
  onChange,
}: {
  groups: AdoptableGroup[]
  chosen: string[]
  onChange: (keys: string[]) => void
}) {
  if (groups.length === 0) return null
  return (
    <fieldset>
      <legend>Existing groups and assignments to adopt</legend>
      <p>
        Git declares these, and this installation already has a group with the
        same name, or the same profile, package or app assigned to the same
        group. Tick one to bring it under its Git key, then prepare the plan
        again. The plan shows what would change. An adopted group keeps its
        history and assignments, and its rule or members then come from Git. An
        adopted assignment keeps its group, and its other settings then come
        from Git.
      </p>
      {groups.map(({ key, name }) => (
        <p key={key}>
          <label>
            <input
              type="checkbox"
              checked={chosen.includes(key)}
              onChange={(event) =>
                onChange(
                  event.target.checked
                    ? [...chosen, key]
                    : chosen.filter((other) => other !== key),
                )
              }
            />{' '}
            {name} (Git key {key})
          </label>
        </p>
      ))}
    </fieldset>
  )
}

export function GitPlan() {
  const [view, setView] = useState<View>({})
  const [busy, setBusy] = useState(false)
  const [groups, setGroups] = useState<AdoptableGroup[]>([])
  const [chosen, setChosen] = useState<string[]>([])
  const mayApply = useCapability('fleet-config:apply')
  async function prepare() {
    setBusy(true)
    setView({})
    try {
      const next = await prepareGitPlan(document.cookie, fetch, chosen)
      setView(next)
      if (next.adoptable) {
        // The server lists only what is still unresolved, so keep earlier choices.
        const kept = groups.filter(({ key }) => chosen.includes(key))
        setGroups([...kept, ...next.adoptable])
      } else if (next.error) {
        setGroups([])
        setChosen([])
      }
    } finally {
      setBusy(false)
    }
  }
  return (
    <Panel>
      <h2 className="ui-panel__title">Plan changes from Git</h2>
      <p>
        Plans this installation&apos;s groups, ADE profiles, profile, package
        and App Store assignments, console settings and platform defaults from
        its{' '}
        <Link to={settingHref('fleet.git.repository')}>
          saved repository, branch and environment
        </Link>
        . Preparing a plan changes nothing.
      </p>
      <GitRefresh />
      <Button disabled={busy} onClick={() => void prepare()}>
        {busy ? 'Preparing…' : view.result ? 'Prepare again' : 'Prepare plan'}
      </Button>
      <AdoptGroups groups={groups} chosen={chosen} onChange={setChosen} />
      <GitPlanResultView
        key={view.result?.plan.planDigest}
        {...view}
        applyAction={
          mayApply && view.result ? (
            <ApplyGitPlan
              reviewed={view.result}
              onPlanAgain={() => void prepare()}
            />
          ) : null
        }
      />
    </Panel>
  )
}
