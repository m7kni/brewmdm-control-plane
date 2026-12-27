import { NativeSelect } from '@m7kni/ui'
import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react'
import { useLocation, useNavigationType, useSearchParams } from 'react-router'
import { useCapability } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  CreateDialog,
  EmptyState,
  ErrorState,
  Field,
  FilterBar,
  ListPage,
  RefreshButton,
  Skeleton,
  Table,
  type TableColumn,
  type TableSort,
} from '../../components'
import { TargetPicker } from '../../components/target-picker'
import { changedParameters } from '../../lib/url-parameters'
import { loadGroupDirectory } from '../library-assignments/group-directory'
import {
  createManagedScriptsApiClient,
  type ManagedScriptAssignment,
  type ManagedScriptSummary,
} from '../managed-scripts/managed-scripts-api'
import { osVersionBoundsText, ruleLabel } from '../mdm-posture/presentation'
import {
  createCheckPolicy,
  loadCheckPolicies,
  maxRemediationRetries,
  retireCheckPolicy,
  reviseCheckPolicy,
  restrictedAppsCheck,
  type CheckPlatform,
  type CheckPolicy,
  type CheckPolicyList,
} from './check-policy-api'
import {
  checkPolicyEditForm,
  checkPolicyFilters,
  checkPolicyFormError,
  checkPolicyMatches,
  mayCreatePolicy,
  groupSummary,
  platformLabel,
  remediationScriptInput,
  restrictedBundleIds,
  sortCheckPolicies,
  toggleCheck,
  type CheckPolicyForm,
} from './check-policy-model'

import { InventoryCheckFields } from './InventoryCheckFields'

const emptyForm: CheckPolicyForm = {
  name: '',
  platform: 'macos',
  ruleIds: [],
  groupIds: [],
  graceDays: '0',
  notifyUserDuringGrace: false,
  restrictedBundles: '',
  remediationScriptId: '',
  remediationScriptRevision: null,
  remediationApprovalAssignmentId: '',
  remediationRetryCap: '0',
}

function failureMessage(error: unknown): string {
  return error instanceof Error && error.message !== ''
    ? error.message
    : 'The request failed.'
}

// The list names no group; a reader who cannot read device groups, or a read
// that fails, leaves every group unnamed rather than failing the page.
async function readGroupNames(): Promise<ReadonlyMap<string, string>> {
  try {
    const directory = await loadGroupDirectory()
    return new Map(directory.groups.map((group) => [group.id, group.name]))
  } catch {
    return new Map()
  }
}

export function CheckPoliciesPage() {
  // The server also enforces the Owner or Admin session requirement for writes.
  const mayManage = useCapability('identity.manage')
  const mayRunScripts = useCapability('scripts.run')
  const scriptsApi = useMemo(() => createManagedScriptsApiClient(), [])
  const [list, setList] = useState<CheckPolicyList | null>(null)
  const [groupNames, setGroupNames] = useState<ReadonlyMap<string, string>>(
    new Map(),
  )
  const [approvedScripts, setApprovedScripts] = useState<
    readonly ManagedScriptSummary[]
  >([])
  const [scriptNames, setScriptNames] = useState<ReadonlyMap<string, string>>(
    new Map(),
  )
  const [scriptListError, setScriptListError] = useState<string | null>(null)
  const [retryingScripts, setRetryingScripts] = useState(false)
  const scriptListRequest = useRef<AbortController | null>(null)
  const [scriptAssignments, setScriptAssignments] = useState<
    readonly ManagedScriptAssignment[]
  >([])
  const [loadingAssignments, setLoadingAssignments] = useState(false)
  const [assignmentError, setAssignmentError] = useState<string | null>(null)
  const approvalLoadGenRef = useRef(0)
  const resetRemediationAssignments = () => {
    approvalLoadGenRef.current += 1
    setScriptAssignments([])
    setAssignmentError(null)
    setLoadingAssignments(false)
  }
  const [loadError, setLoadError] = useState<string | null>(null)
  const [dialogOpen, setDialogOpen] = useState(false)
  const [editing, setEditing] = useState<CheckPolicy | null>(null)
  const [form, setForm] = useState<CheckPolicyForm>(emptyForm)
  const [formError, setFormError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState<string | null>(null)
  const [parameters, setParameters] = useSearchParams()
  const location = useLocation()
  const navigationType = useNavigationType()
  const filterWriter = useId()
  const [searchLocation, setSearchLocation] = useState(location.key)
  const [query, setQuery] = useState(() => parameters.get('search') ?? '')
  if (location.key !== searchLocation) {
    setSearchLocation(location.key)
    // A delayed acknowledgement of our own edit must not rewind typing.
    if (navigationType !== 'REPLACE' || location.state !== filterWriter) {
      setQuery(parameters.get('search') ?? '')
    }
  }
  const filters = checkPolicyFilters(parameters)
  const [sort, setSort] = useState<TableSort<'name'> | null>(null)
  const [reloading, setReloading] = useState(false)
  const [retiring, setRetiring] = useState<CheckPolicy | null>(null)

  const readApprovedScripts = useCallback(() => {
    if (!mayRunScripts) return
    scriptListRequest.current?.abort()
    const request = new AbortController()
    scriptListRequest.current = request
    return scriptsApi
      .list(request.signal)
      .then((response) => {
        if (request.signal.aborted) return
        const approved = response.items.filter(
          (script) =>
            script.archivedAt === null && script.latestRevisionApproved,
        )
        setApprovedScripts(approved)
        setScriptNames(
          new Map(response.items.map((script) => [script.id, script.name])),
        )
        setScriptListError(null)
      })
      .catch((error: unknown) => {
        if (!request.signal.aborted) setScriptListError(failureMessage(error))
      })
      .finally(() => {
        if (request.signal.aborted) return
        scriptListRequest.current = null
        setRetryingScripts(false)
      })
  }, [mayRunScripts, scriptsApi])

  const load = useCallback(async () => {
    setReloading(true)
    try {
      setList(await loadCheckPolicies())
      setLoadError(null)
    } catch (error) {
      setLoadError(failureMessage(error))
    }
    setGroupNames(await readGroupNames())
    await readApprovedScripts()
    setReloading(false)
  }, [readApprovedScripts])

  const change = (changes: Readonly<Record<string, string>>) => {
    setParameters(changedParameters(parameters, changes), {
      replace: true,
      state: filterWriter,
    })
  }
  const changeSearch = (value: string) => {
    setQuery(value)
    change({ search: value })
  }
  const clearFilters = () => {
    setQuery('')
    change({ search: '', platform: '', status: '' })
  }

  // The first read sets state only when the request settles, and not at all
  // once the page is gone.
  useEffect(() => {
    let active = true
    readGroupNames().then((names) => {
      if (active) setGroupNames(names)
    })
    void readApprovedScripts()
    loadCheckPolicies().then(
      (loaded) => {
        if (!active) return
        setList(loaded)
        setLoadError(null)
      },
      (error: unknown) => {
        if (active) setLoadError(failureMessage(error))
      },
    )
    return () => {
      active = false
      scriptListRequest.current?.abort()
      approvalLoadGenRef.current += 1
    }
  }, [readApprovedScripts])

  const selectRemediationScript = (scriptId: string) => {
    const gen = ++approvalLoadGenRef.current
    setAssignmentError(null)
    setScriptAssignments([])
    if (scriptId === '') {
      setLoadingAssignments(false)
      setForm((current) => ({
        ...current,
        remediationScriptId: '',
        remediationScriptRevision: null,
        remediationApprovalAssignmentId: '',
      }))
      return
    }
    const chosen = approvedScripts.find((item) => item.id === scriptId)
    setForm((current) => ({
      ...current,
      remediationScriptId: scriptId,
      remediationScriptRevision: chosen?.latestRevision ?? null,
      remediationApprovalAssignmentId: '',
    }))
    setLoadingAssignments(true)
    scriptsApi
      .get(scriptId)
      .then((detail) => {
        if (approvalLoadGenRef.current !== gen) return
        setScriptAssignments(detail.assignmentList)
        setForm((current) =>
          current.remediationScriptId === scriptId
            ? {
                ...current,
                remediationScriptRevision: detail.latestRevision,
                remediationApprovalAssignmentId:
                  detail.assignmentList[0]?.id ?? '',
              }
            : current,
        )
        if (detail.assignmentList.length === 0) {
          setAssignmentError(
            'This script has no active approval assignment for its latest revision.',
          )
        }
      })
      .catch((error: unknown) => {
        if (approvalLoadGenRef.current !== gen) return
        setAssignmentError(failureMessage(error))
      })
      .finally(() => {
        if (approvalLoadGenRef.current !== gen) return
        setLoadingAssignments(false)
      })
  }

  const offered = (platform: CheckPlatform) =>
    list?.platforms.find((entry) => entry.platform === platform)?.checks ?? []

  const openCreate = () => {
    setEditing(null)
    setForm(emptyForm)
    resetRemediationAssignments()
    setFormError(null)
    setDialogOpen(true)
  }
  const openEdit = (policy: CheckPolicy) => {
    setEditing(policy)
    setForm(checkPolicyEditForm(policy, offered(policy.platform)))
    resetRemediationAssignments()
    setFormError(null)
    setDialogOpen(true)
  }
  const closeDialog = () => {
    resetRemediationAssignments()
    setDialogOpen(false)
    setFormError(null)
  }

  const submit = async () => {
    const problem =
      list === null
        ? 'Check policies have not loaded yet.'
        : checkPolicyFormError(form, offered(form.platform), list.limits)
    if (problem !== null) {
      setFormError(problem)
      return
    }
    setBusy(true)
    try {
      const input = {
        ...form,
        name: form.name.trim(),
        restrictedBundleIds: restrictedBundleIds(form),
        remediationScript: remediationScriptInput(form),
        graceDays: Number(form.graceDays),
        minimumOSVersion: form.minimumOSVersion || undefined,
        maximumOSVersion: form.maximumOSVersion || undefined,
      }
      if (editing === null) {
        await createCheckPolicy(input)
        setNotice(`Created ${input.name}.`)
      } else {
        await reviseCheckPolicy(editing.id, editing.revision, input)
        setNotice(`Saved ${input.name} as a new revision.`)
      }
      resetRemediationAssignments()
      setDialogOpen(false)
      await load()
    } catch (error) {
      setFormError(failureMessage(error))
    } finally {
      setBusy(false)
    }
  }

  const retire = async (policy: CheckPolicy) => {
    setBusy(true)
    try {
      await retireCheckPolicy(policy.id, policy.revision)
      setNotice(
        `Retired ${policy.name}. Its devices use their other policies or the platform default.`,
      )
      await load()
    } catch (error) {
      setNotice(failureMessage(error))
    } finally {
      setBusy(false)
      setRetiring(null)
    }
  }

  const columns: readonly TableColumn<CheckPolicy, 'name'>[] = [
    {
      key: 'name',
      header: 'Name',
      sortKey: 'name',
      primary: true,
      render: (item) => item.name,
    },
    {
      key: 'platform',
      header: 'Platform',
      render: (item) => platformLabel(item.platform),
    },
    {
      key: 'ruleIds',
      header: 'Checks',
      render: (item) => (
        <>
          {item.ruleIds
            .map((id) =>
              id === 'os-current'
                ? (osVersionBoundsText(item) ?? ruleLabel(id))
                : item.customCheck?.id === id
                  ? item.customCheck.name
                  : ruleLabel(id),
            )
            .join(', ')}
          {item.restrictedBundleIds ? (
            <details>
              <summary>
                Bundle identifiers ({item.restrictedBundleIds.length})
              </summary>
              <ul>
                {item.restrictedBundleIds.map((id) => (
                  <li key={id}>
                    <code>{id}</code>
                  </li>
                ))}
              </ul>
            </details>
          ) : null}
        </>
      ),
    },
    {
      key: 'graceDays',
      header: 'Grace (days)',
      render: (item) =>
        item.notifyUserDuringGrace
          ? `${item.graceDays} (notice)`
          : String(item.graceDays),
    },
    {
      key: 'remediationScript',
      header: 'Remediation',
      render: (item) => {
        const action = item.remediationScript
        if (action === undefined) return 'None'
        const label = scriptNames.get(action.scriptId) ?? action.scriptId
        const summary = item.remediationSummary
        return (
          <>
            {label} (rev {action.scriptRevision}, retry cap {action.retryCap})
            {summary !== undefined && summary.exhaustedEpisodes > 0 ? (
              <>
                {' '}
                <Badge tone="danger">
                  {summary.exhaustedEpisodes} retries exhausted
                </Badge>
              </>
            ) : summary !== undefined && summary.openEpisodes > 0 ? (
              <>
                {' '}
                <Badge tone="warn">{summary.openEpisodes} active</Badge>
              </>
            ) : null}
          </>
        )
      },
    },
    {
      key: 'groups',
      header: 'Groups (devices)',
      render: (item) => groupSummary(item, groupNames),
    },
    {
      key: 'revision',
      header: 'Revision',
      render: (item) => String(item.revision),
    },
    {
      key: 'id',
      header: 'Actions',
      hideable: false,
      render: (item) =>
        item.retired ? (
          'Retired'
        ) : !mayManage ? (
          'Owner or Admin only'
        ) : (
          <>
            <Button
              type="button"
              variant="secondary"
              disabled={busy}
              onClick={() => openEdit(item)}
            >
              Edit
            </Button>{' '}
            <Button
              type="button"
              variant="secondary"
              disabled={busy}
              onClick={() => setRetiring(item)}
            >
              Retire
            </Button>
          </>
        ),
    },
  ]
  const checks = offered(form.platform)
  const retiredChecks =
    editing?.ruleIds.filter(
      (id) =>
        id !== editing.customCheck?.id &&
        !checks.some((check) => check.id === id),
    ) ?? []
  const search = query.trim()
  const details = (item: CheckPolicy) =>
    `${item.ruleIds.map(ruleLabel).join(' ')} ${item.customCheck?.name ?? ''} ${osVersionBoundsText(item) ?? ''} ${item.restrictedBundleIds?.join(' ') ?? ''} ${item.remediationScript ? (scriptNames.get(item.remediationScript.scriptId) ?? item.remediationScript.scriptId) : ''} ${groupSummary(item, groupNames)}`
  const matching = (list?.policies ?? []).filter((item) =>
    checkPolicyMatches(item, filters, search, details(item)),
  )
  const shown = sortCheckPolicies(matching, sort)

  return (
    <ListPage
      eyebrow="Compliance"
      title="Check policies"
      description="Choose which posture checks apply to which devices."
      about={
        <p>
          A device in no assigned group keeps the platform default. A device in
          several groups is held to the union of their checks, each check once.
        </p>
      }
      actions={
        <RefreshButton
          disabled={busy || reloading}
          onClick={() => void load()}
        />
      }
      filters={
        <FilterBar
          label="Check policy list controls"
          activeFilters={[
            ...(search === ''
              ? []
              : [
                  {
                    key: 'search',
                    label: `Search: ${search}`,
                    onRemove: () => changeSearch(''),
                  },
                ]),
            ...(filters.platform === null
              ? []
              : [
                  {
                    key: 'platform',
                    label: `Platform: ${platformLabel(filters.platform)}`,
                    onRemove: () => change({ platform: '' }),
                  },
                ]),
            ...(filters.status === null
              ? []
              : [
                  {
                    key: 'status',
                    label: `Status: ${filters.status}`,
                    onRemove: () => change({ status: '' }),
                  },
                ]),
          ]}
          onClear={clearFilters}
        >
          <Field id="check-policy-search" label="Search check policies">
            <input
              type="search"
              value={query}
              onChange={(event) => changeSearch(event.currentTarget.value)}
            />
          </Field>
          <Field id="check-policy-show-platform" label="Show platform">
            <NativeSelect
              value={filters.platform ?? ''}
              onChange={(event) =>
                change({ platform: event.currentTarget.value })
              }
            >
              <option value="">All platforms</option>
              <option value="macos">macOS</option>
              <option value="ios">iOS and iPadOS</option>
            </NativeSelect>
          </Field>
          <Field id="check-policy-show-status" label="Show status">
            <NativeSelect
              value={filters.status ?? ''}
              onChange={(event) =>
                change({ status: event.currentTarget.value })
              }
            >
              <option value="">Active and retired</option>
              <option value="active">Active</option>
              <option value="retired">Retired</option>
            </NativeSelect>
          </Field>
        </FilterBar>
      }
      toolbarActions={
        <Button
          type="button"
          onClick={openCreate}
          disabled={
            !mayManage ||
            list === null ||
            !mayCreatePolicy(list.policies, list.limits)
          }
          disabledReason={
            mayManage ? undefined : 'Only an Owner or Admin can do this.'
          }
        >
          New check policy
        </Button>
      }
    >
      {loadError !== null ? (
        <ErrorState
          title="Check policies could not be loaded"
          message={
            list === null
              ? loadError
              : `${loadError} The policies already shown may be out of date.`
          }
          action={
            <Button
              variant="outline"
              disabled={reloading}
              onClick={() => void load()}
            >
              Try again
            </Button>
          }
        />
      ) : null}
      {notice !== null ? <p role="status">{notice}</p> : null}
      {list !== null && !mayCreatePolicy(list.policies, list.limits) ? (
        <p role="status">
          The limit of {list.limits.maxPolicies} check policies is reached.
          Retire a policy to create another.
        </p>
      ) : null}
      <CreateDialog
        open={dialogOpen}
        targetsChanged={
          form.groupIds.length !== (editing?.groups.length ?? 0) ||
          !!editing?.groups.some((group) => !form.groupIds.includes(group.id))
        }
        title={editing === null ? 'New check policy' : 'Edit check policy'}
        description={
          editing === null
            ? 'Name a policy, choose its checks and assign it to static groups.'
            : 'Saving records a new revision of this policy.'
        }
        submitLabel={editing === null ? 'Create policy' : 'Save revision'}
        busy={busy}
        error={formError ?? undefined}
        onClose={closeDialog}
        onSubmit={() => void submit()}
      >
        <Field id="check-policy-name" label="Name">
          <input
            required
            maxLength={list?.limits.nameMaxChars}
            value={form.name}
            onChange={(event) =>
              setForm({ ...form, name: event.currentTarget.value })
            }
          />
        </Field>
        <Field id="check-policy-platform" label="Platform">
          <NativeSelect
            value={form.platform}
            disabled={editing !== null}
            onChange={(event) => {
              resetRemediationAssignments()
              setForm({
                ...form,
                platform: event.currentTarget.value as CheckPlatform,
                notifyUserDuringGrace: false,
                ruleIds: [],
                customCheck: undefined,
                restrictedBundles: '',
                minimumOSVersion: undefined,
                maximumOSVersion: undefined,
                remediationScriptId: '',
                remediationScriptRevision: null,
                remediationApprovalAssignmentId: '',
                remediationRetryCap: '0',
              })
            }}
          >
            <option value="macos">macOS</option>
            <option value="ios">iOS and iPadOS</option>
          </NativeSelect>
        </Field>
        <fieldset>
          <legend>Checks</legend>
          {retiredChecks.length > 0 ? (
            <p>
              No longer assessed: {retiredChecks.map(ruleLabel).join(', ')}.
              These checks stay in the previous revision only.
            </p>
          ) : null}
          {checks.map((check) => (
            <label key={check.id}>
              <input
                type="checkbox"
                checked={form.ruleIds.includes(check.id)}
                onChange={() => {
                  const ruleIds = toggleCheck(form.ruleIds, check.id, checks)
                  setForm({
                    ...form,
                    ruleIds,
                    ...(!ruleIds.includes('os-current')
                      ? {
                          minimumOSVersion: undefined,
                          maximumOSVersion: undefined,
                        }
                      : {}),
                  })
                }}
              />{' '}
              {ruleLabel(check.id)}
              {check.collected ? '' : ' (not collected yet)'}
            </label>
          ))}
        </fieldset>
        {dialogOpen ? (
          <InventoryCheckFields
            check={form.customCheck}
            platform={form.platform}
            onChange={(customCheck) => setForm({ ...form, customCheck })}
          />
        ) : null}
        {form.ruleIds.includes('os-current') ? (
          <fieldset>
            <legend>OS version requirement</legend>
            <p>
              Leave both blank to use the latest release for each device,
              adjusted by the platform update delay.
            </p>
            <Field id="check-policy-os-min" label="Minimum OS version">
              <input
                placeholder="27.2"
                maxLength={list?.limits.osVersionMaxChars}
                value={form.minimumOSVersion ?? ''}
                onChange={(event) =>
                  setForm({
                    ...form,
                    minimumOSVersion: event.currentTarget.value,
                  })
                }
              />
            </Field>
            <Field
              id="check-policy-os-max"
              label="Maximum OS version (optional)"
            >
              <input
                placeholder="27.4.1"
                maxLength={list?.limits.osVersionMaxChars}
                value={form.maximumOSVersion ?? ''}
                onChange={(event) =>
                  setForm({
                    ...form,
                    maximumOSVersion: event.currentTarget.value,
                  })
                }
              />
            </Field>
          </fieldset>
        ) : null}
        {form.ruleIds.includes(restrictedAppsCheck) ? (
          <>
            <Field
              id="check-policy-restricted-apps"
              label="Restricted bundle identifiers"
            >
              <textarea
                rows={4}
                placeholder="com.example.app"
                value={form.restrictedBundles}
                onChange={(event) =>
                  setForm({
                    ...form,
                    restrictedBundles: event.currentTarget.value,
                  })
                }
              />
            </Field>
            <p>
              Enter one exact bundle identifier per line. A match in current
              inventory counts immediately, without a grace period. This check
              does not block or remove any apps.
            </p>
          </>
        ) : null}
        <Field id="check-policy-grace" label="Grace period (days)">
          <input
            type="number"
            min={0}
            max={list?.limits.maxGraceDays}
            step={1}
            value={form.graceDays}
            onChange={(event) => {
              const graceDays = event.currentTarget.value
              setForm({
                ...form,
                graceDays,
                notifyUserDuringGrace:
                  Number(graceDays) > 0 && form.notifyUserDuringGrace,
              })
            }}
          />
        </Field>
        <p>
          Days from the first failing evidence before a check counts as
          non-compliant. Zero means no delay. If policies overlap, the shortest
          grace applies to each shared check.
        </p>
        {form.platform === 'macos' && Number(form.graceDays) > 0 ? (
          <>
            <label>
              <input
                type="checkbox"
                checked={form.notifyUserDuringGrace}
                onChange={(event) =>
                  setForm({
                    ...form,
                    notifyUserDuringGrace: event.currentTarget.checked,
                  })
                }
              />{' '}
              Show a companion notice when grace starts
            </label>
            <p>
              Sends display-only guidance to eligible assigned Macs, not to a
              verified individual. No notice is sent for an existing failure.
            </p>
          </>
        ) : null}
        {form.platform === 'macos' ? (
          <fieldset>
            <legend>Remediation script (optional)</legend>
            {editing?.remediationScript !== undefined ? (
              <p role="status">
                Saving a new revision withdraws the current remediation script (
                {scriptNames.get(editing.remediationScript.scriptId) ??
                  editing.remediationScript.scriptId}
                , revision {editing.remediationScript.scriptRevision}, retry cap{' '}
                {editing.remediationScript.retryCap}). Select an approved script
                below to opt in again.
              </p>
            ) : null}
            <p>
              {Number(form.graceDays) > 0
                ? 'Waits until the rule grace period ends. Queues the pinned approved script once if the Mac is still freshly failing after grace expires, and stops on recovery, policy or script changes, approval revocation, or the retry cap.'
                : 'With grace days set to 0, queues the pinned approved script after a fresh check failure is observed. Stops on recovery, policy or script changes, approval revocation, or the retry cap.'}
            </p>
            {mayRunScripts ? (
              <>
                <Field
                  id="check-policy-remediation-script"
                  label="Approved remediation script"
                >
                  <NativeSelect
                    value={form.remediationScriptId ?? ''}
                    disabled={busy}
                    onChange={(event) =>
                      selectRemediationScript(event.currentTarget.value)
                    }
                  >
                    <option value="">None (off by default)</option>
                    {approvedScripts.map((script) => (
                      <option key={script.id} value={script.id}>
                        {script.name} (rev {script.latestRevision})
                      </option>
                    ))}
                  </NativeSelect>
                </Field>
                {scriptListError !== null ? (
                  <ErrorState
                    title="Approved scripts could not be loaded"
                    message={
                      scriptNames.size === 0
                        ? scriptListError
                        : `${scriptListError} Script information already shown may be out of date.`
                    }
                    action={
                      <Button
                        type="button"
                        variant="outline"
                        disabled={busy || reloading || retryingScripts}
                        onClick={() => {
                          setRetryingScripts(true)
                          void readApprovedScripts()
                        }}
                      >
                        Try again
                      </Button>
                    }
                  />
                ) : null}
                {assignmentError !== null ? (
                  <p role="alert">{assignmentError}</p>
                ) : null}
                {form.remediationScriptId ? (
                  <>
                    <Field
                      id="check-policy-remediation-approval"
                      label="Pinned approval assignment"
                    >
                      <NativeSelect
                        value={form.remediationApprovalAssignmentId ?? ''}
                        disabled={busy || loadingAssignments}
                        onChange={(event) =>
                          setForm({
                            ...form,
                            remediationApprovalAssignmentId:
                              event.currentTarget.value,
                          })
                        }
                      >
                        {scriptAssignments.length === 0 ? (
                          <option value="">
                            {loadingAssignments
                              ? 'Loading approvals...'
                              : 'No active approval assignment'}
                          </option>
                        ) : (
                          scriptAssignments.map((assignment) => (
                            <option key={assignment.id} value={assignment.id}>
                              {assignment.groupName} ({assignment.frequency})
                            </option>
                          ))
                        )}
                      </NativeSelect>
                    </Field>
                    <Field
                      id="check-policy-remediation-retries"
                      label={`Retry cap (0-${maxRemediationRetries})`}
                      hint="0 runs the script once with no retries. Only a definitively failed script run triggers a retry while the check stays failing."
                    >
                      <input
                        type="number"
                        min={0}
                        max={maxRemediationRetries}
                        step={1}
                        disabled={busy}
                        value={form.remediationRetryCap ?? '0'}
                        onChange={(event) =>
                          setForm({
                            ...form,
                            remediationRetryCap: event.currentTarget.value,
                          })
                        }
                      />
                    </Field>
                  </>
                ) : null}
              </>
            ) : (
              <p>
                Attaching an approved remediation script requires scripts.run.
              </p>
            )}
          </fieldset>
        ) : null}
        <fieldset>
          <legend>Static groups</legend>
          <TargetPicker
            label="Check policy groups"
            kind="group"
            selected={form.groupIds}
            onChange={(ids) => setForm({ ...form, groupIds: ids })}
            disabled={busy}
            active={dialogOpen}
          />
        </fieldset>
      </CreateDialog>
      <ConfirmWithBlastRadius
        open={retiring !== null}
        title="Retire check policy?"
        actionLabel="Retire policy"
        object={{ kind: 'Check policy', name: retiring?.name ?? '' }}
        blastRadius={
          retiring === null ? '' : groupSummary(retiring, groupNames)
        }
        impact={{
          kind: 'irreversible',
          description:
            'The policy stops applying at once. Devices in its groups are held to their other policies, or to the platform default when they have none.',
          notUndone:
            'A retired policy cannot be brought back. Create a new policy to require its checks again.',
        }}
        busy={busy}
        onCancel={() => setRetiring(null)}
        onConfirm={() => {
          if (retiring !== null) void retire(retiring)
        }}
      />
      {list === null ? (
        loadError === null ? (
          <Skeleton label="Loading check policies" />
        ) : null
      ) : list.policies.length === 0 ? (
        <EmptyState
          title="No check policies."
          description="Every device is held to its platform's default checks. Create a policy to require different checks for a group."
        />
      ) : (
        <Table
          caption="Check policies"
          columns={columns}
          rows={shown}
          empty={
            <EmptyState
              title="No check policy matches this search."
              description="Clear the filters to see every policy."
            />
          }
          rowKey={(item) => item.id}
          sort={sort}
          onSortChange={(next) => setSort(next)}
        />
      )}
    </ListPage>
  )
}
