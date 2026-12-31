import { DeviceResultsTable } from '../../components/device-results-table'
import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from 'react'
import { Link, useSearchParams } from 'react-router'
import { NativeSelect, NativeSelectOption } from '@m7kni/ui'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  DataEmptyState,
  DataErrorState,
  DataLoadingState,
  ErrorState,
  FactList,
  Field,
  FilterBar,
  ListPage,
  Panel,
  Table,
  Timestamp,
  type TableColumn,
  type TableSort,
} from '../../components'
import { CreateDrawer } from '../../components/create-drawer'
import { DocumentationLink } from '../../components/documentation-link'
import type { CodeOwnership } from '../code-ownership/ownership'
import { OwnershipSuspension } from '../code-ownership/suspension'
import { settingsDirectoryPath } from '../settings-directory/SettingsFinder'
import {
  consoleAPIErrorIsPermission,
  consoleAPIErrorIsStepUp,
  toConsoleAPIError,
  type ConsoleAPIError,
} from '../../lib/console-api-error'
import { consoleHref } from '../../lib/console-links'
import {
  adeTokenRenewalRunbookHref,
  connectorGuideHrefs,
} from '../../lib/runbook-links'
import type { ADEAPI, ADEDevice } from '../fleet/ade-api'
import { ADEAssignmentReview } from './ADEAssignmentReview'
import { ADEBackupRestoreForm } from './ADEBackupRestoreForm'
import {
  adePlatforms,
  type ADEChange,
  type ADEChangeDetail,
  type ADEChangeDevice,
  type ADEProfile,
  type ADEProfileInput,
  type ADEProfileOptions,
  type ADERelease,
  type ADEProfilePage,
  type ADEProfilePlatform,
  type ADEProfilesAPI,
  type ADEUnmatchedProfile,
} from './ade-profiles-api'
import {
  answered,
  changeSummary,
  deviceLine,
  draftFromProfile,
  draftInput,
  draftProblem,
  emptyDraft,
  observedProfileLabel,
  outcomeLabels,
  outcomeTones,
  parseRelease,
  platformLabels,
  questions,
  readbackSummary,
  resultLabels,
  resultTones,
  selectableDevices,
  submissionFailure,
  type AssignmentTarget,
  type DefinitionDraft,
  type Question,
} from './ade-profiles-presentation'
import {
  useBusyOverlay,
  UnsavedQuery,
  useUnsavedChanges,
} from '../../components/unsaved-changes'

const pollMilliseconds = 3000

// A page change closes the drawer.
const cursorIdentity = (query: URLSearchParams) => query.get('cursor') ?? ''

function readFailure(
  failure: ConsoleAPIError | null,
  retry: () => void,
): ReactNode {
  return (
    <DataErrorState
      subject="Automated enrolment profiles"
      failure={failure ?? undefined}
      unchanged="No conclusion about profiles or assignments can be drawn from this failure."
      action={<Button onClick={retry}>Try again</Button>}
    />
  )
}

function Yes({ value, children }: { value: boolean; children: ReactNode }) {
  return value ? <Badge tone="info">{children}</Badge> : null
}

type ProfileSortKey = 'profileName' | 'platform' | 'observedDevices'

function compareProfiles(
  left: ADEProfile,
  right: ADEProfile,
  key: ProfileSortKey,
): number {
  switch (key) {
    case 'profileName':
      return left.profileName.localeCompare(right.profileName)
    case 'platform':
      return (
        platformLabels[left.platform].localeCompare(
          platformLabels[right.platform],
        ) ||
        left.osMajor - right.osMajor ||
        left.osMinor - right.osMinor
      )
    case 'observedDevices':
      return left.observedDevices - right.observedDevices
  }
}

function profileColumns(
  canManage: boolean,
  onAssign: (profile: ADEProfile) => void,
  onDefault: ((profile: ADEProfile) => void) | undefined,
  onEdit: ((profile: ADEProfile, duplicate: boolean) => void) | undefined,
  onRetire: ((profile: ADEProfile) => void) | undefined,
): readonly TableColumn<ADEProfile, ProfileSortKey>[] {
  return [
    {
      key: 'profileName',
      header: 'Profile',
      primary: true,
      sortKey: 'profileName',
      render: (row) => (
        <div className="flex min-w-0 flex-col gap-1">
          <strong>{row.profileName}</strong>
          <Yes value={row.isDefault === true}>Platform default</Yes>
          <span className="text-ink-soft">{row.profileUuid}</span>
          <Yes value={row.retired === true}>Retired</Yes>
        </div>
      ),
    },
    {
      key: 'platform',
      header: 'Platform and release',
      sortKey: 'platform',
      render: (row) =>
        `${platformLabels[row.platform]} ${row.osMajor}.${row.osMinor}`,
    },
    {
      key: 'observedDevices',
      header: 'Devices at last sync',
      sortKey: 'observedDevices',
      render: (row) => row.observedDevices,
    },
    {
      key: 'id',
      header: 'Action',
      render: (row) =>
        canManage && row.retired !== true ? (
          <Button size="sm" variant="secondary" onClick={() => onAssign(row)}>
            Assign to devices
          </Button>
        ) : (
          <span className="text-ink-muted">No action</span>
        ),
    },
    {
      key: 'isSupervised',
      header: 'Details',
      render: (row) => (
        <details>
          <summary>Profile details</summary>
          <div className="flex flex-wrap gap-1">
            <Yes value={row.isMandatory}>Enrolment required</Yes>
            <Yes value={row.isSupervised}>Supervised</Yes>
            <Yes value={!row.isMdmRemovable}>Cannot be removed</Yes>
            {row.requireSignIn ? <span>Sign-in required</span> : null}
            <Yes value={row.awaitDeviceConfigured}>Waits for settings</Yes>
            {row.autoAdvanceSetup === true ? (
              <Badge tone="info">
                Auto-advance {row.language} {row.region}
              </Badge>
            ) : null}
            {row.skipSetupItems.length > 0 ? (
              <Badge tone="info">
                {row.skipSetupItems.length} panes skipped
              </Badge>
            ) : (
              <span className="text-ink-muted">No panes skipped</span>
            )}
          </div>
          {canManage && row.retired !== true && row.definedHere ? (
            <div className="flex flex-wrap gap-2">
              {row.defaultOwnership?.state === 'code-owned' ? (
                <span>
                  The configuration repository sets this platform&apos;s
                  default, under the key {row.defaultOwnership.resourceKey}.{' '}
                  <Link to={settingsDirectoryPath}>Plan changes from Git</Link>
                </span>
              ) : onDefault !== undefined ? (
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => onDefault(row)}
                >
                  {row.isDefault ? 'Clear default' : 'Make default'}
                </Button>
              ) : null}
              {onEdit !== undefined ? (
                <>
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => onEdit(row, false)}
                  >
                    Edit
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => onEdit(row, true)}
                  >
                    Duplicate
                  </Button>
                </>
              ) : null}
              {row.isDefault !== true &&
              row.observedDevices === 0 &&
              onRetire !== undefined ? (
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => onRetire(row)}
                >
                  Retire
                </Button>
              ) : null}
            </div>
          ) : null}
        </details>
      ),
    },
  ]
}

const unmatchedColumns: readonly TableColumn<ADEUnmatchedProfile>[] = [
  {
    key: 'profileUuid',
    header: 'Profile',
    primary: true,
    render: (row) => row.profileUuid,
  },
  {
    key: 'observedDevices',
    header: 'Devices at last sync',
    render: (row) => row.observedDevices,
  },
]

export function OutcomeBadge({ change }: { readonly change: ADEChange }) {
  return (
    <span data-change-outcome={change.outcome}>
      <Badge tone={outcomeTones[change.outcome]}>
        {outcomeLabels[change.outcome]}
      </Badge>
    </span>
  )
}

function ChangeSummary({ change }: { readonly change: ADEChange }) {
  const needsRenewal =
    change.cause === 'credential' &&
    (change.outcome === 'refused' ||
      change.outcome === 'partial' ||
      change.outcome === 'unknown')
  return (
    <>
      {changeSummary(change)}
      {needsRenewal ? (
        <>
          {' '}
          <DocumentationLink href={adeTokenRenewalRunbookHref}>
            ADE token renewal runbook
          </DocumentationLink>
        </>
      ) : null}
    </>
  )
}

function changeColumns(
  onOpen: (id: string) => void,
): readonly TableColumn<ADEChange>[] {
  return [
    {
      key: 'kind',
      header: 'Change',
      primary: true,
      render: (row) => (
        <div className="flex min-w-0 flex-col gap-1">
          <strong>
            {row.kind === 'define'
              ? 'New profile'
              : row.automatic
                ? 'Default assignment'
                : 'Assignment'}
            : {row.profileName ?? row.profileUuid ?? 'unnamed'}
          </strong>
          <span className="text-ink-soft">
            <ChangeSummary change={row} />
          </span>
        </div>
      ),
    },
    {
      key: 'outcome',
      header: 'Result',
      render: (row) => <OutcomeBadge change={row} />,
    },
    {
      key: 'deviceCount',
      header: 'Accepted',
      render: (row) =>
        row.kind === 'define' || row.assignedCount === null ? (
          <span className="text-ink-muted">Not applicable</span>
        ) : (
          `${row.assignedCount} of ${row.deviceCount}`
        ),
    },
    {
      key: 'requestedAt',
      header: 'Requested',
      render: (row) => (
        <Timestamp value={{ kind: 'rfc3339', value: row.requestedAt }} />
      ),
    },
    {
      key: 'id',
      header: 'Action',
      render: (row) => (
        <Button variant="secondary" onClick={() => onOpen(row.id)}>
          Show result
        </Button>
      ),
    },
  ]
}

/** The recorded result of one change, and each selected device's own result. */
export function ChangeResult({
  detail,
  profiles,
  unmatched,
}: {
  readonly detail: ADEChangeDetail
  readonly profiles: readonly ADEProfile[]
  readonly unmatched: readonly ADEUnmatchedProfile[]
}) {
  const columns: readonly TableColumn<ADEChangeDevice>[] = [
    {
      key: 'serial',
      header: 'Serial',
      primary: true,
      render: (row) => (
        <Link to={consoleHref('ade-device-detail', { recordId: row.id })}>
          {row.serial}
        </Link>
      ),
    },
    {
      key: 'result',
      header: 'Result',
      render: (row) =>
        row.result === null ? (
          <span className="text-ink-muted">Waiting</span>
        ) : (
          <Badge tone={resultTones[row.result]}>
            {resultLabels[row.result]}
          </Badge>
        ),
    },
    {
      key: 'observedProfileUuid',
      header: 'Profile at last sync',
      render: (row) => (
        <div className="flex min-w-0 flex-col gap-1">
          <span>
            {observedProfileLabel(row.observedProfileUuid, profiles, unmatched)}
          </span>
          {row.unansweredRequest ? (
            <span className="text-ink-soft">
              An assignment request for this device has no recorded answer.
              Automated enrolment stays blocked for it.
            </span>
          ) : null}
        </div>
      ),
    },
  ]
  return (
    <div className="flex flex-col gap-4">
      <section aria-label="Change receipt" className="grid gap-2">
        <h3>
          {detail.kind === 'assign'
            ? 'Assignment receipt'
            : 'Profile creation receipt'}
        </h3>
        <p role="status">
          <OutcomeBadge change={detail} /> <ChangeSummary change={detail} />
        </p>
      </section>
      {detail.kind === 'assign' ? (
        <section aria-label="Device observation">
          <h3>Device observation</h3>
          <p>
            {detail.readback === null
              ? 'No follow-up profile sync is recorded for this change.'
              : readbackSummary(detail.readback)}
          </p>
          <p>Open an Automated device to check its enrolment evidence.</p>
        </section>
      ) : null}
      {detail.devices.length === 0 ? null : (
        <DeviceResultsTable
          key={detail.id}
          caption="Selected devices"
          searchText={(row) =>
            [
              row.serial,
              row.result === null ? 'Waiting' : resultLabels[row.result],
              observedProfileLabel(
                row.observedProfileUuid,
                profiles,
                unmatched,
              ),
            ].join(' ')
          }
          rowKey={(row) => row.id}
          rows={detail.devices}
          columns={columns}
          stickyHeader
          layout="cards"
        />
      )}
    </div>
  )
}

/** Follows one change until it has a result. */
export function ChangeFollower({
  api,
  id,
  profiles,
  unmatched,
  onResolved,
  onMoveDevices,
}: {
  readonly api: ADEProfilesAPI
  readonly id: string
  readonly profiles: readonly ADEProfile[]
  readonly unmatched: readonly ADEUnmatchedProfile[]
  readonly onResolved: () => void
  readonly onMoveDevices?: ((uuid: string) => void) | undefined
}) {
  const [detail, setDetail] = useState<ADEChangeDetail | null>(null)
  const [failed, setFailed] = useState(false)
  const [attempt, setAttempt] = useState(0)
  useEffect(() => {
    let current = true
    let timer: ReturnType<typeof setTimeout> | undefined
    const again = () => {
      timer = setTimeout(() => {
        if (current) setAttempt((value) => value + 1)
      }, pollMilliseconds)
    }
    void api.change(id).then(
      (value) => {
        if (!current) return
        setFailed(false)
        setDetail(value)
        if (value.outcome === 'pending') again()
        else onResolved()
      },
      () => {
        if (!current) return
        setFailed(true)
        again()
      },
    )
    return () => {
      current = false
      clearTimeout(timer)
    }
    // onResolved changes with the page; a new one must not restart the read.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api, id, attempt])
  return (
    <>
      {failed ? (
        <p role="alert">
          The result could not be read. It is read again on its own; nothing is
          sent again.
        </p>
      ) : null}
      {detail === null ? (
        <DataLoadingState label="Loading the result" />
      ) : (
        <ChangeResult
          detail={detail}
          profiles={profiles}
          unmatched={unmatched}
        />
      )}
      {onMoveDevices !== undefined &&
      detail?.outcome === 'completed' &&
      detail.kind === 'define' &&
      detail.profileUuid !== null ? (
        <Button
          variant="secondary"
          onClick={() => {
            if (detail.profileUuid !== null) onMoveDevices(detail.profileUuid)
          }}
        >
          Choose devices to move
        </Button>
      ) : null}
    </>
  )
}

function Answer({
  question,
  value,
  disabled,
  onChange,
}: {
  readonly question: Question
  readonly value: boolean | null
  readonly disabled: boolean
  readonly onChange: (value: boolean) => void
}) {
  return (
    <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
      <legend className="mb-1 text-sm font-medium text-ink">
        {question.label}
      </legend>
      {[true, false].map((choice) => (
        <label key={String(choice)} className="flex items-center gap-2">
          <input
            type="radio"
            name={`ade-profile-${question.field}`}
            checked={value === choice}
            disabled={disabled}
            onChange={() => onChange(choice)}
          />
          {choice ? question.yes : question.no}
        </label>
      ))}
    </fieldset>
  )
}

/** The panes the server offers for a target, read again when it changes. */
function usePanes(
  api: ADEProfilesAPI,
  platform: ADEProfilePlatform,
  release: string,
): {
  readonly options: ADEProfileOptions | null
  readonly failed: boolean
  readonly retry: () => void
} {
  const target = parseRelease(release)
  const key =
    target === null ? null : `${platform}/${target.major}.${target.minor}`
  const [read, setRead] = useState<{
    key: string
    options: ADEProfileOptions | null
  } | null>(null)
  const [revision, setRevision] = useState(0)
  useEffect(() => {
    if (key === null) return
    const [major, minor] = key.slice(key.indexOf('/') + 1).split('.')
    let current = true
    void api.options(platform, Number(major), Number(minor)).then(
      (options) => {
        if (current) setRead({ key, options })
      },
      () => {
        if (current) setRead({ key, options: null })
      },
    )
    return () => {
      current = false
    }
  }, [api, platform, key, revision])
  const current = read !== null && read.key === key ? read : null
  return {
    options: current?.options ?? null,
    failed: current !== null && current.options === null,
    retry: () => {
      setRead(null)
      setRevision((value) => value + 1)
    },
  }
}

function useReleases(api: ADEProfilesAPI, platform: ADEProfilePlatform) {
  const [read, setRead] = useState<{
    platform: ADEProfilePlatform
    releases: ADERelease[] | null
  } | null>(null)
  const [revision, setRevision] = useState(0)
  useEffect(() => {
    let current = true
    void api.releases(platform).then(
      (releases) => {
        if (current) setRead({ platform, releases })
      },
      () => {
        if (current) setRead({ platform, releases: null })
      },
    )
    return () => {
      current = false
    }
  }, [api, platform, revision])
  return {
    releases: read?.platform === platform ? read.releases : null,
    failed: read?.platform === platform && read.releases === null,
    retry: () => {
      setRead(null)
      setRevision((value) => value + 1)
    },
  }
}

export function DefineProfileForm({
  api,
  onRecorded,
  source,
  duplicate = false,
}: {
  readonly api: ADEProfilesAPI
  readonly onRecorded: (id: string, input: ADEProfileInput) => void
  readonly source?: ADEProfile | undefined
  readonly duplicate?: boolean
}) {
  const [draft, setDraft] = useState<DefinitionDraft>(() =>
    source === undefined ? emptyDraft : draftFromProfile(source, duplicate),
  )
  // One identifier for one set of values: a repeat of a lost reply is the same
  // change, and a changed value is a new one.
  const [changeId, setChangeId] = useState(() => crypto.randomUUID())
  const [busy, setBusy] = useState(false)
  useBusyOverlay(busy)
  const [error, setError] = useState('')
  const catalogue = useReleases(api, draft.platform)
  const [edited, setEdited] = useState(false)
  useUnsavedChanges(edited)
  const releases =
    catalogue.releases?.map(
      ({ osMajor, osMinor }) => `${osMajor}.${osMinor}`,
    ) ?? []
  if (draft.release !== '' && !releases.includes(draft.release))
    releases.push(draft.release)
  const release = draft.release || releases[0] || ''
  const { options, failed, retry } = usePanes(api, draft.platform, release)
  const panes = options?.setupItems ?? null
  const supportsAutoAdvance = options?.offersAutoAdvance === true
  const activeDraft = {
    ...draft,
    release,
    autoAdvanceSetup: supportsAutoAdvance && draft.autoAdvanceSetup,
  }
  const change = (patch: Partial<DefinitionDraft>) => {
    setDraft((last) => ({ ...last, ...patch }))
    setEdited(true)
    setChangeId(crypto.randomUUID())
    setError('')
  }
  const problem = draftProblem(activeDraft)
  const submit = async (event: FormEvent) => {
    event.preventDefault()
    const input =
      panes === null
        ? null
        : draftInput(
            activeDraft,
            panes.map(({ key }) => key),
          )
    if (input === null || catalogue.releases === null) return
    setBusy(true)
    setError('')
    try {
      onRecorded((await api.define(changeId, input)).id, input)
    } catch (caught) {
      setError(submissionFailure(toConsoleAPIError(caught)))
      setBusy(false)
    }
  }
  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(event) => void submit(event)}
    >
      <Field
        id="ade-profile-name"
        label="Profile name"
        hint="Shown here and in Apple's records, not on the device."
      >
        <input
          value={draft.profileName}
          onChange={(event) =>
            change({ profileName: event.currentTarget.value })
          }
          disabled={busy}
          maxLength={125}
          required
          autoComplete="off"
        />
      </Field>
      <Field id="ade-profile-platform" label="Platform">
        <NativeSelect
          value={draft.platform}
          disabled={busy}
          onChange={(event) => {
            const platform = adePlatforms.find(
              (item) => item === event.currentTarget.value,
            )
            if (platform !== undefined)
              change({
                platform,
                release: '',
                skip: [],
                autoAdvanceSetup: false,
              })
          }}
        >
          {adePlatforms.map((platform) => (
            <NativeSelectOption key={platform} value={platform}>
              {platformLabels[platform]}
            </NativeSelectOption>
          ))}
        </NativeSelect>
      </Field>
      <Field
        id="ade-profile-release"
        label="Release"
        hint="Choose the release the devices set up with. It decides which panes can be skipped."
      >
        <NativeSelect
          value={release}
          onChange={(event) => change({ release: event.currentTarget.value })}
          disabled={busy || catalogue.releases === null}
        >
          {releases.length === 0 ? (
            <NativeSelectOption value="">Loading releases</NativeSelectOption>
          ) : null}
          {releases.map((value) => (
            <NativeSelectOption key={value} value={value}>
              {value}
            </NativeSelectOption>
          ))}
        </NativeSelect>
      </Field>
      {catalogue.failed ? (
        <ErrorState
          message="Setup Assistant releases could not be read."
          action={
            <Button variant="secondary" onClick={catalogue.retry}>
              Try again
            </Button>
          }
        />
      ) : null}
      <section className="grid gap-3" aria-label="Enrolment defaults">
        <h3>Enrolment defaults</h3>
        {questions.map((question) => (
          <Answer
            key={question.field}
            question={question}
            value={draft[question.field]}
            disabled={busy}
            onChange={(value) => change(answered(question.field, value))}
          />
        ))}
      </section>
      <details>
        <summary>Sign-in and hands-free setup</summary>
        <div className="mt-2 grid gap-3">
          <fieldset disabled={busy} className="flex flex-col gap-2">
            <legend>Setup Assistant sign-in</legend>
            <label>
              <input
                type="checkbox"
                checked={draft.requireSignIn ?? false}
                onChange={(event) =>
                  change(
                    event.currentTarget.checked
                      ? {
                          requireSignIn: true,
                          isMandatory: true,
                          autoAdvanceSetup: false,
                        }
                      : { requireSignIn: false },
                  )
                }
              />{' '}
              Require sign-in with the organisation’s identity provider
            </label>
            {draft.requireSignIn ? (
              <>
                <p>
                  Enrolment must be mandatory. Leave this profile out of
                  Platform SSO settings.
                </p>
                {draft.platform === 'macos' ? (
                  <>
                    <label>
                      <input
                        type="checkbox"
                        checked={
                          !!draft.awaitDeviceConfigured &&
                          !!draft.prefillPrimaryAccount
                        }
                        disabled={!draft.awaitDeviceConfigured}
                        onChange={(event) =>
                          change({
                            prefillPrimaryAccount: event.currentTarget.checked,
                          })
                        }
                      />{' '}
                      Pre-fill the Mac account name (requires waiting for
                      settings)
                    </label>
                    {draft.awaitDeviceConfigured &&
                    draft.prefillPrimaryAccount ? (
                      <label>
                        <input
                          type="checkbox"
                          checked={draft.lockPrimaryAccount ?? false}
                          onChange={(event) =>
                            change({
                              lockPrimaryAccount: event.currentTarget.checked,
                            })
                          }
                        />{' '}
                        Prevent changes to the account name
                      </label>
                    ) : null}
                  </>
                ) : null}
              </>
            ) : null}
          </fieldset>
          {supportsAutoAdvance && !draft.requireSignIn ? (
            <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
              <legend className="mb-1 text-sm font-medium text-ink">
                Automated setup
              </legend>
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={draft.autoAdvanceSetup}
                  disabled={busy}
                  onChange={(event) =>
                    change({ autoAdvanceSetup: event.currentTarget.checked })
                  }
                />
                Auto-advance Setup Assistant on supervised Macs
              </label>
              {draft.autoAdvanceSetup ? (
                <>
                  <Field
                    id="ade-profile-language"
                    label="Language code"
                    hint="ISO language code, for example en or jpn."
                  >
                    <input
                      value={draft.language}
                      disabled={busy}
                      onChange={(event) =>
                        change({
                          language: event.currentTarget.value
                            .trim()
                            .toLowerCase(),
                        })
                      }
                      autoComplete="off"
                    />
                  </Field>
                  <Field
                    id="ade-profile-region"
                    label="Region code"
                    hint="Two-letter country code, for example GB."
                  >
                    <input
                      value={draft.region}
                      disabled={busy}
                      onChange={(event) =>
                        change({
                          region: event.currentTarget.value
                            .trim()
                            .toUpperCase(),
                        })
                      }
                      autoComplete="off"
                    />
                  </Field>
                </>
              ) : null}
            </fieldset>
          ) : null}
        </div>
      </details>
      <details open={failed || undefined}>
        <summary>
          Setup Assistant panes to skip · {draft.skip.length} skipped
        </summary>
        <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
          <legend className="mb-1 text-sm font-medium text-ink">
            Setup Assistant panes to skip
          </legend>
          <p className="text-ink-soft">
            A person sees every pane that is not ticked.
          </p>
          {failed ? (
            <div>
              <p role="alert">
                The server offers no panes for this platform and release. Check
                the release, or try again.
              </p>
              <Button variant="secondary" onClick={retry}>
                Try again
              </Button>
            </div>
          ) : panes === null ? (
            release === '' ? (
              <p>Choose a release to see its panes.</p>
            ) : (
              <DataLoadingState label="Loading Setup Assistant panes" />
            )
          ) : (
            panes.map((pane) => (
              <label key={pane.key} className="flex items-start gap-2">
                <input
                  type="checkbox"
                  checked={draft.skip.includes(pane.key)}
                  disabled={busy}
                  onChange={(event) =>
                    change({
                      skip: event.currentTarget.checked
                        ? [...draft.skip, pane.key]
                        : draft.skip.filter((key) => key !== pane.key),
                    })
                  }
                />
                <span>
                  <strong>{pane.label}</strong> {pane.description}
                </span>
              </label>
            ))
          )}
        </fieldset>
      </details>
      <details>
        <summary>Department and support contact</summary>
        <div className="mt-2 grid gap-3">
          <Field
            id="ade-profile-department"
            label="Department"
            hint="Optional. Shown in Setup Assistant beside the organisation."
          >
            <input
              value={draft.department}
              onChange={(event) =>
                change({ department: event.currentTarget.value })
              }
              disabled={busy}
              maxLength={125}
              autoComplete="off"
            />
          </Field>
          <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
            <legend className="mb-1 text-sm font-medium text-ink">
              Support contact shown in Setup Assistant
            </legend>
            <label className="flex items-center gap-2">
              <input
                type="radio"
                name="ade-profile-contact"
                checked={draft.contact === 'organisation'}
                disabled={busy}
                onChange={() => change({ contact: 'organisation' })}
              />
              The organisation&apos;s support contact from Settings
            </label>
            <label className="flex items-center gap-2">
              <input
                type="radio"
                name="ade-profile-contact"
                checked={draft.contact === 'custom'}
                disabled={busy}
                onChange={() => change({ contact: 'custom' })}
              />
              A contact for this profile. An empty field shows none.
            </label>
          </fieldset>
          {draft.contact === 'custom' ? (
            <>
              <Field id="ade-profile-email" label="Support email">
                <input
                  value={draft.supportEmailAddress}
                  onChange={(event) =>
                    change({ supportEmailAddress: event.currentTarget.value })
                  }
                  disabled={busy}
                  maxLength={250}
                  autoComplete="off"
                />
              </Field>
              <Field id="ade-profile-phone" label="Support phone">
                <input
                  value={draft.supportPhoneNumber}
                  onChange={(event) =>
                    change({ supportPhoneNumber: event.currentTarget.value })
                  }
                  disabled={busy}
                  maxLength={50}
                  autoComplete="off"
                />
              </Field>
            </>
          ) : null}
        </div>
      </details>
      <section aria-label="Profile review" className="grid gap-2">
        <h3>Profile review</h3>
        <FactList
          items={[
            {
              label: 'Platform and release',
              value: [platformLabels[draft.platform], release]
                .filter(Boolean)
                .join(' · '),
            },
            {
              label: 'Setup Assistant sign-in',
              value: draft.requireSignIn ? 'Required' : 'Optional',
            },
            {
              label: 'Setup Assistant panes skipped',
              value: draft.skip.length,
            },
          ]}
        />
        <p>Assign this profile to devices after creating it.</p>
      </section>
      {source !== undefined ? (
        <p>
          This saves a new profile. The original and its device assignments stay
          as they are unless you choose to move devices.
        </p>
      ) : null}
      {problem === null ? null : <p role="status">{problem}</p>}
      <div>
        <Button
          type="submit"
          disabled={
            busy ||
            problem !== null ||
            panes === null ||
            catalogue.releases === null
          }
        >
          Create profile
        </Button>
      </div>
      {error === '' ? null : <ErrorState message={error} />}
    </form>
  )
}

export function AssignProfileForm({
  api,
  ade,
  profile,
  page,
  onRecorded,
  fromProfile,
}: {
  readonly api: ADEProfilesAPI
  readonly ade: Pick<ADEAPI, 'list'>
  readonly profile: AssignmentTarget
  readonly fromProfile?: ADEProfile | undefined
  readonly page: ADEProfilePage
  readonly onRecorded: (id: string) => void
}) {
  const [devices, setDevices] = useState<readonly ADEDevice[] | null>(null)
  const [next, setNext] = useState<string | null>(null)
  const [cursor, setCursor] = useState<string | undefined>(undefined)
  const [loadFailed, setLoadFailed] = useState(false)
  const [revision, setRevision] = useState(0)
  const [selected, setSelected] = useState<readonly string[]>([])
  const [changeId, setChangeId] = useState(() => crypto.randomUUID())
  const [busy, setBusy] = useState(false)
  useBusyOverlay(busy)
  const [error, setError] = useState('')
  useUnsavedChanges(selected.length > 0)
  useEffect(() => {
    let current = true
    void ade.list(cursor).then(
      (value) => {
        if (!current) return
        setLoadFailed(false)
        setDevices((last) => [
          ...(cursor === undefined ? [] : (last ?? [])),
          ...selectableDevices(value.devices).filter(
            (device) =>
              fromProfile === undefined ||
              (device.profileUuid === fromProfile.profileUuid &&
                (device.profileStatus === 'assigned' ||
                  device.profileStatus === 'pushed')),
          ),
        ])
        setNext(value.nextCursor)
      },
      () => {
        if (current) setLoadFailed(true)
      },
    )
    return () => {
      current = false
    }
  }, [ade, cursor, fromProfile, revision])
  const choose = (ids: readonly string[]) => {
    setSelected(ids)
    setChangeId(crypto.randomUUID())
    setError('')
  }
  const replaced = (devices ?? []).filter(
    (device) =>
      selected.includes(device.id) &&
      device.profileUuid !== null &&
      device.profileUuid !== profile.profileUuid,
  ).length
  const tooMany = selected.length > page.devicesPerAssignment
  const submit = async (event: FormEvent) => {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      onRecorded((await api.assign(changeId, profile.id, selected)).id)
    } catch (caught) {
      setError(submissionFailure(toConsoleAPIError(caught)))
      setBusy(false)
    }
  }
  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(event) => void submit(event)}
    >
      {fromProfile === undefined ? null : (
        <p>
          Choose devices that the last sync showed using{' '}
          {fromProfile.profileName}. Nothing moves until you assign them.
        </p>
      )}
      <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
        <legend className="mb-1 text-sm font-medium text-ink">Devices</legend>
        {devices === null ? (
          loadFailed ? null : (
            <DataLoadingState label="Loading devices" />
          )
        ) : devices.length === 0 && next === null ? (
          <DataEmptyState
            kind="no-data"
            subject="Devices"
            description={
              fromProfile === undefined
                ? 'The last device sync reports no devices in this account.'
                : 'The last device sync reports no devices using the original profile.'
            }
          />
        ) : (
          devices.map((device) => (
            <label key={device.id} className="flex items-start gap-2">
              <input
                type="checkbox"
                checked={selected.includes(device.id)}
                disabled={busy}
                onChange={(event) =>
                  choose(
                    event.currentTarget.checked
                      ? [...selected, device.id]
                      : selected.filter((id) => id !== device.id),
                  )
                }
              />
              <span>
                <strong>{device.serial}</strong>{' '}
                {deviceLine(device, page.profiles, page.unmatched)}
              </span>
            </label>
          ))
        )}
        {loadFailed ? (
          <div>
            <p role="alert">The devices could not be loaded.</p>
            <Button
              variant="secondary"
              onClick={() => setRevision((value) => value + 1)}
            >
              Try again
            </Button>
          </div>
        ) : next === null ? null : (
          <div>
            <Button
              variant="secondary"
              disabled={busy || cursor === next}
              onClick={() => setCursor(next)}
            >
              Load more devices
            </Button>
          </div>
        )}
      </fieldset>
      <ADEAssignmentReview
        profile={profile}
        count={selected.length}
        maximum={page.devicesPerAssignment}
        replaced={replaced}
      />
      <div>
        <Button
          type="submit"
          disabled={busy || selected.length === 0 || tooMany}
        >
          Assign profile
        </Button>
      </div>
      {error === '' ? null : <ErrorState message={error} />}
    </form>
  )
}

function DefaultProfileForm({
  api,
  profile,
  eligibleDevices,
  onSaved,
}: {
  readonly api: ADEProfilesAPI
  readonly profile: ADEProfile
  readonly eligibleDevices: number | undefined
  readonly onSaved: () => void
}) {
  const [busy, setBusy] = useState(false)
  useBusyOverlay(busy)
  const [error, setError] = useState('')
  const clear = profile.isDefault === true
  const platform = platformLabels[profile.platform]
  const submit = async (event: FormEvent) => {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      await api.setDefault(profile.platform, clear ? null : profile.id)
      onSaved()
    } catch (caught) {
      setError(submissionFailure(toConsoleAPIError(caught)))
      setBusy(false)
    }
  }
  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(event) => void submit(event)}
    >
      <p>
        {clear
          ? `Clear the default profile for ${platform}.`
          : `Use ${profile.profileName} for eligible ${platform} devices that have no profile.`}
      </p>
      {!clear && eligibleDevices !== undefined ? (
        <p>
          At the last refresh, {eligibleDevices}{' '}
          {eligibleDevices === 1 ? 'device was' : 'devices were'} eligible for
          this default.
        </p>
      ) : null}
      <p>Existing assignments stay unchanged.</p>
      {error === '' ? null : <p role="alert">{error}</p>}
      <Button type="submit" disabled={busy}>
        {clear ? 'Clear default' : 'Make default'}
      </Button>
    </form>
  )
}

function RetireProfileForm({
  api,
  profile,
  onRetired,
}: {
  readonly api: ADEProfilesAPI
  readonly profile: ADEProfile
  readonly onRetired: () => void
}) {
  const [busy, setBusy] = useState(false)
  useBusyOverlay(busy)
  const [error, setError] = useState('')
  async function retire(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      await api.retire(profile.id)
      onRetired()
    } catch (caught) {
      const failure = toConsoleAPIError(caught)
      setError(
        failure?.cause.kind === 'http-status'
          ? submissionFailure(failure)
          : 'The reply was lost. Try again to check whether the profile was retired.',
      )
      setBusy(false)
    }
  }
  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(event) => void retire(event)}
    >
      <p>
        Retire {profile.profileName} from this list. This does not delete the
        definition at Apple or change a device.
      </p>
      <div>
        <Button type="submit" disabled={busy}>
          Retire profile
        </Button>
      </div>
      {error === '' ? null : <ErrorState message={error} />}
    </form>
  )
}

type MoveDevices = {
  readonly source: ADEProfile
  readonly target: ADEProfileInput
}

type Drawer =
  | { readonly kind: 'backup' }
  | {
      readonly kind: 'define'
      readonly source?: ADEProfile
      readonly duplicate?: boolean
    }
  | {
      readonly kind: 'assign'
      readonly profile: AssignmentTarget
      readonly fromProfile?: ADEProfile
    }
  | { readonly kind: 'default'; readonly profile: ADEProfile }
  | { readonly kind: 'retire'; readonly profile: ADEProfile }
  | {
      readonly kind: 'change'
      readonly id: string
      readonly move?: MoveDevices
    }

type OpenDrawer = {
  readonly view: Drawer
  readonly generation: ProfileAuthority
}

/** The recorded profiles, what devices carry instead, and recent changes. */
export function ADEProfilesView({
  page,
  canManage,
  search,
  platform,
  isContinuation,
  continuationFailed = false,
  onClearFilters,
  onAssign,
  onDefault,
  onEdit,
  onRetire,
  onOpenChange,
}: {
  readonly page: ADEProfilePage
  readonly canManage: boolean
  readonly search: string
  readonly platform: ADEProfilePlatform | ''
  readonly isContinuation: boolean
  readonly continuationFailed?: boolean
  readonly onClearFilters: () => void
  readonly onAssign: (profile: ADEProfile) => void
  readonly onDefault?: ((profile: ADEProfile) => void) | undefined
  readonly onEdit?: (profile: ADEProfile, duplicate: boolean) => void
  readonly onRetire?: ((profile: ADEProfile) => void) | undefined
  readonly onOpenChange: (id: string) => void
}) {
  const [sort, setSort] = useState<TableSort<ProfileSortKey> | null>(null)
  // A suspension answers with the new state before the page is read again.
  const [released, setReleased] = useState<
    Partial<Record<string, CodeOwnership>>
  >({})
  if (page.status === 'no-token')
    return (
      <DataEmptyState
        kind="no-data"
        subject="Automated Device Enrolment account"
        description="No server token is stored. Before creating a profile, an Owner needs to open Automated and choose Manage ADE token."
        action={
          <DocumentationLink href={connectorGuideHrefs.adeSetup}>
            ADE token setup instructions
          </DocumentationLink>
        }
      />
    )
  const query = search.trim().toLowerCase()
  const listed = page.profiles.map((profile) => {
    const next = released[profile.platform]
    return next !== undefined &&
      next.version > (profile.defaultOwnership?.version ?? next.version)
      ? { ...profile, defaultOwnership: next }
      : profile
  })
  const owned = new Map(
    listed.flatMap((profile) =>
      profile.defaultOwnership === undefined ||
      profile.defaultOwnershipResourceId === undefined
        ? []
        : [[profile.platform, profile] as const],
    ),
  )
  const profiles = listed.filter(
    (profile) =>
      (platform === '' || profile.platform === platform) &&
      (profile.profileName.toLowerCase().includes(query) ||
        profile.profileUuid.toLowerCase().includes(query)),
  )
  // Sorting is local to the returned page and cannot change the server cursor.
  if (sort !== null) {
    const { key, direction } = sort
    profiles.sort((left, right) =>
      direction === 'ascending'
        ? compareProfiles(left, right, key)
        : compareProfiles(right, left, key),
    )
  }
  const paginated =
    isContinuation || continuationFailed || page.nextCursor !== null
  return (
    <>
      {page.profiles.length === 0 ? (
        <DataEmptyState
          kind="no-data"
          subject={isContinuation ? 'profiles on this page' : 'profiles'}
          description={
            isContinuation
              ? 'No profiles were returned for this page.'
              : 'No profile is recorded for this account.'
          }
        />
      ) : profiles.length === 0 ? (
        <DataEmptyState
          kind="no-matches"
          subject="profiles"
          description={
            paginated
              ? 'Try a different name or UUID, or search another page.'
              : 'Try a different name or UUID, or choose another platform.'
          }
          clearFiltersAction={
            <Button variant="secondary" onClick={onClearFilters}>
              Clear filters
            </Button>
          }
        />
      ) : (
        <Table
          caption="Automated enrolment profiles"
          rowKey={(row) => row.id}
          rows={profiles}
          columns={profileColumns(
            canManage,
            onAssign,
            onDefault,
            onEdit,
            onRetire,
          )}
          sort={sort}
          onSortChange={setSort}
          density="dense"
          stickyHeader
        />
      )}
      {[...owned.values()].map((row) => (
        <OwnershipSuspension
          key={row.platform}
          resourceClass="platform_default"
          resourceId={row.defaultOwnershipResourceId ?? ''}
          ownership={row.defaultOwnership ?? null}
          onSuspended={(next) =>
            setReleased((held) => ({ ...held, [row.platform]: next }))
          }
        />
      ))}
      <p>
        Profile snapshot read{' '}
        <Timestamp value={{ kind: 'rfc3339', value: page.asOf }} />. Device
        counts come from the last local device sync.
      </p>
      {paginated ? (
        <div className="flex flex-wrap gap-3">
          {isContinuation || continuationFailed ? (
            <Link to="?">First profiles</Link>
          ) : null}
          {continuationFailed || page.nextCursor === null ? null : (
            <Link to={`?cursor=${encodeURIComponent(page.nextCursor)}`}>
              Next profiles
            </Link>
          )}
        </div>
      ) : null}
      {page.unmatched.length === 0 ? null : (
        <Panel>
          <h2>Profiles defined elsewhere</h2>
          <p>
            The last device sync reports these on devices. They were not defined
            here, so their settings are not known.
          </p>
          <Table
            caption="Profiles defined elsewhere"
            rowKey={(row) => row.profileUuid}
            rows={page.unmatched}
            columns={unmatchedColumns}
            layout="cards"
          />
        </Panel>
      )}
      {page.changes.length === 0 ? null : (
        <Panel>
          <h2>Recent changes</h2>
          <Table
            caption="Recent profile changes"
            rowKey={(row) => row.id}
            rows={page.changes}
            columns={changeColumns(onOpenChange)}
            layout="cards"
          />
        </Panel>
      )}
    </>
  )
}

type ProfileSnapshot = {
  readonly cursor: string
  readonly value: ADEProfilePage
}

type Result =
  | { readonly kind: 'loaded'; readonly snapshot: ProfileSnapshot }
  | {
      readonly kind: 'failed'
      readonly cursor: string
      readonly snapshot: ProfileSnapshot | undefined
      readonly failure: ConsoleAPIError | null
    }
  | {
      readonly kind: 'refused'
      readonly snapshot?: never
      readonly failure: ConsoleAPIError
    }

type ProfileScope = {
  readonly api: ADEProfilesAPI
  readonly ade: Pick<ADEAPI, 'list'>
  readonly sessionIdentity: object
}

type ProfileAuthority = {
  readonly scope: ProfileScope
  readonly readRefused: boolean
  readonly manageRefused: boolean
}

/** Devices > Enrolment > Automated > Profiles. Connecting a token stays out. */
export function ADEProfilesPage({
  api,
  ade,
}: {
  readonly api: ADEProfilesAPI
  readonly ade: Pick<ADEAPI, 'list'>
}) {
  // The server decides every request again.
  const { sessionIdentity, hasCapability } = useCapabilities()
  const [params] = useSearchParams()
  const cursor = params.get('cursor') ?? ''
  const [scope, setScope] = useState<ProfileScope>({
    api,
    ade,
    sessionIdentity,
  })
  const authority = useRef<ProfileAuthority | null>(null)
  const [result, setResult] = useState<Result | null>(null)
  const [manageFailure, setManageFailure] = useState<ConsoleAPIError | null>(
    null,
  )
  const [revision, setRevision] = useState(0)
  const [drawer, setDrawer] = useState<OpenDrawer | null>(null)
  const [drawerCursor, setDrawerCursor] = useState(cursor)
  const activeDrawer = useRef<OpenDrawer | null>(null)
  const [search, setSearch] = useState('')
  const [platform, setPlatform] = useState<ADEProfilePlatform | ''>('')
  const canManage = hasCapability('mdm.ade.manage') && manageFailure === null
  if (
    scope.api !== api ||
    scope.ade !== ade ||
    scope.sessionIdentity !== sessionIdentity
  ) {
    // Discard the old session's evidence, but keep the page filters.
    setScope({ api, ade, sessionIdentity })
    setResult(null)
    setManageFailure(null)
    setDrawer(null)
  }
  if (drawerCursor !== cursor) {
    setDrawerCursor(cursor)
    setDrawer(null)
  }
  const closeDrawer = useCallback(() => {
    activeDrawer.current = null
    setDrawer(null)
  }, [])
  useLayoutEffect(() => {
    authority.current = {
      scope,
      readRefused: false,
      manageRefused: false,
    }
    return () => {
      authority.current = null
      activeDrawer.current = null
    }
  }, [scope])
  useLayoutEffect(() => {
    activeDrawer.current = null
  }, [cursor])

  const tracked = useMemo(() => {
    // Observe refusals before a drawer or a superseded read can discard its
    // response. Even a closed drawer's refusal still applies to this session.
    async function observe<T>(request: Promise<T>, write = false): Promise<T> {
      try {
        return await request
      } catch (error) {
        const failure = toConsoleAPIError(error)
        const current = authority.current
        if (
          current?.scope === scope &&
          !current.readRefused &&
          failure !== null &&
          consoleAPIErrorIsPermission(failure) &&
          !consoleAPIErrorIsStepUp(failure)
        ) {
          const sessionLost =
            failure.cause.kind === 'http-status' &&
            (failure.cause.status === 401 ||
              failure.cause.code === 'unauthorized')
          const retireRead = !write || sessionLost
          if (retireRead || !current.manageRefused) {
            authority.current = {
              ...current,
              readRefused: retireRead,
              manageRefused: current.manageRefused || !retireRead,
            }
            closeDrawer()
            if (retireRead) {
              setResult({ kind: 'refused', failure })
            } else {
              setManageFailure(failure)
              // A write refusal does not disprove fleet.read. Replace any list
              // read from the retired epoch without restoring write actions.
              setRevision((value) => value + 1)
            }
          }
        }
        throw error
      }
    }
    const profiles: ADEProfilesAPI = {
      list: (...args) => observe(scope.api.list(...args)),
      releases: (...args) => observe(scope.api.releases(...args)),
      retire: (...args) => observe(scope.api.retire(...args), true),
      options: (...args) => observe(scope.api.options(...args)),
      change: (...args) => observe(scope.api.change(...args)),
      define: (...args) => observe(scope.api.define(...args), true),
      reviewBackup: (...args) => observe(scope.api.reviewBackup(...args), true),
      restoreDefinition: (...args) =>
        observe(scope.api.restoreDefinition(...args), true),
      assign: (...args) => observe(scope.api.assign(...args), true),
      setDefault: (...args) => observe(scope.api.setDefault(...args), true),
    }
    const devices: Pick<ADEAPI, 'list'> = {
      list: (...args) => observe(scope.ade.list(...args)),
    }
    return { profiles, devices }
  }, [scope, closeDrawer])

  const clearFilters = () => {
    setSearch('')
    setPlatform('')
  }
  useEffect(() => {
    const generation = authority.current
    if (generation?.scope !== scope || generation.readRefused) return
    let current = true
    const isCurrent = () => current && authority.current === generation
    void tracked.profiles.list(cursor === '' ? undefined : cursor).then(
      (value) => {
        if (isCurrent())
          setResult({ kind: 'loaded', snapshot: { cursor, value } })
      },
      (error: unknown) => {
        if (!isCurrent()) return
        const failure = toConsoleAPIError(error)
        setResult((last) => {
          const snapshot = last?.snapshot
          return {
            kind: 'failed',
            cursor,
            // Keep a same-page re-read or the last observed page if paging fails.
            snapshot:
              snapshot?.cursor === cursor ||
              (cursor !== '' && snapshot?.value.status === 'observed')
                ? snapshot
                : undefined,
            failure,
          }
        })
      },
    )
    return () => {
      current = false
    }
  }, [cursor, revision, scope, tracked])
  const ready =
    result?.kind === 'refused' ||
    (result?.kind === 'loaded' ? result.snapshot.cursor : result?.cursor) ===
      cursor
      ? result
      : null
  const snapshot = ready?.snapshot
  const page = snapshot?.value
  const continuationFailed =
    ready?.kind === 'failed' && cursor !== '' && snapshot?.cursor !== cursor
  const refresh = () => setRevision((value) => value + 1)
  const openDrawer = (view: Drawer) => {
    const current = authority.current
    if (
      current?.scope !== scope ||
      current.readRefused ||
      (view.kind !== 'change' && (!canManage || current.manageRefused))
    )
      return
    const next = { view, generation: current }
    activeDrawer.current = next
    setDrawer(next)
  }
  const ownsDrawer = () =>
    drawer !== null &&
    activeDrawer.current === drawer &&
    drawer.generation === authority.current
  const recorded = (id: string, move?: MoveDevices) => {
    if (!ownsDrawer()) return
    openDrawer(
      move === undefined
        ? { kind: 'change', id }
        : { kind: 'change', id, move },
    )
    refresh()
  }
  const view = drawer?.view
  let body: ReactNode
  if (ready?.snapshot !== undefined)
    body = (
      <ADEProfilesView
        page={ready.snapshot.value}
        canManage={canManage}
        search={search}
        platform={platform}
        isContinuation={ready.snapshot.cursor !== ''}
        continuationFailed={continuationFailed}
        onClearFilters={clearFilters}
        onAssign={(profile) => openDrawer({ kind: 'assign', profile })}
        onDefault={
          ready.kind === 'loaded'
            ? (profile) => openDrawer({ kind: 'default', profile })
            : undefined
        }
        onEdit={(source, duplicate) =>
          openDrawer({ kind: 'define', source, duplicate })
        }
        onRetire={
          ready.kind === 'loaded'
            ? (profile) => openDrawer({ kind: 'retire', profile })
            : undefined
        }
        onOpenChange={(id) => openDrawer({ kind: 'change', id })}
      />
    )
  else if (ready?.kind === 'failed' || ready?.kind === 'refused')
    body = (
      <>
        {readFailure(ready.failure, () => {
          setResult(null)
          refresh()
        })}
        {continuationFailed ? <Link to="?">First profiles</Link> : null}
      </>
    )
  else body = <DataLoadingState label="Loading automated enrolment profiles" />
  return (
    <ListPage
      eyebrow={<Link to={consoleHref('ade-devices')}>Back to Automated</Link>}
      title="Automated enrolment profiles"
      description="Setup Assistant profiles and their device assignments."
      about="Search by name or UUID. Search, platform filtering and sorting apply to the profiles on this page. Open Profile details to see what a device does in Setup Assistant."
      filters={
        ready?.kind === 'refused' || page?.status === 'no-token' ? undefined : (
          <FilterBar label="Profile filters">
            <Field id="ade-profiles-search" label="Search profiles">
              <input
                type="search"
                value={search}
                onChange={(event) => setSearch(event.currentTarget.value)}
              />
            </Field>
            <Field id="ade-profiles-platform" label="Platform">
              <NativeSelect
                value={platform}
                onChange={(event) => {
                  setPlatform(
                    adePlatforms.find(
                      (item) => item === event.currentTarget.value,
                    ) ?? '',
                  )
                }}
              >
                <NativeSelectOption value="">All platforms</NativeSelectOption>
                {adePlatforms.map((item) => (
                  <NativeSelectOption key={item} value={item}>
                    {platformLabels[item]}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </Field>
          </FilterBar>
        )
      }
      toolbarActions={
        canManage && page?.status === 'observed' ? (
          <>
            <Button
              variant="secondary"
              onClick={() => openDrawer({ kind: 'backup' })}
            >
              Restore from backup
            </Button>
            <Button icon="plus" onClick={() => openDrawer({ kind: 'define' })}>
              New profile
            </Button>
          </>
        ) : undefined
      }
    >
      {page !== undefined && ready?.kind === 'failed' ? (
        <p role="alert">
          {continuationFailed
            ? 'The requested page could not be loaded. Showing the last page read.'
            : 'The latest state could not be read, so this is the last one known.'}{' '}
          <Button variant="secondary" onClick={refresh}>
            Try again
          </Button>
        </p>
      ) : null}
      {manageFailure !== null && ready?.kind !== 'refused' ? (
        <ErrorState
          title="Profile changes are not permitted"
          message="Nothing was recorded by the refused request."
          failure={manageFailure}
          operation="write"
        />
      ) : null}
      {body}
      {view === undefined || page === undefined ? null : (
        <UnsavedQuery value={cursorIdentity}>
          <CreateDrawer
            open
            title={
              view.kind === 'define'
                ? view.source === undefined
                  ? 'New profile'
                  : view.duplicate === true
                    ? 'Duplicate profile'
                    : 'Edit profile'
                : view.kind === 'assign'
                  ? 'Assign profile'
                  : view.kind === 'default'
                    ? 'Default enrolment profile'
                    : view.kind === 'retire'
                      ? 'Retire profile'
                      : view.kind === 'backup'
                        ? 'Restore from backup'
                        : 'Change result'
            }
            onClose={closeDrawer}
            discardsOnClose
          >
            {view.kind === 'define' ? (
              <DefineProfileForm
                api={tracked.profiles}
                source={view.source}
                duplicate={view.duplicate === true}
                onRecorded={(id, target) => {
                  const source = view.source
                  recorded(
                    id,
                    source?.platform === target.platform
                      ? { source, target }
                      : undefined,
                  )
                }}
              />
            ) : view.kind === 'backup' ? (
              <ADEBackupRestoreForm
                api={tracked.profiles}
                onRecorded={recorded}
              />
            ) : view.kind === 'assign' ? (
              <AssignProfileForm
                key={view.profile.id}
                api={tracked.profiles}
                ade={tracked.devices}
                profile={view.profile}
                page={page}
                fromProfile={view.fromProfile}
                onRecorded={recorded}
              />
            ) : view.kind === 'default' ? (
              <DefaultProfileForm
                key={view.profile.id}
                api={tracked.profiles}
                profile={view.profile}
                eligibleDevices={
                  page?.defaultEligibleDevices?.[view.profile.platform]
                }
                onSaved={() => {
                  if (!ownsDrawer()) return
                  closeDrawer()
                  refresh()
                }}
              />
            ) : view.kind === 'retire' ? (
              <RetireProfileForm
                key={view.profile.id}
                api={tracked.profiles}
                profile={view.profile}
                onRetired={() => {
                  if (!ownsDrawer()) return
                  closeDrawer()
                  refresh()
                }}
              />
            ) : (
              <ChangeFollower
                key={view.id}
                api={tracked.profiles}
                id={view.id}
                profiles={page.profiles}
                unmatched={page.unmatched}
                onResolved={() => {
                  if (ownsDrawer()) refresh()
                }}
                onMoveDevices={
                  view.move === undefined || !canManage
                    ? undefined
                    : (profileUuid) => {
                        if (!ownsDrawer() || view.move === undefined) return
                        const id = btoa(profileUuid)
                          .replaceAll('+', '-')
                          .replaceAll('/', '_')
                          .replace(/=+$/u, '')
                        openDrawer({
                          kind: 'assign',
                          profile: { id, profileUuid, ...view.move.target },
                          fromProfile: view.move.source,
                        })
                      }
                }
              />
            )}
          </CreateDrawer>
        </UnsavedQuery>
      )}
    </ListPage>
  )
}
