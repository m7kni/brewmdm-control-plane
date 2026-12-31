import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { Link } from 'react-router'
import { NativeSelect, NativeSelectOption } from '@m7kni/ui'
import {
  createOwnerApiClient,
  OwnerApiError,
  type MDMLocalAdminPrimaryAccount,
  type MDMLocalAdminProfile,
  type OwnerApiClient,
} from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  DataEmptyState,
  DataErrorState,
  DataLoadingState,
  Field,
  FilterBar,
  IdentifierCopy,
  ListPage,
  Table,
  Timestamp,
  type TableColumn,
  type TableSort,
} from '../../components'
import { CreateDrawer } from '../../components/create-drawer'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import { consoleAPIErrorIsStepUp } from '../../lib/console-api-error'
import {
  enrolmentLabel,
  loadEnrolmentNames,
  type EnrolmentNames,
} from './enrolment-names'
import {
  AccessDetails,
  AccessField,
  AccessMessage,
  accessActionsClassName,
  accessCopyClassName,
} from '../access/access-presentation'
import { useUnsavedChanges } from '../../components/unsaved-changes'
import './local-admin-profiles.css'

type LocalAdminPolicyApi = Pick<
  OwnerApiClient,
  'getMDMLocalAdminPolicies' | 'saveMDMLocalAdminPolicy'
>
type EnrolmentNameApi = Pick<OwnerApiClient, 'listDevices' | 'getMDMEnrolments'>

const ownerApi = createOwnerApiClient()

export const shortNamePattern = /^[a-z][a-z0-9._-]{0,30}$/

// The four policy combinations, named for the Owner choosing one.
export const primaryAccountLabels: Record<MDMLocalAdminPrimaryAccount, string> =
  {
    standard: 'Standard account',
    administrator: 'Administrator account',
  }

export interface PolicyDraft {
  readonly adminShortName: string
  readonly adminFullName: string
  readonly adminHidden: boolean | null
  readonly primaryAccount: MDMLocalAdminPrimaryAccount | ''
  readonly rotationIntervalDays: string
}

const emptyDraft: PolicyDraft = {
  adminShortName: '',
  adminFullName: '',
  adminHidden: null,
  primaryAccount: '',
  rotationIntervalDays: '',
}

export function draftFor(profile: MDMLocalAdminProfile): PolicyDraft {
  const policy = profile.policy
  if (policy === null) return emptyDraft
  return {
    adminShortName: policy.adminShortName,
    adminFullName: policy.adminFullName ?? '',
    adminHidden: policy.adminHidden,
    primaryAccount: policy.primaryAccount,
    rotationIntervalDays: String(policy.rotationIntervalDays),
  }
}

export function sameDraft(a: PolicyDraft, b: PolicyDraft): boolean {
  return (
    a.adminShortName === b.adminShortName &&
    a.adminFullName === b.adminFullName &&
    a.adminHidden === b.adminHidden &&
    a.primaryAccount === b.primaryAccount &&
    a.rotationIntervalDays === b.rotationIntervalDays
  )
}

// An edit is the draft the Owner is typing and the profile, at its revision,
// that the draft was started from.
export interface PolicyEdit {
  readonly base: MDMLocalAdminProfile
  readonly draft: PolicyDraft
}

// reconcilePolicyDraft keeps the form honest when the profiles are read
// again. A draft nobody has changed follows the latest profile. A changed
// draft keeps its edits and the revision it was started from; once the
// profile has moved on (another Owner saved) it is stale, and saving it would
// be refused by the server with 409 rather than overwrite that save.
export function reconcilePolicyDraft(
  edit: PolicyEdit | null,
  profile: MDMLocalAdminProfile,
): {
  readonly base: MDMLocalAdminProfile
  readonly draft: PolicyDraft
  readonly stale: boolean
} {
  if (edit === null || sameDraft(edit.draft, draftFor(edit.base)))
    return { base: profile, draft: draftFor(profile), stale: false }
  return {
    base: edit.base,
    draft: edit.draft,
    stale: edit.base.revision !== profile.revision,
  }
}

// draftProblem names the first field the Owner still has to choose. Nothing
// is defaulted: the account name, both roles and the interval are explicit.
export function draftProblem(draft: PolicyDraft): string | null {
  if (!shortNamePattern.test(draft.adminShortName))
    return 'Enter the managed administrator’s short name: lowercase letters, digits, dots, hyphens or underscores, starting with a letter, at most 31 characters.'
  const fullName = draft.adminFullName
  if (
    fullName !== '' &&
    (fullName.trim() !== fullName || fullName.length > 128)
  )
    return 'The full name must not start or end with a space and must be at most 128 characters.'
  if (draft.primaryAccount === '')
    return 'Choose whether the Setup Assistant user is a standard or an administrator account.'
  if (draft.adminHidden === null)
    return 'Choose whether the managed administrator is hidden or visible.'
  const days = Number(draft.rotationIntervalDays)
  if (
    !/^[0-9]{1,3}$/.test(draft.rotationIntervalDays) ||
    days < 1 ||
    days > 365
  )
    return 'Enter a rotation interval between 1 and 365 days.'
  return null
}

const profileKey = (profile: MDMLocalAdminProfile) =>
  `${profile.serverId}/${profile.profileUuid}`

// A profile is named by its ADE name; its UUID is an identifier for the
// drawer, never a heading.
export function profileLabel(profile: MDMLocalAdminProfile): string {
  return profile.profileName === ''
    ? 'Unnamed ADE profile'
    : profile.profileName
}

type ProfileSortKey = 'name' | 'saved'

function profileSortValue(
  profile: MDMLocalAdminProfile,
  key: ProfileSortKey,
): string {
  return key === 'name' ? profileLabel(profile) : (profile.updatedAt ?? '')
}

// One sortable row per ADE profile. The policy summary, the conflict and
// late-release counts stay in the row; the rest opens in the drawer.
export function LocalAdminProfilesTable({
  profiles,
  onReview,
  empty,
}: {
  readonly profiles: readonly MDMLocalAdminProfile[]
  readonly onReview: (profile: MDMLocalAdminProfile) => void
  readonly empty?: ReactNode
}) {
  const [sort, setSort] = useState<TableSort<ProfileSortKey>>({
    key: 'name',
    direction: 'ascending',
  })
  const rows = useMemo(
    () =>
      [...profiles].sort((left, right) => {
        const compared = profileSortValue(left, sort.key).localeCompare(
          profileSortValue(right, sort.key),
        )
        return sort.direction === 'ascending' ? compared : -compared
      }),
    [profiles, sort],
  )
  const columns: readonly TableColumn<MDMLocalAdminProfile, ProfileSortKey>[] =
    [
      {
        key: 'profileName',
        header: 'ADE profile',
        sortKey: 'name',
        primary: true,
        render: (p) => profileLabel(p),
      },
      {
        key: 'policy',
        header: 'Managed administrator',
        render: (p) =>
          p.policy === null ? (
            'No policy'
          ) : (
            <>
              <code>{p.policy.adminShortName}</code>,{' '}
              {p.policy.adminHidden ? 'Hidden' : 'Visible'}
            </>
          ),
      },
      {
        key: 'profileUuid',
        header: 'Setup Assistant user',
        render: (p) =>
          p.policy === null
            ? '-'
            : primaryAccountLabels[p.policy.primaryAccount],
      },
      {
        key: 'revision',
        header: 'Rotation',
        render: (p) =>
          p.policy === null ? '-' : `${p.policy.rotationIntervalDays} days`,
      },
      {
        key: 'awaitDeviceConfigured',
        header: 'Setup Assistant',
        render: (p) =>
          p.awaitDeviceConfigured
            ? 'Waits in Setup Assistant'
            : 'Does not wait for configuration',
      },
      {
        key: 'updatedAt',
        header: 'Saved',
        sortKey: 'saved',
        render: (p) =>
          p.updatedAt === null ? (
            'Never'
          ) : (
            <Timestamp value={{ kind: 'rfc3339', value: p.updatedAt }} />
          ),
      },
      {
        key: 'conflicts',
        header: 'Conflicts',
        render: (p) =>
          p.conflicts.length === 0 ? (
            '0'
          ) : (
            <Badge tone="warn">{p.conflicts.length}</Badge>
          ),
      },
      {
        key: 'lateReleaseCount',
        header: 'Released early',
        render: (p) =>
          p.lateReleaseCount === 0 ? (
            '0'
          ) : (
            <Badge tone="warn">{p.lateReleaseCount}</Badge>
          ),
      },
      {
        key: 'serverId',
        header: 'Details',
        hideable: false,
        render: (p) => (
          <Button variant="secondary" size="sm" onClick={() => onReview(p)}>
            Review policy<span className="sr-only"> for {profileLabel(p)}</span>
          </Button>
        ),
      },
    ]
  return (
    <div className="local-admin-profiles">
      <Table
        caption="ADE profiles and their managed administrator policy"
        columns={columns}
        rows={rows}
        rowKey={profileKey}
        sort={sort}
        onSortChange={setSort}
        density="dense"
        layout="cards"
        empty={empty}
      />
    </div>
  )
}

// The Macs that already have an account with the managed short name, named by
// device; the enrolment id stays reachable by copy.
export function ConflictList({
  conflicts,
  names,
}: {
  readonly conflicts: MDMLocalAdminProfile['conflicts']
  readonly names: EnrolmentNames
}) {
  return (
    <ul>
      {conflicts.map((conflict) => (
        <li key={conflict.enrolmentId}>
          <Link to={`/devices/enrolments/${conflict.enrolmentId}`}>
            {enrolmentLabel(names, conflict.enrolmentId)}
          </Link>{' '}
          <IdentifierCopy value={conflict.enrolmentId} label="enrolment ID" />
        </li>
      ))}
    </ul>
  )
}

export function MDMLocalAdminPage() {
  return <MDMLocalAdminPolicies api={ownerApi} nameApi={ownerApi} />
}

type LoadState =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed' }
  | {
      readonly kind: 'ready'
      readonly profiles: readonly MDMLocalAdminProfile[]
    }

export function MDMLocalAdminPolicies({
  api,
  nameApi,
}: {
  readonly api: LocalAdminPolicyApi
  readonly nameApi?: EnrolmentNameApi
}) {
  const session = useCapabilities()
  const { administrativeAuthority } = session
  const canOpenProfiles = consoleLinkVisible('ade-profiles', session)
  const [state, setState] = useState<LoadState>({ kind: 'loading' })
  const [names, setNames] = useState<EnrolmentNames>(new Map())
  const [selected, setSelected] = useState<string | null>(null)
  const [search, setSearch] = useState('')
  const [edits, setEdits] = useState<Record<string, PolicyEdit | null>>({})
  // A save outlives the drawer: its busy flag and result belong to the page.
  const [saves, setSaves] = useState<Record<string, SaveState>>({})
  useUnsavedChanges(
    Object.values(edits).some(
      (edit) => edit !== null && !sameDraft(edit.draft, draftFor(edit.base)),
    ),
  )
  const generation = useRef(0)
  const load = useCallback(async () => {
    const request = ++generation.current
    try {
      const profiles = await api.getMDMLocalAdminPolicies()
      if (request === generation.current) setState({ kind: 'ready', profiles })
    } catch {
      if (request === generation.current) setState({ kind: 'failed' })
    }
  }, [api])
  // A late answer for an earlier load, or after unmount, is dropped.
  const invalidate = useCallback(() => {
    generation.current++
  }, [])
  useEffect(() => {
    void Promise.resolve().then(() => load())
    return invalidate
  }, [load, invalidate])
  const needsNames =
    state.kind === 'ready' &&
    nameApi !== undefined &&
    state.profiles.some((profile) => profile.conflicts.length > 0)
  useEffect(() => {
    if (!needsNames || nameApi === undefined) return
    let current = true
    void loadEnrolmentNames(nameApi).then((loaded) => {
      if (current) setNames(loaded)
    })
    return () => {
      current = false
    }
  }, [needsNames, nameApi])
  const selectedProfile =
    state.kind === 'ready'
      ? state.profiles.find((profile) => profileKey(profile) === selected)
      : undefined
  const query = search.trim().toLowerCase()
  const visibleProfiles =
    state.kind === 'ready'
      ? state.profiles.filter((profile) =>
          profileLabel(profile).toLowerCase().includes(query),
        )
      : []
  return (
    <ListPage
      title="Managed administrator"
      description="One managed local administrator per macOS ADE profile, created while Setup Assistant waits."
      about={
        <>
          <p>
            A policy on a macOS ADE profile always creates one managed local
            administrator while Setup Assistant waits for configuration, and
            chooses whether the Setup Assistant user is a standard or an
            administrator account and whether the managed administrator is
            hidden. BrewMDM generates every password, stores it encrypted and
            shows it only to an Owner or Admin, from the Mac’s enrolment page.
          </p>
          <SecureTokenNotes />
        </>
      }
      filters={
        <FilterBar label="Profile filters">
          <Field id="local-admin-profile-search" label="Search profiles">
            <input
              type="search"
              value={search}
              onChange={(event) => setSearch(event.currentTarget.value)}
            />
          </Field>
        </FilterBar>
      }
    >
      {state.kind === 'loading' ? (
        <DataLoadingState label="Loading ADE profiles" rows={3} />
      ) : state.kind === 'failed' ? (
        <DataErrorState
          subject="ADE profiles"
          unchanged="Nothing is shown until it is."
          action={
            <Button variant="secondary" onClick={() => void load()}>
              Retry ADE profiles
            </Button>
          }
        />
      ) : state.profiles.length === 0 ? (
        <>
          <p>No macOS ADE profile is defined on this server yet.</p>
          <p>
            Managed administrator policies need a macOS automated enrolment
            profile.{' '}
            {canOpenProfiles ? (
              <Link to={consoleHref('ade-profiles')}>
                Open automated enrolment profiles
              </Link>
            ) : null}
          </p>
        </>
      ) : (
        <LocalAdminProfilesTable
          profiles={visibleProfiles}
          onReview={(profile) => setSelected(profileKey(profile))}
          empty={
            <DataEmptyState
              kind="no-matches"
              subject="profiles"
              description="Try a different profile name."
              clearFiltersAction={
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => setSearch('')}
                >
                  Clear filters
                </Button>
              }
            />
          }
        />
      )}
      {selectedProfile === undefined ? null : (
        <CreateDrawer
          open
          title={`Managed administrator policy for ${profileLabel(selectedProfile)}`}
          onClose={() => setSelected(null)}
        >
          <ProfilePolicy
            profile={selectedProfile}
            owner={administrativeAuthority}
            api={api}
            names={names}
            edit={edits[profileKey(selectedProfile)] ?? null}
            save={saves[profileKey(selectedProfile)] ?? idleSave}
            onSave={(next) =>
              setSaves((current) => ({
                ...current,
                [profileKey(selectedProfile)]: next,
              }))
            }
            onEdit={(next) =>
              setEdits((current) => ({
                ...current,
                [profileKey(selectedProfile)]: next,
              }))
            }
            onSaved={(saved) => {
              // The saved profile is shown at once; the read that follows
              // brings every other profile up to date too.
              setState((current) =>
                current.kind === 'ready'
                  ? {
                      kind: 'ready',
                      profiles: current.profiles.map((item) =>
                        item.serverId === saved.serverId &&
                        item.profileUuid === saved.profileUuid
                          ? saved
                          : item,
                      ),
                    }
                  : current,
              )
              void load()
            }}
            onStale={() => void load()}
          />
        </CreateDrawer>
      )}
    </ListPage>
  )
}

// What creating and rotating this account does and does not change on the
// Mac, stated before enrolment (BMC-0206.06 AC4).
// LateReleaseNotice says how many enrolled Macs left Setup Assistant before
// this policy existed. They got no managed administrator and the policy
// does not apply to that Setup Assistant run. A count only: no Mac is named
// and nothing here changes anything.
export function LateReleaseNotice({ count }: { readonly count: number }) {
  if (count <= 0) return null
  return (
    <section aria-label="Macs released before the policy">
      <h3>
        <Badge tone="warn">Late</Badge> Released before the policy
      </h3>
      <p>
        {count === 1 ? '1 enrolled Mac was' : `${count} enrolled Macs were`}{' '}
        released from Setup Assistant before this policy was saved. A policy
        only applies to a Mac that is still in Setup Assistant, so{' '}
        {count === 1 ? 'it has' : 'they have'} no managed administrator from
        this policy.
      </p>
    </section>
  )
}

export function SecureTokenNotes() {
  return (
    <ul className={accessCopyClassName}>
      <li>
        The Setup Assistant user is still created by the person setting up the
        Mac, and keeps its usual sign-in. BrewMDM never prefills its name, never
        skips its creation and never changes which account is the managed user.
      </li>
      <li>
        On a Mac with Apple silicon the person who first sets it up becomes the
        volume owner with a secure token. The managed administrator does not
        become a volume owner just by being created, and BrewMDM has no helper
        that grants it a secure token.
      </li>
      <li>
        If the managed administrator holds a secure token, a rotation changes
        only its login password: FileVault and secure-token prompts keep the
        password it had when it got the token. Earlier passwords therefore stay
        revealable.
      </li>
      <li>
        Apple only lets MDM change the password of an administrator MDM created
        during Setup Assistant. A Mac set up before it enrolled, or an existing
        account with the same short name, cannot be rotated from here.
      </li>
      <li>
        Hiding the account removes it from the login window, so it cannot be
        picked for automatic login.
      </li>
    </ul>
  )
}

interface SaveState {
  readonly busy: boolean
  readonly message: {
    readonly failed: boolean
    readonly text: string
  } | null
}
const idleSave: SaveState = { busy: false, message: null }

function policySessionRefusal(error: OwnerApiError): string {
  if (error.status === 401)
    return 'This browser session is no longer active. Sign in again with your organisation account, then retry. Nothing was saved.'
  if (error.failure !== null && consoleAPIErrorIsStepUp(error.failure))
    return 'Nothing was saved. Choose Save policy again and confirm with your identity provider when asked. Your changes are still here.'
  return 'Not authorised. This session is not permitted to save the policy. Only Owners and Admins can save a policy. Nothing was saved.'
}

function ProfilePolicy({
  profile,
  owner,
  api,
  names,
  edit,
  onEdit,
  save: saveState,
  onSave,
  onSaved,
  onStale,
}: {
  readonly profile: MDMLocalAdminProfile
  readonly owner: boolean
  readonly api: LocalAdminPolicyApi
  readonly names: EnrolmentNames
  readonly edit: PolicyEdit | null
  readonly onEdit: (edit: PolicyEdit | null) => void
  readonly save: SaveState
  readonly onSave: (next: SaveState) => void
  readonly onSaved: (saved: MDMLocalAdminProfile) => void
  readonly onStale: () => void
}) {
  const { base, draft, stale } = reconcilePolicyDraft(edit, profile)
  const setDraft = (next: PolicyDraft) => onEdit({ base, draft: next })
  const { busy, message } = saveState
  const id = useId()
  const problem = draftProblem(draft)
  const save = async () => {
    if (
      problem !== null ||
      busy ||
      stale ||
      draft.primaryAccount === '' ||
      draft.adminHidden === null
    )
      return
    onSave({ busy: true, message: null })
    try {
      const saved = await api.saveMDMLocalAdminPolicy({
        serverId: profile.serverId,
        profileUuid: profile.profileUuid,
        adminShortName: draft.adminShortName,
        adminFullName: draft.adminFullName === '' ? null : draft.adminFullName,
        adminHidden: draft.adminHidden,
        primaryAccount: draft.primaryAccount,
        rotationIntervalDays: Number(draft.rotationIntervalDays),
        expectedRevision: base.revision,
      })
      onSave({
        busy: false,
        message: {
          failed: false,
          text: 'Policy saved. It applies to Macs that enrol from now on; a command already queued keeps the account it was created with.',
        },
      })
      onEdit(null)
      onSaved(saved)
    } catch (error) {
      const code = error instanceof OwnerApiError ? error.status : null
      onSave({
        busy: false,
        message: {
          failed: true,
          text:
            error instanceof OwnerApiError && (code === 401 || code === 403)
              ? policySessionRefusal(error)
              : code === 400
                ? 'The policy was refused. The profile must be a macOS profile that waits for configuration in Setup Assistant. Nothing was saved.'
                : code === 409
                  ? 'Another Owner changed this policy after you started editing, so nothing was saved. Discard your changes to see the saved policy, then make your change again.'
                  : 'The outcome is unknown. Reload to check whether the policy was saved.',
        },
      })
      if (code === 409) onStale()
    }
  }
  return (
    <div>
      <section>
        <AccessDetails
          rows={[
            [
              'ADE profile ID',
              <IdentifierCopy
                key="uuid"
                value={profile.profileUuid}
                label="ADE profile ID"
              />,
            ],
            [
              'Setup Assistant',
              profile.awaitDeviceConfigured
                ? 'Waits for configuration'
                : 'Does not wait for configuration',
            ],
            [
              'Policy',
              profile.policy === null ? (
                'None. Macs on this profile get no managed administrator.'
              ) : (
                <>
                  <code>{profile.policy.adminShortName}</code>,{' '}
                  {profile.policy.adminHidden ? 'hidden' : 'visible'}; Setup
                  Assistant user:{' '}
                  {primaryAccountLabels[
                    profile.policy.primaryAccount
                  ].toLowerCase()}
                  ; rotation every {profile.policy.rotationIntervalDays} days.
                  {profile.updatedAt === null ? null : (
                    <>
                      {' '}
                      Saved{' '}
                      <Timestamp
                        value={{ kind: 'rfc3339', value: profile.updatedAt }}
                      />
                      .
                    </>
                  )}
                </>
              ),
            ],
          ]}
        />
        <LateReleaseNotice count={profile.lateReleaseCount} />
        {profile.conflicts.length === 0 ? null : (
          <section aria-label="Existing account conflicts">
            <h3>
              <Badge tone="warn">Conflict</Badge> Existing accounts
            </h3>
            <p>
              These Macs are assigned this profile and already report an account
              named <code>{profile.policy?.adminShortName}</code>. They keep
              that account and get no managed administrator.
            </p>
            <ConflictList conflicts={profile.conflicts} names={names} />
          </section>
        )}
        {!profile.awaitDeviceConfigured ? (
          <p className={accessCopyClassName}>
            This profile does not make Setup Assistant wait for configuration,
            so it cannot create a managed administrator.
          </p>
        ) : owner ? (
          <form
            aria-label={`Managed administrator policy for ${profileLabel(profile)}`}
            aria-busy={busy}
            onSubmit={(event) => {
              event.preventDefault()
              void save()
            }}
          >
            <AccessField
              id={`${id}-short`}
              label="Managed administrator short name"
            >
              <input
                disabled={busy}
                id={`${id}-short`}
                value={draft.adminShortName}
                autoComplete="off"
                spellCheck={false}
                onChange={(event) =>
                  setDraft({ ...draft, adminShortName: event.target.value })
                }
              />
            </AccessField>
            <AccessField id={`${id}-full`} label="Full name (optional)">
              <input
                disabled={busy}
                id={`${id}-full`}
                value={draft.adminFullName}
                autoComplete="off"
                onChange={(event) =>
                  setDraft({ ...draft, adminFullName: event.target.value })
                }
              />
            </AccessField>
            <AccessField id={`${id}-primary`} label="Setup Assistant user">
              <NativeSelect
                disabled={busy}
                id={`${id}-primary`}
                value={draft.primaryAccount}
                onChange={(event) =>
                  setDraft({
                    ...draft,
                    primaryAccount: event.target.value as
                      MDMLocalAdminPrimaryAccount | '',
                  })
                }
              >
                <NativeSelectOption value="">Choose a role</NativeSelectOption>
                <NativeSelectOption value="standard">
                  {primaryAccountLabels.standard}
                </NativeSelectOption>
                <NativeSelectOption value="administrator">
                  {primaryAccountLabels.administrator}
                </NativeSelectOption>
              </NativeSelect>
            </AccessField>
            <AccessField
              id={`${id}-hidden`}
              label="Managed administrator visibility"
            >
              <NativeSelect
                disabled={busy}
                id={`${id}-hidden`}
                value={
                  draft.adminHidden === null
                    ? ''
                    : draft.adminHidden
                      ? 'hidden'
                      : 'visible'
                }
                onChange={(event) =>
                  setDraft({
                    ...draft,
                    adminHidden:
                      event.target.value === ''
                        ? null
                        : event.target.value === 'hidden',
                  })
                }
              >
                <NativeSelectOption value="">
                  Choose visibility
                </NativeSelectOption>
                <NativeSelectOption value="hidden">Hidden</NativeSelectOption>
                <NativeSelectOption value="visible">Visible</NativeSelectOption>
              </NativeSelect>
            </AccessField>
            <p className={accessCopyClassName}>
              The shorter of this interval and the maximum age in Settings
              applies to passwords issued under this policy.
            </p>
            <AccessField id={`${id}-days`} label="Rotation interval in days">
              <input
                disabled={busy}
                id={`${id}-days`}
                inputMode="numeric"
                value={draft.rotationIntervalDays}
                onChange={(event) =>
                  setDraft({
                    ...draft,
                    rotationIntervalDays: event.target.value,
                  })
                }
              />
            </AccessField>
            {problem === null ? null : (
              <p className={accessCopyClassName}>{problem}</p>
            )}
            {stale ? (
              <AccessMessage failed>
                Another Owner saved this policy after you started editing.
                Saving your changes would overwrite theirs, so it is not
                offered.
              </AccessMessage>
            ) : null}
            <div className={accessActionsClassName}>
              <Button
                type="submit"
                variant="primary"
                disabled={busy || problem !== null || stale}
                loading={busy}
              >
                Save policy
              </Button>
              {stale ? (
                <Button
                  variant="secondary"
                  disabled={busy}
                  onClick={() => {
                    onEdit(null)
                    onSave(idleSave)
                  }}
                >
                  Discard my changes
                </Button>
              ) : null}
            </div>
          </form>
        ) : (
          <p className={accessCopyClassName}>
            Changing a managed administrator policy is for Owners and Admins
            only.
          </p>
        )}
        {message === null ? null : (
          <AccessMessage failed={message.failed}>{message.text}</AccessMessage>
        )}
      </section>
    </div>
  )
}
