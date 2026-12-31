import {
  Fragment,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { Link, useSearchParams } from 'react-router'
import {
  createOwnerApiClient,
  OwnerApiError,
  type OIDCConnection,
} from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  isAdministrativeRole,
  type RoleAssignment,
  type RoleChoice,
  type AssignmentScope,
  type HumanRole,
} from '../../auth-client'
import { DocumentationLink } from '../../components/documentation-link'
import { connectorGuideHrefs } from '../../lib/runbook-links'
import { useFragmentScroll } from '../../lib/use-fragment-scroll'
import {
  Badge,
  Button,
  Input,
  NativeSelect,
  NativeSelectOption,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from '@m7kni/ui'
import {
  ConfirmWithBlastRadius,
  DataEmptyState,
  DataLoadingState,
  ErrorState,
  FilterBar,
  PageHeader,
  PermissionState,
  Table,
  Timestamp,
  type TableSort,
} from '../../components'
import { UnsavedQuery } from '../../components/unsaved-changes'
import {
  accessQueriesFromSearchParams,
  accessQueriesToSearchParams,
  createAccessApiClient,
  isAssignableRole,
  editAssignments,
  type AccessUser,
  type LifecycleMutation,
  type AccessUserPage,
  type CustomRole,
  type CustomRoleCatalogue,
  type UserListQuery,
  type UserSort,
} from './access-api'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { APITokensPanel } from '../api-tokens/APITokensPanel'
import { AdmissionPanel } from './AdmissionPanel'
import { AssignUserPanel } from './AssignUserPanel'
import { SCIMPanel } from './SCIMPanel'
import { CustomRolesPanel } from './CustomRolesPanel'
import { ReleaseGainsPanel } from './ReleaseGainsPanel'
import {
  DeviceGroupScopeDialog,
  ScopeFields,
  deviceGroupScopeLabel,
  fleetScope,
} from './DeviceGroupScopeDialog'
import {
  AccessDetails,
  AccessFact,
  AccessField,
  AccessMessage,
  AccessSection,
  accessActionsClassName,
  accessCopyClassName,
  userStatus,
} from './access-presentation'

type LoadState = 'loading' | 'ready' | 'partial' | 'failed'
type MutationState = 'idle' | 'submitting' | 'succeeded' | 'failed'
export type AccessTab =
  'people' | 'roles' | 'release-gains' | 'api-tokens' | 'authentication'

/** The Settings tab that hosts a subset of the Access sections. */
export type AccessSettingsSection =
  'people-and-roles' | 'authentication' | 'api-tokens'

const sectionAccessTabs: Readonly<
  Record<
    AccessSettingsSection,
    readonly {
      readonly id: AccessTab
      readonly label: string
    }[]
  >
> = {
  'people-and-roles': [
    { id: 'people', label: 'People' },
    { id: 'roles', label: 'Roles' },
  ],
  authentication: [{ id: 'authentication', label: 'Authentication' }],
  'api-tokens': [{ id: 'api-tokens', label: 'API tokens' }],
}

const accessSectionLabels: Readonly<Record<AccessSettingsSection, string>> = {
  'people-and-roles': 'People and roles',
  authentication: 'Authentication',
  'api-tokens': 'API tokens',
}

// What the header no longer says in its one subtitle line, behind About.
const accessSectionAbout: Readonly<Record<AccessSettingsSection, string>> = {
  'people-and-roles':
    'People appear here when they are assigned, provisioned or first admitted.',
  authentication:
    'The identity-provider connection is set by the deployment; admission is managed here.',
  'api-tokens': 'Delegated agents use these tokens as well as automation.',
}

const accessSectionDescriptions: Readonly<
  Record<AccessSettingsSection, string>
> = {
  'people-and-roles':
    'Who can reach this control plane and the roles each person holds.',
  authentication: 'Your organisation’s sign-in and directory provisioning.',
  'api-tokens': 'Tokens that let automation call this control plane.',
}

/** An Access read the page issues on load. */
export type AccessRead = 'users' | 'oidc'

/**
 * The reads each Settings section renders, and nothing more: People and roles
 * shows people and roles (from the people read), Authentication shows the
 * single sign-on connection, and API tokens reads its own panel.
 */
export const accessSectionReads: Readonly<
  Record<AccessSettingsSection, readonly AccessRead[]>
> = {
  'people-and-roles': ['users'],
  authentication: ['oidc'],
  'api-tokens': [],
}

// Pre-authorised enrolments moved to Devices > Enrolment > Pre-authorisations;
// the router sends the old `?tab=authorisations` links there.
export function accessTabs(
  section: AccessSettingsSection = 'people-and-roles',
  options?: { readonly includeReleaseGains?: boolean },
): readonly { readonly id: AccessTab; readonly label: string }[] {
  const base = sectionAccessTabs[section]
  if (section === 'people-and-roles' && options?.includeReleaseGains) {
    return [...base, { id: 'release-gains', label: 'Release gains' }]
  }
  return base
}

/** The reads this section issues on load. */
export function accessReadsFor(
  section: AccessSettingsSection,
): ReadonlySet<AccessRead> {
  return new Set(accessSectionReads[section])
}

export function accessTabFromSearchParams(
  parameters: URLSearchParams,
  section: AccessSettingsSection = 'people-and-roles',
  options?: { readonly includeReleaseGains?: boolean },
): AccessTab {
  const tabs = accessTabs(section, options)
  const candidate = parameters.get('tab')
  return tabs.find((tab) => tab.id === candidate)?.id ?? tabs[0]!.id
}

function accessQueryParameters(
  queries: Parameters<typeof accessQueriesToSearchParams>[0],
  tab: AccessTab,
) {
  const next = accessQueriesToSearchParams(queries)
  next.set('tab', tab)
  return next
}

export function accessDataQueryKey(parameters: URLSearchParams): string {
  const dataParameters = new URLSearchParams(parameters)
  // Tab and token activity navigation only select local panels. Reloading
  // Access when those controls settle can discard a newly issued receipt.
  dataParameters.delete('tab')
  dataParameters.delete('view')
  return dataParameters.toString()
}

const accessApi = createAccessApiClient()
const ownerApi = createOwnerApiClient()

type CustomRolesView = {
  readonly items: readonly CustomRole[]
  readonly assignable: readonly CustomRole[]
  readonly grantable?: readonly string[]
  readonly prerequisites?: CustomRoleCatalogue['prerequisites']
}

/** The role-aware access console. Server capabilities remain the authority. */
export function AccessPage({
  section = 'people-and-roles',
}: {
  readonly section?: AccessSettingsSection
} = {}) {
  const {
    hasCapability,
    hasFleetCapability,
    ownerAuthority,
    administrativeAuthority,
    deviceGroupScoped,
    sessionIdentity,
  } = useCapabilities()
  const canMutate =
    administrativeAuthority && hasFleetCapability('access.mutate')
  const canManageIdentity =
    administrativeAuthority && hasFleetCapability('identity.manage')
  const canReviewReleaseGains =
    section === 'people-and-roles' &&
    administrativeAuthority &&
    !deviceGroupScoped
  const canReadCustomRoles =
    (section === 'people-and-roles' ||
      (section === 'authentication' && canManageIdentity)) &&
    hasFleetCapability('access.read')
  const [rolesAttempt, setRolesAttempt] = useState(0)
  const [rolesResult, setRolesResult] = useState<{
    identity: object
    attempt: number
    authoring: boolean
    view: CustomRolesView | null
  } | null>(null)
  const rolesView =
    canReadCustomRoles &&
    rolesResult?.attempt === rolesAttempt &&
    rolesResult.identity === sessionIdentity &&
    rolesResult.authoring === canMutate
      ? rolesResult.view
      : undefined
  const reloadCustomRoles = () => setRolesAttempt((attempt) => attempt + 1)
  useEffect(() => {
    if (!canReadCustomRoles) return
    let live = true
    const finish = (view: CustomRolesView | null) => {
      if (live)
        setRolesResult({
          identity: sessionIdentity,
          attempt: rolesAttempt,
          authoring: canMutate,
          view,
        })
    }
    const read = canMutate
      ? accessApi
          .listCustomRoleCatalogue()
          .then((catalogue) => ({ ...catalogue, assignable: catalogue.items }))
      : accessApi.listCustomRoles().then((items) => ({
          items,
          assignable: items.filter((item) => item.assignableByMe),
        }))
    void read.then(finish, () => finish(null))
    return () => {
      live = false
    }
  }, [canMutate, canReadCustomRoles, sessionIdentity, rolesAttempt])
  const sectionReads = accessReadsFor(section)
  const [users, setUsers] = useState<AccessUserPage | null>(null)
  const [oidc, setOIDC] = useState<OIDCConnection | null | undefined>(undefined)
  const [readState, setReadState] = useState<LoadState>('loading')
  const [error, setError] = useState<string | null>(null)
  const [loadPartialMessage, setLoadPartialMessage] = useState<string | null>(
    null,
  )
  const [usersPartialMessage, setUsersPartialMessage] = useState<string | null>(
    null,
  )
  const [urlParameters, setURLParameters] = useSearchParams()
  // Keep the live draft independent of router navigation acknowledgements.
  // An older URL update must never overwrite characters typed since it began.
  const [parameters, setParameters] = useState(urlParameters)
  const writtenURL = useRef<string | null>(null)
  const urlWriter = useRef(setURLParameters)
  useLayoutEffect(() => {
    urlWriter.current = setURLParameters
  }, [setURLParameters])
  const urlKey = urlParameters.toString()
  const [settledQueryKey, setSettledQueryKey] = useState(() =>
    accessDataQueryKey(urlParameters),
  )
  useEffect(() => {
    const acknowledged = writtenURL.current === urlKey
    writtenURL.current = null
    if (acknowledged) return
    setParameters(new URLSearchParams(urlKey))
  }, [urlKey])
  useEffect(() => {
    const timer = window.setTimeout(() => {
      setSettledQueryKey(accessDataQueryKey(parameters))
      const next = parameters.toString()
      if (next === urlKey) return
      writtenURL.current = next
      urlWriter.current(parameters)
    }, 150)
    return () => window.clearTimeout(timer)
  }, [parameters, urlKey])
  const queryKey = useMemo(() => accessDataQueryKey(parameters), [parameters])
  const currentQueryKey = useRef(queryKey)
  useLayoutEffect(() => {
    currentQueryKey.current = queryKey
  }, [queryKey])
  const [usersPageQueryKey, setUsersPageQueryKey] = useState<string | null>(
    null,
  )
  const [refreshing, setRefreshing] = useState(false)
  const [usersPaginating, setUsersPaginating] = useState(false)
  const usersPaginationEnabled =
    !refreshing &&
    !usersPaginating &&
    settledQueryKey === queryKey &&
    usersPageQueryKey === queryKey
  const queries = useMemo(
    () => accessQueriesFromSearchParams(new URLSearchParams(queryKey)),
    [queryKey],
  )
  const userQuery = queries.users
  const loadRequestGuard = useRef(createAccessListRequestGuard())
  const usersRequestGuard = useRef(createAccessListRequestGuard())
  const loadRef = useRef<typeof load | null>(null)
  // Publish only committed callbacks and query identities. An abandoned render
  // must not change which query a pending response or mutation refresh observes.
  useLayoutEffect(() => {
    loadRef.current = load
  })

  const reloadUsers = useCallback(() => {
    const currentLoad = loadRef.current
    return currentLoad ? currentLoad(true, true) : Promise.resolve(false)
  }, [])

  useEffect(() => {
    if (hasCapability('access.read', 'fleet') && settledQueryKey === queryKey)
      void loadRef.current?.(true)
    const loadGuard = loadRequestGuard.current
    const usersGuard = usersRequestGuard.current
    return () => {
      loadGuard.begin()
      usersGuard.begin()
    }
  }, [hasCapability, settledQueryKey, queryKey])

  async function load(
    preserveCurrent = false,
    requireUsersOnly = false,
  ): Promise<boolean> {
    if (!hasCapability('access.read', 'fleet')) return false
    const retainExisting =
      preserveCurrent && (users !== null || oidc !== undefined)
    const loadRequest = loadRequestGuard.current.begin()
    setRefreshing(true)
    setUsersPaginating(false)
    const usersRequest = usersRequestGuard.current.begin()
    if (!retainExisting) setReadState('loading')
    setError(null)
    setLoadPartialMessage(null)
    setUsersPartialMessage(null)
    if (!retainExisting) {
      setUsers(null)
      setOIDC(undefined)
    }
    // Read only what this section renders; a skipped read settles as nothing.
    const reads = sectionReads
    const skipped = Promise.resolve(null)
    const userRead = reads.has('users') ? accessApi.listUsers(userQuery) : null
    // Publish current row policy as soon as its read settles. Lifecycle feedback
    // must not wait for an unrelated panel, even when that panel is still pending.
    const usersRefreshed =
      userRead === null
        ? Promise.resolve(false)
        : Promise.allSettled([userRead]).then(([userPage]) => {
            if (
              currentQueryKey.current !== queryKey ||
              !loadRequestGuard.current.isCurrent(loadRequest) ||
              !usersRequestGuard.current.isCurrent(usersRequest)
            )
              return false
            if (userPage.status !== 'fulfilled') return false
            setUsers(userPage.value)
            setUsersPageQueryKey(queryKey)
            return true
          })
    const completeRefresh = async (): Promise<boolean> => {
      try {
        const [userPage, oidcView] = await Promise.allSettled([
          userRead ?? skipped,
          reads.has('oidc') ? ownerApi.getOIDCConnection() : skipped,
        ])
        if (
          currentQueryKey.current !== queryKey ||
          !loadRequestGuard.current.isCurrent(loadRequest) ||
          !usersRequestGuard.current.isCurrent(usersRequest)
        )
          return false
        const failures = [userPage, oidcView].flatMap((result) =>
          result.status === 'rejected' ? [readErrorMessage(result.reason)] : [],
        )
        if (userPage.status === 'fulfilled' && userPage.value !== null) {
          setUsers(userPage.value)
          setUsersPageQueryKey(queryKey)
        }
        if (oidcView.status === 'fulfilled' && oidcView.value !== null)
          setOIDC(oidcView.value.connection)
        if (reads.size > 0 && failures.length === reads.size) {
          if (retainExisting) {
            setReadState('partial')
            setLoadPartialMessage(
              `Access information could not be refreshed. ${failures[0]} The previously loaded sections remain available; retry when ready.`,
            )
          } else {
            setReadState('failed')
            setError(failures[0])
          }
        } else if (failures.length > 0) {
          setReadState('partial')
          setLoadPartialMessage(
            `Some access information could not be loaded. ${failures[0]} The sections that did load remain available; retry when ready.`,
          )
        } else {
          setReadState('ready')
        }
        return failures.length === 0
      } catch (loadError) {
        if (
          currentQueryKey.current !== queryKey ||
          !loadRequestGuard.current.isCurrent(loadRequest)
        )
          return false
        if (retainExisting) {
          setReadState('partial')
          setLoadPartialMessage(
            `Access information could not be refreshed. ${readErrorMessage(loadError)} The previously loaded sections remain available; retry when ready.`,
          )
        } else {
          setReadState('failed')
          setError(readErrorMessage(loadError))
        }
        return false
      } finally {
        if (loadRequestGuard.current.isCurrent(loadRequest))
          setRefreshing(false)
      }
    }
    const allRefreshed = completeRefresh()
    return requireUsersOnly ? usersRefreshed : allRefreshed
  }

  async function loadMoreUsers() {
    if (!usersPaginationEnabled || users?.nextCursor === null || users === null)
      return
    const request = usersRequestGuard.current.begin()
    setUsersPaginating(true)
    try {
      const next = await accessApi.listUsers({
        ...userQuery,
        cursor: users.nextCursor,
      })
      if (
        currentQueryKey.current !== queryKey ||
        !usersRequestGuard.current.isCurrent(request)
      )
        return
      setUsers({
        items: [...users.items, ...next.items],
        nextCursor: next.nextCursor,
        roleCapabilities: next.roleCapabilities,
      })
      setUsersPartialMessage(null)
    } catch (loadError) {
      if (
        currentQueryKey.current !== queryKey ||
        !usersRequestGuard.current.isCurrent(request)
      )
        return
      setUsersPartialMessage(
        `More people could not be loaded. ${readErrorMessage(loadError)} The loaded people remain available; retry when ready.`,
      )
    } finally {
      if (usersRequestGuard.current.isCurrent(request))
        setUsersPaginating(false)
    }
  }

  // Only the selected tab is mounted, so switching tabs loses its drawers.
  const tabIdentity = useCallback(
    (query: URLSearchParams) => {
      const tab = accessTabFromSearchParams(query, section, {
        includeReleaseGains: canReviewReleaseGains,
      })
      return tab === 'api-tokens' && query.get('view') === 'activity'
        ? 'api-token-activity'
        : tab
    },
    [section, canReviewReleaseGains],
  )

  const loading = readState === 'loading'
  const ready = readState === 'ready' || readState === 'partial'
  useFragmentScroll({ enabled: section === 'authentication', pending: loading })

  if (!hasCapability('access.read', 'fleet')) {
    return <PermissionState capability="access.read" />
  }

  const selectedTab = accessTabFromSearchParams(parameters, section, {
    includeReleaseGains: canReviewReleaseGains,
  })
  const setTab = (tab: AccessTab) => {
    const next = new URLSearchParams(parameters)
    next.set('tab', tab)
    setParameters(next)
    const serialized = next.toString()
    if (serialized !== urlKey) {
      writtenURL.current = serialized
      urlWriter.current(next)
    }
  }
  const tabs = accessTabs(section, {
    includeReleaseGains: canReviewReleaseGains,
  })
  const tabContent = (tab: AccessTab) => {
    if (tab === 'people')
      return users === null ? (
        <AccessUnavailablePanel title="People unavailable" />
      ) : (
        <UsersPanel
          assignment={
            <AssignUserPanel
              canAssign={canMutate}
              ownerAuthority={ownerAuthority}
              api={accessApi}
              onAssigned={reloadUsers}
            />
          }
          users={users}
          paginationEnabled={usersPaginationEnabled}
          staleFilters={
            usersPageQueryKey !== queryKey && usersPageQueryKey !== null
              ? accessFilterDescription(
                  accessQueriesFromSearchParams(
                    new URLSearchParams(usersPageQueryKey),
                  ).users,
                )
              : undefined
          }
          query={userQuery}
          onQueryChange={(next) =>
            setParameters(accessQueryParameters({ users: next }, selectedTab))
          }
          onLoadMore={() => void loadMoreUsers()}
          canMutate={canMutate}
          ownerAuthority={ownerAuthority}
          customRoles={rolesView?.assignable}
          catalogue={rolesView?.items}
          api={accessApi}
          canReadGroups={hasFleetCapability('device-groups.read')}
          onChanged={reloadUsers}
        />
      )
    if (tab === 'roles')
      return users === null ? (
        <AccessUnavailablePanel title="Built-in roles unavailable" />
      ) : (
        <RolesPanel roleCapabilities={users.roleCapabilities} />
      )
    if (tab === 'release-gains') return null
    if (tab === 'api-tokens')
      return (
        <APITokensPanel
          showActivity={urlParameters.get('view') === 'activity'}
          onShowActivity={(open) => {
            const next = new URLSearchParams(urlParameters)
            if (open) next.set('view', 'activity')
            else next.delete('view')
            urlWriter.current(next)
          }}
        />
      )
    return (
      <section
        className="grid min-w-0 grid-cols-[repeat(auto-fit,minmax(min(100%,28rem),1fr))] items-start gap-4"
        aria-label="Authentication configuration"
      >
        <div id="identity-sign-in" className="min-w-0">
          {oidc === undefined ? (
            <AccessUnavailablePanel title="Single sign-on unavailable" />
          ) : (
            <OIDCPanel connection={oidc} />
          )}
        </div>
        <div id="identity-admission" className="min-w-0">
          <AdmissionPanel canMutate={canMutate} api={accessApi} />
        </div>
      </section>
    )
  }
  const panelBody = (tabId: AccessTab) => (
    <div className="flex min-w-0 flex-col gap-4">
      {tabId !== selectedTab ? null : (
        <>
          <UnsavedQuery value={tabIdentity}>
            {tabId === 'release-gains' && canReviewReleaseGains ? (
              <ReleaseGainsPanel api={accessApi} people={users?.items ?? []} />
            ) : null}
            {tabId === 'roles' && canReadCustomRoles ? (
              <CustomRolesPanel
                roles={rolesView === null ? null : rolesView?.items}
                authoring={
                  canMutate
                    ? {
                        api: accessApi,
                        grantable: rolesView?.grantable ?? [],
                        prerequisites: rolesView?.prerequisites ?? {},
                      }
                    : undefined
                }
                onReload={reloadCustomRoles}
                capabilityLabel={capabilityLabel}
              />
            ) : null}
            {tabId !== 'release-gains' && readState === 'failed' ? (
              <ErrorState
                message={
                  (tabId === 'roles' && canReadCustomRoles
                    ? 'Built-in roles could not be loaded'
                    : 'Unable to load this view') +
                  '. ' +
                  (error ?? 'Access information could not be loaded.')
                }
                action={
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => void load()}
                  >
                    Try again
                  </Button>
                }
              />
            ) : null}
            {tabId !== 'release-gains' && loading ? (
              <DataLoadingState label="Loading access information" />
            ) : null}
            {tabId !== 'release-gains' && ready ? tabContent(tabId) : null}
            {tabId === 'authentication' && canManageIdentity ? (
              <div id="identity-provisioning" className="min-w-0">
                <SCIMPanel customRoles={rolesView?.assignable ?? []} />
              </div>
            ) : null}
            {loadPartialMessage !== null && ready ? (
              <ErrorState
                message={
                  'Access information is partial' + '. ' + loadPartialMessage
                }
                action={
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => void load(true)}
                  >
                    Try again
                  </Button>
                }
              />
            ) : null}
            {usersPartialMessage !== null && ready ? (
              <ErrorState
                message={'People list is partial' + '. ' + usersPartialMessage}
                action={
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => void loadMoreUsers()}
                  >
                    Try again
                  </Button>
                }
              />
            ) : null}
          </UnsavedQuery>
        </>
      )}
    </div>
  )
  return (
    <div className="flex min-w-0 flex-col gap-4" data-access-page="">
      <PageHeader
        eyebrow="Settings"
        title={accessSectionLabels[section]}
        description={accessSectionDescriptions[section]}
        about={<p>{accessSectionAbout[section]}</p>}
      />
      {section === 'authentication' && (ready || canManageIdentity) && (
        <nav
          aria-label="Authentication tasks"
          className="flex flex-wrap gap-x-4 gap-y-2"
        >
          {ready && (
            <>
              <Link className="ui-inline-link" to="#identity-sign-in">
                Single sign-on
              </Link>
              <Link className="ui-inline-link" to="#identity-admission">
                Who may sign in
              </Link>
            </>
          )}
          {canManageIdentity && (
            <Link className="ui-inline-link" to="#identity-provisioning">
              Directory provisioning
            </Link>
          )}
        </nav>
      )}
      {tabs.length === 1 ? (
        <section
          id={`access-panel-${selectedTab}`}
          aria-label={accessSectionLabels[section]}
          className="min-w-0"
        >
          {panelBody(selectedTab)}
        </section>
      ) : (
        <Tabs
          value={selectedTab}
          onValueChange={(value) => setTab(value as AccessTab)}
          className="min-w-0 gap-4"
        >
          <TabsList
            variant="line"
            aria-label="Access sections"
            activateOnFocus
            className="w-full max-w-full justify-start overflow-x-auto border-b border-border"
          >
            {tabs.map((tab) => (
              <TabsTrigger
                key={tab.id}
                id={`access-tab-${tab.id}`}
                value={tab.id}
                className="flex-none px-3 text-ink-soft"
              >
                {tab.label}
              </TabsTrigger>
            ))}
          </TabsList>
          {tabs.map((tab) => (
            <TabsContent
              key={tab.id}
              id={`access-panel-${tab.id}`}
              value={tab.id}
              keepMounted
              className="min-w-0"
            >
              {panelBody(tab.id)}
            </TabsContent>
          ))}
        </Tabs>
      )}
    </div>
  )
}

// Labels describe the keys served by Access, never a client-side grant catalogue.
// Unknown keys remain visible using the same word-separated fallback.
export function capabilityLabel(capability: string): string {
  const words = (value: string) => value.replace(/[._:-]+/g, ' ')
  const title = (value: string) => {
    const text = words(value)
    return text.charAt(0).toUpperCase() + text.slice(1)
  }
  const parts = capability.split(/[.:]/)
  const action = parts.at(-1) ?? ''
  const verbs: Record<string, string> = {
    read: 'View',
    mutate: 'Manage',
    manage: 'Manage',
    export: 'Export',
    redact: 'Redact',
    approve: 'Approve',
    revoke: 'Revoke',
    create: 'Create',
    cancel: 'Cancel',
    activate: 'Activate',
    run: 'Run',
    plan: 'Plan',
    apply: 'Apply',
  }
  if (parts.length > 1 && verbs[action]) {
    const subject = words(parts.slice(0, -1).join(' ')).replace(
      /\bsbom\b/g,
      'SBOM',
    )
    return `${verbs[action]} ${subject}`
  }
  return parts.map(title).join(': ')
}

export function RolesPanel({
  roleCapabilities,
}: {
  readonly roleCapabilities: AccessUserPage['roleCapabilities']
}) {
  const capabilities = [
    ...new Set(roleCapabilities.flatMap((set) => set.capabilities)),
  ]
  const rows = capabilities.map((capability) => ({ capability }))
  const columns = [
    {
      key: 'capability',
      header: 'Capability',
      primary: true,
      render: (row: { capability: string }) => capabilityLabel(row.capability),
    },
    ...roleCapabilities.map((set) => ({
      key: set.role,
      header: roleLabel(set.role),
      render: (row: { capability: string }) =>
        set.capabilities.includes(row.capability) ? 'Granted' : 'Not granted',
    })),
  ]
  return (
    <AccessSection title="Roles">
      <p className={accessCopyClassName}>
        Capabilities granted by the server for each role. Role definitions are
        read-only.
      </p>
      <Table<Record<string, string> & { capability: string }>
        caption="Role capabilities"
        columns={columns}
        rows={rows}
        rowKey={(row) => row.capability}
        stickyHeader
        layout="cards"
      />
    </AccessSection>
  )
}

function AccessUnavailablePanel({ title }: { readonly title: string }) {
  return (
    <AccessSection title={title}>
      <p className={accessCopyClassName}>
        This section could not be loaded. The available access information
        remains visible; retry when ready.
      </p>
    </AccessSection>
  )
}

export function createAccessListRequestGuard() {
  let current = 0
  return {
    begin: () => ++current,
    isCurrent: (request: number) => request === current,
  }
}

export async function reloadCurrentAccessQuery(
  load: (preserveCurrent?: boolean) => Promise<boolean>,
): Promise<boolean> {
  return load(true)
}

function accessFilterDescription(query: UserListQuery): string {
  const filters = [
    query.search ? `search “${query.search}”` : 'all identifiers',
    query.role ? `${roleLabel(query.role)} role` : 'all roles',
  ]
  if (query.state) filters.push(query.state)
  filters.push(`${query.sort ?? 'createdAt'} ${query.direction ?? 'desc'}`)
  return filters.join(', ')
}

const noCustomRoles: readonly CustomRole[] = []

export function UsersPanel({
  assignment,
  users,
  paginationEnabled,
  staleFilters,
  query,
  onQueryChange,
  onLoadMore,
  canMutate,
  ownerAuthority = false,
  customRoles = noCustomRoles,
  catalogue = customRoles,
  api,
  canReadGroups = false,
  onChanged,
}: {
  readonly assignment?: ReactNode
  readonly users: AccessUserPage
  readonly staleFilters?: string
  readonly paginationEnabled: boolean
  readonly query: UserListQuery
  readonly onQueryChange: (query: UserListQuery) => void
  readonly onLoadMore: () => void
  readonly canMutate: boolean
  readonly ownerAuthority?: boolean
  readonly catalogue?: readonly CustomRole[]
  // The assignable subset is separate from names visible to a reader.
  readonly customRoles?: readonly CustomRole[] | undefined
  readonly api: Pick<
    ReturnType<typeof createAccessApiClient>,
    'changeLifecycle' | 'setAssignments'
  >
  readonly canReadGroups?: boolean
  readonly onChanged: () => Promise<boolean>
}) {
  const [mutationState, setMutationState] = useState<MutationState>('idle')
  const [mutationMessage, setMutationMessage] = useState<string | null>(null)
  const [scopeEdit, setScopeEdit] = useState<{
    user: AccessUser
    assignment: RoleAssignment
  } | null>(null)
  const [scopeDialogError, setScopeDialogError] = useState<string | null>(null)
  // A refusal invalidates that exact page, not a later successful policy read.
  const [unavailablePolicyPage, setUnavailablePolicyPage] =
    useState<AccessUserPage | null>(null)
  const policyUnavailable =
    staleFilters !== undefined || unavailablePolicyPage === users
  const displayedMutationMessage =
    unavailablePolicyPage !== null && unavailablePolicyPage !== users
      ? null
      : mutationMessage
  const [pending, setPending] = useState<
    | { readonly userId: string; readonly action: 'remove' }
    | {
        readonly userId: string
        readonly action: 'change-role'
        readonly version: string
        readonly assignmentId?: string
        readonly choice?: RoleChoice
      }
    | null
  >(null)
  const saveDeviceGroupScope = useCallback(
    async (user: AccessUser, scope: AssignmentScope) => {
      const current = users.items.find((item) => item.id === user.id)
      const assignment = current?.assignments.find(
        (a) => a.id === scopeEdit?.assignment.id,
      )
      if (
        !current ||
        !canMutate ||
        (!ownerAuthority && holdsOwner(current)) ||
        policyUnavailable ||
        mutationState === 'submitting' ||
        !assignment ||
        current.version !== user.version ||
        !canReadGroups ||
        !canEditScope(current, assignment)
      ) {
        setScopeEdit(null)
        setMutationMessage(
          'This action is no longer permitted. Refresh the people list before continuing.',
        )
        return
      }
      setMutationState('submitting')
      setMutationMessage(null)
      setScopeDialogError(null)
      try {
        await api.setAssignments(
          user.id,
          user.version,
          editAssignments(
            current,
            assignment.id,
            assignment.customRoleId !== undefined
              ? { customRoleId: assignment.customRoleId, scope }
              : { role: assignment.role, scope },
          ),
        )
        const refreshed = await onChanged().catch(() => false)
        setScopeEdit(null)
        setMutationState('succeeded')
        setUnavailablePolicyPage(refreshed ? null : users)
        setMutationMessage(
          refreshed
            ? 'Device-group scope updated and audited.'
            : 'The device-group scope was updated, but the refreshed people list is unavailable.',
        )
      } catch (error) {
        setMutationState('failed')
        const message = mutationErrorMessage(
          error,
          'update this device-group scope',
        )
        setScopeDialogError(message)
        if (
          error instanceof ConsoleAPIError &&
          error.cause.kind === 'http-status' &&
          (error.cause.status === 403 || error.cause.status === 409)
        ) {
          setUnavailablePolicyPage(users)
          const refreshed = await onChanged().catch(() => false)
          setUnavailablePolicyPage(refreshed ? null : users)
          setScopeEdit(null)
          setMutationMessage(
            refreshed
              ? 'The server refused this scope change. The current people list has been refreshed.'
              : 'The server refused this scope change. Controls remain unavailable because refresh failed.',
          )
        }
      }
    },
    [
      api,
      canMutate,
      ownerAuthority,
      canReadGroups,
      mutationState,
      onChanged,
      policyUnavailable,
      scopeEdit,
      users,
    ],
  )
  const mutate = useCallback(
    async (
      user: AccessUser,
      input:
        | LifecycleMutation
        | Extract<NonNullable<typeof pending>, { action: 'change-role' }>,
    ) => {
      const current = users.items.find((item) => item.id === user.id)
      if (
        !current ||
        !canMutate ||
        (!ownerAuthority &&
          (holdsOwner(current) ||
            (input.action === 'change-role' &&
              input.choice?.role &&
              !isAssignableRole(input.choice.role)))) ||
        policyUnavailable ||
        mutationState === 'submitting' ||
        (input.action === 'change-role'
          ? !canEditRole(current) ||
            current.version !== input.version ||
            (input.assignmentId !== undefined &&
              !current.assignments.some((a) => a.id === input.assignmentId)) ||
            (!input.choice
              ? !input.assignmentId || current.assignments.length < 2
              : input.choice.role
                ? !current.lifecycle.changeRoleOptions.includes(
                    input.choice.role,
                  )
                : !offersCustomRoles(current, customRoles) ||
                  !customRoles.some(
                    ({ id }) => id === input.choice?.customRoleId,
                  ))
          : !current.lifecycle[input.action].allowed)
      ) {
        setPending(null)
        setMutationMessage(
          'This action is no longer permitted. Refresh the people list before continuing.',
        )
        return
      }
      setMutationState('submitting')
      setMutationMessage(null)
      try {
        if (input.action === 'change-role') {
          await api.setAssignments(
            user.id,
            input.version,
            editAssignments(current, input.assignmentId, input.choice),
          )
        } else await api.changeLifecycle(user.id, input)
        const refreshed = await onChanged().catch(() => false)
        // The server confirmed the mutation; a subsequent read cannot undo it.
        setMutationState('succeeded')
        setUnavailablePolicyPage(refreshed ? null : users)
        setMutationMessage(
          refreshed
            ? 'Access lifecycle updated and audited.'
            : 'The lifecycle action succeeded, but the refreshed people list is unavailable.',
        )
      } catch (error) {
        setMutationState('failed')
        setMutationMessage(mutationErrorMessage(error, 'update this person'))
        if (
          error instanceof ConsoleAPIError &&
          error.cause.kind === 'http-status' &&
          (error.cause.status === 403 || error.cause.status === 409)
        ) {
          setPending(null)
          setUnavailablePolicyPage(users)
          const refreshed = await onChanged().catch(() => false)
          setUnavailablePolicyPage(refreshed ? null : users)
          setMutationMessage(
            refreshed
              ? 'The server refused this action. The current lifecycle policy has been refreshed.'
              : 'The server refused this action. Lifecycle controls remain unavailable because policy refresh failed.',
          )
        }
      }
    },
    [
      api,
      onChanged,
      users,
      canMutate,
      ownerAuthority,
      customRoles,
      policyUnavailable,
      mutationState,
    ],
  )
  const columns = useMemo(
    () =>
      [
        {
          key: 'displayName',
          header: 'Name',
          primary: true,
          render: (user: AccessUser) =>
            renderPersonField(
              user.displayName,
              user.ssoProfile?.name,
              'Name unavailable',
            ),
        },
        {
          key: 'email',
          header: 'Email',
          render: (user: AccessUser) => (
            <div className="ui-long-value">
              {user.pendingEmail === undefined ? (
                renderPersonField(
                  user.email,
                  user.ssoProfile?.email,
                  'Email unavailable',
                )
              ) : (
                <>
                  <div>{user.pendingEmail}</div>
                  <div className="text-sm text-ink-muted">
                    Pending verified sign-in
                  </div>
                </>
              )}
            </div>
          ),
        },
        {
          key: 'lastSignInMethod',
          header: 'Last sign-in method',
          render: (user: AccessUser) =>
            user.lastSignInMethod === null
              ? 'Sign-in method unavailable'
              : signInMethodLabel(user.lastSignInMethod),
        },
        {
          key: 'lastSignInAt',
          header: 'Last sign-in',
          render: (user: AccessUser) =>
            user.lastSignInAt === null ? (
              'Sign-in unavailable'
            ) : (
              <Timestamp
                value={{ kind: 'rfc3339', value: user.lastSignInAt }}
              />
            ),
        },
        {
          key: 'role',
          header: 'Role',
          render: (user: AccessUser) =>
            user.assignments.length
              ? user.assignments.map((a) => (
                  <div key={a.id}>{choiceLabel(a, catalogue, user)}</div>
                ))
              : 'No role',
        },
        {
          key: 'roleSource',
          header: 'Role source',
          render: (user: AccessUser) =>
            user.assignments.map((a) => (
              <div key={a.id}>{roleSourceLabel(a.source)}</div>
            )),
        },
        {
          key: 'deviceGroupScope',
          header: 'Scope',
          render: (user: AccessUser) =>
            user.assignments.length
              ? user.assignments.map((a) => (
                  <div key={a.id}>
                    {user.assignments.length > 1
                      ? `${choiceLabel(a, catalogue, user)}: `
                      : ''}
                    {deviceGroupScopeLabel(a.scope, user.deviceGroupScope)}
                  </div>
                ))
              : 'No assignment',
        },
        {
          key: 'state',
          header: 'State',
          render: (user: AccessUser) =>
            user.removedAt !== null ? (
              <Badge variant="secondary">Removed</Badge>
            ) : (
              <Badge
                variant={user.state === 'active' ? 'default' : 'secondary'}
              >
                {userStatus(user.state).note}
              </Badge>
            ),
        },
        {
          key: 'createdAt',
          header: 'Created',
          sortKey: 'createdAt',
          initialDirection: 'descending',
          render: (user: AccessUser) => (
            <Timestamp value={{ kind: 'rfc3339', value: user.createdAt }} />
          ),
        },
        {
          key: 'disabledAt',
          header: 'Disabled',
          render: (user: AccessUser) =>
            user.disabledAt === null ? (
              '—'
            ) : (
              <Timestamp value={{ kind: 'rfc3339', value: user.disabledAt }} />
            ),
        },
        ...(canMutate
          ? [
              {
                key: 'id' as const,
                header: 'Actions',
                render: (user: AccessUser) =>
                  !ownerAuthority && holdsOwner(user) ? (
                    'Only an Owner can change this person.'
                  ) : (
                    <div className={accessActionsClassName}>
                      {[
                        ...user.assignments,
                        ...(user.assignments.length && !canEditRole(user)
                          ? []
                          : [undefined]),
                      ].map((a) => {
                        const adding = !a && user.assignments.length > 0
                        const currentLabel = a
                          ? choiceLabel(a, catalogue, user)
                          : adding
                            ? 'Add role'
                            : 'No role'
                        const person =
                          user.displayName ?? user.email ?? 'this person'
                        const selected = a?.customRoleId
                          ? customRoleOptionValue(a.customRoleId)
                          : (a?.role ?? '')
                        return (
                          <div
                            key={a?.id ?? 'add'}
                            className={accessActionsClassName}
                          >
                            <NativeSelect
                              aria-label={
                                adding
                                  ? `Add assignment for ${person}`
                                  : user.assignments.length > 1
                                    ? `Change ${currentLabel} for ${person}`
                                    : `Role for ${person}`
                              }
                              aria-describedby={`owner-policy-${user.id}`}
                              disabled={
                                mutationState === 'submitting' ||
                                policyUnavailable ||
                                !canEditRole(user)
                              }
                              value={selected}
                              onChange={(event) => {
                                const customRole = customRoles.find(
                                  ({ id }) =>
                                    event.target.value ===
                                    customRoleOptionValue(id),
                                )
                                const role = event.target.value as HumanRole
                                const scope =
                                  a?.scope ??
                                  (adding && canReadGroups
                                    ? {
                                        kind: 'groups' as const,
                                        deviceGroupIds: [],
                                      }
                                    : fleetScope)
                                setPending({
                                  userId: user.id,
                                  action: 'change-role',
                                  version: user.version,
                                  assignmentId: a?.id,
                                  choice: customRole
                                    ? { customRoleId: customRole.id, scope }
                                    : {
                                        role,
                                        scope: isAdministrativeRole(role)
                                          ? fleetScope
                                          : scope,
                                      },
                                })
                              }}
                            >
                              <NativeSelectOption
                                value={selected}
                                disabled={!a}
                              >
                                {currentLabel}
                              </NativeSelectOption>
                              {user.lifecycle.changeRoleOptions
                                .filter(
                                  (role) =>
                                    (ownerAuthority ||
                                      isAssignableRole(role)) &&
                                    !user.assignments.some(
                                      (item) => item.role === role,
                                    ),
                                )
                                .map((role) => (
                                  <NativeSelectOption key={role} value={role}>
                                    {roleLabel(role)}
                                  </NativeSelectOption>
                                ))}
                              {offersCustomRoles(user, customRoles)
                                ? customRoles
                                    .filter(
                                      ({ id }) =>
                                        !user.assignments.some(
                                          (item) => id === item.customRoleId,
                                        ),
                                    )
                                    .map(({ id, name }) => (
                                      <NativeSelectOption
                                        key={id}
                                        value={customRoleOptionValue(id)}
                                      >
                                        {name} (custom)
                                      </NativeSelectOption>
                                    ))
                                : null}
                            </NativeSelect>
                            {a && (
                              <Button
                                size="sm"
                                variant="secondary"
                                aria-label={
                                  user.assignments.length > 1
                                    ? `Scope for ${currentLabel}`
                                    : undefined
                                }
                                disabled={
                                  mutationState === 'submitting' ||
                                  policyUnavailable ||
                                  !canReadGroups ||
                                  !canEditScope(user, a)
                                }
                                onClick={() => {
                                  setScopeDialogError(null)
                                  setScopeEdit({ user, assignment: a })
                                }}
                              >
                                Scope
                              </Button>
                            )}
                            {a &&
                              user.assignments.length > 1 &&
                              canEditRole(user) && (
                                <Button
                                  size="sm"
                                  variant="secondary"
                                  disabled={
                                    mutationState === 'submitting' ||
                                    policyUnavailable
                                  }
                                  onClick={() =>
                                    setPending({
                                      userId: user.id,
                                      action: 'change-role',
                                      version: user.version,
                                      assignmentId: a.id,
                                    })
                                  }
                                >
                                  Remove {currentLabel} role
                                </Button>
                              )}
                          </div>
                        )
                      })}
                      <Button
                        size="sm"
                        variant="secondary"
                        aria-describedby={`owner-policy-${user.id}`}
                        disabled={
                          mutationState === 'submitting' ||
                          policyUnavailable ||
                          !(user.state === 'active'
                            ? user.lifecycle.disable.allowed
                            : user.lifecycle.reinstate.allowed)
                        }
                        onClick={() =>
                          void mutate(user, {
                            action:
                              user.state === 'active' ? 'disable' : 'reinstate',
                          })
                        }
                      >
                        {user.state === 'active' ? 'Disable' : 'Reinstate'}
                      </Button>
                      {user.state === 'active' ? (
                        <Button
                          size="sm"
                          variant="destructive"
                          aria-describedby={`owner-policy-${user.id}`}
                          disabled={
                            mutationState === 'submitting' ||
                            policyUnavailable ||
                            !user.lifecycle.remove.allowed
                          }
                          onClick={() =>
                            setPending({ userId: user.id, action: 'remove' })
                          }
                        >
                          Remove
                        </Button>
                      ) : null}
                      <p
                        className={accessCopyClassName}
                        id={`owner-policy-${user.id}`}
                      >
                        {user.lifecycle.disable.reasons.includes('self')
                          ? 'You cannot change your own account lifecycle. '
                          : ''}
                        {user.ownerProtectionReasons.includes(
                          'last-active-owner',
                        )
                          ? 'This person is the last active Owner. '
                          : ''}
                        {user.ownerProtectionReasons.includes(
                          'last-native-owner',
                        )
                          ? 'This person holds the last native Owner sign-in path. '
                          : ''}
                        {user.lifecycle.disable.reasons.includes(
                          'directory-managed',
                        ) && user.removedAt === null
                          ? 'Manage this account and its group memberships at the identity provider. '
                          : user.directoryManaged &&
                              user.assignments.every(
                                (a) => a.source === 'scim',
                              ) &&
                              user.removedAt === null
                            ? 'The directory can reinstate this person after a Disable. For a lasting suspension, disable their assignment at the identity provider. '
                            : ''}
                      </p>
                    </div>
                  ),
              },
            ]
          : []),
      ] as const,
    [
      canReadGroups,
      canMutate,
      ownerAuthority,
      customRoles,
      catalogue,
      mutate,
      mutationState,
      policyUnavailable,
    ],
  )
  const subject = users.items.find((user) => user.id === pending?.userId)
  const describe = (choices: readonly RoleChoice[]) =>
    choices
      .map(
        (a) =>
          `${choiceLabel(a, catalogue, subject)} (Scope: ${deviceGroupScopeLabel(a.scope, subject?.deviceGroupScope)})`,
      )
      .join('; ') || 'No role'
  return (
    <div className="flex min-w-0 flex-col gap-4">
      <FilterBar label="People list controls">
        <form
          className="flex min-w-0 flex-wrap items-end gap-3"
          onSubmit={(event) => {
            event.preventDefault()
            onQueryChange({ ...query, cursor: undefined })
          }}
        >
          <AccessField id="access-users-search" label="Search people">
            <Input
              value={query.search ?? ''}
              onChange={(event) =>
                onQueryChange({
                  ...query,
                  search: event.target.value || undefined,
                  cursor: undefined,
                })
              }
              placeholder="User ID, role, or state"
            />
          </AccessField>
          <AccessField id="access-users-role" label="Role">
            <NativeSelect
              value={query.role ?? ''}
              onChange={(event) =>
                onQueryChange({
                  ...query,
                  role:
                    event.target.value === ''
                      ? undefined
                      : (event.target.value as HumanRole),
                  cursor: undefined,
                })
              }
            >
              <NativeSelectOption value="">All</NativeSelectOption>
              <NativeSelectOption value="owner">Owner</NativeSelectOption>
              <NativeSelectOption value="admin">Admin</NativeSelectOption>
              <NativeSelectOption value="operator">Operator</NativeSelectOption>
              <NativeSelectOption value="auditor">Auditor</NativeSelectOption>
            </NativeSelect>
          </AccessField>
          <AccessField id="access-users-state" label="State">
            <NativeSelect
              value={query.state ?? ''}
              onChange={(event) =>
                onQueryChange({
                  ...query,
                  state:
                    event.target.value === ''
                      ? undefined
                      : (event.target.value as AccessUser['state']),
                  cursor: undefined,
                })
              }
            >
              <NativeSelectOption value="">All</NativeSelectOption>
              <NativeSelectOption value="active">Active</NativeSelectOption>
              <NativeSelectOption value="disabled">Disabled</NativeSelectOption>
            </NativeSelect>
          </AccessField>
        </form>
        {assignment}
        {users.nextCursor === null ? null : (
          <Button
            size="sm"
            variant="secondary"
            disabled={!paginationEnabled}
            onClick={onLoadMore}
          >
            Load more
          </Button>
        )}
      </FilterBar>
      {staleFilters !== undefined ? (
        <p className={accessCopyClassName} role="status">
          Previously loaded people: {staleFilters}. These results do not match
          the current filters; waiting for a successful refresh.
        </p>
      ) : null}
      {users.items.length === 0 ? (
        query.search || query.role || query.state ? (
          <DataEmptyState
            kind="no-matches"
            subject="people"
            description="Change the filters or wait for a person to join the console."
            clearFiltersAction={
              <Button variant="outline" onClick={() => onQueryChange({})}>
                Clear filters
              </Button>
            }
          />
        ) : (
          <DataEmptyState
            kind="no-data"
            subject="people"
            description="Change the filters or wait for a person to join the console."
          />
        )
      ) : (
        <Table
          caption="People with console access"
          columns={columns}
          rows={users.items}
          rowKey={(user) => user.id}
          stickyHeader
          layout="cards"
          sort={tableSort(query)}
          onSortChange={(sort: TableSort<UserSort>) =>
            onQueryChange({
              ...query,
              sort: sort.key,
              direction: sort.direction === 'ascending' ? 'asc' : 'desc',
              cursor: undefined,
            })
          }
        />
      )}
      {displayedMutationMessage === null ? null : (
        <AccessMessage failed={mutationState === 'failed'}>
          {displayedMutationMessage}
        </AccessMessage>
      )}
      <ConfirmWithBlastRadius
        open={pending !== null}
        title={pending?.action === 'remove' ? 'Remove person' : 'Change role'}
        actionLabel={pending?.action === 'remove' ? 'Remove' : 'Change role'}
        object={{
          kind: 'Person',
          name:
            users.items.find((user) => user.id === pending?.userId)
              ?.displayName ?? 'this person',
        }}
        blastRadius={
          pending?.action === 'remove'
            ? 'All current sessions and sign-in identities for this person.'
            : subject && pending
              ? `Current access: ${describe(subject.assignments)}. After saving: ${describe(editAssignments(subject, pending.assignmentId, pending.choice))}.`
              : 'Refresh to review access.'
        }
        impact={
          pending?.action === 'remove'
            ? {
                kind: 'irreversible',
                description:
                  'The account is deactivated and cannot sign in again.',
                notUndone:
                  'Existing audit history and records attributed to this person remain retained.',
              }
            : {
                kind: 'fleet-change',
                description:
                  'The server applies the new capability set on the next authorised request.',
              }
        }
        busy={mutationState === 'submitting'}
        confirmDisabled={
          policyUnavailable ||
          !subject ||
          (pending?.action === 'change-role' &&
            subject.version !== pending.version)
        }
        onCancel={() => setPending(null)}
        onConfirm={() => {
          const action = pending
          setPending(null)
          const user = users.items.find((item) => item.id === action?.userId)
          if (user && action?.action === 'remove')
            void mutate(user, { action: 'remove' })
          else if (user && action?.action === 'change-role')
            void mutate(user, action)
        }}
      >
        {pending?.action === 'change-role' &&
          subject?.assignments.some((a) => a.source === 'scim') && (
            <p>
              Saving replaces the previous directory connection’s assignments
              with local roles.
            </p>
          )}
        {pending?.action === 'change-role' &&
        canReadGroups &&
        pending.choice &&
        !isAdministrativeRole(pending.choice.role ?? 'custom') ? (
          <ScopeFields
            scope={pending.choice.scope}
            disabled={policyUnavailable || mutationState === 'submitting'}
            onChange={(scope) =>
              pending.choice &&
              setPending({ ...pending, choice: { ...pending.choice, scope } })
            }
          />
        ) : null}
      </ConfirmWithBlastRadius>
      {scopeEdit && (
        <DeviceGroupScopeDialog
          key={scopeEdit.assignment.id}
          user={scopeEdit.user}
          assignment={scopeEdit.assignment}
          roleLabel={choiceLabel(
            scopeEdit.assignment,
            catalogue,
            scopeEdit.user,
          )}
          submitting={mutationState === 'submitting'}
          error={scopeDialogError}
          onClose={() => {
            setScopeEdit(null)
            setScopeDialogError(null)
          }}
          onSave={saveDeviceGroupScope}
        />
      )}
    </div>
  )
}

function OIDCPanel({
  connection,
}: {
  readonly connection: OIDCConnection | null
}) {
  return (
    <AccessSection eyebrow="Authentication" title="Single sign-on">
      {connection === null ? (
        <AccessFact
          title="No connection configured"
          description="The deployment sets the identity-provider connection."
        />
      ) : (
        <AccessDetails
          rows={[
            ['Issuer', connection.issuer],
            ['Client ID', connection.clientId],
            [
              'Redirect URI',
              connection.redirectUri
                .split(/(?<=\/)(?!\/)/u)
                .map((part, index) => (
                  <Fragment key={`${index}:${part}`}>
                    {index > 0 ? <wbr /> : null}
                    {part}
                  </Fragment>
                )),
            ],
            ['Just-in-time access', connection.jitEnabled ? 'On' : 'Off'],
            [
              'Secret reference',
              connection.secretReferenceConfigured
                ? 'Configured'
                : 'Not configured',
            ],
            [
              'Revision',
              <span key="revision" className="font-mono text-sm tabular-nums">
                {connection.revision}
              </span>,
            ],
          ]}
        />
      )}
      <p className={accessCopyClassName}>
        The deployment sets this connection. It cannot be changed here.{' '}
        <DocumentationLink href={connectorGuideHrefs.identityProvider}>
          Identity provider setup and binding changes
        </DocumentationLink>
      </p>
    </AccessSection>
  )
}

function readErrorMessage(error: unknown): string {
  if (
    error instanceof ConsoleAPIError &&
    error.cause.kind === 'http-status' &&
    error.cause.status === 401
  )
    return 'Your session is no longer active. Sign in again before trying again.'
  if (
    error instanceof ConsoleAPIError &&
    error.cause.kind === 'http-status' &&
    error.cause.status === 403
  )
    return 'This session is not permitted to view access information.'
  return error instanceof ConsoleAPIError
    ? `${consoleAPIErrorMessage(error)} Try again.`
    : 'Access information could not be loaded. Try again.'
}

function mutationErrorMessage(error: unknown, action: string): string {
  // The Owner API client reports a failed request as an OwnerApiError that
  // carries the console error; read the console error it wraps.
  if (error instanceof OwnerApiError && error.failure !== null)
    error = error.failure
  if (
    error instanceof ConsoleAPIError &&
    error.cause.kind === 'http-status' &&
    error.cause.status === 403
  )
    return `This session is not permitted to ${action}.`
  const cause =
    error instanceof ConsoleAPIError ? ` ${consoleAPIErrorMessage(error)}` : ''
  return `The console could not ${action}.${cause} No access changes were confirmed.`
}

function roleLabel(role: HumanRole | null): string {
  if (role === null) return 'No role'
  return role[0].toUpperCase() + role.slice(1)
}

function customRoleOptionValue(id: string): string {
  return `custom:${id}`
}

function holdsOwner(user: AccessUser): boolean {
  return user.assignments.some(
    (a) => a.role !== undefined && !isAssignableRole(a.role),
  )
}

function canEditRole(user: AccessUser): boolean {
  return (
    !user.directoryManaged &&
    user.state === 'active' &&
    user.removedAt === null &&
    !user.assignments.some((a) => a.source === 'emergency') &&
    !user.protectedOwner &&
    !user.lifecycle.disable.reasons.includes('self') &&
    user.lifecycle.changeRoleOptions.length > 0
  )
}

function canEditScope(user: AccessUser, assignment: RoleAssignment): boolean {
  return (
    !isAdministrativeRole(assignment.role ?? 'custom') &&
    canEditRole(user) &&
    user.deviceGroupScopeEditable === true
  )
}

/**
 * Whether the picker offers custom roles for this person: the caller holds
 * assignable custom roles, the person's role can change at all, and not for
 * someone the directory manages. The server decides each change.
 */
export function offersCustomRoles(
  user: AccessUser,
  customRoles: readonly CustomRole[],
): boolean {
  return customRoles.length > 0 && canEditRole(user)
}

function choiceLabel(
  choice: RoleChoice,
  customRoles: readonly CustomRole[],
  user?: AccessUser,
): string {
  if (choice.role) return roleLabel(choice.role)
  return (
    customRoles.find((role) => role.id === choice.customRoleId)?.name ??
    (user?.customRoleId === choice.customRoleId ? user.customRoleName : null) ??
    choice.customRoleId
  )
}

const roleSourceLabels = {
  local: 'Assigned in Access',
  scim: 'SCIM group mapping',
  jit: 'Just-in-time access',
  emergency: 'Emergency Owner',
} as const

function roleSourceLabel(source: RoleAssignment['source']): string {
  return source === null ? 'Not recorded' : roleSourceLabels[source]
}

function renderPersonField(
  local: string | null,
  sso: string | null | undefined,
  unavailable: string,
) {
  if (local === null || sso == null || local === sso)
    return local ?? sso ?? unavailable
  return (
    <>
      <div>{local}</div>
      <details>
        <summary>Sign-in provider</summary>
        <div>{sso}</div>
      </details>
    </>
  )
}

function signInMethodLabel(
  method: AccessUser['signInMethods'][number],
): string {
  if (method === 'passkey') return 'Passkey'
  if (method === 'development') return 'Development credential'
  if (method === 'sso') return 'SSO'
  return 'Email identity'
}

function tableSort<SortKey extends string>(query: {
  readonly sort?: SortKey
  readonly direction?: 'asc' | 'desc'
}): TableSort<SortKey> | null {
  return query.sort === undefined || query.direction === undefined
    ? null
    : {
        key: query.sort,
        direction: query.direction === 'asc' ? 'ascending' : 'descending',
      }
}
