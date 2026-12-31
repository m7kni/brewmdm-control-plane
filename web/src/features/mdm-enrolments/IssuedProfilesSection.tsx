import {
  createOwnerApiClient,
  type MDMIssuedEnrolmentProfile,
  type MDMIssuedEnrolmentProfileState,
} from '../../admin-api'
import {
  Badge,
  DataEmptyState,
  QueryBoundary,
  Table,
  Timestamp,
} from '../../components'
import { useConsoleQuery } from '../../lib/use-console-query'

const ownerApi = createOwnerApiClient()

const stateTone = {
  unused: 'neutral',
  used: 'success',
  expired: 'warn',
  withdrawn: 'danger',
} as const satisfies Record<MDMIssuedEnrolmentProfileState, string>

const stateText: Readonly<Record<MDMIssuedEnrolmentProfileState, string>> = {
  unused: 'Not used yet',
  used: 'Used by a device',
  expired: 'Expired unused',
  withdrawn: 'Withdrawn: its credential lost access',
}

/** Who issued a profile: the Owner, and the agent credential that acted for them. */
export function profileIssuerText(profile: MDMIssuedEnrolmentProfile): string {
  const owner = profile.issuedByOwnerName ?? profile.issuedByOwnerUserId
  return profile.credential === null
    ? owner
    : `${owner}, through agent credential ${profile.credential.name}`
}

export function IssuedProfilesTable({
  profiles,
}: {
  readonly profiles: readonly MDMIssuedEnrolmentProfile[]
}) {
  return (
    <Table
      caption="Issued enrolment profiles"
      rows={profiles}
      rowKey={(profile) => profile.issuanceId}
      layout="cards"
      columns={[
        {
          key: 'issuedAt',
          header: 'Issued',
          primary: true,
          render: (profile) => (
            <Timestamp value={{ kind: 'rfc3339', value: profile.issuedAt }} />
          ),
        },
        {
          key: 'credential',
          header: 'Issued by',
          render: (profile) => profileIssuerText(profile),
        },
        {
          key: 'state',
          header: 'Status',
          render: (profile) => (
            <Badge tone={stateTone[profile.state]}>
              {stateText[profile.state]}
            </Badge>
          ),
        },
        {
          key: 'expiresAt',
          header: 'Profile expiry',
          render: (profile) => (
            <Timestamp value={{ kind: 'rfc3339', value: profile.expiresAt }} />
          ),
        },
      ]}
    />
  )
}

/** The newest issued enrolment profiles and who issued each one. */
export function IssuedProfilesSection() {
  const { state, reload } = useConsoleQuery({
    key: 'mdm-issued-enrolment-profiles',
    load: () => ownerApi.getMDMIssuedEnrolmentProfiles(),
    missing: 'The issued enrolment profiles',
  })
  return (
    <QueryBoundary
      state={state}
      subject="issued enrolment profiles"
      capability="identity.manage"
      onRetry={reload}
      empty={{
        when: (items) => items.length === 0,
        view: (
          <DataEmptyState
            kind="no-data"
            subject="issued enrolment profiles"
            description="No enrolment profile has been issued."
          />
        ),
      }}
    >
      {(items) => (
        <>
          <p>
            Issuance records show when someone downloaded a profile and whether
            a device used it. Check device records for confirmed enrolment and
            agent links.
          </p>
          <IssuedProfilesTable profiles={items} />
        </>
      )}
    </QueryBoundary>
  )
}
