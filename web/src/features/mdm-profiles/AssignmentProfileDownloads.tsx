import { Table } from '../../components'
import type { MDMAssignmentProfileDownload } from './mdm-profiles-api'
import { AssignmentProfileDownloadButton } from './ProfileDownloadButton'

export function AssignmentProfileDownloads({
  enrolmentId,
  files,
}: {
  readonly enrolmentId: string
  readonly files: readonly MDMAssignmentProfileDownload[]
}) {
  if (files.length === 0) return null
  return (
    <Table
      caption="Additional profile files"
      rows={files}
      rowKey={(row) =>
        `${enrolmentId}:${row.assignmentId}:${row.revision}:${row.profileId}`
      }
      columns={[
        {
          key: 'displayName',
          header: 'Profile',
          primary: true,
          render: (row) => row.displayName || 'Configuration profile',
        },
        {
          key: 'revision',
          header: 'Assignment revision',
          render: (row) => row.revision,
        },
        {
          key: 'profileId',
          header: 'Profile file',
          render: (row) => (
            <AssignmentProfileDownloadButton
              enrolmentId={enrolmentId}
              assignment={row}
            />
          ),
        },
      ]}
    />
  )
}
