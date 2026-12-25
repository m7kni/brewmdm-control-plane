import { NativeSelect } from '@m7kni/ui'
import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import {
  Button,
  ConfirmWithBlastRadius,
  Field,
  Panel,
  Table,
} from '../../components'
import { CopyIdentifier } from '../operations/operations-surface-utils'
import {
  appAutoPatchSettingsText,
  PatcherRefusal,
} from './third-party-patcher-api'
import {
  definitionFilesText,
  installationText,
  rolloutCell,
} from './app-auto-patch-mac'
import type {
  AppAutoPatchPreview,
  AssignmentSnapshot,
  AssignmentTarget,
  ThirdPartyPatcherApi,
} from './third-party-patcher-api'

type Change = Parameters<ThirdPartyPatcherApi['changeAssignment']>[2]
interface PendingChange {
  readonly target: AssignmentTarget
  readonly expectedId: string | undefined
  readonly action: Change
  readonly title: string
  readonly actionLabel: string
  readonly name: string
  readonly blastRadius: string
  readonly description: string
}
type Ask = (request: PendingChange) => void

export function AppAutoPatchAssignments({
  api,
  preview,
  groupName,
  canChange,
}: {
  readonly api: ThirdPartyPatcherApi
  readonly preview: AppAutoPatchPreview | null
  /** The name of the previewed group. */
  readonly groupName: string
  readonly canChange: boolean
}) {
  const [snapshot, setSnapshot] = useState<AssignmentSnapshot | null>(null)
  const [version, setVersion] = useState(0)
  const [pending, setPending] = useState(true)
  const [notice, setNotice] = useState('')
  const [asked, setAsked] = useState<PendingChange | null>(null)
  useEffect(() => {
    const controller = new AbortController()
    void api.assignments(controller.signal).then(
      (result) => {
        if (!controller.signal.aborted) {
          setSnapshot(result)
          setPending(false)
        }
      },
      () => {
        if (!controller.signal.aborted) {
          setSnapshot(null)
          setPending(false)
        }
      },
    )
    return () => controller.abort()
  }, [api, version])
  const refresh = () => {
    setPending(true)
    setVersion((v) => v + 1)
  }
  const save = ({ target, expectedId, action }: PendingChange) => {
    setPending(true)
    setNotice('')
    void api.changeAssignment(target, expectedId, action).then(
      () => {
        setNotice(
          action === 'withdraw' ? 'Assignment withdrawn.' : 'Assignment saved.',
        )
        refresh()
      },
      (error: unknown) => {
        setNotice(
          error instanceof PatcherRefusal
            ? error.issues.map(({ message }) => message).join(' ')
            : 'Could not confirm the change. Check the current assignments and generate a fresh preview before retrying.',
        )
        refresh()
      },
    )
  }
  return (
    <Panel as="div">
      <div className="flex flex-col gap-3">
        <h3>App Auto-Patch assignments</h3>
        <p>
          While rollout is on, each assigned Mac first gets preferences that
          ignore every title, then the reviewed definition files. App Auto-Patch
          itself is sent once the Mac confirms both, and may update the assigned
          title only after that. Exclusions override includes. Different content
          for the same Mac creates a conflict.
        </p>
        <p>
          When a Mac leaves every include, or an assignment is withdrawn, the
          Mac first goes back to ignoring every title, and then the preferences
          are removed from it. If App Auto-Patch was sent to the Mac, remove the
          app first: the preferences stay until the Mac no longer reports it,
          because without them it would manage every title. The definition files
          stay on the Mac and do nothing without the app.
        </p>
        <p>
          Definition files shows what each Mac last read at the reviewed
          locations. Other files in the folder are not checked or reported. A
          reading over an hour old does not count as confirmation.
        </p>
        <div>
          <Button
            variant="secondary"
            disabled={pending}
            onClick={() => {
              setNotice('')
              refresh()
            }}
          >
            Refresh assignments
          </Button>
        </div>
        {notice && <p role="status">{notice}</p>}
        {snapshot === null ? (
          pending ? (
            <p>Reading assignments…</p>
          ) : (
            <p role="alert">
              Could not read assignments. Refresh to try again.
            </p>
          )
        ) : (
          <>
            <p>
              {snapshot.optedIn
                ? 'Rollout is on.'
                : 'Rollout is off. Includes are held until you opt in.'}
            </p>
            {canChange &&
              (preview?.scope ? (
                <AssignmentEditor
                  key={preview.scope.groupId + preview.contentSha256}
                  preview={preview}
                  scope={preview.scope}
                  snapshot={snapshot}
                  groupName={groupName}
                  ask={setAsked}
                  pending={pending}
                />
              ) : (
                <p>
                  Generate a group preview to assign the group or one of its
                  Macs.
                </p>
              ))}
            {snapshot.assignments.length === 0 ? (
              <p>No current assignments.</p>
            ) : (
              <Table
                caption="Current assignments"
                rows={snapshot.assignments}
                rowKey={(a) => a.id}
                columns={[
                  {
                    key: 'targetId',
                    header: 'Target',
                    render: (a) =>
                      a.targetKind === 'group' ? (
                        a.name || a.targetId
                      ) : (
                        <Link to={`/devices/enrolments/${a.targetId}`}>
                          {a.name || a.targetId}
                        </Link>
                      ),
                  },
                  {
                    key: 'effect',
                    header: 'Scope',
                    render: (a) =>
                      a.effect === 'exclude'
                        ? 'Exclude'
                        : a.publicationPolicy === 'follow-published'
                          ? 'Follow published'
                          : 'Fixed',
                  },
                  {
                    key: 'contentSha256',
                    header: 'Reviewed content',
                    render: (a) => (
                      <>
                        {a.needsReview ? 'New review required. ' : null}
                        {a.effect === 'include' && !a.deliveryReady
                          ? 'No approved definitions package was in place when this was recorded, so nothing is sent. Approve one, then assign again. '
                          : null}
                        {a.effect === 'include'
                          ? `${appAutoPatchSettingsText(a.settings)} `
                          : null}
                        {renderDigest(a.contentSha256)}
                      </>
                    ),
                  },
                  {
                    key: 'id',
                    header: 'Action',
                    render: (a) =>
                      canChange ? (
                        <Button
                          variant="secondary"
                          disabled={pending}
                          onClick={() => setAsked(withdrawal(a, snapshot))}
                        >
                          Withdraw
                        </Button>
                      ) : null,
                  },
                ]}
              />
            )}
            {snapshot.truncated && (
              <p>
                Only part of the Mac list is shown. All matching assignments are
                checked for each Mac shown.
              </p>
            )}
            {snapshot.macs.length === 0 ? (
              <p>No active Macs match these assignments.</p>
            ) : (
              <Table
                caption="Effective scope by Mac"
                rows={snapshot.macs}
                rowKey={(m) => m.enrolmentId}
                columns={[
                  {
                    key: 'enrolmentId',
                    header: 'Mac enrolment',
                    render: (m) => (
                      <Link to={`/devices/enrolments/${m.enrolmentId}`}>
                        {m.deviceName || m.enrolmentId}
                      </Link>
                    ),
                  },
                  {
                    key: 'state',
                    header: 'Desired scope',
                    render: (m) => m.state.replaceAll('-', ' '),
                  },
                  {
                    key: 'rolloutState',
                    header: 'Rollout',
                    render: (m) => rolloutCell(m),
                  },
                  {
                    key: 'observedInstallation',
                    header: 'App Auto-Patch',
                    render: (m) => installationText(m),
                  },
                  {
                    key: 'definitionFiles',
                    header: 'Definition files',
                    render: (m) => definitionFilesText(m),
                  },
                  {
                    key: 'contentSha256',
                    header: 'Effective content',
                    render: (m) => renderDigest(m.contentSha256),
                  },
                ]}
              />
            )}
          </>
        )}
      </div>
      <ConfirmWithBlastRadius
        open={asked !== null && canChange}
        title={asked?.title ?? ''}
        actionLabel={asked?.actionLabel ?? ''}
        object={{
          kind: asked?.target.targetKind === 'group' ? 'Device group' : 'Mac',
          name: asked?.name ?? '',
        }}
        blastRadius={asked?.blastRadius ?? ''}
        impact={{
          kind: 'fleet-change',
          description: asked?.description ?? '',
        }}
        onCancel={() => setAsked(null)}
        onConfirm={() => {
          if (asked === null) return
          setAsked(null)
          save(asked)
        }}
      />
    </Panel>
  )
}

function renderDigest(digest: string) {
  return digest ? (
    <CopyIdentifier label="content digest" value={digest}>
      {digest.slice(0, 12)}
    </CopyIdentifier>
  ) : (
    <code>None</code>
  )
}

function groupReach(count: number, more: boolean): string {
  const macs = `${count} active ${count === 1 ? 'Mac' : 'Macs'}`
  return `${more ? 'At least ' : ''}${macs} in the group now, and any that join later.`
}

const directReach = 'This Mac only, even if it leaves the group.'

function withdrawal(
  assignment: AssignmentSnapshot['assignments'][number],
  snapshot: AssignmentSnapshot,
): PendingChange {
  const group = assignment.targetKind === 'group'
  const include = assignment.effect === 'include'
  return {
    target: assignment,
    expectedId: assignment.id,
    action: 'withdraw',
    title: include ? 'Withdraw this assignment?' : 'Withdraw this exclusion?',
    actionLabel: include ? 'Withdraw assignment' : 'Withdraw exclusion',
    name: assignment.name || assignment.targetId,
    blastRadius: group
      ? groupReach(assignment.activeMacs, snapshot.truncated)
      : directReach,
    description: include
      ? 'A Mac that no other assignment covers goes back to ignoring every title, and then its preferences are removed. App Auto-Patch itself stays until someone removes it from the Mac.'
      : 'The exclusion no longer holds App Auto-Patch back. A Mac that another assignment covers can get it while rollout is on.',
  }
}

function AssignmentEditor({
  preview,
  scope,
  groupName,
  snapshot,
  pending,
  ask,
}: {
  readonly preview: AppAutoPatchPreview
  readonly scope: NonNullable<AppAutoPatchPreview['scope']>
  readonly groupName: string
  readonly snapshot: AssignmentSnapshot
  readonly pending: boolean
  readonly ask: Ask
}) {
  const [mac, setMac] = useState('')
  const [follow, setFollow] = useState(false)
  const target: AssignmentTarget =
    mac === ''
      ? { targetKind: 'group', targetId: scope.groupId }
      : { targetKind: 'enrolment', targetId: mac }
  const current = snapshot.assignments.find(
    (a) => a.targetKind === target.targetKind && a.targetId === target.targetId,
  )
  const chosen = scope.macs.find((m) => m.enrolmentId === mac)
  const request = {
    target,
    expectedId: current?.id,
    name: mac === '' ? groupName || scope.groupId : chosen?.deviceName || mac,
    blastRadius:
      mac === '' ? groupReach(scope.macs.length, false) : directReach,
  }
  const replaces =
    current === undefined
      ? ''
      : ` This replaces the current ${current.effect === 'include' ? 'assignment' : 'exclusion'} for this target.`
  const titles = preview.titles.map((title) => title.displayName).join(', ')
  return (
    <>
      <Field
        id="assignment-target"
        label="Assignment target"
        hint="Group assignments include future members. A direct assignment stays with that enrolment even if it leaves the group."
      >
        <NativeSelect
          value={mac}
          disabled={pending}
          onChange={(e) => {
            setMac(e.currentTarget.value)
            setFollow(false)
          }}
        >
          <option value="">Entire previewed group</option>
          {scope.macs.map((m) => (
            <option key={m.enrolmentId} value={m.enrolmentId}>
              {m.deviceName
                ? `${m.deviceName} (${m.enrolmentId})`
                : m.enrolmentId}
            </option>
          ))}
        </NativeSelect>
      </Field>
      <Field
        id="assignment-policy"
        label="Content policy"
        hint="Following allows compatible preference updates. New titles, changed identity or install mode and installer changes need fresh approval."
      >
        <NativeSelect
          value={follow ? 'follow-published' : 'fixed'}
          disabled={pending}
          onChange={(e) =>
            setFollow(e.currentTarget.value === 'follow-published')
          }
        >
          <option value="fixed">Fixed to reviewed content</option>
          <option value="follow-published">Follow published preferences</option>
        </NativeSelect>
      </Field>
      {current && (
        <p>This replaces the current {current.effect} for this target.</p>
      )}
      <div className="flex gap-2">
        <Button
          disabled={pending}
          onClick={() =>
            ask({
              ...request,
              action: { preview, follow },
              title: 'Assign App Auto-Patch?',
              actionLabel: 'Assign',
              description: `${
                snapshot.optedIn
                  ? 'Rollout is on, so BrewMDM starts sending App Auto-Patch to each eligible Mac.'
                  : 'Rollout is off, so nothing is sent until it is turned on.'
              } ${
                titles === ''
                  ? 'It updates no title.'
                  : `Once installed, it updates ${titles}.`
              }${replaces}`,
            })
          }
        >
          Approve and assign
        </Button>
        <Button
          variant="secondary"
          disabled={pending}
          onClick={() =>
            ask({
              ...request,
              action: 'exclude',
              title: 'Exclude from App Auto-Patch?',
              actionLabel: 'Exclude',
              description: `An exclusion overrides every assignment. A Mac already set up goes back to ignoring every title, and then its preferences are removed. App Auto-Patch itself stays until someone removes it from the Mac.${replaces}`,
            })
          }
        >
          Exclude target
        </Button>
      </div>
    </>
  )
}
