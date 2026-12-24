import { useState, type ReactNode } from 'react'

import { ConfirmWithBlastRadius } from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { mdmEnrolmentName } from './all-devices-model'
import type {
  DeviceGroupsAPI,
  GroupAppRemovals,
  GroupEdit,
} from './device-groups-api'

type Review = {
  readonly groupName: string
  readonly forRule: boolean
  /** What the edit removes, or why the server could not say. */
  readonly result: GroupAppRemovals | { readonly failure: string }
  readonly answer: (save: boolean) => void
}

/** Whether an edited roster leaves out a device that the group has now. */
export function someoneLeaves(
  current: readonly string[],
  next: readonly string[],
): boolean {
  const kept = new Set(next)
  return current.some((key) => !kept.has(key))
}

/**
 * Asks which apps and profiles a group edit takes off devices before the edit is
 * saved. `review` answers whether to save. It opens the dialog only if something
 * goes or the server could not say.
 */
export function useAppRemovalReview(
  client: Pick<DeviceGroupsAPI, 'appRemovals'>,
): {
  readonly review: (
    group: { readonly id: string; readonly name: string },
    edit: GroupEdit,
  ) => Promise<boolean>
  readonly checking: ReactNode
  readonly dialog: ReactNode
} {
  const [checking, setChecking] = useState<'members' | 'rule' | null>(null)
  const [open, setOpen] = useState<Review | null>(null)

  async function review(
    group: { readonly id: string; readonly name: string },
    edit: GroupEdit,
  ): Promise<boolean> {
    const forRule = 'rule' in edit
    setChecking(forRule ? 'rule' : 'members')
    let result: Review['result']
    try {
      result = await client.appRemovals(group.id, edit)
    } catch (error) {
      result = {
        failure:
          error instanceof ConsoleAPIError
            ? consoleAPIErrorMessage(error)
            : 'The browser could not complete the request.',
      }
    } finally {
      setChecking(null)
    }
    if (
      'apps' in result &&
      result.apps.length === 0 &&
      !result.profiles?.length
    )
      return true
    return new Promise((resolve) => {
      setOpen({
        groupName: group.name,
        forRule,
        result,
        answer: (save) => {
          setOpen(null)
          resolve(save)
        },
      })
    })
  }

  return {
    review,
    checking:
      checking === null ? null : (
        <p role="status">
          {checking === 'rule'
            ? 'Checking which apps the new rule removes and which profiles Macs lose. This can take several seconds on a large fleet…'
            : 'Checking which apps and profiles this change removes…'}
        </p>
      ),
    dialog: open === null ? null : <AppRemovalDialog {...open} />,
  }
}

function AppRemovalDialog({ groupName, forRule, result, answer }: Review) {
  const common = {
    open: true,
    portal: true,
    object: { kind: 'Device group', name: groupName },
    onCancel: () => answer(false),
    onConfirm: () => answer(true),
  }
  if ('failure' in result)
    return (
      <ConfirmWithBlastRadius
        {...common}
        title="App removals could not be checked"
        actionLabel="Save anyway"
        blastRadius="Not known."
        impact={{
          kind: 'fleet-change',
          description: `BrewMDM could not check which apps and profiles this change removes. ${result.failure} If you save, devices that leave the group can lose apps and profiles.`,
        }}
      />
    )
  const profiles = result.profiles ?? []
  const apps = result.apps.reduce((sum, app) => sum + app.deviceCount, 0)
  const profileCount = profiles.reduce(
    (sum, profile) => sum + profile.deviceCount,
    0,
  )
  const items =
    apps && profileCount ? 'apps and profiles' : apps ? 'apps' : 'profiles'
  const counts = [
    apps
      ? `${result.atLeast ? 'At least ' : ''}${apps} app removal${apps === 1 ? '' : 's'}`
      : '',
    profileCount
      ? `${profileCount} profile removal${profileCount === 1 ? '' : 's'}`
      : '',
  ]
    .filter(Boolean)
    .join(' and ')
  return (
    <ConfirmWithBlastRadius
      {...common}
      title={`This change removes ${items}`}
      actionLabel={`Save and remove ${items}`}
      blastRadius={`${counts}.`}
      impact={{
        kind: 'fleet-change',
        description: `Devices that leave the group lose these ${items} ${
          forRule
            ? 'when the group is next evaluated'
            : 'after the change is saved'
        }.`,
      }}
    >
      {result.atLeast ? (
        <p>
          This is more than one check can count. App counts are minimums, and
          apps can be missing from the list.
        </p>
      ) : null}
      {apps > 0 ? (
        <ul aria-label="Apps to be removed">
          {result.apps.map((app) => {
            const more = app.deviceCount - app.devices.length
            return (
              <li key={app.bundleIdentifier}>
                <code>{app.bundleIdentifier}</code>
                {app.setInGit ? ' (assignment set in Git)' : ''}:{' '}
                {result.atLeast ? 'at least ' : ''}
                {app.deviceCount} device{app.deviceCount === 1 ? '' : 's'}
                {app.devices.length === 0
                  ? ''
                  : `: ${app.devices.map((device) => mdmEnrolmentName(device)).join(', ')}${more > 0 ? ` and ${more} more` : ''}`}
              </li>
            )
          })}
        </ul>
      ) : null}
      {profiles.length > 0 ? (
        <ul aria-label="Profiles to be removed">
          {profiles.map((profile) => (
            <li key={profile.identifier}>
              {profile.name === profile.identifier ? null : `${profile.name} (`}
              <code>{profile.identifier}</code>
              {profile.name === profile.identifier ? null : ')'}:{' '}
              {profile.deviceCount} Mac{profile.deviceCount === 1 ? '' : 's'}
            </li>
          ))}
        </ul>
      ) : null}
    </ConfirmWithBlastRadius>
  )
}
