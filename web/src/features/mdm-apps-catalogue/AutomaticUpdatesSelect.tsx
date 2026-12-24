import { NativeSelect } from '@m7kni/ui'
import { ConfirmWithBlastRadius } from '../../components/confirm-with-blast-radius'
import {
  automaticUpdateChoices,
  type AutomaticUpdates,
  type InstalledAppCount,
  type InstalledApps,
} from './apps-catalogue-api'

const labels: Record<AutomaticUpdates, string> = {
  'always-on': 'Always on',
  'store-settings': 'Use the device’s App Store settings',
  'always-off': 'Always off',
}

export function AutomaticUpdatesSelect({
  label,
  value,
  disabled,
  onChange,
}: {
  readonly label: string
  readonly value: AutomaticUpdates
  readonly disabled: boolean
  readonly onChange: (choice: AutomaticUpdates) => void
}) {
  return (
    <label>
      {label}
      <NativeSelect
        value={value}
        disabled={disabled}
        onChange={(event) => {
          const choice = automaticUpdateChoices.find(
            (entry) => entry === event.target.value,
          )
          if (choice !== undefined) onChange(choice)
        }}
      >
        {automaticUpdateChoices.map((choice) => (
          <option key={choice} value={choice}>
            {labels[choice]}
          </option>
        ))}
      </NativeSelect>
    </label>
  )
}

export function AutomaticUpdatesHelp() {
  return (
    <>
      <p className="m-0 text-sm text-ink-muted">
        For apps sent as a declaration to iOS, iPadOS, macOS or visionOS 26 or
        later. The device checks about once a day and installs in its own time.
        An iPhone or iPad updates an app while it is locked, so one that never
        locks can stay behind.
      </p>
      <p className="m-0 text-sm text-ink-muted">
        Devices that already have the app get the change too, a batch at a time.
        You see how many before you save.
      </p>
    </>
  )
}

const reached = (count: InstalledAppCount, choice: AutomaticUpdates) =>
  choice === 'always-on' ? count.devices - count.alwaysOn : count.devices

/**
 * The most devices whose installed app these group choices can revise. Only the
 * server knows what each device ends up with, so a group it does not count yet
 * is bounded by every device that has the app.
 */
export function groupUpdateReach(
  installed: InstalledApps,
  choices: ReadonlyMap<string, AutomaticUpdates>,
): number {
  let sum = 0
  let most = 0
  for (const [groupId, choice] of choices) {
    const everywhere = reached(installed, choice)
    const group = installed.groups.get(groupId)
    sum += group === undefined ? everywhere : reached(group, choice)
    most = Math.max(most, everywhere)
  }
  return Math.min(sum, most)
}

/** Devices whose installed app a direct assignment's choice can revise. */
export function directUpdateReach(
  installed: InstalledApps,
  saved: AutomaticUpdates | null,
  choice: AutomaticUpdates,
): number {
  return choice === saved ? 0 : reached(installed, choice)
}

export function ConfirmAutomaticUpdates({
  app,
  devices,
  upTo,
  onCancel,
  onConfirm,
}: {
  readonly app: string
  readonly devices: number
  readonly upTo: boolean
  readonly onCancel: () => void
  readonly onConfirm: () => void
}) {
  const count = devices === 1 ? '1 device' : `${devices} devices`
  return (
    <ConfirmWithBlastRadius
      open
      title="Change automatic updates for installed apps?"
      actionLabel="Save and change installed apps"
      object={{ kind: 'App', name: app }}
      blastRadius={`${upTo ? 'Up to ' : ''}${count} already ${devices === 1 ? 'has' : 'have'} this app and will get the new setting.`}
      impact={{
        kind: 'irreversible',
        description:
          'A device may install the app again, and the app may lose the data it keeps there. Apple does not say whether that data stays.',
        notUndone: 'Changing the setting back does not restore lost data.',
      }}
      onCancel={onCancel}
      onConfirm={onConfirm}
    />
  )
}
