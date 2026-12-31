import { operatorGuideHref } from '../../lib/runbook-links'
import { groupEditor } from '../settings-directory/settings-directory'
import {
  connectorStateLabels,
  connectorStateTones,
  type ConnectorRow,
} from '../settings-setup/connector-status'
import type { FeatureState, FeatureStatus } from './runtime-settings-api'
import { featureStateLabels, featureStateTones } from './runtime-settings-model'

export interface FeatureAction {
  readonly label: string
  /** A console path, a fragment of this page, or (external) an https address. */
  readonly href: string
  readonly external: boolean
}

export interface FeaturePresentation {
  readonly state: FeatureState | 'attention'
  readonly label: string
  readonly tone: 'success' | 'neutral' | 'warn' | 'outline' | 'danger'
  /** What the feature does, then what is missing or why it is unavailable. */
  readonly detail: string
  readonly reason: string | null
  /** The connector's own status, as Settings > Setup shows it. */
  readonly connector: {
    readonly name: string
    readonly evidence?: ConnectorRow['evidence']
    readonly label: string
    readonly tone: 'success' | 'neutral' | 'warn' | 'outline' | 'danger'
  } | null
  readonly actions: readonly FeatureAction[]
}

/** Filters by the status the operator sees, including connector attention. */
export function filterFeatureRows<
  Row extends FeatureStatus & { readonly view: FeaturePresentation },
>(rows: readonly Row[], search: string, status: string): readonly Row[] {
  const needle = search.trim().toLowerCase()
  return rows.filter(
    ({ name, view }) =>
      (status === '' || view.state === status) &&
      (needle === '' ||
        [name, view.detail, view.reason, view.connector?.name].some((text) =>
          text?.toLowerCase().includes(needle),
        )),
  )
}

export function featureRowId(id: string): string {
  return `feature-${id}`
}

/**
 * One feature as this session reads it: the server's state, the state of the
 * connector that supplies it (read once, for Setup, the dashboard and here) and
 * the actions this session can take. A connector that was not read changes
 * nothing about the server's state and is shown as unread.
 */
export function featurePresentation(
  feature: FeatureStatus,
  features: readonly FeatureStatus[],
  connectors: readonly ConnectorRow[],
  writable: boolean,
): FeaturePresentation {
  const connector =
    feature.state === 'on' && feature.connector
      ? connectors.find(({ id }) => id === feature.connector)
      : undefined
  const actions: FeatureAction[] = []
  let reason: string | null = null
  let state: FeaturePresentation['state'] = feature.state

  const prerequisite = feature.prerequisite ?? null
  if (prerequisite?.kind === 'start-up')
    reason = `Set where the server starts: ${prerequisite.keys.join(', ')}.`
  if (prerequisite?.kind === 'feature') {
    const needed = features.find(({ id }) => id === prerequisite.feature)
    if (needed !== undefined)
      actions.push({
        label: `Go to ${needed.name}`,
        href: `#${featureRowId(needed.id)}`,
        external: false,
      })
  }
  if (prerequisite !== null && prerequisite.guide !== null)
    actions.push({
      label:
        prerequisite.kind === 'host'
          ? 'Open the import instructions'
          : 'Open the start-up instructions',
      href: operatorGuideHref(prerequisite.guide),
      external: true,
    })

  if (connector !== undefined) {
    if (connector.state === 'not-configured') state = 'needs-setup'
    if (connector.state === 'attention') state = 'attention'
    if (connector.state !== 'configured') reason = connector.detail
    if (connector.action !== null)
      actions.push({ ...connector.action, external: false })
  }
  const appleBusinessSetup =
    feature.id === 'apple-business' ? groupEditor('apple-business') : null
  if (appleBusinessSetup !== null)
    actions.push({
      label: 'Open Apple Business in Setup',
      href: appleBusinessSetup,
      external: false,
    })
  if (feature.settingKey !== null)
    actions.push({
      label: writable ? 'Change the setting' : 'View the setting',
      href: `#setting-${feature.settingKey}`,
      external: false,
    })

  const needsServerSetup =
    feature.id === 'mdm' &&
    state === 'needs-setup' &&
    prerequisite?.kind === 'start-up'
  return {
    state,
    label: needsServerSetup
      ? 'Needs server setup'
      : state === 'attention'
        ? 'Needs attention'
        : featureStateLabels[state],
    tone: state === 'attention' ? 'danger' : featureStateTones[state],
    detail: feature.detail,
    reason,
    connector:
      connector === undefined
        ? null
        : {
            name: connector.name,
            evidence: connector.evidence,
            label: connectorStateLabels[connector.state],
            tone: connectorStateTones[connector.state],
          },
    actions,
  }
}
