import { useContext, useRef, useState, type ReactNode } from 'react'
import { NativeSelect } from '@m7kni/ui'
import { Link } from 'react-router'
import { CapabilityContext } from '../../auth/CapabilityContext'
import { consoleLinkVisible } from '../../lib/console-links'
import scriptLimits from '../../../../internal/customattribute/script-limits.v1.json' with { type: 'json' }
import { Button, ConfirmWithBlastRadius, Dialog, Field } from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import {
  interpreterHint,
  type ScriptRunAs,
} from '../managed-scripts/managed-scripts-api'
import { HomebrewPathWarning } from '../managed-scripts/RootScriptWarnings'
import { ScriptRunAsField } from '../managed-scripts/ScriptRunAsField'
import { settingHref } from '../runtime-settings/runtime-settings-model'
import {
  createCustomAttributes,
  type CustomAttributeDefinition,
  type CustomAttributeInterpreter,
  type CustomAttributeScript,
} from './custom-attributes-api'

export const scriptScheduleSettingKey = 'customAttributes.scriptIntervalSeconds'

/** The shipped interval means the script follows the schedule in Settings. */
export function followsSettingsSchedule(
  script: Pick<CustomAttributeScript, 'intervalSeconds'>,
): boolean {
  return (
    (script.intervalSeconds ?? scriptLimits.intervalDefaultSeconds) ===
    scriptLimits.intervalDefaultSeconds
  )
}

/** The interval to publish, or null when the text is not a valid one. */
export function parseScriptInterval(text: string): number | undefined | null {
  if (text.trim() === '') return undefined
  const seconds = Number(text)
  return Number.isInteger(seconds) &&
    seconds >= scriptLimits.intervalMinimumSeconds &&
    seconds <= scriptLimits.intervalMaximumSeconds
    ? seconds
    : null
}

/** The set to publish: one definition's script replaced, or removed by null. */
export function withDefinitionScript(
  definitions: readonly CustomAttributeDefinition[],
  definitionId: string,
  script: CustomAttributeScript | null,
): readonly CustomAttributeDefinition[] {
  return definitions.map((definition) => {
    if (definition.definitionId !== definitionId) return definition
    const { script: _previous, ...rest } = definition
    return script === null ? rest : { ...rest, script }
  })
}

export function ScriptScheduleNote() {
  const session = useContext(CapabilityContext)
  const canOpenSettings =
    session !== null && consoleLinkVisible('runtime-settings', session)
  return (
    <p>
      Publishing sends the script to every Mac whose agent can run it. It runs
      on the schedule in{' '}
      {canOpenSettings ? (
        <Link to={settingHref(scriptScheduleSettingKey)}>Settings</Link>
      ) : (
        'Settings'
      )}
      .
    </p>
  )
}

/** Confirms a publish that puts new code on every Mac that runs scripts. */
export function ConfirmScriptPublish({
  name,
  runAs,
  children,
  ...controls
}: {
  readonly name: string
  readonly runAs: ScriptRunAs | undefined
  readonly busy?: boolean
  readonly confirmDisabled?: boolean
  readonly onCancel: () => void
  readonly onConfirm: () => void
  readonly children?: ReactNode
}) {
  return (
    <ConfirmWithBlastRadius
      open
      title="Publish this script to Macs?"
      actionLabel="Publish to Macs"
      object={{ kind: 'Custom attribute', name }}
      blastRadius="Every Mac whose agent can run attribute scripts."
      impact={{
        kind: 'irreversible',
        description:
          runAs === 'signed-in-user'
            ? 'Each Mac runs this script as the signed-in user, soon after it next checks in, and then on its schedule. With nobody signed in, it waits.'
            : 'Each Mac runs this script as root soon after it next checks in, and then on its schedule.',
        notUndone:
          'Removing or replacing the script later does not reverse anything it has already done on a Mac.',
      }}
      {...controls}
    >
      {children}
    </ConfirmWithBlastRadius>
  )
}

/**
 * Publishes the next immutable revision of one definition's script. The
 * request names the set it was built from, so a repeat or a stale page is
 * refused by the server and never overwrites another change.
 */
export function CustomAttributeScriptEditor({
  definition,
  definitions,
  revision,
  disabled,
  onClose,
  onPublished,
  onReload,
}: {
  readonly definition: CustomAttributeDefinition & {
    readonly script: CustomAttributeScript
  }
  readonly definitions: readonly CustomAttributeDefinition[]
  readonly revision: number
  readonly disabled: boolean
  readonly onClose: () => void
  readonly onPublished: (message: string) => void
  readonly onReload: () => void
}) {
  const { script } = definition
  const [runAs, setRunAs] = useState(script.runAs)
  const [interpreter, setInterpreter] = useState(script.interpreter)
  const [body, setBody] = useState(script.body)
  const [intervalText, setIntervalText] = useState(
    followsSettingsSchedule(script) ? '' : String(script.intervalSeconds),
  )
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  // What waits for confirmation: a script to publish, or null to remove it.
  const [pending, setPending] = useState<CustomAttributeScript | null>()
  const busy = useRef(false)
  const intervalSeconds = parseScriptInterval(intervalText)
  const locked = disabled || saving

  async function publish(next: CustomAttributeScript | null) {
    if (busy.current || locked) return
    busy.current = true
    setSaving(true)
    setError('')
    try {
      await createCustomAttributes(
        revision,
        withDefinitionScript(definitions, definition.definitionId, next),
      )
      onPublished(
        next === null
          ? `Removed the script from ${definition.name}.`
          : `Published the script for ${definition.name}.`,
      )
    } catch (caught: unknown) {
      const conflict =
        caught instanceof ConsoleAPIError &&
        caught.cause.kind === 'http-status' &&
        caught.cause.status === 409
      setError(
        conflict
          ? 'The custom attributes changed after this page loaded, so nothing was published. The definitions are being reloaded. Check the current revision, then publish again.'
          : `Publishing could not be confirmed. ${caught instanceof ConsoleAPIError ? consoleAPIErrorMessage(caught) : 'The browser could not complete the request.'} The definitions are being reloaded. Check the current revision before you publish again.`,
      )
      onReload()
    } finally {
      busy.current = false
      setSaving(false)
      setPending(undefined)
    }
  }

  return (
    <>
      <Dialog
        open
        title={`Edit the script for ${definition.name}`}
        onClose={() => {
          if (!busy.current) onClose()
        }}
        actions={
          <>
            <Button
              variant="destructive"
              disabled={locked}
              onClick={() => setPending(null)}
            >
              Remove script
            </Button>
            <Button
              loading={saving}
              disabled={
                locked ||
                runAs === undefined ||
                body.trim() === '' ||
                intervalSeconds === null
              }
              onClick={() => {
                if (runAs === undefined) return
                setPending({
                  runAs,
                  interpreter,
                  body,
                  ...(typeof intervalSeconds === 'number'
                    ? { intervalSeconds }
                    : {}),
                })
              }}
            >
              Publish script
            </Button>
          </>
        }
      >
        <div className="console-create-dialog__form">
          <p>
            Current revision: {script.revision ?? 1}. A change publishes the
            next revision and marks collected values stale until each Mac
            reports again.
          </p>
          {script.runAs === undefined ? (
            <p>
              No Mac runs this script until you choose who it runs as and
              publish it.
            </p>
          ) : null}
          <ScriptRunAsField
            id="attribute-script-run-as"
            value={runAs}
            disabled={locked}
            onChange={setRunAs}
          />
          <Field
            id="attribute-script-interpreter"
            label="Interpreter"
            hint={interpreterHint(interpreter)}
          >
            <NativeSelect
              disabled={locked}
              value={interpreter}
              onChange={(event) =>
                setInterpreter(event.target.value as CustomAttributeInterpreter)
              }
            >
              {scriptLimits.interpreters.map((name) => (
                <option key={name} value={name}>
                  {name}
                </option>
              ))}
            </NativeSelect>
          </Field>
          <Field id="attribute-script-body" label="Script">
            <textarea
              rows={6}
              maxLength={scriptLimits.bodyMaximumBytes}
              disabled={locked}
              value={body}
              onChange={(event) => setBody(event.target.value)}
            />
          </Field>
          <HomebrewPathWarning runAs={runAs} texts={[body]} />
          <Field
            id="attribute-script-interval"
            label="Own interval (seconds)"
            hint={`Leave empty to follow the schedule in Settings. ${scriptLimits.intervalDefaultSeconds} also follows it.`}
            error={
              intervalSeconds === null
                ? `Enter ${scriptLimits.intervalMinimumSeconds} to ${scriptLimits.intervalMaximumSeconds} seconds.`
                : undefined
            }
          >
            <input
              type="number"
              min={scriptLimits.intervalMinimumSeconds}
              max={scriptLimits.intervalMaximumSeconds}
              disabled={locked}
              value={intervalText}
              onChange={(event) => setIntervalText(event.target.value)}
            />
          </Field>
          <ScriptScheduleNote />
          {error === '' ? null : <p role="alert">{error}</p>}
        </div>
      </Dialog>
      {pending ? (
        <ConfirmScriptPublish
          name={definition.name}
          runAs={pending.runAs}
          busy={saving}
          confirmDisabled={disabled}
          onCancel={() => setPending(undefined)}
          onConfirm={() => void publish(pending)}
        >
          <p>
            Values collected so far are marked stale until each Mac reports
            again.
          </p>
        </ConfirmScriptPublish>
      ) : null}
      <ConfirmWithBlastRadius
        open={pending === null}
        title="Remove this script?"
        actionLabel="Remove script"
        object={{ kind: 'Custom attribute', name: definition.name }}
        blastRadius="Every Mac that runs this script, and every value it has collected."
        impact={{
          kind: 'irreversible',
          description:
            'Macs stop running the script when they next check in. Every value it has collected is marked stale, and a later report from a Mac can replace that value with an empty one. The attribute itself stays.',
          notUndone:
            'Adding the script again starts a new revision. It does not bring back a value that a later report has replaced.',
        }}
        busy={saving}
        confirmDisabled={disabled}
        onCancel={() => setPending(undefined)}
        onConfirm={() => void publish(null)}
      />
    </>
  )
}
