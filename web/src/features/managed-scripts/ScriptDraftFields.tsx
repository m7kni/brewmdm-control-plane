import { Input, NativeSelect, Textarea } from '@m7kni/ui'
import { useId, useState, type ChangeEvent } from 'react'
import { Button, Field } from '../../components'
import { HomebrewPathWarning } from './RootScriptWarnings'
import { ScriptRunAsField } from './ScriptRunAsField'
import {
  inferInterpreterFromFile,
  interpreterHint,
  isScriptRunAs,
  managedScriptLimits,
  utf8ByteLength,
  type ManagedScriptDraftInput,
  type ManagedScriptInterpreter,
  type ScriptDraftIssue,
  parameterNamePrefix,
  parameterSources,
} from './managed-scripts-api'

const maxTimeoutSeconds = Math.floor(
  managedScriptLimits.protocol.timeoutMillisecondsMaximum / 1000,
)

export function ScriptDraftFields({
  draft,
  busy = false,
  issue,
  onChange,
}: {
  readonly draft: ManagedScriptDraftInput
  readonly busy?: boolean
  readonly issue?: ScriptDraftIssue | null
  readonly onChange: (next: ManagedScriptDraftInput) => void
}) {
  const idPrefix = useId()
  const [uploadError, setUploadError] = useState('')
  const [timeoutEdit, setTimeoutEdit] = useState<{
    text: string
    milliseconds: number
  } | null>(null)
  const usedBytes = utf8ByteLength(draft.body)
  const maxBodyBytes = managedScriptLimits.protocol.bodyBytes

  async function handleFileSelect(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0]
    event.target.value = ''
    if (file === undefined) return
    setUploadError('')
    try {
      const content = await file.text()
      if (content.includes('\u0000')) {
        setUploadError(
          'This file contains binary NUL bytes and cannot be uploaded as a text script.',
        )
        return
      }
      const inferred = inferInterpreterFromFile(file.name, content)
      onChange({
        ...draft,
        interpreter: inferred ?? draft.interpreter,
        body: content,
      })
    } catch {
      setUploadError('The selected file could not be read.')
    }
  }

  function updateParameter(
    index: number,
    field: 'name' | 'value',
    value: string,
  ) {
    onChange({
      ...draft,
      parameters: draft.parameters.map((item, current) =>
        current === index ? { ...item, [field]: value } : item,
      ),
    })
  }

  // A value belongs to its own source, so a change of source clears it.
  function chooseSource(index: number, chosen: string) {
    const source = parameterSources.find((item) => item.value === chosen)?.value
    onChange({
      ...draft,
      parameters: draft.parameters.map((item, current) =>
        current === index
          ? {
              name: item.name,
              value: '',
              ...(source === undefined ? {} : { source }),
            }
          : item,
      ),
    })
  }

  function removeParameter(index: number) {
    onChange({
      ...draft,
      parameters: draft.parameters.filter((_, current) => current !== index),
    })
  }

  function addParameter() {
    if (draft.parameters.length >= managedScriptLimits.parameters) return
    onChange({
      ...draft,
      parameters: [
        ...draft.parameters,
        { name: parameterNamePrefix, value: '' },
      ],
    })
  }

  // Keep the user's text while it represents this draft, including an empty
  // or incomplete value that the draft validator must not accept.
  const timeoutSeconds =
    timeoutEdit?.milliseconds === draft.timeoutMilliseconds
      ? timeoutEdit.text
      : draft.timeoutMilliseconds === 0
        ? ''
        : Math.max(1, Math.round(draft.timeoutMilliseconds / 1000))

  return (
    <div className="ui-form-grid">
      <Field
        id={`${idPrefix}-file`}
        label="Upload script file (optional)"
        hint="Loads a local .sh, .zsh, .bash or .py file into the script body below."
        error={uploadError || undefined}
      >
        <Input
          type="file"
          accept=".sh,.zsh,.bash,.py,.txt,text/plain"
          disabled={busy}
          onChange={(event) => void handleFileSelect(event)}
        />
      </Field>

      <div className="ui-form-grid ui-form-columns">
        <Field
          id={`${idPrefix}-interpreter`}
          label="Interpreter"
          hint={interpreterHint(draft.interpreter)}
        >
          <NativeSelect
            value={draft.interpreter}
            disabled={busy}
            onChange={(event) =>
              onChange({
                ...draft,
                interpreter: event.target.value as ManagedScriptInterpreter,
              })
            }
          >
            <option value="zsh">zsh</option>
            <option value="bash">bash</option>
            <option value="python3">python3</option>
          </NativeSelect>
        </Field>

        <ScriptRunAsField
          id={`${idPrefix}-run-as`}
          error={issue?.field === 'runAs' ? issue.message : undefined}
          value={
            isScriptRunAs(draft.executionContext)
              ? draft.executionContext
              : undefined
          }
          disabled={busy}
          onChange={(executionContext) =>
            onChange({ ...draft, executionContext })
          }
        />
      </div>

      <Field
        id={`${idPrefix}-body`}
        label="Script body"
        error={issue?.field === 'body' ? issue.message : undefined}
        hint={`${usedBytes} / ${maxBodyBytes} UTF-8 bytes. Anyone who can open the script can read it, so leave out passwords and keys.`}
      >
        <Textarea
          rows={10}
          value={draft.body}
          disabled={busy}
          spellCheck={false}
          style={{ fontFamily: 'var(--font-mono)' }}
          onChange={(event) => onChange({ ...draft, body: event.target.value })}
        />
      </Field>
      <HomebrewPathWarning
        runAs={draft.executionContext}
        texts={[
          draft.body,
          ...draft.parameters.map((parameter) => parameter.value),
        ]}
      />

      <div className="ui-form-grid ui-form-columns">
        <Field
          id={`${idPrefix}-timeout`}
          label="Time-out (seconds)"
          error={issue?.field === 'timeout' ? issue.message : undefined}
          hint={`1 to ${maxTimeoutSeconds} seconds.`}
        >
          <Input
            type="number"
            min={1}
            max={maxTimeoutSeconds}
            step={1}
            value={timeoutSeconds}
            disabled={busy}
            onChange={(event) => {
              const { value, valueAsNumber } = event.currentTarget
              const milliseconds = Number.isInteger(valueAsNumber)
                ? valueAsNumber * 1000
                : 0
              setTimeoutEdit({ text: value, milliseconds })
              onChange({ ...draft, timeoutMilliseconds: milliseconds })
            }}
          />
        </Field>

        <Field
          id={`${idPrefix}-output`}
          label="Output cap per stream (bytes)"
          error={issue?.field === 'output' ? issue.message : undefined}
          hint={`1 to ${managedScriptLimits.protocol.outputBytesPerStreamMaximum} bytes each for standard output and standard error.`}
        >
          <Input
            type="number"
            min={1}
            max={managedScriptLimits.protocol.outputBytesPerStreamMaximum}
            step={1}
            value={draft.outputBytesPerStream}
            disabled={busy}
            onChange={(event) => {
              const parsed = event.target.valueAsNumber
              onChange({
                ...draft,
                outputBytesPerStream: Number.isFinite(parsed) ? parsed : 0,
              })
            }}
          />
        </Field>
      </div>

      <section
        aria-label="Optional parameters"
        className="ui-form-grid"
        aria-describedby={
          issue?.field === 'parameters'
            ? `${idPrefix}-parameters-error`
            : undefined
        }
      >
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: 'var(--space-2)',
          }}
        >
          <div>
            <strong>Optional parameters</strong>
            <p className="ui-text-secondary">
              {`Non-secret values set as variables before the script runs (up to ${managedScriptLimits.parameters}). Names start with PARAM_. Put double quotes around each variable in the script, as in "$PARAM_NAME". Never store secrets here.`}
            </p>
          </div>
          <Button
            variant="secondary"
            size="sm"
            disabled={
              busy || draft.parameters.length >= managedScriptLimits.parameters
            }
            onClick={addParameter}
          >
            Add parameter
          </Button>
        </div>

        {issue?.field === 'parameters' ? (
          <p
            className="ui-field__error"
            id={`${idPrefix}-parameters-error`}
            role="alert"
          >
            {issue.message}
          </p>
        ) : null}
        {draft.parameters.map((parameter, index) => (
          <div key={index} className="ui-form-grid ui-form-columns">
            <Field id={`${idPrefix}-param-name-${index}`} label="Name">
              <Input
                type="text"
                placeholder="PARAM_TARGET_DIR"
                value={parameter.name}
                disabled={busy}
                maxLength={managedScriptLimits.parameterNameBytes}
                onChange={(event) =>
                  updateParameter(index, 'name', event.target.value)
                }
              />
            </Field>
            <Field id={`${idPrefix}-param-source-${index}`} label="Value from">
              <NativeSelect
                value={parameter.source ?? ''}
                disabled={busy}
                onChange={(event) => chooseSource(index, event.target.value)}
              >
                <option value="">Typed here</option>
                {parameterSources.map((source) => (
                  <option key={source.value} value={source.value}>
                    {source.label}
                  </option>
                ))}
              </NativeSelect>
            </Field>
            {parameter.source === undefined ? (
              <Field id={`${idPrefix}-param-value-${index}`} label="Value">
                <Input
                  type="text"
                  placeholder="/Library/Logs"
                  value={parameter.value}
                  disabled={busy}
                  maxLength={managedScriptLimits.parameterValueBytes}
                  onChange={(event) =>
                    updateParameter(index, 'value', event.target.value)
                  }
                />
              </Field>
            ) : (
              <p className="ui-text-secondary">
                {
                  parameterSources.find(
                    (source) => source.value === parameter.source,
                  )?.hint
                }
              </p>
            )}
            <Button
              variant="ghost"
              size="sm"
              disabled={busy}
              onClick={() => removeParameter(index)}
            >
              Remove
            </Button>
          </div>
        ))}
      </section>
    </div>
  )
}
