import { NativeSelect } from '@m7kni/ui'
import { useRef, useState } from 'react'
import { Button, Dialog, Field } from '../../components'
import { accessFieldHint } from '../fleet/device-details-api'
import {
  type CustomAttributeDefinition,
  type CustomAttributeSubject,
  type CustomAttributeType,
  type CustomAttributeValue,
  writeCustomAttributeValue,
} from './custom-attributes-api'

export function parseAdminAttributeValue(
  type: CustomAttributeType,
  input: string,
): CustomAttributeValue['value'] | undefined {
  switch (type) {
    case 'integer': {
      const number = Number(input)
      return /^-?\d+$/.test(input) && Number.isSafeInteger(number)
        ? number
        : undefined
    }
    case 'boolean':
      return input === 'true' ? true : input === 'false' ? false : undefined
    case 'date-time':
      return input.trim() === '' ? undefined : input.trim()
    case 'string':
      return input
  }
}

export function CustomAttributeValueEditor({
  definitions,
}: {
  definitions: readonly CustomAttributeDefinition[]
}) {
  const [open, setOpen] = useState(false)
  const [definitionId, setDefinitionId] = useState('')
  const [subjectKind, setSubjectKind] =
    useState<CustomAttributeSubject>('enrolment')
  const [deviceId, setDeviceId] = useState('')
  const [input, setInput] = useState('')
  const [feedback, setFeedback] = useState('')
  const [saving, setSaving] = useState(false)
  const busy = useRef(false)
  const definition = definitions.find(
    (item) => item.definitionId === definitionId,
  )
  const editable = definitions.filter((item) => !item.readOnly)
  const value = definition
    ? parseAdminAttributeValue(definition.valueType, input)
    : undefined
  const canWrite =
    definition !== undefined &&
    !definition.readOnly &&
    deviceId.trim() !== '' &&
    !saving
  const write = async (next: CustomAttributeValue['value']) => {
    if (busy.current || !definition || !canWrite) return
    busy.current = true
    setSaving(true)
    setFeedback('')
    try {
      await writeCustomAttributeValue({
        subjectKind,
        deviceId: deviceId.trim(),
        definitionId,
        value: next,
      })
      setInput('')
      setFeedback(next === null ? 'Value cleared.' : 'Value saved.')
    } catch {
      setFeedback(
        'The value change could not be confirmed. Check the device ID, value and your access. If the result is unclear, check the audit log before retrying.',
      )
    } finally {
      setSaving(false)
      busy.current = false
    }
  }
  return (
    <>
      <Button
        variant="secondary"
        disabled={editable.length === 0}
        onClick={() => setOpen(true)}
      >
        Set or clear value
      </Button>
      {editable.length !== definitions.length && <span>{accessFieldHint}</span>}
      <Dialog
        open={open}
        title="Set or clear a device value"
        onClose={() => {
          if (busy.current) return
          setDefinitionId('')
          setSubjectKind('enrolment')
          setDeviceId('')
          setInput('')
          setFeedback('')
          setOpen(false)
        }}
        actions={
          <>
            <Button
              variant="secondary"
              disabled={!canWrite}
              onClick={() => void write(null)}
            >
              Clear value
            </Button>
            <Button
              disabled={!canWrite || value === undefined}
              onClick={() => {
                if (value !== undefined) void write(value)
              }}
            >
              Save value
            </Button>
          </>
        }
      >
        <div className="console-create-dialog__form">
          <Field id="admin-attribute-definition" label="Definition">
            <NativeSelect
              id="admin-attribute-definition"
              value={definitionId}
              disabled={saving}
              onChange={(event) => {
                setDefinitionId(event.target.value)
                setInput('')
                setFeedback('')
              }}
            >
              <option value="">Choose a definition</option>
              {definitions.map((item) => (
                <option
                  key={item.definitionId}
                  value={item.definitionId}
                  disabled={item.readOnly}
                >
                  {item.name}
                  {item.readOnly ? ' (read-only)' : ''}
                </option>
              ))}
            </NativeSelect>
          </Field>
          <Field id="admin-attribute-subject" label="Device record type">
            <NativeSelect
              id="admin-attribute-subject"
              value={subjectKind}
              disabled={saving}
              onChange={(event) => {
                setSubjectKind(
                  event.target.value === 'endpoint' ? 'endpoint' : 'enrolment',
                )
                setFeedback('')
              }}
            >
              <option value="enrolment">MDM-only enrolment</option>
              <option value="endpoint">Agent device</option>
            </NativeSelect>
          </Field>
          <Field
            id="admin-attribute-device"
            label={
              subjectKind === 'enrolment'
                ? 'MDM enrolment ID'
                : 'Agent device ID'
            }
          >
            <input
              id="admin-attribute-device"
              value={deviceId}
              disabled={saving}
              onChange={(event) => {
                setDeviceId(event.target.value)
                setFeedback('')
              }}
            />
          </Field>
          <Field id="admin-attribute-value" label="Value">
            {definition?.valueType === 'boolean' ? (
              <NativeSelect
                id="admin-attribute-value"
                value={input}
                disabled={definition.readOnly || saving}
                onChange={(event) => setInput(event.target.value)}
              >
                <option value="">Choose a value</option>
                <option value="true">True</option>
                <option value="false">False</option>
              </NativeSelect>
            ) : (
              <input
                id="admin-attribute-value"
                value={input}
                disabled={!definition || definition.readOnly || saving}
                placeholder={
                  definition?.valueType === 'date-time'
                    ? '2026-01-01T12:00:00Z'
                    : undefined
                }
                onChange={(event) => setInput(event.target.value)}
              />
            )}
          </Field>
          {feedback ? <p role="status">{feedback}</p> : null}
        </div>
      </Dialog>
    </>
  )
}
