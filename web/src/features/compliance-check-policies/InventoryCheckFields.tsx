import { NativeSelect } from '@m7kni/ui'
import { useEffect, useState } from 'react'
import { Field } from '../../components'
import {
  createDeviceGroupsAPI,
  type DynamicPredicateOption,
} from '../fleet/device-groups-api'
import {
  factLabel,
  operatorLabel,
  valuelessOperator,
} from '../fleet/device-groups-panel'
import type { CheckPlatform, InventoryCheckInput } from './check-policy-api'

const emptyCheck: InventoryCheckInput = {
  name: '',
  predicate: { fact: '', op: '', value: '' },
}

export function InventoryCheckFields({
  check,
  onChange,
  platform,
}: {
  readonly check: InventoryCheckInput | undefined
  readonly onChange: (value: InventoryCheckInput | undefined) => void
  readonly platform: CheckPlatform
}) {
  const [options, setOptions] = useState<
    readonly DynamicPredicateOption[] | null
  >(null)
  const [failed, setFailed] = useState(false)
  const enabled = check !== undefined
  useEffect(() => {
    if (!enabled) return
    let active = true
    createDeviceGroupsAPI()
      .ruleOptions()
      .then(
        (items) => {
          if (active) {
            setOptions(items)
            setFailed(false)
          }
        },
        () => {
          if (active) setFailed(true)
        },
      )
    return () => {
      active = false
    }
  }, [enabled])
  const available = (options ?? []).filter(
    ({ fact }) =>
      fact === 'storage_free_gb' ||
      fact === 'storage_capacity_gb' ||
      (platform === 'macos' && fact.startsWith('custom_attribute.')),
  )
  const option = available.find(({ fact }) => fact === check?.predicate.fact)
  const setPredicate = (predicate: InventoryCheckInput['predicate']) => {
    if (check !== undefined) onChange({ ...check, predicate })
  }
  return (
    <fieldset>
      <legend>Inventory check</legend>
      <label>
        <input
          type="checkbox"
          checked={enabled}
          onChange={(event) =>
            onChange(event.currentTarget.checked ? emptyCheck : undefined)
          }
        />{' '}
        Require an inventory check
      </label>
      {check === undefined ? null : (
        <>
          <p>
            Checks use collected facts only. Missing or out-of-date facts remain
            Unknown.
          </p>
          {failed ? (
            <p role="alert">
              Inventory facts could not be loaded. To retry, reopen the policy
              editor.
            </p>
          ) : options === null ? (
            <p>Loading inventory facts…</p>
          ) : null}
          <Field id="check-policy-inventory-name" label="Check name">
            <input
              value={check.name}
              onChange={(event) =>
                onChange({ ...check, name: event.currentTarget.value })
              }
            />
          </Field>
          <Field
            id="check-policy-inventory-fact"
            label="Fact"
            hint={option?.source}
          >
            <NativeSelect
              value={check.predicate.fact}
              onChange={(event) => {
                const next = available.find(
                  ({ fact }) => fact === event.currentTarget.value,
                )
                setPredicate({
                  fact: next?.fact ?? '',
                  op: next?.operators[0] ?? '',
                  value: '',
                })
              }}
            >
              <option value="">Choose a collected fact</option>
              {option === undefined && check.predicate.fact !== '' ? (
                <option value={check.predicate.fact}>
                  Saved fact (not in the available list)
                </option>
              ) : null}
              {available.map((item) => (
                <option key={item.fact} value={item.fact}>
                  {factLabel(item)}
                </option>
              ))}
            </NativeSelect>
          </Field>
          <Field id="check-policy-inventory-operator" label="Comparison">
            <NativeSelect
              value={check.predicate.op}
              disabled={option === undefined}
              onChange={(event) =>
                setPredicate({
                  ...check.predicate,
                  op: event.currentTarget.value,
                  value: '',
                })
              }
            >
              <option value="">Choose a comparison</option>
              {option === undefined && check.predicate.op !== '' ? (
                <option value={check.predicate.op}>
                  {operatorLabel(check.predicate.op, undefined)}
                </option>
              ) : null}
              {option?.operators.map((op) => (
                <option key={op} value={op}>
                  {operatorLabel(op, option)}
                </option>
              ))}
            </NativeSelect>
          </Field>
          {valuelessOperator(option, check.predicate.op) ||
          ['present', 'absent'].includes(check.predicate.op) ? null : (
            <Field
              id="check-policy-inventory-value"
              label={option?.unit ? `Value (${option.unit})` : 'Value'}
            >
              {option?.choices?.length ? (
                <NativeSelect
                  value={check.predicate.value}
                  onChange={(event) =>
                    setPredicate({
                      ...check.predicate,
                      value: event.currentTarget.value,
                    })
                  }
                >
                  <option value="">Choose a value</option>
                  {option.choices.map((choice) => (
                    <option key={choice.value} value={choice.value}>
                      {choice.label}
                    </option>
                  ))}
                </NativeSelect>
              ) : check.predicate.op === 'one_of' ? (
                <textarea
                  value={check.predicate.value}
                  placeholder="One value per line"
                  onChange={(event) =>
                    setPredicate({
                      ...check.predicate,
                      value: event.currentTarget.value,
                    })
                  }
                />
              ) : (
                <input
                  value={check.predicate.value}
                  placeholder={
                    option?.valueKind === 'date-time'
                      ? '2027-01-15T00:00:00Z'
                      : undefined
                  }
                  disabled={option === undefined}
                  onChange={(event) =>
                    setPredicate({
                      ...check.predicate,
                      value: event.currentTarget.value,
                    })
                  }
                />
              )}
            </Field>
          )}
        </>
      )}
    </fieldset>
  )
}
