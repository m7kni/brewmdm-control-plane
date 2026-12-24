import { Input, Textarea } from '@m7kni/ui'
import { Field } from '../../components'
import { GitProposal } from '../code-ownership/GitProposal'
import {
  createDeviceGroupsAPI,
  parseDynamicRule,
  type DynamicPredicateOption,
  type DynamicRule,
} from '../fleet/device-groups-api'
import {
  DynamicRuleEditor,
  editableDynamicRule,
} from '../fleet/device-groups-panel'

type State = {
  name: string
  description: string
  rule: DynamicRule
  options: readonly DynamicPredicateOption[]
}
const groups = createDeviceGroupsAPI()

export function GitGroupProposal({ groupId }: { groupId: string }) {
  return (
    <GitProposal<State>
      resource="groups"
      id={groupId}
      prepare={async (raw) => {
        const spec = raw as Partial<State>
        if (
          typeof spec?.name !== 'string' ||
          (spec.description !== undefined &&
            typeof spec.description !== 'string')
        )
          throw new Error()
        return {
          name: spec.name,
          description: spec.description ?? '',
          rule: parseDynamicRule(spec.rule),
          options: await groups.ruleOptions(),
        }
      }}
      serialize={({ name, description, rule, options }) => {
        const valid = editableDynamicRule(rule, options)
        return valid && name.trim()
          ? { name, ...(description ? { description } : {}), rule: valid }
          : null
      }}
      fields={(state, change, busy) => {
        const { name, description, rule, options } = state
        const validRule = editableDynamicRule(rule, options)
        return (
          <>
            <Field id="proposal-name" label="Group name">
              <Input
                value={name}
                required
                disabled={busy}
                onChange={(event) =>
                  change({ ...state, name: event.target.value })
                }
              />
            </Field>
            <Field id="proposal-description" label="Description">
              <Textarea
                value={description}
                disabled={busy}
                onChange={(event) =>
                  change({ ...state, description: event.target.value })
                }
              />
            </Field>
            <DynamicRuleEditor
              rule={rule}
              options={options}
              disabled={busy}
              onChange={(rule) => change({ ...state, rule })}
              groupPicker={{ client: groups, editingID: groupId }}
            />
            {!validRule && <p>Complete the rule with the available options.</p>}
          </>
        )
      }}
    />
  )
}
