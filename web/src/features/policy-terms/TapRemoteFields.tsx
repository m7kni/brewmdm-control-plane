import { Input } from '@m7kni/ui'
import { Button, Field } from '../../components'
import {
  allowedTapNames,
  canPinRemote,
  changedRemoteEffect,
  defaultRemote,
  isOfficialTap,
  remoteProblem,
  type TapRemoteDraft,
  type TapRemoteRefusal,
} from './tap-remotes'

/** One remote field for each allowed tap that can carry one. */
export function TapRemoteFields({
  allowed,
  value,
  refusal,
  onChange,
}: {
  readonly allowed: readonly string[]
  readonly value: TapRemoteDraft
  /** The server's refusal of one remote, or of the list. */
  readonly refusal: TapRemoteRefusal | null
  readonly onChange: (next: TapRemoteDraft) => void
}) {
  const taps = allowedTapNames(allowed).filter((tap) => !isOfficialTap(tap))
  if (taps.length === 0) return null
  return (
    <fieldset>
      <legend>Tap remotes</legend>
      <p>{changedRemoteEffect}</p>
      {refusal === null || refusal.tap !== null ? null : (
        <p role="alert">{refusal.text}</p>
      )}
      {taps.map((tap) => {
        const remote = (value[tap] ?? '').trim()
        if (remote === '' && !canPinRemote(tap))
          return <p key={tap}>No remote can be set for {tap}.</p>
        return (
          <div key={tap}>
            <Field
              id={`policy-terms-remote-${tap}`}
              label={`Remote for ${tap}`}
              hint={
                remote !== ''
                  ? undefined
                  : canPinRemote(tap)
                    ? `Uses the default remote, ${defaultRemote(tap)}, unless a published Brewfile names another.`
                    : undefined
              }
              error={
                remote === ''
                  ? undefined
                  : canPinRemote(tap)
                    ? (remoteProblem(remote) ??
                      (refusal?.tap === tap ? refusal.text : undefined))
                    : 'No remote can be set for this name. Remove it.'
              }
            >
              <Input
                spellCheck={false}
                value={value[tap] ?? ''}
                onChange={(event) =>
                  onChange({ ...value, [tap]: event.target.value })
                }
              />
            </Field>
            {remote === '' ? null : (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => onChange({ ...value, [tap]: '' })}
              >
                Remove remote for {tap}
              </Button>
            )}
          </div>
        )
      })}
    </fieldset>
  )
}
