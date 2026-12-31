import { useConnectorDraft } from './use-connector-draft'
import { useState, type FormEvent } from 'react'
import { Button, Field, Panel, QueryBoundary } from '../../components'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/session-elevation'
import { useConsoleQuery } from '../../lib/use-console-query'
import { ConfirmedAction } from './ConfirmedAction'

export type GitCredentialView = {
  revision: number
  saved: boolean
  needsReplacement?: boolean
}

/** Reads whether a token is saved, or replaces it. The token never comes back. */
export async function gitCredentialRequest(
  cookie: string,
  send: typeof fetch,
  body?: { expectedRevision: number; token: string | null },
  signal?: AbortSignal,
  purpose: 'git-credential' | 'git-proposal-token' = 'git-credential',
): Promise<GitCredentialView> {
  const csrf = readCSRFCookie(cookie)
  if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
  const response = await send(`/api/v1/settings/${purpose}`, {
    method: body === undefined ? 'GET' : 'PUT',
    credentials: 'same-origin',
    redirect: 'error',
    headers: {
      'X-CSRF-Token': csrf,
      ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    ...(signal === undefined ? {} : { signal }),
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  const value = (await response.json()) as Partial<GitCredentialView> | null
  if (
    typeof value?.revision !== 'number' ||
    !Number.isSafeInteger(value.revision) ||
    typeof value.saved !== 'boolean' ||
    (value.needsReplacement !== undefined &&
      typeof value.needsReplacement !== 'boolean')
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    revision: value.revision,
    saved: value.saved,
    ...(value.needsReplacement ? { needsReplacement: true } : {}),
  }
}

export function GitCredentialPanel({
  writable,
  proposal = false,
}: {
  writable: boolean
  proposal?: boolean
}) {
  const purpose = proposal ? 'git-proposal-token' : 'git-credential'
  const query = useConsoleQuery({
    key: purpose,
    load: (signal) =>
      gitCredentialRequest(document.cookie, fetch, undefined, signal, purpose),
  })
  const [busy, setBusy] = useState(false)
  const draft = useConnectorDraft(busy)
  const [error, setError] = useState('')
  async function save(revision: number, token: string | null) {
    setBusy(true)
    setError('')
    try {
      await gitCredentialRequest(
        document.cookie,
        fetch,
        {
          expectedRevision: revision,
          token,
        },
        undefined,
        purpose,
      )
      draft.clear()
      query.reload()
      return true
    } catch {
      setError(
        'The token was not changed. Check your access, or refresh the page and try again.',
      )
      return false
    } finally {
      setBusy(false)
    }
  }
  function submit(event: FormEvent<HTMLFormElement>, revision: number) {
    event.preventDefault()
    const form = event.currentTarget
    const token = String(new FormData(form).get('token') ?? '').trim()
    void save(revision, token).then((saved) => {
      if (saved) form.reset()
    })
  }
  return (
    <Panel>
      <h2 id={purpose} className="font-semibold">
        {proposal
          ? 'Configuration proposal token'
          : 'Configuration repository token'}
      </h2>
      <p>
        {proposal
          ? 'Save the repository first. To propose changes to groups or software assignments, use a separate fine-grained GitHub token for that repository only. If you change repositories, replace the token. Give Contents and Pull requests read and write access. Comparisons and plans never use it.'
          : 'Needed only for a private repository. On GitHub, create a fine-grained personal access token for that one repository, with read-only access to its contents.'}
      </p>
      {proposal ? (
        <>
          <p>
            Anyone with this token can change repository files and open or merge
            pull requests where repository rules allow.
          </p>
          <p>
            BrewMDM only creates a new branch, commits the edit there and opens
            a pull request. It never writes to the saved branch or merges.
          </p>
        </>
      ) : null}
      <QueryBoundary
        state={query.state}
        subject={proposal ? 'proposal token' : 'repository token'}
        capability="governance.read"
        empty={{ when: () => false, view: null }}
        onRetry={query.reload}
      >
        {({ revision, saved, needsReplacement }) => (
          <>
            <p role="status">
              {needsReplacement
                ? 'The repository has changed. Enter the proposal token again for this repository.'
                : saved
                  ? 'A token is saved. It cannot be shown again.'
                  : proposal
                    ? 'No proposal token is saved. Groups and assignments managed in Git stay read-only.'
                    : 'No token is saved. The repository must be public.'}
            </p>
            {error ? (
              <p className="text-fail" role="alert">
                {error}
              </p>
            ) : null}
            {writable ? (
              <form
                onChange={draft.onChange}
                onReset={draft.clear}
                className="flex min-w-0 flex-col gap-4"
                onSubmit={(event) => submit(event, revision)}
              >
                <Field
                  id={proposal ? 'git-proposal-token-input' : 'git-token'}
                  label={
                    proposal
                      ? saved
                        ? 'Replacement proposal token'
                        : 'Proposal token'
                      : saved
                        ? 'Replacement token'
                        : 'Token'
                  }
                >
                  <input
                    name="token"
                    disabled={busy}
                    type="password"
                    autoComplete="new-password"
                    required
                  />
                </Field>
                <div className="flex flex-wrap gap-2">
                  <Button type="submit" disabled={busy}>
                    {proposal ? 'Save proposal token' : 'Save token'}
                  </Button>
                  {draft.dirty ? (
                    <Button type="reset" variant="secondary">
                      Cancel edit
                    </Button>
                  ) : null}
                  {saved ? (
                    <ConfirmedAction
                      key={revision}
                      label={
                        proposal ? 'Remove proposal token' : 'Remove token'
                      }
                      confirm={
                        proposal
                          ? 'Remove proposal token now'
                          : 'Remove token now'
                      }
                      consequence={
                        proposal
                          ? 'You can still plan and apply changes, but you cannot open new pull requests here.'
                          : 'The server can then read only a public repository, and GitHub allows it fewer requests.'
                      }
                      busy={busy}
                      onConfirm={() => void save(revision, null)}
                    />
                  ) : null}
                </div>
              </form>
            ) : null}
          </>
        )}
      </QueryBoundary>
    </Panel>
  )
}
