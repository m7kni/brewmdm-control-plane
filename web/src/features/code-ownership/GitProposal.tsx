import { NativeSelect, NativeSelectOption } from '@m7kni/ui'
import { useState, useId, type FormEvent, type ReactNode } from 'react'
import { Link } from 'react-router'

import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, Field, QueryBoundary } from '../../components'
import {
  useBusyOverlay,
  useUnsavedChanges,
} from '../../components/unsaved-changes'
import { readCSRFCookie } from '../../lib/csrf-cookie'
import { useConsoleQuery } from '../../lib/use-console-query'
import { gitCredentialRequest } from '../runtime-settings/GitCredentialPanel'
type Draft = {
  repository: string
  ref: string
  commit: string
  revision: string
  shared: boolean
  environment: 'preprod' | 'prod'
  spec: unknown
}
type PullRequest = { url: string; auditIncomplete?: boolean }
type Edit = { revision: string; target: string; spec: object }

type Resource = 'groups' | 'package-assignments' | 'app-store-assignments'
type Editor<S> = {
  resource: Resource
  id: string
  prepare: (raw: unknown) => Promise<S>
  fields: (state: S, change: (s: S) => void, busy: boolean) => ReactNode
  serialize: (state: S) => object | null
}

// A catalogue can show many assignments at once. Share only a pending
// status read within the current session. Never cache the result.
const pending = new WeakMap<object, ReturnType<typeof gitCredentialRequest>>()
function tokenStatus(session: object) {
  const existing = pending.get(session)
  if (existing) return existing
  const query = gitCredentialRequest(
    document.cookie,
    fetch,
    undefined,
    undefined,
    'git-proposal-token',
  ).finally(() => pending.delete(session))
  pending.set(session, query)
  return query
}

class ProposalRefusal extends Error {}

async function request(resource: Resource, id: string, edit?: Edit) {
  const csrf = readCSRFCookie(document.cookie)
  if (!csrf)
    throw new ProposalRefusal('Sign in again before proposing a change.')
  const response = await fetch(
    `/api/v1/fleet-config/git-${resource}/${encodeURIComponent(id)}/proposal`,
    {
      method: edit ? 'POST' : 'GET',
      credentials: 'same-origin',
      redirect: 'error',
      cache: 'no-store',
      headers: {
        'X-CSRF-Token': csrf,
        ...(edit ? { 'Content-Type': 'application/json' } : {}),
      },
      ...(edit ? { body: JSON.stringify(edit) } : {}),
    },
  )
  const value: unknown = await response.json()
  if (response.ok) return value
  if (
    (response.status === 409 || response.status === 422) &&
    value &&
    typeof value === 'object' &&
    'cause' in value &&
    typeof value.cause === 'string'
  ) {
    throw new ProposalRefusal(value.cause)
  }
  if (response.status === 403)
    throw new ProposalRefusal(
      'You no longer have permission to propose this change.',
    )
  if (response.status === 429)
    throw new ProposalRefusal('Too many requests. Try again later.')
  throw new Error()
}

async function loadDraft<S>({ resource, id, prepare }: Editor<S>) {
  const draft = (await request(resource, id)) as Draft
  if (
    !draft ||
    typeof draft.repository !== 'string' ||
    typeof draft.ref !== 'string' ||
    typeof draft.shared !== 'boolean' ||
    !['preprod', 'prod'].includes(draft.environment) ||
    !/^[a-f0-9]{40}$/u.test(draft.commit) ||
    !/^[a-f0-9]{64}$/u.test(draft.revision) ||
    !draft.spec ||
    typeof draft.spec !== 'object'
  )
    throw new Error()
  return { draft, initial: await prepare(draft.spec) }
}

export function GitProposal<S>(editor: Editor<S>) {
  const { hasCapability, sessionIdentity } = useCapabilities()
  if (!hasCapability('fleet-config:apply')) return null
  return (
    <ProposalStart
      key={editor.resource + editor.id}
      {...editor}
      session={sessionIdentity}
    />
  )
}

function ProposalStart<S>({
  session,
  ...config
}: Editor<S> & { session: object }) {
  const noun = config.resource === 'groups' ? 'group' : 'assignment'
  const token = useConsoleQuery({
    key: 'git-proposal-token',
    load: () => tokenStatus(session),
  })
  const [editor, setEditor] = useState<{ draft: Draft; initial: S } | null>(
    null,
  )
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  async function start() {
    setError('')
    setLoading(true)
    try {
      setEditor(await loadDraft(config))
    } catch (err) {
      setError(
        err instanceof ProposalRefusal
          ? err.message
          : 'Could not read the definition from Git. Try again.',
      )
    } finally {
      setLoading(false)
    }
  }
  return (
    <QueryBoundary
      state={token.state}
      subject="proposal token"
      capability="governance.read"
      empty={{ when: () => false, view: null }}
      onRetry={token.reload}
    >
      {({ saved, needsReplacement }) =>
        !saved || needsReplacement ? (
          <p>
            This {noun} is read-only.{' '}
            <Link to="/settings/features#git-proposal-token">
              Save a proposal token
            </Link>{' '}
            to open pull requests.
          </p>
        ) : editor ? (
          <ProposalForm {...config} {...editor} close={() => setEditor(null)} />
        ) : (
          <div className="flex flex-col items-start gap-2">
            <Button
              type="button"
              disabled={loading}
              onClick={() => void start()}
            >
              {loading ? 'Reading from Git…' : 'Propose a change'}
            </Button>
            {error && (
              <p className="text-fail" role="alert">
                {error}
              </p>
            )}
          </div>
        )
      }
    </QueryBoundary>
  )
}

function ProposalForm<S>({
  id,
  resource,
  fields,
  serialize,
  initial,
  draft,
  close,
}: Editor<S> & { draft: Draft; initial: S; close: () => void }) {
  const noun = resource === 'groups' ? 'group' : 'assignment'
  const targetID = useId()
  const [target, setTarget] = useState<string>(draft.environment)
  const [state, setState] = useState(initial)
  const spec = serialize(state)
  const [busy, setBusy] = useState(false)
  useBusyOverlay(busy)
  const [error, setError] = useState('')
  const [pull, setPull] = useState<PullRequest | null>(null)
  useUnsavedChanges(
    pull === null && (state !== initial || target !== draft.environment),
  )
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!spec || busy) return
    setBusy(true)
    setError('')
    try {
      const result = (await request(resource, id, {
        revision: draft.revision,
        target,
        spec,
      })) as PullRequest
      const prefix = `https://github.com/${draft.repository}/pull/`
      if (
        typeof result?.url !== 'string' ||
        !result.url.startsWith(prefix) ||
        !/^[1-9][0-9]*$/u.test(result.url.slice(prefix.length))
      )
        throw new Error()
      setPull(result)
    } catch (err) {
      setError(
        err instanceof ProposalRefusal
          ? err.message
          : 'Could not confirm the pull request. Check GitHub before trying again.',
      )
    } finally {
      setBusy(false)
    }
  }
  if (pull)
    return (
      <div role="status">
        <a href={pull.url} target="_blank" rel="noreferrer">
          View pull request on GitHub
        </a>
        <p>
          The {noun} here stays unchanged until you merge, plan and apply the
          change.
        </p>
        {pull.auditIncomplete && (
          <p>
            The proposal was recorded, but the audit log could not confirm the
            pull request number.
          </p>
        )}
      </div>
    )
  return (
    <form
      className="flex min-w-0 flex-col gap-4"
      onSubmit={(event) => void submit(event)}
    >
      <h3 className="font-semibold">Propose a change</h3>
      <p>
        Editing {draft.repository} on {draft.ref} at{' '}
        <code>{draft.commit.slice(0, 8)}</code>. This version may differ from
        the {noun} here.
      </p>
      {draft.shared ? (
        <Field id={targetID} label="Where should this change apply?">
          <NativeSelect
            value={target}
            disabled={busy}
            onChange={(event) => setTarget(event.target.value)}
          >
            <NativeSelectOption value={draft.environment}>
              Only {draft.environment} (environments/{draft.environment}/
              {resource}.json)
            </NativeSelectOption>
            <NativeSelectOption value="base">
              All environments that inherit this {noun} (base/{resource}.json)
            </NativeSelectOption>
          </NativeSelect>
        </Field>
      ) : (
        <p>
          This {noun} is defined in Git for this environment. Edit{' '}
          <code>
            environments/{draft.environment}/{resource}.json
          </code>{' '}
          for {draft.environment} only.
        </p>
      )}
      {fields(state, setState, busy)}
      <p>
        Keep device identifiers and secrets out of Git. This opens a new branch
        for review. The {noun} here changes only after merge, plan and apply.
      </p>
      {error && (
        <p className="text-fail" role="alert">
          {error}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" disabled={busy || !spec}>
          {busy ? 'Opening pull request…' : 'Open pull request'}
        </Button>
        <Button type="button" disabled={busy} onClick={close}>
          Discard draft
        </Button>
      </div>
    </form>
  )
}
