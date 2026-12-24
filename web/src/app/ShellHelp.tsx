import { useState } from 'react'
import {
  Popover,
  PopoverContent,
  PopoverTitle,
  PopoverTrigger,
} from '@m7kni/ui'
import { actionClassName } from '../components/action-class-name'
import { DocumentationLink } from '../components/documentation-link'
import { documentationHomeHref } from '../lib/runbook-links'
import { useShellRelease } from './shell-release'

function HelpRelease() {
  const state = useShellRelease()
  if (state.status === 'loading') return <p>Reading release…</p>
  const release = state.status === 'ready' ? state.data : undefined
  if (!release?.version && !release?.commitSha)
    return <p>Release unavailable</p>

  return (
    <>
      {release.version && (
        <p>
          Version: <code className="break-all">{release.version}</code>
        </p>
      )}
      {release.commitSha && (
        <p>
          Build: <code className="break-all">{release.commitSha}</code>
        </p>
      )}
    </>
  )
}

export function ShellHelp() {
  const [open, setOpen] = useState(false)
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger
        className={actionClassName({ variant: 'outline', size: 'sm' })}
      >
        Help
      </PopoverTrigger>
      <PopoverContent align="end">
        <PopoverTitle>Help</PopoverTitle>
        <div className="flex flex-col gap-1">
          <DocumentationLink href={documentationHomeHref}>
            Documentation
          </DocumentationLink>
          <DocumentationLink href="/api/v1/openapi.json">
            API reference
          </DocumentationLink>
        </div>
        {open && <HelpRelease />}
      </PopoverContent>
    </Popover>
  )
}
