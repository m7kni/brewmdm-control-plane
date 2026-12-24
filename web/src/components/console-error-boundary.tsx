import { Component, type ReactNode } from 'react'

import { Button } from './button'
import { ErrorState } from './error-state'

/** The last resort for a render failure outside the router: no blank page. */
export class ConsoleErrorBoundary extends Component<
  { readonly children: ReactNode },
  { readonly failed: boolean }
> {
  override state = { failed: false }

  static getDerivedStateFromError() {
    return { failed: true }
  }

  override render() {
    if (!this.state.failed) return this.props.children
    return (
      <main className="flex flex-col items-start gap-3 p-6">
        <ErrorState message="The console could not be displayed." />
        <Button onClick={() => window.location.reload()}>Reload console</Button>
      </main>
    )
  }
}
