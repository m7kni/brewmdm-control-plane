import { Button, EmptyState } from '../components'

export function NotFoundPage({
  subject,
}: {
  readonly subject: 'page' | 'endpoint'
}) {
  return (
    <EmptyState
      title={`404 · ${subject === 'endpoint' ? 'Device' : 'Page'} not found`}
      description={
        subject === 'endpoint'
          ? 'The requested device was not found in the fleet.'
          : 'The requested console page was not found.'
      }
      action={
        <Button href="/devices" variant="outline">
          Back to devices
        </Button>
      }
    />
  )
}
