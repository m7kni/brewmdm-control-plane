import { createRoot } from 'react-dom/client'
import { ConsoleErrorBoundary } from '../../src/components/console-error-boundary'
import '../../src/style.css'

function Broken(): never {
  throw new Error('fixture render failure')
}

createRoot(document.getElementById('root')!).render(
  <ConsoleErrorBoundary>
    <Broken />
  </ConsoleErrorBoundary>,
)
