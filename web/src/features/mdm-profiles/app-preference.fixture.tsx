import { useState } from 'react'
import { createRoot } from 'react-dom/client'
import { CustomPreferenceEditor } from './CustomPreferenceEditor'

const root = document.getElementById('root')
if (root === null) throw new Error('App preference fixture root missing')

function Fixture() {
  const [secondMac, setSecondMac] = useState(false)
  return (
    <>
      <button type="button" onClick={() => setSecondMac((value) => !value)}>
        Change fixture target
      </button>
      <CustomPreferenceEditor
        enrolmentId={
          secondMac
            ? '66666666-6666-4666-8666-666666666666'
            : '11111111-1111-4111-8111-111111111111'
        }
        disabled={false}
        onBusyChange={() => {}}
        onError={() => {}}
        onSaved={async () => {}}
      />
    </>
  )
}

createRoot(root).render(<Fixture />)
