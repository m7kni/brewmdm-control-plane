import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { useAppearancePreference } from '../../lib/appearance'
import { EnrolPage } from './EnrolPage'
import { EnrolmentLinkPage } from './EnrolmentLinkPage'
import {
  enrolmentLinkTabStorage,
  readEnrolmentLinkVisit,
  rememberEnrolmentLink,
  type EnrolmentLinkVisit,
} from './enrolment-link'
import './portal.css'

function Portal({ visit }: { visit: EnrolmentLinkVisit | null }) {
  useAppearancePreference()
  return visit === null ? <EnrolPage /> : <EnrolmentLinkPage visit={visit} />
}

const root = document.getElementById('root')
if (root === null) throw new Error('missing enrolment root')

const tabStorage = enrolmentLinkTabStorage()
const visit = readEnrolmentLinkVisit(window.location, tabStorage)
if (visit === null) rememberEnrolmentLink(tabStorage, null)

createRoot(root).render(
  <StrictMode>
    <Portal visit={visit} />
  </StrictMode>,
)
