// Set VITE_BREWMDM_DOCS_BASE_URL when building the console to use another
// HTTPS base serving the same docs. Access policy stays with the hub.
const configuredDocsBase = import.meta.env.VITE_BREWMDM_DOCS_BASE_URL?.trim()
export const documentationHomeHref = `${(
  configuredDocsBase || 'https://docs.brewmdm.app/'
).replace(/\/+$/u, '')}/`

const controlPlaneDocs = `${documentationHomeHref}brewmdm-control-plane/`
const appleSetup = `${controlPlaneDocs}guide/self-hosting/apple/`

/** One page or section under the control-plane documentation site. */
export function controlPlaneDocHref(path: string): string {
  return `${controlPlaneDocs}${path.replace(/^\/+/u, '')}`
}

/** One section of the published operator guide, by its heading's anchor. */
export function operatorGuideHref(section: string): string {
  return `${controlPlaneDocs}operator-guide/#${encodeURIComponent(section)}`
}

/** Connector guides, shared by Setup and the destination pages. */
export const connectorGuideHrefs = {
  accountDriven: `${controlPlaneDocs}guide/apple-mdm-onboarding/#account-driven-enrolment`,
  pushCertificate: `${appleSetup}#apple-push-certificate`,
  serviceCertificates: `${controlPlaneDocs}mdm-service-certificates/`,
  enrolmentIssuer: `${controlPlaneDocs}guide/self-hosting/external-enrolment-ca/`,
  identityProvider: `${controlPlaneDocs}guide/self-hosting/identity-provider/`,
  directoryProvisioning: `${controlPlaneDocs}guide/identity/console-access/#scim-provisions-people-and-groups`,
  notificationSink: operatorGuideHref('notification-destinations'),
  outboundEmail: operatorGuideHref('email'),
  externalDeviceMetadata: operatorGuideHref('external-device-metadata'),
  adeSetup: `${appleSetup}#automated-device-enrolment-the-service-and-its-token`,
  appsAndBooks: `${appleSetup}#apps-and-books-optional`,
  appleBusiness: `${appleSetup}#give-the-server-the-key`,
  appleMdmDeployment: operatorGuideHref('apple-mdm'),
}

/** Where packages are kept, and how to move them. */
export const packageStorageGuideHref = `${controlPlaneDocs}guide/self-hosting/package-storage/#shared-package-storage`

/** Moving devices here from another MDM, by managed migration or by hand. */
export const movingFromAnotherMDMHref = `${controlPlaneDocs}guide/apple-mdm-onboarding/moving-from-another-mdm/`

/** Renew an existing ADE token on the host, using the same server entry. */
export const adeTokenRenewalRunbookHref = `${controlPlaneDocs}runbooks/ade-token-renewal/`

export const tlsRenewalHref = controlPlaneDocHref(
  'guide/self-hosting/renewal-calendar/#tls-chain-expiry-alarm',
)

/** A runbook lives off the console origin and opens in its own tab. */
export function isRunbookHref(href: string): boolean {
  return (
    href === tlsRenewalHref || href.startsWith(`${controlPlaneDocs}runbooks/`)
  )
}
