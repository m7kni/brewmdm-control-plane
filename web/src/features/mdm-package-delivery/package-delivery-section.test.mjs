import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
test.after(async () => server.close())

const enrolmentId = '11111111-1111-4111-8111-111111111111'
const stubApi = {
  list: async () => ({ items: [], truncated: false }),
  deliver: async () => {
    throw new Error('unexpected deliver')
  },
  deliverAgent: async () => {
    throw new Error('unexpected deliverAgent')
  },
  installCatalogue: async () => {
    throw new Error('unexpected installCatalogue')
  },
}
const stubCatalogue = {
  read: async () => ({
    admission: { state: 'available', publisherTeams: [], maxPackageBytes: 0 },
    items: [],
    truncated: false,
    curatedTitles: [],
  }),
  readItem: async () => {
    throw new Error('unexpected readItem')
  },
  uninstallFromMac: async () => {
    throw new Error('unexpected uninstallFromMac')
  },
}
const stubRuntimeSettings = {
  read: async () => ({ settings: [], features: [], writeAvailable: false }),
}

test('fleet-wide software manager without operations.create sees catalogue uninstall without install', async () => {
  const { PackageDeliverySection } = await server.ssrLoadModule(
    '/src/features/mdm-package-delivery/PackageDeliverySection.tsx',
  )
  const { CatalogueRevisionActions } = await server.ssrLoadModule(
    '/src/features/mdm-package-delivery/CatalogueInstallForm.tsx',
  )
  const { CapabilityProvider } = await server.ssrLoadModule(
    '/src/auth/CapabilityContext.tsx',
  )

  const renderSection = ({ capabilities, deviceGroupScoped = false }) =>
    renderToStaticMarkup(
      createElement(
        CapabilityProvider,
        {
          role: 'custom',
          ownerAuthority: false,
          deviceGroupScoped,
          sessionIdentity: {},
          capabilities,
        },
        createElement(
          MemoryRouter,
          null,
          createElement(PackageDeliverySection, {
            enrolmentId,
            deviceName: 'Fixture Mac',
            api: stubApi,
            catalogue: stubCatalogue,
            runtimeSettings: stubRuntimeSettings,
          }),
        ),
      ),
    )

  const softwareOnly = renderSection({
    capabilities: ['fleet.read', 'software.manage'],
  })
  assert.match(softwareOnly, /Uninstall from catalogue/)
  assert.doesNotMatch(softwareOnly, /Install from catalogue/)

  const scopedSoftware = renderSection({
    capabilities: ['fleet.read', 'software.manage'],
    deviceGroupScoped: true,
  })
  assert.doesNotMatch(scopedSoftware, /Uninstall from catalogue/)
  assert.doesNotMatch(scopedSoftware, /Install from catalogue/)

  const installerOnly = renderSection({
    capabilities: ['fleet.read', 'operations.create'],
  })
  assert.match(installerOnly, /Install from catalogue/)
  assert.doesNotMatch(installerOnly, /Uninstall from catalogue/)

  const uninstallActions = renderToStaticMarkup(
    createElement(CatalogueRevisionActions, {
      busy: false,
      canReview: false,
      selectionReady: false,
      canUninstall: true,
      onUninstall: () => {},
    }),
  )
  assert.match(uninstallActions, />Uninstall<\/button>/)
  assert.doesNotMatch(uninstallActions, /Review catalogue install/)

  const installActions = renderToStaticMarkup(
    createElement(CatalogueRevisionActions, {
      busy: false,
      canReview: true,
      selectionReady: true,
      canUninstall: false,
      onUninstall: () => {},
    }),
  )
  assert.match(installActions, />Review catalogue install<\/button>/)
  assert.doesNotMatch(installActions, />Uninstall<\/button>/)
})
