import catalogue from './app-manifest-catalogue.generated.json'

const appAutoPatch = 'xyz.techitout.appautopatch'
// Mirrors custompref.IsPatcherDomain. The server enforces this on saves.
export const appManifestCatalogue = {
  ...catalogue,
  types: catalogue.types.filter(({ domain }) => {
    const lower = domain.toLowerCase()
    return (
      lower !== 'com.gilburns.patcher' &&
      lower !== appAutoPatch &&
      !lower.startsWith(`${appAutoPatch}.labels.`)
    )
  }),
}
