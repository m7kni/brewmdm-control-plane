import { Field } from '../../components'
import { NativeSelect } from '@m7kni/ui'

export interface PackageTaxonomyTag {
  readonly tag: string
  readonly installedDevices: number
}

export function taxonomyTagFromSearchParams(
  parameters: URLSearchParams,
): string {
  return parameters.get('tag') ?? ''
}

export function taxonomyTagToSearchParams(
  tag: string,
  current = new URLSearchParams(),
): URLSearchParams {
  const parameters = new URLSearchParams(current)
  if (tag === '') parameters.delete('tag')
  else parameters.set('tag', tag)
  return parameters
}

// PackageTaxonomyFilter is intentionally controlled by the existing Packages
// view. Root wiring supplies tag counts from the taxonomy read endpoint and
// passes the selected URL value to the generated package-list client.
export function PackageTaxonomyFilter({
  tags,
  selectedTag,
  onChange,
}: {
  readonly tags: readonly PackageTaxonomyTag[]
  readonly selectedTag: string
  readonly onChange: (tag: string) => void
}) {
  return (
    <Field id="package-taxonomy-tag" label="Category">
      <NativeSelect
        id="package-taxonomy-tag"
        value={selectedTag}
        onChange={(event) => onChange(event.currentTarget.value)}
      >
        <option value="">All categories</option>
        {tags.map((item) => (
          <option key={item.tag} value={item.tag}>
            {item.tag} ({item.installedDevices} installed)
          </option>
        ))}
      </NativeSelect>
    </Field>
  )
}
