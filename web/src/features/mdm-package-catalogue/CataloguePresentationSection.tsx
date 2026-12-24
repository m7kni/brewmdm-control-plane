import { useId, useState, type FormEvent } from 'react'
import presentationLimits from '../../../../api/catalogue-presentation-limits.v1.json' with { type: 'json' }
import { Button } from '../../components'
import type { CataloguePresentation } from './package-catalogue-api'

export function CataloguePresentationPreview({
  presentation,
}: {
  readonly presentation: CataloguePresentation | undefined
}) {
  if (
    !presentation?.description &&
    !presentation?.category &&
    !presentation?.iconPNG
  )
    return <p>No self-service presentation set.</p>
  return (
    <>
      {presentation.iconPNG && (
        <img
          alt=""
          width={48}
          height={48}
          src={`data:image/png;base64,${presentation.iconPNG}`}
        />
      )}
      {presentation.category && <p>Category: {presentation.category}</p>}
      {presentation.description && (
        <p style={{ whiteSpace: 'pre-wrap' }}>{presentation.description}</p>
      )}
    </>
  )
}

export function CataloguePresentationSection({
  presentation,
  canChange,
  failure,
  compact = false,
  save,
}: {
  readonly presentation: CataloguePresentation | undefined
  readonly failure: (cause: unknown) => string
  readonly compact?: boolean
  readonly canChange: boolean
  readonly save: (value: CataloguePresentation) => Promise<void>
}) {
  const heading = useId()
  const [editing, setEditing] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (busy) return
    const fields = new FormData(event.currentTarget)
    const description = String(fields.get('description') ?? '').trim()
    const category = String(fields.get('category') ?? '').trim()
    const encoder = new TextEncoder()
    if (
      encoder.encode(description).length >
        presentationLimits.descriptionUTF8Bytes ||
      encoder.encode(category).length > presentationLimits.categoryUTF8Bytes
    ) {
      setError('The description or category is too long. Nothing changed.')
      return
    }
    const file = fields.get('icon')
    if (file instanceof File && file.size > presentationLimits.iconPNGBytes) {
      setError('The PNG is too large. Nothing changed.')
      return
    }
    setBusy(true)
    setError(null)
    try {
      let iconPNG = fields.has('removeIcon') ? undefined : presentation?.iconPNG
      if (file instanceof File && file.size > 0) {
        iconPNG = btoa(
          String.fromCharCode(...new Uint8Array(await file.arrayBuffer())),
        )
      }
      await save({
        description,
        category,
        ...(iconPNG === undefined ? {} : { iconPNG }),
      })
      setEditing(false)
    } catch (cause) {
      setError(failure(cause))
    } finally {
      setBusy(false)
    }
  }
  return (
    <section aria-labelledby={compact ? undefined : heading}>
      {!compact && <h3 id={heading}>Self-service presentation</h3>}
      {(!compact || presentation) && (
        <CataloguePresentationPreview presentation={presentation} />
      )}
      {canChange &&
        (editing ? (
          <form onSubmit={(event) => void submit(event)}>
            <fieldset disabled={busy}>
              <label>
                Description{' '}
                <textarea
                  name="description"
                  defaultValue={presentation?.description}
                  maxLength={presentationLimits.descriptionUTF8Bytes}
                />
              </label>
              <label>
                Category{' '}
                <input
                  name="category"
                  defaultValue={presentation?.category}
                  maxLength={presentationLimits.categoryUTF8Bytes}
                />
              </label>
              <label>
                PNG icon <input name="icon" type="file" accept="image/png" />
              </label>
              <p>
                Up to {presentationLimits.iconDimensionPixels} pixels per side
                and {presentationLimits.iconPNGBytes / 1024} KiB.
              </p>
              {presentation?.iconPNG && (
                <label>
                  <input type="checkbox" name="removeIcon" /> Remove saved icon
                  if no new file is selected
                </label>
              )}
              {error && <p role="alert">{error}</p>}
              <Button type="submit">Save presentation</Button>{' '}
              <Button
                type="button"
                variant="secondary"
                onClick={() => setEditing(false)}
              >
                Cancel
              </Button>
            </fieldset>
          </form>
        ) : (
          <Button
            type="button"
            variant="secondary"
            onClick={() => {
              setError(null)
              setEditing(true)
            }}
          >
            Edit presentation
          </Button>
        ))}
    </section>
  )
}
