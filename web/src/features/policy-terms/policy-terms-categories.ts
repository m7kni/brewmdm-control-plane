export type CategoryKind = 'formula' | 'cask'
export type CategoryList = 'allowed' | 'required' | 'prohibited'

export interface CategorySectionDraft {
  readonly allowed: string
  readonly required: string
  readonly prohibited: string
}
export interface CategoryDraft {
  readonly formulae: CategorySectionDraft
  readonly casks: CategorySectionDraft
}
export interface CategorySection {
  readonly allowed: readonly string[]
  readonly required: readonly string[]
  readonly prohibited: readonly string[]
}
/** The wire shape of the optional `categories` member of an activation. */
export interface CategoryTerms {
  readonly formulae: CategorySection
  readonly casks: CategorySection
}

export const emptyCategoryDraft: CategoryDraft = {
  formulae: { allowed: '', required: '', prohibited: '' },
  casks: { allowed: '', required: '', prohibited: '' },
}

export const categoryLists: readonly CategoryList[] = [
  'allowed',
  'required',
  'prohibited',
]
export const categoryGroups: readonly {
  readonly section: 'formulae' | 'casks'
  readonly kind: CategoryKind
  readonly label: string
}[] = [
  { section: 'formulae', kind: 'formula', label: 'Formulae' },
  { section: 'casks', kind: 'cask', label: 'Casks' },
]

export function termLines(value: string): readonly string[] {
  return [
    ...new Set(
      value
        .split(/\r?\n/)
        .map((item) => item.trim())
        .filter(Boolean),
    ),
  ].sort()
}

function section(draft: CategorySectionDraft): CategorySection {
  return {
    allowed: termLines(draft.allowed),
    required: termLines(draft.required),
    prohibited: termLines(draft.prohibited),
  }
}

/** Undefined when no category is chosen, so the request stays as before. */
export function categoryTerms(
  draft: CategoryDraft | undefined,
): CategoryTerms | undefined {
  if (draft === undefined) return undefined
  const terms = {
    formulae: section(draft.formulae),
    casks: section(draft.casks),
  }
  const any = categoryGroups.some((group) =>
    categoryLists.some((list) => terms[group.section][list].length > 0),
  )
  return any ? terms : undefined
}

export function categoryChanges(
  draft: CategoryDraft | undefined,
): readonly string[] {
  const terms = categoryTerms(draft)
  if (terms === undefined) return []
  const chosen = categoryGroups.flatMap((group) =>
    categoryLists
      .filter((list) => terms[group.section][list].length > 0)
      .map(
        (list) =>
          `${group.section} ${list} ${terms[group.section][list].join(', ')}`,
      ),
  )
  return [
    `Categories will be expanded to explicit package identities at activation: ${chosen.join('; ')}.`,
  ]
}
