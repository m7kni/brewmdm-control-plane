export const changeReviewTools = [
  {
    id: 'compare-exports',
    label: 'Compare Git exports',
    description: 'Compare two exported configurations across environments.',
  },
  {
    id: 'compare-groups',
    label: 'Compare groups from GitHub',
    description: 'Compare the configuration declared in a public repository.',
  },
  {
    id: 'git-plan',
    label: 'Plan changes from Git',
    description:
      'Review what the saved repository would change in this installation.',
  },
] as const

export type ChangeReviewTool = (typeof changeReviewTools)[number]['id']

export function changeReviewTool(hash: string): ChangeReviewTool | undefined {
  return changeReviewTools.find(({ id }) => hash === '#' + id)?.id
}
