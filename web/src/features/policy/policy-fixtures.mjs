export function samplePolicy() {
  return {
    id: '11111111-1111-4111-8111-111111111111',
    revision: 1,
    activatedAt: '2026-08-07T12:00:00Z',
    activatedByOwnerUserId: '22222222-2222-4222-8222-222222222222',
    administratorContact: null,
    formulae: { admission: 'open', allowed: [], required: [], prohibited: [] },
    casks: {
      admission: 'allowlist',
      allowed: ['homebrew/cask/example'],
      required: [],
      prohibited: [],
    },
  }
}

export function sampleRevision() {
  const { administratorContact: _administratorContact, ...policy } =
    samplePolicy()
  return {
    ...policy,
    revision: 2,
    formulae: {
      admission: 'open',
      allowed: ['homebrew/core/tree'],
      required: [],
      prohibited: [],
    },
    comparedToRevision: 1,
    changes: {
      formulae: {
        admission: null,
        allowed: { added: ['homebrew/core/tree'], removed: [] },
        required: { added: [], removed: [] },
        prohibited: { added: [], removed: [] },
      },
      casks: {
        admission: null,
        allowed: { added: [], removed: [] },
        required: { added: [], removed: [] },
        prohibited: { added: [], removed: [] },
      },
    },
  }
}
