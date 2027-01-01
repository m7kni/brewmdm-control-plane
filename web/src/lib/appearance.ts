import { useEffect, useLayoutEffect, useState } from 'react'

export type Appearance = 'system' | 'light' | 'dark'
export const displayDensities = ['dense', 'compact', 'comfortable'] as const
type DisplayDensity = (typeof displayDensities)[number]

const appearanceStorageKey = 'brewmdm.appearance'

function readDensity(key: string | null): DisplayDensity {
  try {
    const stored = key && window.localStorage.getItem(key)
    if (stored === 'dense' || stored === 'comfortable') return stored
  } catch {
    // Private browsing can prevent access to storage altogether.
  }
  return 'compact'
}

// The authenticated session is keyed by operator and survives drawer moves.
export function useDisplayDensity(userId: string | null) {
  const key = userId ? `brewmdm.console.density.v1:${userId}` : null
  const [density, setDensity] = useState(() => readDensity(key))
  const [sessionOnly, setSessionOnly] = useState(false)

  useLayoutEffect(() => {
    const root = document.documentElement
    root.setAttribute('data-density', density)
    return () => root.removeAttribute('data-density')
  }, [density])

  useEffect(() => {
    if (!key) return
    const synchronise = (event: StorageEvent) => {
      if (event.key !== key && event.key !== null) return
      // Read the latest choice even if another tab queued several updates.
      setDensity(readDensity(key))
      setSessionOnly(false)
    }
    window.addEventListener('storage', synchronise)
    return () => window.removeEventListener('storage', synchronise)
  }, [key])

  const changeDensity = (next: DisplayDensity) => {
    setDensity(next)
    try {
      if (key) window.localStorage.setItem(key, next)
      setSessionOnly(!key)
    } catch {
      setSessionOnly(true)
    }
  }
  return { density, changeDensity, sessionOnly }
}

type AppearanceRoot = Pick<
  HTMLElement,
  'classList' | 'removeAttribute' | 'setAttribute'
>
type AppearanceStorage = Pick<Storage, 'getItem' | 'setItem'>

function isAppearance(value: string | null): value is Appearance {
  return value === 'system' || value === 'light' || value === 'dark'
}

export function readStoredAppearance(storage?: AppearanceStorage): Appearance {
  try {
    const value = (storage ?? window.localStorage).getItem(appearanceStorageKey)
    return isAppearance(value) ? value : 'system'
  } catch {
    return 'system'
  }
}

export function storeAppearance(
  appearance: Appearance,
  storage?: AppearanceStorage,
) {
  try {
    const preferences = storage ?? window.localStorage
    preferences.setItem(appearanceStorageKey, appearance)
  } catch {
    // Storage may be unavailable in a privacy-restricted browser context.
  }
}

export function applyAppearance(
  appearance: Appearance,
  root: AppearanceRoot,
  systemIsDark: boolean,
) {
  const isDark =
    appearance === 'dark' || (appearance === 'system' && systemIsDark)
  root.classList.toggle('dark', isDark)
  root.setAttribute('data-theme', isDark ? 'dark' : 'light')
  if (appearance === 'system') root.removeAttribute('data-appearance')
  else root.setAttribute('data-appearance', appearance)
}

export function useAppearancePreference() {
  const [appearance, setAppearance] = useState<Appearance>(readStoredAppearance)

  useEffect(() => {
    const root = document.documentElement
    const systemAppearance = window.matchMedia('(prefers-color-scheme: dark)')
    const apply = () =>
      applyAppearance(appearance, root, systemAppearance.matches)
    apply()
    if (appearance !== 'system') return
    systemAppearance.addEventListener('change', apply)
    return () => systemAppearance.removeEventListener('change', apply)
  }, [appearance])

  useEffect(() => {
    const synchronize = (event: StorageEvent) => {
      if (event.key === appearanceStorageKey)
        setAppearance(isAppearance(event.newValue) ? event.newValue : 'system')
    }
    window.addEventListener('storage', synchronize)
    return () => window.removeEventListener('storage', synchronize)
  }, [])

  const changeAppearance = (next: Appearance) => {
    storeAppearance(next)
    setAppearance(next)
  }

  return { appearance, changeAppearance }
}
