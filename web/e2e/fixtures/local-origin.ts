// The one local origin the Playwright suite and its wire receiver share.
// BREWMDM_E2E_PORT moves it off the default 4173 so concurrent runs on a shared
// host-network gate each own a port; every assertion still pins this exact origin.
declare const process: { env: Record<string, string | undefined> }

function parsePort(raw: string | undefined): number {
  const value = raw ?? '4173'
  const port = Number(value)
  if (!/^[1-9][0-9]{3,4}$/.test(value) || port > 65535)
    throw new Error(
      `BREWMDM_E2E_PORT must be a port in 1000-65535, got '${value}'`,
    )
  return port
}

export const localPort = parsePort(process.env.BREWMDM_E2E_PORT)
export const localOrigin = `http://127.0.0.1:${localPort}`

// BREWMDM_E2E_TIMEOUT_SCALE multiplies the suite's time budgets (per test and per
// assertion wait) on a host that is slower than a workstation, such as the shared
// own-hardware CI runner. It changes how long a test may take, never what it asserts.
function parseTimeoutScale(raw: string | undefined): number {
  const value = raw ?? '1'
  if (!/^[1-9]$/.test(value))
    throw new Error(
      `BREWMDM_E2E_TIMEOUT_SCALE must be a whole number from 1 to 9, got '${value}'`,
    )
  return Number(value)
}

export const timeoutScale = parseTimeoutScale(
  process.env.BREWMDM_E2E_TIMEOUT_SCALE,
)
