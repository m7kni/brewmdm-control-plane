import { Field } from '../../components'
import { proxyKeys, type BrewProxy } from './brew-configuration-api'

export function proxySummary(proxy?: BrewProxy): string {
  return proxyKeys
    .flatMap((name) => {
      const value = proxy?.[name]
      return value === undefined
        ? []
        : [`${name}: ${value === '' ? 'Empty list' : value}`]
    })
    .join('; ')
}

// Reject user info and names before submission. The server applies the
// protocol bounds and the Mac's special-purpose address exclusions.
export function invalidProxy(proxy: BrewProxy): boolean {
  return proxyKeys.some((key) => {
    const value = proxy[key]
    if (value === undefined) return false
    if (key === 'no_proxy')
      return (
        value !== '' &&
        value.split(',').some((address) => !literalShape(address))
      )
    const match =
      /^(https?|socks5h?):\/\/(\[[a-fA-F0-9:.]+\]|[0-9.]+):[1-9][0-9]*$/u.exec(
        value,
      )
    if (!match || (key !== 'all_proxy' && match[1].startsWith('socks')))
      return true
    return !literalShape(match[2].replace(/^\[|\]$/gu, ''))
  })
}

function literalShape(address: string): boolean {
  return (
    /^(?:\d+\.){3}\d+$/u.test(address) ||
    (address.includes(':') && /^[a-fA-F0-9:.]+$/u.test(address))
  )
}

export function ProxySettings({
  proxy,
  onChange,
}: {
  proxy: BrewProxy
  onChange: (proxy: BrewProxy) => void
}) {
  const update = (key: (typeof proxyKeys)[number], value?: string) => {
    const next = { ...proxy }
    if (value === undefined) delete next[key]
    else next[key] = value
    onChange(next)
  }
  return (
    <fieldset className="brew-configuration__settings">
      <legend>Homebrew proxies</legend>
      <p>
        Use HTTP or HTTPS URLs with a public IP address and port. Put IPv6
        addresses in brackets. Only all_proxy also accepts SOCKS5 and SOCKS5H.
        Do not enter credentials or hostnames.
      </p>
      <p>
        For no_proxy, separate public IP addresses with commas, without spaces
        or brackets. Clear a field to remove it in this revision.
      </p>
      {proxyKeys.map((key) => (
        <Field key={key} id={`brew-${key}`} label={key}>
          <input
            type="text"
            autoComplete="off"
            spellCheck={false}
            value={proxy[key] ?? ''}
            onChange={(event) => update(key, event.target.value || undefined)}
          />
        </Field>
      ))}
      <label>
        <input
          type="checkbox"
          checked={proxy.no_proxy === ''}
          disabled={Boolean(proxy.no_proxy)}
          onChange={(event) =>
            update('no_proxy', event.target.checked ? '' : undefined)
          }
        />
        Set no_proxy to an empty list
      </label>
      {invalidProxy(proxy) ? (
        <p role="alert">
          Check the proxy address format. Use only IP addresses, without
          credentials, paths or network ranges.
        </p>
      ) : null}
    </fieldset>
  )
}
