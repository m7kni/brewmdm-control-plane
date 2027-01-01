import { useLayoutEffect, useRef, type MouseEvent } from 'react'
import { useLocation, useNavigationType } from 'react-router'

type ListReturn = {
  readonly href: string
  readonly caption: string | null
  readonly scrollTop: number
  readonly tableScrollTop?: number
}

function tableScroller(
  link: HTMLAnchorElement | undefined,
  content: HTMLElement,
) {
  for (
    let node = link?.parentElement;
    node && node !== content;
    node = node.parentElement
  ) {
    if (
      node.scrollHeight > node.clientHeight &&
      /^(auto|scroll)$/u.test(getComputedStyle(node).overflowY)
    )
      return node
  }
  return undefined
}

export function useListReturn(sessionIdentity: unknown) {
  const contentRef = useRef<HTMLDivElement>(null)
  const { key, pathname } = useLocation()
  const navigationType = useNavigationType()
  // A history entry keeps only the clicked link and the list's position. A
  // new session and a reload both start without any remembered records.
  const history = useRef(new Map<string, ListReturn>())
  useLayoutEffect(() => {
    history.current.clear()
  }, [sessionIdentity])

  function rememberRow(event: MouseEvent<HTMLDivElement>) {
    if (
      event.defaultPrevented ||
      event.button !== 0 ||
      event.metaKey ||
      event.ctrlKey ||
      event.shiftKey ||
      event.altKey ||
      !(event.target instanceof Element)
    )
      return
    const link = event.target.closest<HTMLAnchorElement>('tbody tr a[href]')
    const content = contentRef.current
    const scroll = content?.parentElement
    // The published shell's immediate wrapper is its content scroll region.
    if (
      !link ||
      !content ||
      !scroll ||
      link.origin !== window.location.origin ||
      link.pathname === pathname ||
      link.hasAttribute('download') ||
      (link.target !== '' && link.target !== '_self')
    )
      return
    const tableScrollTop = tableScroller(link, content)?.scrollTop
    const entries = history.current
    entries.delete(key)
    entries.set(key, {
      href: link.href,
      caption: link.closest('table')?.caption?.textContent ?? null,
      scrollTop: scroll.scrollTop,
      ...(tableScrollTop !== undefined ? { tableScrollTop } : {}),
    })
    const oldest = entries.keys().next().value
    if (entries.size > 64 && oldest !== undefined) entries.delete(oldest)
  }

  useLayoutEffect(() => {
    const content = contentRef.current
    const scroll = content?.parentElement
    const entry =
      navigationType === 'POP' ? history.current.get(key) : undefined
    if (!entry || !content || !scroll) return
    let markedRow: Element | null = null
    let scrolled = false
    let restoredTable: HTMLElement | undefined
    const restore = () => {
      const link = Array.from(
        content.querySelectorAll<HTMLAnchorElement>('tbody tr a[href]'),
      ).find(
        (candidate) =>
          candidate.href === entry.href &&
          (candidate.closest('table')?.caption?.textContent ?? null) ===
            entry.caption,
      )
      const row = link?.closest('tr') ?? null
      if (row !== markedRow) {
        markedRow?.removeAttribute('data-returned-row')
        row?.setAttribute('data-returned-row', '')
        markedRow = row
      }
      if (entry.tableScrollTop !== undefined && link) {
        const table = tableScroller(link, content)
        if (table && table !== restoredTable) {
          table.scrollTop = entry.tableScrollTop
          restoredTable = table
        }
      }
      if (
        !scrolled &&
        (row || scroll.scrollHeight - scroll.clientHeight >= entry.scrollTop)
      ) {
        scroll.scrollTop = entry.scrollTop
        scrolled = true
      }
    }
    // The route renders a loading state before its rows arrive. Keep the
    // marker on the same row if a later read replaces the table nodes.
    const observer = new MutationObserver(restore)
    observer.observe(content, { childList: true, subtree: true })
    restore()
    return () => {
      observer.disconnect()
      markedRow?.removeAttribute('data-returned-row')
    }
  }, [sessionIdentity, key, navigationType])

  return { contentRef, rememberRow }
}
