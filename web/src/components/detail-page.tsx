import type { ReactNode } from 'react'

import { PageHeader, type PageHeaderProps } from './page-header'

export type DetailPageProps = PageHeaderProps & {
  /** Key facts, normally a FactList. */
  readonly facts?: ReactNode
  readonly tabs?: ReactNode
  readonly children: ReactNode
}

/** Record page: header, key facts, optional tabs, then the body. */
export function DetailPage({
  facts,
  tabs,
  children,
  ...header
}: DetailPageProps) {
  return (
    <div className="console-page console-detail-page">
      <PageHeader {...header} />
      {facts === undefined ? null : (
        <div className="console-detail-page__facts">{facts}</div>
      )}
      {tabs === undefined ? null : (
        <div className="console-detail-page__tabs">{tabs}</div>
      )}
      <div className="console-detail-page__body">{children}</div>
    </div>
  )
}
