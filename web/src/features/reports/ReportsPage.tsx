import { listQueryKey } from '../../lib/url-parameters'
import { useAddressDraft } from '../../lib/use-applied-draft'
import { NativeSelect } from '@m7kni/ui'
import {
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react'
import {
  Link,
  useLocation,
  useSearchParams,
  type NavigateOptions,
} from 'react-router'
import { CapabilityContext } from '../../auth/CapabilityContext'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import { DurationPicker } from '../../components/duration-picker'
import {
  appBlockHref,
  blockableBundleId,
  canDraftAppBlock,
} from '../mdm-configuration/app-block'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  Dialog,
  FactList,
  CreateDialog,
  DataErrorState,
  DataLoadingState,
  EmptyState,
  ErrorState,
  Field,
  FilterBar,
  ListPage,
  PageHeader,
  Panel,
  PermissionState,
  Table,
  Timestamp,
  type TableColumn,
  type TableSort,
} from '../../components'
import { useCapabilities } from '../../auth/CapabilityContext'
import { listFailure } from '../operations/list-query-state'
import type { ConsoleAPIError } from '../../lib/console-api-error'
import { csvCell } from '../../lib/csv'
import { downloadBlob, downloadCSV } from '../../lib/download'
import {
  appendReportPage,
  createReportsApiClient,
  isSchedulableReport,
  reportScheduleFiltersFromSearchParams,
  reportScheduleFiltersToSearchParams,
  reportTypes,
  type ReportDocument,
  type ReportMetadata,
  type ReportSchedule,
  type ReportScheduleKind,
  type ReportScheduleLocalTiming,
  type ReportScheduleListFilters,
  type ReportScheduleRequest,
  type ReportScheduleSort,
  type ReportType,
  type SelectableReportRecipient,
} from './reports-api'
import {
  csvFilename,
  factPresentation,
  mayManageReportSchedules,
  reportColumnLabel,
  reportColumnVocabulary,
  reportDocumentPage,
  reportErrorMessage,
  reportKinds,
  reportPreviewColumns,
  reportPreviewSummary,
  reportQuestions,
  reportLocalTimeZone,
  reportRunInZone,
  reportScheduleCadence,
  reportScheduleWeekdays,
  reportTimeZones,
  reportTypeLabels,
  reportVisibleColumns,
  reportWindowFromSeconds,
  reportWindowOptions,
  sameReportTiming,
  secondsPresentation,
  type ReportDocumentFilters,
  type ReportSortDirection,
} from './report-presentation'
import { sourceLabel } from '../compliance-check-policies/check-policy-model'
import {
  evidenceText,
  ruleLabel,
  ruleStateLabels,
} from '../mdm-posture/presentation'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import './reports.css'

type LoadState = 'loading' | 'ready' | 'failed'
type ReportLoadState = LoadState | 'partial-failed'
type ScheduleMutation = 'idle' | 'saving' | 'deleting'

export function ReportsPage() {
  const { hasCapability, hasFleetCapability } = useCapabilities()
  const deviceGroupScoped = !hasFleetCapability('reports.read')
  const api = useMemo(() => createReportsApiClient(), [])
  const mayRead = hasCapability('reports.read')
  const mayManage =
    mayManageReportSchedules((key) => hasFleetCapability(key)) &&
    !deviceGroupScoped
  const [recipientOptions, setRecipientOptions] = useState<
    readonly SelectableReportRecipient[]
  >([])
  const [recipientsState, setRecipientsState] = useState<LoadState>('loading')
  const [recipientsRead, setRecipientsRead] = useState(0)
  const [metadata, setMetadata] = useState<ReportMetadata | null>(null)
  const [metadataState, setMetadataState] = useState<LoadState>('loading')
  const metadataRequest = useRef(0)
  const [windowSeconds, setWindowSeconds] = useState<number | null>(null)
  const [reportState, setReportState] = useState<ReportLoadState>('ready')
  const [document, setDocument] = useState<ReportDocument | null>(null)
  const [reportMessage, setReportMessage] = useState('')
  const [metadataFailure, setMetadataFailure] =
    useState<ConsoleAPIError | null>(null)
  const [reportFailure, setReportFailure] = useState<ConsoleAPIError | null>(
    null,
  )
  const [parameters, setParameters] = useSearchParams()
  const { pathname } = useLocation()
  const view = parameters.get('view')
  const showSchedules =
    view === 'schedules' ||
    (view === null &&
      [
        'scheduleSearch',
        'scheduleType',
        'scheduleSort',
        'scheduleDirection',
      ].some((key) => parameters.has(key)))
  function reportViewHref(next: 'preview' | 'schedules') {
    const target = new URLSearchParams(parameters)
    target.set('view', next)
    return { pathname, search: target.toString() }
  }
  // Read the type and its title scope from the same history entry.
  const linkedType = parameters.get('type')
  const type =
    metadata?.types.find((item) => item === linkedType) ??
    metadata?.types[0] ??
    null
  const titleIds = type === 'title-patch' ? parameters.getAll('titleId') : []
  // An ambiguous bookmarked scope must not widen to the whole catalogue.
  const titleId = titleIds.length > 1 ? '' : titleIds[0]
  const reportQueryKey = JSON.stringify([type, windowSeconds, titleId])
  const reportRequest = useRef({ generation: 0, queryKey: reportQueryKey })
  if (reportRequest.current.queryKey !== reportQueryKey) {
    reportRequest.current = {
      generation: reportRequest.current.generation + 1,
      queryKey: reportQueryKey,
    }
  }
  const reportResponseQueryKey = useRef<string | null>(null)
  const reportDocument = useRef<ReportDocument | null>(null)
  const reportQueryGeneration = reportRequest.current.generation
  const [exporting, setExporting] = useState(false)
  const [exportMessage, setExportMessage] = useState('')
  const [schedules, setSchedules] = useState<readonly ReportSchedule[]>([])
  const [schedulesAvailable, setSchedulesAvailable] = useState(true)
  const [scheduleReason, setScheduleReason] = useState<string | null>(null)
  const [scheduleState, setScheduleState] = useState<LoadState>('loading')
  const [scheduleNextCursor, setScheduleNextCursor] = useState<string | null>(
    null,
  )
  const [scheduleItemsQueryKey, setScheduleItemsQueryKey] = useState<
    string | null
  >(null)
  const queryKey = listQueryKey(parameters, [
    'scheduleSearch',
    'scheduleType',
    'scheduleSort',
    'scheduleDirection',
  ])
  const scheduleFilters = useMemo(
    () => reportScheduleFiltersFromSearchParams(new URLSearchParams(queryKey)),
    [queryKey],
  )
  const [scheduleSearchDraft, writeScheduleSearch] = useAddressDraft(
    scheduleFilters.search ?? '',
  )
  const scheduleRequest = useRef({ generation: 0, queryKey })
  if (scheduleRequest.current.queryKey !== queryKey) {
    scheduleRequest.current = {
      generation: scheduleRequest.current.generation + 1,
      queryKey,
    }
  }
  const scheduleFiltersRef = useRef(scheduleFilters)
  scheduleFiltersRef.current = scheduleFilters
  const scheduleQueryKeyRef = useRef(queryKey)
  scheduleQueryKeyRef.current = queryKey
  const schedulesRef = useRef(schedules)
  schedulesRef.current = schedules
  const [selectedSchedule, setSelectedSchedule] =
    useState<ReportSchedule | null>(null)
  const [scheduleMutation, setScheduleMutation] =
    useState<ScheduleMutation>('idle')
  const [scheduleMessage, setScheduleMessage] = useState<string | null>(null)
  const [pendingScheduleDeletion, setPendingScheduleDeletion] =
    useState<ReportSchedule | null>(null)

  useEffect(() => {
    if (!mayManage || !showSchedules) return
    let current = true
    api
      .listRecipients()
      .then((items) => {
        if (!current) return
        setRecipientOptions(items)
        setRecipientsState('ready')
      })
      .catch(() => {
        if (current) setRecipientsState('failed')
      })
    return () => {
      current = false
    }
  }, [api, mayManage, recipientsRead, showSchedules])

  const loadMetadata = useCallback(async () => {
    if (!mayRead) return
    const request = ++metadataRequest.current
    setMetadataState('loading')
    try {
      const next = await api.getMetadata()
      if (!reportRequestIsCurrent(request, metadataRequest.current)) return
      if (next.types.length === 0 && !deviceGroupScoped)
        throw new Error('reports metadata has no types')
      setMetadata(next)
      setWindowSeconds((current) => current ?? next.limits.defaultWindowSeconds)
      setReportMessage('')
      setMetadataState('ready')
    } catch (error) {
      if (!reportRequestIsCurrent(request, metadataRequest.current)) return
      setMetadataState('failed')
      setMetadataFailure(listFailure(error))
      setReportMessage(reportErrorMessage(error, 'read'))
    }
  }, [api, deviceGroupScoped, mayRead])

  const loadReport = useCallback(async () => {
    if (!mayRead || type === null || windowSeconds === null) return
    const activeQueryKey = reportQueryKey
    const request = ++reportRequest.current.generation
    setReportState('loading')
    setReportMessage('')
    const previous = reportDocument.current
    const requestedWindow =
      type === 'title-patch' && titleId !== undefined && previous?.type === type
        ? previous.window
        : reportWindowFromSeconds(windowSeconds)
    const completion = await settleCurrentReportRequest(
      api.getReport(type, requestedWindow, titleId),
      request,
      () => reportRequest.current.generation,
    )
    if (completion.status === 'stale') return
    if (completion.status === 'fulfilled') {
      reportDocument.current = completion.value
      reportResponseQueryKey.current = activeQueryKey
      setDocument(completion.value)
      setReportState('ready')
      setReportFailure(null)
      return
    }
    const cause = reportErrorMessage(completion.reason, 'read')
    setReportFailure(listFailure(completion.reason))
    if (
      reportDocumentForQuery(
        reportDocument.current,
        reportResponseQueryKey.current,
        activeQueryKey,
      ) !== null
    ) {
      setReportState('partial-failed')
      setReportMessage(reportRefreshFailureMessage(true, cause))
      return
    }
    setReportState('failed')
    setReportMessage(reportRefreshFailureMessage(false, cause))
  }, [api, mayRead, reportQueryKey, titleId, type, windowSeconds])

  // The next page belongs to the loaded report: same window, same clock.
  const loadMoreRows = useCallback(async () => {
    const loaded = reportDocument.current
    if (loaded?.nextCursor === undefined) return
    const request = ++reportRequest.current.generation
    setReportState('loading')
    setReportMessage('')
    const completion = await settleCurrentReportRequest(
      api.getReport(loaded.type, loaded.window, titleId, loaded.nextCursor),
      request,
      () => reportRequest.current.generation,
    )
    if (completion.status === 'stale') return
    if (completion.status === 'fulfilled') {
      const joined = appendReportPage(loaded, completion.value)
      reportDocument.current = joined
      setDocument(joined)
      setReportState('ready')
      return
    }
    setReportFailure(listFailure(completion.reason))
    setReportState('partial-failed')
    setReportMessage(
      `More rows could not be loaded. ${reportErrorMessage(completion.reason, 'read')}`,
    )
  }, [api, titleId])

  const loadSchedules = useCallback(
    async (
      cursor?: string,
      append = false,
      activeFilters: ReportScheduleListFilters = scheduleFiltersRef.current,
      confirmedWrite?: string,
    ) => {
      if (!mayRead) return false
      const request = ++scheduleRequest.current.generation
      if (!append) setScheduleState('loading')
      try {
        const result = await api.listSchedules({ ...activeFilters, cursor })
        if (
          !scheduleRequestIsCurrent(request, scheduleRequest.current.generation)
        )
          return false
        setSchedules((current) =>
          append ? [...current, ...result.items] : result.items,
        )
        setScheduleItemsQueryKey(scheduleQueryKeyRef.current)
        setSchedulesAvailable(result.available)
        setScheduleReason(result.reason ?? null)
        setScheduleNextCursor(result.nextCursor)
        setScheduleState('ready')
        setScheduleMessage(null)
        return true
      } catch (error) {
        if (
          !scheduleRequestIsCurrent(request, scheduleRequest.current.generation)
        )
          return false
        const message = reportErrorMessage(error, 'schedule')
        if (confirmedWrite) {
          // The old rows predate a committed change. Retry only the read.
          setSchedules([])
          setScheduleNextCursor(null)
          setScheduleState('failed')
          setScheduleMessage(`${confirmedWrite} ${message}`)
          return false
        }
        setScheduleMessage(
          append
            ? `More scheduled digests could not be loaded. ${message} The loaded schedules remain available; retry when ready.`
            : message,
        )
        if (!append) {
          if (
            scheduleItemsQueryKey === scheduleQueryKeyRef.current &&
            schedulesRef.current.length > 0
          ) {
            setScheduleState('ready')
            setScheduleMessage(
              `Scheduled digests could not be refreshed. ${message} The loaded schedules remain available; retry when ready.`,
            )
          } else {
            setScheduleState('failed')
          }
        }
        return false
      }
    },
    [api, mayRead, scheduleItemsQueryKey],
  )

  const reloadActiveSchedules = (confirmedWrite: string) =>
    loadSchedules(undefined, false, scheduleFiltersRef.current, confirmedWrite)

  useEffect(() => {
    void loadMetadata()
  }, [loadMetadata])
  useEffect(() => {
    if (
      !reportRequestIsCurrent(
        reportQueryGeneration,
        reportRequest.current.generation,
      )
    )
      return
    setReportState('ready')
    setReportMessage('')
    setExportMessage('')
  }, [reportQueryKey])
  const previousTitleId = useRef<string | undefined>(undefined)
  useEffect(() => {
    const wasScoped = previousTitleId.current !== undefined
    previousTitleId.current = titleId
    if (
      !showSchedules &&
      type === 'title-patch' &&
      (titleId !== undefined || wasScoped)
    )
      void loadReport()
  }, [loadReport, showSchedules, titleId, type])
  useEffect(() => {
    if (metadata !== null && showSchedules && !deviceGroupScoped)
      void loadSchedules(undefined, false, scheduleFilters)
  }, [
    deviceGroupScoped,
    loadSchedules,
    metadata,
    scheduleFilters,
    showSchedules,
  ])

  if (!mayRead)
    return (
      <div className="console-page">
        <PageHeader eyebrow="Activity" title="Fleet reports" />
        <PermissionState capability="reports.read" />
      </div>
    )
  if (metadataState === 'loading')
    return (
      <div className="console-page">
        <PageHeader eyebrow="Activity" title="Fleet reports" />
        <DataLoadingState label="Loading reporting configuration" />
      </div>
    )
  if (
    metadataState === 'failed' ||
    metadata === null ||
    windowSeconds === null ||
    (type === null && !deviceGroupScoped)
  )
    return (
      <div className="console-page">
        <PageHeader eyebrow="Activity" title="Fleet reports" />
        <DataErrorState
          subject="reporting configuration"
          failure={metadataFailure ?? undefined}
          capability="reports.read"
          unchanged="Nothing on the server was changed."
          action={
            <Button
              variant="outline"
              size="sm"
              onClick={() => void loadMetadata()}
            >
              Try again
            </Button>
          }
        />
      </div>
    )
  const unavailableTypes = reportTypes.filter(
    (item) => !metadata.types.includes(item),
  )
  const requestedUnavailableType =
    linkedType !== null &&
    (reportTypes as readonly string[]).includes(linkedType) &&
    !metadata.types.includes(linkedType as ReportType)
      ? (linkedType as ReportType)
      : null
  if (type === null)
    return (
      <ListPage
        eyebrow="Activity"
        title="Fleet reports"
        description="Reports cover only devices in your permitted groups."
      >
        <Panel>
          <EmptyState
            title="No report types are available for this session"
            description={`Unavailable report types: ${unavailableTypes.map((item) => reportTypeLabels[item]).join(', ')}. Patch compliance requires fleet-wide access; other reports require their supporting read capability.`}
          />
        </Panel>
      </ListPage>
    )
  const displayedDocument = reportDocumentForQuery(
    document,
    reportResponseQueryKey.current,
    reportQueryKey,
  )

  async function exportCSV() {
    if (type === null || windowSeconds === null) return
    const previewWindow = displayedDocument?.window
    if (type === 'title-patch' && previewWindow === undefined) return
    const requestedWindow =
      previewWindow ?? reportWindowFromSeconds(windowSeconds)
    setExporting(true)
    setExportMessage('')
    try {
      const csv = await api.exportCSV(type, requestedWindow, titleId)
      downloadBlob(
        await reportDownloadCSV(type, csv),
        csvFilename(type, requestedWindow),
      )
    } catch (error) {
      if (reportRequest.current.queryKey === reportQueryKey)
        setExportMessage(reportErrorMessage(error, 'export'))
    } finally {
      setExporting(false)
    }
  }

  async function saveSchedule(
    request: ReportScheduleRequest,
  ): Promise<boolean> {
    setScheduleMutation('saving')
    setScheduleMessage(null)
    const confirmation =
      selectedSchedule === null ? 'Schedule created.' : 'Schedule updated.'
    try {
      const completion = await completeScheduleMutation(
        () =>
          selectedSchedule === null
            ? api.createSchedule(request)
            : api.updateSchedule(selectedSchedule.id, {
                ...request,
                expectedUpdatedAt: selectedSchedule.updatedAt,
              }),
        () => reloadActiveSchedules(confirmation),
      )
      setSelectedSchedule(null)
      if (completion.reloaded) setScheduleMessage(confirmation)
      return true
    } catch (error) {
      setScheduleMessage(reportErrorMessage(error, 'schedule'))
      return false
    } finally {
      setScheduleMutation('idle')
    }
  }

  async function deleteSchedule(schedule: ReportSchedule) {
    setScheduleMutation('deleting')
    setScheduleMessage(null)
    try {
      const completion = await completeScheduleMutation(
        () => api.deleteSchedule(schedule.id),
        () => reloadActiveSchedules('Schedule deleted.'),
      )
      if (selectedSchedule?.id === schedule.id) setSelectedSchedule(null)
      setPendingScheduleDeletion(null)
      if (completion.reloaded) setScheduleMessage('Schedule deleted.')
    } catch (error) {
      setScheduleMessage(reportErrorMessage(error, 'schedule'))
    } finally {
      setScheduleMutation('idle')
    }
  }

  // With nothing generated the panel would be an empty frame above the digests.
  const showReport =
    reportState !== 'ready' ||
    displayedDocument !== null ||
    reportMessage !== ''
  const reportPanel = (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">On demand</p>
          <h2 className="ui-panel__title">Report</h2>
        </div>
      </header>
      {reportState === 'loading' ? (
        <DataLoadingState label="Generating selected report" />
      ) : null}
      {reportState === 'failed' ? (
        <DataErrorState
          subject="report"
          failure={reportFailure ?? undefined}
          capability="reports.read"
          unchanged="Nothing on the server was changed."
          action={
            <Button
              variant="outline"
              size="sm"
              onClick={() => void loadReport()}
            >
              Try again
            </Button>
          }
        />
      ) : null}
      {reportState === 'partial-failed' && displayedDocument !== null ? (
        <ErrorState
          message={`Report refresh is partial. ${reportMessage}`}
          action={
            <Button
              variant="outline"
              size="sm"
              onClick={() => void loadReport()}
            >
              Try again
            </Button>
          }
        />
      ) : null}
      {(reportState === 'ready' || reportState === 'partial-failed') &&
      displayedDocument !== null ? (
        <ReportDocumentView
          document={displayedDocument}
          onLoadMore={() => void loadMoreRows()}
        />
      ) : null}
      {reportMessage !== '' &&
      reportState !== 'failed' &&
      reportState !== 'partial-failed' ? (
        <p
          className="reports-page__status reports-page__status--error"
          role="alert"
        >
          {reportMessage}
        </p>
      ) : null}
    </Panel>
  )

  return (
    <ListPage
      eyebrow="Activity"
      title="Fleet reports"
      description={
        showSchedules
          ? 'Manage when recurring fleet reports are delivered and who receives them.'
          : 'Review a point-in-time account of fleet state and export report data for further analysis.'
      }
      actions={
        <nav
          aria-label="Fleet report workspaces"
          className="reports-page__actions"
        >
          <Link
            to={reportViewHref('preview')}
            aria-current={!showSchedules ? 'page' : undefined}
          >
            Report preview
          </Link>
          {!deviceGroupScoped ? (
            <Link
              to={reportViewHref('schedules')}
              aria-current={showSchedules ? 'page' : undefined}
            >
              Scheduled digests
            </Link>
          ) : null}
          {hasCapability('fleet.read') ? (
            <Link to={consoleHref('exports')}>Saved exports</Link>
          ) : null}
        </nav>
      }
      about={
        <>
          <p>
            View report generates an on-demand preview. Full CSV uses the report
            selection and its complete schema. Scheduled digests send fresh
            reports by email on their own schedule.
          </p>
          {deviceGroupScoped ? (
            <p>
              Reports reflect only devices in your permitted groups. Patch
              compliance and scheduled digests require fleet-wide access.
            </p>
          ) : null}
        </>
      }
      filters={
        showSchedules ? undefined : (
          <form
            className="reports-page__toolbar"
            onSubmit={(event) => {
              event.preventDefault()
              void loadReport()
            }}
          >
            {requestedUnavailableType !== null ? (
              <p className="reports-page__status" role="status">
                {reportTypeLabels[requestedUnavailableType]} is unavailable for
                this session.
                {requestedUnavailableType === 'patch-compliance'
                  ? ' Patch compliance requires fleet-wide access.'
                  : ' It requires its supporting read capability.'}
              </p>
            ) : null}
            {deviceGroupScoped && unavailableTypes.length > 0 ? (
              <p className="reports-page__status">
                Unavailable report types:{' '}
                {unavailableTypes
                  .map((item) =>
                    item === 'patch-compliance'
                      ? `${reportTypeLabels[item]} (fleet-wide only)`
                      : reportTypeLabels[item],
                  )
                  .join(', ')}
                .
              </p>
            ) : null}
            <div className="reports-page__controls">
              <Field id="report-type" label="Report type">
                <NativeSelect
                  value={type}
                  onChange={(event) => {
                    const target = new URLSearchParams(parameters)
                    target.set('type', event.target.value)
                    target.delete('titleId')
                    clearReportPreview(target)
                    setParameters(target)
                  }}
                >
                  {metadata.types.map((item) => (
                    <option key={item} value={item}>
                      {reportTypeLabels[item]}
                    </option>
                  ))}
                </NativeSelect>
              </Field>
              {type === 'title-patch' || type === 'custom-attributes' ? null : (
                <Field id="report-window" label="Window">
                  <NativeSelect
                    value={windowSeconds}
                    onChange={(event) =>
                      setWindowSeconds(Number(event.target.value))
                    }
                  >
                    {reportWindowOptions(metadata).map((item) => (
                      <option key={item.value} value={item.value}>
                        {item.label}
                      </option>
                    ))}
                  </NativeSelect>
                </Field>
              )}
            </div>
            <div className="reports-page__actions">
              <Button
                variant="primary"
                type="submit"
                disabled={reportState === 'loading'}
              >
                {reportState === 'loading' ? 'Generating…' : 'View report'}
              </Button>
              <Button
                variant="secondary"
                aria-describedby="report-full-export-scope"
                onClick={() => void exportCSV()}
                disabled={
                  exporting ||
                  reportState === 'loading' ||
                  (type === 'title-patch' && displayedDocument === null)
                }
              >
                {exporting ? 'Exporting…' : 'Export full report CSV'}
              </Button>
              {titleId !== undefined ? (
                <Link to={titleReportLink(parameters)}>Back to all titles</Link>
              ) : null}
              {type === 'title-patch' ? (
                <Button
                  variant="secondary"
                  aria-describedby="report-full-export-scope"
                  disabled={
                    displayedDocument === null ||
                    displayedDocument.nextCursor !== undefined ||
                    reportState === 'loading'
                  }
                  onClick={() => {
                    if (displayedDocument === null) return
                    downloadBlob(
                      new Blob([JSON.stringify(displayedDocument, null, 2)], {
                        type: 'application/json',
                      }),
                      'title-patch.json',
                    )
                  }}
                >
                  Export full report JSON
                </Button>
              ) : null}
            </div>
            {exportMessage !== '' ? (
              <p
                className="reports-page__status reports-page__status--error"
                role="alert"
              >
                CSV export failed. {exportMessage}
              </p>
            ) : null}
            <p id="report-full-export-scope" className="reports-page__status">
              {type === 'title-patch'
                ? 'JSON downloads this snapshot. CSV takes a fresh snapshot of the same selection. Neither uses table filters or paging.'
                : type === 'custom-attributes'
                  ? 'CSV takes a fresh snapshot of reported values, without preview filters or paging.'
                  : 'Generates a fresh CSV for the selected report type and window, without preview filters or paging. The result can differ from the preview.'}{' '}
              CSV uses every export field, encodes dates and times in UTC and
              downloads directly without saving an artifact in export history.
              Each preview response is bounded by{' '}
              {metadata.limits.maximumRowsPerReport.toLocaleString()} rows and{' '}
              {metadata.limits.maximumExportBytes.toLocaleString()} bytes. Full
              CSV reads the retained source data available at export time.
            </p>
          </form>
        )
      }
    >
      {!showSchedules && showReport ? reportPanel : null}
      {!showSchedules ? null : deviceGroupScoped ? (
        <Panel>
          <header className="ui-panel__header">
            <div className="ui-panel__heading">
              <p className="ui-panel__eyebrow">Fleet-wide only</p>
              <h2 className="ui-panel__title">Scheduled digests</h2>
            </div>
          </header>
          <p>
            Report schedules, recipients and external delivery require
            fleet-wide access and are unavailable in a group-scoped session.
          </p>
        </Panel>
      ) : (
        <SchedulePanel
          metadata={{
            ...metadata,
            types: metadata.types.filter(isSchedulableReport),
          }}
          schedules={scheduleItemsQueryKey === queryKey ? schedules : []}
          available={schedulesAvailable}
          reason={scheduleReason}
          state={scheduleState}
          selected={selectedSchedule}
          mutation={scheduleMutation}
          message={scheduleMessage}
          filters={scheduleFilters}
          searchDraft={scheduleSearchDraft}
          nextCursor={
            scheduleItemsQueryKey === queryKey ? scheduleNextCursor : null
          }
          mayManage={mayManage}
          recipientOptions={recipientOptions}
          recipientsState={recipientsState}
          onRetryRecipients={() => {
            setRecipientsState('loading')
            setRecipientsRead((read) => read + 1)
          }}
          onFiltersChange={(filters, typedSearch) =>
            setParameters(
              reportScheduleFiltersToSearchParams(filters, parameters),
              typedSearch === undefined
                ? undefined
                : writeScheduleSearch(typedSearch),
            )
          }
          onSelect={setSelectedSchedule}
          onPreview={api.previewNextRun}
          onSave={saveSchedule}
          onDelete={setPendingScheduleDeletion}
          onRetry={() => void loadSchedules()}
          onLoadMore={() =>
            void loadSchedules(scheduleNextCursor ?? undefined, true)
          }
        />
      )}
      {!showSchedules || pendingScheduleDeletion === null ? null : (
        <ConfirmWithBlastRadius
          open
          title="Delete scheduled digest?"
          actionLabel="Delete schedule"
          object={{
            kind: 'Scheduled digest',
            name: pendingScheduleDeletion.types
              .map((item) => reportTypeLabels[item])
              .join(', '),
          }}
          blastRadius={`${pendingScheduleDeletion.recipients.length} configured recipients stop receiving future deliveries`}
          impact={{
            kind: 'irreversible',
            description:
              'The schedule is deleted and future report deliveries stop.',
            notUndone:
              'Reports already delivered to recipients remain delivered.',
          }}
          busy={scheduleMutation === 'deleting'}
          onCancel={() => setPendingScheduleDeletion(null)}
          onConfirm={() => void deleteSchedule(pendingScheduleDeletion)}
        />
      )}
    </ListPage>
  )
}

export async function completeScheduleMutation<T>(
  mutation: () => Promise<T>,
  reloadActiveFilters: () => Promise<boolean | void>,
): Promise<{ readonly result: T; readonly reloaded: boolean }> {
  const result = await mutation()
  const reloaded = await reloadActiveFilters()
  return { result, reloaded: reloaded !== false }
}

export function scheduleRequestIsCurrent(
  request: number,
  current: number,
): boolean {
  return request === current
}

export function reportRequestIsCurrent(
  request: number,
  current: number,
): boolean {
  return request === current
}

export function reportDocumentForQuery(
  document: ReportDocument | null,
  responseQueryKey: string | null,
  activeQueryKey: string,
): ReportDocument | null {
  return responseQueryKey === activeQueryKey ? document : null
}

export function reportRefreshFailureMessage(
  hasDisplayedRows: boolean,
  cause: string,
): string {
  if (hasDisplayedRows)
    return `Report refresh could not be completed. ${cause} The loaded report remains available; retry when ready.`
  return `Report could not be loaded. ${cause}`
}

export async function settleCurrentReportRequest<T>(
  promise: Promise<T>,
  request: number,
  current: () => number,
): Promise<
  | { readonly status: 'stale' }
  | { readonly status: 'fulfilled'; readonly value: T }
  | { readonly status: 'rejected'; readonly reason: unknown }
> {
  try {
    const value = await promise
    return reportRequestIsCurrent(request, current())
      ? { status: 'fulfilled', value }
      : { status: 'stale' }
  } catch (reason) {
    return reportRequestIsCurrent(request, current())
      ? { status: 'rejected', reason }
      : { status: 'stale' }
  }
}

function reportEmptyState(document: ReportDocument) {
  if (document.type === 'custom-attributes')
    return {
      title: 'No custom attribute observations to report',
      description:
        'The snapshot needs an active Mac and a published agent or script attribute.',
    }
  if (document.type === 'operation-outcomes')
    return {
      title: 'No operation outcome rows in this window',
      description:
        'Only targets with a final outcome appear here. Choose a longer window if available, or check Operations for work still in progress.',
    }
  return {
    title: 'No rows in this report',
    description:
      'Check the report type and generate the report again when new data is available.',
  }
}

export function ReportDocumentView({
  document,
  onLoadMore,
}: {
  readonly document: ReportDocument
  readonly onLoadMore?: () => void
}) {
  const [parameters, setParameters] = useSearchParams()
  const { pathname, search } = useLocation()
  const queryKey = listQueryKey(parameters, [
    'reportSearch',
    'reportKind',
    'reportSort',
    'reportDirection',
    'reportPage',
  ])
  const capabilities = useContext(CapabilityContext)
  const canOpenPackage =
    capabilities !== null && consoleLinkVisible('package-detail', capabilities)
  const canOpenEnrolment =
    capabilities !== null &&
    consoleLinkVisible('mdm-enrolment-detail', capabilities)
  const canBlockApp =
    capabilities !== null &&
    consoleLinkVisible('mdm-configuration-new', capabilities) &&
    canDraftAppBlock(capabilities.hasCapability)
  const isTitlePatch = document.type === 'title-patch'
  const isAttributeInventory = document.type === 'custom-attributes'
  const scopedTitle = isTitlePatch && parameters.has('titleId')
  const kinds = scopedTitle
    ? ['title', 'assigned-mac']
    : reportKinds(document.type)
  const values = reportDocumentFiltersFromSearchParams(
    new URLSearchParams(queryKey),
  )
  const defaultKind = scopedTitle ? 'assigned-mac' : isTitlePatch ? 'title' : ''
  const filters = {
    ...values,
    kind: kinds.includes(values.kind) ? values.kind : defaultKind,
  }
  const [searchDraft, writeSearch] = useAddressDraft(filters.search)
  const showAllColumns = parameters.get('reportColumns') === 'all'
  const columns = showAllColumns
    ? reportVisibleColumns(document, filters.kind)
    : reportPreviewColumns(document, filters.kind)
  const page = reportDocumentPage(document, filters)
  const summary = reportPreviewSummary(document)
  const [selectedRow, setSelectedRow] = useState<{
    readonly document: ReportDocument
    readonly queryKey: string
    readonly row: Record<string, string>
    readonly raw: Readonly<Record<string, unknown>>
  } | null>(null)
  const detail =
    selectedRow?.document === document && selectedRow.queryKey === queryKey
      ? selectedRow
      : null
  const present = (value: string | undefined) =>
    value !== undefined && value !== '' && value !== '—'
  const cell = (key: string, row: Record<string, string>) => {
    if (
      isTitlePatch &&
      row.kind === 'title' &&
      key === 'assignedTargets' &&
      present(row.titleId)
    )
      return (
        <Link to={titleReportLink(parameters, row.titleId)}>
          View {row[key]} assigned
        </Link>
      )
    if (
      key === 'enrolmentId' &&
      canOpenEnrolment &&
      present(row.enrolmentId) &&
      row.enrolmentId !== '.' &&
      row.enrolmentId !== '..'
    )
      return (
        <Link
          to={deviceRecordHref('enrolment', row.enrolmentId!, undefined, {
            returnTo: `${pathname}${search}`,
          })}
        >
          {row.enrolmentId}
        </Link>
      )
    if (
      key === 'bundleId' &&
      isTitlePatch &&
      (row.kind === 'ios-app' || row.kind === 'ios-app-device') &&
      canBlockApp &&
      row.bundleId &&
      blockableBundleId(row.bundleId)
    )
      return (
        <>
          {row.bundleId} ·{' '}
          <Link
            to={appBlockHref(
              row.bundleId,
              row.kind === 'ios-app-device' ? row.enrolmentId : undefined,
            )}
          >
            Block app
          </Link>
        </>
      )
    if (
      key === 'package' &&
      canOpenPackage &&
      present(row.package) &&
      (row.packageKind === 'formula' || row.packageKind === 'cask')
    )
      return (
        <Link
          to={consoleHref('package-detail', {
            packageId: `${row.packageKind}~${row.package}`,
          })}
        >
          {row.package}
        </Link>
      )
    return reportCell(key, row[key] ?? '—', row.valueType)
  }
  const tableColumns: readonly TableColumn<Record<string, string>, string>[] = [
    ...columns.map((key, index) => ({
      key,
      header: reportColumnLabel(key),
      primary: index === 0,
      sortKey: key,
      render: (row: Record<string, string>) => cell(key, row),
    })),
    {
      key: 'details',
      header: 'Evidence',
      hideable: false,
      render: (row) => (
        <Button
          variant="secondary"
          size="sm"
          onClick={() => {
            const raw = page.rawRows[page.rows.indexOf(row)]
            if (raw) setSelectedRow({ row, raw, document, queryKey })
          }}
        >
          Row details
        </Button>
      ),
    },
  ]
  function setFilters(next: ReportDocumentFilters, options?: NavigateOptions) {
    setParameters(
      reportDocumentFiltersToSearchParams(next, parameters),
      options,
    )
  }
  return (
    <div className="reports-page__form">
      <h3 className="reports-page__question">
        {reportQuestions[document.type]}
      </h3>
      <p className="reports-page__status">
        {document.rows.length.toLocaleString()}{' '}
        {document.rows.length === 1 ? 'row' : 'rows'} loaded.{' '}
        {page.total.toLocaleString()} {page.total === 1 ? 'matches' : 'match'}{' '}
        the current preview filters. Preview timestamps use{' '}
        {reportLocalTimeZone()}.
      </p>
      {!document.availability.complete ? (
        <section
          className="reports-page__notice"
          aria-label={
            isAttributeInventory
              ? 'Report limit notice'
              : 'Report retention notice'
          }
        >
          <strong>This is a partial report.</strong>
          <p>{document.availability.notice}</p>
          {document.availability.retentionHorizon ? (
            <p>
              Retention horizon:{' '}
              <Timestamp
                value={{
                  kind: 'rfc3339',
                  value: document.availability.retentionHorizon,
                }}
              />
            </p>
          ) : null}
        </section>
      ) : null}
      {document.nextCursor === undefined ? null : (
        <section className="reports-page__notice" aria-label="More report rows">
          <strong>
            The first {document.rows.length.toLocaleString()} rows are loaded.
          </strong>
          <p>
            The report has more. Search, filters and sorting cover the loaded
            rows only. Full CSV generates a fresh report from retained source
            data.
          </p>
          <Button variant="secondary" size="sm" onClick={onLoadMore}>
            Load more rows
          </Button>
        </section>
      )}
      <p className="reports-page__status">
        Generated{' '}
        <Timestamp value={{ kind: 'rfc3339', value: document.generatedAt }} />
        {isTitlePatch || isAttributeInventory ? (
          '.'
        ) : (
          <>
            {' '}
            for{' '}
            <Timestamp
              value={{ kind: 'rfc3339', value: document.window.start }}
            />{' '}
            to{' '}
            <Timestamp
              value={{ kind: 'rfc3339', value: document.window.end }}
            />
            .
          </>
        )}
      </p>
      {summary !== null ? (
        <p className="reports-page__status">{summary}</p>
      ) : null}
      {isAttributeInventory ? (
        <p className="reports-page__status">
          This snapshot shows the latest reported observations for active Macs,
          not which values can drive policy. A stale row can retain the last
          value. No value does not mean false or zero.
        </p>
      ) : null}
      {isTitlePatch ? (
        <div className="reports-page__notice">
          {scopedTitle ? (
            <p>Title: {factPresentation(document.rows[0]?.title)}</p>
          ) : null}
          <p>
            The breakdown against the desired version counts each eligible Mac
            once. Pin matches, catalogue lag, inventory coverage and delivery
            progress describe the same Macs, so those counts can overlap. Choose
            an assigned count to see the evidence for that title.
          </p>
          {document.rows.some((row) => row.assignmentPolicy === 'patcher') ? (
            <p>
              App Auto-Patch progress describes the last fresh report from the
              Mac. Only independent inventory can confirm the version.
              Withdrawal stops progress reporting, not inventory. Withdrawn
              claims do not count towards assigned targets.
            </p>
          ) : null}
          <p>
            When BrewMDM finds an upstream version, the report shows when it
            first saw that version, not when the vendor published it. Days
            behind catalogue start at the first local admission of the most
            recently admitted version. Stale inventory shows the last reported
            version, but cannot confirm an install.
          </p>
          <p>
            Queue and acknowledgement are not install evidence. Assignment
            deadlines are unknown in this report. Homebrew package rows count
            devices by what each device's outdated check reported; their latest
            version is that check's result, not a vendor lookup. iPhone and iPad
            app rows cover apps installed by management and use the update
            verdict iOS reports for each app; an app with no verdict is counted
            as unknown, not up to date. For advisory severity deadlines, select
            Patch compliance. Mac app patch reports are not sent in scheduled
            digests.
          </p>
        </div>
      ) : null}
      {document.type === 'patch-compliance' ? (
        <PatchComplianceSummary document={document} />
      ) : null}
      {document.devicePosture === undefined ? null : (
        <details>
          <summary>
            Current device posture ({document.devicePosture.devices.length})
          </summary>
          {!document.devicePosture.complete ? (
            <p>
              Only part of the fleet fits this report. Use the scoped Compliance
              posture export for more rows.
            </p>
          ) : null}
          <ul>
            {document.devicePosture.devices.map((device) => {
              const id = device.enrolmentId || device.deviceId
              if (id === null) return null
              const source = device.enrolmentId === '' ? '?source=agent' : ''
              return (
                <li key={source + id}>
                  <Link
                    to={`/compliance/devices/${encodeURIComponent(id)}${source}`}
                  >
                    {id}
                  </Link>
                  {' - '}
                  {device.platform}:{' '}
                  {
                    ruleStateLabels[
                      device.reason === 'excepted' &&
                      device.state === 'compliant'
                        ? 'excepted'
                        : device.state
                    ]
                  }
                  {' ('}
                  {device.reason.replaceAll('-', ' ')}
                  {')'}
                  <p>
                    Effective policies:{' '}
                    {device.checkPolicies.length === 0
                      ? `Platform default (revision ${device.policyVersion})`
                      : device.checkPolicies
                          .map(
                            ({ name, revision }) =>
                              `${name} (revision ${revision})`,
                          )
                          .join(', ')}
                  </p>
                  <ul>
                    {device.rules.map((rule) => (
                      <li key={rule.ruleId}>
                        {ruleLabel(rule.ruleId)}: {ruleStateLabels[rule.state]}{' '}
                        ({rule.reason.replaceAll('-', ' ')}). Required by{' '}
                        {sourceLabel(rule.sources, device.checkPolicies)}.
                        {rule.exceptionExpiresAt === undefined ? null : (
                          <>
                            {' '}
                            Exception expires{' '}
                            <Timestamp
                              value={{
                                kind: 'rfc3339',
                                value: rule.exceptionExpiresAt,
                              }}
                            />
                            .
                          </>
                        )}
                        {rule.evidence.length === 0 ? null : (
                          <ul>
                            {rule.evidence.map((item) => (
                              <li key={`${item.source}-${item.observedAt}`}>
                                {evidenceText(item, rule.state)}. Observed{' '}
                                <Timestamp
                                  value={{
                                    kind: 'rfc3339',
                                    value: item.observedAt,
                                  }}
                                />
                                .
                              </li>
                            ))}
                          </ul>
                        )}
                      </li>
                    ))}
                  </ul>
                </li>
              )
            })}
          </ul>
        </details>
      )}
      <FilterBar
        label="Report table controls"
        activeFilters={[
          ...(filters.search === ''
            ? []
            : [
                {
                  key: 'search',
                  label: `Search: ${filters.search}`,
                  onRemove: () =>
                    setFilters({ ...filters, search: '', page: 0 }),
                },
              ]),
          ...(isTitlePatch || filters.kind === ''
            ? []
            : [
                {
                  key: 'kind',
                  label: `Record type: ${filters.kind}`,
                  onRemove: () => setFilters({ ...filters, kind: '', page: 0 }),
                },
              ]),
        ]}
        onClear={() =>
          setFilters({
            ...filters,
            search: '',
            kind: isTitlePatch ? filters.kind : '',
            page: 0,
          })
        }
      >
        <Field id="report-search" label="Search">
          <input
            type="search"
            value={searchDraft}
            onChange={(event) => {
              const next = event.currentTarget.value
              setFilters(
                { ...filters, search: next, page: 0 },
                writeSearch(next),
              )
            }}
          />
        </Field>
        <Field id="report-kind" label="Record type">
          <NativeSelect
            value={filters.kind}
            onChange={(event) =>
              setFilters({ ...filters, kind: event.target.value, page: 0 })
            }
          >
            {isTitlePatch ? null : <option value="">All record types</option>}
            {kinds.map((kind) => (
              <option key={kind} value={kind}>
                {kind}
              </option>
            ))}
          </NativeSelect>
        </Field>
      </FilterBar>
      {page.total === 0 ? (
        document.rows.length === 0 ? (
          <EmptyState {...reportEmptyState(document)} />
        ) : (
          <EmptyState
            title="No rows match these preview filters"
            description="Change the search or record type to review more loaded rows."
          />
        )
      ) : (
        <>
          <Button
            variant="secondary"
            size="sm"
            aria-pressed={showAllColumns}
            onClick={() => {
              const next = new URLSearchParams(parameters)
              if (showAllColumns) next.delete('reportColumns')
              else next.set('reportColumns', 'all')
              setParameters(next)
            }}
          >
            Show all columns
          </Button>
          <Table
            caption={
              isTitlePatch
                ? reportTypeLabels[document.type]
                : `${reportTypeLabels[document.type]} report`
            }
            columns={tableColumns}
            rows={page.rows}
            rowKey={(row) => JSON.stringify(row)}
            stickyHeader
            layout="cards"
            sort={
              {
                key: filters.sort,
                direction: filters.direction,
              } satisfies TableSort<string>
            }
            onSortChange={(next) =>
              setFilters({
                ...filters,
                sort: next.key,
                direction: next.direction as ReportSortDirection,
                page: 0,
              })
            }
          />
          <div className="reports-page__actions">
            <Button
              variant="secondary"
              size="sm"
              aria-describedby="report-visible-export-scope"
              onClick={() =>
                downloadVisibleReportCSV(document.type, columns, page.rawRows)
              }
            >
              Download visible CSV
            </Button>
            <p
              id="report-visible-export-scope"
              className="reports-page__status"
            >
              {page.rows.length} {page.rows.length === 1 ? 'row' : 'rows'} on
              this page, using the displayed columns and current filter and sort
              order.{' '}
              {filters.sort !== '' &&
              reportColumnVocabulary[document.type].includes(filters.sort)
                ? `Sorted by ${reportColumnLabel(filters.sort)} (${filters.direction}).`
                : 'Uses report order.'}{' '}
              Times in CSV are UTC.
            </p>
            <Button
              variant="secondary"
              onClick={() => setFilters({ ...filters, page: page.page - 1 })}
              disabled={page.page === 0}
            >
              Previous
            </Button>
            <p className="reports-page__status">
              Page {page.page + 1} of {page.pageCount}; {page.total} matching
              rows.
            </p>
            <Button
              variant="secondary"
              onClick={() => setFilters({ ...filters, page: page.page + 1 })}
              disabled={page.page + 1 >= page.pageCount}
            >
              Next
            </Button>
          </div>
        </>
      )}
      {detail === null ? null : (
        <Dialog
          open
          portal
          title="Report row details"
          onClose={() => setSelectedRow(null)}
        >
          <FactList
            label="Report row fields"
            items={reportColumnVocabulary[document.type]
              .filter((key) => Object.hasOwn(detail.raw, key))
              .map((key) => ({
                label: reportColumnLabel(key),
                value: cell(key, detail.row),
              }))}
          />
        </Dialog>
      )}
    </div>
  )
}

/**
 * The fleet answer an auditor asks first: how many findings are past their
 * deadline, how fast confirmed fixes land, and what the evidence does not
 * cover. It reads the same document as the table, the export and the digest.
 */
export function PatchComplianceSummary({
  document,
}: {
  readonly document: ReportDocument
}) {
  const fleet = document.rows.find((row) => row.kind === 'fleet')
  const coverage = document.rows.find((row) => row.kind === 'coverage')
  const severities = document.rows.filter(
    (row) => row.kind === 'severity' && row.deadlineDays !== null,
  )
  if (fleet === undefined || coverage === undefined) return null
  const count = (value: unknown) => (typeof value === 'number' ? value : 0)
  const duration = (value: unknown) =>
    typeof value === 'number'
      ? secondsPresentation(value)
      : 'No confirmed fixes in this window'
  return (
    <section aria-label="Patch compliance summary">
      <dl className="reports-page__schedule-meta">
        <div>
          <dt>Overdue findings</dt>
          <dd>
            {count(fleet.overdueFindings)} of {count(fleet.openFindings)} open,
            on {count(fleet.overdueDevices)} devices
          </dd>
        </div>
        <div>
          <dt>Median time to patch</dt>
          <dd>{duration(fleet.medianTimeToPatchSeconds)}</dd>
        </div>
        <div>
          <dt>90th percentile time to patch</dt>
          <dd>{duration(fleet.p90TimeToPatchSeconds)}</dd>
        </div>
        <div>
          <dt>Fixes measured</dt>
          <dd>
            {count(fleet.timeToPatchDenominator)} confirmed fixes;{' '}
            {count(fleet.removedFindings)} removed and{' '}
            {count(fleet.insufficientEvidenceFindings)} closed without evidence
            of a fix are not counted
          </dd>
        </div>
        <div>
          <dt>Remediation deadlines</dt>
          <dd>
            {severities
              .map(
                (row) =>
                  `${String(row.severity)} ${String(row.deadlineDays)} days`,
              )
              .join(', ')}
          </dd>
        </div>
        <div>
          <dt>Evidence coverage</dt>
          <dd>
            {count(coverage.devicesStoppedReporting)} of{' '}
            {count(coverage.devices)} devices stopped reporting; their open
            findings count as insufficient evidence, never as patched
          </dd>
        </div>
      </dl>
    </section>
  )
}

const timestampColumns = new Set([
  'lastAttemptAt',
  'at',
  'firstDetectedAt',
  'deadlineAt',
  'newerVersionFirstObservedAt',
  'advisoryRefreshCompletedAt',
  'firstAdmittedAt',
  'upstreamFirstObservedAt',
  'upstreamPublishedAt',
  'observedAt',
  'queuedAt',
  'lastDispatchedAt',
  'acknowledgedAt',
  'confirmedInstalledAt',
  'patcherObservedAt',
  'patcherFailedAt',
])
const durationColumns = new Set([
  'medianTimeToPatchSeconds',
  'p90TimeToPatchSeconds',
  'stoppedReportingAfterSeconds',
])

function reportDate(column: string, valueType: unknown) {
  return (
    timestampColumns.has(column) ||
    (column === 'value' && valueType === 'date-time')
  )
}

function reportCell(column: string, value: string, valueType?: string) {
  if (reportDate(column, valueType) && value !== '—' && value !== 'Masked')
    return <Timestamp value={{ kind: 'rfc3339', value }} />
  if (durationColumns.has(column) && value !== '—')
    return secondsPresentation(Number(value))
  if (column === 'deliveryPending' && value !== '—')
    return value === 'true' ? 'Yes' : 'No'
  if (column === 'patcherProgress' && value === 'publisher-changed')
    return <Badge tone="danger">Publisher changed</Badge>
  if (column === 'severity' || column === 'evidence')
    return (
      <Badge
        tone={
          value === 'critical' ||
          value === 'high' ||
          value === 'stopped-reporting' ||
          value === 'stopped-reporting-first-detection-unknown'
            ? 'danger'
            : 'neutral'
        }
        dot
      >
        {reportColumnLabel(column)}: {value}
      </Badge>
    )
  if ((column === 'deviceID' || column === 'targetID') && value !== '—')
    return (
      <span className="ui-machine-value">
        <code>{value}</code>{' '}
        <Button
          variant="ghost"
          size="sm"
          onClick={() => void navigator.clipboard.writeText(value)}
        >
          Copy
        </Button>
      </span>
    )
  if (column === 'status' || column === 'outcome')
    return (
      <Badge tone="neutral" dot>
        {reportColumnLabel(column)}: {value}
      </Badge>
    )
  return value
}

function downloadVisibleReportCSV(
  type: ReportType,
  columns: readonly string[],
  rows: ReportDocument['rows'],
) {
  const csv = visibleReportCSV(columns, rows)
  downloadCSV(`${type}-visible.csv`, csv)
}

export function visibleReportCSV(
  columns: readonly string[],
  rows: ReportDocument['rows'],
): string {
  return [
    columns.map((column) => csvCell(reportColumnLabel(column))).join(','),
    ...rows.map((row) =>
      columns
        .map((column) => {
          const value = row[column]
          if (typeof value === 'number') return csvCell(value)
          if (value == null || (Array.isArray(value) && value.length === 0))
            return '""'
          if (
            reportDate(column, row.valueType) &&
            typeof value === 'string' &&
            Number.isFinite(Date.parse(value))
          ) {
            // Keep sub-millisecond digits, which Date drops.
            const fraction = value.match(/\.(\d+)/u)?.[1]?.replace(/0+$/u, '')
            const utc = new Date(value)
              .toISOString()
              .slice(0, 19)
              .replace('T', ' ')
            return csvCell(fraction ? utc + '.' + fraction : utc)
          }
          return csvCell(factPresentation(value))
        })
        .join(','),
    ),
  ].join('\n')
}

// The API header contains ASCII field names. Label just that line so the
// browser need not decode and rebuild a potentially large report body.
export async function reportDownloadCSV(
  type: ReportType,
  csv: Blob,
): Promise<Blob> {
  const keys = reportColumnVocabulary[type]
  const bound = keys.map((key) => '"' + key + '"').join(',').length + 2
  const prefix = await csv.slice(0, bound).text()
  const end = prefix.indexOf('\n')
  if (end < 0) return csv
  const columns = prefix.slice(0, end).trimEnd().replaceAll('"', '').split(',')
  if (!columns.every((key) => keys.includes(key))) return csv
  return new Blob([visibleReportCSV(columns, []), '\n', csv.slice(end + 1)], {
    type: csv.type,
  })
}

function reportDocumentFiltersFromSearchParams(
  parameters: URLSearchParams,
): ReportDocumentFilters {
  const page = Number(parameters.get('reportPage') ?? '0')
  const direction = parameters.get('reportDirection')
  return {
    search: parameters.get('reportSearch') ?? '',
    kind: parameters.get('reportKind') ?? '',
    sort: parameters.get('reportSort') ?? '',
    direction: direction === 'descending' ? 'descending' : 'ascending',
    page: Number.isSafeInteger(page) && page >= 0 ? page : 0,
  }
}

function titleReportLink(parameters: URLSearchParams, id?: string): string {
  const target = reportDocumentFiltersToSearchParams(
    { search: '', kind: '', sort: 'kind', direction: 'ascending', page: 0 },
    parameters,
  )
  target.set('type', 'title-patch')
  if (id === undefined) target.delete('titleId')
  else target.set('titleId', id)
  return `?${target}`
}

function clearReportPreview(parameters: URLSearchParams) {
  for (const key of [
    'reportSearch',
    'reportKind',
    'reportSort',
    'reportDirection',
    'reportPage',
    'cursor',
  ])
    parameters.delete(key)
}

function reportDocumentFiltersToSearchParams(
  filters: ReportDocumentFilters,
  current: URLSearchParams,
): URLSearchParams {
  const parameters = new URLSearchParams(current)
  clearReportPreview(parameters)
  const entries: readonly (readonly [string, string | undefined])[] = [
    ['reportSearch', filters.search || undefined],
    ['reportKind', filters.kind || undefined],
    ['reportSort', filters.sort || undefined],
    ['reportDirection', filters.direction],
    ['reportPage', filters.page === 0 ? undefined : String(filters.page)],
  ]
  for (const [key, value] of entries)
    if (value !== undefined) parameters.set(key, value)
  return parameters
}

export function SchedulePanel({
  metadata,
  schedules,
  available,
  reason,
  state,
  selected,
  mutation,
  message,
  filters,
  searchDraft = filters.search ?? '',
  nextCursor,
  mayManage,
  recipientOptions = [],
  recipientsState = 'ready',
  onRetryRecipients,
  onFiltersChange,
  onSelect,
  onPreview,
  onSave,
  onDelete,
  onRetry,
  onLoadMore,
}: {
  readonly metadata: ReportMetadata
  readonly schedules: readonly ReportSchedule[]
  readonly available: boolean
  readonly reason: string | null
  readonly state: LoadState
  readonly selected: ReportSchedule | null
  readonly mutation: ScheduleMutation
  readonly message: string | null
  readonly filters: ReportScheduleListFilters
  readonly searchDraft?: string
  readonly nextCursor: string | null
  readonly mayManage: boolean
  readonly recipientOptions?: readonly SelectableReportRecipient[]
  readonly recipientsState?: LoadState
  readonly onRetryRecipients?: () => void
  readonly onFiltersChange: (
    filters: ReportScheduleListFilters,
    typedSearch?: string,
  ) => void
  readonly onSelect: (schedule: ReportSchedule | null) => void
  readonly onPreview: (timing: ReportScheduleLocalTiming) => Promise<string>
  readonly onSave: (request: ReportScheduleRequest) => Promise<boolean | void>
  readonly onDelete: (schedule: ReportSchedule) => void
  readonly onRetry: () => void
  readonly onLoadMore: () => void
}) {
  const [creating, setCreating] = useState(false)
  const dialogOpen = creating || selected !== null
  const filtered = filters.search !== undefined || filters.type !== undefined
  const refusal =
    message !== null && !/^Schedule (created|updated|deleted)\.$/.test(message)
      ? message
      : undefined
  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">Delivery</p>
          <h2 className="ui-panel__title">Scheduled digests</h2>
          <p>
            Manage recurring reports sent by email, with optional CSV file
            attachments for verified contacts.
          </p>
        </div>
        {mayManage && available ? (
          <Button
            variant="secondary"
            icon="plus"
            disabled={mutation !== 'idle' || state === 'failed'}
            onClick={() => setCreating(true)}
          >
            New digest schedule
          </Button>
        ) : null}
      </header>
      {state === 'loading' ? (
        <DataLoadingState label="Loading report schedules" rows={2} />
      ) : null}
      {state === 'failed' ? (
        <ErrorState
          message={
            'Schedules could not be loaded' +
            '. ' +
            (message ?? 'Report schedules could not be loaded.')
          }
          action={
            <Button variant="outline" size="sm" onClick={onRetry}>
              Try again
            </Button>
          }
        />
      ) : null}
      {state === 'ready' &&
      message !== null &&
      (message.startsWith('More scheduled digests') ||
        message.startsWith('Scheduled digests could not be refreshed')) ? (
        <ErrorState
          message={'Scheduled digests are partial' + '. ' + message}
          action={
            <Button
              variant="outline"
              size="sm"
              onClick={
                message.startsWith('More scheduled digests')
                  ? onLoadMore
                  : onRetry
              }
            >
              Try again
            </Button>
          }
        />
      ) : null}
      {state === 'ready' && !available ? (
        <EmptyState
          title="Scheduled digests unavailable"
          description={
            reason ?? 'Email delivery is not available for this console.'
          }
        />
      ) : null}
      {(state === 'ready' || state === 'loading') && available ? (
        <>
          <FilterBar
            label="Scheduled digest controls"
            activeFilters={[
              ...(filters.search === undefined
                ? []
                : [
                    {
                      key: 'search',
                      label: `Search: ${filters.search}`,
                      onRemove: () =>
                        onFiltersChange({ ...filters, search: undefined }),
                    },
                  ]),
              ...(filters.type === undefined
                ? []
                : [
                    {
                      key: 'type',
                      label: `Report type: ${reportTypeLabels[filters.type]}`,
                      onRemove: () =>
                        onFiltersChange({ ...filters, type: undefined }),
                    },
                  ]),
            ]}
            onClear={() =>
              onFiltersChange({
                ...filters,
                search: undefined,
                type: undefined,
              })
            }
          >
            <Field id="report-schedule-search" label="Search">
              <input
                type="search"
                value={searchDraft}
                onChange={(event) => {
                  const next = event.currentTarget.value
                  onFiltersChange(
                    { ...filters, search: next || undefined },
                    next,
                  )
                }}
              />
            </Field>
            <Field id="report-schedule-type" label="Report type">
              <NativeSelect
                value={filters.type ?? ''}
                onChange={(event) =>
                  onFiltersChange({
                    ...filters,
                    type:
                      event.target.value === ''
                        ? undefined
                        : (event.target.value as ReportType),
                  })
                }
              >
                <option value="">All report types</option>
                {metadata.types.map((type) => (
                  <option key={type} value={type}>
                    {reportTypeLabels[type]}
                  </option>
                ))}
              </NativeSelect>
            </Field>
          </FilterBar>
          {state === 'ready' && schedules.length === 0 && filtered ? (
            <EmptyState
              title="No scheduled digest matches these filters"
              description="Clear the filters to see every schedule."
            />
          ) : state === 'ready' && schedules.length === 0 ? (
            <EmptyState
              title="No scheduled digests"
              description={
                mayManage
                  ? 'Create a schedule to send selected fleet reports through the configured transactional email delivery.'
                  : 'No report schedules are currently configured.'
              }
            />
          ) : schedules.length > 0 ? (
            <Table
              caption="Scheduled digests"
              columns={scheduleColumns({
                mayManage,
                busy: mutation !== 'idle',
                onSelect,
                onDelete,
              })}
              rows={schedules}
              rowKey={(schedule) => schedule.id}
              layout="cards"
              busy={state === 'loading'}
              sort={{
                key: filters.sort ?? 'createdAt',
                direction: filters.direction ?? 'ascending',
              }}
              onSortChange={({ key, direction }) =>
                onFiltersChange({ ...filters, sort: key, direction })
              }
            />
          ) : null}
          {nextCursor === null ? null : (
            <Button
              variant="secondary"
              onClick={onLoadMore}
              disabled={mutation !== 'idle' || state === 'loading'}
            >
              Load more schedules
            </Button>
          )}
          {mayManage && dialogOpen ? (
            <ScheduleDialog
              key={selected?.id ?? 'new'}
              metadata={metadata}
              schedule={selected}
              recipientOptions={withSavedRecipients(recipientOptions, selected)}
              recipientsState={recipientsState}
              onRetryRecipients={onRetryRecipients}
              busy={mutation !== 'idle'}
              error={refusal}
              onPreview={onPreview}
              onClose={() => {
                setCreating(false)
                onSelect(null)
              }}
              onSave={async (request) => {
                const saved = await onSave(request)
                if (saved !== false) setCreating(false)
              }}
            />
          ) : null}
        </>
      ) : null}
      {message !== null && state === 'ready' ? (
        <p
          className={
            message.includes('not permitted') ||
            message.includes('invalid') ||
            message.includes('unavailable') ||
            message.includes('changed')
              ? 'reports-page__status reports-page__status--error'
              : 'reports-page__status'
          }
          role="status"
        >
          {message}
        </p>
      ) : null}
    </Panel>
  )
}

function unavailableRecipients(schedule: ReportSchedule): number {
  return schedule.recipients.filter(
    (recipient) => recipient.delivery === 'unavailable',
  ).length
}

/**
 * The listed contacts and every saved recipient the server still resolves as
 * eligible. One that is not listed, because the list could not be loaded or its
 * address could not be read, is still offered, so an edit keeps it unless the
 * operator clears it.
 */
function withSavedRecipients(
  listed: readonly SelectableReportRecipient[],
  schedule: ReportSchedule | null,
): readonly SelectableReportRecipient[] {
  const ids = new Set(listed.map((option) => option.emailIdentityId))
  return [
    ...listed,
    ...(schedule?.recipients ?? [])
      .filter(
        (recipient) =>
          recipient.delivery === 'available' &&
          !ids.has(recipient.emailIdentityId),
      )
      .map(({ emailIdentityId }) => ({
        emailIdentityId,
        label: `Saved recipient ${emailIdentityId} (address not loaded)`,
      })),
  ]
}

function lastDigestOutcome(digest: ReportSchedule['lastDigest']): string {
  if (digest === null) return 'None yet'
  return [
    digest.sent > 0 ? `${digest.sent} sent` : '',
    digest.failed > 0 ? `${digest.failed} failed` : '',
    digest.suppressed > 0
      ? `${digest.suppressed} suppressed (recipient no longer eligible)`
      : '',
    digest.pending > 0 ? `${digest.pending} pending` : '',
  ]
    .filter((part) => part !== '')
    .join(', ')
}

function scheduleColumns({
  mayManage,
  busy,
  onSelect,
  onDelete,
}: {
  readonly mayManage: boolean
  readonly busy: boolean
  readonly onSelect: (schedule: ReportSchedule) => void
  readonly onDelete: (schedule: ReportSchedule) => void
}): readonly TableColumn<ReportSchedule, ReportScheduleSort>[] {
  const stamp = (value: string) => (
    <Timestamp value={{ kind: 'rfc3339', value }} />
  )
  return [
    {
      key: 'types',
      header: 'Reports',
      primary: true,
      render: (schedule) =>
        schedule.types.map((type) => reportTypeLabels[type]).join(', '),
    },
    {
      key: 'windowSeconds',
      header: 'Window',
      render: (schedule) => secondsPresentation(schedule.windowSeconds),
    },
    {
      key: 'cadenceSeconds',
      header: 'Cadence',
      render: reportScheduleCadence,
    },
    {
      key: 'attachCsv',
      header: 'CSV attachment',
      render: (schedule) =>
        schedule.attachCsv ? 'Attached' : 'Headlines only',
    },
    {
      key: 'recipients',
      header: 'Recipients',
      render: (schedule) =>
        unavailableRecipients(schedule) === 0
          ? schedule.recipients.length
          : `${schedule.recipients.length} - delivery unavailable for ${unavailableRecipients(schedule)}; select a replacement`,
    },
    {
      key: 'lastDigest',
      header: 'Last digest',
      render: (schedule) => (
        <>
          {schedule.lastDigest === null ? null : (
            <>
              {stamp(schedule.lastDigest.dueAt)}
              {': '}
            </>
          )}
          {lastDigestOutcome(schedule.lastDigest)}
        </>
      ),
    },
    {
      key: 'nextDueAt',
      header: 'Next delivery',
      render: (schedule) => (
        <NextRun instant={schedule.nextDueAt} timeZone={schedule.timeZone} />
      ),
    },
    {
      key: 'createdAt',
      header: 'Created',
      sortKey: 'createdAt',
      render: (schedule) => stamp(schedule.createdAt),
    },
    {
      key: 'updatedAt',
      header: 'Updated',
      render: (schedule) => stamp(schedule.updatedAt),
    },
    ...(mayManage
      ? [
          {
            key: 'id',
            header: 'Actions',
            render: (schedule: ReportSchedule) => (
              <div className="reports-page__schedule-actions">
                <Button
                  variant="secondary"
                  onClick={() => onSelect(schedule)}
                  disabled={busy}
                >
                  Edit
                </Button>
                <Button
                  variant="destructive"
                  onClick={() => onDelete(schedule)}
                  disabled={busy}
                >
                  Delete
                </Button>
              </div>
            ),
          } satisfies TableColumn<ReportSchedule, ReportScheduleSort>,
        ]
      : []),
  ]
}

function NextRun({
  instant,
  timeZone,
}: {
  readonly instant: string
  readonly timeZone: string | undefined
}) {
  const local =
    timeZone === undefined ? null : reportRunInZone(instant, timeZone)
  return (
    <>
      <Timestamp value={{ kind: 'rfc3339', value: instant }} />
      {local === null ? null : <span> ({local})</span>}
    </>
  )
}

type NextRunPreview =
  | { readonly state: 'loading' }
  | { readonly state: 'ready'; readonly instant: string }
  | { readonly state: 'failed'; readonly message: string }

function useNextRunPreview(
  schedule: ReportSchedule | null,
  timing: ReportScheduleLocalTiming | null,
  onPreview: (timing: ReportScheduleLocalTiming) => Promise<string>,
): NextRunPreview | null {
  const key = timing === null ? null : JSON.stringify(timing)
  const [preview, setPreview] = useState<{
    readonly key: string
    readonly value: NextRunPreview
  } | null>(null)
  useEffect(() => {
    if (key === null) return
    let current = true
    const settle = (value: NextRunPreview) => {
      if (current) setPreview({ key, value })
    }
    const requested = JSON.parse(key) as ReportScheduleLocalTiming
    // Saving an unchanged timing keeps the next run the schedule already has.
    if (schedule !== null && sameReportTiming(schedule, requested))
      settle({ state: 'ready', instant: schedule.nextDueAt })
    else
      onPreview(requested).then(
        (instant) => settle({ state: 'ready', instant }),
        (error: unknown) =>
          settle({
            state: 'failed',
            message: reportErrorMessage(error, 'schedule'),
          }),
      )
    return () => {
      current = false
    }
  }, [key, onPreview, schedule])
  if (key === null) return null
  return preview?.key === key ? preview.value : { state: 'loading' }
}

function ScheduleDialog({
  metadata,
  schedule,
  recipientOptions,
  recipientsState,
  onRetryRecipients,
  busy,
  error,
  onPreview,
  onClose,
  onSave,
}: {
  readonly metadata: ReportMetadata
  readonly schedule: ReportSchedule | null
  readonly recipientOptions: readonly SelectableReportRecipient[]
  readonly recipientsState: LoadState
  readonly onRetryRecipients: (() => void) | undefined
  readonly busy: boolean
  readonly error: string | undefined
  readonly onPreview: (timing: ReportScheduleLocalTiming) => Promise<string>
  readonly onClose: () => void
  readonly onSave: (request: ReportScheduleRequest) => Promise<void>
}) {
  const [types, setTypes] = useState<readonly ReportType[]>(
    schedule?.types ?? [metadata.types[0]!],
  )
  const [windowSeconds, setWindowSeconds] = useState(
    String(schedule?.windowSeconds ?? metadata.limits.defaultWindowSeconds),
  )
  const [cadenceSeconds, setCadenceSeconds] = useState(
    String(
      schedule?.cadenceSeconds ?? metadata.limits.defaultScheduleCadenceSeconds,
    ),
  )
  const [kind, setKind] = useState<ReportScheduleKind>(
    schedule?.scheduleKind ?? 'interval',
  )
  const [localTime, setLocalTime] = useState(schedule?.localTime ?? '09:00')
  const [localWeekday, setLocalWeekday] = useState(schedule?.localWeekday ?? 1)
  const [localMonthDay, setLocalMonthDay] = useState(
    schedule?.localMonthDay ?? 1,
  )
  const [timeZone, setTimeZone] = useState(
    () => schedule?.timeZone ?? reportLocalTimeZone(),
  )
  const [attachCsv, setAttachCsv] = useState(schedule?.attachCsv ?? false)
  const timeZones = useMemo(
    () => reportTimeZones(schedule?.timeZone),
    [schedule?.timeZone],
  )
  const timing: ReportScheduleLocalTiming | null =
    kind === 'interval' || localTime === ''
      ? null
      : {
          scheduleKind: kind,
          localTime,
          ...(kind === 'weekly' ? { localWeekday } : {}),
          ...(kind === 'monthly' ? { localMonthDay } : {}),
          timeZone,
        }
  const preview = useNextRunPreview(schedule, timing, onPreview)
  // Only recipients that can still receive mail start selected: a retired
  // contact is never carried over, the operator picks its replacement.
  const [recipients, setRecipients] = useState<ReadonlySet<string>>(
    new Set(
      schedule?.recipients
        .filter((recipient) => recipient.delivery === 'available')
        .map((recipient) => recipient.emailIdentityId) ?? [],
    ),
  )
  const droppedRecipients =
    schedule === null ? 0 : unavailableRecipients(schedule)
  function toggleRecipient(id: string, selected: boolean) {
    setRecipients((current) => {
      const next = new Set(current)
      if (selected) next.add(id)
      else next.delete(id)
      return next
    })
  }

  return (
    <CreateDialog
      open
      title={schedule === null ? 'New digest schedule' : 'Edit digest schedule'}
      submitLabel={schedule === null ? 'Create schedule' : 'Save schedule'}
      busy={busy}
      submitDisabled={
        types.length === 0 ||
        recipients.size === 0 ||
        (kind !== 'interval' && timing === null)
      }
      error={error}
      onClose={onClose}
      onSubmit={() =>
        void onSave({
          types,
          windowSeconds: Number(windowSeconds),
          ...(timing ?? { cadenceSeconds: Number(cadenceSeconds) }),
          attachCsv,
          recipientEmailIdentityIds: recipientOptions
            .map((option) => option.emailIdentityId)
            .filter((id) => recipients.has(id)),
        })
      }
    >
      <Field
        id="report-schedule-types"
        label="Report types"
        hint="Choose one or more reports to include in each digest."
      >
        <NativeSelect
          className="[&>svg]:hidden"
          selectClassName="data-[size=default]:h-auto"
          // The published type leaves `multiple` out; the control passes it on.
          {...{ multiple: true }}
          value={types}
          disabled={busy}
          onChange={(event) =>
            setTypes(
              [...event.currentTarget.selectedOptions].map(
                (option) => option.value as ReportType,
              ),
            )
          }
        >
          {metadata.types.map((type) => (
            <option key={type} value={type}>
              {reportTypeLabels[type]}
            </option>
          ))}
        </NativeSelect>
      </Field>
      <div className="reports-page__controls">
        <DurationPicker
          id="report-schedule-window"
          label="Report window"
          value={windowSeconds}
          onChange={setWindowSeconds}
          max={metadata.limits.maximumWindowSeconds}
          disabled={busy}
        />
        <Field
          id="report-schedule-kind"
          label="Delivery"
          hint="The report window is the data each digest covers; delivery is when it is sent."
        >
          <NativeSelect
            value={kind}
            disabled={busy}
            onChange={(event) =>
              setKind(event.currentTarget.value as ReportScheduleKind)
            }
          >
            <option value="interval">At a fixed interval</option>
            <option value="daily">Daily at a local time</option>
            <option value="weekly">Weekly at a local time</option>
            <option value="monthly">Monthly at a local time</option>
          </NativeSelect>
        </Field>
        {kind === 'interval' ? (
          <DurationPicker
            id="report-schedule-cadence"
            label="Report cadence"
            value={cadenceSeconds}
            onChange={setCadenceSeconds}
            min={metadata.limits.scheduleCadenceMinimumSeconds}
            disabled={busy}
          />
        ) : (
          <>
            {kind === 'weekly' ? (
              <Field id="report-schedule-weekday" label="Day">
                <NativeSelect
                  value={localWeekday}
                  disabled={busy}
                  onChange={(event) =>
                    setLocalWeekday(Number(event.currentTarget.value))
                  }
                >
                  {reportScheduleWeekdays.map((label, day) => (
                    <option key={label} value={day}>
                      {label}
                    </option>
                  ))}
                </NativeSelect>
              </Field>
            ) : null}
            {kind === 'monthly' ? (
              <Field
                id="report-schedule-month-day"
                label="Day of the month"
                hint="If the month is shorter, the digest runs on its last day."
              >
                <NativeSelect
                  value={localMonthDay}
                  disabled={busy}
                  onChange={(event) =>
                    setLocalMonthDay(Number(event.currentTarget.value))
                  }
                >
                  {Array.from({ length: 31 }, (_, index) => index + 1).map(
                    (day) => (
                      <option key={day} value={day}>
                        {day}
                      </option>
                    ),
                  )}
                </NativeSelect>
              </Field>
            ) : null}
            <Field id="report-schedule-time" label="Local time">
              <input
                required
                type="time"
                value={localTime}
                disabled={busy}
                onChange={(event) => setLocalTime(event.currentTarget.value)}
              />
            </Field>
            <Field
              id="report-schedule-zone"
              label="Time zone"
              hint="A time skipped by a clock change runs at the first valid time after the gap. A repeated time runs once, at the first."
            >
              <NativeSelect
                value={timeZone}
                disabled={busy}
                onChange={(event) => setTimeZone(event.currentTarget.value)}
              >
                {timeZones.map((zone) => (
                  <option key={zone} value={zone}>
                    {zone}
                  </option>
                ))}
              </NativeSelect>
            </Field>
          </>
        )}
      </div>
      {preview === null ? null : (
        <p className="reports-page__status" role="status">
          {preview.state === 'loading' ? 'Working out the next run…' : null}
          {preview.state === 'ready' ? (
            <>
              Next run:{' '}
              <NextRun instant={preview.instant} timeZone={timeZone} />
            </>
          ) : null}
          {preview.state === 'failed'
            ? `The next run could not be previewed. ${preview.message}`
            : null}
        </p>
      )}
      <Field
        id="report-schedule-attach-csv"
        label="Attach CSV file"
        hint="Attaches one CSV file per selected report when the message fits within the outbound email size limit."
      >
        <input
          type="checkbox"
          disabled={busy}
          checked={attachCsv}
          onChange={(event) => setAttachCsv(event.currentTarget.checked)}
        />
      </Field>
      <fieldset className="reports-page__recipients" disabled={busy}>
        <legend>Recipients</legend>
        <p>
          Selected contacts receive the scheduled digest. Email supplied by your
          configured identity provider is used for delivery only. Maximum:{' '}
          {metadata.limits.maximumRecipientsPerSchedule}.
        </p>
        {droppedRecipients === 0 ? null : (
          <p role="status">
            {`Delivery unavailable for ${droppedRecipients} saved recipient(s). Select a replacement.`}
          </p>
        )}
        {recipientsState === 'loading' ? <p>Loading contacts…</p> : null}
        {recipientsState === 'failed' ? (
          <>
            <p>Contacts could not be loaded. Saved recipients are kept.</p>
            <Button variant="outline" size="sm" onClick={onRetryRecipients}>
              Load contacts again
            </Button>
          </>
        ) : null}
        {recipientOptions.length === 0 ? (
          recipientsState === 'ready' ? (
            <p>
              No eligible email contacts are available. Recipients need an
              active console role and a valid email from your identity provider.
              Addresses marked unverified are not used. After the provider
              corrects the address, ask the user to sign in again.
            </p>
          ) : null
        ) : (
          recipientOptions.map((option) => (
            <label key={option.emailIdentityId}>
              <input
                type="checkbox"
                checked={recipients.has(option.emailIdentityId)}
                onChange={(event) =>
                  toggleRecipient(
                    option.emailIdentityId,
                    event.currentTarget.checked,
                  )
                }
              />{' '}
              {option.label}
            </label>
          ))
        )}
      </fieldset>
    </CreateDialog>
  )
}
