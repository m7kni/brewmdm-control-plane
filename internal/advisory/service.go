package advisory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

var ErrUnavailable = errors.New("advisory service is unavailable")

const advisoryRefreshTimeout = 2 * time.Minute

// advisoryEnrichmentTimeout bounds the exploitation sources, which run after the
// advisory sources and never decide whether a finding exists.
const advisoryEnrichmentTimeout = time.Minute

// Persistence has its own deadline: the provider phase must not spend the
// budget a large fleet's rows need, and only a refresh takes the advisory lock
// that persist holds, so a long transaction blocks no device path.
const advisoryPersistTimeout = 10 * time.Minute

// advisoryInsertChunkRows bounds the rows one set INSERT carries.
const advisoryInsertChunkRows = 5000

const (
	// advisoryPruneTimeout bounds one prune; what is left waits for the next refresh.
	advisoryPruneTimeout = 2 * time.Minute
	// advisoryPruneRefreshes is how many superseded refreshes one prune visits.
	advisoryPruneRefreshes = 50
	// advisoryPruneBatchRows is the ctid batch size of one prune DELETE.
	advisoryPruneBatchRows = 10000
)

// Service refreshes the current inventory projection. It is deliberately not
// called from inventory acceptance: provider I/O must never hold an endpoint's
// inventory acknowledgement hostage. Runtime wiring schedules Refresh after a
// head advance.
type Service struct {
	refreshTimeout time.Duration
	// A restart can repeat a cleanup page. Eligibility always comes from the database.
	pruneAfter atomic.Pointer[uuid.UUID]
	pool       *pgxpool.Pool
	mapper     Mapper
	provider   Provider
	enricher   ExploitationEnricher
	publisher  notification.TransactionalPublisher
}

// AttachPublisher is called once during process wiring, before the scheduler
// starts. Advisory code receives no sink or delivery-management authority.
func (service *Service) AttachPublisher(publisher notification.Publisher) error {
	if service == nil || publisher == nil || service.publisher != nil {
		return ErrUnavailable
	}
	transactional, ok := publisher.(notification.TransactionalPublisher)
	if !ok {
		return ErrUnavailable
	}
	service.publisher = transactional
	return nil
}

func NewServiceWithEnricher(pool *pgxpool.Pool, mapper Mapper, provider Provider, enricher ExploitationEnricher) *Service {
	return &Service{pool: pool, mapper: mapper, provider: provider, enricher: enricher}
}

func NewService(pool *pgxpool.Pool, mapper Mapper, provider Provider) *Service {
	return &Service{pool: pool, mapper: mapper, provider: provider}
}

type RefreshReceipt struct {
	ID            string
	ProviderState ProviderState
	InventoryAsOf time.Time
	ProviderAsOf  time.Time
	AssessedCount int
	UnmappedCount int
	FindingCount  int
}

type currentPackage struct {
	deviceID      uuid.UUID
	observationID uuid.UUID
	kind          string
	tap           string
	token         string
	version       string
	acceptedAt    time.Time
	mapping       Mapping
}

// Refresh is idempotent only at the read-model level: each run keeps its own
// as-of coordinates so consumers can distinguish a completed zero-finding run
// from a provider-unavailable run.
func (service *Service) Refresh(ctx context.Context) (RefreshReceipt, error) {
	if service == nil || service.pool == nil || service.mapper == nil || service.provider == nil || ctx == nil {
		return RefreshReceipt{}, ErrUnavailable
	}
	sample, err := service.sample(ctx)
	if err != nil {
		return RefreshReceipt{}, err
	}
	return service.publishAndPrune(ctx, sample)
}

type refreshSample struct {
	snapshot      string
	packages      []currentPackage
	inventoryAsOf time.Time
	result        ProviderResult
}

func (service *Service) refreshSnapshot(ctx context.Context) (string, error) {
	var snapshot string
	if err := service.pool.QueryRow(ctx, `SELECT pg_current_snapshot()::text`).Scan(&snapshot); err != nil {
		return "", unavailableAt("read_refresh_snapshot", err)
	}
	return snapshot, nil
}

func (service *Service) sample(ctx context.Context) (refreshSample, error) {
	timeout := service.refreshTimeout
	if timeout <= 0 {
		timeout = advisoryRefreshTimeout
	}
	refreshCtx, cancel := refreshContext(ctx, timeout)
	defer cancel()
	// The fence must precede inventory and provider reads. A peer can
	// publish while either is in progress, before we even start writing.
	snapshot, err := service.refreshSnapshot(refreshCtx)
	if err != nil {
		return refreshSample{}, err
	}
	packages, inventoryAsOf, err := service.currentPackages(refreshCtx)
	if err != nil {
		return refreshSample{}, ErrUnavailable
	}
	mapped := make([]MappedPackage, 0, len(packages))
	seen := make(map[PackageIdentity]struct{})
	// A catalogue mapping is a function of the complete package coordinate.
	// Keep this cache within one refresh so the next catalogue takes effect.
	mappings := make(map[HomebrewPackage]Mapping)
	for index := range packages {
		if pkg := &packages[index]; pkg.kind != mdmAppKind {
			key := HomebrewPackage{Kind: pkg.kind, Tap: pkg.tap, Token: pkg.token, Version: pkg.version}
			mapping, ok := mappings[key]
			if !ok {
				mapping = service.mapper.Map(key)
				mappings[key] = mapping
			}
			pkg.mapping = mapping
		}
		if packages[index].mapping.Status != MappingMapped {
			continue
		}
		identity := packages[index].mapping.Identity
		if _, already := seen[identity]; already {
			continue
		}
		seen[identity] = struct{}{}
		mapped = append(mapped, MappedPackage{Identity: identity, Mapping: packages[index].mapping})
	}
	providerResult, err := service.provider.Query(refreshCtx, mapped)
	if err != nil {
		return refreshSample{}, ErrUnavailable
	}
	if providerResult.State != ProviderAvailable && providerResult.State != ProviderUnavailable && providerResult.State != ProviderDisabled {
		return refreshSample{}, ErrUnavailable
	}
	if providerResult.State == ProviderAvailable && service.enricher != nil {
		service.enrich(ctx, &providerResult)
	}
	return refreshSample{snapshot, packages, inventoryAsOf, providerResult}, nil
}

// enrich adds exploitation signals to findings the advisory sources have
// already verified. It has its own budget, so slow advisory sources cannot
// starve it. A source that fails is recorded as unavailable and leaves its
// signals unknown: the findings and the advisory sources' states stand.
func (service *Service) enrich(ctx context.Context, result *ProviderResult) {
	ctx, cancel := context.WithTimeout(ctx, advisoryEnrichmentTimeout)
	defer cancel()
	ids := make([]string, 0, len(result.Findings))
	for _, finding := range result.Findings {
		ids = append(ids, finding.AdvisoryID)
	}
	signals, err := service.enricher.Enrich(ctx, ids)
	unavailable := []string{}
	if err != nil {
		unavailable = []string{"epss", "kev"}
		var sources *ExploitationSourcesError
		if errors.As(err, &sources) {
			unavailable = sources.Unavailable
		} else {
			signals = nil
		}
	}
	for _, source := range []string{"epss", "kev"} {
		result.ProviderStates[source] = ProviderAvailable
		if slices.Contains(unavailable, source) {
			result.ProviderStates[source] = ProviderUnavailable
		}
	}
	for index := range result.Findings {
		signal := signals[result.Findings[index].AdvisoryID]
		result.Findings[index].EPSSScore = signal.EPSSScore
		result.Findings[index].EPSSPercentile = signal.EPSSPercentile
		result.Findings[index].KnownExploited = signal.KnownExploited
		result.Findings[index].ExploitationAsOf = signal.AsOf
	}
}

// untilRefreshDue is what is left of the refresh interval since the last stored
// refresh, on the database clock. It is zero or less when a refresh is due. A
// refresh that found a provider unavailable or switched off is stored too, and
// counts.
//
// While some installed version has no NVD answer from the last day, the interval
// is the refresh spacing, so that the versions get their turns. It doubles with
// each refresh in a row that found the NVD unavailable.
func (service *Service) untilRefreshDue(ctx context.Context) (time.Duration, error) {
	var age *float64
	var owing *int64
	if err := service.pool.QueryRow(ctx, `SELECT extract(epoch FROM clock_timestamp()-max(completed_at))::float8,
 (SELECT least(consecutive_failures,8) FROM advisory_provider_health WHERE provider='nvd' AND enabled AND EXISTS (
  SELECT FROM advisory_source_answers WHERE ecosystem='CPE'
   AND (answered_at IS NULL OR answered_at<clock_timestamp()-make_interval(secs=>$1::float8))))
 FROM advisory_refreshes`, advisoryRefreshInterval.Seconds()).Scan(&age, &owing); err != nil {
		return 0, ErrUnavailable
	}
	if age == nil {
		return 0, nil
	}
	interval := advisoryRefreshInterval
	if owing != nil {
		interval = min(advisoryRefreshSpacing<<*owing, advisoryRefreshInterval)
	}
	// A clock that was set back must not hold the next refresh for longer than that.
	return min(interval-time.Duration(*age*float64(time.Second)), interval), nil
}

// publishAndPrune writes the refresh under the persist deadline, derived from
// the caller's context rather than the provider-phase one, then prunes. A prune
// failure never fails a refresh that has already committed.
func (service *Service) publishAndPrune(ctx context.Context, sample refreshSample) (RefreshReceipt, error) {
	persistCtx, cancelPersist := context.WithTimeout(ctx, advisoryPersistTimeout)
	receipt, err := service.publish(persistCtx, sample)
	cancelPersist()
	if err != nil {
		return receipt, err
	}
	if _, pruneErr := service.pruneSupersededAssessments(ctx); pruneErr != nil {
		// Fixed text only: a database error can carry row values.
		obs.Logger(ctx).WarnContext(ctx, "advisory assessment prune failed")
	}
	return receipt, nil
}

// pruneSupersededAssessments removes the finding-less assessment rows of up to
// 50 refreshes older than the newest refresh and, per provider, the newest
// available refresh. Readers use assessments of the newest refresh only;
// findings, refresh headers and every assessment row that has a finding stay,
// because the trend, notifications and remediation read those. So does the
// assessment a resolved transition rests on: patch compliance reads it as the
// evidence that the installed version was assessed clean. Rows it does not reach before its deadline are picked up after the next refresh.
func (service *Service) pruneSupersededAssessments(ctx context.Context) (int64, error) {
	pruneCtx, cancel := context.WithTimeout(ctx, advisoryPruneTimeout)
	defer cancel()
	// Always visit the most recently superseded refresh. Use the rest of
	// the page to walk older headers, including pages missed during outages.
	after := service.pruneAfter.Load()
	rows, err := service.pool.Query(pruneCtx, `WITH retained AS (
	SELECT id FROM (SELECT id FROM advisory_refreshes ORDER BY completed_at DESC, id DESC LIMIT 1) AS newest
	UNION
	SELECT id FROM (SELECT DISTINCT ON (provider) id FROM advisory_refreshes WHERE provider_state = 'available' ORDER BY provider, completed_at DESC, id DESC) AS available
), recent AS (
 SELECT id FROM advisory_refreshes WHERE id NOT IN (SELECT id FROM retained)
 ORDER BY completed_at DESC,id DESC LIMIT 1
), backlog AS (
 SELECT id FROM advisory_refreshes
 WHERE id NOT IN (SELECT id FROM retained) AND id NOT IN (SELECT id FROM recent)
 AND ($2::uuid IS NULL OR id>$2)
 ORDER BY id LIMIT $1::int-1
)
SELECT id FROM (
 SELECT 0 AS priority,id FROM recent UNION ALL SELECT 1,id FROM backlog
) candidates ORDER BY priority,id`, advisoryPruneRefreshes, after)
	if err != nil {
		return 0, err
	}
	superseded := make([]uuid.UUID, 0, advisoryPruneRefreshes)
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		superseded = append(superseded, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	var pruned int64
	for _, refreshID := range superseded {
		for {
			tag, err := service.pool.Exec(pruneCtx, `DELETE FROM advisory_package_assessments WHERE ctid IN (
	SELECT a.ctid FROM advisory_package_assessments AS a
	WHERE a.refresh_id = $1
	  AND NOT EXISTS (
		SELECT 1 FROM advisory_findings AS f
		WHERE f.refresh_id = a.refresh_id AND f.device_id = a.device_id AND f.observation_id = a.observation_id
		  AND f.kind = a.kind AND f.tap_key = a.tap_key AND f.token = a.token AND f.installed_version = a.installed_version)
	  AND NOT EXISTS (
		SELECT 1 FROM advisory_finding_transitions AS t
		WHERE t.refresh_id = a.refresh_id AND t.device_id = a.device_id
		  AND t.kind = a.kind AND t.tap_key = a.tap_key AND t.token = a.token AND t.transition_kind = 'resolved')
	LIMIT $2)`, refreshID, advisoryPruneBatchRows)
			if err != nil {
				return pruned, err
			}
			pruned += tag.RowsAffected()
			if tag.RowsAffected() == 0 {
				break
			}
		}
	}
	var next *uuid.UUID
	if len(superseded) == advisoryPruneRefreshes {
		last := superseded[len(superseded)-1]
		next = &last
	}
	service.pruneAfter.CompareAndSwap(after, next)
	return pruned, nil
}

func refreshContext(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, timeout)
}

func (service *Service) currentPackages(ctx context.Context) ([]currentPackage, time.Time, error) {
	rows, err := service.pool.Query(ctx, observedHomebrewPackages+` ORDER BY 1, 2, 4, 5, 6`)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer rows.Close()
	var packages []currentPackage
	var inventoryAsOf time.Time
	for rows.Next() {
		var pkg currentPackage
		if err := rows.Scan(&pkg.deviceID, &pkg.observationID, &pkg.kind, &pkg.tap, &pkg.token, &pkg.version, &pkg.acceptedAt); err != nil || pkg.version == "" {
			return nil, time.Time{}, ErrUnavailable
		}
		if pkg.acceptedAt.After(inventoryAsOf) {
			inventoryAsOf = pkg.acceptedAt
		}
		packages = append(packages, pkg)
	}
	if err := rows.Err(); err != nil {
		return nil, time.Time{}, err
	}
	rows.Close()
	apps, err := service.pool.Query(ctx, `SELECT enrolment_id,command_id,platform,observed_at,bundle_key,version_key,unambiguous FROM advisory_current_mdm_apps ORDER BY enrolment_id,bundle_key,version_key`)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer apps.Close()
	for apps.Next() {
		pkg := currentPackage{kind: mdmAppKind}
		var platform string
		var unambiguous bool
		if err := apps.Scan(&pkg.deviceID, &pkg.observationID, &platform, &pkg.acceptedAt, &pkg.token, &pkg.version, &unambiguous); err != nil {
			return nil, time.Time{}, err
		}
		pkg.mapping = mapMDMApp(pkg.token, pkg.version, platform, unambiguous)
		if pkg.acceptedAt.After(inventoryAsOf) {
			inventoryAsOf = pkg.acceptedAt
		}
		packages = append(packages, pkg)
	}
	return packages, inventoryAsOf, apps.Err()
}

// unavailableAt retains only fixed operation names and PostgreSQL's SQLSTATE.
// Do not wrap the original error: its message/detail can contain row values,
// identifiers or provider payloads. Callers still use errors.Is(ErrUnavailable).
type unavailableError struct {
	stage string
	state string
}

func (err *unavailableError) Error() string {
	return fmt.Sprintf("%s: stage=%s sqlstate=%s", ErrUnavailable, err.stage, err.state)
}

func (err *unavailableError) Unwrap() error { return ErrUnavailable }

func failureStage(err error) string {
	var unavailable *unavailableError
	if errors.As(err, &unavailable) {
		return unavailable.stage
	}
	return "refresh"
}

func unavailableAt(stage string, cause error) error {
	state := "none"
	var databaseError *pgconn.PgError
	if errors.As(cause, &databaseError) && len(databaseError.Code) == 5 {
		valid := true
		for _, character := range databaseError.Code {
			if (character < '0' || character > '9') && (character < 'A' || character > 'Z') {
				valid = false
				break
			}
		}
		if valid {
			state = databaseError.Code
		}
	}
	return &unavailableError{stage: stage, state: state}
}

// refreshPublicationAttempts bounds how often one refresh rebuilds its snapshot
// because other refreshes published first. The next scheduled run tries again.
const refreshPublicationAttempts = 5

// refreshedSinceSnapshotSQL asks whether another refresh committed after this
// attempt began sampling inventory. A refresh restored from another cluster
// keeps a transaction id this cluster may not have reached, so an id at or above
// xmax counts only when the row itself was inserted there too. The cohort fence
// uses the same arithmetic to widen the 32-bit xmin.
const refreshedSinceSnapshotSQL = `SELECT EXISTS (
 SELECT FROM advisory_refreshes
 WHERE episode_insert_xid <> pg_current_xact_id()
 AND (episode_insert_xid = ANY(ARRAY(SELECT pg_snapshot_xip($1::pg_snapshot)))
  OR (episode_insert_xid >= pg_snapshot_xmax($1::pg_snapshot)
   AND pg_snapshot_xmax(pg_current_snapshot())::text::bigint-1-mod(pg_snapshot_xmax(pg_current_snapshot())::text::bigint-1-xmin::text::bigint,4294967296)
    >= pg_snapshot_xmax($1::pg_snapshot)::text::bigint)))`

var errRefreshSuperseded = errors.New("another refresh published while sampling")

func (service *Service) publish(ctx context.Context, sample refreshSample) (RefreshReceipt, error) {
	for attempt := range refreshPublicationAttempts {
		if attempt > 0 {
			// Reusing a stale answer can undo the winner's findings or
			// provider health. Resample outside the lock, charging retries
			// to the original persistence deadline.
			fresh, err := service.sample(ctx)
			if err != nil {
				return RefreshReceipt{}, err
			}
			sample = fresh
		}
		receipt, err := service.publishOnce(ctx, sample)
		if !errors.Is(err, errRefreshSuperseded) {
			return receipt, err
		}
	}
	return RefreshReceipt{}, unavailableAt("superseded_by_other_refreshes", nil)
}

func (service *Service) publishOnce(ctx context.Context, sample refreshSample) (RefreshReceipt, error) {
	packages, inventoryAsOf, providerResult := sample.packages, sample.inventoryAsOf, sample.result
	refreshID, err := uuid.NewRandom()
	if err != nil {
		return RefreshReceipt{}, unavailableAt("generate_refresh_id", err)
	}
	receipt := RefreshReceipt{ID: refreshID.String(), ProviderState: providerResult.State, InventoryAsOf: inventoryAsOf, AssessedCount: len(packages)}
	providerName := providerResult.Provider
	if providerName == "" {
		providerName = "osv"
	}
	findings := findingsByIdentity(providerResult.Findings)
	var assessmentRows assessmentBatch
	var findingRows findingBatch
	// The provider answer, including its source and revision, is fixed
	// for this run. Identical mappings share the same decision, but each
	// observation still needs its own foreign key and movement evidence.
	type decision struct {
		state                string
		incomplete, reported bool
	}
	decisions := make(map[Mapping]decision)
	for _, pkg := range packages {
		answer, ok := decisions[pkg.mapping]
		if !ok {
			state := assessmentState(pkg.mapping, providerStateForMapping(pkg.mapping, providerResult), findings)
			reported := state == "findings"
			// An incomplete answer is never stored as a complete one. What it
			// did report is still evidence, so its finding rows are kept.
			if _, incomplete := providerResult.Incomplete[pkg.mapping.Identity]; incomplete && (state == "findings" || state == "zero-findings") {
				state = "provider-unavailable"
			}
			answer = decision{state: state, reported: reported, incomplete: explicitlyIncompleteAnswer(pkg.mapping, providerResult)}
			decisions[pkg.mapping] = answer
		}
		if answer.state == "unmapped" {
			receipt.UnmappedCount++
		}
		assessmentRows.add(pkg, answer.state, answer.incomplete)
		if !answer.reported {
			continue
		}
		for _, finding := range findings[pkg.mapping.Identity] {
			if err := findingRows.add(pkg, finding); err != nil {
				return RefreshReceipt{}, unavailableAt("insert_finding", err)
			}
			receipt.FindingCount++
		}
	}
	superseded := false
	stage := "begin_transaction"
	err = func() error {
		tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		stage = "insert_refresh"
		emptyMacLists, err := insertRefreshObservation(ctx, tx, refreshID, providerName, providerResult.State, &receipt.InventoryAsOf, &receipt.ProviderAsOf, &assessmentRows, &findingRows)
		if err != nil {
			return err
		}
		// Every assessment chunk precedes any finding chunk: findings reference
		// their assessment row.
		stage = "insert_assessment"
		if err := assessmentRows.insert(ctx, tx, refreshID); err != nil {
			return err
		}
		stage = "insert_finding"
		if err := findingRows.insert(ctx, tx, refreshID); err != nil {
			return err
		}
		// Only publication and dependent transitions need to be serial.
		// This READ COMMITTED check must be a separate statement after
		// acquiring the lock, so it includes the previous holder's commit.
		stage = "acquire_lock"
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1,$2)`, int32(0x4252), int32(0x4144)); err != nil {
			return err
		}
		stage = "check_refresh_snapshot"
		if err := tx.QueryRow(ctx, refreshedSinceSnapshotSQL, sample.snapshot).Scan(&superseded); err != nil || superseded {
			return err
		}
		stage = "record_finding_transitions"
		if err := recordFindingTransitions(ctx, tx, refreshID, receipt.ProviderAsOf, providerResult, packages, findings, emptyMacLists); err != nil {
			return err
		}
		stage = "read_provider_health"
		providerHealthBefore, err := readProviderHealthBefore(ctx, tx)
		if err != nil {
			return err
		}
		stage = "record_provider_health"
		if err := recordProviderHealth(ctx, tx, providerResult, receipt.ProviderAsOf); err != nil {
			return err
		}
		stage = "record_notification_events"
		notifications, err := recordAdvisoryNotificationEvents(ctx, tx, refreshID, providerResult, receipt.ProviderAsOf, providerHealthBefore)
		if err != nil {
			return err
		}
		if service.publisher != nil {
			for _, event := range notifications {
				stage = "publish_notification"
				if err := service.publisher.PublishInTx(ctx, tx, event.eventType, event.id.String()); err != nil {
					return err
				}
			}
		}
		stage = "commit_transaction"
		return tx.Commit(ctx)
	}()
	if err != nil {
		return RefreshReceipt{}, unavailableAt(stage, err)
	}
	if superseded {
		return RefreshReceipt{}, errRefreshSuperseded
	}
	return receipt, nil
}

type advisoryNotificationEvent struct {
	id                          uuid.UUID
	eventType                   notification.EventType
	provider                    string
	newCriticalCount            *int64
	previouslyOpenCriticalCount *int64
}

type providerHealthBefore struct {
	enabled             bool
	state               ProviderState
	lastSuccessAt       *time.Time
	consecutiveFailures int64
}

func recordAdvisoryNotificationEvents(ctx context.Context, tx pgx.Tx, refreshID uuid.UUID, result ProviderResult, now time.Time, before map[string]providerHealthBefore) ([]advisoryNotificationEvent, error) {
	states := providerStatesForResult(result)
	events := make([]advisoryNotificationEvent, 0, len(advisoryProviderNames())*2+1)
	for _, provider := range advisoryProviderNames() {
		previous, known := before[provider]
		state, reported := states[provider]
		if reported && state == ProviderUnavailable {
			// consecutive_failures is the provider-owned episode marker. It
			// remains correct even if database timestamps move backwards.
			if !previous.enabled || previous.state != ProviderUnavailable || previous.consecutiveFailures == 0 {
				events = append(events, advisoryNotificationEvent{eventType: notification.AdvisoryProviderFailed, provider: provider})
			}
		}
		if reported && state == ProviderDisabled {
			continue
		}
		if !known || !previous.enabled || previous.lastSuccessAt == nil {
			continue
		}
		// A successful result in this refresh clears the stale episode. An
		// omitted provider remains stale until its next successful result.
		if reported && state == ProviderAvailable {
			continue
		}
		// ProviderStaleAfter is 36 hours (health.go); crossing it strictly
		// after the last success begins a stale episode.
		if now.Sub(*previous.lastSuccessAt) <= ProviderStaleAfter {
			continue
		}
		alreadyRaised, err := advisoryNotificationAlreadyRaised(ctx, tx, notification.AdvisoryProviderStale, provider, previous.lastSuccessAt)
		if err != nil {
			return nil, err
		}
		if !alreadyRaised {
			events = append(events, advisoryNotificationEvent{eventType: notification.AdvisoryProviderStale, provider: provider})
		}
	}
	if result.State != ProviderDisabled {
		newCritical, previouslyOpen, err := notification.CriticalFindingCountsAt(ctx, tx, refreshID, now)
		if err != nil {
			return nil, err
		}
		if newCritical > 0 {
			events = append(events, advisoryNotificationEvent{
				eventType:                   notification.VulnerabilityCriticalFound,
				newCriticalCount:            &newCritical,
				previouslyOpenCriticalCount: &previouslyOpen,
			})
		}
	}
	if result.State == ProviderAvailable {
		crossed, err := remediationDeadlineCrossed(ctx, tx, now)
		if err != nil {
			return nil, err
		}
		if crossed {
			events = append(events, advisoryNotificationEvent{eventType: notification.VulnerabilityRemediationOverdue})
		}
	}
	orderAdvisoryNotificationEvents(events)
	for index := range events {
		event := &events[index]
		event.id = uuid.New()
		if _, err := tx.Exec(ctx, `INSERT INTO advisory_notification_events(id,refresh_id,event_type,provider,created_at,new_critical_count,previously_open_critical_count)
			VALUES($1,$2,$3,NULLIF($4,''),$5,$6,$7)`, event.id, refreshID, event.eventType, event.provider, now, event.newCriticalCount, event.previouslyOpenCriticalCount); err != nil {
			return nil, err
		}
	}
	return events, nil
}

func advisoryProviderNames() []string {
	return []string{"osv", "nvd", "epss", "kev"}
}

func providerStatesForResult(result ProviderResult) map[string]ProviderState {
	states := make(map[string]ProviderState, len(result.ProviderStates))
	for _, provider := range advisoryProviderNames() {
		if state, ok := result.ProviderStates[provider]; ok {
			states[provider] = state
		}
	}
	if len(states) != 0 {
		return states
	}
	if providerRank(result.Provider) >= 0 {
		states[result.Provider] = result.State
		return states
	}
	for _, provider := range advisoryProviderNames() {
		states[provider] = result.State
	}
	return states
}

func providerRank(provider string) int {
	for index, name := range advisoryProviderNames() {
		if name == provider {
			return index
		}
	}
	return -1
}

func notificationTypeRank(eventType notification.EventType) int {
	switch eventType {
	case notification.AdvisoryProviderFailed:
		return 0
	case notification.AdvisoryProviderStale:
		return 1
	case notification.VulnerabilityCriticalFound:
		return 2
	case notification.VulnerabilityRemediationOverdue:
		return 3
	default:
		return 4
	}
}

// orderAdvisoryNotificationEvents freezes the publication order as
// (event type, provider rank). Equal timestamps never require UUID ordering:
// one refresh can have at most one row for each event/provider key, and the
// stable input order is advisoryProviderNames' explicit order.
func orderAdvisoryNotificationEvents(events []advisoryNotificationEvent) {
	sort.SliceStable(events, func(left, right int) bool {
		leftType, rightType := notificationTypeRank(events[left].eventType), notificationTypeRank(events[right].eventType)
		if leftType != rightType {
			return leftType < rightType
		}
		return providerRank(events[left].provider) < providerRank(events[right].provider)
	})
}

func readProviderHealthBefore(ctx context.Context, tx pgx.Tx) (map[string]providerHealthBefore, error) {
	rows, err := tx.Query(ctx, `SELECT provider,enabled,state,last_success_at,consecutive_failures FROM advisory_provider_health ORDER BY provider`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string]providerHealthBefore, len(advisoryProviderNames()))
	for rows.Next() {
		var provider string
		var health providerHealthBefore
		if err := rows.Scan(&provider, &health.enabled, &health.state, &health.lastSuccessAt, &health.consecutiveFailures); err != nil {
			return nil, err
		}
		if health.consecutiveFailures < 0 {
			return nil, errors.New("advisory provider health has a negative failure count")
		}
		if providerRank(provider) < 0 {
			return nil, errors.New("advisory provider health contains an unknown provider")
		}
		result[provider] = health
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(result) != len(advisoryProviderNames()) {
		return nil, errors.New("advisory provider health is incomplete")
	}
	return result, nil
}

func advisoryNotificationAlreadyRaised(ctx context.Context, tx pgx.Tx, eventType notification.EventType, provider string, lastSuccessAt *time.Time) (bool, error) {
	var raised bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1
		FROM advisory_notification_events
		WHERE event_type=$1
		  AND provider=$2
		  AND ($3::timestamptz IS NULL OR created_at > $3)
	)`, string(eventType), provider, lastSuccessAt).Scan(&raised)
	return raised, err
}

func providerStateForMapping(mapping Mapping, result ProviderResult) ProviderState {
	provider := ""
	switch mapping.Identity.Ecosystem {
	case "OSS-Fuzz":
		provider = "osv"
	case "CPE":
		provider = "nvd"
	}
	if state := result.ProviderStates[provider]; state != "" {
		return state
	}
	return result.State
}

func recordProviderHealth(ctx context.Context, tx pgx.Tx, result ProviderResult, now time.Time) error {
	states := providerStatesForResult(result)
	counts := map[string]int{"osv": 0, "nvd": 0, "epss": 0, "kev": 0}
	for _, finding := range result.Findings {
		switch finding.Source {
		case "osv.dev":
			counts["osv"]++
		case "nvd.nist.gov":
			counts["nvd"]++
		}
		if finding.EPSSScore != nil {
			counts["epss"]++
		}
		if finding.KnownExploited != nil && *finding.KnownExploited {
			counts["kev"]++
		}
	}
	for _, provider := range advisoryProviderNames() {
		state, reported := states[provider]
		if !reported {
			continue
		}
		switch state {
		case ProviderDisabled:
			if _, err := tx.Exec(ctx, `UPDATE advisory_provider_health SET enabled=false,state='disabled',last_attempt_at=$2,consecutive_failures=0 WHERE provider=$1`, provider, now); err != nil {
				return err
			}
		case ProviderAvailable:
			if _, err := tx.Exec(ctx, `UPDATE advisory_provider_health SET enabled=true,state='available',last_attempt_at=$2,last_success_at=$2,advisories_seen=$3,consecutive_failures=0 WHERE provider=$1`, provider, now, counts[provider]); err != nil {
				return err
			}
		case ProviderUnavailable:
			if _, err := tx.Exec(ctx, `UPDATE advisory_provider_health SET enabled=true,state='unavailable',last_attempt_at=$2,consecutive_failures=consecutive_failures+1 WHERE provider=$1`, provider, now); err != nil {
				return err
			}
		}
	}
	return nil
}

func findingsByIdentity(findings []Finding) map[PackageIdentity][]Finding {
	result := make(map[PackageIdentity][]Finding)
	for _, finding := range findings {
		if finding.AdvisoryID == "" || finding.Identity.Ecosystem == "" || finding.Identity.Name == "" || finding.Identity.Version == "" {
			continue
		}
		result[finding.Identity] = append(result[finding.Identity], finding)
	}
	return result
}

func explicitlyIncompleteAnswer(mapping Mapping, result ProviderResult) bool {
	_, incomplete := result.Incomplete[mapping.Identity]
	return incomplete && result.State == ProviderAvailable && mapping.Status == MappingMapped && providerStateForMapping(mapping, result) == ProviderAvailable
}

func assessmentState(mapping Mapping, providerState ProviderState, findings map[PackageIdentity][]Finding) string {
	if mapping.Status != MappingMapped {
		return "unmapped"
	}
	switch providerState {
	case ProviderUnavailable:
		return "provider-unavailable"
	case ProviderDisabled:
		return "disabled"
	case ProviderAvailable:
		if len(findings[mapping.Identity]) != 0 {
			return "findings"
		}
		return "zero-findings"
	default:
		return "provider-unavailable"
	}
}

// assessmentBatch collects assessment rows column by column for set inserts.
// The five mapping columns of an unmapped row are nil: the table's CHECK
// requires them null.
type assessmentBatch struct {
	deviceIDs      []uuid.UUID
	observationIDs []uuid.UUID
	kinds          []string
	taps           []string
	tokens         []string
	versions       []string
	states         []string
	ecosystems     []*string
	names          []*string
	confidences    []*string
	provenances    []*string
	catalogues     []*string
	incomplete     []bool
}

func (batch *assessmentBatch) add(pkg currentPackage, state string, incomplete bool) {
	batch.deviceIDs = append(batch.deviceIDs, pkg.deviceID)
	batch.observationIDs = append(batch.observationIDs, pkg.observationID)
	batch.kinds = append(batch.kinds, pkg.kind)
	batch.taps = append(batch.taps, pkg.tap)
	batch.tokens = append(batch.tokens, pkg.token)
	batch.versions = append(batch.versions, pkg.version)
	batch.states = append(batch.states, state)
	batch.incomplete = append(batch.incomplete, incomplete)
	if pkg.mapping.Status != MappingMapped {
		batch.ecosystems = append(batch.ecosystems, nil)
		batch.names = append(batch.names, nil)
		batch.confidences = append(batch.confidences, nil)
		batch.provenances = append(batch.provenances, nil)
		batch.catalogues = append(batch.catalogues, nil)
		return
	}
	confidence := string(pkg.mapping.Confidence)
	batch.ecosystems = append(batch.ecosystems, &pkg.mapping.Identity.Ecosystem)
	batch.names = append(batch.names, &pkg.mapping.Identity.Name)
	batch.confidences = append(batch.confidences, &confidence)
	batch.provenances = append(batch.provenances, &pkg.mapping.Provenance)
	batch.catalogues = append(batch.catalogues, &pkg.mapping.CatalogueVersion)
}

func (batch *assessmentBatch) insert(ctx context.Context, tx pgx.Tx, refreshID uuid.UUID) error {
	for start := 0; start < len(batch.deviceIDs); start += advisoryInsertChunkRows {
		end := min(start+advisoryInsertChunkRows, len(batch.deviceIDs))
		if _, err := tx.Exec(ctx, `INSERT INTO advisory_package_assessments (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version, assessment_state, upstream_ecosystem, upstream_name, mapping_confidence, mapping_provenance, mapping_catalogue_version, answer_incomplete)
SELECT $1, * FROM unnest($2::uuid[], $3::uuid[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[], $12::text[], $13::text[], $14::boolean[])`,
			refreshID, batch.deviceIDs[start:end], batch.observationIDs[start:end], batch.kinds[start:end], batch.taps[start:end], batch.tokens[start:end], batch.versions[start:end], batch.states[start:end],
			batch.ecosystems[start:end], batch.names[start:end], batch.confidences[start:end], batch.provenances[start:end], batch.catalogues[start:end], batch.incomplete[start:end]); err != nil {
			return err
		}
	}
	return nil
}

// findingBatch collects finding rows column by column for set inserts.
type findingBatch struct {
	deviceIDs        []uuid.UUID
	observationIDs   []uuid.UUID
	kinds            []string
	taps             []string
	tokens           []string
	versions         []string
	advisoryIDs      []string
	severities       []string
	affectedRanges   []string
	fixedVersions    []string
	sources          []string
	confidences      []string
	epssScores       []*float64
	epssPercentiles  []*float64
	knownExploited   []*bool
	exploitationDate []*time.Time
}

func (batch *findingBatch) add(pkg currentPackage, finding Finding) error {
	if !json.Valid([]byte(finding.AffectedRange)) {
		return fmt.Errorf("invalid provider range")
	}
	batch.deviceIDs = append(batch.deviceIDs, pkg.deviceID)
	batch.observationIDs = append(batch.observationIDs, pkg.observationID)
	batch.kinds = append(batch.kinds, pkg.kind)
	batch.taps = append(batch.taps, pkg.tap)
	batch.tokens = append(batch.tokens, pkg.token)
	batch.versions = append(batch.versions, pkg.version)
	batch.advisoryIDs = append(batch.advisoryIDs, finding.AdvisoryID)
	batch.severities = append(batch.severities, finding.Severity)
	batch.affectedRanges = append(batch.affectedRanges, finding.AffectedRange)
	batch.fixedVersions = append(batch.fixedVersions, finding.FixedVersion)
	batch.sources = append(batch.sources, finding.Source)
	batch.confidences = append(batch.confidences, string(finding.MappingConfidence))
	batch.epssScores = append(batch.epssScores, finding.EPSSScore)
	batch.epssPercentiles = append(batch.epssPercentiles, finding.EPSSPercentile)
	batch.knownExploited = append(batch.knownExploited, finding.KnownExploited)
	batch.exploitationDate = append(batch.exploitationDate, finding.ExploitationAsOf)
	return nil
}

func (batch *findingBatch) insert(ctx context.Context, tx pgx.Tx, refreshID uuid.UUID) error {
	for start := 0; start < len(batch.deviceIDs); start += advisoryInsertChunkRows {
		end := min(start+advisoryInsertChunkRows, len(batch.deviceIDs))
		if _, err := tx.Exec(ctx, `INSERT INTO advisory_findings (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version, advisory_id, severity, affected_range, fixed_version, source, mapping_confidence, epss_score, epss_percentile, known_exploited, exploitation_as_of)
SELECT $1, device_id, observation_id, kind, tap_key, token, installed_version, advisory_id, severity, affected_range::jsonb, NULLIF(fixed_version, ''), source, mapping_confidence, epss_score, epss_percentile, known_exploited, exploitation_as_of
FROM unnest($2::uuid[], $3::uuid[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[], $12::text[], $13::text[], $14::numeric[], $15::numeric[], $16::boolean[], $17::date[])
  AS u(device_id, observation_id, kind, tap_key, token, installed_version, advisory_id, severity, affected_range, fixed_version, source, mapping_confidence, epss_score, epss_percentile, known_exploited, exploitation_as_of)`,
			refreshID, batch.deviceIDs[start:end], batch.observationIDs[start:end], batch.kinds[start:end], batch.taps[start:end], batch.tokens[start:end], batch.versions[start:end], batch.advisoryIDs[start:end], batch.severities[start:end],
			batch.affectedRanges[start:end], batch.fixedVersions[start:end], batch.sources[start:end], batch.confidences[start:end], batch.epssScores[start:end], batch.epssPercentiles[start:end], batch.knownExploited[start:end], batch.exploitationDate[start:end]); err != nil {
			return err
		}
	}
	return nil
}
