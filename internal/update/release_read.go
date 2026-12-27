package update

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/bits"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/updatevariant"
	"github.com/m7kni/brewmdm-protocol/go/endpointupdate"
)

type ReleaseState string

const (
	ReleaseStateActive   ReleaseState = "active"
	ReleaseStateHalted   ReleaseState = "halted"
	ReleaseStateComplete ReleaseState = "complete"
)

type ReleaseSort string

const (
	ReleaseSortCreatedAt ReleaseSort = "createdAt"
	ReleaseSortVersion   ReleaseSort = "version"
)

type SortDirection string

const (
	SortAscending  SortDirection = "asc"
	SortDescending SortDirection = "desc"
)

// releaseListPresentationPageItems controls console density only. It is not a
// protocol or rollout bound; the generated retained-release maximum remains
// the domain limit enforced when rows are loaded.
const releaseListPresentationPageItems uint64 = 10

// ReleaseQuery is the closed Releases-list grammar. A cursor is valid only
// for the normalized search, filter and ordering that produced it.
type ReleaseQuery struct {
	Search    string        `json:"search,omitempty"`
	State     ReleaseState  `json:"state,omitempty"`
	Sort      ReleaseSort   `json:"sort"`
	Direction SortDirection `json:"direction"`
	Cursor    string        `json:"-"`
}

type AssignmentCounts struct {
	Assigned uint64 `json:"assigned"`
	Staged   uint64 `json:"staged"`
	Applied  uint64 `json:"applied"`
	Failed   uint64 `json:"failed"`
}

// FailureCauseCount is deliberately keyed only by a closed failure cause. It
// is a fleet aggregate, never a device-labelled metric.
type FailureCauseCount struct {
	Cause endpointupdate.FailureCauseV1 `json:"cause"`
	Count uint64                        `json:"count"`
}

type FailureRatio struct {
	BasisPoints      uint64 `json:"basisPoints"`
	LimitBasisPoints uint64 `json:"limitBasisPoints"`
	Denominator      uint64 `json:"denominator"`
}

type ReleaseRingSummary struct {
	State                 State               `json:"state"`
	Counts                AssignmentCounts    `json:"counts"`
	FailureRatio          FailureRatio        `json:"failureRatio"`
	TerminalFailureCauses []FailureCauseCount `json:"terminalFailureCauses"`
	LastRefusalCauses     []FailureCauseCount `json:"lastRefusalCauses"`
	StuckCount            uint64              `json:"stuckCount"`
}

type ReleaseRingBreakdown struct {
	Canary ReleaseRingSummary `json:"canary"`
	Early  ReleaseRingSummary `json:"early"`
	Broad  ReleaseRingSummary `json:"broad"`
}

type ReleaseSummary struct {
	ID        string               `json:"id"`
	Version   string               `json:"version"`
	Variant   Variant              `json:"endpointUpdateVariant"`
	State     ReleaseState         `json:"state"`
	CreatedAt time.Time            `json:"createdAt"`
	Rings     ReleaseRingBreakdown `json:"rings"`
}

type ReleaseTransition struct {
	Ring        Ring                                    `json:"ring"`
	FromState   State                                   `json:"fromState"`
	ToState     State                                   `json:"toState"`
	Reason      endpointupdate.RolloutPromotionReasonV1 `json:"reason"`
	ActorUserID *string                                 `json:"actorUserId"`
	OccurredAt  time.Time                               `json:"occurredAt"`
}

type ReleaseDetail struct {
	ReleaseSummary
	TransitionHistory []ReleaseTransition `json:"transitionHistory"`
}

// DeviceUpdateAssignment is the latest attributed update assignment for one
// device. The device identity stays in the request path, not the aggregate.
type DeviceUpdateAssignment struct {
	ReleaseID        string                         `json:"releaseId"`
	Version          string                         `json:"version"`
	Ring             Ring                           `json:"ring"`
	State            string                         `json:"state"`
	FailureStage     *endpointupdate.FailureStageV1 `json:"failureStage"`
	FailureCause     *endpointupdate.FailureCauseV1 `json:"failureCause"`
	LastRefusalStage *endpointupdate.FailureStageV1 `json:"lastRefusalStage"`
	LastRefusalCause *endpointupdate.FailureCauseV1 `json:"lastRefusalCause"`
	RefusalCount     uint64                         `json:"refusalCount"`
}

type ReleasePage struct {
	Items      []ReleaseSummary `json:"items"`
	NextCursor *string          `json:"nextCursor"`
}

// ConfigureReleaseReadPageItems composes the shared administrative
// presentation limit before the service is published to HTTP handlers. The
// retained-release protocol maximum still bounds the rows that can exist.
func (service *Service) ConfigureReleaseReadPageItems(pageItems uint64) error {
	if service == nil || pageItems == 0 {
		return ErrUnavailable
	}
	service.pageItems = pageItems
	return nil
}

type releaseCursor struct {
	Query             ReleaseQuery `json:"query"`
	ID                string       `json:"id"`
	SortValue         string       `json:"sortValue"`
	SnapshotCreatedAt string       `json:"snapshotCreatedAt"`
	SnapshotID        string       `json:"snapshotId"`
}

func normalizeReleaseQuery(query ReleaseQuery) (ReleaseQuery, *releaseCursor, error) {
	if query.Search != "" {
		query.Search = strings.TrimSpace(query.Search)
		if query.Search == "" || !utf8.ValidString(query.Search) || uint64(len([]byte(query.Search))) > endpointupdate.EndpointUpdateV1ReleaseVersionUTF8Bytes {
			return ReleaseQuery{}, nil, ErrInvalidInput
		}
	}
	if query.State != "" && query.State != ReleaseStateActive && query.State != ReleaseStateHalted && query.State != ReleaseStateComplete {
		return ReleaseQuery{}, nil, ErrInvalidInput
	}
	if (query.Sort == "") != (query.Direction == "") {
		return ReleaseQuery{}, nil, ErrInvalidInput
	}
	if query.Sort == "" {
		query.Sort, query.Direction = ReleaseSortCreatedAt, SortDescending
	}
	if (query.Sort != ReleaseSortCreatedAt && query.Sort != ReleaseSortVersion) ||
		(query.Direction != SortAscending && query.Direction != SortDescending) {
		return ReleaseQuery{}, nil, ErrInvalidInput
	}
	if query.Cursor == "" {
		return query, nil, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(query.Cursor)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != query.Cursor {
		return ReleaseQuery{}, nil, ErrInvalidInput
	}
	var cursor releaseCursor
	if json.Unmarshal(raw, &cursor) != nil || encodeReleaseCursor(cursor) != query.Cursor {
		return ReleaseQuery{}, nil, ErrInvalidInput
	}
	cursor.Query.Cursor = ""
	normalized, _, err := normalizeReleaseQuery(cursor.Query)
	if err != nil || !sameReleaseQuery(normalized, query) || !validReleaseCursor(cursor) {
		return ReleaseQuery{}, nil, ErrInvalidInput
	}
	return query, &cursor, nil
}

func encodeReleaseCursor(cursor releaseCursor) string {
	raw, err := json.Marshal(cursor)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func validReleaseCursor(cursor releaseCursor) bool {
	if _, ok := canonicalid.Parse(cursor.ID); !ok {
		return false
	}
	if _, ok := canonicalid.Parse(cursor.SnapshotID); !ok {
		return false
	}
	if _, ok := parseReleaseCursorTime(cursor.SnapshotCreatedAt); !ok {
		return false
	}
	switch cursor.Query.Sort {
	case ReleaseSortCreatedAt:
		_, ok := parseReleaseCursorTime(cursor.SortValue)
		return ok
	case ReleaseSortVersion:
		return cursor.SortValue != "" && utf8.ValidString(cursor.SortValue) && uint64(len([]byte(cursor.SortValue))) <= endpointupdate.EndpointUpdateV1ReleaseVersionUTF8Bytes
	default:
		return false
	}
}

func parseReleaseCursorTime(value string) (time.Time, bool) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	return parsed, err == nil && parsed.Location() == time.UTC && !parsed.IsZero() && parsed.Format(time.RFC3339Nano) == value
}

func sameReleaseQuery(left, right ReleaseQuery) bool {
	return left.Search == right.Search && left.State == right.State && left.Sort == right.Sort && left.Direction == right.Direction
}

// ListReleases returns the complete fixed-ring projection before applying a
// server-side query and bounded page. The source table itself is bounded by
// the generated release-retention limit.
func (service *Service) ListReleases(ctx context.Context, session auth.Session, query ReleaseQuery) (ReleasePage, error) {
	normalized, cursor, err := normalizeReleaseQuery(query)
	if err != nil {
		return ReleasePage{}, ErrInvalidInput
	}
	result := ReleasePage{Items: []ReleaseSummary{}}
	err = service.withReleaseReadAuthority(ctx, session, func(tx pgx.Tx) error {
		items, err := service.loadReleaseSummaries(ctx, tx, nil)
		if err != nil {
			return err
		}
		var snapshot ReleaseSummary
		if cursor == nil {
			snapshot = latestReleaseSnapshot(items)
		} else {
			items = filterReleaseSnapshot(items, *cursor)
		}
		items = filterReleaseSummaries(items, normalized)
		sortReleaseSummaries(items, normalized)
		if cursor != nil {
			items = releaseItemsAfterCursor(items, *cursor, normalized)
		}
		end := service.pageItems
		if end > uint64(len(items)) {
			end = uint64(len(items))
		}
		result.Items = append(result.Items, items[:end]...)
		if end < uint64(len(items)) {
			if cursor != nil {
				snapshot = ReleaseSummary{ID: cursor.SnapshotID, CreatedAt: mustReleaseCursorTime(cursor.SnapshotCreatedAt)}
			}
			next := encodeReleaseCursor(nextReleaseCursor(normalized, items[end-1], snapshot))
			if next == "" {
				return ErrUnavailable
			}
			result.NextCursor = &next
		}
		return nil
	})
	if err != nil {
		return ReleasePage{}, mapStoreError(err)
	}
	return result, nil
}

// GetRelease is the direct deep-link projection. Transition history is
// complete because persistence and this read share the generated history cap.
func (service *Service) GetRelease(ctx context.Context, session auth.Session, releaseID string) (ReleaseDetail, error) {
	id, ok := canonicalid.Parse(releaseID)
	if !ok {
		return ReleaseDetail{}, ErrInvalidInput
	}
	var result ReleaseDetail
	err := service.withReleaseReadAuthority(ctx, session, func(tx pgx.Tx) error {
		items, err := service.loadReleaseSummaries(ctx, tx, &id)
		if err != nil {
			return err
		}
		if len(items) == 0 {
			return ErrNotFound
		}
		if len(items) != 1 {
			return ErrUnavailable
		}
		history, err := loadReleaseTransitions(ctx, tx, id)
		if err != nil {
			return err
		}
		result = ReleaseDetail{ReleaseSummary: items[0], TransitionHistory: history}
		return nil
	})
	if err != nil {
		return ReleaseDetail{}, mapStoreError(err)
	}
	return result, nil
}

func (service *Service) GetDeviceUpdateAssignment(ctx context.Context, session auth.Session, deviceID string) (*DeviceUpdateAssignment, error) {
	id, ok := canonicalid.Parse(deviceID)
	if !ok {
		return nil, ErrInvalidInput
	}
	var result *DeviceUpdateAssignment
	err := service.withReleaseReadAuthority(ctx, session, func(tx pgx.Tx) error {
		var value DeviceUpdateAssignment
		var failureStage, refusalStage *string
		var failureCause, refusalCause *string
		err := tx.QueryRow(ctx, `SELECT assignment.release_id::text, release.release_version, assignment.ring, assignment.state,
			assignment.failure_stage, assignment.failure_cause, assignment.last_refusal_stage, assignment.last_refusal_cause, assignment.refusal_count
			FROM endpoint_update_assignments AS assignment JOIN endpoint_update_releases AS release ON release.id = assignment.release_id
			WHERE assignment.device_id = $1 ORDER BY assignment.updated_at DESC, assignment.release_id DESC LIMIT 1`, id).Scan(&value.ReleaseID, &value.Version, &value.Ring, &value.State, &failureStage, &failureCause, &refusalStage, &refusalCause, &value.RefusalCount)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil || !canonicalReleaseSummaryIdentity(value.ReleaseID, value.Version, VariantTest, time.Now()) || !ownerEndpointUpdateRingValue(value.Ring) ||
			(value.State != "assigned" && value.State != "staged" && value.State != "applied" && value.State != "failed") ||
			!failurePairValid(failureStage, failureCause) || !failurePairValid(refusalStage, refusalCause) {
			return ErrUnavailable
		}
		if failureStage != nil {
			stage, cause := endpointupdate.FailureStageV1(*failureStage), endpointupdate.FailureCauseV1(*failureCause)
			value.FailureStage, value.FailureCause = &stage, &cause
		}
		if refusalStage != nil {
			stage, cause := endpointupdate.FailureStageV1(*refusalStage), endpointupdate.FailureCauseV1(*refusalCause)
			value.LastRefusalStage, value.LastRefusalCause = &stage, &cause
		}
		result = &value
		return nil
	})
	if err != nil {
		return nil, mapStoreError(err)
	}
	return result, nil
}

func failurePairValid(stage, cause *string) bool {
	if stage == nil || cause == nil {
		return stage == nil && cause == nil
	}
	return endpointupdate.ValidFailureStageV1(endpointupdate.FailureStageV1(*stage)) && endpointupdate.ValidFailureCauseV1(endpointupdate.FailureCauseV1(*cause))
}

func (service *Service) withReleaseReadAuthority(ctx context.Context, session auth.Session, operation func(pgx.Tx) error) error {
	if service == nil || service.pool == nil || ctx == nil || operation == nil || service.pageItems == 0 {
		return ErrUnavailable
	}
	return store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		err = auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.EndpointUpdateRead)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		if err != nil {
			return ErrUnavailable
		}
		return operation(tx)
	})
}

func (service *Service) loadReleaseSummaries(ctx context.Context, tx pgx.Tx, releaseID *uuid.UUID) ([]ReleaseSummary, error) {
	query := `SELECT release.id::text, release.release_version, release.endpoint_update_variant, release.created_at,
		       rollout.ring, rollout.state,
		       count(assignment.device_id) FILTER (WHERE assignment.state = 'assigned'),
		       count(assignment.device_id) FILTER (WHERE assignment.state = 'staged'),
		       count(assignment.device_id) FILTER (WHERE assignment.state = 'applied'),
		       count(assignment.device_id) FILTER (WHERE assignment.state = 'failed'),
		       count(assignment.device_id) FILTER (WHERE assignment.state = 'assigned' AND assignment.refusal_count > 0)
		FROM endpoint_update_releases AS release
		JOIN endpoint_update_rollout_rings AS rollout ON rollout.release_id = release.id
		LEFT JOIN endpoint_update_assignments AS assignment ON assignment.release_id = release.id AND assignment.ring = rollout.ring`
	args := []any{}
	if releaseID != nil {
		query += " WHERE release.id = $1"
		args = append(args, *releaseID)
	}
	query += ` GROUP BY release.id, release.release_version, release.endpoint_update_variant, release.created_at, rollout.ring, rollout.state
		ORDER BY release.created_at DESC, release.id DESC,
		CASE rollout.ring WHEN 'canary' THEN 1 WHEN 'early' THEN 2 WHEN 'broad' THEN 3 END`
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	items := []ReleaseSummary{}
	indexes := map[string]int{}
	for rows.Next() {
		var id, version, variantText, ring, state string
		var createdAt time.Time
		var assigned, staged, applied, failed, stuck uint64
		if rows.Scan(&id, &version, &variantText, &createdAt, &ring, &state, &assigned, &staged, &applied, &failed, &stuck) != nil {
			return nil, ErrUnavailable
		}
		variant, variantOK := updatevariant.Parse(variantText)
		index, exists := indexes[id]
		if !exists {
			if !canonicalReleaseSummaryIdentity(id, version, variant, createdAt) || !variantOK || uint64(len(items)) >= endpointupdate.EndpointUpdateRolloutV1MaximumReleasesRetained {
				return nil, ErrUnavailable
			}
			index = len(items)
			indexes[id] = index
			items = append(items, ReleaseSummary{ID: id, Version: version, Variant: variant, CreatedAt: createdAt.UTC()})
		} else if items[index].Variant != variant {
			return nil, ErrUnavailable
		}
		ringSummary := ReleaseRingSummary{
			State: State(state), Counts: AssignmentCounts{Assigned: assigned, Staged: staged, Applied: applied, Failed: failed},
			FailureRatio: service.failureRatio(applied, failed), StuckCount: stuck,
			TerminalFailureCauses: []FailureCauseCount{}, LastRefusalCauses: []FailureCauseCount{},
		}
		switch Ring(ring) {
		case RingCanary:
			items[index].Rings.Canary = ringSummary
		case RingEarly:
			items[index].Rings.Early = ringSummary
		case RingBroad:
			items[index].Rings.Broad = ringSummary
		default:
			return nil, ErrUnavailable
		}
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	rows.Close()
	for index := range items {
		if err := service.loadReleaseFailureBreakdowns(ctx, tx, items[index].ID, &items[index]); err != nil {
			return nil, err
		}
	}
	for index := range items {
		rollout := Rollout{Rings: RingStates{Canary: items[index].Rings.Canary.State, Early: items[index].Rings.Early.State, Broad: items[index].Rings.Broad.State}}
		if !validRollout(rollout) {
			return nil, ErrUnavailable
		}
		items[index].State = releaseState(rollout)
	}
	return items, nil
}

func (service *Service) loadReleaseFailureBreakdowns(ctx context.Context, tx pgx.Tx, releaseID string, summary *ReleaseSummary) error {
	rows, err := tx.Query(ctx, `SELECT ring, failure_cause, count(*), 'terminal' FROM endpoint_update_assignments
		WHERE release_id = $1 AND state = 'failed' GROUP BY ring, failure_cause
		UNION ALL
		SELECT ring, last_refusal_cause, count(*), 'refusal' FROM endpoint_update_assignments
		WHERE release_id = $1 AND state = 'assigned' AND refusal_count > 0 GROUP BY ring, last_refusal_cause`, releaseID)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var ring, cause, kind string
		var count uint64
		if rows.Scan(&ring, &cause, &count, &kind) != nil || !endpointupdate.ValidFailureCauseV1(endpointupdate.FailureCauseV1(cause)) {
			return ErrUnavailable
		}
		entry := FailureCauseCount{Cause: endpointupdate.FailureCauseV1(cause), Count: count}
		var target *ReleaseRingSummary
		switch Ring(ring) {
		case RingCanary:
			target = &summary.Rings.Canary
		case RingEarly:
			target = &summary.Rings.Early
		case RingBroad:
			target = &summary.Rings.Broad
		default:
			return ErrUnavailable
		}
		switch kind {
		case "terminal":
			target.TerminalFailureCauses = append(target.TerminalFailureCauses, entry)
		case "refusal":
			target.LastRefusalCauses = append(target.LastRefusalCauses, entry)
		default:
			return ErrUnavailable
		}
	}
	if rows.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

func canonicalReleaseSummaryIdentity(id, version string, variant Variant, createdAt time.Time) bool {
	_, ok := canonicalid.Parse(id)
	return ok && version != "" && variant.Valid() && uint64(len([]byte(version))) <= endpointupdate.EndpointUpdateV1ReleaseVersionUTF8Bytes && !createdAt.IsZero()
}

func (service *Service) failureRatio(applied, failed uint64) FailureRatio {
	result := FailureRatio{LimitBasisPoints: service.limits.AutomaticHaltFailureRatioBasisPoints, Denominator: service.limits.FailureRatioBasisPointsDenominator}
	terminal := applied + failed
	if terminal < applied || terminal == 0 {
		return result
	}
	high, low := bits.Mul64(failed, result.Denominator)
	result.BasisPoints, _ = bits.Div64(high, low, terminal)
	return result
}

func releaseState(rollout Rollout) ReleaseState {
	states := []State{rollout.Rings.Canary, rollout.Rings.Early, rollout.Rings.Broad}
	for _, state := range states {
		if state == StateActive || state == StatePending {
			return ReleaseStateActive
		}
	}
	for _, state := range states {
		if state == StateHalted {
			return ReleaseStateHalted
		}
	}
	return ReleaseStateComplete
}

func filterReleaseSummaries(items []ReleaseSummary, query ReleaseQuery) []ReleaseSummary {
	result := items[:0]
	search := strings.ToLower(query.Search)
	for _, item := range items {
		if query.State != "" && item.State != query.State {
			continue
		}
		if search != "" && !strings.Contains(strings.ToLower(item.ID), search) && !strings.Contains(strings.ToLower(item.Version), search) {
			continue
		}
		result = append(result, item)
	}
	return result
}

func sortReleaseSummaries(items []ReleaseSummary, query ReleaseQuery) {
	sort.SliceStable(items, func(left, right int) bool {
		comparison := compareReleaseSummary(items[left], items[right], query.Sort)
		if comparison == 0 {
			comparison = strings.Compare(items[left].ID, items[right].ID)
		}
		if query.Direction == SortDescending {
			return comparison > 0
		}
		return comparison < 0
	})
}

func latestReleaseSnapshot(items []ReleaseSummary) ReleaseSummary {
	var latest ReleaseSummary
	for _, item := range items {
		if latest.ID == "" || item.CreatedAt.After(latest.CreatedAt) || item.CreatedAt.Equal(latest.CreatedAt) && item.ID > latest.ID {
			latest = item
		}
	}
	return latest
}

func filterReleaseSnapshot(items []ReleaseSummary, cursor releaseCursor) []ReleaseSummary {
	snapshot, _ := parseReleaseCursorTime(cursor.SnapshotCreatedAt)
	result := items[:0]
	for _, item := range items {
		if item.CreatedAt.Before(snapshot) || item.CreatedAt.Equal(snapshot) && item.ID <= cursor.SnapshotID {
			result = append(result, item)
		}
	}
	return result
}

func releaseItemsAfterCursor(items []ReleaseSummary, cursor releaseCursor, query ReleaseQuery) []ReleaseSummary {
	result := items[:0]
	for _, item := range items {
		comparison := compareReleaseSummaryToCursor(item, cursor)
		if query.Direction == SortDescending && comparison < 0 || query.Direction == SortAscending && comparison > 0 {
			result = append(result, item)
		}
	}
	return result
}

func compareReleaseSummaryToCursor(item ReleaseSummary, cursor releaseCursor) int {
	comparison := 0
	switch cursor.Query.Sort {
	case ReleaseSortCreatedAt:
		createdAt, _ := parseReleaseCursorTime(cursor.SortValue)
		comparison = item.CreatedAt.Compare(createdAt)
	case ReleaseSortVersion:
		comparison = strings.Compare(item.Version, cursor.SortValue)
	}
	if comparison == 0 {
		comparison = strings.Compare(item.ID, cursor.ID)
	}
	return comparison
}

func nextReleaseCursor(query ReleaseQuery, boundary, snapshot ReleaseSummary) releaseCursor {
	query.Cursor = ""
	cursor := releaseCursor{
		Query:             query,
		ID:                boundary.ID,
		SnapshotCreatedAt: snapshot.CreatedAt.UTC().Format(time.RFC3339Nano),
		SnapshotID:        snapshot.ID,
	}
	switch query.Sort {
	case ReleaseSortCreatedAt:
		cursor.SortValue = boundary.CreatedAt.UTC().Format(time.RFC3339Nano)
	case ReleaseSortVersion:
		cursor.SortValue = boundary.Version
	}
	return cursor
}

func mustReleaseCursorTime(value string) time.Time {
	parsed, _ := parseReleaseCursorTime(value)
	return parsed
}

func compareReleaseSummary(left, right ReleaseSummary, key ReleaseSort) int {
	switch key {
	case ReleaseSortCreatedAt:
		return left.CreatedAt.Compare(right.CreatedAt)
	case ReleaseSortVersion:
		return strings.Compare(left.Version, right.Version)
	}
	return 0
}

func loadReleaseTransitions(ctx context.Context, tx pgx.Tx, releaseID uuid.UUID) ([]ReleaseTransition, error) {
	rows, err := tx.Query(ctx, `SELECT ring, from_state, to_state, reason, actor_user_id::text, occurred_at
		FROM endpoint_update_promotion_history
		WHERE release_id = $1
		ORDER BY occurred_at DESC, CASE ring WHEN 'canary' THEN 1 WHEN 'early' THEN 2 WHEN 'broad' THEN 3 END, id
		LIMIT $2`, releaseID, endpointupdate.EndpointUpdateRolloutV1PromotionHistoryEntriesMaximum+1)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	result := []ReleaseTransition{}
	for rows.Next() {
		var ring, from, to, reason string
		var actor *string
		var occurredAt time.Time
		if rows.Scan(&ring, &from, &to, &reason, &actor, &occurredAt) != nil || uint64(len(result)) >= endpointupdate.EndpointUpdateRolloutV1PromotionHistoryEntriesMaximum {
			return nil, ErrUnavailable
		}
		entry := ReleaseTransition{Ring: Ring(ring), FromState: State(from), ToState: State(to), Reason: endpointupdate.RolloutPromotionReasonV1(reason), ActorUserID: actor, OccurredAt: occurredAt.UTC()}
		if !validReleaseTransition(entry) {
			return nil, ErrUnavailable
		}
		result = append(result, entry)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return result, nil
}

func validReleaseTransition(entry ReleaseTransition) bool {
	if !ownerEndpointUpdateRingValue(entry.Ring) || !ownerEndpointUpdateStateValue(entry.FromState) || !ownerEndpointUpdateStateValue(entry.ToState) || entry.FromState == entry.ToState || entry.OccurredAt.IsZero() {
		return false
	}
	if entry.ActorUserID != nil {
		if _, ok := canonicalid.Parse(*entry.ActorUserID); !ok {
			return false
		}
	}
	switch entry.Reason {
	case endpointupdate.RolloutPromotionReasonV1ManualPromotion, endpointupdate.RolloutPromotionReasonV1ManualHalt:
		return entry.ActorUserID != nil
	case endpointupdate.RolloutPromotionReasonV1AutomaticFailureThreshold:
		return entry.ActorUserID == nil
	default:
		return false
	}
}

func ownerEndpointUpdateRingValue(ring Ring) bool {
	return ring == RingCanary || ring == RingEarly || ring == RingBroad
}

func ownerEndpointUpdateStateValue(state State) bool {
	return state == StatePending || state == StateActive || state == StateHalted || state == StateComplete
}
