package command

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/operationsdb"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Read proves fresh native Owner authority in the same transaction as the
// projection. Unknown identities remain indistinguishable from unavailable
// operation rows.
func (service *Store) Read(ctx context.Context, input ReadInput) (OperationView, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return OperationView{}, ErrInvalid
	}
	if !validOperationReadPageItems(input.PageItems) {
		return OperationView{}, ErrInvalid
	}
	actor := auth.ReadActor(ctx, input.OwnerUserID, input.SessionID)
	operationID, err := canonicalUUID(input.OperationID)
	if err != nil {
		return OperationView{}, ErrNotFound
	}
	var result OperationView
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireCurrentSessionCapability(ctx, tx, actor, now, authz.OperationsRead); err != nil {
			return err
		}
		accessActor, err := auth.ResolveActorForSession(ctx, tx, actor, now, authz.OperationsRead, auth.LockNone)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		qualified, err := auth.QualifyForList(ctx, tx, accessActor, auth.OperationFor("operations.read", authz.OperationsRead))
		if err != nil {
			return ErrForbidden
		}
		restricted, err := auth.AccessRestricted(ctx, tx, accessActor, qualified)
		if err != nil {
			return ErrUnavailable
		}
		if restricted {
			result, err = loadScopedOperationView(ctx, tx, operationsdb.New(tx), operationID, input.Targets.Search, accessActor.Principal.UserID, qualified)
		} else {
			result, err = loadOperationView(ctx, operationsdb.New(tx), operationID, input.Targets.Search)
		}
		if err != nil {
			return err
		}
		if result.Group != nil {
			project := targetplatform.VisibleGroup(accessActor.Principal.UserID, qualified)
			var visible bool
			if result.Group.Skipped, visible, err = project(ctx, tx, result.Group.GroupID, result.Group.Revision); err != nil {
				return ErrUnavailable
			}
			if !visible {
				result.Group = nil
			}
		}
		if err := PageOperationTargets(&result, input.Targets, input.PageItems); err != nil {
			return err
		}
		if result.Counts.Failed > 0 {
			if err := loadOperationFailures(ctx, tx, operationID, accessActor.Principal.UserID, qualified, &result); err != nil {
				return err
			}
		}
		// Operations access determines the page. Independently check fleet
		// visibility on each endpoint before projecting its current name.
		var fleet []uuid.UUID
		if actor.AgentGrant == nil && actor.ReadGrant == nil {
			fleet, err = auth.QualifyForList(ctx, tx, accessActor, auth.OperationFor("operations.target-name", authz.FleetRead))
			if err != nil && !errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrUnavailable
			}
		}
		return loadTargetTransitionTimes(ctx, tx, operationID, result.Targets, accessActor.Principal.UserID, fleet)
	})
	if err != nil {
		return OperationView{}, err
	}
	return result, nil
}

// Group all visible failures, including devices beyond the current page. A
// report belongs to this attempt only when its digest matches the accepted result.
func loadOperationFailures(ctx context.Context, tx pgx.Tx, operationID, userID uuid.UUID, qualified []uuid.UUID, view *OperationView) error {
	rows, err := tx.Query(ctx, `WITH access_scope AS MATERIALIZED (
        SELECT fleet, group_id FROM public.access_rows($2::uuid, $3::uuid[], false, NULL::uuid[])
    )
    SELECT target.endpoint_id::text, COALESCE(report.outcome,failure.failure_reason,target.terminal_disposition),
           COALESCE(endpoint.platform,'macos'),
           COALESCE(policy.effective_revision=target.policy_effective_revision AND
                    policy.authenticated_envelope_digest=target.policy_envelope_digest,false)
    FROM operation_targets target
    JOIN managed_endpoints endpoint ON endpoint.id=target.endpoint_id
    LEFT JOIN operation_failure_receipts failure
      ON (failure.operation_id,failure.endpoint_id)=(target.operation_id,target.endpoint_id)
    LEFT JOIN operation_result_receipts receipt
      ON (receipt.operation_id,receipt.endpoint_id)=(target.operation_id,target.endpoint_id)
    LEFT JOIN homebrew_containment_reports report
      ON (report.device_id,report.execution_id,report.request_digest)=
         (target.endpoint_id,target.operation_id,receipt.containment_report_digest)
    LEFT JOIN LATERAL (
        SELECT effective_revision,authenticated_envelope_digest
        FROM policy_effective_bundles WHERE device_id=target.endpoint_id
        ORDER BY effective_revision DESC LIMIT 1
    ) policy ON true
    WHERE target.operation_id=$1 AND target.state='failed'
      AND (EXISTS (SELECT 1 FROM access_scope WHERE fleet) OR EXISTS (
          SELECT 1 FROM access_scope sc
          JOIN device_groups g ON g.id=sc.group_id
          JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
          WHERE m.endpoint_id=target.endpoint_id
      ))
    ORDER BY 2,3,1`, operationID, userID, qualified)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	targets := make(map[string]*TargetView, len(view.Targets))
	for i := range view.Targets {
		targets[view.Targets[i].EndpointID] = &view.Targets[i]
	}
	var current *FailureGroup
	for rows.Next() {
		var endpointID string
		var cause FailureCause
		if err := rows.Scan(&endpointID, &cause.Outcome, &cause.Platform, &cause.PolicyUnchanged); err != nil {
			return ErrUnavailable
		}
		if target := targets[endpointID]; target != nil {
			target.FailureCause = &cause
		}
		if current == nil || current.Outcome != cause.Outcome || current.Platform != cause.Platform {
			view.FailureGroups = append(view.FailureGroups, FailureGroup{FailureCause: cause})
			current = &view.FailureGroups[len(view.FailureGroups)-1]
		}
		current.Count++
		current.PolicyUnchanged = current.PolicyUnchanged && cause.PolicyUnchanged
	}
	if rows.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

// Read timestamps and offer waits only for the returned page, in the same authorised snapshot.
// A replaced or reclaimed attempt must not lend its acknowledgement to a target.
func loadTargetTransitionTimes(ctx context.Context, tx pgx.Tx, operationID uuid.UUID, targets []TargetView, user uuid.UUID, fleet []uuid.UUID) error {
	if len(targets) == 0 {
		return nil
	}
	endpointIDs := make([]pgtype.UUID, 0, len(targets))
	byEndpoint := make(map[pgtype.UUID]*TargetView, len(targets))
	for i := range targets {
		endpointID, err := canonicalUUID(targets[i].EndpointID)
		if err != nil {
			return ErrUnavailable
		}
		id := pgconv.UUID(endpointID)
		endpointIDs = append(endpointIDs, id)
		byEndpoint[id] = &targets[i]
	}
	rows, err := tx.Query(ctx, `SELECT target.endpoint_id, target.created_at, acknowledgement.acknowledged_at, target.terminal_at,
		CASE WHEN target.state IN ('queued','offered','acknowledged') THEN target.offer_block_reason END,
 COALESCE(NULLIF(btrim(endpoint.name),''),'')
 FROM operation_targets AS target
 LEFT JOIN managed_endpoints endpoint ON endpoint.id=target.endpoint_id AND cardinality($4::uuid[])>0 AND public.access_endpoint($3,$4,false,NULL,endpoint.id)
		LEFT JOIN operation_acknowledgements AS acknowledgement
		  ON (acknowledgement.delivery_attempt_id, acknowledgement.operation_id, acknowledgement.endpoint_id) =
		     (target.current_delivery_attempt_id, target.operation_id, target.endpoint_id)
		WHERE target.operation_id=$1 AND target.endpoint_id=ANY($2::uuid[])`, pgconv.UUID(operationID), endpointIDs, user, fleet)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var endpointID pgtype.UUID
		var queued, acknowledged, terminal pgtype.Timestamptz
		var block *string
		var name string
		if err := rows.Scan(&endpointID, &queued, &acknowledged, &terminal, &block, &name); err != nil {
			return ErrUnavailable
		}
		target := byEndpoint[endpointID]
		if target == nil {
			return ErrUnavailable
		}
		target.EndpointName = name
		target.OfferBlockReason = block
		target.InitialQueuedAt = queued.Time.UTC()
		target.AcknowledgedAt = acknowledged.Time.UTC()
		target.TerminalAt = terminal.Time.UTC()
	}
	if rows.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

type normalizedTargetListQuery struct {
	Search, State, TerminalDisposition string
	Sort                               OperationTargetListSort
	Direction                          OperationSortDirection
}

type operationTargetCursor struct {
	Query       normalizedTargetListQuery `json:"q"`
	OperationID string                    `json:"o"`
	EndpointID  string                    `json:"i"`
}

// PageOperationTargets applies the explicit browser projection limit after the
// authoritative target set has been loaded.
func PageOperationTargets(view *OperationView, input TargetListFilter, pageItems uint64) error {
	if view == nil {
		return ErrUnavailable
	}
	if !validOperationReadPageItems(pageItems) {
		return ErrInvalid
	}
	query, err := normalizeTargetListQuery(input)
	if err != nil {
		return err
	}
	operationID, err := canonicalUUID(view.Request.OperationID)
	if err != nil {
		return ErrUnavailable
	}
	items := make([]TargetView, 0, len(view.Targets))
	for _, target := range view.Targets {
		if (query.Search == "" || strings.Contains(strings.ToLower(target.EndpointID), strings.ToLower(query.Search))) &&
			(query.State == "" || string(target.State) == query.State) &&
			(query.TerminalDisposition == "" || (target.TerminalDisposition != nil && *target.TerminalDisposition == query.TerminalDisposition)) {
			items = append(items, target)
		}
	}
	sort.Slice(items, func(i, j int) bool { return compareOperationTargets(items[i], items[j], query) < 0 })
	if input.Cursor != "" {
		cursor, err := parseOperationTargetCursor(input.Cursor, query, operationID.String())
		if err != nil {
			return ErrInvalid
		}
		items = filterAfterTargetCursor(items, cursor, query)
	}
	limit := int(pageItems) // #nosec G115 -- validOperationReadPageItems bounds pageItems below MaxInt32.
	if len(items) > limit {
		last := items[limit-1]
		next, err := encodeOperationTargetCursor(operationTargetCursor{Query: query, OperationID: operationID.String(), EndpointID: last.EndpointID})
		if err != nil {
			return ErrUnavailable
		}
		view.NextTargetCursor = &next
		items = items[:limit]
	}
	view.Targets = items
	return nil
}

func normalizeTargetListQuery(input TargetListFilter) (normalizedTargetListQuery, error) {
	query := normalizedTargetListQuery{Search: input.Search, State: input.State, TerminalDisposition: input.TerminalDisposition, Sort: input.Sort, Direction: input.Direction}
	if (query.Sort == "") != (query.Direction == "") {
		return normalizedTargetListQuery{}, ErrInvalid
	}
	if query.Sort == "" {
		query.Sort, query.Direction = OperationTargetListSortEndpointID, OperationSortAscending
	}
	if query.Sort != OperationTargetListSortEndpointID || (query.Direction != OperationSortAscending && query.Direction != OperationSortDescending) {
		return normalizedTargetListQuery{}, ErrInvalid
	}
	if query.State != "" && !validTargetState(query.State) {
		return normalizedTargetListQuery{}, ErrInvalid
	}
	if query.TerminalDisposition != "" && !validTerminalDisposition(query.TerminalDisposition) {
		return normalizedTargetListQuery{}, ErrInvalid
	}
	if query.Search != "" && !validOperationSearch(query.Search) {
		return normalizedTargetListQuery{}, ErrInvalid
	}
	return query, nil
}

func validTargetState(value string) bool {
	switch TargetState(value) {
	case TargetQueued, TargetOffered, TargetAcknowledged, TargetRunning, TargetSucceeded, TargetFailed, TargetCancelled, TargetExpired, TargetAuthorityRevoked:
		return true
	}
	return false
}
func validTerminalDisposition(value string) bool {
	switch value {
	case "succeeded", "failed", "requester-ended", "authority-revoked", "authority-revoked-postcondition-unavailable", "cancelled", "expired", "attempts-exhausted", "policy-changed", "policy-unavailable":
		return true
	}
	return false
}
func compareOperationTargets(left, right TargetView, query normalizedTargetListQuery) int {
	a, b := left.EndpointID, right.EndpointID
	if a == b {
		return 0
	}
	if query.Direction == OperationSortAscending {
		if a < b {
			return -1
		}
		return 1
	}
	if a > b {
		return -1
	}
	return 1
}
func encodeOperationTargetCursor(cursor operationTargetCursor) (string, error) {
	if _, err := canonicalUUID(cursor.OperationID); err != nil {
		return "", ErrInvalid
	}
	if _, err := canonicalUUID(cursor.EndpointID); err != nil {
		return "", ErrInvalid
	}
	raw, err := json.Marshal(cursor)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
func parseOperationTargetCursor(value string, query normalizedTargetListQuery, operationID string) (operationTargetCursor, error) {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return operationTargetCursor{}, ErrInvalid
	}
	var cursor operationTargetCursor
	if json.Unmarshal(raw, &cursor) != nil || cursor.Query != query || cursor.OperationID != operationID || !validOperationTargetCursorValue(cursor) {
		return operationTargetCursor{}, ErrInvalid
	}
	encoded, err := encodeOperationTargetCursor(cursor)
	if err != nil || encoded != value {
		return operationTargetCursor{}, ErrInvalid
	}
	return cursor, nil
}
func validOperationTargetCursorValue(cursor operationTargetCursor) bool {
	if _, err := canonicalUUID(cursor.OperationID); err != nil {
		return false
	}
	if _, err := canonicalUUID(cursor.EndpointID); err != nil {
		return false
	}
	return cursor.Query.Sort == OperationTargetListSortEndpointID
}
func filterAfterTargetCursor(items []TargetView, cursor operationTargetCursor, query normalizedTargetListQuery) []TargetView {
	marker := TargetView{EndpointID: cursor.EndpointID}
	for index, item := range items {
		if compareOperationTargets(item, marker, query) > 0 {
			return items[index:]
		}
	}
	return []TargetView{}
}

// List returns a caller-bounded page ordered by immutable creation identity.
// BeforeOperationID is an opaque cursor coordinate, not caller-owned time.
func (service *Store) List(ctx context.Context, input ListInput) (ListResult, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return ListResult{}, ErrInvalid
	}
	if !validOperationReadPageItems(input.PageItems) {
		return ListResult{}, ErrInvalid
	}
	actor := auth.ReadActor(ctx, input.OwnerUserID, input.SessionID)
	filter, err := operationListFilter(input.Filter)
	if err != nil {
		return ListResult{}, ErrInvalid
	}
	query, err := normalizeOperationListQuery(input.Filter)
	if err != nil {
		return ListResult{}, ErrInvalid
	}
	var result ListResult
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireCurrentSessionCapability(ctx, tx, actor, now, authz.OperationsRead); err != nil {
			return err
		}
		accessActor, err := auth.ResolveActorForSession(ctx, tx, actor, now, authz.OperationsRead, auth.LockNone)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		qualified, err := auth.QualifyForList(ctx, tx, accessActor, auth.OperationFor("operations.list", authz.OperationsRead))
		if err != nil {
			return ErrForbidden
		}
		restricted, err := auth.AccessRestricted(ctx, tx, accessActor, qualified)
		if err != nil {
			return ErrUnavailable
		}
		queries := operationsdb.New(tx)
		var cursor operationListCursor
		if input.BeforeOperationID != "" {
			cursor, err = parseOperationListCursor(input.BeforeOperationID, query)
			if err != nil {
				return ErrInvalid
			}
		}
		// Recent tap closures are a separate first-page notice. They do
		// not consume package rows or move the package cursor.
		if input.BeforeOperationID == "" && input.Filter.State == "" && input.Filter.Search == "" && input.Filter.From == nil && input.Filter.To == nil {
			taps, err := tx.Query(ctx, `SELECT o.id::text,t.endpoint_id::text,o.tap_name,t.closed_reason
 FROM tap_operation_targets t JOIN tap_operations o ON o.id=t.operation_id
 WHERE t.closed_reason='requester-ended' AND public.access_endpoint($1::uuid,$2::uuid[],false,NULL::uuid[],t.endpoint_id)
 AND ($3::text='' OR t.endpoint_id=NULLIF($3,'')::uuid)
 ORDER BY o.created_at DESC,t.operation_id,t.endpoint_id LIMIT $4`, accessActor.Principal.UserID, qualified, input.Filter.EndpointID, input.PageItems)
			if err != nil {
				return ErrUnavailable
			}
			result.ClosedTaps, err = pgx.CollectRows(taps, pgx.RowToStructByPos[ClosedTap])
			if err != nil {
				return ErrUnavailable
			}
		}
		var rows []operationRow
		// Failure state and completion time must use the same visible targets.
		// Share the scoped predicate for fleet and group readers.
		if restricted || query.State == "completed-with-failures" {
			rows, err = listScopedOperationRows(ctx, tx, filter, query, cursor, int32(input.PageItems+1), accessActor.Principal.UserID, qualified) // #nosec G115 -- validOperationReadInput bounds PageItems below MaxInt32.
		} else {
			rows, err = listOperationRows(ctx, queries, filter, query, cursor, int32(input.PageItems+1)) // #nosec G115 -- validOperationReadInput bounds PageItems below MaxInt32.
		}
		if err != nil {
			return ErrUnavailable
		}
		more := uint64(len(rows)) > input.PageItems
		if more {
			rows = rows[:input.PageItems]
		}
		if restricted {
			result.Operations, err = loadScopedOperationPage(ctx, tx, queries, rows, accessActor.Principal.UserID, qualified)
		} else {
			result.Operations, err = loadOperationPage(ctx, queries, rows)
		}
		if err != nil {
			return err
		}
		if more {
			last := result.Operations[len(result.Operations)-1]
			lastRow := rows[len(rows)-1]
			if !lastRow.CreatedAt.Valid || lastRow.CreatedAt.Time.IsZero() {
				return ErrUnavailable
			}
			next, err := encodeOperationListCursor(operationListCursor{Query: query, Value: operationListCursorValue(last, query.Sort), CreatedAt: lastRow.CreatedAt.Time.UTC().Format(time.RFC3339Nano), OperationID: last.Request.OperationID})
			if err != nil {
				return ErrUnavailable
			}
			result.NextOperationID = &next
		}
		return nil
	})
	if err != nil {
		return ListResult{}, err
	}
	return result, nil
}

func validOperationReadPageItems(value uint64) bool {
	return value != 0 && value < uint64(math.MaxInt32)
}

type operationListQueryFilter struct {
	endpointID pgtype.UUID
	from, to   pgtype.Timestamptz
	search     pgtype.Text
	state      pgtype.Text
}

func operationListFilter(input ListFilter) (operationListQueryFilter, error) {
	var result operationListQueryFilter
	if input.EndpointID != "" {
		endpointID, err := canonicalUUID(input.EndpointID)
		if err != nil {
			return operationListQueryFilter{}, ErrInvalid
		}
		result.endpointID = pgconv.UUID(endpointID)
	}
	if input.From != nil {
		if input.From.IsZero() {
			return operationListQueryFilter{}, ErrInvalid
		}
		result.from = pgtype.Timestamptz{Time: input.From.UTC(), Valid: true}
	}
	if input.To != nil {
		if input.To.IsZero() {
			return operationListQueryFilter{}, ErrInvalid
		}
		result.to = pgtype.Timestamptz{Time: input.To.UTC(), Valid: true}
	}
	if result.from.Valid && result.to.Valid && !result.from.Time.Before(result.to.Time) {
		return operationListQueryFilter{}, ErrInvalid
	}
	if input.Search != "" {
		if !validOperationSearch(input.Search) {
			return operationListQueryFilter{}, ErrInvalid
		}
		result.search = pgtype.Text{String: escapeOperationLike(input.Search), Valid: true}
	}
	if input.CompletedBy != nil && (input.CompletedBy.IsZero() || input.State != "completed-with-failures") {
		return operationListQueryFilter{}, ErrInvalid
	}
	switch input.State {
	case "":
	case "active", "cancelled", "terminal", "completed-with-failures":
		result.state = pgtype.Text{String: input.State, Valid: true}
	default:
		return operationListQueryFilter{}, ErrInvalid
	}
	return result, nil
}

type normalizedOperationListQuery struct {
	Search, State, EndpointID, From, To string
	CompletedBy                         string `json:"completedBy,omitempty"`
	Sort                                OperationListSort
	Direction                           OperationSortDirection
}

type operationListCursor struct {
	Query       normalizedOperationListQuery `json:"q"`
	Value       string                       `json:"v"`
	CreatedAt   string                       `json:"c"`
	OperationID string                       `json:"i"`
}

func normalizeOperationListQuery(input ListFilter) (normalizedOperationListQuery, error) {
	if _, err := operationListFilter(input); err != nil {
		return normalizedOperationListQuery{}, err
	}
	query := normalizedOperationListQuery{Search: input.Search, State: input.State, EndpointID: input.EndpointID, Sort: input.Sort, Direction: input.Direction}
	if input.From != nil {
		query.From = input.From.UTC().Format(time.RFC3339Nano)
	}
	if input.To != nil {
		query.To = input.To.UTC().Format(time.RFC3339Nano)
	}
	if input.CompletedBy != nil {
		query.CompletedBy = input.CompletedBy.UTC().Format(time.RFC3339Nano)
	}
	if (query.Sort == "") != (query.Direction == "") {
		return normalizedOperationListQuery{}, ErrInvalid
	}
	if query.Sort == "" {
		query.Sort, query.Direction = OperationListSortCreatedAt, OperationSortDescending
	}
	if (query.Sort != OperationListSortCreatedAt && query.Sort != OperationListSortPackageIdentity) || (query.Direction != OperationSortAscending && query.Direction != OperationSortDescending) {
		return normalizedOperationListQuery{}, ErrInvalid
	}
	return query, nil
}

func encodeOperationListCursor(cursor operationListCursor) (string, error) {
	if _, err := canonicalUUID(cursor.OperationID); cursor.OperationID == "" || err != nil || cursor.CreatedAt == "" || !validOperationListCursorValue(cursor) {
		return "", ErrInvalid
	}
	raw, err := json.Marshal(cursor)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func parseOperationListCursor(value string, query normalizedOperationListQuery) (operationListCursor, error) {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return operationListCursor{}, ErrInvalid
	}
	var cursor operationListCursor
	if json.Unmarshal(raw, &cursor) != nil || cursor.Query != query || !validOperationListCursorValue(cursor) {
		return operationListCursor{}, ErrInvalid
	}
	encoded, err := encodeOperationListCursor(cursor)
	if err != nil || encoded != value {
		return operationListCursor{}, ErrInvalid
	}
	return cursor, nil
}

func validOperationListCursorValue(cursor operationListCursor) bool {
	if _, err := canonicalUUID(cursor.OperationID); err != nil {
		return false
	}
	at, err := time.Parse(time.RFC3339Nano, cursor.CreatedAt)
	if err != nil || at.Location() != time.UTC || at.Format(time.RFC3339Nano) != cursor.CreatedAt {
		return false
	}
	switch cursor.Query.Sort {
	case OperationListSortCreatedAt:
		return cursor.Value == ""
	case OperationListSortPackageIdentity:
		return cursor.Value != "" && validOperationSearch(cursor.Value)
	default:
		return false
	}
}

func validOperationSearch(value string) bool {
	return utf8.ValidString(value) && value != "" && !strings.ContainsRune(value, '\x00')
}
func escapeOperationLike(value string) string {
	return strings.NewReplacer("\\", "\\\\", "%", "\\%", "_", "\\_").Replace(value)
}
func operationCursorTime(value string) pgtype.Timestamptz {
	if value == "" {
		return pgtype.Timestamptz{}
	}
	at, _ := time.Parse(time.RFC3339Nano, value)
	return pgtype.Timestamptz{Time: at, Valid: true}
}
func operationCursorID(value string) pgtype.UUID {
	if value == "" {
		return pgtype.UUID{}
	}
	id, _ := canonicalUUID(value)
	return pgconv.UUID(id)
}
func operationListCursorValue(view OperationView, sort OperationListSort) string {
	if sort == OperationListSortPackageIdentity {
		return view.Request.Target.Identity
	}
	return ""
}

func requireCurrentSessionCapability(ctx context.Context, tx pgx.Tx, actor auth.Session, now time.Time, capability authz.Capability) error {
	if err := auth.RequireActorCapabilityRead(ctx, tx, actor, now, capability); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return ErrUnavailable
	}
	return nil
}

// operationRow is one listed operation. The four page queries return the same
// columns, so each of their row types converts to it.
type operationRow operationsdb.ListOperationsByCreatedDescRow

func listOperationRows(ctx context.Context, queries *operationsdb.Queries, filter operationListQueryFilter, query normalizedOperationListQuery, cursor operationListCursor, limit int32) ([]operationRow, error) {
	ascending := query.Direction == OperationSortAscending
	if query.Sort == OperationListSortPackageIdentity {
		params := operationsdb.ListOperationsByPackageDescParams{
			CursorOperationID:     operationCursorID(cursor.OperationID),
			CursorPackageIdentity: pgtype.Text{String: cursor.Value, Valid: cursor.OperationID != ""},
			CursorCreatedAt:       operationCursorTime(cursor.CreatedAt),
			FilterEndpointID:      filter.endpointID, FilterFrom: filter.from, FilterTo: filter.to,
			FilterSearch: filter.search, FilterState: filter.state, ResultLimit: limit,
		}
		if ascending {
			rows, err := queries.ListOperationsByPackageAsc(ctx, operationsdb.ListOperationsByPackageAscParams(params))
			return operationRows(rows, err)
		}
		rows, err := queries.ListOperationsByPackageDesc(ctx, params)
		return operationRows(rows, err)
	}
	params := operationsdb.ListOperationsByCreatedDescParams{
		CursorCreatedAt: operationCursorTime(cursor.CreatedAt), CursorOperationID: operationCursorID(cursor.OperationID),
		FilterEndpointID: filter.endpointID, FilterFrom: filter.from, FilterTo: filter.to,
		FilterSearch: filter.search, FilterState: filter.state, ResultLimit: limit,
	}
	if cursor.OperationID == "" {
		// The first page starts beyond every row in the direction of travel.
		start := pgtype.Infinity
		if ascending {
			start = pgtype.NegativeInfinity
		}
		params.CursorCreatedAt = pgtype.Timestamptz{InfinityModifier: start, Valid: true}
		params.CursorOperationID = pgconv.UUID(uuid.Nil)
	}
	if ascending {
		rows, err := queries.ListOperationsByCreatedAsc(ctx, operationsdb.ListOperationsByCreatedAscParams(params))
		return operationRows(rows, err)
	}
	rows, err := queries.ListOperationsByCreatedDesc(ctx, params)
	return operationRows(rows, err)
}

func operationRows[Row operationsdb.ListOperationsByCreatedDescRow | operationsdb.ListOperationsByCreatedAscRow | operationsdb.ListOperationsByPackageDescRow | operationsdb.ListOperationsByPackageAscRow](rows []Row, err error) ([]operationRow, error) {
	if err != nil {
		return nil, err
	}
	result := make([]operationRow, len(rows))
	for index, row := range rows {
		result[index] = operationRow(row)
	}
	return result, nil
}

// loadOperationPage reads what a page of operations needs in one query per
// kind, whatever the page size.
func loadOperationPage(ctx context.Context, queries *operationsdb.Queries, rows []operationRow) ([]OperationView, error) {
	views := make([]OperationView, 0, len(rows))
	if len(rows) == 0 {
		return views, nil
	}
	ids := make([]pgtype.UUID, len(rows))
	for index, row := range rows {
		if !row.ID.Valid {
			return nil, ErrUnavailable
		}
		ids[index] = row.ID
	}
	countRows, err := queries.CountOperationTargetsByState(ctx, ids)
	if err != nil {
		return nil, ErrUnavailable
	}
	counts := make(map[[16]byte]operationsdb.GetOperationTargetCountsRow, len(countRows))
	for _, row := range countRows {
		counts[row.OperationID.Bytes] = operationsdb.GetOperationTargetCountsRow{
			Queued: row.Queued, Offered: row.Offered, Acknowledged: row.Acknowledged, Running: row.Running,
			Succeeded: row.Succeeded, Failed: row.Failed, Cancelled: row.Cancelled, Expired: row.Expired,
			TargetAuthorityRevoked: row.TargetAuthorityRevoked,
		}
	}
	groupRows, err := queries.ListOperationGroupProvenance(ctx, ids)
	if err != nil {
		return nil, ErrUnavailable
	}
	groups := make(map[[16]byte]*operationsdb.GetOperationGroupProvenanceRow, len(groupRows))
	for _, row := range groupRows {
		groups[row.OperationID.Bytes] = &operationsdb.GetOperationGroupProvenanceRow{
			GroupID: row.GroupID, Revision: row.Revision, NameSnapshot: row.NameSnapshot,
			MembershipDigest: row.MembershipDigest, MembershipCount: row.MembershipCount,
		}
	}
	childRows, err := queries.ListOperationCampaignChildren(ctx, ids)
	if err != nil {
		return nil, ErrUnavailable
	}
	children := make(map[[16]byte]*operationsdb.GetOperationCampaignChildRow, len(childRows))
	for _, row := range childRows {
		children[row.OperationID.Bytes] = &operationsdb.GetOperationCampaignChildRow{CampaignID: row.CampaignID, StageNumber: row.StageNumber, BatchNumber: row.BatchNumber}
	}
	for _, row := range rows {
		id := row.ID.Bytes
		view, err := operationView(row.ExpiresAt, row.RequestJson, counts[id], groups[id], children[id], false)
		if err != nil {
			return nil, err
		}
		views = append(views, view)
	}
	return views, nil
}

func listScopedOperationRows(ctx context.Context, tx pgx.Tx, filter operationListQueryFilter, query normalizedOperationListQuery, cursor operationListCursor, limit int32, userID uuid.UUID, qualified []uuid.UUID) ([]operationRow, error) {
	const visibleTargetPred = `EXISTS (
		SELECT 1 FROM access_scope sc
		WHERE sc.fleet OR EXISTS (
			SELECT 1 FROM device_groups g
			JOIN device_group_memberships m ON m.group_id = g.id AND m.revision = g.current_revision
			WHERE g.id = sc.group_id AND m.endpoint_id = target.endpoint_id
		)
	)`
	ascending := query.Direction == OperationSortAscending
	var cursorClause, orderClause string
	var args []any
	if query.Sort == OperationListSortPackageIdentity {
		op := "<"
		orderClause = "ORDER BY operation.package_identity DESC, operation.created_at DESC, operation.id DESC"
		if ascending {
			op = ">"
			orderClause = "ORDER BY operation.package_identity, operation.created_at, operation.id"
		}
		cursorClause = `($3::uuid IS NULL OR (operation.package_identity, operation.created_at, operation.id) ` + op + ` ($4::text, $5::timestamptz, $3::uuid))`
		args = []any{
			userID, qualified,
			operationCursorID(cursor.OperationID),
			pgtype.Text{String: cursor.Value, Valid: cursor.OperationID != ""},
			operationCursorTime(cursor.CreatedAt),
			filter.endpointID, filter.from, filter.to, filter.search, filter.state, limit,
		}
	} else {
		op := "<"
		orderClause = "ORDER BY operation.created_at DESC, operation.id DESC"
		if ascending {
			op = ">"
			orderClause = "ORDER BY operation.created_at, operation.id"
		}
		cursorAt := operationCursorTime(cursor.CreatedAt)
		cursorID := operationCursorID(cursor.OperationID)
		if cursor.OperationID == "" {
			start := pgtype.Infinity
			if ascending {
				start = pgtype.NegativeInfinity
			}
			cursorAt = pgtype.Timestamptz{InfinityModifier: start, Valid: true}
			cursorID = pgconv.UUID(uuid.Nil)
		}
		cursorClause = `(operation.created_at, operation.id) ` + op + ` ($3::timestamptz, $4::uuid)`
		args = []any{
			userID, qualified,
			cursorAt, cursorID,
			filter.endpointID, filter.from, filter.to, filter.search, filter.state, limit,
		}
	}
	var endpointArg, fromArg, toArg, searchArg, stateArg, limitArg string
	if query.Sort == OperationListSortPackageIdentity {
		endpointArg, fromArg, toArg, searchArg, stateArg, limitArg = "$6", "$7", "$8", "$9", "$10", "$11"
	} else {
		endpointArg, fromArg, toArg, searchArg, stateArg, limitArg = "$5", "$6", "$7", "$8", "$9", "$10"
	}
	completionClause := ""
	if query.CompletedBy != "" {
		args = append(args, operationCursorTime(query.CompletedBy))
		boundary := fmt.Sprintf("$%d::timestamptz", len(args))
		completionClause = ` AND (SELECT max(target.terminal_at) FROM operation_targets AS target
            WHERE target.operation_id = operation.id AND ` + visibleTargetPred + `) BETWEEN ` + boundary + ` - interval '24 hours' AND ` + boundary
	}
	statement := `WITH access_scope AS MATERIALIZED (
	SELECT fleet, group_id FROM public.access_rows($1::uuid, $2::uuid[], false, NULL::uuid[])
)
SELECT operation.id, operation.request_json, operation.created_at, operation.expires_at
FROM operations AS operation
WHERE ` + cursorClause + `
  AND EXISTS (
      SELECT 1 FROM operation_targets AS target
      WHERE target.operation_id = operation.id AND ` + visibleTargetPred + `
  )
  AND (` + endpointArg + `::uuid IS NULL OR EXISTS (
      SELECT 1 FROM operation_targets AS target
      WHERE target.operation_id = operation.id AND target.endpoint_id = ` + endpointArg + `::uuid AND ` + visibleTargetPred + `
  ))
  AND (` + fromArg + `::timestamptz IS NULL OR operation.created_at >= ` + fromArg + `::timestamptz)
  AND (` + toArg + `::timestamptz IS NULL OR operation.created_at < ` + toArg + `::timestamptz)
  AND (` + searchArg + `::text IS NULL OR operation.id::text ILIKE '%' || ` + searchArg + `::text || '%' ESCAPE '\'
       OR operation.package_identity ILIKE '%' || ` + searchArg + `::text || '%' ESCAPE '\'
       OR EXISTS (SELECT 1 FROM operation_targets AS target WHERE target.operation_id = operation.id AND ` + visibleTargetPred + ` AND target.endpoint_id::text ILIKE '%' || ` + searchArg + `::text || '%' ESCAPE '\'))
  AND (` + stateArg + `::text IS NULL OR ` + stateArg + `::text = CASE
      WHEN EXISTS (SELECT 1 FROM operation_targets AS target WHERE target.operation_id = operation.id AND ` + visibleTargetPred + ` AND target.state IN ('queued', 'offered', 'acknowledged', 'running')) THEN 'active'
      WHEN NOT EXISTS (SELECT 1 FROM operation_targets AS target WHERE target.operation_id = operation.id AND ` + visibleTargetPred + ` AND target.state <> 'cancelled') THEN 'cancelled'
      WHEN ` + stateArg + `::text = 'completed-with-failures' AND EXISTS (SELECT 1 FROM operation_targets AS target WHERE target.operation_id = operation.id AND ` + visibleTargetPred + ` AND target.state='failed') THEN 'completed-with-failures'
      ELSE 'terminal'
  END)
` + completionClause + " " + orderClause + `
LIMIT ` + limitArg
	rows, err := tx.Query(ctx, statement, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]operationRow, 0)
	for rows.Next() {
		var row operationRow
		if err := rows.Scan(&row.ID, &row.RequestJson, &row.CreatedAt, &row.ExpiresAt); err != nil {
			return nil, err
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func loadScopedOperationPage(ctx context.Context, tx pgx.Tx, queries *operationsdb.Queries, rows []operationRow, userID uuid.UUID, qualified []uuid.UUID) ([]OperationView, error) {
	views := make([]OperationView, 0, len(rows))
	if len(rows) == 0 {
		return views, nil
	}
	ids := make([]pgtype.UUID, len(rows))
	for index, row := range rows {
		if !row.ID.Valid {
			return nil, ErrUnavailable
		}
		ids[index] = row.ID
	}
	countRows, err := tx.Query(ctx, `WITH access_scope AS MATERIALIZED (
	SELECT fleet, group_id FROM public.access_rows($2::uuid, $3::uuid[], false, NULL::uuid[])
)
SELECT target.operation_id,
    count(*) FILTER (WHERE target.state = 'queued')::bigint AS queued,
    count(*) FILTER (WHERE target.state = 'offered')::bigint AS offered,
    count(*) FILTER (WHERE target.state = 'acknowledged')::bigint AS acknowledged,
    count(*) FILTER (WHERE target.state = 'running')::bigint AS running,
    count(*) FILTER (WHERE target.state = 'succeeded')::bigint AS succeeded,
    count(*) FILTER (WHERE target.state = 'failed')::bigint AS failed,
    count(*) FILTER (WHERE target.state = 'cancelled')::bigint AS cancelled,
    count(*) FILTER (WHERE target.state = 'expired')::bigint AS expired,
    count(*) FILTER (WHERE target.state = 'target-authority-revoked')::bigint AS target_authority_revoked
FROM operation_targets AS target
WHERE target.operation_id = ANY($1::uuid[])
  AND (EXISTS (SELECT 1 FROM access_scope WHERE fleet) OR EXISTS (
      SELECT 1 FROM access_scope sc
      JOIN device_groups g ON g.id = sc.group_id
      JOIN device_group_memberships m ON m.group_id = g.id AND m.revision = g.current_revision
      WHERE m.endpoint_id = target.endpoint_id
  ))
GROUP BY target.operation_id`, ids, userID, qualified)
	if err != nil {
		return nil, ErrUnavailable
	}
	counts := make(map[[16]byte]operationsdb.GetOperationTargetCountsRow, len(rows))
	for countRows.Next() {
		var opID pgtype.UUID
		var c operationsdb.GetOperationTargetCountsRow
		if err := countRows.Scan(&opID, &c.Queued, &c.Offered, &c.Acknowledged, &c.Running, &c.Succeeded, &c.Failed, &c.Cancelled, &c.Expired, &c.TargetAuthorityRevoked); err != nil {
			countRows.Close()
			return nil, ErrUnavailable
		}
		counts[opID.Bytes] = c
	}
	countRows.Close()
	if countRows.Err() != nil {
		return nil, ErrUnavailable
	}
	groupRows, err := tx.Query(ctx, `WITH access_scope AS MATERIALIZED (
	SELECT fleet, group_id FROM public.access_rows($2::uuid, $3::uuid[], false, NULL::uuid[])
)
SELECT p.operation_id, p.group_id, p.revision, p.name_snapshot, p.membership_digest, p.membership_count
FROM operation_device_group_provenance AS p
WHERE p.operation_id = ANY($1::uuid[])
  AND EXISTS (SELECT 1 FROM access_scope sc WHERE sc.fleet OR sc.group_id = p.group_id)`, ids, userID, qualified)
	if err != nil {
		return nil, ErrUnavailable
	}
	groups := make(map[[16]byte]*operationsdb.GetOperationGroupProvenanceRow)
	for groupRows.Next() {
		var opID pgtype.UUID
		var g operationsdb.GetOperationGroupProvenanceRow
		if err := groupRows.Scan(&opID, &g.GroupID, &g.Revision, &g.NameSnapshot, &g.MembershipDigest, &g.MembershipCount); err != nil {
			groupRows.Close()
			return nil, ErrUnavailable
		}
		groups[opID.Bytes] = &g
	}
	groupRows.Close()
	if groupRows.Err() != nil {
		return nil, ErrUnavailable
	}
	childRows, err := queries.ListOperationCampaignChildren(ctx, ids)
	if err != nil {
		return nil, ErrUnavailable
	}
	children := make(map[[16]byte]*operationsdb.GetOperationCampaignChildRow, len(childRows))
	for _, row := range childRows {
		children[row.OperationID.Bytes] = &operationsdb.GetOperationCampaignChildRow{CampaignID: row.CampaignID, StageNumber: row.StageNumber, BatchNumber: row.BatchNumber}
	}
	for _, row := range rows {
		id := row.ID.Bytes
		view, err := operationView(row.ExpiresAt, row.RequestJson, counts[id], groups[id], children[id], true)
		if err != nil {
			return nil, err
		}
		views = append(views, view)
	}
	return views, nil
}

// operationView checks and projects one operation's stored rows. When filtered
// is true, counts reflect only the caller's permitted targets.
func operationView(expiresAt pgtype.Timestamptz, requestJSON []byte, counts operationsdb.GetOperationTargetCountsRow, group *operationsdb.GetOperationGroupProvenanceRow, child *operationsdb.GetOperationCampaignChildRow, filtered bool) (OperationView, error) {
	var result OperationView
	var err error
	if !expiresAt.Valid || expiresAt.Time.IsZero() {
		return OperationView{}, ErrUnavailable
	}
	result.ExpiresAt = expiresAt.Time.UTC()
	result.Request, err = protocol.DecodeOperationRequestV1(requestJSON)
	if err != nil {
		return OperationView{}, ErrUnavailable
	}
	result.Counts = TargetCounts{
		Queued: counts.Queued, Offered: counts.Offered, Acknowledged: counts.Acknowledged, Running: counts.Running,
		Succeeded: counts.Succeeded, Failed: counts.Failed, Cancelled: counts.Cancelled, Expired: counts.Expired,
		AuthorityRevoked: counts.TargetAuthorityRevoked,
	}
	if group != nil {
		targetCount := counts.Queued + counts.Offered + counts.Acknowledged + counts.Running + counts.Succeeded + counts.Failed + counts.Cancelled + counts.Expired + counts.TargetAuthorityRevoked
		countInvalid := group.MembershipCount != targetCount
		if filtered {
			countInvalid = targetCount <= 0 || targetCount > group.MembershipCount
		}
		if !group.GroupID.Valid || group.Revision <= 0 || group.NameSnapshot == "" || len(group.MembershipDigest) != 32 || group.MembershipCount <= 0 || countInvalid {
			return OperationView{}, ErrUnavailable
		}
		result.Group = &GroupProvenance{
			GroupID: uuid.UUID(group.GroupID.Bytes).String(), Revision: uint64(group.Revision),
			Name: group.NameSnapshot, MembershipDigest: encodeDigest(group.MembershipDigest),
		}
	}
	if child != nil {
		if !child.CampaignID.Valid || child.StageNumber <= 0 || child.BatchNumber <= 0 {
			return OperationView{}, ErrUnavailable
		}
		campaignID, err := canonicalUUID(uuid.UUID(child.CampaignID.Bytes).String())
		if err != nil {
			return OperationView{}, ErrUnavailable
		}
		result.Campaign = &CampaignChild{
			CampaignID:  campaignID.String(),
			StageNumber: uint64(child.StageNumber),
			BatchNumber: uint64(child.BatchNumber),
		}
	}
	return result, nil
}

func loadOperationView(ctx context.Context, queries *operationsdb.Queries, operationID uuid.UUID, search string) (OperationView, error) {
	if queries == nil {
		return OperationView{}, ErrUnavailable
	}
	operation, err := queries.GetOperation(ctx, pgconv.UUID(operationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return OperationView{}, ErrNotFound
	}
	if err != nil {
		return OperationView{}, ErrUnavailable
	}
	counts, err := queries.GetOperationTargetCounts(ctx, pgconv.UUID(operationID))
	if err != nil {
		return OperationView{}, ErrUnavailable
	}
	var group *operationsdb.GetOperationGroupProvenanceRow
	groupRow, err := queries.GetOperationGroupProvenance(ctx, pgconv.UUID(operationID))
	if err == nil {
		group = &groupRow
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return OperationView{}, ErrUnavailable
	}
	var child *operationsdb.GetOperationCampaignChildRow
	childRow, err := queries.GetOperationCampaignChild(ctx, pgconv.UUID(operationID))
	if err == nil {
		child = &childRow
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return OperationView{}, ErrUnavailable
	}
	result, err := operationView(operation.ExpiresAt, operation.RequestJson, counts, group, child, false)
	if err != nil {
		return OperationView{}, err
	}
	// A whole UUID can only match itself. Keep substring searches and cursor
	// checks in PageOperationTargets, and the aggregate counts operation-wide.
	params := operationsdb.ListOperationTargetsParams{OperationID: pgconv.UUID(operationID)}
	if id, err := canonicalUUID(strings.ToLower(search)); err == nil {
		params.EndpointID = pgconv.UUID(id)
	}
	rows, err := queries.ListOperationTargets(ctx, params)
	if err != nil {
		return OperationView{}, ErrUnavailable
	}
	for _, row := range rows {
		target, err := projectOperationTargetRow(operationID, row)
		if err != nil {
			return OperationView{}, err
		}
		result.Targets = append(result.Targets, target)
	}
	return result, nil
}

func loadScopedOperationView(ctx context.Context, tx pgx.Tx, queries *operationsdb.Queries, operationID uuid.UUID, search string, userID uuid.UUID, qualified []uuid.UUID) (OperationView, error) {
	if queries == nil || tx == nil {
		return OperationView{}, ErrUnavailable
	}
	operation, err := queries.GetOperation(ctx, pgconv.UUID(operationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return OperationView{}, ErrNotFound
	}
	if err != nil {
		return OperationView{}, ErrUnavailable
	}
	var counts operationsdb.GetOperationTargetCountsRow
	if err := tx.QueryRow(ctx, `WITH access_scope AS MATERIALIZED (
	SELECT fleet, group_id FROM public.access_rows($2::uuid, $3::uuid[], false, NULL::uuid[])
)
SELECT
    count(*) FILTER (WHERE target.state = 'queued')::bigint AS queued,
    count(*) FILTER (WHERE target.state = 'offered')::bigint AS offered,
    count(*) FILTER (WHERE target.state = 'acknowledged')::bigint AS acknowledged,
    count(*) FILTER (WHERE target.state = 'running')::bigint AS running,
    count(*) FILTER (WHERE target.state = 'succeeded')::bigint AS succeeded,
    count(*) FILTER (WHERE target.state = 'failed')::bigint AS failed,
    count(*) FILTER (WHERE target.state = 'cancelled')::bigint AS cancelled,
    count(*) FILTER (WHERE target.state = 'expired')::bigint AS expired,
    count(*) FILTER (WHERE target.state = 'target-authority-revoked')::bigint AS target_authority_revoked
FROM operation_targets AS target
WHERE target.operation_id = $1
  AND (EXISTS (SELECT 1 FROM access_scope WHERE fleet) OR EXISTS (
      SELECT 1 FROM access_scope sc
      JOIN device_groups g ON g.id = sc.group_id
      JOIN device_group_memberships m ON m.group_id = g.id AND m.revision = g.current_revision
      WHERE m.endpoint_id = target.endpoint_id
  ))`, operationID, userID, qualified).Scan(
		&counts.Queued, &counts.Offered, &counts.Acknowledged, &counts.Running,
		&counts.Succeeded, &counts.Failed, &counts.Cancelled, &counts.Expired, &counts.TargetAuthorityRevoked); err != nil {
		return OperationView{}, ErrUnavailable
	}
	visibleTotal := counts.Queued + counts.Offered + counts.Acknowledged + counts.Running +
		counts.Succeeded + counts.Failed + counts.Cancelled + counts.Expired + counts.TargetAuthorityRevoked
	if visibleTotal == 0 {
		return OperationView{}, ErrNotFound
	}
	var group *operationsdb.GetOperationGroupProvenanceRow
	groupRow, err := queries.GetOperationGroupProvenance(ctx, pgconv.UUID(operationID))
	if err == nil {
		group = &groupRow
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return OperationView{}, ErrUnavailable
	}
	var child *operationsdb.GetOperationCampaignChildRow
	childRow, err := queries.GetOperationCampaignChild(ctx, pgconv.UUID(operationID))
	if err == nil {
		child = &childRow
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return OperationView{}, ErrUnavailable
	}
	result, err := operationView(operation.ExpiresAt, operation.RequestJson, counts, group, child, true)
	if err != nil {
		return OperationView{}, err
	}
	var endpointFilter pgtype.UUID
	if id, err := canonicalUUID(strings.ToLower(search)); err == nil {
		endpointFilter = pgconv.UUID(id)
	}
	rows, err := tx.Query(ctx, `WITH access_scope AS MATERIALIZED (
	SELECT fleet, group_id FROM public.access_rows($3::uuid, $4::uuid[], false, NULL::uuid[])
)
SELECT target.endpoint_id, target.state, target.terminal_disposition,
       count(attempt.id)::bigint AS attempt_count,
       manifest.manifest_json, manifest.delivery_attempt_id,
       manifest.offer_digest, chunk.chunk_json
FROM operation_targets AS target
LEFT JOIN operation_delivery_attempts AS attempt
  ON (attempt.operation_id, attempt.endpoint_id) = (target.operation_id, target.endpoint_id)
LEFT JOIN operation_output_manifests AS manifest
  ON (manifest.operation_id, manifest.endpoint_id) = (target.operation_id, target.endpoint_id)
LEFT JOIN operation_output_chunks AS chunk
  ON (chunk.operation_id, chunk.endpoint_id, chunk.delivery_attempt_id, chunk.offer_digest) =
     (manifest.operation_id, manifest.endpoint_id, manifest.delivery_attempt_id, manifest.offer_digest)
 AND chunk.ordinal = 0
WHERE target.operation_id = $1
  AND ($2::uuid IS NULL OR target.endpoint_id = $2::uuid)
  AND (EXISTS (SELECT 1 FROM access_scope WHERE fleet) OR EXISTS (
      SELECT 1 FROM access_scope sc
      JOIN device_groups g ON g.id = sc.group_id
      JOIN device_group_memberships m ON m.group_id = g.id AND m.revision = g.current_revision
      WHERE m.endpoint_id = target.endpoint_id
  ))
GROUP BY target.endpoint_id, target.state, target.terminal_disposition,
         manifest.manifest_json, manifest.delivery_attempt_id,
         manifest.offer_digest, chunk.chunk_json
ORDER BY target.endpoint_id`, operationID, endpointFilter, userID, qualified)
	if err != nil {
		return OperationView{}, ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var row operationsdb.ListOperationTargetsRow
		if err := rows.Scan(&row.EndpointID, &row.State, &row.TerminalDisposition, &row.AttemptCount,
			&row.ManifestJson, &row.DeliveryAttemptID, &row.OfferDigest, &row.ChunkJson); err != nil {
			return OperationView{}, ErrUnavailable
		}
		target, err := projectOperationTargetRow(operationID, row)
		if err != nil {
			return OperationView{}, err
		}
		result.Targets = append(result.Targets, target)
	}
	if rows.Err() != nil {
		return OperationView{}, ErrUnavailable
	}
	return result, nil
}

func projectOperationTargetRow(operationID uuid.UUID, row operationsdb.ListOperationTargetsRow) (TargetView, error) {
	if !row.EndpointID.Valid {
		return TargetView{}, ErrUnavailable
	}
	var target TargetView
	target.EndpointID = uuid.UUID(row.EndpointID.Bytes).String()
	target.State = TargetState(row.State)
	target.AttemptCount = row.AttemptCount
	if row.TerminalDisposition.Valid {
		disposition := row.TerminalDisposition.String
		target.TerminalDisposition = &disposition
	}
	if len(row.ManifestJson) != 0 {
		manifest, err := protocol.DecodeOperationOutputManifestV1(row.ManifestJson)
		if err != nil {
			return TargetView{}, ErrUnavailable
		}
		target.Manifest = &manifest
		if !row.DeliveryAttemptID.Valid || len(row.OfferDigest) == 0 {
			return TargetView{}, ErrUnavailable
		}
		attemptID := uuid.UUID(row.DeliveryAttemptID.Bytes).String()
		offerDigest := encodeDigest(row.OfferDigest)
		chunks := []protocol.OperationOutputChunkV1{}
		if len(row.ChunkJson) != 0 {
			chunk, err := protocol.DecodeOperationOutputChunkV1(row.ChunkJson)
			if err != nil {
				return TargetView{}, ErrUnavailable
			}
			chunks = append(chunks, chunk)
		}
		if !protocol.VerifyOperationOutputManifestV1(manifest, chunks, operationID.String(), attemptID, offerDigest) {
			return TargetView{}, ErrUnavailable
		}
		if manifest.Disposition != "not-captured" {
			payload, err := base64.RawURLEncoding.DecodeString(chunks[0].Payload)
			if err != nil {
				return TargetView{}, ErrUnavailable
			}
			summary, err := protocol.DecodeOperationOutputSummaryV1(payload)
			if err != nil {
				return TargetView{}, ErrUnavailable
			}
			target.OutputSummary = &summary
		}
	}
	return target, nil
}
