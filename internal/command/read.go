package command

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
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
		result, err = loadOperationView(ctx, operationsdb.New(tx), operationID, input.Targets.Search)
		if err != nil {
			return err
		}
		if result.Group != nil {
			if result.Group.Skipped, err = targetplatform.SkippedInGroup(ctx, tx, result.Group.GroupID, result.Group.Revision); err != nil {
				return ErrUnavailable
			}
		}
		if err := PageOperationTargets(&result, input.Targets, input.PageItems); err != nil {
			return err
		}
		return loadTargetTransitionTimes(ctx, tx, operationID, result.Targets)
	})
	if err != nil {
		return OperationView{}, err
	}
	return result, nil
}

// Read timestamps and offer waits only for the returned page, in the same authorised snapshot.
// A replaced or reclaimed attempt must not lend its acknowledgement to a target.
func loadTargetTransitionTimes(ctx context.Context, tx pgx.Tx, operationID uuid.UUID, targets []TargetView) error {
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
		id := operationPGUUID(endpointID)
		endpointIDs = append(endpointIDs, id)
		byEndpoint[id] = &targets[i]
	}
	rows, err := tx.Query(ctx, `SELECT target.endpoint_id, target.created_at, acknowledgement.acknowledged_at, target.terminal_at,
		CASE WHEN target.state IN ('queued','offered','acknowledged') THEN target.offer_block_reason END
		FROM operation_targets AS target
		LEFT JOIN operation_acknowledgements AS acknowledgement
		  ON (acknowledgement.delivery_attempt_id, acknowledgement.operation_id, acknowledgement.endpoint_id) =
		     (target.current_delivery_attempt_id, target.operation_id, target.endpoint_id)
		WHERE target.operation_id=$1 AND target.endpoint_id=ANY($2::uuid[])`, operationPGUUID(operationID), endpointIDs)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var endpointID pgtype.UUID
		var queued, acknowledged, terminal pgtype.Timestamptz
		var block *string
		if err := rows.Scan(&endpointID, &queued, &acknowledged, &terminal, &block); err != nil {
			return ErrUnavailable
		}
		target := byEndpoint[endpointID]
		if target == nil {
			return ErrUnavailable
		}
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
		qualified, err := auth.QualifyForList(ctx, tx, accessActor, auth.CapabilityOperation("operations.list", authz.OperationsRead))
		if err != nil {
			return ErrForbidden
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
		rows, err := listOperationRows(ctx, queries, filter, query, cursor, int32(input.PageItems+1)) // #nosec G115 -- validOperationReadInput bounds PageItems below MaxInt32.
		if err != nil {
			return ErrUnavailable
		}
		more := uint64(len(rows)) > input.PageItems
		if more {
			rows = rows[:input.PageItems]
		}
		result.Operations, err = loadOperationPage(ctx, queries, rows)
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
		result.endpointID = operationPGUUID(endpointID)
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
	switch input.State {
	case "":
	case "active", "cancelled", "terminal":
		result.state = pgtype.Text{String: input.State, Valid: true}
	default:
		return operationListQueryFilter{}, ErrInvalid
	}
	return result, nil
}

type normalizedOperationListQuery struct {
	Search, State, EndpointID, From, To string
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
	return operationPGUUID(id)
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
		params.CursorOperationID = operationPGUUID(uuid.Nil)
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
		view, err := operationView(row.ExpiresAt, row.RequestJson, counts[id], groups[id], children[id])
		if err != nil {
			return nil, err
		}
		views = append(views, view)
	}
	return views, nil
}

// operationView checks and projects one operation's stored rows.
func operationView(expiresAt pgtype.Timestamptz, requestJSON []byte, counts operationsdb.GetOperationTargetCountsRow, group *operationsdb.GetOperationGroupProvenanceRow, child *operationsdb.GetOperationCampaignChildRow) (OperationView, error) {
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
		if !group.GroupID.Valid || group.Revision <= 0 || group.NameSnapshot == "" || len(group.MembershipDigest) != 32 || group.MembershipCount <= 0 || group.MembershipCount != targetCount {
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
	operation, err := queries.GetOperation(ctx, operationPGUUID(operationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return OperationView{}, ErrNotFound
	}
	if err != nil {
		return OperationView{}, ErrUnavailable
	}
	counts, err := queries.GetOperationTargetCounts(ctx, operationPGUUID(operationID))
	if err != nil {
		return OperationView{}, ErrUnavailable
	}
	var group *operationsdb.GetOperationGroupProvenanceRow
	groupRow, err := queries.GetOperationGroupProvenance(ctx, operationPGUUID(operationID))
	if err == nil {
		group = &groupRow
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return OperationView{}, ErrUnavailable
	}
	var child *operationsdb.GetOperationCampaignChildRow
	childRow, err := queries.GetOperationCampaignChild(ctx, operationPGUUID(operationID))
	if err == nil {
		child = &childRow
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return OperationView{}, ErrUnavailable
	}
	result, err := operationView(operation.ExpiresAt, operation.RequestJson, counts, group, child)
	if err != nil {
		return OperationView{}, err
	}
	// A whole UUID can only match itself. Keep substring searches and cursor
	// checks in PageOperationTargets, and the aggregate counts operation-wide.
	params := operationsdb.ListOperationTargetsParams{OperationID: operationPGUUID(operationID)}
	if id, err := canonicalUUID(strings.ToLower(search)); err == nil {
		params.EndpointID = operationPGUUID(id)
	}
	rows, err := queries.ListOperationTargets(ctx, params)
	if err != nil {
		return OperationView{}, ErrUnavailable
	}
	for _, row := range rows {
		if !row.EndpointID.Valid {
			return OperationView{}, ErrUnavailable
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
				return OperationView{}, ErrUnavailable
			}
			target.Manifest = &manifest
			if !row.DeliveryAttemptID.Valid || len(row.OfferDigest) == 0 {
				return OperationView{}, ErrUnavailable
			}
			attemptID := uuid.UUID(row.DeliveryAttemptID.Bytes).String()
			offerDigest := encodeDigest(row.OfferDigest)
			chunks := []protocol.OperationOutputChunkV1{}
			if len(row.ChunkJson) != 0 {
				chunk, err := protocol.DecodeOperationOutputChunkV1(row.ChunkJson)
				if err != nil {
					return OperationView{}, ErrUnavailable
				}
				chunks = append(chunks, chunk)
			}
			if !protocol.VerifyOperationOutputManifestV1(manifest, chunks, operationID.String(), attemptID, offerDigest) {
				return OperationView{}, ErrUnavailable
			}
			if manifest.Disposition != "not-captured" {
				payload, err := base64.RawURLEncoding.DecodeString(chunks[0].Payload)
				if err != nil {
					return OperationView{}, ErrUnavailable
				}
				summary, err := protocol.DecodeOperationOutputSummaryV1(payload)
				if err != nil {
					return OperationView{}, ErrUnavailable
				}
				target.OutputSummary = &summary
			}
		}
		result.Targets = append(result.Targets, target)
	}
	return result, nil
}

func operationPGUUID(value uuid.UUID) pgtype.UUID {
	return pgtype.UUID{Bytes: value, Valid: true}
}
