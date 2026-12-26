package schedule

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type listCursor struct {
	Search    string        `json:"search"`
	State     string        `json:"state"`
	Sort      ListSort      `json:"sort"`
	Direction SortDirection `json:"direction"`
	Time      *time.Time    `json:"time,omitempty"`
	Text      *string       `json:"text,omitempty"`
	ID        string        `json:"id"`
}

func (service *Service) Read(ctx context.Context, session auth.Session, scheduleID string) (Schedule, error) {
	if service == nil || ctx == nil {
		return Schedule{}, ErrInvalid
	}
	id, err := canonicalUUID(scheduleID)
	if err != nil {
		return Schedule{}, ErrNotFound
	}
	var result Schedule
	err = storepkg.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireRead(ctx, tx, session, now); err != nil {
			return err
		}
		accessActor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.OperationsRead, auth.LockNone)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		qualified, err := auth.QualifyForList(ctx, tx, accessActor, auth.OperationFor("operation-schedules.read", authz.OperationsRead))
		if err != nil {
			return ErrForbidden
		}
		restricted, err := auth.AccessRestricted(ctx, tx, accessActor, qualified)
		if err != nil {
			return ErrUnavailable
		}
		result, err = loadScheduleWithSkips(ctx, tx, id, targetplatform.VisibleGroupSkips(accessActor.Principal.UserID, qualified))
		if err != nil {
			return err
		}
		if restricted {
			return filterScheduleView(ctx, tx, id, &result, accessActor.Principal.UserID, qualified)
		}
		return nil
	})
	if err != nil {
		return Schedule{}, err
	}
	return result, nil
}

func (service *Service) List(ctx context.Context, input ListInput) (Page, error) {
	if service == nil || ctx == nil || !validSearch(input.Search, service.limits.CursorUTF8Bytes) || !validScheduleState(input.State) {
		return Page{}, ErrInvalid
	}
	sortKey, direction, err := normalizeListOrder(input.Sort, input.Direction)
	if err != nil {
		return Page{}, err
	}
	cursor, err := service.decodeListCursor(input.Cursor, input.Search, input.State, sortKey, direction)
	if err != nil {
		return Page{}, err
	}
	result := Page{Items: []ScheduleSummary{}}
	err = storepkg.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireRead(ctx, tx, input.Session, now); err != nil {
			return err
		}
		accessActor, err := auth.ResolveActorForSession(ctx, tx, input.Session, now, authz.OperationsRead, auth.LockNone)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		qualified, err := auth.QualifyForList(ctx, tx, accessActor, auth.OperationFor("operation-schedules.list", authz.OperationsRead))
		if err != nil {
			return ErrForbidden
		}
		restricted, err := auth.AccessRestricted(ctx, tx, accessActor, qualified)
		if err != nil {
			return ErrUnavailable
		}
		if restricted {
			result.Items, err = service.listScopedSummaries(ctx, tx, input.Search, input.State, sortKey, direction, cursor, accessActor.Principal.UserID, qualified)
		} else {
			result.Items, err = service.listSummaries(ctx, tx, input.Search, input.State, sortKey, direction, cursor)
		}
		return err
	})
	if err != nil {
		return Page{}, err
	}
	if err := service.boundListPage(&result, input.Search, input.State, sortKey, direction); err != nil {
		return Page{}, err
	}
	return result, nil
}

func (service *Service) boundListPage(result *Page, search, state string, sortKey ListSort, direction SortDirection) error {
	if service == nil || result == nil {
		return ErrUnavailable
	}
	sourceRows := len(result.Items)
	hasMore := uint64(sourceRows) > service.limits.PageItems
	if hasMore {
		result.Items = result.Items[:service.limits.PageItems]
	}
	for {
		result.NextCursor = nil
		if hasMore {
			if len(result.Items) == 0 {
				return ErrUnavailable
			}
			next, err := service.encodeListCursor(search, state, sortKey, direction, result.Items[len(result.Items)-1])
			if err != nil {
				return err
			}
			result.NextCursor = &next
		}
		encoded, err := json.Marshal(result)
		if err != nil {
			return ErrUnavailable
		}
		if uint64(len(encoded)) <= service.limits.ResponseBytes {
			return nil
		}
		if len(result.Items) == 0 {
			return ErrUnavailable
		}
		result.Items = result.Items[:len(result.Items)-1]
		hasMore = sourceRows > 0
	}
}

func requireRead(ctx context.Context, tx pgx.Tx, actor auth.Session, now time.Time) error {
	if err := auth.RequireActorCapabilityRead(ctx, tx, actor, now, authz.OperationsRead); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return ErrUnavailable
	}
	return nil
}

func validSearch(value string, maximum uint64) bool {
	return utf8.ValidString(value) && !strings.ContainsRune(value, '\x00') && uint64(len(value)) <= maximum
}

func validScheduleState(value string) bool {
	switch value {
	case "", "pending", "materialized", "failed", "cancelled", "expired":
		return true
	default:
		return false
	}
}

func normalizeListOrder(sortKey ListSort, direction SortDirection) (ListSort, SortDirection, error) {
	if sortKey == "" {
		sortKey = ListSortCreatedAt
	}
	if direction == "" {
		direction = SortDescending
	}
	switch sortKey {
	case ListSortNotBefore, ListSortCreatedAt, ListSortPackageIdentity, ListSortState:
	default:
		return "", "", ErrInvalid
	}
	if direction != SortAscending && direction != SortDescending {
		return "", "", ErrInvalid
	}
	return sortKey, direction, nil
}

func (service *Service) listSummaries(ctx context.Context, tx pgx.Tx, search, state string, sortKey ListSort, direction SortDirection, cursor *listCursor) ([]ScheduleSummary, error) {
	expression := map[ListSort]string{
		ListSortNotBefore:       "schedule.not_before",
		ListSortCreatedAt:       "schedule.created_at",
		ListSortPackageIdentity: "schedule.package_identity",
		ListSortState:           "schedule.state",
	}[sortKey]
	order := "ASC"
	comparison := ">"
	if direction == SortDescending {
		order = "DESC"
		comparison = "<"
	}
	statement := `SELECT schedule.id,schedule.creator_user_id,schedule.command_kind,schedule.package_kind,
		schedule.package_identity,schedule.cask_upgrade_policy,schedule.not_before,schedule.not_after,schedule.state,schedule.operation_id,schedule.campaign_id,
		schedule.terminal_reason,schedule.created_at,schedule.terminal_at,
		(SELECT count(*) FROM operation_schedule_targets AS target WHERE target.schedule_id=schedule.id),
		provenance.group_id,provenance.revision,provenance.name_snapshot,provenance.membership_digest,
		maintenance_state.window_id,maintenance_window.name,maintenance_state.deferred_until,maintenance_state.reason
		FROM operation_schedules AS schedule
		LEFT JOIN operation_schedule_group_provenance AS provenance ON provenance.schedule_id=schedule.id
		LEFT JOIN operation_schedule_maintenance_state AS maintenance_state ON maintenance_state.schedule_id=schedule.id
		LEFT JOIN maintenance_windows AS maintenance_window ON maintenance_window.id=maintenance_state.window_id
		WHERE (position(lower($1) in lower(schedule.package_identity)) > 0
		       OR position(lower($1) in lower(coalesce(provenance.name_snapshot,''))) > 0)
		  AND ($2='' OR schedule.state=$2)`
	arguments := []any{search, state}
	if cursor != nil {
		var coordinate any
		if cursor.Time != nil {
			coordinate = *cursor.Time
		} else {
			coordinate = *cursor.Text
		}
		statement += fmt.Sprintf(" AND (%s,schedule.id) %s ($3,$4::uuid)", expression, comparison)
		arguments = append(arguments, coordinate, cursor.ID)
	}
	statement += fmt.Sprintf(" ORDER BY %s %s,schedule.id %s LIMIT $%d", expression, order, order, len(arguments)+1)
	arguments = append(arguments, service.limits.PageItems+1)
	rows, err := tx.Query(ctx, statement, arguments...)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	items := make([]ScheduleSummary, 0, service.limits.PageItems+1)
	for rows.Next() {
		item, err := scanSummary(rows, service.limits.MaximumTargets)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	for index := range items {
		if group := items[index].Group; group != nil {
			if group.Skipped, err = targetplatform.SkippedInGroup(ctx, tx, group.GroupID, group.Revision); err != nil {
				return nil, ErrUnavailable
			}
		}
	}
	return items, nil
}

func (service *Service) listScopedSummaries(ctx context.Context, tx pgx.Tx, search, state string, sortKey ListSort, direction SortDirection, cursor *listCursor, userID uuid.UUID, qualified []uuid.UUID) ([]ScheduleSummary, error) {
	expression := map[ListSort]string{
		ListSortNotBefore:       "schedule.not_before",
		ListSortCreatedAt:       "schedule.created_at",
		ListSortPackageIdentity: "schedule.package_identity",
		ListSortState:           "schedule.state",
	}[sortKey]
	order := "ASC"
	comparison := ">"
	if direction == SortDescending {
		order = "DESC"
		comparison = "<"
	}
	const visibleTargetPred = `EXISTS (
		SELECT 1 FROM access_scope sc
		WHERE sc.fleet OR EXISTS (
			SELECT 1 FROM device_groups g
			JOIN device_group_memberships m ON m.group_id = g.id AND m.revision = g.current_revision
			WHERE g.id = sc.group_id AND m.endpoint_id = target.endpoint_id
		)
	)`
	const visibleGroupPred = `EXISTS (SELECT 1 FROM access_scope sc WHERE sc.fleet OR sc.group_id = provenance.group_id)`
	statement := `WITH access_scope AS MATERIALIZED (
	SELECT fleet, group_id FROM public.access_rows($3::uuid, $4::uuid[], false, NULL::uuid[])
)
SELECT schedule.id,schedule.creator_user_id,schedule.command_kind,schedule.package_kind,
		schedule.package_identity,schedule.cask_upgrade_policy,schedule.not_before,schedule.not_after,schedule.state,schedule.operation_id,schedule.campaign_id,
		schedule.terminal_reason,schedule.created_at,schedule.terminal_at,
		(SELECT count(*) FROM operation_schedule_targets AS target WHERE target.schedule_id=schedule.id AND ` + visibleTargetPred + `),
		CASE WHEN ` + visibleGroupPred + ` THEN provenance.group_id END,
		CASE WHEN ` + visibleGroupPred + ` THEN provenance.revision END,
		CASE WHEN ` + visibleGroupPred + ` THEN provenance.name_snapshot END,
		CASE WHEN ` + visibleGroupPred + ` THEN provenance.membership_digest END,
		maintenance_state.window_id,maintenance_window.name,maintenance_state.deferred_until,maintenance_state.reason
		FROM operation_schedules AS schedule
		LEFT JOIN operation_schedule_group_provenance AS provenance ON provenance.schedule_id=schedule.id
		LEFT JOIN operation_schedule_maintenance_state AS maintenance_state ON maintenance_state.schedule_id=schedule.id
		LEFT JOIN maintenance_windows AS maintenance_window ON maintenance_window.id=maintenance_state.window_id
		WHERE EXISTS (SELECT 1 FROM operation_schedule_targets AS target WHERE target.schedule_id=schedule.id AND ` + visibleTargetPred + `)
		  AND (position(lower($1) in lower(schedule.package_identity)) > 0
		       OR (` + visibleGroupPred + ` AND position(lower($1) in lower(coalesce(provenance.name_snapshot,''))) > 0))
		  AND ($2='' OR schedule.state=$2)`
	arguments := []any{search, state, userID, qualified}
	if cursor != nil {
		var coordinate any
		if cursor.Time != nil {
			coordinate = *cursor.Time
		} else {
			coordinate = *cursor.Text
		}
		statement += fmt.Sprintf(" AND (%s,schedule.id) %s ($5,$6::uuid)", expression, comparison)
		arguments = append(arguments, coordinate, cursor.ID)
	}
	statement += fmt.Sprintf(" ORDER BY %s %s,schedule.id %s LIMIT $%d", expression, order, order, len(arguments)+1)
	arguments = append(arguments, service.limits.PageItems+1)
	rows, err := tx.Query(ctx, statement, arguments...)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	items := make([]ScheduleSummary, 0, service.limits.PageItems+1)
	for rows.Next() {
		item, err := scanSummary(rows, service.limits.MaximumTargets)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	skips := targetplatform.VisibleGroupSkips(userID, qualified)
	for index := range items {
		if group := items[index].Group; group != nil {
			if group.Skipped, err = skips(ctx, tx, group.GroupID, group.Revision); err != nil {
				return nil, ErrUnavailable
			}
		}
	}
	return items, nil
}

func filterScheduleView(ctx context.Context, tx pgx.Tx, scheduleID uuid.UUID, view *Schedule, userID uuid.UUID, qualified []uuid.UUID) error {
	rows, err := tx.Query(ctx, `WITH access_scope AS MATERIALIZED (
	SELECT fleet, group_id FROM public.access_rows($2::uuid, $3::uuid[], false, NULL::uuid[])
)
SELECT t.endpoint_id::text
FROM operation_schedule_targets t
WHERE t.schedule_id = $1
  AND (EXISTS (SELECT 1 FROM access_scope WHERE fleet) OR EXISTS (
	SELECT 1 FROM access_scope sc
	JOIN device_groups g ON g.id = sc.group_id
	JOIN device_group_memberships m ON m.group_id = g.id AND m.revision = g.current_revision
	WHERE m.endpoint_id = t.endpoint_id
  ))
ORDER BY t.endpoint_id`, scheduleID, userID, qualified)
	if err != nil {
		return ErrUnavailable
	}
	permitted, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return ErrUnavailable
	}
	if len(permitted) == 0 {
		return ErrNotFound
	}
	view.EndpointIDs = permitted
	if view.Group != nil {
		groupID, err := canonicalUUID(view.Group.GroupID)
		if err != nil {
			view.Group = nil
		} else {
			var groupVisible bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM public.access_rows($1::uuid, $2::uuid[], false, NULL::uuid[]) a WHERE a.fleet OR a.group_id = $3)`,
				userID, qualified, groupID).Scan(&groupVisible); err != nil {
				return ErrUnavailable
			}
			if !groupVisible {
				view.Group = nil
			}
		}
	}
	return nil
}

func scanSummary(row pgx.Row, maximumTargets uint64) (ScheduleSummary, error) {
	var result ScheduleSummary
	var operationID, campaignID, groupID *uuid.UUID
	var policyText *string
	var terminalAt *time.Time
	var targetCount int64
	var groupRevision *int64
	var groupName *string
	var groupDigest []byte
	var deferredWindowID *uuid.UUID
	var deferredUntil *time.Time
	if err := row.Scan(&result.ID, &result.CreatorUserID, &result.Operation, &result.PackageKind,
		&result.PackageIdentity, &policyText, &result.NotBefore, &result.NotAfter, &result.State, &operationID, &campaignID,
		&result.TerminalReason, &result.CreatedAt, &terminalAt, &targetCount,
		&groupID, &groupRevision, &groupName, &groupDigest,
		&deferredWindowID, &result.DeferredByWindowName, &deferredUntil, &result.DeferralReason); err != nil {
		return ScheduleSummary{}, ErrUnavailable
	}
	operation, _, err := storedTarget(result.Operation, result.PackageKind, result.PackageIdentity)
	if err != nil {
		return ScheduleSummary{}, ErrUnavailable
	}
	result.CaskUpgradePolicy, err = parseCaskUpgradePolicy(policyText)
	if err != nil || !validScheduleOperation(operation, protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1(result.PackageKind), Identity: result.PackageIdentity}, result.CaskUpgradePolicy) || targetCount < 0 || (targetCount == 0 && result.State == "pending") || uint64(targetCount) > maximumTargets {
		return ScheduleSummary{}, ErrUnavailable
	}
	result.Operation = string(operation)
	result.TargetCount = uint64(targetCount)
	result.NotBefore = result.NotBefore.UTC()
	result.NotAfter = result.NotAfter.UTC()
	result.CreatedAt = result.CreatedAt.UTC()
	if operationID != nil {
		value := operationID.String()
		result.OperationID = &value
	}
	if campaignID != nil {
		value := campaignID.String()
		result.CampaignID = &value
	}
	if terminalAt != nil {
		value := terminalAt.UTC()
		result.TerminalAt = &value
	}
	if deferredWindowID != nil {
		value := deferredWindowID.String()
		result.DeferredByWindowID = &value
	}
	if deferredUntil != nil {
		value := deferredUntil.UTC()
		result.DeferredUntil = &value
	}
	if groupID != nil || groupRevision != nil || groupName != nil || groupDigest != nil {
		if groupID == nil || groupRevision == nil || groupName == nil || *groupRevision <= 0 || len(groupDigest) != sha256.Size {
			return ScheduleSummary{}, ErrUnavailable
		}
		result.Group = &GroupProvenance{GroupID: groupID.String(), Revision: uint64(*groupRevision), Name: *groupName, MembershipDigest: base64.RawURLEncoding.EncodeToString(groupDigest)}
	}
	return result, nil
}

func (service *Service) decodeListCursor(encoded, search, state string, sortKey ListSort, direction SortDirection) (*listCursor, error) {
	if encoded == "" {
		return nil, nil
	}
	if !validSearch(encoded, service.limits.CursorUTF8Bytes) {
		return nil, ErrInvalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != encoded {
		return nil, ErrInvalid
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	var cursor listCursor
	if err := decoder.Decode(&cursor); err != nil {
		return nil, ErrInvalid
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, ErrInvalid
	}
	if cursor.Search != search || cursor.State != state || cursor.Sort != sortKey || cursor.Direction != direction {
		return nil, ErrInvalid
	}
	if _, err := canonicalUUID(cursor.ID); err != nil {
		return nil, ErrInvalid
	}
	switch sortKey {
	case ListSortNotBefore, ListSortCreatedAt:
		if cursor.Time == nil || cursor.Time.IsZero() || !isUTC(*cursor.Time) || cursor.Text != nil {
			return nil, ErrInvalid
		}
	case ListSortPackageIdentity, ListSortState:
		if cursor.Text == nil || *cursor.Text == "" || cursor.Time != nil {
			return nil, ErrInvalid
		}
	}
	return &cursor, nil
}

func (service *Service) encodeListCursor(search, state string, sortKey ListSort, direction SortDirection, last ScheduleSummary) (string, error) {
	cursor := listCursor{Search: search, State: state, Sort: sortKey, Direction: direction, ID: last.ID}
	switch sortKey {
	case ListSortNotBefore:
		value := last.NotBefore.UTC()
		cursor.Time = &value
	case ListSortCreatedAt:
		value := last.CreatedAt.UTC()
		cursor.Time = &value
	case ListSortPackageIdentity:
		value := last.PackageIdentity
		cursor.Text = &value
	case ListSortState:
		value := last.State
		cursor.Text = &value
	default:
		return "", ErrInvalid
	}
	raw, err := json.Marshal(cursor)
	if err != nil {
		return "", ErrUnavailable
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	if uint64(len(encoded)) > service.limits.CursorUTF8Bytes {
		return "", ErrUnavailable
	}
	return encoded, nil
}
