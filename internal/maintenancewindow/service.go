package maintenancewindow

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrInvalid     = errors.New("maintenance window input is invalid")
	ErrForbidden   = errors.New("maintenance window authority is unavailable")
	ErrNotFound    = errors.New("maintenance window is unavailable")
	ErrConflict    = errors.New("maintenance window conflicts")
	ErrUnavailable = errors.New("maintenance window service is unavailable")
)

const OverrideConfirmation = "OVERRIDE MAINTENANCE WINDOW"

type Scope struct {
	FleetWide bool     `json:"fleetWide"`
	GroupIDs  []string `json:"groupIds"`
}

type CreateInput struct {
	Session auth.Session
	Window  Window
	Scope   Scope
}

type Record struct {
	Window
	Scope     Scope     `json:"scope"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

type SubjectDecision struct {
	Decision
	SubjectID string
}

type Service struct{ pool *pgxpool.Pool }

func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool} }

func (service *Service) Create(ctx context.Context, input CreateInput) (Record, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return Record{}, ErrInvalid
	}
	window, err := canonicalWindow(input.Window)
	if err != nil {
		return Record{}, err
	}
	groups, err := canonicalGroupIDs(input.Scope.GroupIDs)
	if err != nil || input.Scope.FleetWide == (len(groups) > 0) {
		return Record{}, ErrInvalid
	}
	if groups == nil {
		groups = []string{}
	}
	actor, err := canonicalUUID(input.Session.UserID)
	if err != nil {
		return Record{}, ErrForbidden
	}
	windowID := uuid.New()
	result := Record{Window: window, Scope: Scope{FleetWide: input.Scope.FleetWide, GroupIDs: groups}, Enabled: true}
	result.ID = windowID.String()
	err = storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireWindowWrite(ctx, tx, input.Session, now); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO maintenance_windows
			(id,name,kind,time_basis,fixed_timezone,fixed_start,fixed_end,local_start,local_end,weekdays,start_minute,end_minute,created_by_user_id,created_at,updated_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$14)`,
			windowID, window.Name, window.Kind, window.TimeBasis, nullableString(window.FixedTimezone), nullableTime(window.FixedStart), nullableTime(window.FixedEnd), nullableWallTime(window.LocalStart), nullableWallTime(window.LocalEnd), nullableMask(window), nullableMinute(window.StartMinute, window.Kind), nullableMinute(window.EndMinute, window.Kind), actor, now)
		if err != nil {
			return ErrConflict
		}
		if input.Scope.FleetWide {
			if _, err = tx.Exec(ctx, `INSERT INTO maintenance_window_scopes(id,window_id,scope_kind) VALUES($1,$2,'fleet')`, uuid.New(), windowID); err != nil {
				return ErrUnavailable
			}
		} else {
			for _, groupID := range groups {
				var exists bool
				if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM device_groups WHERE id=$1)`, groupID).Scan(&exists); err != nil {
					return ErrUnavailable
				}
				if !exists {
					return ErrConflict
				}
				if _, err = tx.Exec(ctx, `INSERT INTO maintenance_window_scopes(id,window_id,scope_kind,group_id) VALUES($1,$2,'group',$3)`, uuid.New(), windowID, groupID); err != nil {
					return ErrUnavailable
				}
			}
		}
		if _, err = tx.Exec(ctx, `INSERT INTO maintenance_window_audit(id,actor_user_id,action,window_id,subject,occurred_at) VALUES($1,$2,'created',$3,$4,$5)`, uuid.New(), actor, windowID, window.Name, now); err != nil {
			return ErrUnavailable
		}
		if err := auth.RecordAgentResource(ctx, tx, windowID.String()); err != nil {
			return ErrUnavailable
		}
		result.CreatedAt, result.UpdatedAt = now.UTC(), now.UTC()
		return nil
	})
	if err != nil {
		return Record{}, err
	}
	return result, nil
}

// List returns enabled and disabled windows in stable newest-first order.
func (service *Service) List(ctx context.Context, sessionValue auth.Session) ([]Record, error) {
	return service.list(ctx, sessionValue, "")
}

func (service *Service) Read(ctx context.Context, sessionValue auth.Session, windowID string) (Record, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return Record{}, ErrInvalid
	}
	actor, session, err := canonicalSession(sessionValue)
	if err != nil {
		return Record{}, ErrForbidden
	}
	id, err := canonicalUUID(windowID)
	if err != nil {
		return Record{}, ErrNotFound
	}
	var result Record
	err = storepkg.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireCapabilityRead(ctx, tx, actor, session, now); err != nil {
			return err
		}
		result, err = loadRecord(ctx, tx, id)
		return err
	})
	if err != nil {
		return Record{}, err
	}
	return result, nil
}

func (service *Service) list(ctx context.Context, sessionValue auth.Session, onlyID string) ([]Record, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return nil, ErrInvalid
	}
	var result []Record
	err := storepkg.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, sessionValue, now, authz.OperationsRead); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		query := `SELECT id,name,kind,time_basis,fixed_timezone,fixed_start,fixed_end,local_start,local_end,weekdays,start_minute,end_minute,enabled,created_at,updated_at FROM maintenance_windows`
		args := []any{}
		if onlyID != "" {
			query += ` WHERE id=$1`
			args = append(args, onlyID)
		}
		query += ` ORDER BY created_at DESC,id DESC`
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return ErrUnavailable
		}
		records := []Record{}
		for rows.Next() {
			var record Record
			if err := scanRecord(rows, &record); err != nil {
				rows.Close()
				return err
			}
			records = append(records, record)
		}
		rowErr := rows.Err()
		rows.Close()
		if rowErr != nil {
			return ErrUnavailable
		}
		for index := range records {
			records[index].Scope, err = loadScope(ctx, tx, records[index].ID)
			if err != nil {
				return err
			}
		}
		result = records
		if onlyID != "" && len(result) == 0 {
			return ErrNotFound
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if result == nil {
		result = []Record{}
	}
	return result, nil
}

// Delete removes a window and leaves an immutable audit record behind.
func (service *Service) Delete(ctx context.Context, sessionValue auth.Session, windowID string) error {
	if service == nil || service.pool == nil || ctx == nil {
		return ErrInvalid
	}
	actor, err := canonicalUUID(sessionValue.UserID)
	if err != nil {
		return ErrForbidden
	}
	id, err := canonicalUUID(windowID)
	if err != nil {
		return ErrNotFound
	}
	return storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireWindowWrite(ctx, tx, sessionValue, now); err != nil {
			return err
		}
		var name string
		if err := tx.QueryRow(ctx, `SELECT name FROM maintenance_windows WHERE id=$1 FOR UPDATE`, id).Scan(&name); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO maintenance_window_audit(id,actor_user_id,action,window_id,subject,occurred_at) VALUES($1,$2,'deleted',$3,$4,$5)`, uuid.New(), actor, id, name, now); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `DELETE FROM maintenance_windows WHERE id=$1`, id); err != nil {
			return ErrUnavailable
		}
		if err := auth.RecordAgentResource(ctx, tx, id.String()); err != nil {
			return ErrUnavailable
		}
		return nil
	})
}

// SetEnabled changes admission without deleting the named policy and records
// each state change in the same transaction.
func (service *Service) SetEnabled(ctx context.Context, sessionValue auth.Session, windowID string, enabled bool) (Record, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return Record{}, ErrInvalid
	}
	actor, err := canonicalUUID(sessionValue.UserID)
	if err != nil {
		return Record{}, ErrForbidden
	}
	id, err := canonicalUUID(windowID)
	if err != nil {
		return Record{}, ErrNotFound
	}
	var result Record
	err = storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireWindowWrite(ctx, tx, sessionValue, now); err != nil {
			return err
		}
		var current bool
		var name string
		if err := tx.QueryRow(ctx, `SELECT enabled,name FROM maintenance_windows WHERE id=$1 FOR UPDATE`, id).Scan(&current, &name); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return ErrUnavailable
		}
		if current != enabled {
			changedAt, err := storepkg.DatabaseNow(ctx, tx)
			if err != nil {
				return ErrUnavailable
			}
			if _, err := tx.Exec(ctx, `UPDATE maintenance_windows SET enabled=$2,updated_at=$3 WHERE id=$1`, id, enabled, changedAt); err != nil {
				return ErrUnavailable
			}
			action := "disabled"
			if enabled {
				action = "enabled"
			}
			if _, err := tx.Exec(ctx, `INSERT INTO maintenance_window_audit(id,actor_user_id,action,window_id,subject,occurred_at) VALUES($1,$2,$3,$4,$5,$6)`, uuid.New(), actor, action, id, name, changedAt); err != nil {
				return ErrUnavailable
			}
		}
		if err := auth.RecordAgentResource(ctx, tx, id.String()); err != nil {
			return ErrUnavailable
		}
		result, err = loadRecord(ctx, tx, id)
		return err
	})
	if err != nil {
		return Record{}, err
	}
	return result, nil
}

// OverrideSchedule records the explicit emergency confirmation in the same
// transaction as its audit evidence. It does not itself dispatch work.
func (service *Service) OverrideSchedule(ctx context.Context, sessionValue auth.Session, scheduleID, confirmation, reason string) error {
	if service == nil || service.pool == nil || ctx == nil || confirmation != OverrideConfirmation || !validText(reason, 500) {
		return ErrInvalid
	}
	actor, err := canonicalUUID(sessionValue.UserID)
	if err != nil {
		return ErrForbidden
	}
	schedule, err := canonicalUUID(scheduleID)
	if err != nil {
		return ErrNotFound
	}
	return storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return ErrUnavailable
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireWindowWrite(ctx, tx, sessionValue, now); err != nil {
			return err
		}
		accessActor, err := auth.ResolveActorForSession(ctx, tx, sessionValue, now, authz.OperationsCreate, auth.LockNone)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		var state string
		if err = tx.QueryRow(ctx, `SELECT state FROM operation_schedules WHERE id=$1 FOR UPDATE`, schedule).Scan(&state); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return ErrUnavailable
		}
		targetRows, err := tx.Query(ctx, `SELECT endpoint_id FROM operation_schedule_targets WHERE schedule_id=$1 ORDER BY endpoint_id`, schedule)
		if err != nil {
			return ErrUnavailable
		}
		endpoints, err := pgx.CollectRows(targetRows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return ErrUnavailable
		}
		if len(endpoints) > 0 {
			targets := make([]devicescope.Target, len(endpoints))
			for i, id := range endpoints {
				targets[i] = devicescope.Target{Kind: devicescope.TargetEndpoint, ID: id}
			}
			decision, err := auth.Decide(ctx, tx, accessActor, auth.OperationFor("operation-schedules.maintenance-override", authz.OperationsCreate), targets...)
			if err != nil {
				return ErrUnavailable
			}
			if decision.Result != auth.Permit {
				anyVisible, err := auth.AnyReadableTargets(ctx, tx, accessActor, targets...)
				if err != nil {
					return ErrUnavailable
				}
				if !anyVisible {
					return ErrNotFound
				}
				return ErrForbidden
			}
		}
		if state != "pending" {
			return ErrConflict
		}
		trimmedReason := strings.TrimSpace(reason)
		var priorConfirmation, priorReason string
		err = tx.QueryRow(ctx, `SELECT confirmation,reason FROM operation_schedule_maintenance_overrides WHERE schedule_id=$1`, schedule).Scan(&priorConfirmation, &priorReason)
		if err == nil {
			if priorConfirmation != confirmation || priorReason != trimmedReason {
				return ErrConflict
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if _, err = tx.Exec(ctx, `INSERT INTO operation_schedule_maintenance_overrides(schedule_id,actor_user_id,confirmation,reason,occurred_at) VALUES($1,$2,$3,$4,$5)`, schedule, actor, confirmation, trimmedReason, now); err != nil {
			return ErrUnavailable
		}
		if _, err = tx.Exec(ctx, `INSERT INTO maintenance_window_audit(id,actor_user_id,action,schedule_id,subject,occurred_at) VALUES($1,$2,'schedule-override',$3,$4,$5)`, uuid.New(), actor, schedule, trimmedReason, now); err != nil {
			return ErrUnavailable
		}
		if err := auth.RecordAgentResource(ctx, tx, schedule.String()); err != nil {
			return ErrUnavailable
		}
		return nil
	})
}

// EvaluateSubjectsInTx is the subject-neutral admission seam. A future MDM
// command passes its endpoint subjects here exactly as operation/remediation do.
func (service *Service) EvaluateSubjectsInTx(ctx context.Context, tx pgx.Tx, now time.Time, subjectIDs []string) (SubjectDecision, error) {
	if service == nil || tx == nil || ctx == nil || now.IsZero() || len(subjectIDs) == 0 {
		return SubjectDecision{}, ErrInvalid
	}
	ids, err := canonicalGroupIDs(subjectIDs)
	if err != nil {
		return SubjectDecision{}, ErrInvalid
	}
	aggregate := SubjectDecision{}
	for _, subjectID := range ids {
		zone, windows, err := loadApplicable(ctx, tx, subjectID)
		if err != nil {
			return SubjectDecision{}, err
		}
		decision := Evaluate(now, zone, windows)
		if decision.Blocked && (!aggregate.Blocked || decision.NextOpen.After(aggregate.NextOpen)) {
			aggregate = SubjectDecision{Decision: decision, SubjectID: subjectID}
		}
	}
	return aggregate, nil
}

func loadApplicable(ctx context.Context, tx pgx.Tx, subjectID string) (string, []Window, error) {
	var zone *string
	if err := tx.QueryRow(ctx, `SELECT facts #>> '{runtime,timeZone}' FROM device_fact_heads head JOIN device_fact_observations observation ON observation.id=head.observation_id WHERE head.device_id=$1`, subjectID).Scan(&zone); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", nil, ErrUnavailable
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT maintenance_window.id::text,maintenance_window.name,maintenance_window.kind,maintenance_window.time_basis,maintenance_window.fixed_timezone,
		maintenance_window.fixed_start,maintenance_window.fixed_end,maintenance_window.local_start,maintenance_window.local_end,maintenance_window.weekdays,maintenance_window.start_minute,maintenance_window.end_minute
		FROM maintenance_windows maintenance_window JOIN maintenance_window_scopes window_scope ON window_scope.window_id=maintenance_window.id
		WHERE maintenance_window.enabled AND (window_scope.scope_kind='fleet' OR EXISTS (
			SELECT 1 FROM device_groups group_record JOIN device_group_memberships membership
			ON membership.group_id=group_record.id AND membership.revision=group_record.current_revision
			WHERE group_record.id=window_scope.group_id AND membership.endpoint_id=$1)) ORDER BY 1`, subjectID)
	if err != nil {
		return "", nil, fmt.Errorf("%w: query applicable windows: %w", ErrUnavailable, err)
	}
	defer rows.Close()
	windows := []Window{}
	for rows.Next() {
		var window Window
		var fixedZone *string
		var fixedStart, fixedEnd, localStart, localEnd *time.Time
		var weekdays, startMinute, endMinute *int16
		if err := rows.Scan(&window.ID, &window.Name, &window.Kind, &window.TimeBasis, &fixedZone, &fixedStart, &fixedEnd, &localStart, &localEnd, &weekdays, &startMinute, &endMinute); err != nil {
			return "", nil, fmt.Errorf("%w: scan applicable window: %w", ErrUnavailable, err)
		}
		if fixedZone != nil {
			window.FixedTimezone = *fixedZone
		}
		if fixedStart != nil {
			window.FixedStart = fixedStart.UTC()
		}
		if fixedEnd != nil {
			window.FixedEnd = fixedEnd.UTC()
		}
		if localStart != nil {
			window.LocalStart = wallClockUTC(*localStart)
		}
		if localEnd != nil {
			window.LocalEnd = wallClockUTC(*localEnd)
		}
		if weekdays != nil {
			if *weekdays < 0 || *weekdays > 127 {
				return "", nil, ErrUnavailable
			}
			window.Weekdays = WeekdayMask(*weekdays)
		}
		if startMinute != nil {
			window.StartMinute = int(*startMinute)
		}
		if endMinute != nil {
			window.EndMinute = int(*endMinute)
		}
		windows = append(windows, window)
	}
	if rows.Err() != nil {
		return "", nil, ErrUnavailable
	}
	if zone == nil {
		return "", windows, nil
	}
	return *zone, windows, nil
}

func loadRecord(ctx context.Context, tx pgx.Tx, id uuid.UUID) (Record, error) {
	rows, err := tx.Query(ctx, `SELECT id,name,kind,time_basis,fixed_timezone,fixed_start,fixed_end,local_start,local_end,weekdays,start_minute,end_minute,enabled,created_at,updated_at FROM maintenance_windows WHERE id=$1`, id)
	if err != nil {
		return Record{}, ErrUnavailable
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return Record{}, ErrUnavailable
		}
		return Record{}, ErrNotFound
	}
	var result Record
	if err := scanRecord(rows, &result); err != nil {
		return Record{}, err
	}
	if rows.Next() || rows.Err() != nil {
		return Record{}, ErrUnavailable
	}
	result.Scope, err = loadScope(ctx, tx, result.ID)
	if err != nil {
		return Record{}, err
	}
	return result, nil
}

func scanRecord(row pgx.Row, result *Record) error {
	var fixedZone *string
	var fixedStart, fixedEnd, localStart, localEnd *time.Time
	var weekdays, startMinute, endMinute *int16
	if err := row.Scan(&result.ID, &result.Name, &result.Kind, &result.TimeBasis, &fixedZone, &fixedStart, &fixedEnd, &localStart, &localEnd, &weekdays, &startMinute, &endMinute, &result.Enabled, &result.CreatedAt, &result.UpdatedAt); err != nil {
		return ErrUnavailable
	}
	result.FixedTimezone = ""
	if fixedZone != nil {
		result.FixedTimezone = *fixedZone
	}
	if fixedStart != nil {
		result.FixedStart = fixedStart.UTC()
	}
	if fixedEnd != nil {
		result.FixedEnd = fixedEnd.UTC()
	}
	if localStart != nil {
		result.LocalStart = wallClockUTC(*localStart)
	}
	if localEnd != nil {
		result.LocalEnd = wallClockUTC(*localEnd)
	}
	if weekdays != nil {
		if *weekdays < 0 || *weekdays > 127 {
			return ErrUnavailable
		}
		result.Weekdays = WeekdayMask(*weekdays)
	}
	if startMinute != nil {
		result.StartMinute = int(*startMinute)
	}
	if endMinute != nil {
		result.EndMinute = int(*endMinute)
	}
	result.CreatedAt = result.CreatedAt.UTC()
	result.UpdatedAt = result.UpdatedAt.UTC()
	return nil
}

func loadScope(ctx context.Context, tx pgx.Tx, windowID string) (Scope, error) {
	rows, err := tx.Query(ctx, `SELECT scope_kind,group_id::text FROM maintenance_window_scopes WHERE window_id=$1 ORDER BY scope_kind,group_id`, windowID)
	if err != nil {
		return Scope{}, ErrUnavailable
	}
	defer rows.Close()
	var result Scope
	for rows.Next() {
		var kind string
		var groupID *string
		if err := rows.Scan(&kind, &groupID); err != nil {
			return Scope{}, fmt.Errorf("%w: scan scope: %w", ErrUnavailable, err)
		}
		switch kind {
		case "fleet":
			if groupID != nil || result.FleetWide {
				return Scope{}, ErrUnavailable
			}
			result.FleetWide = true
		case "group":
			if groupID == nil {
				return Scope{}, fmt.Errorf("%w: null group scope", ErrUnavailable)
			}
			result.GroupIDs = append(result.GroupIDs, *groupID)
		default:
			return Scope{}, fmt.Errorf("%w: unknown scope kind %q", ErrUnavailable, kind)
		}
	}
	if rows.Err() != nil || result.FleetWide == (len(result.GroupIDs) > 0) {
		return Scope{}, ErrUnavailable
	}
	if result.GroupIDs == nil {
		result.GroupIDs = []string{}
	}
	return result, nil
}

func canonicalWindow(window Window) (Window, error) {
	if !validWindow(window) {
		return Window{}, ErrInvalid
	}
	window.FixedStart = window.FixedStart.UTC()
	window.FixedEnd = window.FixedEnd.UTC()
	window.LocalStart = wallClockUTC(window.LocalStart)
	window.LocalEnd = wallClockUTC(window.LocalEnd)
	return window, nil
}

func validWindow(window Window) bool {
	if !validText(window.Name, 120) || window.ID != "" {
		return false
	}
	switch window.Kind {
	case KindOneOff:
		switch window.TimeBasis {
		case TimeBasisFixed:
			return window.FixedTimezone == "" && !window.FixedStart.IsZero() && window.FixedStart.UTC().Before(window.FixedEnd.UTC()) && window.LocalStart.IsZero() && window.LocalEnd.IsZero()
		case TimeBasisDeviceLocal:
			return window.FixedTimezone == "" && window.FixedStart.IsZero() && window.FixedEnd.IsZero() && !window.LocalStart.IsZero() && localWallBefore(window.LocalStart, window.LocalEnd)
		default:
			return false
		}
	case KindWeekly:
		if window.FixedStart != (time.Time{}) || window.FixedEnd != (time.Time{}) || !window.LocalStart.IsZero() || !window.LocalEnd.IsZero() || window.Weekdays == 0 || window.Weekdays > 127 || window.StartMinute < 0 || window.StartMinute >= 1440 || window.EndMinute < 0 || window.EndMinute >= 1440 || window.StartMinute == window.EndMinute {
			return false
		}
		if window.TimeBasis == TimeBasisDeviceLocal {
			return window.FixedTimezone == ""
		}
		if window.TimeBasis != TimeBasisFixed || !validText(window.FixedTimezone, 128) {
			return false
		}
		_, err := time.LoadLocation(window.FixedTimezone)
		return err == nil
	default:
		return false
	}
}

func localWallBefore(left, right time.Time) bool {
	return wallClockUTC(left).Before(wallClockUTC(right))
}

func wallClockUTC(value time.Time) time.Time {
	if value.IsZero() {
		return time.Time{}
	}
	return time.Date(value.Year(), value.Month(), value.Day(), value.Hour(), value.Minute(), value.Second(), value.Nanosecond(), time.UTC)
}

func validText(value string, maximum int) bool {
	return utf8.ValidString(value) && strings.TrimSpace(value) == value && value != "" && len(value) <= maximum && !strings.ContainsRune(value, '\x00')
}

func canonicalSession(value auth.Session) (uuid.UUID, uuid.UUID, error) {
	user, err := canonicalUUID(value.UserID)
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	session, err := canonicalUUID(value.ID)
	return user, session, err
}

func canonicalUUID(value string) (uuid.UUID, error) { return canonicalid.ParseOr(value, ErrInvalid) }

func canonicalGroupIDs(values []string) ([]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	seen := map[string]struct{}{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		id, err := canonicalUUID(value)
		if err != nil {
			return nil, ErrInvalid
		}
		if _, ok := seen[id.String()]; ok {
			return nil, ErrInvalid
		}
		seen[id.String()] = struct{}{}
		result = append(result, id.String())
	}
	sort.Strings(result)
	return result, nil
}

func requireCapability(ctx context.Context, tx pgx.Tx, user, session uuid.UUID, now time.Time, capability authz.Capability) error {
	if err := auth.RequireRoutineSessionCapability(ctx, tx, user, session, now, capability); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return ErrUnavailable
	}
	return nil
}

func requireCapabilityRead(ctx context.Context, tx pgx.Tx, user, session uuid.UUID, now time.Time) error {
	if err := auth.RequireSessionCapabilityRead(ctx, tx, user, session, now, authz.OperationsRead); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return ErrUnavailable
	}
	return nil
}

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func nullableTime(value time.Time) any {
	if value.IsZero() {
		return nil
	}
	return value.UTC()
}

func nullableWallTime(value time.Time) any {
	if value.IsZero() {
		return nil
	}
	return wallClockUTC(value)
}

func nullableMask(window Window) any {
	if window.Kind != KindWeekly {
		return nil
	}
	return int64(uint8(window.Weekdays))
}

func nullableMinute(value int, kind Kind) any {
	if kind != KindWeekly {
		return nil
	}
	return int64(value)
}

func requireWindowWrite(ctx context.Context, tx pgx.Tx, actor auth.Session, now time.Time) error {
	if actor.AgentGrant != nil {
		if err := auth.RequireAgentGrant(ctx, tx, actor, authz.OperationsCreate, true); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		return nil
	}
	user, session, err := canonicalSession(actor)
	if err != nil {
		return ErrForbidden
	}
	return requireCapability(ctx, tx, user, session, now, authz.OperationsCreate)
}
