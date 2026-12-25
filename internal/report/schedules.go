package report

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrForbidden        = errors.New("report schedule forbidden")
	ErrConflict         = errors.New("report schedule conflicts")
	ErrEmailUnavailable = errors.New("report email delivery is unavailable")
	ErrNotFound         = errors.New("report schedule not found")
)

type EmailAvailability interface {
	ReportEmailAvailability(context.Context) (bool, string)
}
type ScheduleInput struct {
	Types         []Type `json:"types"`
	WindowSeconds uint64 `json:"windowSeconds"`
	// CadenceSeconds is required for an interval schedule. A local schedule
	// omits it or sends its nominal value.
	CadenceSeconds            uint64   `json:"cadenceSeconds"`
	RecipientEmailIdentityIDs []string `json:"recipientEmailIdentityIds"`
	ExpectedUpdatedAt         string   `json:"expectedUpdatedAt,omitempty"`
	// ScheduleKind defaults to interval, so an interval request and its
	// idempotency fingerprint are the same with or without it.
	ScheduleKind  ScheduleKind `json:"scheduleKind,omitempty"`
	LocalTime     string       `json:"localTime,omitempty"`
	LocalWeekday  *int16       `json:"localWeekday,omitempty"`
	LocalMonthDay *int16       `json:"localMonthDay,omitempty"`
	TimeZone      string       `json:"timeZone,omitempty"`
	AttachCSV     bool         `json:"attachCsv,omitempty"`
}

// timing is the recurrence the input selects, with a local schedule's
// nominal cadence filled in.
func (in ScheduleInput) timing() ScheduleTiming {
	timing := ScheduleTiming{Kind: in.ScheduleKind, CadenceSeconds: in.CadenceSeconds, LocalTime: in.LocalTime, LocalWeekday: in.LocalWeekday, LocalMonthDay: in.LocalMonthDay, TimeZone: in.TimeZone}
	if timing.Kind == "" {
		timing.Kind = ScheduleInterval
	}
	if timing.Kind != ScheduleInterval && timing.CadenceSeconds == 0 {
		timing.CadenceSeconds = nominalCadenceSeconds(timing.Kind)
	}
	return timing
}

type ScheduleRecipient struct {
	EmailIdentityID string `json:"emailIdentityId"`
	// Delivery is "available" or "unavailable": a retired contact, or one
	// whose user is disabled or holds no console role, needs a replacement.
	Delivery string `json:"delivery"`
}
type ScheduleView struct {
	ID             string              `json:"id"`
	Types          []Type              `json:"types"`
	WindowSeconds  uint64              `json:"windowSeconds"`
	CadenceSeconds uint64              `json:"cadenceSeconds"`
	ScheduleKind   ScheduleKind        `json:"scheduleKind"`
	LocalTime      string              `json:"localTime,omitempty"`
	LocalWeekday   *int16              `json:"localWeekday,omitempty"`
	LocalMonthDay  *int16              `json:"localMonthDay,omitempty"`
	TimeZone       string              `json:"timeZone,omitempty"`
	AttachCSV      bool                `json:"attachCsv"`
	Recipients     []ScheduleRecipient `json:"recipients"`
	NextDueAt      time.Time           `json:"nextDueAt"`
	// LastDigest is the latest digest's outcome, or nil before the first one.
	LastDigest *ScheduleDigest `json:"lastDigest"`
	CreatedAt  time.Time       `json:"createdAt"`
	UpdatedAt  time.Time       `json:"updatedAt"`
}

// ScheduleDigest counts the recipients of a schedule's latest digest by
// outcome. Suppressed recipients were ineligible at dispatch and got nothing.
type ScheduleDigest struct {
	DueAt      time.Time `json:"dueAt"`
	Sent       int64     `json:"sent"`
	Failed     int64     `json:"failed"`
	Suppressed int64     `json:"suppressed"`
	Pending    int64     `json:"pending"`
}

// ScheduleNextRun is the first occurrence of a schedule that is not saved yet.
type ScheduleNextRun struct {
	NextDueAt time.Time `json:"nextDueAt"`
}
type ScheduleList struct {
	Available  bool           `json:"available"`
	Reason     string         `json:"reason,omitempty"`
	Items      []ScheduleView `json:"items"`
	NextCursor *string        `json:"nextCursor"`
}

// ScheduleListInput is the closed, server-authoritative schedule-list query.
// The cursor serializes this complete query, preventing an older page from
// being resumed under a different filter or ordering.
type ScheduleListInput struct {
	Search    string
	Type      Type
	Sort      ScheduleSort
	Direction ScheduleSortDirection
	Cursor    string
}

type ScheduleSort string

const (
	ScheduleSortCreatedAt ScheduleSort = "createdAt"
)

type ScheduleSortDirection string

const (
	ScheduleSortAscending  ScheduleSortDirection = "ascending"
	ScheduleSortDescending ScheduleSortDirection = "descending"
)

type ScheduleService struct {
	pool        *pgxpool.Pool
	limits      Limits
	adminLimits adminapi.Limits
	email       EmailAvailability
	recorder    ScheduleChangeRecorder
}

// ScheduleChange contains only the authorisation facts of one schedule write.
// A deletion leaves no resulting types and removes every previously selected ID.
type ScheduleChange struct {
	ActorUserID string
	ScheduleID  string
	Action      string
	OccurredAt  time.Time
	Types       []Type
	Added       []string
	Removed     []string
}

// ScheduleChangeRecorder records a change in the transaction that accepted it.
type ScheduleChangeRecorder func(context.Context, pgx.Tx, ScheduleChange) error

type scheduleMutationAction string

const (
	scheduleMutationCreate scheduleMutationAction = "create"
	scheduleMutationUpdate scheduleMutationAction = "update"
	scheduleMutationDelete scheduleMutationAction = "delete"
)

func NewScheduleService(pool *pgxpool.Pool, limits Limits, email EmailAvailability) (*ScheduleService, error) {
	if pool == nil || email == nil {
		return nil, ErrInvalidInput
	}
	if _, err := ReportMetadata(limits); err != nil {
		return nil, err
	}
	adminLimits, err := adminapi.LimitsV1()
	if err != nil {
		return nil, ErrInvalidInput
	}
	return &ScheduleService{pool: pool, limits: limits, adminLimits: adminLimits, email: email}, nil
}

// WithChangeRecorder wires the served composition to its schedule audit sink.
// It returns a copy so a recorder cannot change underneath in-flight requests.
func (s *ScheduleService) WithChangeRecorder(recorder ScheduleChangeRecorder) *ScheduleService {
	configured := *s
	configured.recorder = recorder
	return &configured
}

func (s *ScheduleService) List(ctx context.Context, user, session string, input ScheduleListInput) (ScheduleList, error) {
	var result ScheduleList
	err := withReadOnlyTx(ctx, s.pool, func(tx pgx.Tx) error {
		if err := s.authorizeTx(ctx, tx, user, session, false); err != nil {
			return err
		}
		query, cursor, err := s.scheduleListQuery(input)
		if err != nil {
			return err
		}
		if available, reason := s.email.ReportEmailAvailability(ctx); !available {
			if reason == "" {
				reason = "Transactional email delivery is disabled."
			}
			result = ScheduleList{Available: false, Reason: reason, Items: []ScheduleView{}, NextCursor: nil}
			return nil
		}

		rows, err := tx.Query(ctx, scheduleListStatement(query), scheduleListArguments(query, cursor, s.listQueryLimit())...)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		out := make([]ScheduleView, 0, s.listQueryLimit())
		for rows.Next() {
			var id string
			var stored storedTiming
			var window int64
			var attachCSV bool
			var due, created, updated time.Time
			if err := rows.Scan(append(append([]any{&id}, stored.targets()...), &window, &attachCSV, &due, &created, &updated)...); err != nil {
				return ErrUnavailable
			}
			timing, timingOK := stored.timing()
			windowSeconds, windowOK := nonnegativeUint64(window)
			if !timingOK || !windowOK || timing.CadenceSeconds < s.limits.ScheduleCadenceMinimumSeconds || windowSeconds == 0 || windowSeconds > s.limits.MaximumWindowSeconds {
				return ErrUnavailable
			}
			out = append(out, ScheduleView{ID: id, WindowSeconds: windowSeconds, CadenceSeconds: timing.CadenceSeconds, ScheduleKind: timing.Kind, LocalTime: timing.LocalTime, LocalWeekday: timing.LocalWeekday, LocalMonthDay: timing.LocalMonthDay, TimeZone: timing.TimeZone, AttachCSV: attachCSV, NextDueAt: due.UTC(), CreatedAt: created.UTC(), UpdatedAt: updated.UTC()})
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		rows.Close()

		store := &PostgreSQLScheduleStore{pool: s.pool}
		for index := range out {
			types, recips, err := store.scheduleMembersTx(ctx, tx, out[index].ID)
			if err != nil {
				return err
			}
			delivery, err := scheduleRecipientDelivery(ctx, tx, out[index].ID)
			if err != nil {
				return err
			}
			recipients := make([]ScheduleRecipient, 0, len(recips))
			for _, recipient := range recips {
				recipients = append(recipients, ScheduleRecipient{EmailIdentityID: recipient, Delivery: delivery[recipient]})
			}
			out[index].Types = types
			out[index].Recipients = recipients
			if out[index].LastDigest, err = scheduleLastDigest(ctx, tx, out[index].ID); err != nil {
				return err
			}
		}

		var next *string
		if uint64(len(out)) > s.adminLimits.PageItems {
			out = out[:s.adminLimits.PageItems]
			value, err := encodeScheduleListCursor(query, out[len(out)-1])
			if err != nil || uint64(len(value)) > s.adminLimits.CursorUTF8Bytes {
				return ErrUnavailable
			}
			next = &value
		}
		result = ScheduleList{Available: true, Items: out, NextCursor: next}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrForbidden) || errors.Is(err, ErrInvalidInput) || errors.Is(err, ErrUnavailable) {
			return ScheduleList{}, err
		}
		return ScheduleList{}, ErrUnavailable
	}
	return result, nil
}

// PreviewNextRun returns when a local schedule saved now would first
// run. It reads the same database clock and calls the same function as a save.
func (s *ScheduleService) PreviewNextRun(ctx context.Context, user, session string, timing ScheduleTiming) (ScheduleNextRun, error) {
	var result ScheduleNextRun
	err := withReadOnlyTx(ctx, s.pool, func(tx pgx.Tx) error {
		if err := s.authorizeTx(ctx, tx, user, session, false); err != nil {
			return err
		}
		if !timing.Kind.isLocal() {
			return ErrInvalidInput
		}
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return ErrUnavailable
		}
		next, err := NextOccurrence(timing, now)
		result.NextDueAt = next
		return err
	})
	if err != nil {
		if errors.Is(err, ErrForbidden) || errors.Is(err, ErrInvalidInput) {
			return ScheduleNextRun{}, err
		}
		return ScheduleNextRun{}, ErrUnavailable
	}
	return result, nil
}

func (s *ScheduleService) listQueryLimit() int {
	return int(s.adminLimits.PageItems + 1) // #nosec G115 -- adminapi.LimitsV1 validates PageItems below MaxInt64.
}

func (s *ScheduleService) scheduleListQuery(input ScheduleListInput) (normalizedScheduleListQuery, scheduleListCursor, error) {
	query, err := normalizeScheduleListQuery(input, s.adminLimits.CursorUTF8Bytes)
	if err != nil {
		return normalizedScheduleListQuery{}, scheduleListCursor{}, err
	}
	cursor, err := parseScheduleListCursor(input.Cursor, s.adminLimits.CursorUTF8Bytes)
	if err != nil {
		return normalizedScheduleListQuery{}, scheduleListCursor{}, err
	}
	if input.Cursor != "" && cursor.QueryFingerprint != scheduleListQueryFingerprint(query) {
		return normalizedScheduleListQuery{}, scheduleListCursor{}, ErrInvalidInput
	}
	return query, cursor, nil
}

func normalizeScheduleListQuery(input ScheduleListInput, maximumBytes uint64) (normalizedScheduleListQuery, error) {
	if maximumBytes == 0 || uint64(len(input.Search)) > maximumBytes || !utf8.ValidString(input.Search) || strings.ContainsRune(input.Search, '\x00') {
		return normalizedScheduleListQuery{}, ErrInvalidInput
	}
	query := normalizedScheduleListQuery{Search: input.Search, Type: input.Type, Sort: input.Sort, Direction: input.Direction}
	if query.Type != "" && !Schedulable(query.Type) {
		return normalizedScheduleListQuery{}, ErrInvalidInput
	}
	if query.Sort == "" {
		query.Sort = ScheduleSortCreatedAt
	}
	if query.Direction == "" {
		query.Direction = ScheduleSortDescending
	}
	if query.Sort != ScheduleSortCreatedAt || (query.Direction != ScheduleSortAscending && query.Direction != ScheduleSortDescending) {
		return normalizedScheduleListQuery{}, ErrInvalidInput
	}
	return query, nil
}
func (s *ScheduleService) Create(ctx context.Context, user, session, key string, in ScheduleInput) (ScheduleView, error) {
	return s.mutate(ctx, user, session, key, scheduleMutationCreate, "", in)
}
func (s *ScheduleService) Update(ctx context.Context, user, session, key, id string, in ScheduleInput) (ScheduleView, error) {
	return s.mutate(ctx, user, session, key, scheduleMutationUpdate, id, in)
}
func (s *ScheduleService) Delete(ctx context.Context, user, session, key, id string) error {
	_, err := s.mutate(ctx, user, session, key, scheduleMutationDelete, id, ScheduleInput{})
	return err
}
func (s *ScheduleService) mutate(ctx context.Context, user, session, key string, action scheduleMutationAction, id string, in ScheduleInput) (ScheduleView, error) {
	if err := s.authorize(ctx, user, session, true); err != nil {
		return ScheduleView{}, err
	}
	if ok, _ := s.email.ReportEmailAvailability(ctx); !ok {
		return ScheduleView{}, ErrEmailUnavailable
	}
	if key == "" || !validScheduleInput(in, s.limits, action) {
		return ScheduleView{}, ErrInvalidInput
	}
	in = canonicalScheduleInput(in)
	timing := in.timing()
	cadenceSeconds, cadenceOK := checkedInt64(timing.CadenceSeconds)
	windowSeconds, windowOK := checkedInt64(in.WindowSeconds)
	if action != scheduleMutationDelete && (!cadenceOK || !windowOK) {
		return ScheduleView{}, ErrInvalidInput
	}
	kind, localTime, localWeekday, localMonthDay, timeZone := timing.arguments()
	digest := sha256.Sum256([]byte(key + "\x00" + string(action) + "\x00" + id))
	requestFingerprint := fingerprint(action, id, in)
	var out ScheduleView
	err := storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := s.authorizeTx(ctx, tx, user, session, true); err != nil {
			return err
		}
		var prior []byte
		var receiptID string
		err := tx.QueryRow(ctx, `SELECT request_fingerprint,schedule_id::text FROM report_schedule_mutation_receipts WHERE idempotency_digest=$1`, digest[:]).Scan(&prior, &receiptID)
		if err == nil {
			if !equalDigest(prior, requestFingerprint) {
				return ErrConflict
			}
			id = receiptID
			return s.loadTx(ctx, tx, id, &out)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return ErrUnavailable
		}
		now = now.UTC()
		switch action {
		case scheduleMutationCreate:
			id = uuid.NewString()
			next, err := NextOccurrence(timing, now)
			if err != nil {
				return ErrInvalidInput
			}
			_, err = tx.Exec(ctx, `INSERT INTO report_schedules(id,created_by_user_id,cadence_seconds,window_seconds,next_due_at,created_at,updated_at,schedule_kind,local_time,local_weekday,local_month_day,time_zone,attach_csv) VALUES($1,$2,$3,$4,$5,$6,$6,$7,$8::text::time,$9,$10,$11,$12)`, id, user, cadenceSeconds, windowSeconds, next, now, kind, localTime, localWeekday, localMonthDay, timeZone, in.AttachCSV)
			if err != nil {
				return ErrUnavailable
			}
		case scheduleMutationUpdate:
			expected, parseErr := time.Parse(time.RFC3339Nano, in.ExpectedUpdatedAt)
			if parseErr != nil || expected.Location() != time.UTC {
				return ErrInvalidInput
			}
			next, rescheduled, err := rescheduleTx(ctx, tx, id, expected, timing, now)
			if err != nil {
				return err
			}
			// A worker must regenerate the documents if either end of the
			// report window changed while it was running.
			tag, err := tx.Exec(ctx, `UPDATE report_schedules SET cadence_seconds=$2,window_seconds=$3,updated_at=$4,schedule_kind=$6,local_time=$7::text::time,local_weekday=$8,local_month_day=$9,time_zone=$10,next_due_at=$11,lease_until=CASE WHEN $12::boolean OR window_seconds<>$3 THEN NULL ELSE lease_until END,attach_csv=$13 WHERE id=$1::uuid AND deleted_at IS NULL AND updated_at=$5`, id, cadenceSeconds, windowSeconds, now, expected, kind, localTime, localWeekday, localMonthDay, timeZone, next, rescheduled, in.AttachCSV)
			if err != nil {
				return ErrUnavailable
			}
			if tag.RowsAffected() != 1 {
				return ErrConflict
			}
		case scheduleMutationDelete:
			tag, err := tx.Exec(ctx, `UPDATE report_schedules SET deleted_at=$2,updated_at=$2,lease_until=NULL WHERE id=$1::uuid AND deleted_at IS NULL`, id, now)
			if err != nil {
				return ErrUnavailable
			}
			if tag.RowsAffected() != 1 {
				return ErrNotFound
			}
		default:
			return ErrInvalidInput
		}
		var previous []string
		var previousTypes []Type
		if action != scheduleMutationCreate {
			// The update or soft delete above holds the schedule-row lock. Its
			// previous membership is still intact under that same lock.
			if previousTypes, previous, err = scheduleMembers(ctx, tx, id); err != nil {
				return err
			}
		}
		if action != scheduleMutationDelete {
			_, _ = tx.Exec(ctx, `DELETE FROM report_schedule_types WHERE schedule_id=$1::uuid`, id)
			_, _ = tx.Exec(ctx, `DELETE FROM report_schedule_recipients WHERE schedule_id=$1::uuid`, id)
			for _, v := range in.Types {
				if _, err := tx.Exec(ctx, `INSERT INTO report_schedule_types(schedule_id,report_type) VALUES($1::uuid,$2)`, id, v); err != nil {
					return ErrUnavailable
				}
			}
			for _, v := range in.RecipientEmailIdentityIDs {
				tag, err := tx.Exec(ctx, `INSERT INTO report_schedule_recipients(schedule_id,email_identity_id) SELECT $1::uuid,id FROM user_email_identities WHERE id=$2::uuid AND `+eligibleContactSQL("$2::uuid"), id, v)
				if err != nil || tag.RowsAffected() != 1 {
					return ErrInvalidInput
				}
			}
			if err := s.loadTx(ctx, tx, id, &out); err != nil {
				return err
			}
		}
		added, removed := changedScheduleRecipients(previous, out.Recipients)
		// Both type lists come from the same ordered query. Reordering a
		// selection keeps the lease, but changing its contents retires it.
		if action == scheduleMutationUpdate && (len(added) != 0 || len(removed) != 0 || !slices.Equal(previousTypes, out.Types)) {
			if _, err := tx.Exec(ctx, `UPDATE report_schedules SET lease_until=NULL WHERE id=$1::uuid`, id); err != nil {
				return ErrUnavailable
			}
		}
		_, err = tx.Exec(ctx, `INSERT INTO report_schedule_mutation_receipts(idempotency_digest,request_fingerprint,schedule_id,actor_user_id,action,recorded_at) VALUES($1,$2,$3::uuid,$4,$5,$6)`, digest[:], requestFingerprint[:], id, user, string(action), now)
		if err != nil {
			return ErrUnavailable
		}
		if auth.RecordAgentResource(ctx, tx, id) != nil {
			return ErrUnavailable
		}
		if s.recorder != nil {
			if err := s.recorder(ctx, tx, ScheduleChange{
				ActorUserID: user, ScheduleID: id, Action: string(action), OccurredAt: now,
				Types: out.Types, Added: added, Removed: removed,
			}); err != nil {
				return ErrUnavailable
			}
		}
		return nil
	})
	if err != nil {
		return ScheduleView{}, err
	}
	return out, nil
}

// Both lists come from the database in UUID order, independent of the caller's
// spelling or order. An unchanged set must not retire a worker's lease.
func changedScheduleRecipients(previous []string, current []ScheduleRecipient) (added, removed []string) {
	oldSet := make(map[string]bool, len(previous))
	for _, id := range previous {
		oldSet[id] = true
	}
	newSet := make(map[string]bool, len(current))
	for _, recipient := range current {
		id := recipient.EmailIdentityID
		newSet[id] = true
		if !oldSet[id] {
			added = append(added, id)
		}
	}
	for _, id := range previous {
		if !newSet[id] {
			removed = append(removed, id)
		}
	}
	return added, removed
}

// rescheduleTx locks the schedule version being edited and returns its next
// due time. Interval edits and edits that leave the timing alone keep it. Any
// other change starts the new timing after both now and the newest occurrence
// already prepared, so an edit never repeats one.
func rescheduleTx(ctx context.Context, tx pgx.Tx, id string, expected time.Time, timing ScheduleTiming, now time.Time) (time.Time, bool, error) {
	var stored storedTiming
	var due time.Time
	err := tx.QueryRow(ctx, `SELECT `+scheduleTimingColumns+`,next_due_at FROM report_schedules WHERE id=$1::uuid AND deleted_at IS NULL AND updated_at=$2 FOR NO KEY UPDATE`, id, expected).Scan(append(stored.targets(), &due)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, false, ErrConflict
	}
	if err != nil {
		return time.Time{}, false, ErrUnavailable
	}
	current, ok := stored.timing()
	if !ok {
		return time.Time{}, false, ErrUnavailable
	}
	if current.equal(timing) || current.Kind == ScheduleInterval && timing.Kind == ScheduleInterval {
		return due.UTC(), false, nil
	}
	var prepared *time.Time
	if err := tx.QueryRow(ctx, `SELECT max(due_at) FROM report_digests WHERE schedule_id=$1::uuid`, id).Scan(&prepared); err != nil {
		return time.Time{}, false, ErrUnavailable
	}
	after := now
	if prepared != nil && prepared.After(after) {
		after = *prepared
	}
	next, err := NextOccurrence(timing, after)
	if err != nil {
		return time.Time{}, false, ErrInvalidInput
	}
	return next, true, nil
}
func (s *ScheduleService) authorize(ctx context.Context, u, session string, manage bool) error {
	return storepkg.WithTx(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		return s.authorizeIn(ctx, tx, u, session, manage, false)
	})
}
func (s *ScheduleService) authorizeTx(ctx context.Context, tx pgx.Tx, u, session string, manage bool) error {
	return s.authorizeIn(ctx, tx, u, session, manage, manage)
}

// authorizeIn checks the browser session, or an admitted agent grant issued by
// an Owner. locked keeps the grant's token and issuer share-locked until the
// transaction ends, so it needs a read-write transaction.
func (s *ScheduleService) authorizeIn(ctx context.Context, tx pgx.Tx, u, session string, manage, locked bool) error {
	if actor, ok := auth.AdmittedAgent(ctx); ok {
		capability := authz.ReportsRead
		if manage {
			capability = authz.ReportsManage
		}
		if actor.UserID != u || session != "" {
			return ErrForbidden
		}
		err := auth.RequireAgentGrant(ctx, tx, actor, capability, locked)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return err
	}
	userID, userErr := canonicalid.Read(u)
	sessionID, sessionErr := canonicalid.Read(session)
	if userErr != nil || sessionErr != nil {
		return ErrForbidden
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrForbidden
	}
	// This gate historically takes no authority row locks, including inside
	// mutation transactions. Keep that mode; freshness is not required here.
	principal, err := auth.ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, auth.LockNone)
	capability := authz.ReportsRead
	if manage {
		capability = authz.ReportsManage
	}
	if err != nil {
		return ErrForbidden
	}
	decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal}, auth.CapabilityOperation("report.schedules."+string(capability), capability))
	if err != nil || decision.Result != auth.Permit {
		return ErrForbidden
	}
	return nil
}
func (s *ScheduleService) loadTx(ctx context.Context, tx pgx.Tx, id string, out *ScheduleView) error {
	var stored storedTiming
	var w int64
	var attachCSV bool
	var due, created, updated time.Time
	if err := tx.QueryRow(ctx, `SELECT `+scheduleTimingColumns+`,window_seconds,attach_csv,next_due_at,created_at,updated_at FROM report_schedules WHERE id=$1::uuid`, id).Scan(append(stored.targets(), &w, &attachCSV, &due, &created, &updated)...); err != nil {
		return ErrUnavailable
	}
	out.ID = id
	timing, timingOK := stored.timing()
	windowSeconds, windowOK := nonnegativeUint64(w)
	if !timingOK || !windowOK || timing.CadenceSeconds < s.limits.ScheduleCadenceMinimumSeconds || windowSeconds == 0 || windowSeconds > s.limits.MaximumWindowSeconds {
		return ErrUnavailable
	}
	out.WindowSeconds, out.CadenceSeconds = windowSeconds, timing.CadenceSeconds
	out.ScheduleKind, out.LocalTime, out.LocalWeekday, out.LocalMonthDay, out.TimeZone = timing.Kind, timing.LocalTime, timing.LocalWeekday, timing.LocalMonthDay, timing.TimeZone
	out.AttachCSV = attachCSV
	out.NextDueAt, out.CreatedAt, out.UpdatedAt = due.UTC(), created.UTC(), updated.UTC()
	types, recipients, err := (&PostgreSQLScheduleStore{pool: s.pool}).scheduleMembersTx(ctx, tx, id)
	if err != nil {
		return err
	}
	out.Types = types
	delivery, err := scheduleRecipientDelivery(ctx, tx, id)
	if err != nil {
		return err
	}
	out.Recipients = make([]ScheduleRecipient, 0, len(recipients))
	for _, recipient := range recipients {
		out.Recipients = append(out.Recipients, ScheduleRecipient{EmailIdentityID: recipient, Delivery: delivery[recipient]})
	}
	out.LastDigest, err = scheduleLastDigest(ctx, tx, id)
	return err
}
func validScheduleInput(in ScheduleInput, l Limits, action scheduleMutationAction) bool {
	if action == scheduleMutationDelete {
		return len(in.Types) == 0 && in.WindowSeconds == 0 && in.CadenceSeconds == 0 && len(in.RecipientEmailIdentityIDs) == 0 && in.ExpectedUpdatedAt == "" && in.ScheduleKind == "" && in.LocalTime == "" && in.LocalWeekday == nil && in.LocalMonthDay == nil && in.TimeZone == "" && !in.AttachCSV
	}
	switch action {
	case scheduleMutationCreate, scheduleMutationUpdate:
	case scheduleMutationDelete:
		return false
	default:
		return false
	}
	timing := in.timing()
	if timing.Kind != ScheduleInterval && timing.CadenceSeconds != nominalCadenceSeconds(timing.Kind) {
		return false
	}
	if _, err := NextOccurrence(timing, time.Unix(0, 0)); err != nil {
		return false
	}
	if len(in.Types) == 0 || len(in.RecipientEmailIdentityIDs) == 0 || uint64(len(in.RecipientEmailIdentityIDs)) > l.MaximumRecipientsPerSchedule || in.WindowSeconds > l.MaximumWindowSeconds || in.WindowSeconds == 0 || in.WindowSeconds > math.MaxInt64 || timing.CadenceSeconds < l.ScheduleCadenceMinimumSeconds || timing.CadenceSeconds > uint64(math.MaxInt64/int64(time.Second)) {
		return false
	}
	if action == scheduleMutationCreate && in.ExpectedUpdatedAt != "" {
		return false
	}
	if action == scheduleMutationUpdate && !canonicalUTCTimestamp(in.ExpectedUpdatedAt) {
		return false
	}
	seen := map[Type]bool{}
	for _, v := range in.Types {
		if seen[v] || !Schedulable(v) {
			return false
		}
		seen[v] = true
	}
	seenRecipients := map[string]bool{}
	for _, recipient := range in.RecipientEmailIdentityIDs {
		if _, err := canonicalid.Read(recipient); err != nil || seenRecipients[recipient] {
			return false
		}
		seenRecipients[recipient] = true
	}
	return true
}

func checkedInt64(value uint64) (int64, bool) {
	if value > math.MaxInt64 {
		return 0, false
	}
	return int64(value), true // #nosec G115 -- the range check above proves this conversion.
}

func nonnegativeUint64(value int64) (uint64, bool) {
	if value < 0 {
		return 0, false
	}
	return uint64(value), true // #nosec G115 -- nonnegative int64 values fit in uint64.
}

func checkedSecondsDuration(value uint64) (time.Duration, bool) {
	if value > uint64(math.MaxInt64/int64(time.Second)) {
		return 0, false
	}
	return time.Duration(value) * time.Second, true // #nosec G115 -- the bound above prevents overflow.
}
func canonicalUTCTimestamp(value string) bool {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	return err == nil && parsed.Location() == time.UTC && parsed.Format(time.RFC3339Nano) == value
}
func canonicalScheduleInput(in ScheduleInput) ScheduleInput {
	in.Types = append([]Type(nil), in.Types...)
	in.RecipientEmailIdentityIDs = append([]string(nil), in.RecipientEmailIdentityIDs...)
	sort.Slice(in.Types, func(i, j int) bool { return in.Types[i] < in.Types[j] })
	sort.Strings(in.RecipientEmailIdentityIDs)
	if in.ScheduleKind == ScheduleInterval {
		in.ScheduleKind = ""
	} else if in.ScheduleKind != "" {
		in.CadenceSeconds = in.timing().CadenceSeconds
	}
	return in
}
func fingerprint(action scheduleMutationAction, id string, in ScheduleInput) [sha256.Size]byte {
	raw, _ := json.Marshal(struct {
		Action string        `json:"action"`
		ID     string        `json:"id"`
		Input  ScheduleInput `json:"input"`
	}{string(action), id, in})
	return sha256.Sum256(raw)
}
func equalDigest(value []byte, expected [sha256.Size]byte) bool {
	if len(value) != len(expected) {
		return false
	}
	var difference byte
	wanted := expected[:]
	for len(value) > 0 {
		difference |= value[0] ^ wanted[0]
		value = value[1:]
		wanted = wanted[1:]
	}
	return difference == 0
}
