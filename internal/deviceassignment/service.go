// Package deviceassignment records which directory user a managed device
// belongs to, where that link came from and when it started and ended (#1587).
//
// It is separate from the free-text custodian label in internal/devicemeta: a
// label is typed by an operator or imported from a CSV and proves nothing. An
// assignment is verified only when its subject matched an active SCIM identity,
// and a label, an unmatched import or an ambiguous match can never overwrite a
// verified one. The package reads directory users from the SCIM store and does
// not touch SCIM role logic.
package deviceassignment

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

var (
	ErrInvalidInput = errors.New("device assignment input is invalid")
	ErrNotFound     = errors.New("device is unavailable")
	// ErrConflict is a replay of one enrolment with a different subject, or an
	// assignment to a retired device.
	ErrConflict = errors.New("device assignment conflicts with the record")
	// ErrUnresolved means the directory user could not be matched to exactly one
	// SCIM identity. Nothing is recorded.
	ErrUnresolved = errors.New("directory user is unresolved")
	// ErrAmbiguous is ErrUnresolved for a match that found several identities.
	ErrAmbiguous = errors.New("directory user match is ambiguous")
	// ErrVerifiedAssignment refuses a label or unverified record that would end
	// a verified directory assignment.
	ErrVerifiedAssignment = errors.New("a verified directory assignment cannot be overwritten")
	ErrUnavailable        = errors.New("device assignment service is unavailable")
)

type Source string

const (
	SourceEnrolment Source = "enrolment"
	SourceManual    Source = "manual"
	SourceImport    Source = "import"
)

// Kind is how an assignment names its holder.
type Kind string

const (
	KindUser   Kind = "user"
	KindShared Kind = "shared"
	KindLabel  Kind = "label"
)

// Holder is what the console shows for a device: a directory user, a shared
// device, a typed label, or no one. It is never an empty name.
type Holder string

const (
	HolderUser       Holder = "user"
	HolderShared     Holder = "shared"
	HolderLabel      Holder = "label"
	HolderUnassigned Holder = "unassigned"
)

// Input is one assignment request. Exactly one of Shared, Label, UserName or
// Provider with SubjectID names the holder.
type Input struct {
	DeviceID string
	Source   Source
	// EnrolmentID is required for, and only for, SourceEnrolment. One enrolment
	// records at most one assignment however often it is replayed.
	EnrolmentID string
	// ActorUserID is the console user who acted; empty for enrolment and import.
	ActorUserID string

	Shared    bool
	Label     string
	UserName  string
	Provider  string
	SubjectID string
	// SignInIdentityID identifies the proved identity that enrolled this
	// device. It is internal provenance and accepted only for SourceEnrolment.
	SignInIdentityID uuid.UUID
}

type Outcome string

const (
	// OutcomeRecorded: a new assignment began, ending any current one.
	OutcomeRecorded Outcome = "recorded"
	// OutcomeReplayed: this enrolment had already recorded its assignment.
	OutcomeReplayed Outcome = "replayed"
	// OutcomeUnchanged: the device already had this holder.
	OutcomeUnchanged Outcome = "unchanged"
)

type Assignment struct {
	ID        string  `json:"id"`
	DeviceID  string  `json:"deviceId"`
	Kind      Kind    `json:"kind"`
	Provider  *string `json:"provider"`
	SubjectID *string `json:"subjectId"`
	UserName  *string `json:"userName"`
	// DisplayName is the directory's own name for the user.
	DisplayName *string `json:"displayName"`
	// DirectoryUserID is the identity the user's own view is addressed by.
	DirectoryUserID *string    `json:"directoryUserId"`
	Label           *string    `json:"label"`
	Source          Source     `json:"source"`
	Verified        bool       `json:"verified"`
	StartedAt       time.Time  `json:"startedAt"`
	EndedAt         *time.Time `json:"endedAt"`
	EndReason       *string    `json:"endReason"`
	identityID      *uuid.UUID
}

type Result struct {
	Assignment Assignment
	Outcome    Outcome
}

// View is the device record's directory section.
type View struct {
	Holder  Holder       `json:"holder"`
	Current *Assignment  `json:"current"`
	History []Assignment `json:"history"`
}

type MatchStatus string

const (
	MatchMatched    MatchStatus = "matched"
	MatchUnresolved MatchStatus = "unresolved"
	MatchAmbiguous  MatchStatus = "ambiguous"
)

type Match struct {
	Status     MatchStatus
	Provider   string
	SubjectID  string
	identityID uuid.UUID
}

// DBTX is the part of pgx.Tx and pgxpool.Pool the readers need.
type DBTX interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

type Service struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

func NewService(pool *pgxpool.Pool) (*Service, error) {
	if pool == nil {
		return nil, ErrInvalidInput
	}
	return &Service{pool: pool, now: func() time.Time { return time.Now().UTC() }}, nil
}

// validText checks shape only. Length is bounded once, by the caller, from
// device-metadata limits (CustodianLabelUTF8Bytes in devicemeta), so there is
// no second numeric bound here.
func validText(value string) bool {
	return value != "" && utf8.ValidString(value) && !strings.ContainsRune(value, 0)
}

// MatchUserName finds the one active SCIM identity whose user name equals
// userName, ignoring case. No match is unresolved and several are ambiguous;
// neither ever picks one.
func MatchUserName(ctx context.Context, db DBTX, userName string) (Match, error) {
	if !validText(userName) {
		return Match{}, ErrInvalidInput
	}
	return uniqueDirectoryMatch(ctx, db, `SELECT oidc_issuer, oidc_subject, oidc_identity_id FROM scim_identities WHERE active AND lower(user_name) = lower($1) LIMIT 2`, userName)
}

func uniqueDirectoryMatch(ctx context.Context, db DBTX, query string, args ...any) (Match, error) {
	rows, err := db.Query(ctx, query, args...)
	if err != nil {
		return Match{}, ErrUnavailable
	}
	defer rows.Close()
	var found []Match
	for rows.Next() {
		var item Match
		if err := rows.Scan(&item.Provider, &item.SubjectID, &item.identityID); err != nil {
			return Match{}, ErrUnavailable
		}
		item.Status = MatchMatched
		found = append(found, item)
	}
	if rows.Err() != nil {
		return Match{}, ErrUnavailable
	}
	switch len(found) {
	case 0:
		return Match{Status: MatchUnresolved}, nil
	case 1:
		return found[0], nil
	default:
		return Match{Status: MatchAmbiguous}, nil
	}
}

// Match is MatchUserName on the service's pool.
func (service *Service) Match(ctx context.Context, userName string) (Match, error) {
	return MatchUserName(ctx, service.pool, userName)
}

// signedInUserActive reports whether the identity is one this instance's own
// identity provider sign-in admitted, for an active user. A directory identity
// that has been deactivated never counts.
func signedInUserActive(ctx context.Context, db DBTX, id uuid.UUID, provider, subject string) (bool, error) {
	var active bool
	err := db.QueryRow(ctx, `SELECT connection.state = 'active' AND identity.state = 'active' AND person.state = 'active'
FROM oidc_connections AS connection
JOIN oidc_identities AS identity ON identity.connection_id = connection.id
JOIN users AS person ON person.id = identity.user_id
WHERE identity.id = $1 AND identity.issuer = $2 AND identity.subject = $3
FOR SHARE OF connection, identity, person`, id, provider, subject).Scan(&active)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, ErrUnavailable
	}
	if !active {
		return false, nil
	}
	if err := db.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM scim_identities WHERE oidc_identity_id = $1 AND NOT active)`, id).Scan(&active); err != nil {
		return false, ErrUnavailable
	}
	return active, nil
}

// Assign records input as the device's current assignment.
func (service *Service) Assign(ctx context.Context, input Input) (Result, error) {
	var result Result
	tx, err := service.pool.Begin(ctx)
	if err != nil {
		return Result{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	result, err = AssignTx(ctx, tx, input, service.now())
	if err != nil {
		return Result{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Result{}, ErrUnavailable
	}
	return result, nil
}

// Retire ends the device's current assignment as retired.
func (service *Service) Retire(ctx context.Context, deviceID string) error {
	tx, err := service.pool.Begin(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := RetireTx(ctx, tx, deviceID, service.now()); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}

// RetireTx ends a device's live assignment, if any, inside the caller's
// transaction. The device retirement path calls it so the two never disagree.
func RetireTx(ctx context.Context, tx DBTX, deviceID string, now time.Time) error {
	if _, err := canonicalid.Read(deviceID); err != nil {
		return ErrInvalidInput
	}
	if _, err := tx.Exec(ctx, `UPDATE device_directory_assignments SET ended_at = GREATEST($2::timestamptz, started_at), end_reason = 'retired' WHERE device_id = $1::uuid AND ended_at IS NULL`, deviceID, now); err != nil {
		return ErrUnavailable
	}
	return nil
}

// ClearTx ends the device's live assignment as cleared by an operator and
// returns the ended row; found is false when nothing was live. Clearing is an
// explicit operator act, so it may end a verified assignment.
func ClearTx(ctx context.Context, tx DBTX, deviceID string, now time.Time) (ended Assignment, found bool, err error) {
	if _, err := canonicalid.Read(deviceID); err != nil {
		return Assignment{}, false, ErrInvalidInput
	}
	var retired *time.Time
	if err := tx.QueryRow(ctx, `SELECT retired_at FROM managed_endpoints WHERE id = $1::uuid FOR UPDATE`, deviceID).Scan(&retired); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Assignment{}, false, ErrNotFound
		}
		return Assignment{}, false, ErrUnavailable
	}
	if retired != nil {
		return Assignment{}, false, ErrConflict
	}
	current, hasCurrent, err := liveFor(ctx, tx, deviceID)
	if err != nil || !hasCurrent {
		return Assignment{}, false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE device_directory_assignments SET ended_at = GREATEST($2::timestamptz, started_at), end_reason = 'cleared' WHERE id = $1::uuid AND ended_at IS NULL`, current.ID, now); err != nil {
		return Assignment{}, false, ErrUnavailable
	}
	ended, found, err = byID(ctx, tx, current.ID)
	if err != nil || !found {
		return Assignment{}, false, ErrUnavailable
	}
	return ended, true, nil
}

// RetireForMDMChannelTx ends the live assignments an MDM enrolment retirement
// leaves behind: those recorded by one of the retired enrolments, and those on
// the agent device the channel is verified-correlated to. A heuristic ('high')
// correlation is a guess about which device this is, so it ends nothing. The
// enrolment retirement path calls it inside its transaction.
//
// It takes the managed_endpoints row locks AssignTx takes, in id order, before
// it reads or ends any assignment, so a concurrent assign either finishes first
// (and is ended here) or waits and sees the ended rows.
func RetireForMDMChannelTx(ctx context.Context, tx DBTX, deviceChannelID string, enrolmentIDs []string, now time.Time) error {
	if deviceChannelID == "" {
		return ErrInvalidInput
	}
	for _, id := range enrolmentIDs {
		if _, err := canonicalid.Read(id); err != nil {
			return ErrInvalidInput
		}
	}
	if enrolmentIDs == nil {
		enrolmentIDs = []string{}
	}
	const targets = `SELECT agent_device_id FROM mdm_agent_device_correlations WHERE device_channel_id = $1 AND status = 'verified' AND agent_device_id IS NOT NULL
UNION
SELECT device_id FROM device_directory_assignments WHERE enrolment_id = ANY($2::uuid[]) AND ended_at IS NULL`
	if _, err := tx.Exec(ctx, `SELECT 1 FROM managed_endpoints WHERE id IN (`+targets+`) ORDER BY id FOR UPDATE`, deviceChannelID, enrolmentIDs); err != nil {
		return ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `UPDATE device_directory_assignments SET ended_at = GREATEST($3::timestamptz, started_at), end_reason = 'retired'
WHERE ended_at IS NULL AND device_id IN (`+targets+`)`, deviceChannelID, enrolmentIDs, now); err != nil {
		return ErrUnavailable
	}
	return nil
}

type holder struct {
	kind       Kind
	provider   string
	subject    string
	label      string
	verified   bool
	identityID uuid.UUID
}

func (h holder) same(other holder) bool {
	return h.kind == other.kind && h.provider == other.provider && h.subject == other.subject && h.label == other.label
}

// AssignTx is Assign inside the caller's transaction.
func AssignTx(ctx context.Context, tx DBTX, input Input, now time.Time) (Result, error) {
	if _, err := canonicalid.Read(input.DeviceID); err != nil {
		return Result{}, ErrInvalidInput
	}
	switch input.Source {
	case SourceEnrolment:
		if _, err := canonicalid.Read(input.EnrolmentID); err != nil {
			return Result{}, ErrInvalidInput
		}
	case SourceManual, SourceImport:
		if input.EnrolmentID != "" {
			return Result{}, ErrInvalidInput
		}
	default:
		return Result{}, ErrInvalidInput
	}
	if input.ActorUserID != "" {
		if _, err := canonicalid.Read(input.ActorUserID); err != nil {
			return Result{}, ErrInvalidInput
		}
	}
	named := 0
	for _, present := range []bool{input.Shared, input.Label != "", input.UserName != "", input.Provider != "" || input.SubjectID != ""} {
		if present {
			named++
		}
	}
	if named != 1 || (input.Provider != "") != (input.SubjectID != "") {
		return Result{}, ErrInvalidInput
	}
	if input.SignInIdentityID != uuid.Nil && (input.Source != SourceEnrolment || input.Provider == "") {
		return Result{}, ErrInvalidInput
	}
	for _, text := range []string{input.Label, input.UserName, input.Provider, input.SubjectID} {
		if text != "" && !validText(text) {
			return Result{}, ErrInvalidInput
		}
	}

	var status string
	var retired *time.Time
	if err := tx.QueryRow(ctx, `SELECT status, retired_at FROM managed_endpoints WHERE id = $1::uuid FOR UPDATE`, input.DeviceID).Scan(&status, &retired); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Result{}, ErrNotFound
		}
		return Result{}, ErrUnavailable
	}
	if retired != nil {
		return Result{}, ErrConflict
	}

	want, err := resolveHolder(ctx, tx, input)
	if err != nil {
		return Result{}, err
	}

	if input.Source == SourceEnrolment {
		existing, found, err := byEnrolment(ctx, tx, input.EnrolmentID)
		if err != nil {
			return Result{}, err
		}
		if found {
			if existing.DeviceID != input.DeviceID || !holderOf(existing).same(want) {
				return Result{}, ErrConflict
			}
			return Result{Assignment: existing, Outcome: OutcomeReplayed}, nil
		}
	}

	current, hasCurrent, err := liveFor(ctx, tx, input.DeviceID)
	if err != nil {
		return Result{}, err
	}
	if hasCurrent {
		// A fresh exact link may supersede an unverified or historical link to
		// the same issuer and subject. It may be a different namespace now.
		sameIdentity := want.identityID == uuid.Nil || current.identityID != nil && *current.identityID == want.identityID
		if holderOf(current).same(want) && (current.Verified || !want.verified) && sameIdentity {
			return Result{Assignment: current, Outcome: OutcomeUnchanged}, nil
		}
		// Only a verified directory user, or an operator saying the device is
		// shared, may replace a verified assignment.
		if current.Verified && !want.verified && (want.kind != KindShared || input.Source != SourceManual) {
			return Result{}, ErrVerifiedAssignment
		}
	}

	start := now.UTC()
	if hasCurrent && !start.After(current.StartedAt) {
		start = current.StartedAt.Add(time.Microsecond)
	}
	if hasCurrent {
		if _, err := tx.Exec(ctx, `UPDATE device_directory_assignments SET ended_at = $2, end_reason = 'reassigned' WHERE id = $1::uuid AND ended_at IS NULL`, current.ID, start); err != nil {
			return Result{}, ErrUnavailable
		}
	}
	id := uuid.NewString()
	var enrolment, actor, provider, subject, label any
	if input.EnrolmentID != "" {
		enrolment = input.EnrolmentID
	}
	if input.ActorUserID != "" {
		actor = input.ActorUserID
	}
	if want.provider != "" {
		provider, subject = want.provider, want.subject
	}
	if want.label != "" {
		label = want.label
	}
	var identity *uuid.UUID
	if want.identityID != uuid.Nil {
		identity = &want.identityID
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_directory_assignments(id, device_id, kind, provider, subject_id, label, source, verified, enrolment_id, assigned_by_user_id, started_at, oidc_identity_id)
VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9::uuid, $10::uuid, $11, $12)`, id, input.DeviceID, string(want.kind), provider, subject, label, string(input.Source), want.verified, enrolment, actor, start, identity); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return Result{}, ErrConflict
		}
		return Result{}, ErrUnavailable
	}
	created, found, err := byID(ctx, tx, id)
	if err != nil || !found {
		return Result{}, ErrUnavailable
	}
	return Result{Assignment: created, Outcome: OutcomeRecorded}, nil
}

func resolveHolder(ctx context.Context, db DBTX, input Input) (holder, error) {
	switch {
	case input.Shared:
		return holder{kind: KindShared}, nil
	case input.Label != "":
		return holder{kind: KindLabel, label: input.Label}, nil
	case input.UserName != "":
		match, err := MatchUserName(ctx, db, input.UserName)
		if err != nil {
			return holder{}, err
		}
		switch match.Status {
		case MatchAmbiguous:
			return holder{}, ErrAmbiguous
		case MatchMatched:
			return holder{kind: KindUser, provider: match.Provider, subject: match.SubjectID, verified: true, identityID: match.identityID}, nil
		default:
			return holder{}, ErrUnresolved
		}
	case input.SignInIdentityID != uuid.Nil:
		active, err := signedInUserActive(ctx, db, input.SignInIdentityID, input.Provider, input.SubjectID)
		if err != nil {
			return holder{}, err
		}
		if !active {
			return holder{}, ErrUnresolved
		}
		return holder{kind: KindUser, provider: input.Provider, subject: input.SubjectID, verified: true, identityID: input.SignInIdentityID}, nil
	default:
		match, err := uniqueDirectoryMatch(ctx, db, `SELECT oidc_issuer, oidc_subject, oidc_identity_id FROM scim_identities WHERE active AND oidc_issuer = $1 AND oidc_subject = $2 LIMIT 2`, input.Provider, input.SubjectID)
		if err != nil {
			return holder{}, err
		}
		if match.Status == MatchAmbiguous {
			return holder{}, ErrAmbiguous
		}
		if match.Status != MatchMatched && input.Source != SourceImport {
			return holder{}, ErrUnresolved
		}
		return holder{kind: KindUser, provider: input.Provider, subject: input.SubjectID, verified: match.Status == MatchMatched, identityID: match.identityID}, nil
	}
}

func holderOf(a Assignment) holder {
	h := holder{kind: a.Kind, verified: a.Verified}
	if a.Provider != nil {
		h.provider = *a.Provider
	}
	if a.SubjectID != nil {
		h.subject = *a.SubjectID
	}
	if a.Label != nil {
		h.label = *a.Label
	}
	return h
}

const selectAssignment = `SELECT a.id::text, a.device_id::text, a.kind, a.provider, a.subject_id, s.user_name, s.display_name, s.id::text, a.label, a.source, a.verified, a.started_at, a.ended_at, a.end_reason, a.oidc_identity_id
FROM device_directory_assignments a ` + AssignmentDirectoryJoinSQL

// AssignmentDirectoryJoinSQL resolves the same directory identity for the
// assignment read and for fleet search. The assignment is aliased as a and
// the directory projection as s. No OIDC-private fields are projected.
const AssignmentDirectoryJoinSQL = `LEFT JOIN LATERAL (
	-- A replaced client under the same issuer has its own identity for the same
	-- subject. Take one: a provisioned one first, then the active namespace's,
	-- else the latest. directoryUsers picks by the same order.
	SELECT identity.id, scim.user_name, CASE WHEN person.display_name_source = 'scim' THEN person.display_name END AS display_name
	FROM oidc_identities identity
	JOIN oidc_connections connection ON connection.id = identity.connection_id
	JOIN users person ON person.id = identity.user_id
	LEFT JOIN scim_identities scim ON scim.oidc_identity_id = identity.id
	WHERE a.kind = 'user' AND identity.issuer = a.provider AND identity.subject = a.subject_id
	ORDER BY (scim.id IS NOT NULL) DESC, (connection.state = 'active') DESC, scim.created_at DESC NULLS LAST, identity.created_at DESC, identity.id LIMIT 1
) s ON true`

func scanAssignment(row pgx.Row) (Assignment, error) {
	var a Assignment
	var kind, source string
	err := row.Scan(&a.ID, &a.DeviceID, &kind, &a.Provider, &a.SubjectID, &a.UserName, &a.DisplayName, &a.DirectoryUserID, &a.Label, &source, &a.Verified, &a.StartedAt, &a.EndedAt, &a.EndReason, &a.identityID)
	a.Kind, a.Source = Kind(kind), Source(source)
	a.StartedAt = a.StartedAt.UTC()
	if a.EndedAt != nil {
		value := a.EndedAt.UTC()
		a.EndedAt = &value
	}
	return a, err
}

func one(ctx context.Context, db DBTX, where string, args ...any) (Assignment, bool, error) {
	a, err := scanAssignment(db.QueryRow(ctx, selectAssignment+" WHERE "+where, args...))
	if errors.Is(err, pgx.ErrNoRows) {
		return Assignment{}, false, nil
	}
	if err != nil {
		return Assignment{}, false, ErrUnavailable
	}
	return a, true, nil
}

func byEnrolment(ctx context.Context, db DBTX, id string) (Assignment, bool, error) {
	return one(ctx, db, "a.enrolment_id = $1::uuid", id)
}
func byID(ctx context.Context, db DBTX, id string) (Assignment, bool, error) {
	return one(ctx, db, "a.id = $1::uuid", id)
}
func liveFor(ctx context.Context, db DBTX, deviceID string) (Assignment, bool, error) {
	return one(ctx, db, "a.device_id = $1::uuid AND a.ended_at IS NULL", deviceID)
}

// Read returns the directory section of a device record: who holds it now and
// up to limit earlier assignments, newest first. A device with no live
// assignment reads as unassigned.
func Read(ctx context.Context, db DBTX, deviceID string, limit int) (View, error) {
	if _, err := canonicalid.Read(deviceID); err != nil || limit < 0 {
		return View{}, ErrInvalidInput
	}
	view := View{Holder: HolderUnassigned, History: []Assignment{}}
	rows, err := db.Query(ctx, selectAssignment+` WHERE a.device_id = $1::uuid ORDER BY a.started_at DESC, a.id DESC LIMIT $2`, deviceID, limit+1)
	if err != nil {
		return View{}, ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		a, err := scanAssignment(rows)
		if err != nil {
			return View{}, ErrUnavailable
		}
		if a.EndedAt == nil && view.Current == nil {
			current := a
			view.Current = &current
			switch a.Kind {
			case KindUser:
				view.Holder = HolderUser
			case KindShared:
				view.Holder = HolderShared
			default:
				view.Holder = HolderLabel
			}
			continue
		}
		if len(view.History) < limit {
			view.History = append(view.History, a)
		}
	}
	if rows.Err() != nil {
		return View{}, ErrUnavailable
	}
	return view, nil
}

// Read is the package function on the service's pool.
func (service *Service) Read(ctx context.Context, deviceID string, limit int) (View, error) {
	return Read(ctx, service.pool, deviceID, limit)
}
