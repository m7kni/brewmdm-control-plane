// Package lostmode implements Lost Mode and device location for supervised
// iPhones and iPads: EnableLostMode, DisableLostMode, PlayLostModeSound and
// DeviceLocation, plus the audited read of the retained location fix.
package lostmode

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/plist"
)

var (
	ErrInvalid   = errors.New("invalid Lost Mode request")
	ErrForbidden = errors.New("lost mode requires current capability authority")
	ErrConflict  = errors.New("lost mode request conflicts with current state")
	// ErrIneligible means the canonical target cannot take the command: not an
	// iPhone or iPad, not supervised, User Enrollment, a user channel or an
	// issued access right that does not permit it.
	ErrIneligible = errors.New("lost mode target is ineligible")
)

// MaximumFieldLength bounds each operator-entered Lost Mode string, matching
// the existing remote-operation account-name bound.
const MaximumFieldLength = 255

type Request struct {
	Command     string `json:"command"`
	Message     string `json:"message,omitempty"`
	PhoneNumber string `json:"phoneNumber,omitempty"`
	Footnote    string `json:"footnote,omitempty"`
}

type Receipt struct {
	EnrolmentID uuid.UUID `json:"enrolmentId"`
	CommandUUID uuid.UUID `json:"commandUuid"`
	Command     string    `json:"command"`
	State       string    `json:"state"`
	RequestedAt time.Time `json:"requestedAt"`
}

// Location is the retained fix returned to an authorised reader.
type Location struct {
	Latitude           float64    `json:"latitude"`
	Longitude          float64    `json:"longitude"`
	HorizontalAccuracy *float64   `json:"horizontalAccuracy"`
	VerticalAccuracy   *float64   `json:"verticalAccuracy"`
	Altitude           *float64   `json:"altitude"`
	Speed              *float64   `json:"speed"`
	Course             *float64   `json:"course"`
	ReportedAt         *time.Time `json:"reportedAt"`
	ReceivedAt         time.Time  `json:"receivedAt"`
	RetainedUntil      time.Time  `json:"retainedUntil"`
}

// LocationRead is the audited read result; Location is nil when no unexpired
// fix is retained.
type LocationRead struct {
	Location *Location `json:"location"`
}

type Service struct {
	pool      *pgxpool.Pool
	appender  audit.Appender
	retention time.Duration
	// retentionSource, when set, is the runtime retention read per location
	// read (WithLocationRetentionSource).
	retentionSource func(context.Context, pgx.Tx) time.Duration
}

func NewService(pool *pgxpool.Pool, appender audit.Appender) *Service {
	return &Service{pool: pool, appender: appender, retention: mdmcommand.DefaultLocationRetention}
}

// WithLocationRetention applies the currently configured retention to reads,
// so lowering it also shortens fixes recorded under a longer setting. A value
// outside the bounds is refused at configuration load and ignored here.
func (s *Service) WithLocationRetention(retention time.Duration) *Service {
	if validRetention(retention) {
		s.retention = retention
	}
	return s
}

// WithLocationRetentionSource makes each location read take its retention
// from source, the Owner's runtime setting, so lowering it shortens every fix
// at the next read. A value outside the bounds is ignored. The source reads
// through tx, the read's own transaction.
func (s *Service) WithLocationRetentionSource(source func(context.Context, pgx.Tx) time.Duration) *Service {
	s.retentionSource = source
	return s
}

func validRetention(retention time.Duration) bool {
	return retention >= mdmcommand.MinimumLocationRetention && retention <= mdmcommand.MaximumLocationRetention
}

// Commands is the closed Lost Mode command set.
var Commands = []string{"EnableLostMode", "PlayLostModeSound", "DeviceLocation", "DisableLostMode"}

// ValidRequest admits only the four Lost Mode commands. Text fields are
// accepted only on EnableLostMode, which needs a message or a phone number.
// Field values are command data and never audit data.
func ValidRequest(r Request) bool {
	switch r.Command {
	case "EnableLostMode":
		return (r.Message != "" || r.PhoneNumber != "") && validField(r.Message) && validField(r.PhoneNumber) && validField(r.Footnote)
	case "DisableLostMode", "PlayLostModeSound", "DeviceLocation":
		return r.Message == "" && r.PhoneNumber == "" && r.Footnote == ""
	default:
		return false
	}
}

func validField(value string) bool {
	if value == "" {
		return true
	}
	return utf8.ValidString(value) && utf8.RuneCountInString(value) <= MaximumFieldLength && strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}

// Eligible reports the gating decision for one command on a canonical target,
// using the generated Apple support metadata: iOS only, supervised only, User
// Enrollment forbidden, device channel only.
func Eligible(command string, target schema.Target) error {
	if target.OS != "iOS" || target.Channel != "device" || target.Scope != "system" || target.Enrollment == "user" {
		return ErrIneligible
	}
	if err := schema.Validate(schema.FamilyCommand, command, target); err != nil {
		return errors.Join(ErrIneligible, err)
	}
	return nil
}

func (s *Service) Enqueue(ctx context.Context, session auth.Session, enrolment uuid.UUID, r Request, key string) (Receipt, error) {
	if s == nil || s.pool == nil || s.appender == nil || enrolment == uuid.Nil || !ValidRequest(r) || !adminapi.MDMIdempotencyKeyLengthOK(len(key)) || strings.ContainsFunc(key, func(c rune) bool { return c < '!' || c > '~' }) {
		return Receipt{}, ErrInvalid
	}
	actor, sessionID, err := auth.OperationIdentity(session)
	if err != nil {
		return Receipt{}, ErrForbidden
	}
	encoded, err := json.Marshal(struct {
		Enrolment uuid.UUID
		Request   Request
	}{enrolment, r})
	if err != nil {
		return Receipt{}, err
	}
	fingerprint := sha256.Sum256(encoded)
	clear(encoded)
	// The receipt table is shared with remote operations; the domain prefix
	// keeps the two idempotency namespaces disjoint.
	digest := auth.OperationDigest(session, "brewmdm.mdm-lost-mode/v1:"+actor.String()+":"+key)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Receipt{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); errors.Is(err, pgx.ErrNoRows) {
		return Receipt{}, ErrConflict
	} else if err != nil {
		return Receipt{}, err
	}
	requireAuthority := func() error { return requireAuthority(ctx, tx, actor, sessionID, authz.MDMLostModeManage) }
	if err = requireAuthority(); err != nil {
		return Receipt{}, err
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.mdm-lost-mode-receipt/v1:"+hex.EncodeToString(digest[:])); err != nil {
		return Receipt{}, err
	}
	if err = requireAuthority(); err != nil {
		return Receipt{}, err
	}
	var storedFingerprint, storedBody []byte
	err = tx.QueryRow(ctx, `SELECT request_fingerprint,response_json FROM mdm_remote_operation_receipts WHERE idempotency_digest=$1 AND actor_user_id=$2`, digest[:], actor).Scan(&storedFingerprint, &storedBody)
	if err == nil {
		if !bytes.Equal(fingerprint[:], storedFingerprint) {
			return Receipt{}, ErrConflict
		}
		var result Receipt
		if err = json.Unmarshal(storedBody, &result); err != nil {
			return Receipt{}, err
		}
		if err = tx.Commit(ctx); err != nil {
			return Receipt{}, err
		}
		return result, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Receipt{}, err
	}
	var channel string
	if err = tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); errors.Is(err, pgx.ErrNoRows) {
		return Receipt{}, ErrConflict
	} else if err != nil {
		return Receipt{}, err
	}
	if err = mdmboundary.LockDeviceChannel(ctx, tx, channel); err != nil {
		return Receipt{}, err
	}
	if err = mdmboundary.RequireActiveDeviceChannel(ctx, tx, channel); errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		return Receipt{}, ErrConflict
	} else if err != nil {
		return Receipt{}, err
	}
	var rights int64
	err = tx.QueryRow(ctx, `SELECT r.rights_mask FROM mdm_enrolments e JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id WHERE e.id=$1 AND e.device_channel_id=$2 AND e.enabled AND NOT e.checked_out FOR UPDATE OF e`, enrolment, channel).Scan(&rights)
	if errors.Is(err, pgx.ErrNoRows) {
		return Receipt{}, ErrConflict
	}
	if err != nil {
		return Receipt{}, err
	}
	// Row locks may block while the session expires or loses its authority. Use
	// database time again only after every target/queue-position lock is held.
	if err = requireAuthority(); err != nil {
		return Receipt{}, err
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if err != nil {
		return Receipt{}, err
	}
	if err = Eligible(r.Command, target); err != nil {
		return Receipt{}, ErrIneligible
	}
	right, err := schema.RequiredAccessRight(r.Command, target)
	if err != nil {
		return Receipt{}, ErrIneligible
	}
	if err = schema.CheckAccessRight(rights, right); err != nil {
		return Receipt{}, ErrIneligible
	}
	fields := map[string]any{"RequestType": r.Command}
	if r.Command == "EnableLostMode" {
		for key, value := range map[string]string{"Message": r.Message, "PhoneNumber": r.PhoneNumber, "Footnote": r.Footnote} {
			if value == "" {
				continue
			}
			if err = schema.ValidateKey(schema.FamilyCommand, r.Command, key, target); err != nil {
				return Receipt{}, ErrIneligible
			}
			fields[key] = value
		}
	}
	commandID, commandUUID := uuid.New(), uuid.New()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID.String(), "Command": fields})
	if err != nil {
		return Receipt{}, err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return Receipt{}, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at,agent_use_id,requested_by_user_id,request_authority) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, commandID, commandUUID.String(), r.Command, raw, now.Add(mdmcommand.DefaultCommandTTL), session.AgentUseID(), actor, authz.MDMLostModeManage); err != nil {
		return Receipt{}, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT $1,$2,$3,COALESCE(MAX(queue_position),0)+1,'queued' FROM mdm_enrolment_queue WHERE enrolment_id=$2`, uuid.New(), enrolment, commandID); err != nil {
		return Receipt{}, err
	}
	entry, err := audit.NewMDMLostModeRequested(actor, enrolment, commandUUID, r.Command, now)
	if err != nil {
		return Receipt{}, err
	}
	if err = s.appender.Append(ctx, tx, entry); err != nil {
		return Receipt{}, err
	}
	result := Receipt{enrolment, commandUUID, r.Command, "queued", now.UTC()}
	body, err := json.Marshal(result)
	if err != nil {
		return Receipt{}, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_remote_operation_receipts(idempotency_digest,actor_user_id,request_fingerprint,response_json,created_at) VALUES($1,$2,$3,$4,$5)`, digest[:], actor, fingerprint[:], body, now); err != nil {
		return Receipt{}, err
	}
	if err = requireAuthority(); err != nil {
		return Receipt{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return Receipt{}, err
	}
	return result, nil
}

// ReadLocation returns the enrolment's unexpired fix and appends one value-free
// audit event in the same transaction, whether or not a fix is retained. An
// expired fix is deleted rather than returned.
func (s *Service) ReadLocation(ctx context.Context, session auth.Session, enrolment uuid.UUID) (LocationRead, error) {
	if s == nil || s.pool == nil || s.appender == nil || enrolment == uuid.Nil {
		return LocationRead{}, ErrInvalid
	}
	actor, sessionID, err := auth.OperationIdentity(session)
	if err != nil {
		return LocationRead{}, ErrForbidden
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return LocationRead{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = requireAuthority(ctx, tx, actor, sessionID, authz.MDMLocationRead); err != nil {
		return LocationRead{}, err
	}
	// The fix belongs to an active holder only. A disabled, checked-out or
	// retired enrolment is refused before anything is read or audited, and its
	// fix is never disclosed.
	var channel string
	var enabled, checkedOut bool
	err = tx.QueryRow(ctx, `SELECT device_channel_id,enabled,checked_out FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel, &enabled, &checkedOut)
	if errors.Is(err, pgx.ErrNoRows) {
		return LocationRead{}, ErrConflict
	}
	if err != nil {
		return LocationRead{}, err
	}
	if !enabled || checkedOut {
		return LocationRead{}, ErrConflict
	}
	if err = mdmboundary.RequireActiveDeviceChannel(ctx, tx, channel); errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		return LocationRead{}, ErrConflict
	} else if err != nil {
		return LocationRead{}, err
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if errors.Is(err, pgx.ErrNoRows) {
		return LocationRead{}, ErrConflict
	}
	if err != nil {
		return LocationRead{}, err
	}
	if err = Eligible("DeviceLocation", target); err != nil {
		return LocationRead{}, ErrIneligible
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return LocationRead{}, err
	}
	retention := s.retention
	if s.retentionSource != nil {
		retention = s.retentionSource(ctx, tx)
	}
	if !validRetention(retention) {
		retention = mdmcommand.DefaultLocationRetention
	}
	if _, err = tx.Exec(ctx, `DELETE FROM mdm_device_locations WHERE enrolment_id=$1 AND (expires_at<=$2 OR received_at+make_interval(secs => $3)<=$2)`, enrolment, now, retention.Seconds()); err != nil {
		return LocationRead{}, err
	}
	var location Location
	err = tx.QueryRow(ctx, `SELECT latitude,longitude,horizontal_accuracy,vertical_accuracy,altitude,speed,course,reported_at,received_at,LEAST(expires_at,received_at+make_interval(secs => $3)) FROM mdm_device_locations WHERE enrolment_id=$1 AND expires_at>$2 AND received_at+make_interval(secs => $3)>$2`, enrolment, now, retention.Seconds()).
		Scan(&location.Latitude, &location.Longitude, &location.HorizontalAccuracy, &location.VerticalAccuracy, &location.Altitude, &location.Speed, &location.Course, &location.ReportedAt, &location.ReceivedAt, &location.RetainedUntil)
	result := LocationRead{}
	switch {
	case err == nil:
		location.ReceivedAt, location.RetainedUntil = location.ReceivedAt.UTC(), location.RetainedUntil.UTC()
		if location.ReportedAt != nil {
			reported := location.ReportedAt.UTC()
			location.ReportedAt = &reported
		}
		result.Location = &location
	case errors.Is(err, pgx.ErrNoRows):
	default:
		return LocationRead{}, err
	}
	entry, err := audit.NewMDMLocationRead(actor, enrolment, result.Location != nil, now)
	if err != nil {
		return LocationRead{}, err
	}
	if err = s.appender.Append(ctx, tx, entry); err != nil {
		return LocationRead{}, err
	}
	if sessionID == uuid.Nil {
		if err = requireAuthority(ctx, tx, actor, sessionID, authz.MDMLocationRead); err != nil {
			return LocationRead{}, err
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return LocationRead{}, err
	}
	return result, nil
}

// SweepExpiredLocations deletes every fix past its recorded expiry or past the
// currently configured retention, whichever is sooner, and every fix whose
// enrolment is disabled, checked out or on a retired device channel. It is the maintenance
// half of retention; reads also refuse an expired row.
func SweepExpiredLocations(ctx context.Context, pool *pgxpool.Pool, now time.Time, retention time.Duration) (int64, error) {
	if pool == nil || now.IsZero() || !validRetention(retention) {
		return 0, ErrInvalid
	}
	tag, err := pool.Exec(ctx, `DELETE FROM mdm_device_locations location WHERE location.expires_at<=$1 OR location.received_at+make_interval(secs => $2)<=$1
 OR EXISTS(SELECT 1 FROM mdm_enrolments e WHERE e.id=location.enrolment_id AND (NOT e.enabled OR e.checked_out
  OR EXISTS(SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)))`, now.UTC(), retention.Seconds())
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// requireAuthority is the routine capability check on the signed-in session
// (owner decision P4, #1550: Lost Mode is not step-up): Owner and Admin hold
// both Lost Mode capabilities, and an Owner session still needs its native
// credential, exactly as the capability helper requires.
func requireAuthority(ctx context.Context, tx pgx.Tx, actor, sessionID uuid.UUID, capability authz.Capability) error {
	if sessionID == uuid.Nil {
		err := auth.RequireAgentOperation(ctx, tx, actor, capability, false)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	if err = auth.RequireRoutineSessionCapability(ctx, tx, actor, sessionID, now, capability); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return err
	}
	return nil
}
