package recoverylock

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/escrowcustody"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

var (
	ErrInvalid     = errors.New("recovery lock request is invalid")
	ErrForbidden   = errors.New("recovery lock requires fresh native Owner authority")
	ErrConflict    = errors.New("recovery lock request conflicts with current custody")
	ErrNotFound    = errors.New("recovery lock custody not found")
	ErrIneligible  = errors.New("recovery lock target is ineligible")
	ErrUnavailable = errors.New("recovery lock custody unavailable")
)

// StatusCapability gates the value-free custody status and readiness. Every
// change and every reveal requires fresh administrative authority.
const StatusCapability = authz.FleetRead

// Operations an Owner or Admin may request.
const (
	OperationSet    = "set"
	OperationRotate = "rotate"
	OperationClear  = "clear"
	OperationVerify = "verify"
	// OperationAdopt re-binds a password stored under an earlier Authenticate
	// generation or enrolment (a Mac that re-enrolled without erase and kept
	// its lock) to the current one, after VerifyRecoveryLock confirms it.
	OperationAdopt = "adopt"
)

const (
	commandSet    = "SetRecoveryLock"
	commandVerify = "VerifyRecoveryLock"
)

// Service is Recovery Lock custody. It is also the connect queue's
// materialiser and result observer for SetRecoveryLock and VerifyRecoveryLock.
type Service struct {
	pool     *pgxpool.Pool
	custody  mdmboundary.EscrowCustody
	appender audit.Appender
}

func NewService(pool *pgxpool.Pool, custody mdmboundary.EscrowCustody, appender audit.Appender) *Service {
	return &Service{pool: pool, custody: custody, appender: appender}
}

var (
	_ mdmcommand.SecretMaterialiser   = (*Service)(nil)
	_ mdmcommand.SecretResultObserver = (*Service)(nil)
)

func sessionIdentity(session auth.Session) (uuid.UUID, uuid.UUID, error) {
	actor, err := canonicalid.Read(session.UserID)
	if err != nil {
		return uuid.Nil, uuid.Nil, ErrForbidden
	}
	sessionID, err := canonicalid.Read(session.ID)
	if err != nil || session.Scope != auth.GeneralSession {
		return uuid.Nil, uuid.Nil, ErrForbidden
	}
	return actor, sessionID, nil
}

// requireOwner is the fresh administrative predicate, locked through commit.
func requireOwner(ctx context.Context, tx pgx.Tx, actor, sessionID uuid.UUID) error {
	if sessionID == uuid.Nil {
		err := auth.RequireAgentOperation(ctx, tx, actor, "", true)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	if err = auth.RequireFreshNativeAdministrativeSession(ctx, tx, actor, sessionID, now); err != nil {
		return ErrForbidden
	}
	return nil
}

// preflightOwner finishes, releasing its connection, before any custody work.
func (s *Service) preflightOwner(ctx context.Context, actor, sessionID uuid.UUID) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	return requireOwner(ctx, tx, actor, sessionID)
}

// Credential is one value-free custody version.
type Credential struct {
	CredentialID      uuid.UUID  `json:"credentialId"`
	Operation         string     `json:"operation"`
	State             string     `json:"state"`
	GenerationCurrent bool       `json:"generationCurrent"`
	Revealable        bool       `json:"revealable"`
	RequestedAt       time.Time  `json:"requestedAt"`
	ResolvedAt        *time.Time `json:"resolvedAt"`
}

// Status is the per-device Recovery Lock projection. It never carries a
// password. Support and Reason are the lock read model's verdict for the
// enrolment; Enabled is the device's own SecurityInfo report.
type Status struct {
	EnrolmentID uuid.UUID    `json:"enrolmentId"`
	Support     string       `json:"support"`
	Reason      *string      `json:"reason"`
	Enabled     *bool        `json:"enabled"`
	ObservedAt  *time.Time   `json:"observedAt"`
	Readiness   Readiness    `json:"readiness"`
	Credentials []Credential `json:"credentials"`
}

// Status returns the value-free custody projection for one enrolment's device.
func (s *Service) Status(ctx context.Context, session auth.Session, enrolment uuid.UUID) (Status, error) {
	if s == nil || s.pool == nil || enrolment == uuid.Nil {
		return Status{}, ErrInvalid
	}
	actor, sessionID, err := auth.OperationIdentity(session)
	if err != nil {
		return Status{}, ErrForbidden
	}
	out := Status{EnrolmentID: enrolment, Credentials: []Credential{}}
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if session.AgentGrant != nil {
			err = auth.RequireAgentDeviceSecrets(ctx, tx, session, StatusCapability, false)
		} else {
			err = auth.RequireSessionCapabilityRead(ctx, tx, actor, sessionID, now, StatusCapability)
		}
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return err
		}
		var channel string
		var active bool
		if err = tx.QueryRow(ctx, `SELECT device_channel_id, enabled AND NOT checked_out FROM mdm_enrolments WHERE id=$1 AND user_channel_id IS NULL`, enrolment).Scan(&channel, &active); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		report, err := recoveryLockSupport(ctx, tx, enrolment, channel, active)
		if err != nil {
			return err
		}
		out.Support, out.Reason = report.Support, report.Reason
		facts, err := readDeviceFacts(ctx, tx, channel)
		if err != nil {
			return err
		}
		if facts.ActiveEnrolment == enrolment {
			enabled, observed, err := readRecoveryLockReport(ctx, tx, enrolment)
			if err != nil {
				return err
			}
			if enabled != nil {
				out.Enabled, out.ObservedAt = enabled, &observed
			}
		}
		relevant, err := readVersions(ctx, tx, facts, maximumReadinessVersions, selectRelevant, false)
		if err != nil {
			return err
		}
		if out.Readiness, err = recoveryLockReadiness(ctx, tx, facts, relevant); err != nil {
			return err
		}
		listed, err := statusVersions(ctx, tx, facts, enrolment, relevant)
		if err != nil {
			return err
		}
		for _, v := range listed {
			state := v.disclosureState(listed)
			out.Credentials = append(out.Credentials, Credential{CredentialID: v.id, Operation: v.operation, State: state, GenerationCurrent: v.fresh(), Revealable: v.revealable() && mayReveal(enrolment, facts, v), RequestedAt: v.requestedAt, ResolvedAt: v.resolvedAt})
		}
		return nil
	})
	if err != nil {
		return Status{}, err
	}
	return out, nil
}

// MaximumStatusCredentials bounds the versions one status read lists: every
// version the device may still hold, then the newest of the rest.
const MaximumStatusCredentials = maximumReadinessVersions + maximumListedVersions

// statusVersions lists what one enrolment may see, newest first. Every version
// the device may still hold is listed, so failed or superseded history can
// never window it out; only that history is bounded. The device's active
// enrolment sees the channel, because a version stored before a re-enrolment
// is its to adopt. Any other enrolment sees only its own versions.
func statusVersions(ctx context.Context, tx pgx.Tx, facts deviceFacts, enrolment uuid.UUID, relevant []version) ([]version, error) {
	wholeChannel := enrolment == facts.ActiveEnrolment
	visible := func(v version) bool { return wholeChannel || v.enrolment == enrolment }
	out := make([]version, 0, len(relevant)+maximumListedVersions)
	held := make(map[uuid.UUID]struct{}, len(relevant))
	for _, v := range relevant {
		if visible(v) && v.revealable() {
			held[v.id] = struct{}{}
			out = append(out, v)
		}
	}
	limit := len(held) + maximumListedVersions
	if !wholeChannel {
		var err error
		if limit, err = channelRowsCovering(ctx, tx, facts.Channel, enrolment, limit); err != nil {
			return nil, err
		}
	}
	rows, err := readVersions(ctx, tx, facts, limit, selectAll, false)
	if err != nil {
		return nil, err
	}
	history := 0
	for _, v := range rows {
		if _, kept := held[v.id]; kept || !visible(v) || history == maximumListedVersions {
			continue
		}
		history++
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b version) int {
		if order := b.requestedAt.Compare(a.requestedAt); order != 0 {
			return order
		}
		return bytes.Compare(b.id[:], a.id[:])
	})
	return out, nil
}

// channelRowsCovering is how many of the channel's newest rows it takes to
// include the enrolment's newest count rows, so that another enrolment's later
// rows cannot window this one's out of a channel-ordered read.
func channelRowsCovering(ctx context.Context, tx pgx.Tx, channel string, enrolment uuid.UUID, count int) (int, error) {
	var rows int
	err := tx.QueryRow(ctx, `WITH ranked AS (
  SELECT enrolment_id, row_number() OVER (ORDER BY requested_at DESC, id DESC) AS position
  FROM mdm_recovery_lock_custody WHERE device_channel_id=$1
), own AS (
  SELECT position, row_number() OVER (ORDER BY position) AS nth FROM ranked WHERE enrolment_id=$2
)
SELECT COALESCE((SELECT position FROM own WHERE nth=$3::bigint), (SELECT count(*) FROM ranked))`, channel, enrolment, count).Scan(&rows)
	return rows, err
}

// mayReveal is the reveal authority over one version: the enrolment that owns
// it, in any lifecycle state, because a Mac that left management may still be
// locked; or the device's active enrolment reading a version stored under an
// earlier enrolment that it has not adopted. Any other enrolment id never
// reveals. The caller's enrolment id is never nil.
func mayReveal(enrolment uuid.UUID, facts deviceFacts, v version) bool {
	return v.enrolment == enrolment || enrolment == facts.ActiveEnrolment
}

// Readiness returns the combined value-free lock credential readiness.
func (s *Service) Readiness(ctx context.Context, session auth.Session, enrolment uuid.UUID) (LockReadiness, error) {
	if s == nil || s.pool == nil || enrolment == uuid.Nil {
		return LockReadiness{}, ErrInvalid
	}
	var actor, sessionID uuid.UUID
	var err error
	if session.AgentGrant == nil {
		if actor, sessionID, err = sessionIdentity(session); err != nil {
			return LockReadiness{}, err
		}
	}
	var out LockReadiness
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		// Readiness carries no lock credential, so an admitted agent grant
		// issued by an Owner or Admin may read it; it is rechecked in this snapshot.
		if session.AgentGrant != nil {
			err = auth.RequireAgentGrant(ctx, tx, session, StatusCapability, false)
		} else {
			err = auth.RequireSessionCapabilityRead(ctx, tx, actor, sessionID, now, StatusCapability)
		}
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return err
		}
		out, err = ReadLockReadiness(ctx, tx, enrolment)
		return err
	})
	if err != nil {
		return LockReadiness{}, err
	}
	return out, nil
}

// recoveryLockSupport is the lock read model's Recovery Lock verdict for one
// enrolment, from the same generated command rules and stored facts.
func recoveryLockSupport(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, channel string, active bool) (deviceread.LockReport, error) {
	if !active {
		return deviceread.ProjectLockState(deviceread.LockEvidence{}).RecoveryLock, nil
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if errors.Is(err, pgx.ErrNoRows) {
		return deviceread.ProjectLockState(deviceread.LockEvidence{}).RecoveryLock, nil
	}
	if err != nil {
		return deviceread.LockReport{}, err
	}
	var appleSilicon *bool
	if err = tx.QueryRow(ctx, `SELECT apple_silicon FROM mdm_devices WHERE device_channel_id=$1`, channel).Scan(&appleSilicon); err != nil {
		return deviceread.LockReport{}, err
	}
	return deviceread.ProjectLockState(deviceread.LockEvidence{Active: true, Target: target, AppleSilicon: appleSilicon}).RecoveryLock, nil
}

// ChangeRequest is one Owner change. CredentialID names the uncertain version
// a verify re-checks or the stale version an adoption presents, and is empty
// for every other operation.
type ChangeRequest struct {
	Operation    string
	CredentialID uuid.UUID
}

// ValidChangeRequest reports whether the request names a known operation with
// a credential exactly when that operation takes one.
func ValidChangeRequest(r ChangeRequest) bool {
	switch r.Operation {
	case OperationSet, OperationRotate, OperationClear:
		return r.CredentialID == uuid.Nil
	case OperationVerify, OperationAdopt:
		return r.CredentialID != uuid.Nil
	default:
		return false
	}
}

// Receipt is the value-free queued-change receipt.
type Receipt struct {
	EnrolmentID  uuid.UUID `json:"enrolmentId"`
	CredentialID uuid.UUID `json:"credentialId"`
	CommandUUID  uuid.UUID `json:"commandUuid"`
	Operation    string    `json:"operation"`
	State        string    `json:"state"`
	RequestedAt  time.Time `json:"requestedAt"`
}

// RequestChange queues one Recovery Lock change for one active Apple silicon
// Mac device-channel enrolment. Authority is a confirmed Owner or Admin session,
// re-proved inside the transaction after every lock. Set needs no held
// credential and a device that does not report a lock; rotate and clear
// present the current version's password; verify re-checks one uncertain
// version; adopt presents a stale stored version in VerifyRecoveryLock and
// makes a current-generation copy of it current only if the device confirms
// it. The server generates every new password, or re-seals the adopted one
// under the new version's identity, before the transaction opens; the queued
// command is only the sealed placeholder. A
// repeated Idempotency-Key returns the original receipt, and the same key with
// a different request conflicts.
func (s *Service) RequestChange(ctx context.Context, session auth.Session, enrolment uuid.UUID, r ChangeRequest, key string) (Receipt, error) {
	if s == nil || s.pool == nil || s.custody == nil || s.appender == nil || enrolment == uuid.Nil || !ValidChangeRequest(r) || !adminapi.MDMIdempotencyKeyOK(key) {
		return Receipt{}, ErrInvalid
	}
	actor, sessionID, err := auth.OperationIdentity(session)
	if err != nil {
		return Receipt{}, ErrForbidden
	}
	if err = s.preflightOwner(ctx, actor, sessionID); err != nil {
		return Receipt{}, err
	}
	// The receipt table is shared with remote operations, Lost Mode and
	// destructive commands; the domain prefix keeps the namespaces disjoint.
	digest := auth.OperationDigest(session, "brewmdm.mdm-recovery-lock/v1:"+actor.String()+":"+key)
	encoded, err := json.Marshal(struct {
		Enrolment  uuid.UUID
		Operation  string
		Credential uuid.UUID
	}{enrolment, r.Operation, r.CredentialID})
	if err != nil {
		return Receipt{}, err
	}
	fingerprint := sha256.Sum256(encoded)
	var prepared *heldSecret
	if r.Operation == OperationSet || r.Operation == OperationRotate {
		password, err := generatePassword(rand.Reader)
		if err != nil {
			return Receipt{}, ErrUnavailable
		}
		record := uuid.New()
		sealed, err := sealPassword(ctx, s.custody, record, password)
		clear(password)
		if err != nil {
			return Receipt{}, ErrUnavailable
		}
		prepared = &heldSecret{id: record, sealed: sealed}
	}
	if r.Operation == OperationAdopt {
		if prepared, err = s.prepareAdoption(ctx, enrolment, r.CredentialID); err != nil {
			return Receipt{}, err
		}
	}
	return s.requestChange(ctx, actor, sessionID, enrolment, r, digest, fingerprint, prepared)
}

// prepareAdoption opens the stale version's password and seals it again under
// a new version identity, holding no transaction. Every eligibility check is
// made, under lock, by the transaction that writes the new version; the
// sealed password of a version never changes, so the copy matches it.
func (s *Service) prepareAdoption(ctx context.Context, enrolment, source uuid.UUID) (*heldSecret, error) {
	held, err := func() (heldSecret, error) {
		tx, err := s.pool.Begin(ctx)
		if err != nil {
			return heldSecret{}, err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		var channel string
		if err = tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1 AND user_channel_id IS NULL`, enrolment).Scan(&channel); errors.Is(err, pgx.ErrNoRows) {
			return heldSecret{}, ErrNotFound
		} else if err != nil {
			return heldSecret{}, err
		}
		held, err := readSealed(ctx, tx, source, channel)
		if errors.Is(err, pgx.ErrNoRows) {
			return heldSecret{}, ErrNotFound
		}
		return held, err
	}()
	if err != nil {
		return nil, err
	}
	password, err := openPassword(ctx, s.custody, held.id, held.sealed)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer clear(password)
	record := uuid.New()
	sealed, err := sealPassword(ctx, s.custody, record, password)
	if err != nil {
		return nil, ErrUnavailable
	}
	return &heldSecret{id: record, sealed: sealed}, nil
}

func (s *Service) requestChange(ctx context.Context, actor, sessionID, enrolment uuid.UUID, r ChangeRequest, digest, fingerprint [32]byte, prepared *heldSecret) (Receipt, error) {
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
	if err = requireOwner(ctx, tx, actor, sessionID); err != nil {
		return Receipt{}, err
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.mdm-recovery-lock-receipt/v1:"+hex.EncodeToString(digest[:])); err != nil {
		return Receipt{}, err
	}
	if err = requireOwner(ctx, tx, actor, sessionID); err != nil {
		return Receipt{}, err
	}
	var storedFingerprint, storedBody []byte
	err = tx.QueryRow(ctx, `SELECT request_fingerprint,response_json FROM mdm_remote_operation_receipts WHERE idempotency_digest=$1 AND actor_user_id=$2`, digest[:], actor).Scan(&storedFingerprint, &storedBody)
	if err == nil {
		if !bytes.Equal(fingerprint[:], storedFingerprint) {
			return Receipt{}, ErrConflict
		}
		var replay Receipt
		if err = json.Unmarshal(storedBody, &replay); err != nil {
			return Receipt{}, err
		}
		if err = tx.Commit(ctx); err != nil {
			return Receipt{}, err
		}
		return replay, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Receipt{}, err
	}
	var channel string
	if err = tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1 AND user_channel_id IS NULL`, enrolment).Scan(&channel); errors.Is(err, pgx.ErrNoRows) {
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
	// Row locks may outlast the freshness window: re-prove after them.
	if err = requireOwner(ctx, tx, actor, sessionID); err != nil {
		return Receipt{}, err
	}
	report, err := recoveryLockSupport(ctx, tx, enrolment, channel, true)
	if err != nil {
		return Receipt{}, err
	}
	if report.Support != deviceread.LockSupported {
		return Receipt{}, ErrIneligible
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if err != nil {
		return Receipt{}, err
	}
	requestType := commandSet
	if r.Operation == OperationVerify || r.Operation == OperationAdopt {
		requestType = commandVerify
	}
	right, err := schema.RequiredAccessRight(requestType, target)
	if err != nil || !schema.AllowsAccessRight(rights, right) {
		return Receipt{}, ErrIneligible
	}
	facts, err := readDeviceFacts(ctx, tx, channel)
	if err != nil {
		return Receipt{}, err
	}
	if !facts.Generation.Valid || facts.ActiveEnrolment != enrolment {
		// Without a recorded Authenticate generation no version could ever be
		// proved current, so none is created.
		return Receipt{}, ErrIneligible
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return Receipt{}, err
	}
	if err = s.settle(ctx, tx, facts, now); err != nil {
		return Receipt{}, err
	}
	var open bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_recovery_lock_custody WHERE device_channel_id=$1 AND state IN ('pending','verifying'))`, channel).Scan(&open); err != nil {
		return Receipt{}, err
	}
	if open {
		return Receipt{}, ErrConflict
	}
	var current pgtype.UUID
	if err = tx.QueryRow(ctx, `SELECT id FROM mdm_recovery_lock_custody WHERE device_channel_id=$1 AND state='current' AND authentication_generation=$2 AND enrolment_id=$3`, channel, facts.Generation, enrolment).Scan(&current); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Receipt{}, err
	}
	commandID, commandUUID := uuid.New(), uuid.New()
	credential := uuid.New()
	switch r.Operation {
	case OperationSet:
		if current.Valid {
			return Receipt{}, ErrConflict
		}
		// A lock the device reports set, with no password held for this
		// generation, cannot be changed: SetRecoveryLock needs the current one.
		enabled, _, err := readRecoveryLockReport(ctx, tx, enrolment)
		if err != nil {
			return Receipt{}, err
		}
		if enabled != nil && *enabled {
			return Receipt{}, ErrIneligible
		}
	case OperationRotate, OperationClear:
		if !current.Valid {
			return Receipt{}, ErrConflict
		}
	case OperationVerify:
		// Only an uncertain set or rotation has a password to verify; a clear
		// has none, so its uncertainty is resolved by the device's report or a
		// new change, never by VerifyRecoveryLock.
		var state, operation string
		err = tx.QueryRow(ctx, `SELECT state, operation FROM mdm_recovery_lock_custody WHERE id=$1 AND device_channel_id=$2 AND enrolment_id=$3 AND authentication_generation=$4 FOR UPDATE`, r.CredentialID, channel, enrolment, facts.Generation).Scan(&state, &operation)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && (state != StateUncertain || operation == OperationClear) {
			return Receipt{}, ErrConflict
		}
		if err != nil {
			return Receipt{}, err
		}
		credential = r.CredentialID
	case OperationAdopt:
		if err = adoptable(ctx, tx, facts, enrolment, current.Valid, r.CredentialID); err != nil {
			return Receipt{}, err
		}
	}
	if prepared != nil {
		credential = prepared.id
	}
	if err = enqueuePlaceholder(ctx, tx, enrolment, commandID, commandUUID, requestType, now, commandorigin.Personal(actor, auth.AdmittedUse(ctx), "secret-owner")); err != nil {
		return Receipt{}, err
	}
	state := StatePending
	switch r.Operation {
	case OperationVerify:
		state = StateVerifying
		if _, err = tx.Exec(ctx, `UPDATE mdm_recovery_lock_custody SET state='verifying', verify_command_id=$2, resolved_at=NULL, updated_at=$3 WHERE id=$1 AND state='uncertain'`, credential, commandID, now); err != nil {
			return Receipt{}, err
		}
	case OperationAdopt:
		// The adoption is verified by the one command it queues.
		state = StateVerifying
		sealed := prepared.sealed
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_recovery_lock_custody(id,device_channel_id,enrolment_id,authentication_generation,operation,state,current_from_id,command_id,verify_command_id,dek_generation,aad_version,nonce,ciphertext,tag,requested_by,requested_at,updated_at)
VALUES($1,$2,$3,$4,'adopt','verifying',$5,$6,$6,$7,$8,$9,$10,$11,$12,$13,$13)`, credential, channel, enrolment, facts.Generation, r.CredentialID, commandID, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag, actor, now); err != nil {
			return Receipt{}, err
		}
	case OperationClear:
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_recovery_lock_custody(id,device_channel_id,enrolment_id,authentication_generation,operation,state,current_from_id,command_id,requested_by,requested_at,updated_at)
VALUES($1,$2,$3,$4,'clear','pending',$5,$6,$7,$8,$8)`, credential, channel, enrolment, facts.Generation, current, commandID, actor, now); err != nil {
			return Receipt{}, err
		}
	default:
		var from any
		if r.Operation == OperationRotate {
			from = current
		}
		sealed := prepared.sealed
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_recovery_lock_custody(id,device_channel_id,enrolment_id,authentication_generation,operation,state,current_from_id,command_id,dek_generation,aad_version,nonce,ciphertext,tag,requested_by,requested_at,updated_at)
VALUES($1,$2,$3,$4,$5,'pending',$6,$7,$8,$9,$10,$11,$12,$13,$14,$14)`, credential, channel, enrolment, facts.Generation, r.Operation, from, commandID, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag, actor, now); err != nil {
			return Receipt{}, err
		}
	}
	entry, err := audit.NewMDMRecoveryLockChangeRequested(actor, enrolment, credential, commandUUID, r.Operation, now)
	if err != nil {
		return Receipt{}, err
	}
	if err = s.appender.Append(ctx, tx, entry); err != nil {
		return Receipt{}, err
	}
	result := Receipt{EnrolmentID: enrolment, CredentialID: credential, CommandUUID: commandUUID, Operation: r.Operation, State: state, RequestedAt: now.UTC()}
	body, err := json.Marshal(result)
	if err != nil {
		return Receipt{}, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_remote_operation_receipts(idempotency_digest,actor_user_id,request_fingerprint,response_json,created_at) VALUES($1,$2,$3,$4,$5)`, digest[:], actor, fingerprint[:], body, now); err != nil {
		return Receipt{}, err
	}
	if err = requireOwner(ctx, tx, actor, sessionID); err != nil {
		return Receipt{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return Receipt{}, err
	}
	return result, nil
}

// adoptable refuses an adoption unless the device's current generation holds
// no verified version, the device itself reports a Recovery Lock set in a
// SecurityInfo answer received during its current Authenticate generation,
// and the named version is a stale one whose password the device may still
// hold. The caller holds the device channel lock and has settled open
// versions.
func adoptable(ctx context.Context, tx pgx.Tx, facts deviceFacts, enrolment uuid.UUID, currentHeld bool, source uuid.UUID) error {
	if currentHeld {
		return ErrConflict
	}
	found, err := readVersionsWhere(ctx, tx, facts, 1, selectOne, source, true)
	if err != nil {
		return err
	}
	if len(found) != 1 {
		return ErrNotFound
	}
	if v := found[0]; v.fresh() || !v.sealed || !v.revealable() {
		return ErrConflict
	}
	enabled, observed, err := readRecoveryLockReport(ctx, tx, enrolment)
	if err != nil {
		return err
	}
	started, recorded, err := escrowcustody.ReadGenerationStart(ctx, tx, facts)
	if err != nil {
		return err
	}
	if enabled == nil || !*enabled || !recorded || !observed.After(started) {
		return ErrIneligible
	}
	return nil
}

// enqueuePlaceholder queues the exact sealed placeholder. The caller holds
// the enrolment's target-mutation lock, which serialises queue positions.
func enqueuePlaceholder(ctx context.Context, tx pgx.Tx, enrolment, commandID, commandUUID uuid.UUID, requestType string, now time.Time, origin commandorigin.Origin) error {
	if err := commandorigin.Insert(ctx, tx, origin, commandID, commandUUID.String(), requestType, []byte("BREWMDM-SEALED:"+requestType), now.Add(mdmcommand.DefaultCommandTTL)); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT $1,$2,$3,COALESCE(MAX(queue_position),0)+1,'queued' FROM mdm_enrolment_queue WHERE enrolment_id=$2`, uuid.New(), enrolment, commandID)
	return err
}

// settle persists the effective state of open versions that can no longer be
// answered (their command left the queue, or a new Authenticate or enrolment
// replaced theirs) and audits each as resolved. The caller holds the device
// channel lock.
//
// A retiring password the device has confirmed it no longer holds is
// superseded and audited the same way.
func (s *Service) settle(ctx context.Context, tx pgx.Tx, facts deviceFacts, now time.Time) error {
	open, err := readVersions(ctx, tx, facts, maximumReadinessVersions, selectSettle, true)
	if err != nil {
		return err
	}
	for _, v := range open {
		state := v.effective()
		if state == v.stored {
			continue
		}
		if v.stored == StateRetiring {
			err = s.retire(ctx, tx, v.id, v.enrolment, v.operation, now)
		} else {
			err = s.resolve(ctx, tx, v.id, v.enrolment, v.operation, state, now)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// retire supersedes one retiring version and audits it.
func (s *Service) retire(ctx context.Context, tx pgx.Tx, id, enrolment uuid.UUID, operation string, now time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE mdm_recovery_lock_custody SET state='superseded', updated_at=$2 WHERE id=$1 AND state='retiring'`, id, now)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrConflict
	}
	entry, err := audit.NewMDMRecoveryLockChangeResolved(audit.Server(), enrolment, id, operation, StateSuperseded, now)
	if err != nil {
		return err
	}
	return s.appender.Append(ctx, tx, entry)
}

// resolve moves one open version to a terminal state and audits the outcome.
func (s *Service) resolve(ctx context.Context, tx pgx.Tx, id, enrolment uuid.UUID, operation, state string, now time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE mdm_recovery_lock_custody SET state=$2, resolved_at=$3, updated_at=$3 WHERE id=$1 AND state IN ('pending','verifying')`, id, state, now)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrConflict
	}
	entry, err := audit.NewMDMRecoveryLockChangeResolved(audit.Server(), enrolment, id, operation, state, now)
	if err != nil {
		return err
	}
	return s.appender.Append(ctx, tx, entry)
}

// supersedeOthers retires every other current or retiring version for the
// device: the device has just verified the one becoming current, so it holds
// none of them.
func supersedeOthers(ctx context.Context, tx pgx.Tx, channel string, keep uuid.UUID, now time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE mdm_recovery_lock_custody SET state='superseded', updated_at=$3 WHERE device_channel_id=$1 AND state IN ('current','retiring') AND id<>$2`, channel, keep, now)
	return err
}

// retireCurrent marks the device's current version retiring once a clear is
// acknowledged: the device should no longer hold it, but it stays revealable
// until the device reports the lock off.
func retireCurrent(ctx context.Context, tx pgx.Tx, channel string, now time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE mdm_recovery_lock_custody SET state='retiring', updated_at=$2 WHERE device_channel_id=$1 AND state='current'`, channel, now)
	return err
}

// Reveal is the one response that carries a password. It is never cached,
// logged or stored.
type Reveal struct {
	EnrolmentID       uuid.UUID `json:"enrolmentId"`
	CredentialID      uuid.UUID `json:"credentialId"`
	Password          string    `json:"password"`
	State             string    `json:"state"`
	GenerationCurrent bool      `json:"generationCurrent"`
}

// ValidReasonCode admits only the closed reveal reason vocabulary.
func ValidReasonCode(reason string) bool {
	return audit.ValidMDMSecretRevealReason(reason)
}

// Reveal returns one revealable version's password to a confirmed Owner or Admin
// session. The password is opened before the authoritative transaction
// (holding no connection) and returned only after that transaction re-proves
// authority, re-reads the version and commits its value-free audit event; any
// refusal returns nothing and audits nothing. A version from an earlier
// Authenticate generation is still revealable and says so.
func (s *Service) Reveal(ctx context.Context, session auth.Session, enrolment, credential uuid.UUID, reasonCode string) (Reveal, error) {
	if s == nil || s.pool == nil || s.custody == nil || s.appender == nil || enrolment == uuid.Nil || credential == uuid.Nil || !ValidReasonCode(reasonCode) {
		return Reveal{}, ErrInvalid
	}
	actor, sessionID, err := auth.OperationIdentity(session)
	if err != nil {
		return Reveal{}, ErrForbidden
	}
	held, err := s.revealPrecheck(ctx, actor, sessionID, enrolment, credential)
	if err != nil {
		return Reveal{}, err
	}
	password, err := openPassword(ctx, s.custody, held.id, held.sealed)
	if err != nil {
		return Reveal{}, ErrUnavailable
	}
	defer clear(password)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Reveal{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); err != nil {
		return Reveal{}, err
	}
	if err = requireOwner(ctx, tx, actor, sessionID); err != nil {
		return Reveal{}, err
	}
	v, err := revealableVersion(ctx, tx, enrolment, credential)
	if err != nil {
		return Reveal{}, err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return Reveal{}, err
	}
	state := v.disclosureState(nil)
	if v.fresh() && state == StateCurrent {
		var channel string
		if err = tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
			return Reveal{}, err
		}
		facts, err := readDeviceFacts(ctx, tx, channel)
		if err != nil {
			return Reveal{}, err
		}
		heldVersions, err := readVersions(ctx, tx, facts, maximumReadinessVersions, selectRelevant, false)
		if err != nil {
			return Reveal{}, err
		}
		state = v.disclosureState(heldVersions)
	}
	entry, err := audit.NewMDMRecoveryLockPasswordRevealed(actor, enrolment, credential, state, v.fresh(), reasonCode, now)
	if err != nil {
		return Reveal{}, err
	}
	if err = s.appender.Append(ctx, tx, entry); err != nil {
		return Reveal{}, err
	}
	if err = requireOwner(ctx, tx, actor, sessionID); err != nil {
		return Reveal{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return Reveal{}, err
	}
	return Reveal{EnrolmentID: enrolment, CredentialID: credential, Password: string(password), State: state, GenerationCurrent: v.fresh()}, nil
}

func (s *Service) revealPrecheck(ctx context.Context, actor, sessionID, enrolment, credential uuid.UUID) (heldSecret, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return heldSecret{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = requireOwner(ctx, tx, actor, sessionID); err != nil {
		return heldSecret{}, err
	}
	v, err := revealableVersion(ctx, tx, enrolment, credential)
	if err != nil {
		return heldSecret{}, err
	}
	var channel string
	if err = tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1 AND user_channel_id IS NULL`, enrolment).Scan(&channel); err != nil {
		return heldSecret{}, err
	}
	held, err := readSealed(ctx, tx, v.id, channel)
	if errors.Is(err, pgx.ErrNoRows) {
		return heldSecret{}, ErrNotFound
	}
	return held, err
}

// revealableVersion reads one version the enrolment may reveal and refuses one
// whose password the device cannot hold. A version the enrolment has no
// authority over reads as not found, whatever its state, so a refusal says
// nothing about it.
func revealableVersion(ctx context.Context, tx pgx.Tx, enrolment, credential uuid.UUID) (version, error) {
	var channel string
	if err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1 AND user_channel_id IS NULL`, enrolment).Scan(&channel); errors.Is(err, pgx.ErrNoRows) {
		return version{}, ErrNotFound
	} else if err != nil {
		return version{}, err
	}
	facts, err := readDeviceFacts(ctx, tx, channel)
	if err != nil {
		return version{}, err
	}
	v, err := readVersionByID(ctx, tx, facts, credential)
	if err != nil {
		return version{}, err
	}
	if !mayReveal(enrolment, facts, v) {
		return version{}, ErrNotFound
	}
	if !v.revealable() {
		return version{}, ErrConflict
	}
	return v, nil
}

func readVersionByID(ctx context.Context, tx pgx.Tx, facts deviceFacts, id uuid.UUID) (version, error) {
	found, err := readVersionsWhere(ctx, tx, facts, 1, selectOne, id, false)
	if err != nil {
		return version{}, err
	}
	if len(found) != 1 {
		return version{}, ErrNotFound
	}
	return found[0], nil
}

// disclosureState is shared by the status, reveal and audit views. A change
// that may have reached the Mac leaves either password possible.
func (v version) disclosureState(versions []version) string {
	state := v.effective()
	if !v.fresh() {
		return state
	}
	if v.requesterClosed && (state == StatePending || state == StateVerifying) {
		return StateUncertain
	}
	if state == StateCurrent {
		// Re-verification can confirm an older request after a later change.
		// Only changes since that confirmation cast doubt on the password.
		confirmed := v.requestedAt
		if v.resolvedAt != nil {
			confirmed = *v.resolvedAt
		}
		for _, other := range versions {
			if !other.fresh() || other.requestedAt.Before(confirmed) {
				continue
			}
			switch other.effective() {
			case StateUncertain:
				return StateUncertain
			case StatePending, StateVerifying:
				if other.requesterClosed {
					return StateUncertain
				}
			}
		}
	}
	return state
}
