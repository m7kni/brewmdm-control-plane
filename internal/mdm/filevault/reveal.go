package filevault

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-protocol/go/accesscontrol"
)

// The reveal is described in docs/local-control-plane.md. The serving daemon confirms
// the operator with their identity provider inside the session;
// docs/design/filevault-recovery-key-reveal.md is the earlier design and is not
// the current contract. Every
// public refusal after admission is the one generic ErrRevealForbidden, so a
// refusal never says which of the target, custody, session, proof or
// deadline checks failed.
var (
	ErrRevealInvalid = errors.New("FileVault reveal request is invalid")
	// ErrRevealUnauthenticated is a missing, revoked, expired or wrong-scope
	// paired browser session at admission.
	ErrRevealUnauthenticated = errors.New("FileVault reveal needs a live paired browser session")
	ErrRevealForbidden       = errors.New("FileVault reveal is refused")
	// ErrRevealDependency is a proven dependency fault or a COMMIT that
	// definitely failed; ErrRevealCommitUnknown a COMMIT whose acknowledgement
	// was lost. Neither is retried, compensated or resolved by reading back.
	ErrRevealDependency    = errors.New("FileVault reveal dependency unavailable")
	ErrRevealCommitUnknown = fmt.Errorf("%w: reveal commit outcome is unknown", ErrRevealDependency)
	// errRevealCommitFailed is a COMMIT the database definitely refused.
	errRevealCommitFailed = fmt.Errorf("%w: reveal commit failed", ErrRevealDependency)

	errRevealExpired = fmt.Errorf("%w: reveal deadline passed", ErrRevealForbidden)
)

// RevealCapability gates a recovery key reveal fleet-wide (Owner, Admin or
// fleet-wide custom role holding device-secrets.reveal and fleet.read).
// Every reveal also needs a step-up proof inside the freshness window or, for
// an agent, a one-use approval.
const RevealCapability = authz.DeviceSecretsReveal

// RevealCustody opens one sealed recovery key on the reveal's own transaction
// (brewcrypto.InstanceDEKManager.OpenMDMFileVaultPRKInTx).
type RevealCustody interface {
	OpenMDMFileVaultPRKInTx(ctx context.Context, tx pgx.Tx, recordID, deviceID string, generation int64, sealed brewcrypto.SealedFileVaultSecret) ([]byte, error)
}

// RevealTestHooks are test-only seams; production composition never sets them.
type RevealTestHooks struct {
	// AfterAdmission runs after the lock-free admission read committed and
	// before the authoritative transaction begins.
	AfterAdmission func()
	// BeforeCommit runs after every effect is written, before COMMIT is sent.
	BeforeCommit func()
	// Commit replaces tx.Commit, for example to lose an acknowledgement.
	Commit func(context.Context, pgx.Tx) error
	// AfterCommit runs after a known COMMIT, before the lease is released.
	AfterCommit func()
}

// RevealService reads escrowed recovery keys back, one audit event per
// reveal.
type RevealService struct {
	pool    *pgxpool.Pool
	custody RevealCustody
	hooks   RevealTestHooks
}

func NewRevealService(pool *pgxpool.Pool, custody RevealCustody) *RevealService {
	return &RevealService{pool: pool, custody: custody}
}

// WithTestHooks returns a copy of the service with test-only seams installed.
func (s *RevealService) WithTestHooks(hooks RevealTestHooks) *RevealService {
	copied := *s
	copied.hooks = hooks
	return &copied
}

// RevealCredentials is the paired browser credential exactly as presented,
// with the instant the HTTP request entered the server.
type RevealCredentials struct {
	SessionToken []byte
	CSRFToken    []byte
	Received     time.Time
}

// RevealedKey is the one response that carries a recovery key. It is never
// cached, logged or stored. State is the custody state at reveal, so an
// operator can see that a stale key may differ from the Mac's.
type RevealedKey struct {
	DeviceChannelID     string    `json:"deviceChannelId"`
	RecoveryKey         string    `json:"recoveryKey"`
	PRKGeneration       int64     `json:"prkGeneration"`
	EscrowedAt          time.Time `json:"escrowedAt"`
	State               string    `json:"state"`
	PreviousRecoveryKey *string   `json:"previousRecoveryKey"`
	PreviousGeneration  *int64    `json:"previousGeneration"`
}

// Publication is the monotonic cutoff a committed result may still be
// written before. The caller checks it immediately before the first header or
// body byte, with nothing asynchronous in between.
type Publication struct{ cutoff time.Time }

// Open reports whether the response may still be published.
func (p Publication) Open(ctx context.Context) bool {
	return !p.cutoff.IsZero() && ctx.Err() == nil && time.Now().Before(p.cutoff)
}

// ValidRevealReason admits only the closed reveal reason vocabulary.
func ValidRevealReason(reason string) bool {
	for _, code := range audit.MDMSecretRevealReasonCodes {
		if reason == code {
			return true
		}
	}
	return false
}

func validRevealDevice(device string) bool { return len(device) > 0 && len(device) <= 255 }

func validRevealCredentials(credentials RevealCredentials) bool {
	return len(credentials.SessionToken) > 0 && len(credentials.CSRFToken) > 0 && !credentials.Received.IsZero()
}

// revealAdmission is a value, never authority: the transaction re-proves every
// field under lock.
type revealAdmission struct {
	sessionID, userID uuid.UUID
	tokenDigest       [sha256.Size]byte
	csrfDigest        [sha256.Size]byte
	// expiry is the session's expiry under the lifetimes in force.
	expiry     auth.GeneralSessionExpiry
	observedAt time.Time
}

// revealAdmissionSQL is the one lock-free admission statement. Row locks never
// block a plain read, so a session row held by another transaction cannot make
// admission wait; observed_at is evaluated after every relation lock the
// statement takes, so a relation wait cannot extend the deadline.
const revealAdmissionSQL = `SELECT session.id, session.user_id, session.idle_expires_at, session.absolute_expires_at,
       session.created_at, session.last_seen_at,
       clock_timestamp() AS observed_at
FROM sessions AS session
JOIN users AS user_record ON user_record.id = session.user_id
WHERE session.token_digest = $1
  AND session.csrf_digest = $2
  AND session.scope = 'general'
  AND session.revoked_at IS NULL
  AND user_record.state = 'active'`

// revealRun is one request: one pool lease, the lock-free admission, then one
// authoritative READ COMMITTED transaction bounded by the earliest remaining
// deadline.
type revealRun struct {
	service *RevealService
	lease   *pgxpool.Conn
	parent  context.Context
	ctx     context.Context
	cancels []context.CancelFunc
	tx      pgx.Tx
	// limit is D in database time; limited is false while D is infinite.
	limit   time.Time
	limited bool
	// cutoff is the monotonic instant nothing may happen after.
	cutoff time.Time
	now    time.Time
	dirty  bool
}

func expiryLimit(value pgtype.Timestamptz) (time.Time, bool, bool) {
	if !value.Valid {
		return time.Time{}, false, false
	}
	switch value.InfinityModifier {
	case pgtype.Infinity:
		return time.Time{}, false, true
	case pgtype.Finite:
		return value.Time, true, true
	default:
		return time.Time{}, false, false
	}
}

// admit acquires the request's only pool lease and runs the lock-free
// admission under the request ceiling C: the earlier of the request's own
// deadline and HTTP entry plus the reveal lifetime from the limits file. A
// reveal does not pass the session gate, so the same transaction reads the
// session lifetimes in force (#1567) and lowers the session's expiry to them;
// lifetimes that cannot be read refuse the request.
func (s *RevealService) admit(ctx context.Context, credentials RevealCredentials) (*revealRun, revealAdmission, error) {
	run, err := s.acquireRevealRun(ctx, credentials.Received)
	if err != nil {
		return nil, revealAdmission{}, err
	}
	ceiling, ceilingCtx, lease := run.cutoff, run.ctx, run.lease
	t0 := time.Now()
	admission := revealAdmission{}
	admission.tokenDigest, admission.csrfDigest = auth.SessionCredentialDigests(credentials.SessionToken, credentials.CSRFToken)
	err = func() error {
		tx, err := lease.BeginTx(ceilingCtx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
		if err != nil {
			return err
		}
		run.tx = tx
		milliseconds := time.Until(ceiling).Milliseconds()
		if milliseconds <= 0 {
			return errRevealExpired
		}
		if _, err = tx.Exec(ceilingCtx, `SELECT set_config('statement_timeout',$1,true)`, strconv.FormatInt(milliseconds, 10)); err != nil {
			return err
		}
		err = tx.QueryRow(ceilingCtx, revealAdmissionSQL, admission.tokenDigest[:], admission.csrfDigest[:]).
			Scan(&admission.sessionID, &admission.userID, &admission.expiry.Idle, &admission.expiry.Absolute, &admission.expiry.CreatedAt, &admission.expiry.LastSeenAt, &admission.observedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrRevealUnauthenticated
		}
		if err != nil {
			return err
		}
		if admission.expiry, err = auth.BoundGeneralSessionExpiry(ceilingCtx, tx, admission.expiry); err != nil {
			return err
		}
		if err = tx.Commit(ceilingCtx); err != nil {
			return err
		}
		run.tx = nil
		return nil
	}()
	if err != nil {
		err = run.classify(err)
		run.close()
		return nil, revealAdmission{}, err
	}
	admission.observedAt = admission.observedAt.UTC()
	run.now = admission.observedAt
	if admission.sessionID == uuid.Nil || admission.userID == uuid.Nil {
		run.close()
		return nil, revealAdmission{}, ErrRevealUnauthenticated
	}
	// D is the earliest remaining expiry. The admission row, under the session
	// lifetimes in force, is the only source of the first D; every later locked
	// sample can only move it earlier.
	expiries := []pgtype.Timestamptz{admission.expiry.Idle, admission.expiry.Absolute}
	for _, expiry := range expiries {
		at, finite, ok := expiryLimit(expiry)
		if !ok || finite && !admission.observedAt.Before(at) {
			run.close()
			return nil, revealAdmission{}, ErrRevealUnauthenticated
		}
	}
	if err := run.shorten(t0, admission.observedAt, expiries...); err != nil {
		run.close()
		return nil, revealAdmission{}, err
	}
	if s.hooks.AfterAdmission != nil {
		s.hooks.AfterAdmission()
	}
	return run, admission, nil
}

func (s *RevealService) acquireRevealRun(ctx context.Context, received time.Time) (*revealRun, error) {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRevealDependency, err)
	}
	lifetime := time.Duration(limits.MDMSecretRevealAssertionLifetimeSeconds) * time.Second //nolint:gosec // parseLimits bounds it by the WebAuthn challenge lifetime.
	ceiling := received.Add(lifetime)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(ceiling) {
		ceiling = deadline
	}
	run := &revealRun{service: s, parent: ctx, cutoff: ceiling}
	ceilingCtx, cancel := context.WithDeadline(ctx, ceiling)
	run.ctx = ceilingCtx
	run.cancels = append(run.cancels, cancel)
	lease, err := s.pool.Acquire(ceilingCtx)
	if err != nil {
		run.closeContexts()
		if ceilingCtx.Err() != nil {
			return nil, errRevealExpired
		}
		return nil, fmt.Errorf("%w: %w", ErrRevealDependency, err)
	}
	run.lease = lease
	return run, nil
}

// shorten moves D to the earliest of D and the given expiries, sampled at
// database time sample with tBefore the monotonic instant recorded just before
// the sampling statement was sent, and tightens the cutoff and the context
// deadline to match. Nothing here can extend either.
func (run *revealRun) shorten(tBefore, sample time.Time, expiries ...pgtype.Timestamptz) error {
	for _, expiry := range expiries {
		at, finite, ok := expiryLimit(expiry)
		if !ok {
			return errRevealExpired
		}
		if finite && (!run.limited || at.Before(run.limit)) {
			run.limit, run.limited = at, true
		}
	}
	if run.limited {
		if candidate := tBefore.Add(run.limit.Sub(sample)); candidate.Before(run.cutoff) {
			run.cutoff = candidate
			ctx, cancel := context.WithDeadline(run.parent, run.cutoff)
			run.ctx = ctx
			run.cancels = append(run.cancels, cancel)
		}
		if !sample.Before(run.limit) {
			return errRevealExpired
		}
	}
	if !time.Now().Before(run.cutoff) {
		return errRevealExpired
	}
	run.now = sample.UTC()
	return nil
}

// bound sets statement_timeout and lock_timeout locally to the milliseconds
// left before the cutoff, rounded down and refused at zero, in one call.
func (run *revealRun) bound() error {
	milliseconds := time.Until(run.cutoff).Milliseconds()
	if milliseconds <= 0 {
		return errRevealExpired
	}
	value := strconv.FormatInt(milliseconds, 10)
	_, err := run.tx.Exec(run.ctx, `SELECT set_config('statement_timeout',$1,true), set_config('lock_timeout',$1,true)`, value)
	return err
}

// sample reads database time after a lock wait, shortens D by any locked
// expiry and requires the sample to be strictly before D.
func (run *revealRun) sample(expiries ...pgtype.Timestamptz) error {
	tBefore := time.Now()
	var observed time.Time
	if err := run.tx.QueryRow(run.ctx, `SELECT clock_timestamp()`).Scan(&observed); err != nil {
		return err
	}
	return run.shorten(tBefore, observed.UTC(), expiries...)
}

// boundedTx refreshes the timeouts before every statement, so shared helpers
// that lock several rows (the session principal, the MDM target prefix) wait
// at most the remaining budget at each statement. Every statement runs on the
// run's current context, whose deadline is the latest (earliest) cutoff, not
// on a context a caller captured before D was shortened.
type boundedTx struct {
	pgx.Tx
	run *revealRun
}

type failedRow struct{ err error }

func (row failedRow) Scan(...any) error { return row.err }

func (tx boundedTx) Exec(_ context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
	if err := tx.run.bound(); err != nil {
		return pgconn.CommandTag{}, err
	}
	return tx.Tx.Exec(tx.run.ctx, sql, arguments...)
}

func (tx boundedTx) Query(_ context.Context, sql string, arguments ...any) (pgx.Rows, error) {
	if err := tx.run.bound(); err != nil {
		return nil, err
	}
	return tx.Tx.Query(tx.run.ctx, sql, arguments...)
}

func (tx boundedTx) QueryRow(_ context.Context, sql string, arguments ...any) pgx.Row {
	if err := tx.run.bound(); err != nil {
		return failedRow{err}
	}
	return tx.Tx.QueryRow(tx.run.ctx, sql, arguments...)
}

// Begin keeps a nested transaction (the savepoint a runtime setting is read in)
// under the same per-statement bounds.
func (tx boundedTx) Begin(context.Context) (pgx.Tx, error) {
	if err := tx.run.bound(); err != nil {
		return nil, err
	}
	nested, err := tx.Tx.Begin(tx.run.ctx)
	if err != nil {
		return nil, err
	}
	return boundedTx{Tx: nested, run: tx.run}, nil
}

func (run *revealRun) begin() (pgx.Tx, error) {
	tx, err := run.lease.BeginTx(run.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	run.tx = tx
	return boundedTx{Tx: tx, run: run}, nil
}

// classify maps a failure to the public refusal classes. Deadline expiry, lock
// and statement timeouts, NOWAIT contention and a deadlock abort are the
// generic refusal, never a dependency fault and never retried.
func (run *revealRun) classify(err error) error {
	if err == nil {
		return nil
	}
	// A COMMIT outcome is final: a cutoff that fired during or after COMMIT
	// must not turn an unknown or failed commit into the generic refusal.
	if errors.Is(err, ErrRevealCommitUnknown) || errors.Is(err, errRevealCommitFailed) {
		return err
	}
	if run.ctx != nil && run.ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		run.dirty = true
		return errRevealExpired
	}
	switch {
	case errors.Is(err, ErrRevealForbidden), errors.Is(err, ErrRevealInvalid), errors.Is(err, ErrRevealUnauthenticated), errors.Is(err, ErrRevealDependency):
		return err
	}
	if errors.Is(err, auth.ErrSessionLifetimesUnavailable) {
		run.dirty = true
		return fmt.Errorf("%w: session lifetimes are unreadable", ErrRevealDependency)
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "40P01", "55P03", "23505":
			return ErrRevealForbidden
		case "57014":
			run.dirty = true
			return errRevealExpired
		}
		return fmt.Errorf("%w: database refused a reveal statement", ErrRevealDependency)
	}
	if errors.Is(err, auth.ErrSessionUnavailable) || errors.Is(err, mdmboundary.ErrEnrolmentRetired) || errors.Is(err, mdmboundary.ErrTargetMutationSetChanged) || errors.Is(err, pgx.ErrNoRows) || errors.Is(err, brewcrypto.ErrEnvelopeUnavailable) {
		return ErrRevealForbidden
	}
	run.dirty = true
	return fmt.Errorf("%w: reveal connection failed", ErrRevealDependency)
}

// commit runs the final clock check and COMMIT. A known commit returns nil; a
// definite failure ErrRevealDependency; a lost acknowledgement
// ErrRevealCommitUnknown and closes the connection.
func (run *revealRun) commit() error {
	if err := run.sample(); err != nil {
		return run.classify(err)
	}
	if err := run.bound(); err != nil {
		return run.classify(err)
	}
	if run.service.hooks.BeforeCommit != nil {
		run.service.hooks.BeforeCommit()
	}
	commit := func(ctx context.Context, tx pgx.Tx) error { return tx.Commit(ctx) }
	if run.service.hooks.Commit != nil {
		commit = run.service.hooks.Commit
	}
	err := commit(run.ctx, run.tx)
	run.tx = nil
	if err == nil {
		if run.service.hooks.AfterCommit != nil {
			run.service.hooks.AfterCommit()
		}
		return nil
	}
	// COMMIT was sent. A cutoff or cancellation that fired while it was in
	// flight leaves the outcome unknown: the reveal and its audit event may
	// have committed, so this is never the generic refusal.
	if run.ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		run.dirty = true
		return ErrRevealCommitUnknown
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) || errors.Is(err, pgx.ErrTxCommitRollback) {
		return errRevealCommitFailed
	}
	run.dirty = true
	return ErrRevealCommitUnknown
}

func (run *revealRun) closeContexts() {
	for index := len(run.cancels) - 1; index >= 0; index-- {
		run.cancels[index]()
	}
	run.cancels = nil
}

// close rolls back anything open and releases the lease. A connection whose
// statement was cancelled or whose state is unknown is closed, never returned
// to the pool.
func (run *revealRun) close() {
	if run == nil {
		return
	}
	if run.tx != nil && !run.dirty && run.ctx.Err() == nil {
		if err := run.tx.Rollback(run.ctx); err != nil {
			run.dirty = true
		}
	} else if run.tx != nil {
		run.dirty = true
	}
	run.tx = nil
	if run.lease != nil {
		if run.dirty || run.ctx.Err() != nil {
			conn := run.lease.Hijack()
			closeCtx, cancel := context.WithCancel(context.WithoutCancel(run.parent))
			cancel()
			_ = conn.Close(closeCtx)
		} else {
			run.lease.Release()
		}
		run.lease = nil
	}
	run.closeContexts()
}

func (run *revealRun) publication() Publication { return Publication{cutoff: run.cutoff} }

// reprove locks the user, then the session (RequireSessionCapability), and
// requires the locked row to be exactly the admitted session with both
// admitted digests. Both checks hold the session to the lifetimes in force,
// read in this transaction. Locked expiries only shorten D.
func (run *revealRun) reprove(tx pgx.Tx, admission revealAdmission) error {
	if err := auth.RequireFleetSessionCapability(run.ctx, tx, admission.userID, admission.sessionID, run.now, RevealCapability, false); err != nil {
		return err
	}
	tBefore := time.Now()
	var token, csrf []byte
	var expiry auth.GeneralSessionExpiry
	var observed time.Time
	err := tx.QueryRow(run.ctx, `SELECT token_digest,csrf_digest,idle_expires_at,absolute_expires_at,created_at,last_seen_at,clock_timestamp() FROM sessions WHERE id=$1 AND user_id=$2 AND scope='general' AND revoked_at IS NULL`, admission.sessionID, admission.userID).
		Scan(&token, &csrf, &expiry.Idle, &expiry.Absolute, &expiry.CreatedAt, &expiry.LastSeenAt, &observed)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(token, admission.tokenDigest[:]) != 1 || subtle.ConstantTimeCompare(csrf, admission.csrfDigest[:]) != 1 {
		return ErrRevealForbidden
	}
	if expiry, err = auth.BoundGeneralSessionExpiry(run.ctx, tx, expiry); err != nil {
		return err
	}
	return run.shorten(tBefore, observed.UTC(), expiry.Idle, expiry.Absolute)
}

// revealTuple is the custody tuple of an eligible channel.
type revealTuple struct {
	enrolmentID              uuid.UUID
	authenticationGeneration uuid.UUID
	escrowID                 uuid.UUID
	prkGeneration            int64
}

// revealEligibilitySQL is the one eligibility predicate, used lock-free by the
// agent approval snapshot and again on the locked rows at the reveal. It reads metadata
// only: no ciphertext and no envelope. A rotation that is queued or sent but
// unanswered leaves the current key revealable: until the Mac reports a new
// key, the escrowed key is the one it accepts (#340 AC3). Once the Mac answers
// with a new key, or the outcome is unknown, nothing is revealed until the
// rotation settles.
const revealEligibilitySQL = `SELECT target.enrolment_id, device.authentication_generation, escrow.id, escrow.prk_generation
FROM mdm_enrolment_validation_target AS target
JOIN mdm_devices AS device ON device.device_channel_id = target.device_channel_id
JOIN mdm_filevault_status AS status
  ON status.device_channel_id = target.device_channel_id AND status.enrolment_id = target.enrolment_id
JOIN mdm_filevault_prk_escrow AS escrow
  ON escrow.id = status.current_escrow_id AND escrow.device_channel_id = target.device_channel_id AND escrow.state = 'current'
WHERE target.device_channel_id = $1
  AND target.channel = 'device' AND target.platform = 'macos' AND target.enrolment_type = 'device'
  AND target.enabled AND NOT target.checked_out
  AND (SELECT count(*) FROM mdm_enrolments AS other
       WHERE other.device_channel_id = $1 AND other.user_channel_id IS NULL AND other.enabled AND NOT other.checked_out) = 1
  AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels AS retired WHERE retired.device_channel_id = $1)
  AND device.authentication_generation IS NOT NULL
  AND device.authentication_generation <> '00000000-0000-0000-0000-000000000000'::uuid
  AND status.state IN ('stale', 'escrowed_verified', 'rotation_pending')
  AND NOT status.anomaly_open
  AND status.retained_after_unenrolment_since IS NULL
  AND (status.last_capacity_rejection_at IS NULL OR status.last_capacity_rejection_at <= escrow.accepted_at)
  AND NOT EXISTS (SELECT 1 FROM mdm_filevault_rotations AS rotation
       WHERE rotation.device_channel_id = $1 AND rotation.state IN ('awaiting_confirmation', 'unknown_outcome'))
  AND escrow.dek_generation = 1 AND escrow.aad_version = 1
  AND (
    (escrow.source_authentication_generation = device.authentication_generation
     AND escrow.enrolment_id = target.enrolment_id
     AND (escrow.source <> 'rotate_result'
          OR escrow.rotation_confirmation_authentication_generation = device.authentication_generation))
    OR (escrow.confirmed_authentication_generation = device.authentication_generation
        AND escrow.last_confirmed_enrolment_id = target.enrolment_id))`

// readEligibleTuple applies the eligibility predicate. No row means the
// channel is not eligible; that is never an error.
func readEligibleTuple(ctx context.Context, tx pgx.Tx, device string) (*revealTuple, error) {
	var tuple revealTuple
	err := tx.QueryRow(ctx, revealEligibilitySQL, device).Scan(&tuple.enrolmentID, &tuple.authenticationGeneration, &tuple.escrowID, &tuple.prkGeneration)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &tuple, nil
}

// RevealInWindow returns the current key on the session's shared step-up
// window (#1550 AC7, "elevated mode") : the session must hold device-secrets.reveal with a step-up proof
// inside authz.FreshnessWindow. On the serving daemon the proof is a recent
// sign-in at the identity provider. An aged proof is refused as step-up-required, so the console
// confirms in place and retries; during the window further reveals do not
// ask again. Every reveal is still re-proved under lock, opened inside the
// transaction, marked and audited.
func (s *RevealService) RevealInWindow(ctx context.Context, credentials RevealCredentials, device, reasonCode string) (RevealedKey, Publication, error) {
	if s == nil || s.pool == nil || s.custody == nil || !validRevealDevice(device) || !ValidRevealReason(reasonCode) || !validRevealCredentials(credentials) {
		return RevealedKey{}, Publication{}, ErrRevealInvalid
	}
	run, admission, err := s.admit(ctx, credentials)
	if err != nil {
		return RevealedKey{}, Publication{}, err
	}
	return s.finishReveal(run, admission, device, reasonCode)
}

func (s *RevealService) finishReveal(run *revealRun, admission revealAdmission, device, reasonCode string) (RevealedKey, Publication, error) {
	revealed, err := s.commitReveal(run, admission, device, reasonCode)
	err = run.classify(err)
	// Release the lease (or close a connection in an unknown state) before
	// anything is written to the client.
	run.close()
	if err != nil {
		return RevealedKey{}, Publication{}, err
	}
	return revealed, run.publication(), nil
}

// commitReveal is the authoritative transaction. Lock order: user, session,
// the MDM target prefix, filevault-prk, the
// status and escrow rows, then the burst advisory.
func (s *RevealService) commitReveal(run *revealRun, admission revealAdmission, device, reasonCode string) (RevealedKey, error) {
	tx, err := run.begin()
	if err != nil {
		return RevealedKey{}, err
	}
	ctx := run.ctx
	actor := admission.userID
	// F2
	if err = run.reprove(tx, admission); err != nil {
		return RevealedKey{}, err
	}
	// F3-F6 on the shared window: the step-up proof, its provenance and the
	// role's fleet-wide capability, under the auth locks.
	if err = auth.RequireFleetSessionCapability(ctx, tx, actor, admission.sessionID, run.now, RevealCapability, true); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return RevealedKey{}, ErrRevealForbidden
		}
		return RevealedKey{}, err
	}
	if err = run.sample(); err != nil {
		return RevealedKey{}, err
	}
	return s.openAndRecord(run, tx, admission, device, reasonCode, nil)
}

type lockedRevealTarget struct {
	tuple              revealTuple
	state              string
	escrowedAt         time.Time
	confirmedAt        pgtype.Timestamptz
	confirmedEnrolment uuid.NullUUID
}

// lockRevealTarget proves F7-F8 in the same order as rotation. It locks and
// reads custody metadata, not ciphertext, so review never opens the envelope.
func lockRevealTarget(run *revealRun, tx pgx.Tx, device string) (lockedRevealTarget, error) {
	ctx := run.ctx
	target := lockedRevealTarget{}
	// The channel-based prefix locks all of its enrolment rows in canonical order.
	if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{DeviceChannelIDs: []string{device}}); err != nil {
		return target, err
	}
	if err := mdmboundary.RequireActiveDeviceChannel(ctx, tx, device); err != nil {
		return target, err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "filevault-prk:"+device); err != nil {
		return target, err
	}
	var currentID uuid.NullUUID
	if err := tx.QueryRow(ctx, `SELECT current_escrow_id,state FROM mdm_filevault_status WHERE device_channel_id=$1 FOR UPDATE`, device).Scan(&currentID, &target.state); err != nil {
		return target, err
	}
	if !currentID.Valid {
		return target, ErrRevealForbidden
	}
	if err := tx.QueryRow(ctx, `SELECT accepted_at,last_confirmed_at,last_confirmed_enrolment_id FROM mdm_filevault_prk_escrow WHERE id=$1 AND device_channel_id=$2 AND state='current' FOR UPDATE`, currentID.UUID, device).
		Scan(&target.escrowedAt, &target.confirmedAt, &target.confirmedEnrolment); err != nil {
		return target, err
	}
	tuple, err := readEligibleTuple(ctx, tx, device)
	if err != nil {
		return target, err
	}
	if tuple == nil || tuple.escrowID != currentID.UUID {
		return target, ErrRevealForbidden
	}
	target.tuple = *tuple
	return target, run.sample()
}

// openAndRecord is F7-F11. A bearer must carry the locked one-use approval;
// a browser has proved the shared confirmation window.
func (s *RevealService) openAndRecord(run *revealRun, tx pgx.Tx, admission revealAdmission, device, reasonCode string, approval *agentRevealApproval) (RevealedKey, error) {
	ctx, actor := run.ctx, admission.userID
	target, err := lockRevealTarget(run, tx, device)
	if err != nil {
		return RevealedKey{}, err
	}
	tuple := &target.tuple
	if approval != nil {
		if approval.tuple != *tuple {
			return RevealedKey{}, ErrRevealForbidden
		}
		if err = requireRecentAgentCustody(run, target); err != nil {
			return RevealedKey{}, err
		}
	}
	var sealed brewcrypto.SealedFileVaultSecret
	if err = tx.QueryRow(ctx, `SELECT nonce,ciphertext,tag FROM mdm_filevault_prk_escrow WHERE id=$1`, tuple.escrowID).
		Scan(&sealed.Nonce, &sealed.Ciphertext, &sealed.Tag); err != nil {
		return RevealedKey{}, err
	}
	defer clear(sealed.Ciphertext)
	// The locked eligibility read already required this exact sealed format.
	sealed.DEKGeneration, sealed.AADVersion = 1, 1
	// F9: open the exact row on this transaction only.
	if err = run.sample(); err != nil {
		return RevealedKey{}, err
	}
	prk, err := s.custody.OpenMDMFileVaultPRKInTx(ctx, tx, tuple.escrowID.String(), device, tuple.prkGeneration, sealed)
	if err != nil {
		if errors.Is(err, brewcrypto.ErrEnvelopeUnavailable) {
			return RevealedKey{}, ErrRevealForbidden
		}
		return RevealedKey{}, err
	}
	defer clear(prk)
	// F10: approval consumption, marker, burst lock, audit and burst notice.
	if approval != nil {
		deleted, err := tx.Exec(ctx, `DELETE FROM mdm_filevault_agent_reveal_approvals WHERE owner_user_id=$1 AND handle=$2`, actor, approval.handle)
		if err != nil {
			return RevealedKey{}, err
		}
		if deleted.RowsAffected() != 1 {
			return RevealedKey{}, ErrRevealForbidden
		}
	}
	// The first reveal of this key starts the rotate-after-reveal timer; a later
	// reveal of the same key does not restart it.
	marked, err := tx.Exec(ctx, `UPDATE mdm_filevault_status SET revealed_since_rotation=true,first_revealed_at=COALESCE(first_revealed_at,clock_timestamp()),updated_at=clock_timestamp() WHERE device_channel_id=$1 AND current_escrow_id=$2`, device, tuple.escrowID)
	if err != nil {
		return RevealedKey{}, err
	}
	if marked.RowsAffected() != 1 {
		return RevealedKey{}, ErrRevealForbidden
	}
	// Serialise this actor's reveals, as the shared detector does, and sample
	// database time after the wait so the count sees earlier commits.
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "sensitive.reveal.burst:"+actor.String()); err != nil {
		return RevealedKey{}, err
	}
	if err = run.sample(); err != nil {
		return RevealedKey{}, err
	}
	occurredAt := run.now
	data, err := json.Marshal(struct {
		SchemaVersion      int    `json:"schemaVersion"`
		PRKGeneration      int64  `json:"prkGeneration"`
		FallbackGeneration *int64 `json:"fallbackGeneration"`
		ReasonCode         string `json:"reasonCode"`
	}{1, tuple.prkGeneration, nil, reasonCode})
	if err != nil {
		return RevealedKey{}, err
	}
	var eventID uuid.UUID
	if err = tx.QueryRow(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.filevault.prk-revealed',$1,$2,$3,$4::jsonb) RETURNING id`, actor, fileVaultDeviceSubject(device), occurredAt, string(data)).Scan(&eventID); err != nil {
		return RevealedKey{}, err
	}
	if approval != nil {
		if _, err = tx.Exec(ctx, `INSERT INTO api_agent_domain_events(event_id,use_event_id) VALUES ($1,$2)`, eventID, approval.useID); err != nil {
			return RevealedKey{}, err
		}
	}
	if err = recordRevealBurst(ctx, tx, actor, occurredAt); err != nil {
		return RevealedKey{}, err
	}
	// F11: final clock, then COMMIT.
	if err = run.commit(); err != nil {
		return RevealedKey{}, err
	}
	return RevealedKey{DeviceChannelID: device, RecoveryKey: string(prk), PRKGeneration: tuple.prkGeneration, EscrowedAt: target.escrowedAt.UTC(), State: target.state}, nil
}

// recordRevealBurst raises the fleet-scoped burst notice when this actor's
// reveals reach the shared threshold. It alarms and never refuses: blocking a
// locked-out user's recovery is the worse failure. The schema gives this event
// no actor, so one notice covers the window for every actor.
func recordRevealBurst(ctx context.Context, tx pgx.Tx, actor uuid.UUID, now time.Time) error {
	lower := now.Add(-time.Duration(accesscontrol.AccessControlV1SensitiveRevealBurstWindowSeconds) * time.Second)
	var suppressed bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM audit_events WHERE event_type='mdm.filevault.reveal-burst' AND occurred_at>$1 AND occurred_at<=$2)`, lower, now).Scan(&suppressed); err != nil {
		return err
	}
	if suppressed {
		return nil
	}
	var count int64
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM (SELECT id FROM audit_events WHERE actor_user_id=$1 AND event_type='mdm.filevault.prk-revealed' AND occurred_at>$2 AND occurred_at<=$3 ORDER BY occurred_at DESC LIMIT $4) facts`, actor, lower, now, int64(accesscontrol.AccessControlV1SensitiveRevealBurstThreshold)).Scan(&count); err != nil {
		return err
	}
	reached, err := accesscontrol.SensitiveRevealBurstReachedV1(count)
	if err != nil || !reached {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit_events(event_type,occurred_at,data) VALUES('mdm.filevault.reveal-burst',$1,'{"schemaVersion":1,"reason":"reveal_burst"}'::jsonb)`, now)
	return err
}
