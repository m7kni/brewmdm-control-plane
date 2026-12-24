package activationlock

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// enrolmentLockPage is the page size of one sweep query; an internal schedule,
// not a protocol bound.
const enrolmentLockPage = 256

// errEnrolmentLockOff: the setting is off.
var errEnrolmentLockOff = errors.New("activation lock enrolment setting is off")

// ErrEnrolmentLockDevice marks a pass that failed for some devices only. The
// next pass must not wait longer for it: each failed device already waits for
// its own next try, and the others are held only until their hold limit.
var ErrEnrolmentLockDevice = errors.New("activation lock enrolment request failed for a device")

type enrolmentLockCandidate struct {
	Enrolment uuid.UUID
	StartedAt time.Time
	// Spent: the device channel already holds a server code from an earlier
	// enrolment. Custody keeps one code for each channel, so no other can be made.
	Spent bool
	// Revision of the setting that was on when the device was listed.
	Revision int64 `db:"-"`
}

const (
	// enrolmentLockConcurrency bounds the Apple requests of one process. Each
	// has a client and session of its own. Apple documents no limit for either,
	// so this stays small.
	enrolmentLockConcurrency = 4
	// enrolmentLockSearch paces the search for new arrivals during a pass.
	enrolmentLockSearch = 5 * time.Second
	// A device that failed waits this long, then twice as long each time, up to
	// the maximum. Holds last minutes, so the maximum still leaves it retries.
	enrolmentLockRetry    = 10 * time.Second
	enrolmentLockRetryMax = time.Minute
)

func enrolmentLockRetryDelay(failures int) time.Duration {
	delay := enrolmentLockRetry
	for ; failures > 1 && delay < enrolmentLockRetryMax; failures-- {
		delay *= 2
	}
	return min(delay, enrolmentLockRetryMax)
}

// enrolmentLockTries holds the devices that are being asked for now and those
// that failed and wait for their next try. It is shared by every pass of a
// Service and lost at a restart, which costs one early retry.
type enrolmentLockTries struct {
	mu      sync.Mutex
	now     func() time.Time
	devices map[uuid.UUID]enrolmentLockTry
}

type enrolmentLockTry struct {
	hold     time.Time
	running  bool
	failures int
	due      time.Time
}

func newEnrolmentLockTries() *enrolmentLockTries {
	return &enrolmentLockTries{now: time.Now, devices: map[uuid.UUID]enrolmentLockTry{}}
}

// begin reports whether the device may be tried now, and claims it if so. A
// device that is claimed is refused until end. A new hold starts afresh.
func (t *enrolmentLockTries) begin(candidate enrolmentLockCandidate) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	try := t.devices[candidate.Enrolment]
	if try.running {
		return false
	}
	if !try.hold.Equal(candidate.StartedAt) {
		try = enrolmentLockTry{hold: candidate.StartedAt}
	}
	if t.now().Before(try.due) {
		return false
	}
	try.running = true
	t.devices[candidate.Enrolment] = try
	return true
}

func (t *enrolmentLockTries) end(candidate enrolmentLockCandidate, failed bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !failed {
		delete(t.devices, candidate.Enrolment)
		return
	}
	try := t.devices[candidate.Enrolment]
	try.running = false
	try.failures++
	try.due = t.now().Add(enrolmentLockRetryDelay(try.failures))
	t.devices[candidate.Enrolment] = try
}

// forgetIdle drops failed devices that were not tried for long after they were
// due: they are no longer waiting.
func (t *enrolmentLockTries) forgetIdle() {
	t.mu.Lock()
	defer t.mu.Unlock()
	maps.DeleteFunc(t.devices, func(_ uuid.UUID, try enrolmentLockTry) bool {
		return !try.running && t.now().Sub(try.due) > 10*enrolmentLockRetryMax
	})
}

// LockWaitingEnrolments requests organisation-linked Activation Lock for each
// automated iPhone and iPad enrolment that waits in Setup Assistant, while the
// mdm.ade.activationLock setting is on (#4378). Each device gets one request.
// The held release waits for its outcome, up to the hold limit
// (checkin.releaseDeviceConfiguredTx).
//
// Several devices are asked for at once, longest wait first, and the pass keeps
// searching while a request is running: one slow answer must not use up the
// hold of the others. It returns when none is running. Cancelling ctx cancels
// the requests, and the pass still waits until each has settled its attempt.
//
// A device whose Apple Business or supervision data has not arrived is tried
// again at the next search. One that failed waits longer each time and does not
// stop the others: the pass ends with ErrEnrolmentLockDevice.
func (s *Service) LockWaitingEnrolments(ctx context.Context) error {
	if s == nil || s.provider == nil || s.appender == nil || s.pool == nil || s.custody == nil {
		return ErrUnavailable
	}
	type result struct {
		candidate enrolmentLockCandidate
		err       error
	}
	s.enrolmentLocks.forgetIdle()
	results := make(chan result)
	search := time.NewTicker(enrolmentLockSearch)
	defer search.Stop()
	var failed error
	running := 0
	waiting, searchErr := s.listWaitingEnrolments(ctx)
	for {
		for running < enrolmentLockConcurrency && len(waiting) > 0 && ctx.Err() == nil {
			candidate := waiting[0]
			waiting = waiting[1:]
			if !s.enrolmentLocks.begin(candidate) {
				continue
			}
			running++
			go func() {
				done := result{candidate: candidate}
				defer func() { results <- done }()
				done.err = s.lockWaitingEnrolment(ctx, candidate)
			}()
		}
		if running == 0 {
			break
		}
		select {
		case done := <-results:
			running--
			// A cancelled request says nothing about the device.
			deviceFailed := done.err != nil && ctx.Err() == nil
			s.enrolmentLocks.end(done.candidate, deviceFailed)
			if deviceFailed {
				failed = errors.Join(ErrEnrolmentLockDevice, done.err)
			}
			// It may have been listed again before its request was admitted.
			waiting = slices.DeleteFunc(waiting, func(c enrolmentLockCandidate) bool { return c.Enrolment == done.candidate.Enrolment })
		case <-search.C:
			if ctx.Err() == nil {
				waiting, searchErr = s.listWaitingEnrolments(ctx)
			}
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if searchErr != nil {
		return searchErr
	}
	return failed
}

// listWaitingEnrolments lists every undecided enrolment, longest wait first, or
// none while the setting is off.
func (s *Service) listWaitingEnrolments(ctx context.Context) ([]enrolmentLockCandidate, error) {
	revision, err := s.enrolmentLockRevision(ctx)
	if errors.Is(err, errEnrolmentLockOff) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var all []enrolmentLockCandidate
	var after enrolmentLockCandidate
	for {
		page, err := s.waitingEnrolments(ctx, after)
		if err != nil {
			return nil, err
		}
		for _, candidate := range page {
			candidate.Revision = revision
			all = append(all, candidate)
		}
		if len(page) < enrolmentLockPage {
			return all, nil
		}
		after = page[len(page)-1]
	}
}

func (s *Service) enrolmentLockRevision(ctx context.Context) (revision int64, err error) {
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		revision, err = readEnrolmentLockRevision(ctx, tx)
		if errors.Is(err, errEnrolmentLockOff) {
			// The usual state: the setting ships off.
			return store.ExpectedRollback(errEnrolmentLockOff)
		}
		return err
	})
	return revision, err
}

// readEnrolmentLockRevision is the revision at which the setting is on. It
// ships off, so an absent or reset row is off.
func readEnrolmentLockRevision(ctx context.Context, tx pgx.Tx) (int64, error) {
	var revision int64
	err := tx.QueryRow(ctx, `SELECT revision FROM runtime_settings WHERE key=$1 AND value='true'::jsonb`, runtimesettings.ADEActivationLock.Key()).Scan(&revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, errEnrolmentLockOff
	}
	return revision, err
}

// waitingEnrolments lists one page of undecided enrolments, oldest hold first.
// The closed generation is part of the open hold; it is repeated here because it
// removes every released device before the function runs.
func (s *Service) waitingEnrolments(ctx context.Context, after enrolmentLockCandidate) ([]enrolmentLockCandidate, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT s.enrolment_id, s.hold_started_at, code.server_code_id IS NOT NULL
		FROM mdm_setup_assistant_states s
		LEFT JOIN LATERAL mdm_activation_lock_server_code_status(s.enrolment_id) code ON true
		WHERE s.awaiting_configuration
		  AND s.activation_lock_closed_generation IS DISTINCT FROM s.hold_authentication_generation
		  AND mdm_activation_lock_open_hold(s.enrolment_id) IS NOT NULL
		  AND code.escrow_current IS NOT TRUE
		  AND (s.hold_started_at, s.enrolment_id) > ($1::timestamptz, $2::uuid)
		ORDER BY s.hold_started_at, s.enrolment_id
		LIMIT $3`, after.StartedAt, after.Enrolment, enrolmentLockPage)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[enrolmentLockCandidate])
}

func (s *Service) lockWaitingEnrolment(ctx context.Context, candidate enrolmentLockCandidate) error {
	if !candidate.Spent {
		_, err := s.requestEnrolmentLock(ctx, candidate.Enrolment, candidate.Revision)
		var unavailable *ServerUnavailableError
		switch {
		case errors.As(err, &unavailable) && unavailable.Reason == ServerUnavailableNotConnected:
			// No wait can help: nothing connects this server to Apple Business.
		case errors.Is(err, errEnrolmentLockOff), errors.Is(err, ErrServerBindingStale), errors.Is(err, ErrServerCodeExists),
			errors.Is(err, mdmboundary.ErrEnrolmentRetired):
			return nil
		default:
			return err
		}
	}
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{candidate.Enrolment}})
		if errors.Is(err, mdmboundary.ErrEnrolmentRetired) || errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return mdmboundary.CloseActivationLockHold(ctx, tx, candidate.Enrolment)
	})
}

// requestEnrolmentLock is EnableServerLock under the setting's authority. No
// person confirms it, so it has no Owner, no session and no retry. The database
// admits it at exactly this revision. After that the setting only has to be on:
// saving it again does not withdraw a request it already authorised. The hold
// must still be open before each exchange, because its limit can release the
// device meanwhile. The binding check beside it proves the same enrolment.
func (s *Service) requestEnrolmentLock(ctx context.Context, enrolment uuid.UUID, revision int64) (ServerOutcome, error) {
	a := ServerAdmission{CodeID: uuid.New(), ConfirmationID: uuid.New(), EnrolmentID: enrolment, SettingRevision: revision}
	fact := audit.MDMActivationLockAttempt{Confirmation: a.ConfirmationID, SettingRevision: revision}
	return s.requestServerLock(ctx, a, fact, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := readEnrolmentLockRevision(ctx, tx); err != nil {
			return err
		}
		var open bool
		if err := tx.QueryRow(ctx, `SELECT mdm_activation_lock_open_hold($1) IS NOT NULL`, enrolment).Scan(&open); err != nil {
			return err
		}
		if !open {
			return ErrServerBindingStale
		}
		return nil
	})
}

// closeUnsentEnrolmentHold records, with the settlement of the attempt, that the
// setting's request was stopped before Apple saw it. The device record then
// shows that no request was made, not a lost answer.
func closeUnsentEnrolmentHold(ctx context.Context, tx pgx.Tx, enrolment, generation uuid.UUID) error {
	_, err := tx.Exec(ctx, `UPDATE mdm_setup_assistant_states SET activation_lock_closed_generation=$2,activation_lock_unavailable_generation=$2
		WHERE enrolment_id=$1 AND hold_authentication_generation=$2`, enrolment, generation)
	return err
}
