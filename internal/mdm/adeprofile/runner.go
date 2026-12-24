package adeprofile

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Lifecycle is the bound definition and assignment service.
type Lifecycle interface {
	SyncWithSummary(context.Context) (adesync.SyncSummary, error)
	SyncAssignmentReadback(context.Context, string, []string) error
	Define(context.Context, adesync.Target, ade.ProfileDefinition) (string, error)
	Assign(context.Context, string, []string) (ade.AssignmentResponse, error)
	AssignDefault(context.Context, uuid.UUID, string, []string) (ade.AssignmentResponse, error)
	CurrentReadback(context.Context, string, []string) (adesync.ReadbackSummary, error)
}

var _ Lifecycle = (*adesync.Service)(nil)

// Connector binds a Lifecycle to the stored token when that token still names
// server, and answers ErrAccountChanged when it names another account. It must
// run beforeExchange at each provider exchange. The returned function clears
// the credential.
type Connector func(ctx context.Context, server string, beforeExchange func(context.Context) error) (Lifecycle, func(), error)

// Runner carries out recorded changes, one at a time. Each is started once and
// resolved once, and a change whose answer was lost is never sent again.
type Runner struct {
	pool     *pgxpool.Pool
	appender audit.Appender
	connect  Connector
	wake     <-chan struct{}
	limits   Limits
	logger   *slog.Logger
}

// NewRunner builds the worker. wake may be nil: the worker also polls.
func NewRunner(pool *pgxpool.Pool, appender audit.Appender, connect Connector, wake <-chan struct{}, logger *slog.Logger) (*Runner, error) {
	if pool == nil || appender == nil || connect == nil || logger == nil {
		return nil, ErrInvalid
	}
	limits, err := LimitsV1()
	if err != nil {
		return nil, err
	}
	return &Runner{pool: pool, appender: appender, connect: connect, wake: wake, limits: limits, logger: logger}, nil
}

// Run works until ctx ends. A change already sent to the provider is given a
// bounded time to record its answer; one cut off later is recorded as
// interrupted by the next process.
func (r *Runner) Run(ctx context.Context) error {
	if r == nil || ctx == nil {
		return ErrInvalid
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.loop(ctx)
	}()
	<-ctx.Done()
	timer := time.NewTimer(seconds(r.limits.ShutdownSeconds))
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
	return nil
}

func (r *Runner) loop(ctx context.Context) {
	ticker := time.NewTicker(seconds(r.limits.PollSeconds))
	defer ticker.Stop()
	for {
		for ctx.Err() == nil {
			ran, err := r.RunOnce(ctx)
			if err != nil && ctx.Err() == nil {
				// A fixed message: database errors can carry row values.
				r.logger.WarnContext(ctx, "ADE profile change worker unavailable; retrying")
			}
			if err != nil || !ran {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-r.wake:
		}
	}
}

type operation struct {
	id         uuid.UUID
	server     string
	kind       string
	profile    *string
	target     adesync.Target
	definition []byte
	actor      *uuid.UUID
	// applied is a change that a fleet configuration apply asked for.
	applied bool
	started time.Time
	serials []string
}

// verdict is what one attempt established. For an assignment, completed means
// the provider answered; settle then judges the per-device answers.
type verdict struct {
	outcome  string
	cause    string
	profile  *string
	readback *adesync.ReadbackSummary
}

// RunOnce records one interrupted change, or carries out one pending change.
// It answers whether there was one.
func (r *Runner) RunOnce(ctx context.Context) (bool, error) {
	if r == nil || ctx == nil {
		return false, ErrInvalid
	}
	stale, found, err := r.interrupted(ctx)
	if err != nil {
		return false, ErrUnavailable
	}
	if found {
		return true, r.resolve(ctx, stale, verdict{outcome: OutcomeUnknown, cause: CauseInterrupted})
	}
	op, found, err := r.claim(ctx)
	if err != nil {
		return false, ErrUnavailable
	}
	if !found {
		return false, nil
	}
	// From here the provider may be called. Its answer must be recorded even if
	// this process is asked to stop.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), seconds(r.limits.OperationSeconds))
	defer cancel()
	answer := r.carryOut(ctx, op)
	resolveCtx, resolved := context.WithTimeout(context.WithoutCancel(ctx), seconds(r.limits.ShutdownSeconds))
	defer resolved()
	return true, r.resolve(resolveCtx, op, answer)
}

func (r *Runner) interrupted(ctx context.Context) (operation, bool, error) {
	op, found := operation{}, false
	err := store.WithTx(ctx, r.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT id,server_id,kind,profile_uuid,requested_by_user_id,started_at FROM mdm_ade_profile_changes
 WHERE outcome='pending' AND started_at<clock_timestamp()-make_interval(secs=>$1::double precision) ORDER BY started_at,id LIMIT 1`, float64(r.limits.InterruptedSeconds)).
			Scan(&op.id, &op.server, &op.kind, &op.profile, &op.actor, &op.started)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		found = err == nil
		return err
	})
	return op, found, err
}

// claim starts the oldest pending change. A second worker skips a row being
// claimed, and a started row is never claimed again.
func (r *Runner) claim(ctx context.Context) (operation, bool, error) {
	op, found := operation{}, false
	err := store.WithTx(ctx, r.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := r.promoteDefaults(ctx, tx); err != nil {
			return err
		}
		var platform *string
		var major, minor *int
		err := tx.QueryRow(ctx, `SELECT id,server_id,kind,profile_uuid,platform,os_major,os_minor,definition,requested_by_user_id,
 EXISTS(SELECT 1 FROM fleet_config_ade_definitions d WHERE d.change_id=mdm_ade_profile_changes.id) FROM mdm_ade_profile_changes
 WHERE outcome='pending' AND started_at IS NULL ORDER BY requested_at,id LIMIT 1 FOR UPDATE SKIP LOCKED`).
			Scan(&op.id, &op.server, &op.kind, &op.profile, &platform, &major, &minor, &op.definition, &op.actor, &op.applied)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if platform != nil && major != nil && minor != nil {
			op.target = adesync.Target{Platform: *platform, Major: *major, Minor: *minor}
		}
		if err = tx.QueryRow(ctx, `UPDATE mdm_ade_profile_changes SET started_at=clock_timestamp() WHERE id=$1 RETURNING started_at`, op.id).Scan(&op.started); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT serial_number FROM mdm_ade_profile_change_devices WHERE change_id=$1 ORDER BY serial_number`, op.id)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var serial string
			if err = rows.Scan(&serial); err != nil {
				return err
			}
			op.serials = append(op.serials, serial)
		}
		found = true
		return rows.Err()
	})
	if err != nil {
		return operation{}, false, err
	}
	return op, found, nil
}

// carryOut does everything up to the recorded answer. Nothing is sent unless
// the administrator still holds the authority and the stored token still names
// the account the change was made for.
func (r *Runner) carryOut(ctx context.Context, op operation) verdict {
	ctx, end := obs.StartStep(ctx, obs.SurfaceADE, obs.StepADEOperator)
	defer end()
	checkAuthority := func(ctx context.Context) error {
		if op.actor == nil {
			// The stored default is account policy, not a delegated session.
			// The connector still binds and checks the same stored credential.
			return nil
		}
		capability := WriteCapability
		if op.applied {
			capability = ApplyCapability
		}
		// Release the authority transaction and its locks before any provider call.
		return store.WithTx(ctx, r.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			return auth.RequireActiveUserCapability(ctx, tx, *op.actor, capability)
		})
	}
	if err := checkAuthority(ctx); errors.Is(err, auth.ErrSessionUnavailable) {
		return verdict{outcome: OutcomeRefused, cause: CauseAuthorityLost}
	} else if err != nil {
		return verdict{outcome: OutcomeRefused, cause: CauseStorage}
	}
	service, clearCredential, err := r.connect(ctx, op.server, checkAuthority)
	if errors.Is(err, ErrAccountChanged) {
		return verdict{outcome: OutcomeRefused, cause: CauseAccountChanged}
	}
	if err != nil {
		if !ade.RecordFailure(ctx, err) {
			obs.RecordADEFailure(ctx, obs.StepADEOperator, obs.CauseADECredentialUnavailable, 0)
		}
		return verdict{outcome: OutcomeRefused, cause: CauseCredential}
	}
	defer clearCredential()
	if op.kind == KindDefine {
		return define(ctx, service, op)
	}
	return assign(ctx, service, op)
}

func define(ctx context.Context, service Lifecycle, op operation) verdict {
	var profile ade.ProfileDefinition
	if json.Unmarshal(op.definition, &profile) != nil {
		return verdict{outcome: OutcomeRefused, cause: CauseInvalid}
	}
	id, err := service.Define(ctx, op.target, profile)
	if err != nil {
		ade.RecordFailure(ctx, err)
		outcome, cause := classify(err)
		if cause == CauseDeviceUnavailable {
			cause = CauseInvalid
		}
		return verdict{outcome: outcome, cause: cause}
	}
	return verdict{outcome: OutcomeCompleted, profile: &id}
}

// assign syncs first. An assignment request that fails to reach the provider
// after its intent is recorded leaves its devices without an answer for good,
// so a token or account that cannot be used is found before then.
func assign(ctx context.Context, service Lifecycle, op operation) verdict {
	if op.profile == nil {
		return verdict{outcome: OutcomeRefused, cause: CauseInvalid}
	}
	if _, err := service.SyncWithSummary(ctx); err != nil {
		_, cause := classify(err)
		switch cause {
		case CauseAuthorityLost, CauseCredential, CauseTermsNotSigned:
		default:
			cause = CauseSyncFailed
		}
		return verdict{outcome: OutcomeRefused, cause: cause}
	}
	var response ade.AssignmentResponse
	var err error
	if op.actor == nil {
		response, err = service.AssignDefault(ctx, op.id, *op.profile, op.serials)
	} else {
		response, err = service.Assign(ctx, *op.profile, op.serials)
	}
	if err != nil {
		ade.RecordFailure(ctx, err)
		outcome, cause := classify(err)
		return verdict{outcome: outcome, cause: cause}
	}
	accepted := make([]string, 0, len(op.serials))
	for _, serial := range op.serials {
		if response.Devices[serial] == "SUCCESS" {
			accepted = append(accepted, serial)
		}
	}
	out := verdict{outcome: OutcomeCompleted}
	if len(accepted) == 0 {
		return out
	}
	// The assignment is already recorded. A readback that fails leaves the
	// readback unknown and changes nothing else.
	if err = service.SyncAssignmentReadback(ctx, *op.profile, accepted); err == nil {
		if readback, err := service.CurrentReadback(ctx, *op.profile, accepted); err == nil {
			out.readback = &readback
		}
	}
	return out
}

// classify maps a failed call to a closed outcome. Only an answer that rules
// the request out is refused; anything that can follow an accepted request is
// unknown.
func classify(err error) (string, string) {
	var denied *ade.ExchangeGuardDeniedError
	if errors.As(err, &denied) {
		// The final guard could not establish current authority and did not
		// dispatch the exchange. Preserve any earlier per-device answers.
		return OutcomeRefused, CauseAuthorityLost
	}
	var provider *ade.ADEError
	if errors.As(err, &provider) && provider != nil {
		switch provider.Code {
		case "T_C_NOT_SIGNED":
			return OutcomeRefused, CauseTermsNotSigned
		case "ACCESS_DENIED", "credential-unavailable", "credential-invalid", "credential-expired", "credential-version-mismatch", "credential-changed":
			return OutcomeRefused, CauseCredential
		}
		switch provider.Operation {
		case "session", "credential-load":
			// No session was obtained, so the request itself was never sent.
			return OutcomeRefused, CauseUpstream
		}
		switch {
		case provider.HTTPStatus >= 400 && provider.HTTPStatus < 500:
			return OutcomeRefused, CauseRejected
		case provider.Code == "cancelled":
			return OutcomeUnknown, CauseCancelled
		case provider.Code == "invalid-response":
			return OutcomeUnknown, CauseInvalidResponse
		default:
			return OutcomeUnknown, CauseUpstream
		}
	}
	if errors.Is(err, adesync.ErrInvalid) {
		return OutcomeRefused, CauseDeviceUnavailable
	}
	return OutcomeUnknown, CauseStorage
}

// resolve records the one answer, each device's own result and the audit event
// together. The results come from the assignment records, so a request that
// was partly answered before it failed is not reported as if nothing happened.
func (r *Runner) resolve(ctx context.Context, op operation, answer verdict) error {
	err := store.WithTx(ctx, r.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// The audit event references the user. Taking that lock first keeps the
		// order a new change uses: user, then change.
		actor, kind := uuid.Nil, "default-assign"
		if op.actor != nil {
			actor, kind = *op.actor, op.kind
			var locked uuid.UUID
			if err := tx.QueryRow(ctx, `SELECT id FROM users WHERE id=$1 FOR KEY SHARE`, actor).Scan(&locked); err != nil {
				return err
			}
		}
		devices, assigned := 0, 0
		unanswered := false
		if op.kind == KindAssign {
			results, err := deviceResults(ctx, tx, op)
			if err != nil {
				return err
			}
			serials, values := make([]string, 0, len(results)), make([]string, 0, len(results))
			for _, result := range results {
				serials, values = append(serials, result.serial), append(values, result.result)
				switch result.result {
				case ResultAssigned:
					assigned++
				case ResultUnanswered:
					unanswered = true
				}
			}
			devices = len(results)
			if _, err = tx.Exec(ctx, `UPDATE mdm_ade_profile_change_devices d SET result=v.result FROM unnest($2::text[],$3::text[]) AS v(serial_number,result) WHERE d.change_id=$1 AND d.serial_number=v.serial_number AND d.result IS NULL`, op.id, serials, values); err != nil {
				return err
			}
			answer = settle(answer, devices, assigned, unanswered)
		}
		var cause *string
		if answer.cause != "" {
			cause = &answer.cause
		}
		profile := op.profile
		if answer.profile != nil {
			profile = answer.profile
		}
		var current, notCurrent *int
		if answer.readback != nil {
			current, notCurrent = &answer.readback.Current, &answer.readback.NotCurrent
		}
		var now time.Time
		err := tx.QueryRow(ctx, `UPDATE mdm_ade_profile_changes SET outcome=$2,cause=$3,profile_uuid=$4,assigned_count=$5,readback_current=$6,readback_not_current=$7,resolved_at=clock_timestamp() WHERE id=$1 AND outcome='pending' RETURNING resolved_at`,
			op.id, answer.outcome, cause, profile, assigned, current, notCurrent).Scan(&now)
		if errors.Is(err, pgx.ErrNoRows) {
			// Another worker recorded it first. Its answer stands.
			return nil
		}
		if err != nil {
			return err
		}
		if kind == KindDefine && answer.outcome == OutcomeCompleted {
			var prefill, lock bool
			err = tx.QueryRow(ctx, `INSERT INTO mdm_ade_sign_in_policies(server_id,profile_uuid,prefill_primary_account,lock_primary_account,revision,updated_by,updated_at)
 SELECT server_id,profile_uuid,prefill_primary_account,lock_primary_account,1,requested_by_user_id,resolved_at FROM mdm_ade_profile_changes
 WHERE id=$1 AND definition ? 'configuration_web_url'
 ON CONFLICT(server_id,profile_uuid) DO UPDATE SET prefill_primary_account=excluded.prefill_primary_account,lock_primary_account=excluded.lock_primary_account,revision=mdm_ade_sign_in_policies.revision+1,updated_by=excluded.updated_by,updated_at=excluded.updated_at RETURNING prefill_primary_account,lock_primary_account`, op.id).Scan(&prefill, &lock)
			if err == nil {
				err = r.appender.Append(ctx, tx, audit.ADEWebPolicy(actor, op.server, *profile, prefill, lock, now))
			}
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		entry, err := audit.NewMDMADEProfileChangeResolved(actor, op.id, kind, devices, assigned, answer.outcome, answer.cause, now.UTC())
		if err != nil {
			return err
		}
		return r.appender.Append(ctx, tx, entry)
	})
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

// settle turns the provider's per-device answers into the change's outcome. It
// is completed only when every selected device was accepted.
func settle(answer verdict, devices, assigned int, unanswered bool) verdict {
	switch {
	case assigned == devices:
		answer.outcome, answer.cause = OutcomeCompleted, ""
	case assigned > 0:
		answer.outcome = OutcomePartial
	case answer.outcome == OutcomeCompleted && unanswered:
		answer.outcome, answer.cause = OutcomeUnknown, CauseStorage
	case answer.outcome == OutcomeCompleted:
		answer.outcome, answer.cause = OutcomeRefused, CauseNoDeviceAccepted
	}
	if assigned == 0 {
		answer.readback = nil
	}
	return answer
}

type deviceResult struct{ serial, result string }

// deviceResults reads what the assignment records hold for this change's own
// requests: an answer recorded since it started, or a request still without one.
func deviceResults(ctx context.Context, tx pgx.Tx, op operation) ([]deviceResult, error) {
	const manual = `SELECT d.serial_number,a.state,u.serial_number IS NOT NULL
 FROM mdm_ade_profile_change_devices d
 LEFT JOIN mdm_ade_profile_assignments a ON a.server_id=$2 AND a.profile_uuid=$3 AND a.serial_number=d.serial_number AND a.observed_at>=$4
 LEFT JOIN (SELECT DISTINCT unnest(i.serials) AS serial_number FROM mdm_ade_assignment_intents i
  WHERE i.server_id=$2 AND i.profile_uuid=$3 AND i.registered_at>=$4 AND NOT EXISTS(SELECT 1 FROM mdm_ade_assignment_completions k WHERE k.intent_id=i.intent_id)) u ON u.serial_number=d.serial_number
 WHERE d.change_id=$1 ORDER BY d.serial_number`
	const automatic = `SELECT d.serial_number,a.state, EXISTS (
 SELECT 1 FROM mdm_ade_default_assignment_intents a JOIN mdm_ade_assignment_intents i USING (intent_id)
 WHERE a.change_id=$1 AND d.serial_number=ANY(i.serials)
 AND NOT EXISTS (SELECT 1 FROM mdm_ade_assignment_completions k WHERE k.intent_id=i.intent_id)
 ) FROM mdm_ade_profile_change_devices d
 LEFT JOIN LATERAL (
 SELECT r.state FROM mdm_ade_default_assignment_intents a JOIN mdm_ade_assignment_intents i USING (intent_id)
 JOIN mdm_ade_bridge_assignment_receipts r USING (intent_id)
 WHERE a.change_id=$1 AND r.serial_number=d.serial_number ORDER BY i.command_order DESC LIMIT 1
 ) a ON true WHERE d.change_id=$1 ORDER BY d.serial_number`
	var rows pgx.Rows
	var err error
	if op.actor == nil {
		rows, err = tx.Query(ctx, automatic, op.id)
	} else {
		rows, err = tx.Query(ctx, manual, op.id, op.server, op.profile, op.started)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []deviceResult{}
	for rows.Next() {
		var serial string
		var state *string
		var unanswered bool
		if err = rows.Scan(&serial, &state, &unanswered); err != nil {
			return nil, err
		}
		out = append(out, deviceResult{serial, resultFor(state, unanswered)})
	}
	return out, rows.Err()
}

func resultFor(state *string, unanswered bool) string {
	switch {
	case unanswered:
		return ResultUnanswered
	case state == nil:
		return ResultNotSent
	}
	switch *state {
	case "SUCCESS":
		return ResultAssigned
	case "THROTTLED":
		return ResultThrottled
	case "NOT_ACCESSIBLE":
		return ResultNotAccessible
	default:
		return ResultFailed
	}
}
