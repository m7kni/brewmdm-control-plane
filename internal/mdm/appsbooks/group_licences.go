package appsbooks

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

type licenceWork struct {
	unit       Unit
	version    uuid.UUID
	job        uuid.UUID
	assignment Assignment
	operation  Operation
	event      string
	user       bool // The holder is a registered user, not a device.
}

func (s *OwnerSetup) reconcileGroupLicences(ctx context.Context) error {
	listCtx, cancel := s.custody.operation(ctx)
	rows, err := s.custody.config.Pool.Query(listCtx, `WITH members AS (`+currentLicenceMembers+`), candidates AS (
 SELECT m.unit_id,m.adam_id,m.pricing_param,m.enrolment_id,t.next_at
 FROM members m LEFT JOIN mdm_apps_books_licence_targets t USING(unit_id,adam_id,pricing_param,enrolment_id)
 WHERE t.next_at IS NULL OR t.next_at<=clock_timestamp()
 UNION ALL
 SELECT t.unit_id,t.adam_id,t.pricing_param,t.enrolment_id,t.next_at FROM mdm_apps_books_licence_targets t
 WHERE t.next_at<=clock_timestamp() AND (t.outcome<>'withdrawn' OR t.job_id IS NOT NULL OR t.owned_job_id IS NOT NULL)
 AND NOT EXISTS (SELECT 1 FROM members m WHERE (m.unit_id,m.adam_id,m.pricing_param,m.enrolment_id)=(t.unit_id,t.adam_id,t.pricing_param,t.enrolment_id))
 ) SELECT unit_id,adam_id,pricing_param,enrolment_id FROM candidates
 ORDER BY next_at NULLS FIRST,unit_id,adam_id,pricing_param,enrolment_id LIMIT $1`, limits.LicenceBatch)
	if err != nil {
		cancel()
		return err
	}
	keys, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (licenceKey, error) {
		var key licenceKey
		err := row.Scan(&key.unit, &key.asset.AdamID, &key.asset.PricingParam, &key.enrolment)
		return key, err
	})
	cancel()
	if err != nil {
		return err
	}
	client := NewClient(s.transport, nil)
	var failure error
	for _, key := range keys {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := s.reconcileLicenceTarget(ctx, client, key); err != nil {
			failure = err
		}
	}
	return failure
}

func (s *OwnerSetup) reconcileLicenceTarget(ctx context.Context, client *Client, key licenceKey) error {
	parent := ctx
	ctx, cancel := s.custody.operation(parent)
	defer cancel()
	var work *licenceWork
	err := s.custody.tx(ctx, nil, func(tx pgx.Tx, now time.Time) error {
		if _, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{key.enrolment}}); err != nil {
			return err
		}
		unit, err := lockUnit(ctx, tx, key.unit)
		if err != nil {
			return err
		}
		// Keep group revision changes out of target selection and reservation.
		rows, err := tx.Query(ctx, `SELECT g.id FROM device_groups g WHERE EXISTS (
 SELECT 1 FROM mdm_apps_books_group_assignments a WHERE (a.unit_id,a.adam_id,a.pricing_param)=($1,$2,$3) AND a.group_id=g.id AND a.removed_at IS NULL
 ) ORDER BY g.id FOR SHARE OF g`, key.unit, key.asset.AdamID, key.asset.PricingParam)
		if err != nil {
			return err
		}
		if _, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID]); err != nil {
			return err
		}
		t := licenceTarget{licenceKey: key}
		var next time.Time
		err = tx.QueryRow(ctx, `SELECT serial_number,job_id,owned_job_id,attempts,polls,outcome,next_at FROM mdm_apps_books_licence_targets
 WHERE (unit_id,adam_id,pricing_param,enrolment_id)=($1,$2,$3,$4)`, key.unit, key.asset.AdamID, key.asset.PricingParam, key.enrolment).Scan(&t.serial, &t.job, &t.owned, &t.attempts, &t.polls, &t.outcome, &next)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if next.After(now) {
			return nil
		}
		work, err = t.advance(ctx, tx, unit, now)
		if err != nil {
			return err
		}
		return t.save(ctx, tx, now)
	})
	if err != nil || work == nil {
		return err
	}
	return s.runLicenceWork(parent, client, *work)
}

func (t *licenceTarget) advance(ctx context.Context, tx pgx.Tx, unit Unit, now time.Time) (*licenceWork, error) {
	var op Operation
	var event string
	if t.job != nil {
		var stop bool
		var err error
		op, event, stop, err = t.settle(ctx, tx)
		if stop || err != nil {
			return nil, err
		}
	}
	if event == "" {
		var err error
		op, err = t.desiredOperation(ctx, tx, now)
		if err != nil || op == "" {
			return nil, err
		}
	}
	var version uuid.UUID
	err := tx.QueryRow(ctx, `SELECT h.credential_version FROM mdm_apps_books_custody_heads h JOIN mdm_apps_books_custody_records r ON r.id=h.credential_version
 WHERE h.unit_id=$1 AND NOT h.quarantined AND r.expires_at>$2`, t.unit, now).Scan(&version)
	if errors.Is(err, pgx.ErrNoRows) {
		t.outcome = "location-unavailable"
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if event == "" {
		if t.attempts >= limits.LicenceAttempts {
			t.outcome = "retry-exhausted"
			return nil, nil
		}
		id := uuid.New()
		if err := PrepareTx(ctx, tx, t.unit, id, op, []Assignment{t.assignment()}); errors.Is(err, ErrConflict) {
			t.outcome = "licence-conflict"
			return nil, nil
		} else if err != nil {
			return nil, err
		}
		t.job = &id
		t.attempts++
		t.polls = 0
	} else {
		t.polls++
	}
	t.outcome = "pending"
	var user bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_apps_books_users WHERE unit_id=$1 AND id::text=$2)`, t.unit, t.serial).Scan(&user); err != nil {
		return nil, err
	}
	return &licenceWork{user: user, unit: unit, version: version, job: *t.job, assignment: t.assignment(), operation: op, event: event}, nil
}

func (t *licenceTarget) settle(ctx context.Context, tx pgx.Tx) (Operation, string, bool, error) {
	var op Operation
	var event, reason *string
	var state, target string
	err := tx.QueryRow(ctx, `SELECT j.operation,j.event_id,j.release_reason,j.state,a.state
 FROM mdm_apps_books_jobs j JOIN mdm_apps_books_job_assignments a ON a.job_id=j.id AND a.unit_id=j.unit_id
 WHERE j.id=$1 AND (a.unit_id,a.adam_id,a.pricing_param,a.serial_number)=($2,$3,$4,$5)`, *t.job, t.unit, t.asset.AdamID, t.asset.PricingParam, t.serial).Scan(&op, &event, &reason, &state, &target)
	if err != nil {
		return "", "", true, err
	}
	switch {
	case state == "pending" && event != nil && t.polls < limits.LicencePolls:
		return op, *event, false, nil
	case state == "complete" && target == "succeeded":
		t.owned = nil
		if op == Associate {
			t.owned = t.job
		}
		t.attempts = 0
	case state == "abandoned" && reason != nil && *reason == string(NotSent), state == "failed" && target == "failed" && op == Associate:
		// A known unsent request or an exact transient rejection may be retried.
	default:
		t.outcome = "licence-outcome-unknown"
		return "", "", true, nil
	}
	t.job = nil
	return "", "", false, nil
}

func (t *licenceTarget) desiredOperation(ctx context.Context, tx pgx.Tx, now time.Time) (Operation, error) {
	var desired, covered bool
	err := tx.QueryRow(ctx, `WITH holders AS (`+currentLicenceHolders+`), exact AS (
 SELECT enrolment_id,holder FROM holders WHERE (unit_id,adam_id,pricing_param)=($1,$2,$3)
 ) SELECT EXISTS(SELECT 1 FROM exact WHERE enrolment_id=$4), EXISTS(SELECT 1 FROM exact WHERE holder=$5)`, t.unit, t.asset.AdamID, t.asset.PricingParam, t.enrolment, t.serial).Scan(&desired, &covered)
	if err != nil {
		return "", err
	}
	var serial, platform, blocker string
	if desired {
		if serial, platform, blocker, err = licenceHolder(ctx, tx, t.licenceKey); err != nil {
			return "", err
		}
	}
	if t.owned != nil && (!desired || serial != t.serial) && !covered {
		var owns, uncertain bool
		err := tx.QueryRow(ctx, `SELECT assigned AND confirmed_by_job_id=$5,uncertain FROM mdm_apps_books_assignments
 WHERE (unit_id,adam_id,pricing_param,serial_number)=($1,$2,$3,$4)`, t.unit, t.asset.AdamID, t.asset.PricingParam, t.serial, *t.owned).Scan(&owns, &uncertain)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return "", err
		}
		if owns && uncertain {
			t.outcome = "licence-outcome-unknown"
			return "", nil
		}
		if owns {
			return Disassociate, nil
		}
		t.owned = nil
	}
	if !desired {
		// A settled, unsuccessful request is no reservation: release its spent
		// attempts so a re-enrolled Mac with the same serial is not blocked.
		if t.job == nil {
			t.attempts = 0
		}
		t.outcome = "withdrawn"
		return "", nil
	}
	if blocker != "" {
		t.outcome = blocker
		return "", nil
	}
	if t.owned != nil && t.serial != serial {
		// Another current enrolment still needs the old serial. Keep that
		// allocation's owner rather than charging the new identity here.
		t.outcome = "licence-conflict"
		return "", nil
	}
	if t.serial != serial {
		t.attempts = 0
		t.serial = serial
	}
	licence, err := ReadLicenceTx(ctx, tx, t.unit, t.assignment())
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	if licence.Uncertain {
		t.outcome = "licence-outcome-unknown"
		return "", nil
	}
	if licence.Assigned {
		t.outcome = "assigned"
		return "", nil
	}
	var otherReservation bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_apps_books_licence_targets
 WHERE (unit_id,adam_id,pricing_param,serial_number)=($1,$2,$3,$4) AND enrolment_id<>$5
 AND (job_id IS NOT NULL OR attempts>0))`, t.unit, t.asset.AdamID, t.asset.PricingParam, t.serial, t.enrolment).Scan(&otherReservation); err != nil {
		return "", err
	}
	if otherReservation {
		t.outcome = "licence-conflict"
		return "", nil
	}
	var qualified bool
	if err := tx.QueryRow(ctx, licenceAssetSQL, t.unit, t.asset.AdamID, t.asset.PricingParam, now.Add(-time.Duration(limits.LicenceObservationSeconds)*time.Second), []string{platform}).Scan(&qualified); err != nil {
		return "", err
	}
	if !qualified {
		t.outcome = "asset-unavailable"
		return "", nil
	}
	return Associate, nil
}

// Recheck group withdrawal and licence ownership after the provider preflight,
// which may have taken longer than an operator edit or an Apple notification.
func (w licenceWork) checkStillRequested(ctx context.Context, tx pgx.Tx, unit uuid.UUID) error {
	var wanted bool
	err := tx.QueryRow(ctx, `WITH holders AS (`+currentLicenceHolders+`), coverage AS (
 SELECT enrolment_id FROM holders WHERE (unit_id,adam_id,pricing_param,holder)=($1,$2,$3,$4)
 ) SELECT EXISTS(SELECT 1 FROM mdm_apps_books_licence_targets t
 WHERE (t.unit_id,t.adam_id,t.pricing_param,t.serial_number,t.job_id)=($1,$2,$3,$4,$5) AND CASE WHEN $6 THEN
 EXISTS(SELECT 1 FROM coverage WHERE enrolment_id=t.enrolment_id)
 ELSE NOT EXISTS(SELECT 1 FROM coverage) AND EXISTS(SELECT 1 FROM mdm_apps_books_assignments a
 WHERE (a.unit_id,a.adam_id,a.pricing_param,a.serial_number,a.confirmed_by_job_id)=(t.unit_id,t.adam_id,t.pricing_param,t.serial_number,t.owned_job_id)
 AND a.assigned AND NOT a.uncertain) END)`, unit, w.assignment.AdamID, w.assignment.PricingParam, w.assignment.SerialNumber, w.job, w.operation == Associate).Scan(&wanted)
	if err != nil {
		return err
	}
	if !wanted {
		return ErrConflict
	}
	return nil
}

func (s *OwnerSetup) runLicenceWork(ctx context.Context, client *Client, w licenceWork) error {
	id := uuid.MustParse(w.unit.ID)
	// A local admission, service config or ownership failure cannot have sent
	// this mutation. Once POST starts, absence of a reply is not a rejection.
	unsent := true
	var raw []byte
	var providerErr error
	providerCtx, cancelProvider := s.custody.operation(ctx)
	err := s.custody.withCurrentToken(providerCtx, id, w.version, func(token []byte) error {
		if client.synced.IsZero() || client.now().Sub(client.synced) >= CatalogueRefreshInterval() {
			if providerErr = client.SyncConfig(providerCtx); providerErr != nil {
				return nil
			}
		}
		client.tokens = activeToken{token}
		defer func() { client.tokens = nil }()
		if w.event != "" {
			raw, providerErr = client.Status(providerCtx, w.unit, w.event)
			return nil
		}
		claim, err := client.readLocation(providerCtx, token)
		if err != nil {
			providerErr = err
			return nil
		}
		if owned, err := client.checkLocationClaim(claim, w.unit); err != nil || !owned {
			providerErr = ErrOwnership
			return nil
		}
		providerErr = s.custody.tx(providerCtx, nil, func(tx pgx.Tx, now time.Time) error {
			head, err := s.checkCurrent(providerCtx, tx, id, w.version, now)
			if err != nil || head.unit != w.unit {
				return ErrCustody
			}
			return w.checkStillRequested(providerCtx, tx, id)
		})
		if providerErr != nil {
			return nil
		}
		asset := Asset{AdamID: w.assignment.AdamID, PricingParam: w.assignment.PricingParam}
		body := ManageRequest{Assets: []Asset{asset}, SerialNumbers: []string{w.assignment.SerialNumber}}
		if w.user {
			raw, providerErr = client.manageUserLicence(providerCtx, w.unit, w.operation, asset, w.assignment.SerialNumber)
		} else if w.operation == Associate {
			raw, providerErr = client.Associate(providerCtx, w.unit, body)
		} else {
			raw, providerErr = client.Disassociate(providerCtx, w.unit, body)
		}
		unsent = errors.Is(providerErr, ErrLimits)
		return nil
	})
	cancelProvider()
	defer clear(raw)
	// A sweep can stop after a reservation commits, even as Apple returns
	// its event ID. Give only the local ledger write its own bounded time
	// to record that reply or release a known unsent request. A missing
	// POST reply still leaves the reservation intact.
	ctx, cancelWrite := s.custody.operation(context.WithoutCancel(ctx))
	defer cancelWrite()
	if w.event == "" && unsent {
		return s.custody.tx(ctx, nil, func(tx pgx.Tx, _ time.Time) error { return ReleasePreparedTx(ctx, tx, id, w.job, NotSent) })
	}
	if err != nil || providerErr != nil {
		return ErrUpstream
	}
	return s.custody.tx(ctx, nil, func(tx pgx.Tx, _ time.Time) error {
		if w.event != "" {
			return ApplyStatusTx(ctx, tx, id, w.event, raw)
		}
		return RecordAcceptedTx(ctx, tx, id, w.job, raw)
	})
}

// unownedJobStatusPolls bounds how many unowned requests one pass polls.
const unownedJobStatusPolls = 20

// retryBackoff delays the next status poll of an unsettled unowned licence
// request, or the next lookup of an app Apple does not know, in powers of two of
// CatalogueRefreshInterval (2x, 4x, 8x, capped at 16x), so stuck ones skip at
// least one full sweep and cannot starve newer ones.
func retryBackoff(tries int) time.Duration {
	multiplier := time.Duration(2)
	for step := 1; step < tries && step < 4; step++ {
		multiplier *= 2
	}
	return CatalogueRefreshInterval() * multiplier
}

func (s *OwnerSetup) currentTime() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// unownedJobsSQL is an accepted licence request whose notification is late or
// lost and that no licence plan target holds: one made before the plan became
// the only writer of licence requests, or one a target no longer tracks. Its
// outcome still belongs on the shared ledger, so it is polled like the plan's
// own. Only a library with a current, unquarantined token is asked. Jobs in
// backoff or at the poll cap ($2) are skipped so stuck jobs cannot starve newer
// ones.
const unownedJobsSQL = `SELECT j.id,j.unit_id,h.credential_version,j.event_id FROM mdm_apps_books_jobs j
 JOIN mdm_apps_books_custody_heads h ON h.unit_id=j.unit_id
 JOIN mdm_apps_books_custody_records r ON r.id=h.credential_version
 WHERE j.state='pending' AND j.event_id IS NOT NULL AND j.accepted_at<clock_timestamp()-interval '2 minutes'
 AND NOT h.quarantined AND r.expires_at>clock_timestamp()
 AND NOT EXISTS (SELECT 1 FROM mdm_apps_books_licence_targets t WHERE t.job_id=j.id AND t.unit_id=j.unit_id)
 AND NOT (j.id = ANY(COALESCE($2::uuid[], ARRAY[]::uuid[])))
 ORDER BY j.accepted_at,j.id LIMIT $1`

func (s *OwnerSetup) deferredUnownedJobs(ctx context.Context, now time.Time) []uuid.UUID {
	s.unownedMu.Lock()
	var tracked []uuid.UUID
	if len(s.unownedPolls) > unownedJobStatusPolls {
		tracked = make([]uuid.UUID, 0, len(s.unownedPolls))
		for id := range s.unownedPolls {
			tracked = append(tracked, id)
		}
	}
	s.unownedMu.Unlock()

	if len(tracked) > 0 {
		pruneCtx, cancel := s.custody.operation(ctx)
		rows, err := s.custody.config.Pool.Query(pruneCtx, `SELECT id FROM mdm_apps_books_jobs WHERE id = ANY($1::uuid[]) AND state<>'pending'`, tracked)
		if err == nil {
			settled, collectErr := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
			if collectErr == nil && len(settled) > 0 {
				s.unownedMu.Lock()
				for _, id := range settled {
					delete(s.unownedPolls, id)
				}
				s.unownedMu.Unlock()
			}
		}
		cancel()
	}

	s.unownedMu.Lock()
	defer s.unownedMu.Unlock()
	skip := make([]uuid.UUID, 0, len(s.unownedPolls))
	for id, state := range s.unownedPolls {
		if state.tries >= limits.LicencePolls || now.Before(state.nextAt) {
			skip = append(skip, id)
		}
	}
	return skip
}

func (s *OwnerSetup) recordUnownedPoll(jobID uuid.UUID, settled bool, err error, now time.Time) {
	if errors.Is(err, ErrLimits) {
		return
	}
	s.unownedMu.Lock()
	defer s.unownedMu.Unlock()
	if settled {
		delete(s.unownedPolls, jobID)
		return
	}
	if s.unownedPolls == nil {
		s.unownedPolls = map[uuid.UUID]retryState{}
	}
	entry := s.unownedPolls[jobID]
	entry.tries++
	entry.nextAt = now.Add(retryBackoff(entry.tries))
	s.unownedPolls[jobID] = entry
}

func (s *OwnerSetup) pollUnownedJobs(ctx context.Context) error {
	now := s.currentTime()
	skip := s.deferredUnownedJobs(ctx, now)
	listCtx, cancel := s.custody.operation(ctx)
	rows, err := s.custody.config.Pool.Query(listCtx, unownedJobsSQL, unownedJobStatusPolls, skip)
	if err != nil {
		cancel()
		return err
	}
	type unowned struct {
		id, unit, version uuid.UUID
		event             string
	}
	jobs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (unowned, error) {
		var job unowned
		err := row.Scan(&job.id, &job.unit, &job.version, &job.event)
		return job, err
	})
	cancel()
	if err != nil {
		return err
	}
	client := NewClient(s.transport, nil)
	var failure error
	for _, job := range jobs {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		settled, err := s.pollUnownedJob(ctx, client, job.id, job.unit, job.version, job.event)
		if ctx.Err() == nil {
			s.recordUnownedPoll(job.id, settled, err, s.currentTime())
		}
		if err != nil {
			failure = err
		}
	}
	return failure
}

func (s *OwnerSetup) pollUnownedJob(ctx context.Context, client *Client, jobID, unitID, version uuid.UUID, event string) (bool, error) {
	opCtx, cancel := s.custody.operation(ctx)
	defer cancel()
	var unit Unit
	if err := s.custody.tx(opCtx, nil, func(tx pgx.Tx, _ time.Time) error {
		var err error
		unit, err = lockUnit(opCtx, tx, unitID)
		return err
	}); err != nil {
		return false, err
	}
	var raw []byte
	var providerErr error
	err := s.custody.withCurrentToken(opCtx, unitID, version, func(token []byte) error {
		if client.synced.IsZero() || client.now().Sub(client.synced) >= CatalogueRefreshInterval() {
			if providerErr = client.SyncConfig(opCtx); providerErr != nil {
				return nil
			}
		}
		client.tokens = activeToken{token}
		defer func() { client.tokens = nil }()
		raw, providerErr = client.Status(opCtx, unit, event)
		return nil
	})
	defer clear(raw)
	if err != nil {
		return false, err
	}
	if providerErr != nil {
		return false, providerErr
	}
	var settled bool
	err = s.custody.tx(opCtx, nil, func(tx pgx.Tx, _ time.Time) error {
		if err := ApplyStatusTx(opCtx, tx, unitID, event, raw); err != nil {
			return err
		}
		var state string
		if err := tx.QueryRow(opCtx, `SELECT state FROM mdm_apps_books_jobs WHERE id=$1 AND unit_id=$2`, jobID, unitID).Scan(&state); err != nil {
			return err
		}
		settled = state != "pending"
		return nil
	})
	return settled, err
}
