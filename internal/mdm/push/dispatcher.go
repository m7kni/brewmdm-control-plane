package push

import (
	"context"
	"errors"
	"math/rand/v2"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	nanopush "github.com/micromdm/nanomdm/push"
)

var ErrStaleDispatch = errors.New("MDM dispatch was superseded")

const dispatchLease = time.Minute
const dispatchTimeout = 20 * time.Second
const dispatchCadence = time.Second

// dispatchMaxBackoffTicks bounds the wait after repeated failed batches to
// thirty one-second ticks.
const dispatchMaxBackoffTicks = 30

// dispatchWorkers is the number of concurrent send workers. One HTTP/2
// connection to Apple carries them all, so this bounds database connections
// and in-flight requests rather than TLS connections.
const dispatchWorkers = 8

// dispatchBatch bounds the wakes one worker drains before the next tick.
const dispatchBatch = 100

// These are internal schedules, not protocol bounds. The existing fast
// retries saturate at this attempt; a slow follow-up stops there instead.
const credentialRetryDelay = 15 * time.Minute
const dispatchAttemptCap = 8

type dispatchClaim struct {
	enrolment           Enrolment
	tally               int32
	lastSeen            time.Time
	generation          int64
	lease               uuid.UUID
	attempt             int
	rewake              bool
	rewakeHours         int
	credentialReference string
	credentialVersion   string
	credentialTopic     string
	credentialExpiry    time.Time
	// recordDead resumes a final re-wake whose confirmed dead token could
	// not be persisted. It records that reply and never sends again.
	recordDead bool
}

// InstanceCredentialLoader resolves the current immutable push coordinate.
type InstanceCredentialLoader interface {
	CredentialLoader
	Topic(context.Context) (string, error)
}

type PostgresDispatcher struct {
	pool     *pgxpool.Pool
	recorder *PostgresOutcomeRecorder
	send     func(context.Context, dispatchClaim, *PostgresOutcomeRecorder) (Outcome, error)
	cadence  time.Duration
	workers  int
	// providers holds the APNs provider for the stored certificate version.
	providers *providerCache
	pause     providerPause
}

func NewPostgresDispatcher(pool *pgxpool.Pool, recorder *PostgresOutcomeRecorder, credentials InstanceCredentialLoader) (*PostgresDispatcher, error) {
	return newPostgresDispatcher(pool, recorder, credentials, nil)
}

// newPostgresDispatcher is NewPostgresDispatcher with an injectable provider
// factory, so tests can count the providers a run builds.
func newPostgresDispatcher(pool *pgxpool.Pool, recorder *PostgresOutcomeRecorder, credentials InstanceCredentialLoader, factory nanopush.PushProviderFactory) (*PostgresDispatcher, error) {
	if pool == nil || recorder == nil || recorder.pool != pool || recorder.appender == nil || credentials == nil {
		return nil, errors.New("MDM dispatcher dependencies are unavailable")
	}
	template := NewClient("", credentials, factory)
	providers := &providerCache{}
	return &PostgresDispatcher{pool: pool, recorder: recorder, cadence: dispatchCadence, workers: dispatchWorkers, providers: providers, send: func(ctx context.Context, claim dispatchClaim, recorder *PostgresOutcomeRecorder) (Outcome, error) {
		topic, err := credentials.Topic(ctx)
		if err != nil {
			return OutcomeUnknown, &sendFailure{stage: "topic", err: err}
		}
		client := *template
		client.instanceTopic, client.recordIncident = topic, recorder.record
		// No stored certificate: keep the uncached path, which refuses at
		// credential loading and builds no provider.
		if claim.credentialReference == "" {
			return client.Send(ctx, claim.enrolment)
		}
		key := providerKey{reference: claim.credentialReference, version: claim.credentialVersion, expiry: claim.credentialExpiry}
		var used *cachedProvider
		outcome, err := client.sendVia(ctx, claim.enrolment, func(ctx context.Context) (nanopush.PushProvider, error) {
			entry, err := providers.get(key, func() (nanopush.PushProvider, error) { return client.provider(ctx) })
			if err != nil {
				return nil, err
			}
			used = entry
			return entry.provider, nil
		})
		// A rejected certificate or a broken connection must not outlive the
		// send that saw it: the next push rebuilds the provider.
		var failure *sendFailure
		if used != nil && (outcome == OutcomeCertificateAlarm || (errors.As(err, &failure) && failure.stage == "transport")) {
			providers.drop(used)
		}
		return outcome, err
	}}, nil
}

func (dispatcher *PostgresDispatcher) RunNext(ctx context.Context) (bool, error) {
	if dispatcher == nil || dispatcher.pool == nil || dispatcher.send == nil || dispatcher.recorder == nil || ctx == nil {
		return false, errors.New("MDM dispatcher dependencies are unavailable")
	}
	probe, allowed := dispatcher.pause.admit()
	if !allowed {
		return false, nil
	}
	claim, worked, err := dispatcher.claim(ctx)
	if claim == nil || err != nil || claim.recordDead {
		dispatcher.pause.complete(probe, OutcomeUnknown, nil)
	}
	if err != nil || claim == nil {
		return worked, err
	}
	// The committed claim is the send's ordering point against poll. Never
	// hold an enrolment lock across network I/O; an already claimed request
	// may finish after a poll, but the outcome remains generation-fenced.
	recorder := *dispatcher.recorder
	recorder.guard = func(ctx context.Context, tx pgx.Tx, enrolment Enrolment) error {
		if enrolment != claim.enrolment {
			return ErrStaleDispatch
		}
		return dispatcher.guard(ctx, tx, *claim)
	}
	if claim.recordDead {
		return true, dispatcher.settleTokenDead(ctx, *claim, &recorder)
	}
	sendCtx, cancel := context.WithTimeout(ctx, dispatchTimeout)
	outcome, sendErr := sendAttempt(sendCtx, claim.enrolment, func(attemptCtx context.Context) (Outcome, error) {
		return dispatcher.send(attemptCtx, *claim, &recorder)
	})
	cancel()
	outage := dispatcher.pause.complete(probe, outcome, sendErr)
	// A stopped process leaves the durable lease to expire. It cannot make an
	// unbounded series of immediate retries while its parent is shutting down.
	if ctx.Err() != nil {
		return true, nil
	}
	if errors.Is(sendErr, ErrStaleDispatch) {
		return true, dispatcher.release(ctx, *claim)
	}
	if claim.rewake && claim.attempt == dispatchAttemptCap && outcome == OutcomeTokenDead && isProviderReply(sendErr) && errors.Is(sendErr, mdm.ErrEnrolmentFenceUnavailable) {
		// The last send succeeded in obtaining a definitive reply. Do not
		// exhaust the campaign as a transport failure or contact APNs again.
		return true, dispatcher.settleTokenDead(ctx, *claim, &recorder)
	}
	delivered := outcome == OutcomeDelivered && sendErr == nil
	var observation Outcome
	if delivered || (!outcome.isIncident() && isProviderReply(sendErr)) {
		observation = outcome
	}
	// Incident outcomes must already be recorded by the guarded recorder.
	// Token-dead disablement deliberately makes the claim stale for finish.
	return true, dispatcher.finish(ctx, *claim, delivered, credentialFault(outcome, sendErr), outage, observation)
}

// Retry only rolled-back entry fences. The original recorder checks the
// token, generation, credential and live lease inside every new transaction.
// Bound both the number of attempts and time spent waiting for database I/O.
func retryTokenDeadRecord(ctx context.Context, recorder *PostgresOutcomeRecorder, enrolment Enrolment) error {
	ctx, cancel := context.WithTimeout(ctx, dispatchTimeout)
	defer cancel()
	delay := 50 * time.Millisecond
	for attempt := 0; ; attempt++ {
		err := recorder.record(ctx, enrolment, OutcomeTokenDead, true)
		if !errors.Is(err, mdm.ErrEnrolmentFenceUnavailable) || attempt == 6 {
			return err
		}
		select {
		case <-ctx.Done():
			// Report the fence, not the budget, so the caller keeps the work.
			return err
		case <-time.After(delay):
			delay *= 2
		}
	}
}

// settleTokenDead persists a confirmed dead token for the final re-wake. If
// the eligibility locks stay busy, the capped claim is deferred under a
// marker naming the rejected enrolment state, so a later claim resumes the
// record instead of discarding the campaign.
func (dispatcher *PostgresDispatcher) settleTokenDead(ctx context.Context, claim dispatchClaim, recorder *PostgresOutcomeRecorder) error {
	err := retryTokenDeadRecord(ctx, recorder, claim.enrolment)
	if errors.Is(err, mdm.ErrEnrolmentFenceUnavailable) {
		return dispatcher.deferTokenDead(ctx, claim)
	}
	if err != nil && !errors.Is(err, ErrStaleDispatch) {
		return err
	}
	return dispatcher.release(ctx, claim)
}

func (dispatcher *PostgresDispatcher) deferTokenDead(ctx context.Context, claim dispatchClaim) error {
	err := store.WithTx(ctx, dispatcher.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := dispatcher.guard(ctx, tx, claim); err != nil {
			return staleRollback(err)
		}
		// The marker lease has already lapsed, so new work scheduled sooner is
		// not held behind it; the marker only names the deferred state.
		_, err := tx.Exec(ctx, `WITH next AS (SELECT clock_timestamp()+$2::interval AS at)
UPDATE mdm_push_dispatch SET due_at=next.at,lease_id=$4,lease_until=clock_timestamp() FROM next WHERE enrolment_id=$1 AND lease_id=$3`, claim.enrolment.ID, pgInterval(Backoff(claim.attempt, rand.Float64)), claim.lease, deferredTokenDeadLease(claim))
		return err
	})
	if errors.Is(err, ErrStaleDispatch) {
		return dispatcher.release(ctx, claim)
	}
	return err
}

// deferredTokenDeadLease names a deferred dead-token record by the exact
// enrolment state the reply covered. A later TokenUpdate changes the tally
// and a later check-in changes last_seen_at, whatever order their timestamps
// and commits take, so a resumed claim never disables a token it did not see
// rejected.
func deferredTokenDeadLease(claim dispatchClaim) uuid.UUID {
	e := claim.enrolment
	state := strings.Join([]string{"brewmdm.push.deferred-token-dead.v1", e.ID.String(), strconv.FormatInt(int64(claim.tally), 10),
		e.Topic, e.PushMagic, e.TokenHex, strconv.FormatInt(claim.lastSeen.UnixMicro(), 10)}, "\x00")
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte(state))
}

func credentialFault(outcome Outcome, err error) bool {
	var failure *sendFailure
	return outcome == OutcomeCertificateAlarm || (errors.As(err, &failure) && (failure.stage == "credential" || failure.stage == "topic"))
}

// Run drains bounded batches. Retry deadlines and startup jitter live in
// PostgreSQL, so restarting this worker does not reset the fleet's schedule.
func (dispatcher *PostgresDispatcher) Run(ctx context.Context) error {
	// Only a missing dependency stops the worker: RunNext reports the same
	// fault as a storage error, which would otherwise be retried for ever.
	if ctx == nil || dispatcher == nil || dispatcher.pool == nil || dispatcher.send == nil || dispatcher.recorder == nil || dispatcher.cadence <= 0 || dispatcher.workers <= 0 {
		return errors.New("MDM dispatcher dependencies are unavailable")
	}
	if dispatcher.providers != nil {
		defer dispatcher.providers.close()
	}
	ticker := time.NewTicker(dispatcher.cadence)
	defer ticker.Stop()
	backoff := obs.NewWorkerBackoff(dispatchMaxBackoffTicks)
	for {
		tick := obs.StartWorkerTick(ctx, obs.WorkerMDMPushDispatch)
		failed := dispatcher.drain(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if failed {
			// A fixed message: driver errors can carry row values.
			tick.Failed(obs.WorkerCauseStorageUnavailable)
			obs.Logger(ctx).WarnContext(ctx, "MDM dispatch failed; retrying next tick")
			backoff.Failed()
		} else {
			backoff.Succeeded()
		}
		if !backoff.Wait(ctx, ticker.C) {
			return nil
		}
	}
}

// drain runs the send workers until each has found no due wake, hit its batch
// bound or seen a storage error, and reports whether any worker failed. The
// first failure stops the others after their current wake rather than
// cancelling a send in flight, which would only leave its lease to expire.
// Workers never share an enrolment: claim takes row locks and a lease.
func (dispatcher *PostgresDispatcher) drain(ctx context.Context) bool {
	probeSent := !dispatcher.pause.ready()
	if probeSent {
		worked, err := dispatcher.RunNext(ctx)
		if err != nil || !worked || !dispatcher.pause.ready() {
			return err != nil && ctx.Err() == nil
		}
	}
	var failed atomic.Bool
	var group sync.WaitGroup
	for i := range dispatcher.workers {
		group.Add(1)
		go func() {
			defer group.Done()
			batch := dispatchBatch
			if probeSent && i == 0 {
				batch--
			}
			for range batch {
				if ctx.Err() != nil || failed.Load() {
					return
				}
				worked, err := dispatcher.RunNext(ctx)
				if err != nil {
					if ctx.Err() == nil {
						failed.Store(true)
					}
					return
				}
				if !worked {
					return
				}
			}
		}()
	}
	group.Wait()
	return failed.Load()
}

func (dispatcher *PostgresDispatcher) claim(ctx context.Context) (*dispatchClaim, bool, error) {
	tx, err := dispatcher.pool.Begin(ctx)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var claim dispatchClaim
	// Take the enrolment before the wake, as poll, enqueue and finish do.
	// A poll already changing the queue wins; other enrolments stay runnable.
	err = tx.QueryRow(ctx, `SELECT e.id FROM mdm_push_dispatch w JOIN mdm_enrolments e ON e.id=w.enrolment_id
WHERE w.due_at<=statement_timestamp() AND (w.lease_until IS NULL OR w.lease_until<=statement_timestamp())
ORDER BY w.due_at,w.enrolment_id LIMIT 1 FOR NO KEY UPDATE OF e SKIP LOCKED`).Scan(&claim.enrolment.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var pending, ade bool
	var lease uuid.UUID
	err = tx.QueryRow(ctx, `SELECT w.generation,w.attempts,w.rewake,COALESCE(w.lease_id,'00000000-0000-0000-0000-000000000000'),
 e.enabled AND NOT e.checked_out,COALESCE(e.topic,''),COALESCE(e.push_magic,''),COALESCE(e.token_hex,''),e.token_update_tally,e.last_seen_at,e.ade,
 NOT w.rewake AND EXISTS(SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
  WHERE q.enrolment_id=e.id AND q.state='queued' AND c.expires_at>clock_timestamp())
FROM mdm_push_dispatch w JOIN mdm_enrolments e ON e.id=w.enrolment_id
WHERE w.enrolment_id=$1 AND w.due_at<=clock_timestamp() AND (w.lease_until IS NULL OR w.lease_until<=clock_timestamp())
FOR UPDATE OF w`, claim.enrolment.ID).Scan(&claim.generation, &claim.attempt, &claim.rewake, &lease, &claim.enrolment.Enabled, &claim.enrolment.Topic, &claim.enrolment.PushMagic, &claim.enrolment.TokenHex, &claim.tally, &claim.lastSeen, &ade, &pending)
	if errors.Is(err, pgx.ErrNoRows) {
		// The wake changed while selecting the enrolment; try other work.
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	rewakeDecision := command.RewakeDecision{State: command.RewakeFinished}
	if claim.rewake && claim.enrolment.Enabled && claim.attempt < dispatchAttemptCap {
		rewakeDecision, err = claimRewake(ctx, tx, &claim)
		if err != nil {
			return nil, false, err
		}
		pending = rewakeDecision.State == command.RewakeReady
	} else if claim.rewake && claim.enrolment.Enabled {
		// A capped re-wake survives only to finish a deferred dead-token record
		// for the enrolment state it was deferred under.
		claim.recordDead = lease == deferredTokenDeadLease(claim)
		pending = claim.recordDead
	}
	if !claim.enrolment.Enabled || !pending {
		if claim.rewake && rewakeDecision.State != command.RewakeWaiting {
			if err := dropRewake(ctx, tx, claim.enrolment.ID); err != nil {
				return nil, false, err
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM mdm_push_dispatch WHERE enrolment_id=$1`, claim.enrolment.ID); err != nil {
			return nil, false, err
		}
		return nil, true, tx.Commit(ctx)
	}
	err = tx.QueryRow(ctx, `SELECT secret_reference,secret_version_locator,push_topic,expires_at FROM mdm_instance_credentials WHERE credential_kind='push-certificate'`).Scan(&claim.credentialReference, &claim.credentialVersion, &claim.credentialTopic, &claim.credentialExpiry)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, false, err
	}
	claim.lease = uuid.New()
	if claim.recordDead {
		// Keep the marker as the live lease until the record commits, so an
		// interrupted resume leaves the deferred intent for the next claim.
		claim.lease = lease
	}
	claim.attempt = min(claim.attempt+1, dispatchAttemptCap)
	if _, err := tx.Exec(ctx, `UPDATE mdm_push_dispatch SET lease_id=$2,lease_until=clock_timestamp()+$3::interval,attempts=$4 WHERE enrolment_id=$1`, claim.enrolment.ID, claim.lease, pgInterval(dispatchLease), claim.attempt); err != nil {
		return nil, false, err
	}
	if ade && (!claim.rewake || rewakeDecision.ReadyQueueID != uuid.Nil) {
		if err := command.SpendADEReleaseWakeOnClaim(ctx, tx, claim.enrolment.ID, rewakeDecision.ReadyQueueID, rewakeDecision.At); err != nil {
			return nil, false, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, false, err
	}
	return &claim, true, nil
}

func (dispatcher *PostgresDispatcher) guard(ctx context.Context, tx pgx.Tx, claim dispatchClaim) error {
	// Enqueue and TokenUpdate lock the enrolment before the wake row. Keep that
	// order here; never hold a wake-row lock while waiting for the enrolment.
	var id uuid.UUID
	err := tx.QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE id=$1 AND enabled AND NOT checked_out
AND token_update_tally=$2 AND topic=$3 AND token_hex=$4 AND push_magic=$5 AND last_seen_at=$6 FOR UPDATE`, claim.enrolment.ID, claim.tally, claim.enrolment.Topic, claim.enrolment.TokenHex, claim.enrolment.PushMagic, claim.lastSeen).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrStaleDispatch
	}
	if err != nil {
		return err
	}
	var reference, version, topic string
	var expiry time.Time
	err = tx.QueryRow(ctx, `SELECT secret_reference,secret_version_locator,push_topic,expires_at FROM mdm_instance_credentials WHERE credential_kind='push-certificate' FOR UPDATE`).Scan(&reference, &version, &topic, &expiry)
	// Missing custody retains bounded retries while initial onboarding completes.
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if claim.credentialReference != "" {
			return ErrStaleDispatch
		}
	} else if reference != claim.credentialReference || version != claim.credentialVersion || topic != claim.credentialTopic || !expiry.Equal(claim.credentialExpiry) {
		return ErrStaleDispatch
	}

	err = tx.QueryRow(ctx, `SELECT enrolment_id FROM mdm_push_dispatch WHERE enrolment_id=$1 AND generation=$2 AND lease_id=$3 AND lease_until>clock_timestamp() FOR UPDATE`, claim.enrolment.ID, claim.generation, claim.lease).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrStaleDispatch
	}
	return err
}

// staleRollback keeps a claim that newer work superseded out of the transaction
// failure log. The claim still rolls back and returns ErrStaleDispatch.
func staleRollback(err error) error {
	if err == ErrStaleDispatch { //nolint:errorlint // Only the direct sentinel: a wrapped or joined error can hold a real failure.
		return store.ExpectedRollback(err)
	}
	return err
}

func (dispatcher *PostgresDispatcher) finish(ctx context.Context, claim dispatchClaim, delivered, credentialFailed, outage bool, observation Outcome) error {
	err := store.WithTx(ctx, dispatcher.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := dispatcher.guard(ctx, tx, claim); err != nil {
			return staleRollback(err)
		}
		if observation != "" {
			if err := writeProviderObservation(ctx, tx, claim.enrolment.ID, observation); err != nil {
				return err
			}
		}
		retry := outage || observation == OutcomeRetry
		if delivered || (claim.rewake && !retry && claim.attempt >= dispatchAttemptCap) {
			if delivered {
				if err := scheduleAfterAcceptance(ctx, tx, claim); err != nil {
					return err
				}
			} else if err := dropRewake(ctx, tx, claim.enrolment.ID); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `DELETE FROM mdm_push_dispatch WHERE enrolment_id=$1`, claim.enrolment.ID)
			return err
		}
		delay := credentialRetryDelay
		if !credentialFailed {
			delay = Backoff(claim.attempt, rand.Float64)
		}
		if outage {
			// Apple permits a retry of a 5xx response after 15 minutes.
			delay += providerInterval()
		}
		if retry && claim.rewake {
			// A provider outage or rate limit must not exhaust the last re-wake.
			claim.attempt = min(claim.attempt, dispatchAttemptCap-1)
		}
		_, err := tx.Exec(ctx, `UPDATE mdm_push_dispatch SET due_at=clock_timestamp()+$2::interval,lease_id=NULL,lease_until=NULL,attempts=$3 WHERE enrolment_id=$1`, claim.enrolment.ID, pgInterval(delay), claim.attempt)
		return err
	})
	if errors.Is(err, ErrStaleDispatch) {
		return dispatcher.release(ctx, claim)
	}
	return err
}

func (dispatcher *PostgresDispatcher) release(ctx context.Context, claim dispatchClaim) error {
	// Clearing only our token lets newer work retain its own generation,
	// attempts and earliest due time. A reclaimed lease has a different token.
	_, err := dispatcher.pool.Exec(ctx, `UPDATE mdm_push_dispatch SET lease_id=NULL,lease_until=NULL WHERE enrolment_id=$1 AND lease_id=$2`, claim.enrolment.ID, claim.lease)
	return err
}
