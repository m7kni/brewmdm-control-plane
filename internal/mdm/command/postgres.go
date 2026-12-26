package command

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/micromdm/nanomdm/mdm"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/capture"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cataloguewake"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiledispatch"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/userenrollment"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// PostgresQueue is the concrete queue adapter over the generated mdmdb
// contract. Each report/select sequence is one transaction, so a row lock
// prevents more than one command becoming in-flight on one connection.
type PostgresQueue struct {
	verificationRetries, appRetries *mdmboundary.EnrolmentRetries
	pool                            *pgxpool.Pool
	// now is the node's own clock. It decides when a queued command has
	// expired and spaces verification retries, on the request path and in
	// the maintenance pass alike. A node whose clock leads parks a command
	// early by the skew and one that lags parks it late. Command lifetimes
	// run from an hour to a week, so skew between nodes that keep time is
	// harmless, and a parked command raises its alarm; it is never dropped.
	now                        func() time.Time
	observer                   ResultObserver
	dynamicAppRemovalEvaluator DynamicAppRemovalEvaluator
	profilePollGuard           func(context.Context, pgx.Tx, *mdmboundary.TargetMutationScope, uuid.UUID, bool) error
	fileVaultIngestor          *filevault.IngestService
	capture                    *capture.Capture
	requireIssuedIdentity      bool
	locationRetention          time.Duration
	// locationRetentionSource, when set, is the runtime retention read per
	// acknowledged fix (WithLocationRetentionSource).
	locationRetentionSource func(context.Context, pgx.Tx) time.Duration
	activationLockCustody   mdmboundary.EscrowCustody
	secrets                 SecretMaterialiser
	returnAuthority         adeReturnAuthority
	variableEmailOpener     configvariable.EmailOpener
	profileDispatchCustody  *brewcrypto.InstanceDEKManager
	declarativeApps         *appconfig.DeclarativeDelivery
	serverApp               appconfig.ServerSource
}

// WithProfileDispatchCustody uses the instance envelope to retain final
// configuration-variable InstallProfile payloads for replay and download, and
// to open write-only app configuration revisions during Settings delivery.
func (queue *PostgresQueue) WithProfileDispatchCustody(custody *brewcrypto.InstanceDEKManager) *PostgresQueue {
	queue.profileDispatchCustody = custody
	return queue
}

func (queue *PostgresQueue) WithRequireIssuedIdentity(required bool) *PostgresQueue {
	queue.requireIssuedIdentity = required
	return queue
}

func (queue *PostgresQueue) WithCapture(service *capture.Capture) *PostgresQueue {
	queue.capture = service
	return queue
}

func (queue *PostgresQueue) WithFileVaultIngestor(service *filevault.IngestService) *PostgresQueue {
	queue.fileVaultIngestor = service
	return queue
}

func (queue *PostgresQueue) WithProfilePollGuard(guard func(context.Context, pgx.Tx, *mdmboundary.TargetMutationScope, uuid.UUID, bool) error) *PostgresQueue {
	queue.profilePollGuard = guard
	return queue
}

// ResultObserver runs inside the authenticated result transaction after the
// exact in-flight command/enrolment row is locked and before queue state
// advances. It is the profile-witness seam; nil preserves ordinary queue use.
type ResultObserver func(context.Context, pgx.Tx, *mdmboundary.TargetMutationScope, uuid.UUID, Result) error

// connectRecordInterval throttles the last-connect write: a connect updates the
// stored time only when the stored value is at least this old. It is an
// internal write-rate limit, not a protocol bound.
const connectRecordInterval = time.Hour

// Poll and wake decisions share one live queue order. The arguments are the
// enrolment, decision time, priority request types and ordinary hold cutoff.
const liveQueueTablesSQL = `FROM mdm_enrolment_queue AS q
		JOIN mdm_commands AS c ON c.id = q.command_id`
const liveQueueFilterSQL = ` WHERE q.enrolment_id = $1 AND q.state IN ('queued', 'in_flight') AND c.expires_at > $2`

const liveQueueCandidatesSQL = liveQueueTablesSQL + liveQueueFilterSQL

const liveQueuePrioritySQL = `
		ORDER BY (q.state = 'in_flight') DESC, (
			(c.request_type = ANY($3::text[])
			AND NOT (c.request_type = 'EnableLostMode' AND EXISTS (
				SELECT 1 FROM mdm_enrolment_queue AS earlier
				JOIN mdm_commands AS ec ON ec.id = earlier.command_id
				WHERE earlier.enrolment_id = $1 AND earlier.queue_position < q.queue_position
				  AND earlier.state IN ('queued', 'in_flight') AND ec.expires_at > $2
				  AND ec.request_type = 'DisableLostMode')))
			OR (c.request_type = 'DeviceConfigured' AND EXISTS (
				SELECT 1 FROM mdm_setup_assistant_states AS s
				JOIN mdm_enrolments AS e ON e.id = s.enrolment_id
				JOIN mdm_devices AS d ON d.device_channel_id = e.device_channel_id
				` + currentADEMigrationJoinSQL + `
				WHERE s.enrolment_id = q.enrolment_id AND s.awaiting_configuration
				  AND s.hold_started_at IS NOT NULL
				  AND s.hold_authentication_generation IS NOT DISTINCT FROM d.authentication_generation
				  AND ((m.enrolment_id IS NULL AND s.hold_started_at <= $4)
				    OR (` + ADEMigrationTimeoutReleaseSQL + ` AND e.ade AND e.enabled AND NOT e.checked_out
				        AND e.user_channel_id IS NULL AND e.enrolment_type='device'))))
		) DESC, q.queue_position
		LIMIT 1`

const liveQueueHeadSQL = `SELECT q.id, q.state, q.created_at ` + liveQueueCandidatesSQL + liveQueuePrioritySQL

// Earlier MDM writers already stored the admitted use for some commands.
// Its issuer must still be an Owner. Missing use evidence grants nothing.
const lockNextCommandSQL = `SELECT q.id,q.enrolment_id,q.state,q.attempts,c.id,c.command_uuid,c.request_type,c.raw_payload,c.expires_at,
 COALESCE(c.request_authority,CASE WHEN c.agent_use_id IS NOT NULL THEN 'native_owner' END),
 c.agent_use_id IS NOT NULL, public.access_enrolment(requester.user_id,ARRAY[grant_row.id],false,NULL::uuid[],q.enrolment_id),
 public.access_restricted(requester.user_id,ARRAY[grant_row.id],false,NULL::uuid[]),
 ` + auth.DeliveryPrincipalSQL + " " + liveQueueTablesSQL + `
 CROSS JOIN LATERAL (SELECT COALESCE(c.requested_by_user_id,
     (SELECT actor_user_id FROM api_token_audit_events WHERE id=c.agent_use_id AND operation='use')) AS user_id,
     c.agent_use_id, COALESCE(c.request_authority IN ('secret-owner','device-secrets.reveal'),false) AS secrets) requester
 LEFT JOIN access_assignments grant_row ON grant_row.user_id=requester.user_id ` +
	liveQueueFilterSQL + ` AND q.id <> ALL($5::uuid[])` + liveQueuePrioritySQL + ` FOR UPDATE OF q`

func lockNextCommand(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, now time.Time, held []uuid.UUID, access *deliveryAccess) (next mdmdb.LockNextMDMCommandForEnrolmentRow, err error) {
	err = tx.QueryRow(ctx, lockNextCommandSQL, enrolment, now, priorityRequestTypes, ordinaryHoldCutoff(now), held).Scan(
		&next.QueueID, &next.EnrolmentID, &next.State, &next.Attempts, &next.CommandID, &next.CommandUuid,
		&next.RequestType, &next.RawPayload, &next.ExpiresAt, &access.authority, &access.delegated, &access.inScope, &access.restricted, &access.person)
	return next, err
}

// Drop the wake after NotNow unless another queued command now leads the
// live queue - an expired head or a priority command can let it pass.
const clearDeferredHeadWakeSQL = `DELETE FROM mdm_push_dispatch WHERE enrolment_id=$1 AND NOT EXISTS (
	SELECT 1 FROM (` + liveQueueHeadSQL + `) AS head WHERE head.id <> $5 AND head.state = 'queued')`

// Restore a push wake when an expired in-flight head is parked on NotNow and
// another live queued command now leads the queue, so it is not stranded.
const restoreDeferredHeadWakeSQL = `SELECT mdm_schedule_push($1) WHERE EXISTS (
	SELECT 1 FROM (` + liveQueueHeadSQL + `) AS head WHERE head.id <> $5 AND head.state = 'queued')`

// Only NotNow moves an in-flight row back to queued, in the same
// transaction as storing the result. Re-offering that row increments the
// attempt and moves it to in_flight without rewriting the result. Use that
// order, not timestamps from potentially different poll workers.
const rewakeCoversHeadSQL = `head.created_at <= $5`

const readRewakeStateSQL = `WITH head AS MATERIALIZED (
	SELECT q.id,q.state,q.created_at,c.command_uuid,c.request_type ` + liveQueueCandidatesSQL + `
	AND q.id <> ALL($6::uuid[]) ` + liveQueuePrioritySQL + `
)
SELECT CASE
	WHEN EXISTS (SELECT 1 FROM head WHERE ` + rewakeCoversHeadSQL + ` AND NOT (head.state='queued' AND EXISTS (
		SELECT 1 FROM mdm_command_results WHERE queue_id=head.id AND status='NotNow'))) THEN 'ready'
	WHEN EXISTS (SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
		WHERE q.enrolment_id=$1 AND q.created_at <= $5 AND q.state IN ('queued','in_flight') AND c.expires_at > $2) THEN 'waiting'
	ELSE 'finished' END,
	(SELECT id FROM head),
	(SELECT command_uuid FROM head WHERE state='queued' AND request_type='InstallEnterpriseApplication'),
	EXISTS (SELECT 1 FROM head WHERE state='queued' AND request_type IN ('InstallApplication','InstallEnterpriseApplication'))`

// RewakeState distinguishes work that is blocked at the head from a campaign
// with no live work covered by the accepted push.
type RewakeState string

const (
	RewakeReady    RewakeState = "ready"
	RewakeWaiting  RewakeState = "waiting"
	RewakeFinished RewakeState = "finished"
)

// RewakeDecision binds a ready decision to the covered head from the same
// read. Expiry can park that head without taking the enrolment lock.
// ReadyQueueID is nil when the campaign is waiting or finished.
type RewakeDecision struct {
	State        RewakeState
	ReadyQueueID uuid.UUID
	At           time.Time
}

// ReadRewakeState reads the current head and any live covered work. The
// caller holds the enrolment row lock to order the decision against poll and
// enqueue. A wake cannot cover a command enqueued after the push it follows.
func ReadRewakeState(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID, acceptedAt, now time.Time) (RewakeDecision, error) {
	held := []uuid.UUID{}
	for range maximumSecretParks {
		decision := RewakeDecision{At: now}
		var head pgtype.UUID
		var enterpriseCommand pgtype.Text
		var install bool
		if err := tx.QueryRow(ctx, readRewakeStateSQL, enrolmentID, now, priorityRequestTypes, ordinaryHoldCutoff(now), acceptedAt, held).
			Scan(&decision.State, &head, &enterpriseCommand, &install); err != nil {
			return RewakeDecision{}, err
		}
		if decision.State != RewakeFinished && install {
			blocked, err := installTitleHeld(ctx, tx, enrolmentID, fromPGUUID(head))
			if err != nil {
				return RewakeDecision{}, err
			}
			if blocked {
				held = append(held, fromPGUUID(head))
				continue
			}
		}
		if decision.State != RewakeFinished && enterpriseCommand.Valid {
			hold, err := observation.HoldPendingUpdate(ctx, tx, enrolmentID, enterpriseCommand.String, now)
			if err != nil {
				return RewakeDecision{}, err
			}
			if hold {
				// Polling skips this queued update too. Keep it in the
				// covered-work check so the campaign can resume later.
				held = append(held, fromPGUUID(head))
				continue
			}
		}
		if decision.State == RewakeReady {
			decision.ReadyQueueID = fromPGUUID(head)
		}
		return decision, nil
	}
	// Don't wake for a later command the bounded poll cannot reach yet.
	return RewakeDecision{State: RewakeWaiting, At: now}, nil
}

func ordinaryHoldCutoff(now time.Time) time.Time {
	return now.Add(-mdmboundary.DeviceConfiguredHoldBound)
}

// recordConnectSQL takes the enrolment, the connect time and the newest stored
// value that still counts as stale. An up-to-date row is left untouched, unless
// the provider accepted a push after the stored connect: the first contact after
// an accepted push is always recorded, so the push observation can resolve.
const recordConnectSQL = `INSERT INTO mdm_enrolment_connects(enrolment_id,last_connect_at) VALUES($1,$2)
ON CONFLICT (enrolment_id) DO UPDATE SET last_connect_at=EXCLUDED.last_connect_at
WHERE mdm_enrolment_connects.last_connect_at <= $3
   OR EXISTS (SELECT 1 FROM mdm_push_observations push
              WHERE push.enrolment_id=mdm_enrolment_connects.enrolment_id AND push.outcome='accepted'
                AND push.observed_at > mdm_enrolment_connects.last_connect_at
                AND push.observed_at <= EXCLUDED.last_connect_at)`

// ConnectExecer is the part of a pool or transaction RecordConnect needs.
type ConnectExecer interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
}

// RecordConnect records that the enrolment contacted the server at now, with
// the same throttle as a command poll. A DeclarativeManagement check-in is
// device contact just as a command poll is.
func RecordConnect(ctx context.Context, db ConnectExecer, enrolmentID uuid.UUID, now time.Time) error {
	now = now.UTC()
	_, err := db.Exec(ctx, recordConnectSQL, enrolmentID, now, now.Add(-connectRecordInterval))
	return err
}

func NewPostgresQueue(pool *pgxpool.Pool, observers ...ResultObserver) *PostgresQueue {
	var observer ResultObserver
	if len(observers) == 1 {
		observer = observers[0]
	}
	return &PostgresQueue{pool: pool, now: time.Now, observer: observer}
}

// Pool exposes the single configured application database to the co-owned MDM
// maintenance supervisor. It does not grant callers a different credential.
func (queue *PostgresQueue) Pool() *pgxpool.Pool {
	if queue == nil {
		return nil
	}
	return queue.pool
}

func (queue *PostgresQueue) Enqueue(ctx context.Context, origin commandorigin.Origin, command QueueCommand) error {
	if queue == nil || queue.pool == nil || command.EnrolmentID == uuid.Nil || command.UUID == "" || command.RequestType == "" || len(command.Raw) == 0 || command.ExpiresAt.IsZero() || !validClosedQueuedPayload(command) {
		return ErrInvalidCommand
	}
	tx, err := queue.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := lockActiveLifecycleEnrolment(ctx, tx, command.EnrolmentID); err != nil {
		return err
	}
	if err := userenrollment.RefuseCommand(ctx, tx, command.EnrolmentID, command.RequestType); err != nil {
		return err
	}
	queries := mdmdb.New(queue.pool).WithTx(tx)
	if _, err := queries.LockMDMEnrolmentQueuePosition(ctx, toPGUUID(command.EnrolmentID)); err != nil {
		return err
	}
	position, err := queries.NextMDMQueuePosition(ctx, toPGUUID(command.EnrolmentID))
	if err != nil {
		return err
	}
	commandID, queueID := uuid.New(), uuid.New()
	if err := commandorigin.Insert(ctx, tx, origin, commandID, command.UUID, command.RequestType, command.Raw, command.ExpiresAt); err != nil {
		return err
	}
	if err := queries.EnqueueMDMCommandForEnrolment(ctx, mdmdb.EnqueueMDMCommandForEnrolmentParams{
		QueueID: toPGUUID(queueID), EnrolmentID: toPGUUID(command.EnrolmentID), CommandID: toPGUUID(commandID), QueuePosition: int64(position),
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ResolveEnrolment binds the verified signer to the enrolment row it may act
// for. This is the authorization step of the connect channel, not a lookup: the
// query keys on the normalised channel AND the certificate digest together, so
// a certificate associated with one enrolment cannot report results for
// another. Either half alone would authorize the wrong device.
//
// Every refusal returns ErrUnauthenticated and is deliberately indistinguishable
// from an unknown enrolment. The handler turns that into HTTP 400, never 401,
// because a 401 on an MDM endpoint REMOVES the enrolment profile from the
// device (BMC-0118 fact 7).
func (queue *PostgresQueue) ResolveEnrolment(ctx context.Context, certificate *x509.Certificate, enrolment *mdm.Enrollment) (uuid.UUID, error) {
	if queue == nil || queue.pool == nil || certificate == nil || enrolment == nil {
		return uuid.Nil, ErrUnauthenticated
	}
	channel, err := mdmboundary.ResolveEnrolmentChannel(enrolment)
	if err != nil {
		return uuid.Nil, ErrUnauthenticated
	}
	digest := sha256.Sum256(certificate.Raw)
	id, err := mdmdb.New(queue.pool).GetMDMEnrolmentForCertificate(ctx, mdmdb.GetMDMEnrolmentForCertificateParams{
		NormalisedID:      channel.NormalisedID,
		CertificateSha256: digest[:],
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrUnauthenticated
	}
	if err != nil {
		return uuid.Nil, err
	}
	return fromPGUUID(id), nil
}

// ReportAndNext remains the storage seam. It emits no capture evidence.
func (queue *PostgresQueue) ReportAndNext(ctx context.Context, id uuid.UUID, result Result) (Reply, error) {
	return queue.reportAndNext(ctx, id, result, nil)
}

func (queue *PostgresQueue) ReportAndNextWithCertificate(ctx context.Context, id uuid.UUID, certificate *x509.Certificate, enrollment *mdm.Enrollment, result Result) (Reply, error) {
	signer, err := newConnectSigner(certificate, enrollment)
	if err != nil {
		return Reply{}, err
	}
	return queue.reportAndNext(ctx, id, result, signer)
}

func (queue *PostgresQueue) reportAndNext(ctx context.Context, enrolmentID uuid.UUID, result Result, signer *connectSigner) (Reply, error) {
	if queue == nil || queue.pool == nil || enrolmentID == uuid.Nil || result.Status == "" || (result.CommandUUID != "" && !knownStatus(result.Status)) {
		return Reply{}, ErrInvalidCommand
	}
	var activationLockEscrow *activationlock.Prepared
	if result.CommandUUID != "" && result.Status == "Acknowledged" {
		activationLockEscrow = queue.prepareActivationLockEscrow(ctx, result.Raw)
	}
	// A refused attempt must not consume the original device result, emit a
	// capture or replenish the per-poll selection budget. Retry the entire
	// authenticated transaction, including ingestion and any earlier parks.
	budget := pollBudget{remaining: maximumSecretParks}
	defer func() {
		if budget.consumed {
			clear(result.Raw)
		}
	}()
	var reply Reply
	var returnPoll adeReturnPoll
	poll := func(ctx context.Context) error {
		return customattribute.DecideWithPublication(ctx, "command-delivery", func(publication *customattribute.PublicationRead) error {
			if budget.remaining == 0 {
				obs.Logger(ctx).WarnContext(ctx, "custom attribute publication exhausted command selection budget; retry next poll")
				return customattribute.ErrUnavailable
			}
			var err error
			reply, err = queue.reportAndNextOnce(ctx, enrolmentID, result, signer, activationLockEscrow, publication, &budget, &returnPoll)
			return err
		})
	}
	err := poll(ctx)
	// A joined rollback error must not be retried.
	var joined interface{ Unwrap() []error }
	if errors.Is(err, errReturnNeedsFence) && !errors.As(err, &joined) {
		// Discovery rolled back the entire poll and released its connection.
		// Only a selected ADE return needs custody. Re-run selection under the
		// correct prefix, not against a cached queue row or previous signer.
		bounded, cancel := context.WithTimeout(ctx, returnPreparationTimeout)
		defer cancel()
		if err := queue.prepareReturnPoll(bounded, &returnPoll); err != nil {
			return Reply{}, err
		}
		if returnPoll.prepared != nil {
			defer returnPoll.prepared.Close()
		}
		err = poll(bounded)
	}
	if err != nil {
		return Reply{}, err
	}
	return reply, nil
}

type pollBudget struct {
	remaining int
	consumed  bool
}

func parkExpiredForPoll(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID, now time.Time) (map[uuid.UUID]bool, error) {
	parkedExpired, err := mdmdb.New(tx).ParkExpiredMDMCommandsForEnrolment(ctx, mdmdb.ParkExpiredMDMCommandsForEnrolmentParams{
		EnrolmentID: toPGUUID(enrolmentID),
		Now:         toPGTime(now),
	})
	if err != nil {
		return nil, err
	}
	var parkedInFlight map[uuid.UUID]bool
	for _, entry := range parkedExpired {
		if entry.PriorState == string(StateInFlight) {
			if parkedInFlight == nil {
				parkedInFlight = make(map[uuid.UUID]bool, len(parkedExpired))
			}
			parkedInFlight[fromPGUUID(entry.QueueID)] = true
		}
		if err := recordCatalogueDeliveryFailureByQueueID(ctx, tx, fromPGUUID(entry.QueueID)); err != nil {
			return nil, err
		}
	}
	return parkedInFlight, nil
}

func (queue *PostgresQueue) reportAndNextOnce(ctx context.Context, enrolmentID uuid.UUID, result Result, signer *connectSigner, activationLockEscrow *activationlock.Prepared, publication *customattribute.PublicationRead, budget *pollBudget, returnPoll *adeReturnPoll) (reply Reply, reportErr error) {
	// The poll guard observes assignment and status committed before the
	// enrolment lock was acquired, including while this poll waited for it.
	tx, err := queue.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return Reply{}, err
	}
	defer func() {
		if rollbackErr := tx.Rollback(ctx); rollbackErr != nil && !errors.Is(rollbackErr, pgx.ErrTxClosed) {
			reportErr = errors.Join(reportErr, rollbackErr)
		}
	}()
	confirm := func() error { return queue.confirmConnect(ctx, tx, enrolmentID, signer, publication) }
	commit := func() error {
		if err := confirm(); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	if prepared := returnPoll.prepared; prepared != nil {
		if err := adesync.HoldBridgeAssignmentFence(ctx, tx, prepared.Facts().ServerID); err != nil {
			return Reply{}, errReturnToServiceDelivery
		}
	}
	plan := mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolmentID}}
	if signer != nil {
		plan.CertificateSHA256 = [][]byte{signer.digest[:]}
		plan.RequireIssuedIdentity = queue.requireIssuedIdentity
	}
	// Discover only a hint. A command that appears after this lookup must
	// never reach the platform write under a channel-only prefix.
	if result.CommandUUID != "" && result.Status == "Acknowledged" {
		if err := tx.QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 JOIN mdm_enrolments e ON e.id=q.enrolment_id
 WHERE q.enrolment_id=$1 AND c.command_uuid=$2 AND c.request_type='DeviceInformation'
 AND e.user_channel_id IS NULL)`, enrolmentID, result.CommandUUID).Scan(&plan.WritesPlatform); err != nil {
			return Reply{}, err
		}
	}
	scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, plan)
	if err != nil {
		// A disappearing correlation target is not a signer rejection, even
		// when the underlying lookup reports pgx.ErrNoRows.
		if errors.Is(err, mdmboundary.ErrEnrolmentFenceUnavailable) {
			return Reply{}, err
		}
		if errors.Is(err, mdmboundary.ErrEnrolmentRetired) || errors.Is(err, pgx.ErrNoRows) {
			return Reply{}, ErrUnauthenticated
		}
		return Reply{}, err
	}
	if err := queue.proveConnectSigner(ctx, tx, enrolmentID, signer); err != nil {
		return Reply{}, err
	}
	var activeChannel string
	err = tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1 AND enabled AND NOT checked_out`, enrolmentID).Scan(&activeChannel)
	if errors.Is(err, pgx.ErrNoRows) {
		return Reply{}, ErrUnauthenticated
	}
	if err != nil {
		return Reply{}, err
	}
	if err := mdmboundary.RequireActiveDeviceChannel(ctx, tx, activeChannel); err != nil {
		if errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
			return Reply{}, ErrUnauthenticated
		}
		return Reply{}, err
	}
	queries := mdmdb.New(queue.pool).WithTx(tx)
	now := queue.now().UTC()
	// Record that this enrolment connected, Idle polls included, so inactivity
	// reflects the device still talking to the server. One conditional upsert,
	// and the row is rewritten only when the stored value is old enough.
	if _, err := tx.Exec(ctx, recordConnectSQL, enrolmentID, now, now.Add(-connectRecordInterval)); err != nil {
		return Reply{}, err
	}
	// Park expired queued and in-flight rows for this enrolment inline before
	// result handling or next-command selection, so a late result cannot fire
	// in-flight side effects and an Idle poll cannot promote a second in-flight
	// command beside an unparked expired row.
	parkedInFlight, err := parkExpiredForPoll(ctx, tx, enrolmentID, now)
	if err != nil {
		return Reply{}, err
	}
	if result.CommandUUID != "" {
		row, lookupErr := queries.LockMDMCommandResultForEnrolment(ctx, mdmdb.LockMDMCommandResultForEnrolmentParams{EnrolmentID: toPGUUID(enrolmentID), CommandUuid: result.CommandUUID})
		if errors.Is(lookupErr, pgx.ErrNoRows) {
			return Reply{}, ErrUnknownCommand
		}
		if lookupErr != nil {
			return Reply{}, lookupErr
		}
		// Closing the queue stops sends. A device can still report the
		// outcome of an earlier send. Apply the first terminal answer once,
		// under the queue lock. Further replies contribute history only.
		closed := row.State == string(StateCancelled)
		lateOutcome := false
		if closed {
			var sent, answered bool
			err := tx.QueryRow(ctx, `SELECT q.closed_reason IS NOT DISTINCT FROM 'requester-ended' AND q.attempts>0,
             EXISTS (SELECT FROM mdm_command_results r WHERE r.queue_id=q.id AND r.status IN ('Acknowledged','Error','CommandFormatError'))
             FROM mdm_enrolment_queue q WHERE q.id=$1`, row.QueueID).Scan(&sent, &answered)
			if err != nil {
				return Reply{}, err
			}
			if !sent {
				return Reply{EndSession: true, Body: []byte{}}, commit()
			}
			lateOutcome = !answered && isTerminal(result.Status)
		}
		liveInFlight := lateOutcome || (row.State == string(StateInFlight) && row.ExpiresAt.Valid && row.ExpiresAt.Time.After(now))
		original := result.Raw
		rtsTarget, err := returnToServiceTarget(ctx, tx, row.CommandID, row.RequestType)
		if err != nil {
			return Reply{}, err
		}
		var hostedInstall bool
		if row.RequestType == "InstallEnterpriseApplication" {
			if err := tx.QueryRow(ctx, `SELECT raw_payload=$2 FROM mdm_commands WHERE id=$1`, row.CommandID, sealedPlaceholder(row.RequestType)).Scan(&hostedInstall); err != nil {
				return Reply{}, err
			}
		}
		var libraryConfig, serverConfig bool
		if row.RequestType == "Settings" {
			if err := tx.QueryRow(ctx, `SELECT raw_payload=$2 OR substring(raw_payload FROM 1 FOR $4::int)=$3,substring(raw_payload FROM 1 FOR $4::int)=$3 FROM mdm_commands WHERE id=$1`, row.CommandID, []byte(appconfig.Placeholder), []byte(appconfig.ServerPlaceholderPrefix), len(appconfig.ServerPlaceholderPrefix)).Scan(&libraryConfig, &serverConfig); err != nil {
				return Reply{}, err
			}
		}
		// A Settings command is acknowledged even when its item is refused, so
		// the item decides the outcome. A server-built configuration also needs
		// its item confirmed, so that one the device never took is offered again.
		settled := settledStatus(row.RequestType, result.Status, original)
		if serverConfig && settled == "Acknowledged" && !appconfig.ItemAcknowledged(original) {
			settled = "Error"
		}
		var redacted []byte
		var secrets filevault.SecretResult
		if libraryConfig {
			redacted = redactAppConfigurationResult(original)
			if liveInFlight && !row.UserChannelID.Valid && result.Status == "Acknowledged" {
				if err := appconfig.RecordAcknowledgement(ctx, tx, fromPGUUID(row.QueueID), original, now); err != nil {
					return Reply{}, err
				}
			}
		} else if rtsTarget.Valid {
			// An RTS error may echo profile or bootstrap material in any field.
			// Keep the status, which is stored separately, but no reply data or digest.
			redacted = []byte(returnToServiceReplyMarker)
		} else {
			redacted, secrets = RedactAndExtractFileVaultResult(original, row.RequestType)
		}
		if hostedInstall {
			clear(redacted)
			redacted = redactHostedInstallResult(original)
		}
		var sealedReply []byte
		if closedSealedRequest(row.RequestType) {
			clear(redacted)
			redacted, sealedReply = RedactAndExtractSealedResult(original, row.RequestType)
			defer clear(sealedReply)
		}
		// A DeviceLocation answer is personal data. Coordinates leave every
		// durable result copy here and survive only in the retention-bounded
		// location row written below.
		var fix *LocationFix
		if row.RequestType == "DeviceLocation" {
			clear(redacted)
			redacted, fix = RedactAndExtractLocationResult(original)
		}
		// Canonical XML can expand an admitted envelope (for example, a future
		// array of self-closing strings). Keep both durable result copies within
		// the existing ingress bound without retaining truncated secret bytes.
		if len(redacted) > maximumResultsBytes {
			clear(redacted)
			redacted = unparseableResult(original)
		}
		result.Raw = redacted
		budget.consumed = true
		defer secrets.Clear()
		if queue.fileVaultIngestor != nil {
			witnessState := row.State
			if lateOutcome {
				witnessState = string(StateInFlight)
			}
			if !liveInFlight && witnessState == string(StateInFlight) {
				witnessState = string(StateParked)
			}
			witness, err := queue.fileVaultWitness(ctx, tx, signer, row.DeviceChannelID, row.EnrolmentID, row.RequestType, witnessState, row.UserChannelID.Valid, result.Status)
			if err != nil {
				return Reply{}, err
			}
			if err := queue.fileVaultIngestor.Ingest(ctx, tx, filevault.IngestInput{
				DeviceChannelID: row.DeviceChannelID, EnrolmentID: fromPGUUID(row.EnrolmentID),
				CommandID: fromPGUUID(row.CommandID), RequestType: row.RequestType,
				Status: result.Status, InFlight: liveInFlight,
				UserChannel: row.UserChannelID.Valid, Secret: secrets, ReceivedAt: now,
				Witness: witness,
			}); err != nil {
				return Reply{}, err
			}
		}
		if liveInFlight && row.RequestType == "EraseDevice" && !row.UserChannelID.Valid && result.Status == "Acknowledged" {
			if err := filevault.ShredAfterEraseAcknowledgement(ctx, tx, row.DeviceChannelID, now); err != nil {
				return Reply{}, err
			}
		}
		var authenticatedGuestEligibleBeforeReply bool
		if liveInFlight && row.RequestType == "DeviceInformation" && !row.UserChannelID.Valid && result.Status == "Acknowledged" {
			if !plan.WritesPlatform || row.DeviceChannelID != activeChannel {
				return Reply{}, mdmboundary.ErrTargetMutationSetChanged
			}
			authenticatedGuestEligibleBeforeReply, err = authenticatedGuestEligible(ctx, tx, enrolmentID)
			if err != nil {
				return Reply{}, err
			}
			// Freeze transaction provenance before commit. The observer runs only
			// on success, while original still belongs to this invocation.
			if signer != nil {
				generation, err := mdmboundary.ReadAuthenticationGeneration(ctx, tx, row.DeviceChannelID)
				if err != nil {
					return Reply{}, err
				}
				outcome := mdmboundary.DeviceInformationOutcome{
					Witness: mdmboundary.AuthenticationWitness{DeviceChannelID: row.DeviceChannelID, EnrolmentID: row.EnrolmentID, Generation: generation, SignerSHA256: signer.digest},
					QueueID: fromPGUUID(row.QueueID), CommandID: fromPGUUID(row.CommandID), CommandUUID: result.CommandUUID,
				}
				defer func() {
					if reportErr == nil {
						queue.capture.DeviceInformation(ctx, outcome, original)
					}
				}()
			}
			if err := recordDeviceInformationTarget(ctx, tx, queries, row.DeviceChannelID, row.CommandID, result, now); err != nil {
				return Reply{}, err
			}
		}
		if liveInFlight && row.RequestType == activationlock.RequestType && !row.UserChannelID.Valid && result.Status == "Acknowledged" && activationLockEscrow != nil {
			if commandUUID, parseErr := canonicalid.Read(result.CommandUUID); parseErr == nil {
				if err := activationlock.Record(ctx, tx, activationLockEscrow, activationlock.RecordInput{
					DeviceChannelID: row.DeviceChannelID, EnrolmentID: fromPGUUID(row.EnrolmentID), CommandID: fromPGUUID(row.CommandID),
					CommandUUID: commandUUID, ReceivedAt: now,
				}); err != nil {
					return Reply{}, err
				}
			}
		}
		if liveInFlight && !row.UserChannelID.Valid && observedSecretResult(row.RequestType) && isTerminal(result.Status) {
			// The custody owner settles its record in this transaction, from
			// the in-memory reply only; durable history keeps the digest marker.
			if observer, ok := queue.secrets.(SecretResultObserver); ok {
				if err := observer.ObserveSecretResult(ctx, tx, SecretResult{
					DeviceChannelID: row.DeviceChannelID, EnrolmentID: fromPGUUID(row.EnrolmentID), QueueID: fromPGUUID(row.QueueID),
					CommandID: fromPGUUID(row.CommandID), CommandUUID: result.CommandUUID, RequestType: row.RequestType,
					Status: result.Status, Reply: sealedReply, ReceivedAt: now,
				}); err != nil {
					return Reply{}, err
				}
			}
		}
		if liveInFlight && row.RequestType == "DeviceLocation" && !row.UserChannelID.Valid && result.Status == "Acknowledged" {
			if err := recordLocationFix(ctx, tx, row.EnrolmentID, row.CommandID, fix, now, queue.retention(ctx, tx)); err != nil {
				return Reply{}, err
			}
		}
		if liveInFlight && !row.UserChannelID.Valid && result.Status == "Acknowledged" {
			if err := projectInventoryFacts(ctx, tx, row.EnrolmentID, row.CommandID, row.RequestType, now, result.Raw, authenticatedGuestEligibleBeforeReply); err != nil {
				return Reply{}, err
			}
			if row.RequestType == "DeviceInformation" {
				if err := queue.reconcileDeviceName(ctx, tx, enrolmentID, fromPGUUID(row.CommandID), now); err != nil {
					return Reply{}, err
				}
				if err := queue.reconcileDefaultTimeZone(ctx, tx, enrolmentID, now); err != nil {
					return Reply{}, err
				}
			}
		}
		if liveInFlight && !row.UserChannelID.Valid && result.Status == "Acknowledged" && row.RequestType == "InstallProfile" {
			if err := requestCertificateInventoryAfterInstall(ctx, tx, row.EnrolmentID, row.CommandID, now); err != nil {
				return Reply{}, err
			}
		}
		if liveInFlight && !row.UserChannelID.Valid && result.Status == "Acknowledged" {
			if err := reconcileEnterpriseApplication(ctx, tx, row.EnrolmentID, row.CommandID, row.RequestType, result.Raw, now); err != nil {
				return Reply{}, err
			}
		}
		if _, err := queries.InsertMDMCommandResultHistory(ctx, mdmdb.InsertMDMCommandResultHistoryParams{ID: toPGUUID(uuid.New()), QueueID: row.QueueID, Status: result.Status, RawPayload: append([]byte(nil), result.Raw...), ReceivedAt: toPGTime(now)}); err != nil {
			return Reply{}, err
		}
		if closed && !lateOutcome {
			return Reply{EndSession: true, Body: []byte{}}, commit()
		}
		// The history above keeps the first answer of each status. The current
		// result stays the one that settled the command: readers take it together
		// with the queue state.
		if !contradictsSettled(State(row.State), settled) {
			if err := queries.UpsertMDMCommandResult(ctx, mdmdb.UpsertMDMCommandResultParams{QueueID: row.QueueID, EnrolmentID: row.EnrolmentID, CommandID: row.CommandID, Status: result.Status, RawPayload: append([]byte(nil), result.Raw...), ReceivedAt: toPGTime(now)}); err != nil {
				return Reply{}, err
			}
		}
		if result.Status == "NotNow" {
			retired := false
			if liveInFlight && row.RequestType == "InstallEnterpriseApplication" {
				retired, err = catalogueInstallRetired(ctx, tx, enrolmentID, result.CommandUUID)
				if err != nil {
					return Reply{}, err
				}
			}
			var requeued int64
			if retired {
				// This reply defers a dispatched install. Keep the reply, but
				// the install must never go back to the selectable queue.
				_, err = tx.Exec(ctx, `UPDATE mdm_enrolment_queue SET state='cancelled',updated_at=$2 WHERE id=$1 AND state='in_flight'`, row.QueueID, now)
			} else {
				requeued, err = queries.RequeueMDMCommandNotNow(ctx, mdmdb.RequeueMDMCommandNotNowParams{QueueID: row.QueueID, UpdatedAt: toPGTime(now)})
			}
			if err != nil {
				return Reply{}, err
			}
			if parkedInFlight[fromPGUUID(row.QueueID)] {
				if _, err := tx.Exec(ctx, restoreDeferredHeadWakeSQL, enrolmentID, now, priorityRequestTypes, ordinaryHoldCutoff(now), row.QueueID); err != nil {
					return Reply{}, err
				}
			}
			// The device just polled; another wake cannot advance past this deferred
			// head. It can when the head expired in flight or a priority command now
			// leads the queue, so that wake stays, or is restored by the requeue.
			deleted, err := tx.Exec(ctx, clearDeferredHeadWakeSQL, enrolmentID, now, priorityRequestTypes, ordinaryHoldCutoff(now), row.QueueID)
			if err != nil {
				return Reply{}, err
			}
			if requeued == 1 && deleted.RowsAffected() == 1 {
				if err := armADEReleaseWakeRepair(ctx, tx, enrolmentID, row.QueueID, now); err != nil {
					return Reply{}, err
				}
			}
			if err := commit(); err != nil {
				return Reply{}, err
			}
			return Reply{EndSession: true, Body: []byte{}}, nil
		}
		modeReply := result.Raw
		if hostedInstall || rtsTarget.Valid || libraryConfig {
			modeReply = original // inspect the error code in memory only
		}
		if !closed && lostModeRefusal(result.Status, modeReply) {
			// 12078: the device is in Lost Mode. Park with an alarm instead of
			// failing, so nothing retries it into a refusal storm.
			if err := parkLostModeRefusal(ctx, tx, row.QueueID, now); err != nil {
				return Reply{}, err
			}
		} else if isTerminal(result.Status) {
			state := string(StateFailed)
			if settled == "Acknowledged" {
				state = string(StateAcknowledged)
			}
			marked, err := queries.MarkMDMCommandTerminal(ctx, mdmdb.MarkMDMCommandTerminalParams{QueueID: row.QueueID, State: state, UpdatedAt: toPGTime(now)})
			if err != nil {
				return Reply{}, err
			}
			// Only the first terminal result drives follow-up work. A closed
			// queue entry keeps its state even when the device reports success.
			if marked == 1 || lateOutcome {
				if liveInFlight && !row.UserChannelID.Valid && row.RequestType == managedAppList && result.Status == "Acknowledged" {
					if err := queue.settleAppRemovalCheck(ctx, tx, enrolmentID, fromPGUUID(row.QueueID), result, publication); err != nil {
						return Reply{}, err
					}
				}
				if err := recordCommandOutcome(ctx, tx, fromPGUUID(row.QueueID), fromPGUUID(row.EnrolmentID), result.CommandUUID, settled); err != nil {
					return Reply{}, err
				}
				if state == string(StateFailed) && row.RequestType == "InstallEnterpriseApplication" {
					if err := recordCatalogueDeliveryFailureByQueueID(ctx, tx, fromPGUUID(row.QueueID)); err != nil {
						return Reply{}, err
					}
				}
				// Only the first acknowledgement asks for a fresh account
				// list; the list itself is the evidence.
				if liveInFlight && !row.UserChannelID.Valid && result.Status == "Acknowledged" && (row.RequestType == "DeleteUser" || row.RequestType == "LogOutUser") {
					if err := inventory.RequestUserListAfterUserCommandTx(ctx, tx, enrolmentID, row.RequestType == "LogOutUser"); err != nil {
						return Reply{}, err
					}
				}
				if liveInFlight && !row.UserChannelID.Valid && row.RequestType == "InstalledApplicationList" && result.Status == "Acknowledged" {
					if signer != nil {
						if err := recordStandingInventory(ctx, tx, row.QueueID, row.EnrolmentID, row.CommandID, row.DeviceChannelID, result.Raw, now); err != nil {
							return Reply{}, err
						}
					}
					if err := cataloguewake.SignalInventory(ctx, tx, row.EnrolmentID); err != nil {
						return Reply{}, err
					}
				}
			}
		}
		if liveInFlight && result.Status == "Acknowledged" && queue.observer != nil {
			if err := queue.observer(ctx, tx, scope, enrolmentID, result); err != nil {
				return Reply{}, err
			}
		}
	}
	if queue.profilePollGuard != nil {
		if err := queue.profilePollGuard(ctx, tx, scope, enrolmentID, result.CommandUUID == "" && result.Status == "Idle"); err != nil {
			return Reply{}, err
		}
	}
	if queue.profileDispatchCustody != nil {
		if err := appconfig.ReconcileTx(ctx, tx, scope, enrolmentID, now.Add(DefaultCommandTTL)); err != nil {
			return Reply{}, err
		}
	}
	if queue.serverApp != nil {
		if err := appconfig.ReconcileServerTx(ctx, tx, scope, enrolmentID, queue.serverApp, now.Add(DefaultCommandTTL)); err != nil {
			return Reply{}, err
		}
	}
	var next mdmdb.LockNextMDMCommandForEnrolmentRow
	var body, rtsBody, personalisedProfile []byte
	var returnGuard *adeReturnGuard
	defer func() {
		clear(personalisedProfile)
		if reportErr != nil {
			clear(rtsBody)
			clear(body)
		}
	}()
	held := []uuid.UUID{}
	var dynamic bool
selectNext:
	for {
		var access deliveryAccess
		next, err = lockNextCommand(ctx, tx, enrolmentID, now, held, &access)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && budget.remaining == 0 {
			if commitErr := commit(); commitErr != nil {
				return Reply{}, commitErr
			}
			return Reply{}, nil
		}
		if err != nil {
			return Reply{}, err
		}
		budget.remaining--
		// Selection can wait on a queue row past its expiry. Park it in
		// this transaction so we keep any result the device just reported.
		now = queue.now().UTC()
		if !next.ExpiresAt.Time.After(now) {
			if _, err := parkExpiredForPoll(ctx, tx, enrolmentID, now); err != nil {
				return Reply{}, err
			}
			continue
		}
		// Every send needs current access, including Idle repeats
		// and retries after NotNow. Closing frees the in-flight slot.
		accessAllowed := access.allowed()
		if accessAllowed && next.RequestType == "InstallEnterpriseApplication" && next.Attempts == 0 && access.restricted && access.person != nil {
			result, err := packageHandoff(ctx, tx, enrolmentID, fromPGUUID(next.CommandID), access.person.User, next.ExpiresAt.Time, now)
			if err != nil {
				return Reply{}, err
			}
			if result == auth.Defer {
				held = append(held, fromPGUUID(next.QueueID))
				continue
			}
			accessAllowed = result == auth.Allow
		}
		if !accessAllowed {
			id := fromPGUUID(next.QueueID)
			if _, err := tx.Exec(ctx, `UPDATE mdm_enrolment_queue SET state='cancelled',closed_reason='requester-ended',updated_at=$2 WHERE id=$1`, id, now); err != nil {
				return Reply{}, err
			}
			if next.RequestType == "EraseDevice" {
				// Both profile and ADE handoffs occupy the channel until terminal.
				// Retain the row so the command can never become an ordinary erase.
				if _, err := tx.Exec(ctx, `UPDATE mdm_rts_successor_handoffs SET state='revoked',terminal_at=$2
     WHERE command_id=$1 AND state IN ('queued','delivered')`, next.CommandID, now); err != nil {
					return Reply{}, err
				}
			}
			if next.RequestType == "DeclarativeManagement" {
				if err := replaceClosedSync(ctx, tx, queries, next.EnrolmentID, next.QueueID); err != nil {
					return Reply{}, err
				}
			}
			entry, err := audit.NewOperationTargetTerminal(audit.Server(), id.String(), enrolmentID.String(), audit.OperationTargetAuthorityRevoked, audit.OperationTerminalAuthorityRevoked, now)
			if err != nil {
				return Reply{}, err
			}
			if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
				return Reply{}, err
			}
			continue
		}
		if next.RequestType == "Settings" && (bytes.Equal(next.RawPayload, []byte(appconfig.Placeholder)) || appconfig.IsServerPlaceholder(next.RawPayload)) {
			body, err = queue.materialiseAppConfiguration(ctx, tx, enrolmentID, next, publication, now)
			if err != nil {
				return Reply{}, err
			}
			if body == nil {
				continue
			}
			break
		}
		if next.RequestType == installApplication || next.RequestType == "InstallEnterpriseApplication" {
			blocked, err := installTitleHeld(ctx, tx, enrolmentID, fromPGUUID(next.QueueID))
			if err != nil {
				return Reply{}, err
			}
			if blocked {
				// A hold can lift. Keep the queued command and any outstanding
				// result intact, but never resend it during handover.
				if next.State == string(StateInFlight) {
					return Reply{}, commit()
				}
				held = append(held, fromPGUUID(next.QueueID))
				continue
			}
		}
		allowed := true
		dynamic = false
		switch next.RequestType {
		case removeApplication, managedAppList:
			var refusal *appRemovalRefusal
			refusal, dynamic, err = queue.appRemovalOfferRefusal(ctx, tx, enrolmentID, fromPGUUID(next.QueueID), next.RequestType, publication)
			if refusal != nil {
				allowed = false
				err = refusal.record(ctx, tx)
			}
		case "Settings":
			allowed, err = guestSettingsCanSend(ctx, tx, enrolmentID, next.RawPayload)
		}
		if err != nil {
			return Reply{}, err
		}
		if !allowed {
			if _, err := queries.MarkMDMCommandTerminal(ctx, mdmdb.MarkMDMCommandTerminalParams{QueueID: next.QueueID, State: string(StateFailed), UpdatedAt: toPGTime(now)}); err != nil {
				return Reply{}, err
			}
			continue
		}
		rtsTarget, err := returnToServiceTarget(ctx, tx, next.CommandID, next.RequestType)
		if err != nil {
			return Reply{}, err
		}
		secret, secretErr := needsSecret(ctx, tx, next.QueueID, next.RequestType, next.RawPayload)
		if secretErr != nil {
			return Reply{}, secretErr
		}
		secret = secret || rtsTarget.Valid
		if next.RequestType == "InstallEnterpriseApplication" {
			retired, err := catalogueInstallRetired(ctx, tx, enrolmentID, next.CommandUuid)
			if err != nil {
				return Reply{}, err
			}
			if retired {
				// Leave a prior claim and its expiry intact so a real result can
				// still settle it, but do not emit another command or signed URL.
				if err := commit(); err != nil {
					return Reply{}, err
				}
				return Reply{}, nil
			}
			check := observation.StandingVendorCommandAllows
			if secret {
				check = observation.StandingDeliveryInventoryAllows
			}
			allowed, err := check(ctx, tx, enrolmentID, next.CommandUuid, now)
			if err != nil {
				return Reply{}, err
			}
			if !allowed {
				if err := parkSecretUnavailable(ctx, tx, next.QueueID, now); err != nil {
					return Reply{}, err
				}
				continue
			}
			if next.State == string(StateQueued) {
				hold, err := observation.HoldPendingUpdate(ctx, tx, enrolmentID, next.CommandUuid, now)
				if err != nil {
					return Reply{}, err
				}
				if hold {
					// Skip only for this poll. Other commands can still proceed.
					held = append(held, fromPGUUID(next.QueueID))
					continue
				}
			}
		}
		body = append([]byte(nil), next.RawPayload...)
		if !secret {
			if next.RequestType == "InstallProfile" && next.State == string(StateInFlight) && queue.profileDispatchCustody != nil {
				replay, err := queue.openProfileDispatchReplay(ctx, tx, next)
				if err != nil && !errors.Is(err, pgx.ErrNoRows) {
					return Reply{}, err
				}
				if err == nil {
					body = replay
					break
				}
				// Historical in-flight attempts have no retained file. Keep
				// their delivery behaviour, but never backfill those attempts.
			}
			expanded, profile, parkReason, expandErr := queue.expandDeliveryVariables(ctx, tx, enrolmentID, next.RequestType, next.CommandUuid, body, publication)
			if expandErr != nil {
				return Reply{}, expandErr
			}
			if parkReason != "" {
				if err := parkVariableUnresolved(ctx, tx, next.QueueID, next.RequestType, parkReason, now); err != nil {
					return Reply{}, err
				}
				defer func(requestType string) {
					if reportErr == nil {
						logVariablePark(ctx, enrolmentID, requestType, parkReason)
					}
				}(next.RequestType)
				continue
			}
			body, personalisedProfile = expanded, profile
			break
		}
		// A placeholder is never sent. Without a materialiser, or when the
		// secret is absent or stale, the entry parks with an alarm.
		var materialised []byte
		delivery := SecretDelivery{EnrolmentID: enrolmentID, QueueID: fromPGUUID(next.QueueID), CommandID: fromPGUUID(next.CommandID), CommandUUID: next.CommandUuid, RequestType: next.RequestType}
		switch {
		case queue.secrets == nil || rtsTarget.Valid && fromPGUUID(rtsTarget) != enrolmentID:
			secretErr = ErrSecretUnavailable
		case rtsTarget.Valid:
			returnGuard, secretErr = queue.guardReturn(ctx, tx, signer, delivery, returnPoll)
			if errors.Is(secretErr, errReturnNeedsFence) && budget.remaining == 0 {
				// A fenced retry has no selections left. Commit earlier parks
				// and answer Idle, leaving this unoffered return for the next
				// signed poll. Never roll back the same full prefix forever.
				return Reply{}, commit()
			}
			if secretErr == nil {
				if returnGuard != nil && returnGuard.profile != nil {
					delivery.profileSigner = signer.digest
				}
				materialised, secretErr = materialiseReturnToService(ctx, tx, queue.secrets, delivery, returnGuard)
				rtsBody = materialised
			}
			if secretErr != nil {
				returnGuard = nil
			}
		default:
			materialised, secretErr = queue.secrets.Materialise(ctx, tx, delivery)
		}
		if errors.Is(secretErr, ErrSecretUnavailable) {
			if err = parkSecretUnavailable(ctx, tx, next.QueueID, now); err != nil {
				return Reply{}, err
			}
			continue
		}
		if secretErr != nil {
			return Reply{}, secretErr
		}
		body = materialised
		break
	}
	if next.RequestType == "DeviceInformation" {
		body, err = deviceInformationWire(ctx, tx, enrolmentID, body)
		if err != nil {
			return Reply{}, err
		}
	}
	// The queue and authority locks predate this savepoint. A refusal
	// rolls back only this tentative offer and any final publication lock.
	var attempt pgx.Tx
	sends := queries
	if dynamic {
		attempt, err = tx.Begin(ctx)
		if err != nil {
			return Reply{}, err
		}
		sends = queries.WithTx(attempt)
	}
	if next.State == string(StateQueued) {
		sent, err := sends.MarkMDMCommandSent(ctx, mdmdb.MarkMDMCommandSentParams{QueueID: next.QueueID, SentAt: toPGTime(now), UpdatedAt: toPGTime(now)})
		if err != nil {
			return Reply{}, err
		}
		if sent != 1 {
			return Reply{}, ErrInvalidCommand
		}
		if next.RequestType == "InstallEnterpriseApplication" {
			if err := observation.UpdatePatcherClaimTx(ctx, tx, enrolmentID, observation.PatcherEvent{Sent: next.CommandUuid}); err != nil {
				return Reply{}, err
			}
		}
		if len(personalisedProfile) != 0 && queue.profileDispatchCustody != nil {
			binding := profileDispatchBinding(next)
			binding.Attempt++ // MarkMDMCommandSent advanced this locked row.
			if err := profiledispatch.Retain(ctx, tx, queue.profileDispatchCustody, binding, personalisedProfile); err != nil {
				return Reply{}, err
			}
		}
	}
	if err := confirm(); err != nil {
		return Reply{}, err
	}
	// The delivery locks fence writers, not the clock. A queue write or
	// signer/publication confirmation can wait past a verdict's deadline.
	// Check again on the final snapshot, including an in-flight re-offer.
	if attempt != nil {
		refusal, _, err := queue.appRemovalOfferRefusal(ctx, attempt, enrolmentID, fromPGUUID(next.QueueID), next.RequestType, publication)
		if err != nil {
			return Reply{}, err
		}
		if refusal != nil {
			if err := attempt.Rollback(ctx); err != nil {
				return Reply{}, err
			}
			if err := refusal.record(ctx, tx); err != nil {
				return Reply{}, err
			}
			failed, err := queries.MarkMDMCommandTerminal(ctx, mdmdb.MarkMDMCommandTerminalParams{QueueID: next.QueueID, State: string(StateFailed), UpdatedAt: toPGTime(now)})
			if err != nil {
				return Reply{}, err
			}
			if failed != 1 {
				return Reply{}, ErrInvalidCommand
			}
			clear(body)
			body = nil
			// Keep the poll budget, held entries and processed reply, but do
			// not offer a successor that expired during the tentative send.
			now = queue.now().UTC()
			goto selectNext
		}
		if err := attempt.Commit(ctx); err != nil {
			return Reply{}, err
		}
	}
	if returnGuard != nil {
		if err := returnGuard.confirm(ctx, tx); err != nil {
			return Reply{}, errReturnToServiceDelivery
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return Reply{}, err
	}
	// Command.Raw stays the stored, secret-free payload. Body carries any
	// delivery-time material or Shared iPad query additions.
	command := QueueCommand{EnrolmentID: enrolmentID, UUID: next.CommandUuid, RequestType: next.RequestType, Raw: append([]byte(nil), next.RawPayload...), ExpiresAt: next.ExpiresAt.Time}
	return Reply{Command: &command, Body: body}, nil
}

func installTitleHeld(ctx context.Context, tx pgx.Tx, enrolment, queue uuid.UUID) (bool, error) {
	var held bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM (
  SELECT b.bundle_identifier FROM mdm_apps_books_installs i
  JOIN mdm_apps_books_asset_bundles b USING (adam_id)
  WHERE i.enrolment_id=$1 AND i.queue_id=$2
  UNION ALL
  SELECT d.bundle_identifier FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
  JOIN mdm_enterprise_application_deliveries d ON d.enrolment_id=q.enrolment_id AND d.command_uuid=c.command_uuid
  JOIN mdm_package_catalogue_delivery_owners own ON own.delivery_id=d.id
  WHERE q.enrolment_id=$1 AND q.id=$2
 ) target WHERE EXISTS (`+observation.LivePatcherTitleClaimsSQL+`
  AND claim.enrolment_id=$1 AND lower(item.target_bundle_identifier)=lower(target.bundle_identifier)))`, enrolment, queue).Scan(&held)
	return held, err
}

func catalogueInstallRetired(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, commandUUID string) (bool, error) {
	var retired bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM mdm_enterprise_application_deliveries d
 JOIN mdm_package_catalogue_delivery_owners own ON own.delivery_id=d.id
 WHERE d.enrolment_id=$1 AND d.command_uuid=$2 AND own.retired_at IS NOT NULL)`, enrolment, commandUUID).Scan(&retired)
	return retired, err
}

// contradictsSettled reports whether an answer differs from the outcome its
// command already has. A repeated answer agrees with it, and an entry that is
// still live, or parked without an outcome, has none to contradict.
func contradictsSettled(state State, status string) bool {
	switch state {
	case StateAcknowledged:
		return status != "Acknowledged"
	case StateFailed:
		return status == "Acknowledged" || !isTerminal(status)
	default:
		return false
	}
}

// projectInventoryFacts is deliberately inside ReportAndNext's authenticated
// command-result transaction. A replay, foreign certificate, cached response
// or a result after the command left in_flight cannot change this projection.
func projectInventoryFacts(ctx context.Context, tx pgx.Tx, enrolmentID, commandID pgtype.UUID, requestType string, observedAt time.Time, raw []byte, authenticatedGuestEligibleBeforeReply bool) error {
	facts, err := inventory.ProjectForEnrolment(ctx, tx, uuid.UUID(enrolmentID.Bytes), requestType, raw)
	if errors.Is(err, inventory.ErrUnsupportedQuery) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM mdm_inventory_facts WHERE enrolment_id=$1 AND request_type=$2`, enrolmentID, requestType); err != nil {
		return err
	}
	// One statement for the whole list: a Mac's app list is thousands of facts.
	insertFacts := func(facts []inventory.Fact) error {
		paths, values := make([]string, len(facts)), make([]string, len(facts))
		for index, fact := range facts {
			value, err := json.Marshal(fact.Value)
			if err != nil {
				return err
			}
			paths[index], values[index] = fact.Path, string(value)
		}
		_, err := tx.Exec(ctx, `
INSERT INTO mdm_inventory_facts (enrolment_id, command_id, request_type, path, value, observed_at)
SELECT $1,$2,$3,fact.path,fact.value::jsonb,$6 FROM unnest($4::text[],$5::text[]) AS fact(path,value)`, enrolmentID, commandID, requestType, paths, values, observedAt)
		return err
	}
	if err := insertFacts(facts); err != nil {
		return err
	}
	// Require eligibility both before the reply and on its newly projected
	// identity, version and mode. A first or no-longer-eligible reply cannot
	// supply these additional facts.
	if authenticatedGuestEligibleBeforeReply {
		eligible, err := authenticatedGuestEligible(ctx, tx, fromPGUUID(enrolmentID))
		if err != nil {
			return err
		}
		if eligible {
			return insertFacts(authenticatedGuestFacts(raw))
		}
	}
	if requestType == "CertificateList" {
		return inventory.RecordCertificateList(ctx, tx, uuid.UUID(enrolmentID.Bytes), uuid.UUID(commandID.Bytes), observedAt, raw)
	}
	return nil
}

// requestCertificateInventoryAfterInstall marks the enrolment due for a
// CertificateList when the acknowledged profile carries a certificate. A
// service-certificate delivery is stored as its sealed placeholder and always
// carries an identity; any other profile is read from its stored command.
func requestCertificateInventoryAfterInstall(ctx context.Context, tx pgx.Tx, enrolmentID, commandID pgtype.UUID, now time.Time) error {
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT raw_payload FROM mdm_commands WHERE id=$1`, commandID).Scan(&raw); err != nil {
		return err
	}
	if !bytes.Equal(raw, sealedPlaceholder("InstallProfile")) && !inventory.InstallProfileCarriesCertificate(raw) {
		return nil
	}
	return inventory.RequestCertificateInventory(ctx, tx, uuid.UUID(enrolmentID.Bytes), now)
}

// ParkExpired runs the retention sweeper. The generated statement transitions
// state and creates one expiry alarm per parked queue row atomically.
func (queue *PostgresQueue) ParkExpired(ctx context.Context) ([]Alarm, error) {
	if queue == nil || queue.pool == nil {
		return nil, ErrInvalidCommand
	}
	tx, err := queue.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	now := queue.now().UTC()
	rows, err := mdmdb.New(tx).ParkExpiredMDMCommands(ctx, toPGTime(now))
	if err != nil {
		return nil, err
	}
	alarms := make([]Alarm, 0, len(rows))
	var checked pgtype.UUID
	for _, row := range rows {
		if err := recordCatalogueDeliveryFailureByQueueID(ctx, tx, fromPGUUID(row.ID)); err != nil {
			return nil, err
		}
		// Rows are ordered by enrolment. Only an offered command can
		// have suppressed a push for its successor.
		if row.Attempts > 0 && row.EnrolmentID != checked {
			if err := wakeUncoveredSuccessor(ctx, tx, fromPGUUID(row.EnrolmentID), now); err != nil {
				return nil, err
			}
			checked = row.EnrolmentID
		}
		alarms = append(alarms, Alarm{EnrolmentID: fromPGUUID(row.EnrolmentID), CommandUUID: row.CommandUuid, Reason: "expired"})
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return alarms, nil
}

// NotNow clears the ordinary push even for commands queued during the poll.
// When the deferred command leaves, wake an unoffered head if no dispatch
// or accepted push covers it. Leave another deferred head to the device.
func wakeUncoveredSuccessor(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, now time.Time) error {
	_, err := tx.Exec(ctx, `SELECT mdm_schedule_push($1) FROM (`+liveQueueHeadSQL+`) AS head
		WHERE head.state='queued'
		  AND NOT EXISTS (SELECT FROM mdm_command_results WHERE queue_id=head.id AND status='NotNow')
		  AND NOT EXISTS (SELECT FROM mdm_push_dispatch WHERE enrolment_id=$1)
		  AND NOT EXISTS (SELECT FROM mdm_push_rewakes WHERE enrolment_id=$1 AND accepted_at>=head.created_at)`,
		enrolment, now, priorityRequestTypes, ordinaryHoldCutoff(now))
	return err
}

func toPGUUID(value uuid.UUID) pgtype.UUID { return pgtype.UUID{Bytes: value, Valid: true} }

func fromPGUUID(value pgtype.UUID) uuid.UUID {
	if !value.Valid {
		return uuid.Nil
	}
	return uuid.UUID(value.Bytes)
}

func toPGTime(value time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: value.UTC(), Valid: true}
}

const enterpriseVerificationDeadline = 2 * time.Hour

// enterpriseVerificationAttempts is how many verification queries run at the
// short spacing. The column caps at it; later queries within the window run at
// enterpriseVerificationLateSpacing and the counter stays at the cap.
const enterpriseVerificationAttempts = 3
const enterpriseVerificationLateSpacing = 10 * time.Minute

// reconcileEnterpriseApplication treats acknowledgement as delivery acceptance
// only. For an app, fresh inventory must show its expected bundle and version.
// A files-only definition has neither; leave it acknowledged without scheduling
// inventory or inferring installed files from the response.
func reconcileEnterpriseApplication(ctx context.Context, tx pgx.Tx, enrolmentID, commandID pgtype.UUID, requestType string, raw []byte, now time.Time) error {
	if requestType == "InstallEnterpriseApplication" {
		var deliveryID pgtype.UUID
		var filesOnly bool
		err := tx.QueryRow(ctx, `
UPDATE mdm_enterprise_application_deliveries
SET acknowledged_at=$3::timestamptz, verification_state='acknowledged',
    verification_deadline=CASE WHEN definition_delivery_id IS NULL THEN $3::timestamptz+$4::bigint*interval '1 second' END
WHERE enrolment_id=$1 AND command_uuid=(SELECT command_uuid FROM mdm_commands WHERE id=$2)
  AND verification_state='pending'
RETURNING id, definition_delivery_id IS NOT NULL`, enrolmentID, commandID, now, int64(enterpriseVerificationDeadline/time.Second)).Scan(&deliveryID, &filesOnly)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil || filesOnly {
			return err
		}
		if err := enqueueEnterpriseVerification(ctx, tx, enrolmentID, deliveryID, now); err != nil {
			if enterpriseVerificationUnverifiable(err) {
				return markEnterpriseApplicationNotInstalled(ctx, tx, deliveryID, now)
			}
			return err
		}
		return nil
	}
	if requestType != "InstalledApplicationList" {
		return nil
	}
	// Before anything below confirms a delivery.
	if err := observation.RecoverPatcherClaimTx(ctx, tx, fromPGUUID(enrolmentID), raw); err != nil {
		return err
	}
	// The same answer may confirm a self-service request for a catalogue item.
	if err := observation.ConfirmSelfServiceTx(ctx, tx, fromPGUUID(enrolmentID), fromPGUUID(commandID), raw, now); err != nil {
		return err
	}
	// Or a licensed request, through the install command sent for it.
	if err := observation.ConfirmStoreRequestsTx(ctx, tx, fromPGUUID(enrolmentID), fromPGUUID(commandID), raw, now); err != nil {
		return err
	}
	// An inventory answer settles every delivery on this enrolment that is
	// still awaiting verification and that it cannot predate: the delivery's own
	// verification query, or any query created after the acknowledgement (an
	// operator's requested inventory included). Authenticate clears the queue
	// but keeps the enrolment ID, so the delivery's own query must still
	// belong to this queue even when another query answers it.
	// An answer is never a verdict
	// that the app is missing: only the window's end says so.
	rows, err := tx.Query(ctx, `
SELECT d.id,d.bundle_identifier,d.expected_version,d.verification_deadline
FROM mdm_enterprise_application_deliveries d
JOIN mdm_enrolment_queue verification ON verification.enrolment_id=d.enrolment_id
  AND verification.command_id=d.verification_command_id
WHERE d.enrolment_id=$1 AND d.verification_state='acknowledged' AND d.verification_deadline IS NOT NULL
  AND (d.verification_command_id=$2
       OR d.acknowledged_at<=(SELECT created_at FROM mdm_commands WHERE id=$2))
ORDER BY d.id
FOR UPDATE OF d`, enrolmentID, commandID)
	if err != nil {
		return err
	}
	type awaiting struct {
		id                         pgtype.UUID
		bundleIdentifier, expected string
		deadline                   pgtype.Timestamptz
	}
	var found []awaiting
	for rows.Next() {
		var item awaiting
		if err := rows.Scan(&item.id, &item.bundleIdentifier, &item.expected, &item.deadline); err != nil {
			rows.Close()
			return err
		}
		found = append(found, item)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, item := range found {
		// Keep what this fresh answer reported for the bundle, so a delivery that
		// ends not-installed shows the version the Mac had. Evidence only: the
		// state below is still decided by the exact expected bundle and version.
		if err := appinstall.RecordVerificationObservation(ctx, tx, uuid.UUID(item.id.Bytes), raw, item.bundleIdentifier, item.expected, now); err != nil {
			return err
		}
		// A late exact response stays failed. The maintenance sweep handles only
		// a missing response and cannot extend this fixed verification window.
		if !item.deadline.Time.After(now) {
			if _, err := tx.Exec(ctx, `UPDATE mdm_enterprise_application_deliveries SET verification_state='not-installed',verified_at=$2 WHERE id=$1`, item.id, now); err != nil {
				return err
			}
			if err := recordCatalogueDeliveryFailureByDeliveryID(ctx, tx, fromPGUUID(item.id)); err != nil {
				return err
			}
			continue
		}
		installed := inventory.ApplicationInstalled(raw, item.bundleIdentifier, item.expected)
		if !installed {
			if installed, err = observation.ListsBuildTx(ctx, tx, raw, item.bundleIdentifier, item.expected); err != nil {
				return err
			}
		}
		if installed {
			if _, err := tx.Exec(ctx, `UPDATE mdm_enterprise_application_deliveries SET verification_state='installed',verified_at=$2 WHERE id=$1`, item.id, now); err != nil {
				return err
			}
		}
		// Otherwise the delivery stays awaiting verification. The maintenance
		// supervisor asks again, spaced, until the window ends.
	}
	return nil
}

// enterpriseVerificationBatch bounds how many deliveries one sweep asks again.
const enterpriseVerificationBatch = 128

// dueEnterpriseVerification is a delivery whose last verification query the Mac
// answered without establishing installation. It is a hint read without a lock.
type dueEnterpriseVerification struct {
	deliveryID, enrolmentID, commandID pgtype.UUID
}

// RetryEnterpriseVerification schedules bounded, spaced queries for completed
// observations that did not yet establish installation.
func (queue *PostgresQueue) RetryEnterpriseVerification(ctx context.Context) error {
	// One enrolment can occupy the entire batch. Leave its slots free
	// while it waits, then recheck readiness within the batch in case
	// another delivery for the same enrolment has just failed.
	queue.verificationRetries.Advance(true)
	paused := queue.verificationRetries.Paused()
	now := queue.now().UTC()
	rows, err := queue.pool.Query(ctx, `
SELECT a.id,a.enrolment_id,a.verification_command_id FROM mdm_enrolment_queue q
JOIN mdm_enterprise_application_deliveries a ON a.enrolment_id=q.enrolment_id AND a.verification_command_id=q.command_id
WHERE a.verification_state='acknowledged'
 AND a.verification_deadline>$1 AND q.state='acknowledged'
 AND q.updated_at<=$1::timestamptz-CASE WHEN a.verification_attempts<$2 THEN interval '30 seconds' ELSE $3::bigint*interval '1 second' END
 AND a.enrolment_id <> ALL(COALESCE($5::uuid[], '{}'))
ORDER BY q.updated_at,a.id LIMIT $4`, now, enterpriseVerificationAttempts, int64(enterpriseVerificationLateSpacing/time.Second), enterpriseVerificationBatch, paused)
	if err != nil {
		return err
	}
	due, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (dueEnterpriseVerification, error) {
		var item dueEnterpriseVerification
		err := row.Scan(&item.deliveryID, &item.enrolmentID, &item.commandID)
		return item, err
	})
	if err != nil {
		return err
	}
	var deferred error
	for _, item := range due {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !queue.verificationRetries.Ready(fromPGUUID(item.enrolmentID)) {
			continue
		}
		err := queue.retryEnterpriseVerification(ctx, item)
		queue.verificationRetries.Record(fromPGUUID(item.enrolmentID), err != nil)
		if err != nil {
			deferred = mdmboundary.ErrTargetDeferred
		}
	}
	return deferred
}

// retryEnterpriseVerification locks the enrolment before the delivery, as result
// reporting does. Under that lock the hint is read again: the delivery may have
// been verified, closed by the deadline sweep or asked again by another worker,
// and a new Authenticate clears the answered query. Check the clock after
// both locks, since either wait can take us to the deadline.
func (queue *PostgresQueue) retryEnterpriseVerification(ctx context.Context, due dueEnterpriseVerification) error {
	tx, err := queue.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{fromPGUUID(due.enrolmentID)}}); err != nil {
		return err
	}
	var deliveryID pgtype.UUID
	var deadline time.Time
	err = tx.QueryRow(ctx, `
SELECT a.id,a.verification_deadline FROM mdm_enterprise_application_deliveries a
WHERE a.id=$1 AND a.enrolment_id=$2 AND a.verification_command_id=$3
 AND a.verification_state='acknowledged' AND a.verification_deadline IS NOT NULL
 AND EXISTS (SELECT 1 FROM mdm_enrolment_queue q WHERE q.enrolment_id=a.enrolment_id AND q.command_id=a.verification_command_id AND q.state='acknowledged')
FOR UPDATE OF a`, due.deliveryID, due.enrolmentID, due.commandID).Scan(&deliveryID, &deadline)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	now := queue.now().UTC()
	if !deadline.After(now) {
		return nil
	}
	if err := enqueueEnterpriseVerification(ctx, tx, due.enrolmentID, deliveryID, now); err != nil {
		if !enterpriseVerificationUnverifiable(err) {
			return err
		}
		if err := markEnterpriseApplicationNotInstalled(ctx, tx, deliveryID, now); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func enterpriseVerificationUnverifiable(err error) bool {
	return errors.Is(err, pgx.ErrNoRows) || errors.Is(err, ErrInvalidCommand)
}

func markEnterpriseApplicationNotInstalled(ctx context.Context, tx pgx.Tx, deliveryID pgtype.UUID, now time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE mdm_enterprise_application_deliveries SET verification_state='not-installed',verified_at=$2 WHERE id=$1 AND verification_state='acknowledged'`, deliveryID, now)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return recordCatalogueDeliveryFailureByDeliveryID(ctx, tx, fromPGUUID(deliveryID))
	}
	return nil
}

func enqueueEnterpriseVerification(ctx context.Context, tx pgx.Tx, enrolmentID, deliveryID pgtype.UUID, now time.Time) error {
	// Locking the target serializes position allocation with an owner enqueue,
	// and rechecks the immutable profile-issued right before each retry.
	// The enrolment row takes FOR NO KEY UPDATE, the scope's strength: inside
	// reportAndNext this runs before the profile observer and poll guard,
	// which take device_groups FOR SHARE. A FOR UPDATE here would block a
	// group writer's foreign-key share lock on this enrolment again and
	// restore the BMC-0424 deadlock. NO KEY UPDATE still conflicts with the
	// owner enqueue's scope lock, so position allocation stays serialised.
	var rights int64
	if err := tx.QueryRow(ctx, `SELECT r.rights_mask FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id WHERE e.id=$1 AND e.enabled AND NOT e.checked_out FOR NO KEY UPDATE OF e FOR UPDATE OF d`, enrolmentID).Scan(&rights); err != nil {
		return err
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), uuid.UUID(enrolmentID.Bytes))
	if err != nil {
		return err
	}
	right, err := schema.RequiredAccessRight("InstalledApplicationList", target)
	if err != nil || !schema.AllowsAccessRight(rights, right) {
		return ErrInvalidCommand
	}
	var position int64
	if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(queue_position),0)+1 FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrolmentID).Scan(&position); err != nil {
		return err
	}
	verificationID := uuid.New()
	verificationUUID := uuid.NewString()
	raw, err := appinstall.VerificationCommand(verificationUUID)
	if err != nil {
		return err
	}
	if err := commandorigin.Insert(ctx, tx, commandorigin.Automatic("inventory after install"), verificationID, verificationUUID, "InstalledApplicationList", raw, now.Add(DefaultCommandTTL)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state)VALUES($1,$2,$3,$4,'queued')`, uuid.New(), enrolmentID, verificationID, position); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE mdm_enterprise_application_deliveries SET verification_command_id=$2,verification_attempts=LEAST(verification_attempts+1,$3) WHERE id=$1`, deliveryID, verificationID, enterpriseVerificationAttempts)
	return err
}
