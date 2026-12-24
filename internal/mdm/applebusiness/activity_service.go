package applebusiness

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ActivityCapability admits assignment and migration scheduling under the
// existing ADE credential capability for browser sessions and delegated agents.
const ActivityCapability = authz.ManageADECredential

// Service errors are safe to classify.
var (
	ErrActivityForbidden          = errors.New("apple business: activity is forbidden")
	ErrActivityInvalid            = errors.New("apple business: activity is invalid")
	ErrActivityUnknownDevice      = errors.New("apple business: device is not a listed organisation device")
	ErrActivityUnavailable        = errors.New("apple business: activity is unavailable")
	ErrActivityDestinationChanged = errors.New("apple business: confirmed destination changed")
)

// ActivityOutcome is the recorded result of the one call to Apple.
type ActivityOutcome string

// Outcomes after the call. Unknown is never retried automatically.
const (
	ActivitySubmitted ActivityOutcome = "submitted"
	ActivityRefused   ActivityOutcome = "refused"
	ActivityUnknown   ActivityOutcome = "unknown"
)

// ActivityInput is an operator's request. Devices are Apple organisation
// device IDs this instance's sync has listed; the server is always the
// instance's own and cannot be chosen. ConfirmedServer is the destination
// shown to the operator and is required for every activity.
type ActivityInput struct {
	Type            ActivityType
	Devices         []OrgDeviceID
	Deadline        time.Time
	ConfirmedServer MDMServerID
}

// DeviceChoice picks the devices of a migration wave's activity inside the
// transaction that admits and records it, after the caller's authority, the
// confirmed destination and Apple's deadline bound have been checked. Its error
// ends the transaction, and SubmitWave returns it as it is.
type DeviceChoice func(ctx context.Context, tx pgx.Tx, now time.Time) ([]OrgDeviceID, error)

// ActivityRecord is the resolved activity.
type ActivityRecord struct {
	ID          uuid.UUID
	Outcome     ActivityOutcome
	Cause       string
	AppleID     ActivityID
	RequestedAt time.Time
	ResolvedAt  time.Time
}

// ActivityService records, admits and submits operator activities.
type ActivityService struct {
	client   *Client
	pool     *pgxpool.Pool
	appender audit.Appender
	server   MDMServerID
}

// NewActivityService binds the client to the instance's own server.
func NewActivityService(client *Client, pool *pgxpool.Pool, appender audit.Appender, server MDMServerID) (*ActivityService, error) {
	if client == nil || pool == nil || appender == nil || !safeSegment(string(server)) {
		return nil, ErrInvalidInput
	}
	return &ActivityService{client: client, pool: pool, appender: appender, server: server}, nil
}

// OrgDeviceCandidate is a uniquely identified device in the latest
// organisation listing and the actions the latest sync admits for it. It is
// not an enrolment match.
type OrgDeviceCandidate struct {
	ID          OrgDeviceID `json:"orgDeviceId"`
	Destination MDMServerID `json:"destinationServerId"`
	CanAssign   bool        `json:"canAssign"`
	CanUnassign bool        `json:"canUnassign"`
	CanSchedule bool        `json:"canSchedule"`
	CanManage   bool        `json:"canManage"`
	Deadline    *time.Time  `json:"deadline"`
}

// activityCandidates is shared by lookup and mutation. A partial linkage
// cannot permit an update or cancellation, nor prove that a device is absent.
// Assignment is offered for any listed device not already linked here and
// unassignment for any device the latest complete walk linked here, as Apple
// Business itself offers both; migration needs a supported platform.
const activityCandidates = `WITH listed AS (
  SELECT d.org_device_id,d.serial_number,d.migration_deadline,
    COALESCE(d.product_family IN ('Mac','iPhone','iPad'),false) AS platform,
    COALESCE(d.migration_capable,false) AS capable,
    (d.migration_status IS NULL OR d.migration_status IN ('SUCCESS','FAILED')) AS can_start,
    COALESCE(d.migration_status IN ('REQUESTED','STARTED'),false) AS pending,
    COALESCE(s.linkage_server_id = $2 AND s.linkage_complete_generation IS NOT NULL,false) AS complete,
    COALESCE(d.linked_server_id = $2 AND d.linked_generation >= s.linkage_complete_generation,false) AS seen_here,
    COALESCE(d.linked_at <= s.linkage_completed_at,false) AS seen_in_complete_walk
  FROM apple_business_org_devices d JOIN apple_business_sync_state s ON s.singleton
  WHERE s.listing_complete_generation IS NOT NULL AND d.listed_generation >= s.listing_complete_generation
), candidates AS (
  SELECT org_device_id,serial_number,migration_deadline,
    complete AND NOT seen_here AS can_assign,
    complete AND seen_here AND seen_in_complete_walk AS can_unassign,
    platform AND capable AND can_start AND complete AND NOT seen_here AS can_schedule,
    platform AND pending AND complete AND seen_here AND seen_in_complete_walk AS can_manage
  FROM listed
)`

// LookupDevice looks up an exact serial in Apple's organisation list, without
// matching it to any BrewMDM device or enrolment.
func (s *ActivityService) LookupDevice(ctx context.Context, session auth.Session, serial string) (OrgDeviceCandidate, error) {
	if _, _, err := auth.OperationIdentity(session); err != nil || session.ReadGrant != nil {
		return OrgDeviceCandidate{}, ErrActivityForbidden
	}
	if !safeSegment(serial) {
		return OrgDeviceCandidate{}, ErrActivityInvalid
	}
	var out OrgDeviceCandidate
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now.UTC(), ActivityCapability); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrActivityForbidden
			}
			return err
		}
		rows, err := tx.Query(ctx, activityCandidates+`
SELECT org_device_id,$2::text,can_assign,can_unassign,can_schedule,can_manage,migration_deadline
FROM candidates WHERE serial_number=$1 LIMIT 2`, serial, string(s.server))
		if err != nil {
			return err
		}
		out, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[OrgDeviceCandidate])
		if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, pgx.ErrTooManyRows) {
			return ErrActivityUnknownDevice
		}
		return err
	})
	switch {
	case errors.Is(err, ErrActivityForbidden), errors.Is(err, ErrActivityUnknownDevice):
		return OrgDeviceCandidate{}, err
	case err != nil:
		return OrgDeviceCandidate{}, ErrActivityUnavailable
	default:
		return out, nil
	}
}

// Submit admits the activity in one transaction. Assignment requires a device
// not already linked here, unassignment one the latest complete walk linked
// here. Migration requires a supported platform and, to update or cancel it,
// linkage to this service. An admitted activity is recorded and audited before
// the single call to Apple. A failed resolution write leaves the row pending,
// which reads as an unknown outcome.
// An unverifiable current destination is recorded as refused, not sent.
func (s *ActivityService) Submit(ctx context.Context, session auth.Session, input ActivityInput) (ActivityRecord, error) {
	return s.submit(ctx, session, input, uuid.Nil, nil)
}

// SubmitWave is Submit for one batch of a migration wave: choose picks the
// devices, and the recorded activity is linked to the wave. It takes only the
// migration activities. ErrActivityForbidden after choose has returned means
// that the sync stopped admitting a chosen device.
func (s *ActivityService) SubmitWave(ctx context.Context, session auth.Session, input ActivityInput, wave uuid.UUID, choose DeviceChoice) (ActivityRecord, error) {
	if wave == uuid.Nil || choose == nil || len(input.Devices) != 0 || input.Type == ActivityAssignDevices || input.Type == ActivityUnassignDevices {
		return ActivityRecord{}, ErrActivityInvalid
	}
	return s.submit(ctx, session, input, wave, choose)
}

// Admitted returns which of the devices the latest sync admits for a migration
// activity, by the rule Submit applies.
func (s *ActivityService) Admitted(ctx context.Context, tx pgx.Tx, activity ActivityType, devices []OrgDeviceID) (map[OrgDeviceID]bool, error) {
	ids := make([]string, len(devices))
	for index, id := range devices {
		ids[index] = string(id)
	}
	rows, err := tx.Query(ctx, activityCandidates+`
SELECT org_device_id FROM candidates
WHERE org_device_id = ANY($1::text[]) AND CASE $3::text
  WHEN 'ASSIGN_DEVICES_WITH_MDM_MIGRATION_DEADLINE' THEN can_schedule
  WHEN 'UPDATE_MDM_MIGRATION_DEADLINE' THEN can_manage
  WHEN 'CANCEL_MDM_MIGRATION' THEN can_manage
  ELSE false END`, ids, string(s.server), string(activity))
	if err != nil {
		return nil, err
	}
	found, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	admitted := make(map[OrgDeviceID]bool, len(found))
	for _, id := range found {
		admitted[OrgDeviceID(id)] = true
	}
	return admitted, nil
}

// activityDevices checks the devices of one activity: some, no more than Apple
// takes, each well formed and named once.
func activityDevices(devices []OrgDeviceID) ([]string, error) {
	if len(devices) == 0 || len(devices) > limits.ActivityMaxDevices {
		return nil, ErrActivityInvalid
	}
	ids := make([]string, 0, len(devices))
	seen := make(map[OrgDeviceID]struct{}, len(devices))
	for _, id := range devices {
		if _, duplicate := seen[id]; duplicate || !safeSegment(string(id)) {
			return nil, ErrActivityInvalid
		}
		seen[id] = struct{}{}
		ids = append(ids, string(id))
	}
	return ids, nil
}

func (s *ActivityService) submit(ctx context.Context, session auth.Session, input ActivityInput, wave uuid.UUID, choose DeviceChoice) (ActivityRecord, error) {
	if s == nil || ctx == nil {
		return ActivityRecord{}, ErrActivityInvalid
	}
	actor, sessionID, identityErr := auth.OperationIdentity(session)
	if identityErr != nil || session.ReadGrant != nil {
		return ActivityRecord{}, ErrActivityForbidden
	}
	if !input.Type.Valid() || input.Type.NeedsDeadline() == input.Deadline.IsZero() {
		return ActivityRecord{}, ErrActivityInvalid
	}
	// Every activity names, or acts on linkage to, this instance's service, so
	// the operator must have confirmed that destination.
	if !safeSegment(string(input.ConfirmedServer)) {
		return ActivityRecord{}, ErrActivityInvalid
	}
	var devices []string
	if choose == nil {
		var err error
		if devices, err = activityDevices(input.Devices); err != nil {
			return ActivityRecord{}, err
		}
	}
	deadline := time.Time{}
	if input.Type.NeedsDeadline() {
		deadline = input.Deadline.UTC().Truncate(time.Second)
	}
	request := ActivityRequest{Type: input.Type, Devices: append([]OrgDeviceID(nil), input.Devices...), Deadline: deadline}
	if input.Type.NeedsServer() {
		request.Server = s.server
	}
	if session.AgentGrant != nil {
		ctx = audit.WithAgentUse(ctx, session.AgentGrant.UseID)
	}
	record := ActivityRecord{ID: uuid.New()}
	choiceFailed := false
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		now = now.UTC()
		if session.AgentGrant != nil {
			err = auth.RequireAgentGrant(ctx, tx, session, ActivityCapability, true)
		} else {
			err = auth.RequireRoutineSessionCapability(ctx, tx, actor, sessionID, now, ActivityCapability)
		}
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrActivityForbidden
			}
			return err
		}
		if input.ConfirmedServer != s.server {
			return ErrActivityDestinationChanged
		}
		if !deadline.IsZero() {
			if err := CheckMigrationDeadline(now, deadline); err != nil {
				return err
			}
		}
		if choose != nil {
			chosen, err := choose(ctx, tx, now)
			if err != nil {
				choiceFailed = true
				return err
			}
			if devices, err = activityDevices(chosen); err != nil {
				return err
			}
			request.Devices = append([]OrgDeviceID(nil), chosen...)
		}
		var listed, assignable, unassignable, schedulable, manageable int
		if err := tx.QueryRow(ctx, activityCandidates+`
SELECT count(*),count(*) FILTER (WHERE can_assign),count(*) FILTER (WHERE can_unassign),count(*) FILTER (WHERE can_schedule),count(*) FILTER (WHERE can_manage)
FROM candidates WHERE org_device_id = ANY($1::text[])`, devices, string(s.server)).Scan(&listed, &assignable, &unassignable, &schedulable, &manageable); err != nil {
			return err
		}
		if listed != len(devices) {
			return ErrActivityUnknownDevice
		}
		if (input.Type == ActivityUpdateMigrationDeadline || input.Type == ActivityCancelMigration) && manageable != len(devices) ||
			input.Type == ActivityAssignWithMigrationDeadline && schedulable != len(devices) ||
			input.Type == ActivityAssignDevices && assignable != len(devices) ||
			input.Type == ActivityUnassignDevices && unassignable != len(devices) {
			return ErrActivityForbidden
		}
		var server *string
		if request.Server != "" {
			value := string(request.Server)
			server = &value
		}
		var deadlineValue *time.Time
		if !deadline.IsZero() {
			deadlineValue = &deadline
		}
		if _, err := tx.Exec(ctx, `INSERT INTO apple_business_activities(id,activity_type,mdm_server_id,migration_deadline,device_count,requested_by_user_id,requested_at,outcome)
VALUES($1,$2,$3,$4,$5,$6,$7,'pending')`, record.ID, string(input.Type), server, deadlineValue, len(devices), actor, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO apple_business_activity_devices(activity_id,org_device_id) SELECT $1, unnest($2::text[])`, record.ID, devices); err != nil {
			return err
		}
		if wave != uuid.Nil {
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_migration_wave_activities(activity_id,wave_id) VALUES($1,$2)`, record.ID, wave); err != nil {
				return err
			}
		}
		entry, err := audit.NewMDMAppleBusinessActivityRequested(actor, record.ID, string(input.Type), len(devices), deadline, wave, now)
		if err != nil {
			return err
		}
		if err := s.appender.Append(ctx, tx, entry); err != nil {
			return err
		}
		if err := auth.RecordAgentResource(ctx, tx, record.ID.String()); err != nil {
			return err
		}
		record.RequestedAt = now
		return nil
	})
	switch {
	case choiceFailed:
		return ActivityRecord{}, err
	case errors.Is(err, ErrActivityForbidden), errors.Is(err, ErrActivityUnknownDevice), errors.Is(err, ErrDeadlineOutOfBounds), errors.Is(err, ErrActivityDestinationChanged):
		return ActivityRecord{}, err
	case err != nil:
		return ActivityRecord{}, ErrActivityUnavailable
	}

	receipt, callErr := s.submitToApple(ctx, request, input.ConfirmedServer)
	record.Outcome, record.Cause = classifyActivity(callErr)
	if record.Outcome == ActivitySubmitted {
		record.AppleID = receipt.ID
	}
	// The resolution is recorded even if the caller has gone: Apple's answer,
	// or its absence, must not be lost to a cancelled request.
	resolveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	err = store.WithTx(resolveCtx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(resolveCtx, tx)
		if err != nil {
			return err
		}
		now = now.UTC()
		var cause, appleID *string
		if record.Cause != "" {
			cause = &record.Cause
		}
		if record.AppleID != "" {
			value := string(record.AppleID)
			appleID = &value
		}
		tag, err := tx.Exec(resolveCtx, `UPDATE apple_business_activities SET outcome=$2,cause=$3,apple_activity_id=$4,resolved_at=$5 WHERE id=$1 AND outcome='pending'`,
			record.ID, string(record.Outcome), cause, appleID, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrActivityUnavailable
		}
		entry, err := audit.NewMDMAppleBusinessActivityResolved(actor, record.ID, string(input.Type), string(record.Outcome), record.Cause, now)
		if err != nil {
			return err
		}
		if err := s.appender.Append(resolveCtx, tx, entry); err != nil {
			return err
		}
		record.ResolvedAt = now
		return nil
	})
	if err != nil {
		return ActivityRecord{ID: record.ID, Outcome: ActivityUnknown, RequestedAt: record.RequestedAt}, ErrActivityUnavailable
	}
	return record, nil
}

// Apple's update and cancel requests carry no destination. Verify the device
// is still migrating and still assigned here before sending either request.
func (s *ActivityService) submitToApple(ctx context.Context, request ActivityRequest, confirmed MDMServerID) (ActivityReceipt, error) {
	if request.Type != ActivityUpdateMigrationDeadline && request.Type != ActivityCancelMigration {
		return s.client.SubmitActivity(ctx, request)
	}
	material, err := s.client.resolve(ctx)
	if err != nil {
		return ActivityReceipt{}, ErrUntrustedReference
	}
	if !s.migratingHere(ctx, request.Devices, material.Version, confirmed) {
		return ActivityReceipt{}, ErrUntrustedReference
	}
	return s.client.submitActivity(ctx, request, material.Version)
}

// destinationReaders is how many devices migratingHere reads at a time. Each
// takes two reads, so a full wave batch read one by one could outlast the
// request that asked for it.
const destinationReaders = 4

// migratingHere reports whether Apple says now that every device is migrating
// to the confirmed service. The first that is not stops the remaining reads.
func (s *ActivityService) migratingHere(ctx context.Context, devices []OrgDeviceID, version string, confirmed MDMServerID) bool {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var refuted atomic.Bool
	queue := make(chan OrgDeviceID)
	var readers sync.WaitGroup
	for range min(destinationReaders, len(devices)) {
		readers.Go(func() {
			for id := range queue {
				if refuted.Load() {
					continue
				}
				ref := DeviceRef{id: id, owner: s.client, version: version}
				device, err := s.client.ReadOrgDevice(ctx, ref)
				here := err == nil && (device.MigrationStatus == MigrationRequested || device.MigrationStatus == MigrationStarted)
				if here {
					assigned, err := s.client.ReadAssignedServer(ctx, ref)
					here = err == nil && assigned == confirmed
				}
				if !here {
					refuted.Store(true)
					cancel()
				}
			}
		})
	}
	for _, id := range devices {
		queue <- id
	}
	close(queue)
	readers.Wait()
	return !refuted.Load()
}

// AuthorizeActivities checks the caller before a route discloses connection
// state. Lookup and submission recheck authority in their own transactions.
func AuthorizeActivities(ctx context.Context, pool *pgxpool.Pool, session auth.Session) error {
	if session.ReadGrant != nil {
		return ErrActivityForbidden
	}
	err := store.WithTx(ctx, pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		return auth.RequireActorCapabilityRead(ctx, tx, session, now, ActivityCapability)
	})
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrActivityForbidden
	}
	return err
}

// classifyActivity maps the one call's result onto the recorded outcome.
// Anything that can follow an accepted request is unknown, not refused.
func classifyActivity(err error) (ActivityOutcome, string) {
	switch {
	case err == nil:
		return ActivitySubmitted, ""
	case errors.Is(err, ErrRejected):
		return ActivityRefused, "rejected"
	case errors.Is(err, ErrConflict):
		return ActivityRefused, "conflict"
	case errors.Is(err, ErrUnauthorized):
		return ActivityRefused, "unauthorized"
	case errors.Is(err, ErrForbidden):
		return ActivityRefused, "forbidden"
	case errors.Is(err, ErrNotFound):
		return ActivityRefused, "not-found"
	case errors.Is(err, ErrRateLimited):
		return ActivityRefused, "rate-limited"
	case errors.Is(err, ErrCredentialUnavailable), errors.Is(err, ErrCredentialInvalid), errors.Is(err, ErrCredentialExpired),
		errors.Is(err, ErrCredentialChanged):
		// Custody refused the exchange: nothing was sent to Apple.
		return ActivityRefused, "credential"
	case errors.Is(err, ErrUntrustedReference), errors.Is(err, ErrInvalidInput), errors.Is(err, ErrDeadlineOutOfBounds):
		// The client refused before sending, for example a deadline the
		// process clock places outside Apple's bound.
		return ActivityRefused, "not-sent"
	case errors.Is(err, ErrInvalidResponse):
		return ActivityUnknown, "invalid-response"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return ActivityUnknown, "cancelled"
	default:
		return ActivityUnknown, "upstream"
	}
}
