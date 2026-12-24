package inventory

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmplatform "github.com/m7kni/brewmdm-control-plane/internal/mdm/platform"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

var (
	ErrInvalidRequest = errors.New("invalid MDM inventory request")
	ErrForbidden      = errors.New("MDM inventory request forbidden")
	ErrNotFound       = errors.New("MDM inventory enrolment not found")
)

type scopedInventoryReadFailure struct{ cause error }

func (e scopedInventoryReadFailure) Error() string   { return ErrInvalidRequest.Error() }
func (e scopedInventoryReadFailure) Unwrap() []error { return []error{ErrInvalidRequest, e.cause} }

const commandTTL = 7 * 24 * time.Hour

// RefreshInventory requests the fixed set of eligible native inventory reads.
// It is an API request type, never an MDM wire command.
const RefreshInventory = "RefreshInventory"

// QueryTypes lists the supported named inventory reads, with DeviceInformation
// first because its delivery is the receipt for a refresh.
func QueryTypes() []string {
	return []string{"DeviceInformation", "SecurityInfo", "ProfileList", "CertificateList", "InstalledApplicationList", "UserList"}
}

type Delivery struct {
	CommandUUID string    `json:"commandUuid"`
	RequestType string    `json:"requestType"`
	ExpiresAt   time.Time `json:"expiresAt"`
}

type Service struct{ pool *pgxpool.Pool }

func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool} }

// Enqueue rechecks live browser authority, target legality and the immutable
// profile-issued rights kind and mask in the same transaction as queue insertion.
// For RefreshInventory, the receipt identifies the DeviceInformation query;
// other supported reads are queued or coalesced in that same transaction.
func (service *Service) Enqueue(ctx context.Context, session auth.Session, enrolmentID, requestType string) (Delivery, error) {
	if service == nil || service.pool == nil || !canonicalUUID(enrolmentID) {
		return Delivery{}, ErrInvalidRequest
	}
	refresh := requestType == RefreshInventory
	if !refresh && !slices.Contains(QueryTypes(), requestType) {
		return Delivery{}, ErrInvalidRequest
	}
	enrolment, _ := canonicalid.Read(enrolmentID)
	var result Delivery
	err := storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if err := requireCreate(ctx, tx, session); err != nil {
			return err
		}
		var useID *uuid.UUID
		if session.AgentGrant != nil {
			useID = &session.AgentGrant.UseID
		}
		var err error
		if refresh {
			result, err = enqueueRefresh(ctx, tx, enrolment, useID, session.UserID)
			return err
		}
		result, err = enqueueTx(ctx, tx, enrolment, requestType, useID, session.UserID, false)
		return err
	})
	return result, err
}

// RequestInstalledApplicationsTx queues one InstalledApplicationList query in the
// caller's transaction, unless one is already queued or sent (false). It is for a
// caller that has no browser session or agent grant and proved its own authority
// to ask: a Mac's self-service request or a current standing catalogue assignment
// needing fresh evidence. The query itself changes nothing on the Mac. The caller
// locked the target scope first; target legality and the issued access-right mask
// are rechecked here as for any query.
func (service *Service) RequestInstalledApplicationsTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment uuid.UUID) (bool, error) {
	return service.requestInstalledApplicationsTx(ctx, tx, scope, enrolment, nil, "")
}

// RequestInstalledApplicationsForActorTx preserves the caller's authority and
// agent use when the inventory request must share an existing target transaction.
func (service *Service) RequestInstalledApplicationsForActorTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, session auth.Session, enrolment uuid.UUID) (bool, error) {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return false, ErrInvalidRequest
	}
	if err := requireCreate(ctx, tx, session); err != nil {
		return false, err
	}
	var use *uuid.UUID
	if session.AgentGrant != nil {
		use = &session.AgentGrant.UseID
	}
	return service.requestInstalledApplicationsTx(ctx, tx, scope, enrolment, use, session.UserID)
}

func (service *Service) requestInstalledApplicationsTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment uuid.UUID, use *uuid.UUID, user string) (bool, error) {
	if service == nil || enrolment == uuid.Nil || scope.Require(tx, []uuid.UUID{enrolment}) != nil {
		return false, ErrInvalidRequest
	}
	var open bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolment_queue queue JOIN mdm_commands command ON command.id = queue.command_id
 WHERE queue.enrolment_id = $1 AND command.request_type = 'InstalledApplicationList' AND queue.state IN ('queued', 'in_flight'))`, enrolment).Scan(&open); err != nil || open {
		return false, err
	}
	_, err := enqueueTx(ctx, tx, enrolment, "InstalledApplicationList", use, user, true)
	return err == nil, err
}

// enqueueTx rechecks target legality and the issued rights, then inserts one
// query. The caller locked the target scope and checked the requester.
func enqueueTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, requestType string, useID *uuid.UUID, user string, keepTargetLocks bool) (Delivery, error) {
	var rights IssuedRights
	query := `SELECT r.rights_kind,r.rights_mask FROM mdm_enrolments e
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id
 WHERE e.id=$1 AND e.enabled AND NOT e.checked_out`
	// A verified scope already fences target writers. Upgrading the enrolment
	// lock after group authority would conflict with membership FKs.
	if !keepTargetLocks {
		query += ` FOR UPDATE OF e,d`
	}
	err := tx.QueryRow(ctx, query, enrolment).Scan(&rights.Kind, &rights.Mask)
	if errors.Is(err, pgx.ErrNoRows) {
		return Delivery{}, ErrNotFound
	}
	if err != nil {
		if keepTargetLocks {
			return Delivery{}, scopedInventoryReadFailure{err}
		}
		return Delivery{}, ErrInvalidRequest
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if err != nil {
		if keepTargetLocks {
			return Delivery{}, scopedInventoryReadFailure{err}
		}
		return Delivery{}, ErrInvalidRequest
	}
	if err := rights.eligible(requestType, target, false); err != nil {
		return Delivery{}, err
	}
	return insertQuery(ctx, tx, enrolment, requestType, target, *rights.Mask, useID, user)
}

// IssuedRights distinguishes fixed User Enrollment authority from a declared
// mask, including a declared mask with no bits. A missing row grants nothing.
type IssuedRights struct {
	Kind string
	Mask *int64
}

// RefreshQueryEligibility drives both the console and the locked refresh.
func (rights IssuedRights) RefreshQueryEligibility(requestType string, target mdmschema.Target) error {
	return rights.eligible(requestType, target, true)
}

func (rights IssuedRights) eligible(requestType string, target mdmschema.Target, refresh bool) error {
	if refresh && (!mdmplatform.Known(target.Platform) || target.Channel != "device") {
		return ErrInvalidRequest
	}
	right, err := mdmschema.RequiredAccessRight(requestType, target)
	if err != nil {
		return ErrInvalidRequest
	}
	if rights.Mask == nil {
		return ErrForbidden
	}
	switch rights.Kind {
	case "fixed-user-enrollment":
		// Apple permits these reads. Their projections filter keys against
		// the User Enrollment tables. The stored zero grants no network bits.
		if *rights.Mask != 0 || target.Enrollment != "user" || target.Channel != "device" || target.SharedIPad || target.ADE ||
			(target.Platform != "ios" && target.Platform != "macos") ||
			(requestType != "DeviceInformation" && requestType != "SecurityInfo") {
			return ErrForbidden
		}
		return nil
	case "declared-mask":
		// Apply the profile's actual bits below.
	default:
		return ErrForbidden
	}
	if refresh && requestType == "DeviceInformation" {
		// Apple marks the root command as Special Case. The ordinary device
		// information fields requested here need the device information bit.
		right = "AllowQueryDeviceInformation"
	}
	if !mdmschema.AllowsAccessRight(*rights.Mask, right) {
		return ErrForbidden
	}
	return nil
}

func enqueueRefresh(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, useID *uuid.UUID, user string) (Delivery, error) {
	var rights IssuedRights
	err := tx.QueryRow(ctx, `SELECT rights.rights_kind,rights.rights_mask FROM mdm_enrolments e
 JOIN mdm_issued_access_rights rights ON rights.enrolment_id=e.id
 WHERE e.id=$1 AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL
 AND NOT EXISTS (SELECT 1 FROM mdm_retirement_enrolments retired WHERE retired.enrolment_id=e.id AND NOT EXISTS(SELECT 1 FROM mdm_device_channel_reinstatements reinstated WHERE reinstated.retirement_id=retired.retirement_id))`, enrolment).Scan(&rights.Kind, &rights.Mask)
	if errors.Is(err, pgx.ErrNoRows) {
		return Delivery{}, ErrNotFound
	}
	if err != nil {
		return Delivery{}, err
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if err != nil {
		return Delivery{}, err
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return Delivery{}, err
	}
	var receipt Delivery
	for _, requestType := range QueryTypes() {
		if err := rights.RefreshQueryEligibility(requestType, target); err != nil {
			if requestType == "DeviceInformation" {
				return Delivery{}, err
			}
			continue
		}
		// Under the target lock, coalesce only queries still eligible for
		// delivery. Leave expired rows for the sweeper and wake only on insert.
		delivery := Delivery{RequestType: requestType}
		err := tx.QueryRow(ctx, `SELECT c.command_uuid,c.expires_at
 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND c.request_type=$2 AND q.state IN ('queued','in_flight') AND c.expires_at>$3
 ORDER BY q.queue_position LIMIT 1`, enrolment, requestType, now).Scan(&delivery.CommandUUID, &delivery.ExpiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			delivery, err = insertQuery(ctx, tx, enrolment, requestType, target, *rights.Mask, useID, user)
		}
		if err != nil {
			return Delivery{}, err
		}
		if requestType == "DeviceInformation" {
			delivery.ExpiresAt = delivery.ExpiresAt.UTC()
			receipt = delivery
		}
	}
	return receipt, nil
}

// RequestUserListAfterUserCommandTx queues a UserList after an acknowledged
// DeleteUser or LogOutUser. Sign-out refreshes only a current Shared iPad.
// This runs in the authenticated command-result transaction and rechecks target
// eligibility and issued rights. A live, queued read is reused; one already
// sent may predate the deletion or sign-out and is not reused.
func RequestUserListAfterUserCommandTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, sharedIPadOnly bool) error {
	var rights IssuedRights
	err := tx.QueryRow(ctx, `SELECT rights.rights_kind,rights.rights_mask FROM mdm_enrolments e
 JOIN mdm_issued_access_rights rights ON rights.enrolment_id=e.id
 WHERE e.id=$1 AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL
 AND NOT EXISTS (SELECT 1 FROM mdm_retirement_enrolments retired WHERE retired.enrolment_id=e.id)`, enrolment).Scan(&rights.Kind, &rights.Mask)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if err != nil {
		return err
	}
	if (sharedIPadOnly && !target.SharedIPad) || rights.RefreshQueryEligibility("UserList", target) != nil {
		return nil
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	var queued bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND c.request_type='UserList' AND q.state='queued' AND c.expires_at>$2)`, enrolment, now).Scan(&queued); err != nil {
		return err
	}
	if queued {
		return nil
	}
	_, err = insertQuery(ctx, tx, enrolment, "UserList", target, *rights.Mask, nil, "")
	return err
}

func insertQuery(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, requestType string, target mdmschema.Target, rights int64, useID *uuid.UUID, user string) (Delivery, error) {
	commandID, queueID, commandUUID := uuid.New(), uuid.New(), uuid.NewString()
	raw, err := queryCommand(commandUUID, requestType, target, rights)
	if err != nil {
		return Delivery{}, ErrInvalidRequest
	}
	var position int64
	if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(queue_position),0)+1 FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrolment).Scan(&position); err != nil {
		return Delivery{}, err
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return Delivery{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at,agent_use_id,requested_by_user_id,request_authority) VALUES($1,$2,$3,$4,$5,$6,NULLIF($7::text,'')::uuid,CASE WHEN $7<>'' THEN $8::text END)`, commandID, commandUUID, requestType, raw, now.Add(commandTTL), useID, user, authz.OperationsCreate); err != nil {
		return Delivery{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,$4,'queued')`, queueID, enrolment, commandID, position); err != nil {
		return Delivery{}, err
	}
	return Delivery{CommandUUID: commandUUID, RequestType: requestType, ExpiresAt: now.Add(commandTTL).UTC()}, nil
}

// ProjectForEnrolment reads support context through the authenticated command
// transaction. Device-supplied platform assertions are never a support witness.
func ProjectForEnrolment(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID, requestType string, raw []byte) ([]Fact, error) {
	if requestType != "SecurityInfo" && requestType != "DeviceInformation" && requestType != "InstalledApplicationList" && requestType != "UserList" {
		return Project(requestType, raw)
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolmentID)
	if err != nil {
		return nil, err
	}
	facts, err := ProjectForTarget(requestType, raw, target)
	if err != nil || requestType != "DeviceInformation" {
		return facts, err
	}
	// Apple marks DeviceInformation Special Case. Apply the issued key rights
	// to unsolicited values too, including on a Mac with no network right.
	var rights int64
	if err := tx.QueryRow(ctx, `SELECT rights_mask FROM mdm_issued_access_rights WHERE enrolment_id=$1`, enrolmentID).Scan(&rights); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	return filterIssuedInformationRights(facts, rights), nil
}

func queryCommand(commandUUID, requestType string, target mdmschema.Target, rights int64) ([]byte, error) {
	if !canonicalUUID(commandUUID) {
		return nil, ErrInvalidRequest
	}
	command := map[string]any{"RequestType": requestType}
	if requestType == "InstalledApplicationList" {
		command = installedApplicationListCommand(target)
	}
	if requestType == "DeviceInformation" {
		queries, err := deviceInformationQueries(target, rights)
		if err != nil {
			return nil, err
		}
		command["Queries"] = queries
	}
	return plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": command})
}

func canonicalUUID(value string) bool { return canonicalid.Valid(value) }
func requireCreate(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	if session.AgentGrant != nil {
		err := auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, true)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return err
	}
	user, userErr := canonicalid.Read(session.UserID)
	sid, sidErr := canonicalid.Read(session.ID)
	if session.Scope != authz.GeneralSession || userErr != nil || sidErr != nil {
		return ErrForbidden
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return fmt.Errorf("inventory authority unavailable: %w", err)
	}
	if err := auth.RequireRoutineSessionCapability(ctx, tx, user, sid, now, authz.OperationsCreate); err != nil {
		return ErrForbidden
	}
	return nil
}
