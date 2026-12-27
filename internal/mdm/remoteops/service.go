// Package remoteops queues token-free Apple MDM remote operations.
package remoteops

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/plist"
)

var (
	ErrInvalid   = errors.New("invalid remote operation")
	ErrForbidden = errors.New("remote operation is not authorised")
	ErrConflict  = errors.New("remote operation conflicts with current state")
	// ErrReleaseHeld and ErrNotAwaitingConfiguration are the closed
	// DeviceConfigured conflicts; both are ErrConflict.
	ErrReleaseHeld              = fmt.Errorf("%w: a DeviceConfigured is already queued, in flight or acknowledged", ErrConflict)
	ErrNotAwaitingConfiguration = fmt.Errorf("%w: the Mac is not waiting in Setup Assistant", ErrConflict)
)

// DeleteUser deletes one named local account on a supervised Mac.
const DeleteUser = "DeleteUser"

type Request struct {
	Command  string `json:"command"`
	UserName string `json:"userName,omitempty"`
}
type Receipt struct {
	EnrolmentID uuid.UUID `json:"enrolmentId"`
	CommandUUID uuid.UUID `json:"commandUuid"`
	Command     string    `json:"command"`
	State       string    `json:"state"`
	RequestedAt time.Time `json:"requestedAt"`
}
type Service struct {
	pool     *pgxpool.Pool
	appender audit.Appender
}

func NewService(pool *pgxpool.Pool, appender audit.Appender) *Service {
	return &Service{pool: pool, appender: appender}
}

// ValidRequest admits only the supported token-free operations. Optional Apple keys
// are deliberately not exposed: Apple supports neither ForceDeletion nor
// DeleteAllUsers for DeleteUser on macOS. UserName is command data, never
// audit data.
// DeviceConfigured is the Owner release of an ADE Mac, or a supervised ADE
// iPhone or iPad, waiting in Setup Assistant (BMC-0133.12).
func ValidRequest(r Request) bool {
	switch r.Command {
	case "RestartDevice", "ShutDownDevice", "EnableRemoteDesktop", "DisableRemoteDesktop", mdmboundary.DeviceConfiguredRequestType, RemoveManagement:
		return r.UserName == ""
	case "UnlockUserAccount", DeleteUser:
		return r.UserName != "" && len(r.UserName) <= 255 && utf8.ValidString(r.UserName) && strings.TrimSpace(r.UserName) == r.UserName && !strings.ContainsFunc(r.UserName, unicode.IsControl)
	default:
		return false
	}
}

// MacOperationRefusal checks persisted target facts and issued profile rights
// for a macOS remote operation. The console uses it to preview the power
// commands; the command producer rechecks it under the target locks.
func MacOperationRefusal(command string, target schema.Target, rights *int64) string {
	if target.OS != "macOS" || target.Channel != "device" || target.Scope != "system" || (target.Enrollment != "device" && target.Enrollment != "supervised") {
		return "This action requires a Mac device enrolment."
	}
	// Apple's pinned schema requires supervision for desktop enable/disable
	// and DeleteUser; Restart/ShutDown/Unlock do not require it.
	if (command == "EnableRemoteDesktop" || command == "DisableRemoteDesktop" || command == DeleteUser) && !target.Supervised {
		return "This action requires supervision."
	}
	right, err := schema.RequiredAccessRight(command, target)
	if err != nil {
		return "The observed device does not support this action."
	}
	if rights == nil || !schema.AllowsAccessRight(*rights, right) {
		return "Issued access rights do not permit this action."
	}
	return ""
}

// Store the authority of the console action, which may differ from
// the command name sent to the device.
func deliveryAuthority(command string, delegated bool) string {
	if delegated {
		return "native_owner"
	}
	switch command {
	case RemoveManagement:
		return "remove-management"
	case mdmboundary.DeviceConfiguredRequestType:
		return "native_owner"
	case "RestartDevice":
		return string(authz.MDMRemoteOperations)
	default:
		return "remote-destructive"
	}
}

func requireBrowserAuthority(ctx context.Context, tx pgx.Tx, actor, sessionID uuid.UUID, now time.Time, command string) error {
	if command == RemoveManagement {
		return requireRemovalAuthority(ctx, tx, actor, sessionID, now)
	}
	if command == mdmboundary.DeviceConfiguredRequestType {
		return auth.RequireNativeAdministrativeSession(ctx, tx, actor, sessionID, now)
	}
	if err := auth.RequireRoutineSessionCapability(ctx, tx, actor, sessionID, now, authz.MDMRemoteOperations); err != nil {
		return err
	}
	switch command {
	case "RestartDevice":
		return nil
	case "ShutDownDevice", "EnableRemoteDesktop", "DisableRemoteDesktop", "UnlockUserAccount", DeleteUser:
		return auth.RequireFreshSessionCapability(ctx, tx, actor, sessionID, now, authz.DeviceDestructive)
	default:
		return auth.ErrSessionUnavailable
	}
}

func (s *Service) Enqueue(ctx context.Context, session auth.Session, enrolment uuid.UUID, r Request, key string) (Receipt, error) {
	if s == nil || s.pool == nil || s.appender == nil || enrolment == uuid.Nil || !ValidRequest(r) || !adminapi.MDMIdempotencyKeyLengthOK(len(key)) || strings.ContainsFunc(key, func(c rune) bool { return c < '!' || c > '~' }) {
		return Receipt{}, ErrInvalid
	}
	removal := r.Command == RemoveManagement
	if removal && session.ReadGrant != nil {
		return Receipt{}, ErrForbidden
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
	digest := auth.OperationDigest(session, "brewmdm.mdm-remote-operations/v1:"+actor.String()+":"+key)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Receipt{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	requireAuthority := func() error {
		var err error
		if session.AgentGrant != nil {
			// The route still requires a full Owner grant. Shutdown and account
			// deletion check the same capabilities as the browser, without a
			// browser ceremony.
			if r.Command == "ShutDownDevice" || r.Command == DeleteUser {
				err = auth.RequireAgentGrant(ctx, tx, session, "", true, authz.MDMRemoteOperations, authz.DeviceDestructive)
			} else {
				err = auth.RequireAgentGrant(ctx, tx, session, "", true)
			}
		} else {
			now, dbErr := store.DatabaseNow(ctx, tx)
			if dbErr != nil {
				return dbErr
			}
			err = requireBrowserAuthority(ctx, tx, actor, sessionID, now, r.Command)
		}
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return err
	}
	if err = requireAuthority(); err != nil {
		return Receipt{}, err
	}
	// Match retirement/profile writers: retain authority before taking any
	// channel/target locks. Re-read database time after the authority-row wait
	// before even resolving the target (including a missing target).
	if err = requireAuthority(); err != nil {
		return Receipt{}, err
	}
	_, scopeErr := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
	if scopeErr != nil && !errors.Is(scopeErr, pgx.ErrNoRows) {
		return Receipt{}, scopeErr
	}
	// Even an absent target read can wait on a relation lock. Recheck
	// authority after that wait before classifying absence as a conflict.
	if err = requireAuthority(); err != nil {
		return Receipt{}, err
	}
	if errors.Is(scopeErr, pgx.ErrNoRows) {
		return Receipt{}, ErrConflict
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.mdm-remote-receipt/v1:"+hex.EncodeToString(digest[:])); err != nil {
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
		if err = requireAuthority(); err != nil {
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
	// Row locks may block longer than the freshness window. Use database time
	// again only after every target/queue-position lock is held.
	if err = requireAuthority(); err != nil {
		return Receipt{}, err
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if err != nil {
		return Receipt{}, err
	}
	wireCommand := r.Command
	if removal {
		status, err := ReadRemoveManagement(ctx, tx, enrolment, "active", target, &rights)
		if err != nil {
			return Receipt{}, err
		}
		if status.Reason != nil {
			return Receipt{}, ErrConflict
		}
		wireCommand = removeProfile
	} else if target.OS == "iOS" {
		reason, err := MobilePowerRefusal(ctx, tx, enrolment, r.Command, target, &rights)
		if err != nil {
			return Receipt{}, err
		}
		if reason != "" {
			return Receipt{}, ErrInvalid
		}
	} else if MacOperationRefusal(r.Command, target, &rights) != "" {
		return Receipt{}, ErrInvalid
	}
	if r.Command == mdmboundary.DeviceConfiguredRequestType {
		// Apple's schema already requires ADE for DeviceConfigured; keep the
		// refusal explicit so a metadata change cannot widen it.
		if !target.ADE {
			return Receipt{}, ErrInvalid
		}
		generation, _, migrationErr := mdmboundary.CurrentMigrationRelease(ctx, tx, enrolment)
		if migrationErr != nil {
			return Receipt{}, migrationErr
		}
		if generation != uuid.Nil {
			return Receipt{}, ErrReleaseHeld
		}
		// The enrolment row is locked above, so the TokenUpdate producer
		// cannot queue a release between this read and the insert. A
		// queued, in-flight or acknowledged release makes this one redundant;
		// a parked or failed one does not.
		existing, queueErr := mdmboundary.ReadDeviceConfiguredQueue(ctx, tx, enrolment)
		if queueErr != nil {
			return Receipt{}, queueErr
		}
		if existing.Held {
			return Receipt{}, ErrReleaseHeld
		}
		// Release only a device whose latest signed TokenUpdate reported it is
		// waiting in Setup Assistant; one that finished setup has nothing to
		// release.
		setup, setupErr := mdmboundary.ReadSetupAssistantState(ctx, tx, enrolment)
		if setupErr != nil {
			return Receipt{}, setupErr
		}
		if !setup.Observed || !setup.AwaitingConfiguration {
			return Receipt{}, ErrNotAwaitingConfiguration
		}
	}
	fields := map[string]any{"RequestType": wireCommand}
	if removal {
		fields["Identifier"] = enrol.ProfileIdentifier
	}
	if r.Command == "UnlockUserAccount" || r.Command == DeleteUser {
		if err = schema.ValidateKey(schema.FamilyCommand, r.Command, "UserName", target); err != nil {
			return Receipt{}, ErrInvalid
		}
		fields["UserName"] = r.UserName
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
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at,agent_use_id,created_at,requested_by_user_id,request_authority) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, commandID, commandUUID.String(), wireCommand, raw, now.Add(mdmcommand.DefaultCommandTTL), session.AgentUseID(), now, actor, deliveryAuthority(r.Command, session.AgentGrant != nil)); err != nil {
		return Receipt{}, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT $1,$2,$3,COALESCE(MAX(queue_position),0)+1,'queued' FROM mdm_enrolment_queue WHERE enrolment_id=$2`, uuid.New(), enrolment, commandID); err != nil {
		return Receipt{}, err
	}
	var entry audit.Entry
	if removal {
		entry, err = audit.NewMDMProfileRemovalRequested(actor.String(), enrolment.String(), enrol.ProfileIdentifier, commandUUID.String(), now)
	} else {
		entry, err = audit.NewMDMRemoteOperationRequested(actor, enrolment, commandUUID, r.Command, now)
	}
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
