// Package schedule owns one-off UTC operation window intents.
package schedule

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/campaign"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/maintenancewindow"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/scheduledb"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	"github.com/m7kni/brewmdm-control-plane/internal/vettedcommand"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

var (
	ErrForbidden   = errors.New("operation schedule authority is unavailable")
	ErrInvalid     = errors.New("operation schedule input is invalid")
	ErrNotFound    = errors.New("operation schedule is unavailable")
	ErrConflict    = errors.New("operation schedule conflicts")
	ErrUnavailable = errors.New("operation schedule service is unavailable")
)

// SavedCheckMaterializer is the narrow extension point for saved checks at an
// existing operation schedule's due event. It does not own a timer or alter
// the operation schedule's mutation targets. Preparation writes nothing;
// the returned function persists the prepared checks in the same transaction.
type SavedCheckMaterializer interface {
	PrepareScheduleInTx(context.Context, pgx.Tx, time.Time, string, string) (func() ([]vettedcommand.Run, error), error)
}

// MaintenanceWindowGate is the subject-neutral admission seam for scheduled
// operations. The maintenance-window service owns scope and timezone policy;
// this service owns the durable deferral on the operation schedule.
type MaintenanceWindowGate interface {
	EvaluateSubjectsInTx(context.Context, pgx.Tx, time.Time, []string) (maintenancewindow.SubjectDecision, error)
}

type TargetLimitError struct {
	Count, Maximum uint64
}

func (problem TargetLimitError) Error() string        { return "operation schedule target limit exceeded" }
func (problem TargetLimitError) Is(target error) bool { return target == ErrConflict }

type Limits struct {
	PageItems, CursorUTF8Bytes, ResponseBytes                uint64
	MaximumTargets, MaximumLeadSeconds, MaximumWindowSeconds uint64
}

type Service struct {
	pool        *pgxpool.Pool
	commands    *command.Store
	campaigns   *campaign.Store
	groups      *groups.Service
	limits      Limits
	appender    audit.Appender
	savedChecks SavedCheckMaterializer
	windowGate  MaintenanceWindowGate
}

func (service *Service) SetMaintenanceWindowGate(gate MaintenanceWindowGate) error {
	if service == nil || gate == nil {
		return ErrInvalid
	}
	service.windowGate = gate
	return nil
}

func NewService(pool *pgxpool.Pool, commands *command.Store, groupService *groups.Service, limits Limits, appender audit.Appender) (*Service, error) {
	if pool == nil || commands == nil || groupService == nil || appender == nil || !limits.valid() {
		return nil, ErrInvalid
	}
	return &Service{pool: pool, commands: commands, campaigns: campaign.NewStore(pool, commands), groups: groupService, limits: limits, appender: appender}, nil
}

// SetSavedCheckMaterializer is called once during composition. Keeping this
// optional preserves existing operation-schedule behavior until that wiring is
// present, without creating another scheduler.
func (service *Service) SetSavedCheckMaterializer(materializer SavedCheckMaterializer) error {
	if service == nil || materializer == nil {
		return ErrInvalid
	}
	service.savedChecks = materializer
	return nil
}

func (limits Limits) valid() bool {
	for _, value := range []uint64{limits.PageItems, limits.CursorUTF8Bytes, limits.ResponseBytes, limits.MaximumTargets, limits.MaximumLeadSeconds, limits.MaximumWindowSeconds} {
		if value == 0 || value >= uint64(math.MaxInt64) {
			return false
		}
	}
	maximumDurationSeconds := uint64(math.MaxInt64 / int64(time.Second))
	return limits.MaximumLeadSeconds <= maximumDurationSeconds && limits.MaximumWindowSeconds <= maximumDurationSeconds
}

type TargetSelector struct {
	EndpointIDs   []string `json:"endpointIds,omitempty"`
	GroupID       string   `json:"groupId,omitempty"`
	GroupRevision uint64   `json:"groupRevision,omitempty"`
}

type CreateInput struct {
	Session             auth.Session
	Operation           protocol.HomebrewPolicyOperationV1
	Target              protocol.HomebrewPackageReferenceV1
	CaskUpgradePolicy   *protocol.HomebrewCaskUpgradePolicyV1
	Selector            TargetSelector
	NotBefore, NotAfter time.Time
	IdempotencyKey      string
}

type GroupProvenance struct {
	GroupID          string `json:"groupId"`
	Revision         uint64 `json:"revision"`
	Name             string `json:"name"`
	MembershipDigest string `json:"membershipDigest"`
	// Skipped is the group members this action left out.
	Skipped []targetplatform.Skipped `json:"skippedTargets,omitempty"`
}

type Schedule struct {
	ID                   string                                `json:"id"`
	CreatorUserID        string                                `json:"creatorUserId"`
	Operation            string                                `json:"operation"`
	PackageKind          string                                `json:"packageKind"`
	PackageIdentity      string                                `json:"packageIdentity"`
	CaskUpgradePolicy    *protocol.HomebrewCaskUpgradePolicyV1 `json:"caskUpgradePolicy,omitempty"`
	EndpointIDs          []string                              `json:"endpointIds"`
	Group                *GroupProvenance                      `json:"group,omitempty"`
	NotBefore            time.Time                             `json:"notBefore"`
	NotAfter             time.Time                             `json:"notAfter"`
	State                string                                `json:"state"`
	OperationID          *string                               `json:"operationId"`
	CampaignID           *string                               `json:"campaignId"`
	TerminalReason       *string                               `json:"terminalReason"`
	CreatedAt            time.Time                             `json:"createdAt"`
	TerminalAt           *time.Time                            `json:"terminalAt"`
	DeferredByWindowID   *string                               `json:"deferredByWindowId,omitempty"`
	DeferredByWindowName *string                               `json:"deferredByWindowName,omitempty"`
	DeferredUntil        *time.Time                            `json:"deferredUntil,omitempty"`
	DeferralReason       *string                               `json:"deferralReason,omitempty"`
	Replayed             bool                                  `json:"replayed"`
}

type ScheduleSummary struct {
	ID                   string                                `json:"id"`
	CreatorUserID        string                                `json:"creatorUserId"`
	Operation            string                                `json:"operation"`
	PackageKind          string                                `json:"packageKind"`
	PackageIdentity      string                                `json:"packageIdentity"`
	CaskUpgradePolicy    *protocol.HomebrewCaskUpgradePolicyV1 `json:"caskUpgradePolicy,omitempty"`
	TargetCount          uint64                                `json:"targetCount"`
	Group                *GroupProvenance                      `json:"group,omitempty"`
	NotBefore            time.Time                             `json:"notBefore"`
	NotAfter             time.Time                             `json:"notAfter"`
	State                string                                `json:"state"`
	OperationID          *string                               `json:"operationId"`
	CampaignID           *string                               `json:"campaignId"`
	TerminalReason       *string                               `json:"terminalReason"`
	CreatedAt            time.Time                             `json:"createdAt"`
	TerminalAt           *time.Time                            `json:"terminalAt"`
	DeferredByWindowID   *string                               `json:"deferredByWindowId,omitempty"`
	DeferredByWindowName *string                               `json:"deferredByWindowName,omitempty"`
	DeferredUntil        *time.Time                            `json:"deferredUntil,omitempty"`
	DeferralReason       *string                               `json:"deferralReason,omitempty"`
}

type ListSort string

const (
	ListSortNotBefore       ListSort = "notBefore"
	ListSortCreatedAt       ListSort = "createdAt"
	ListSortPackageIdentity ListSort = "packageIdentity"
	ListSortState           ListSort = "state"
)

type SortDirection string

const (
	SortAscending  SortDirection = "asc"
	SortDescending SortDirection = "desc"
)

type ListInput struct {
	Session   auth.Session
	Search    string
	State     string
	Sort      ListSort
	Direction SortDirection
	Cursor    string
}

type Page struct {
	Items      []ScheduleSummary `json:"items"`
	NextCursor *string           `json:"nextCursor"`
}

func (service *Service) Create(ctx context.Context, input CreateInput) (Schedule, error) {
	if service == nil || ctx == nil || !service.validCreate(input) {
		return Schedule{}, ErrInvalid
	}
	selector, err := canonicalSelector(input.Selector, service.limits.MaximumTargets)
	if err != nil {
		return Schedule{}, err
	}
	input.Selector = selector
	userID, sessionID, err := canonicalSession(input.Session)
	if err != nil {
		return Schedule{}, ErrForbidden
	}
	agent := scheduleAgent(input.Session)
	var result Schedule
	err = storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return ErrUnavailable
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireSession(ctx, tx, agent, userID, sessionID, now, authz.OperationsCreate); err != nil {
			return err
		}
		notBefore, notAfter := input.NotBefore.UTC(), input.NotAfter.UTC()
		idempotency := sha256.Sum256([]byte("brewmdm.operation-schedule.idempotency/v1\x00" + input.IdempotencyKey))
		fingerprint := scheduleFingerprint(input)
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(encode($1::bytea,'hex'),0))`, idempotency[:]); err != nil {
			return ErrUnavailable
		}
		var existing uuid.UUID
		var prior []byte
		err = tx.QueryRow(ctx, `SELECT request_fingerprint,schedule_id FROM operation_schedule_create_receipts WHERE idempotency_digest=$1`, idempotency[:]).Scan(&prior, &existing)
		if err == nil {
			if !bytes.Equal(prior, fingerprint[:]) {
				return ErrConflict
			}
			project, err := requireStoredScheduleScope(ctx, tx, agent, userID, sessionID, now, existing, auth.OperationFor("operation-schedules.create", authz.OperationsCreate))
			if err != nil {
				return err
			}
			result, err = loadScheduleForView(ctx, tx, existing, project)
			if err == nil {
				result.Replayed = true
			}
			return err
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		maximumLead := time.Duration(service.limits.MaximumLeadSeconds) * time.Second     // #nosec G115 -- NewService rejects duration overflow.
		maximumWindow := time.Duration(service.limits.MaximumWindowSeconds) * time.Second // #nosec G115 -- NewService rejects duration overflow.
		if notBefore.Before(now) || notBefore.Sub(now) > maximumLead || notAfter.Sub(notBefore) > maximumWindow {
			return ErrInvalid
		}
		ids, provenance, err := service.resolveTargets(ctx, tx, input.Selector)
		if err != nil {
			return err
		}
		if provenance != nil {
			// A group's Linux members are left out; the rest carry on.
			if ids, err = targetplatform.DropLinux(ctx, tx, ids); errors.Is(err, targetplatform.ErrLinux) {
				return fmt.Errorf("%w: %w", ErrConflict, err)
			} else if err != nil {
				return ErrUnavailable
			}
		}
		endpoints, err := endpointUUIDs(ids)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireScheduleCreateTargetScope(ctx, tx, agent, userID, sessionID, now, provenance, endpoints); err != nil {
			return err
		}
		if err := targetplatform.RequireNoLinux(ctx, tx, endpoints); errors.Is(err, targetplatform.ErrLinux) {
			return fmt.Errorf("%w: %w", ErrConflict, err)
		} else if err != nil {
			return ErrUnavailable
		}
		if err := command.RequireInstallAuthority(ctx, tx, agent, userID, sessionID, now, input.Operation, input.Target, endpoints); errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		} else if err != nil {
			return ErrUnavailable
		}
		scheduleID := uuid.New()
		if err := scheduledb.New(tx).InsertOperationSchedule(ctx, scheduledb.InsertOperationScheduleParams{
			ID: pgtype.UUID{Bytes: scheduleID, Valid: true}, CreatorUserID: pgtype.UUID{Bytes: userID, Valid: true},
			CommandKind: "homebrew-" + string(input.Operation), PackageKind: string(input.Target.Kind), PackageIdentity: input.Target.Identity,
			CaskUpgradePolicy: schedulePolicyText(input.CaskUpgradePolicy), NotBefore: pgtype.Timestamptz{Time: notBefore, Valid: true},
			NotAfter: pgtype.Timestamptz{Time: notAfter, Valid: true}, CreatedAt: pgtype.Timestamptz{Time: now, Valid: true},
		}); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO operation_schedule_targets(schedule_id,endpoint_id) SELECT $1,unnest($2::uuid[])`, scheduleID, endpoints); err != nil {
			return ErrUnavailable
		}
		if provenance != nil {
			digest, err := decodeDigest(provenance.MembershipDigest)
			if err != nil {
				return ErrInvalid
			}
			if _, err := tx.Exec(ctx, `INSERT INTO operation_schedule_group_provenance(schedule_id,group_id,revision,name_snapshot,membership_digest) VALUES($1,$2,$3,$4,$5)`, scheduleID, provenance.GroupID, provenance.Revision, provenance.Name, digest); err != nil {
				return ErrUnavailable
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO operation_schedule_create_receipts(idempotency_digest,request_fingerprint,schedule_id,created_at) VALUES($1,$2,$3,$4)`, idempotency[:], fingerprint[:], scheduleID, now); err != nil {
			return ErrUnavailable
		}
		entry, err := audit.NewOperationScheduleCreated(userID.String(), scheduleID.String(), now)
		if err != nil || service.appender.Append(ctx, tx, entry) != nil {
			return ErrUnavailable
		}
		if err := auth.RecordAgentResource(ctx, tx, scheduleID.String()); err != nil {
			return ErrUnavailable
		}
		result, err = loadSchedule(ctx, tx, scheduleID)
		return err
	})
	if err != nil {
		return Schedule{}, err
	}
	return result, nil
}

func (service *Service) validCreate(input CreateInput) bool {
	if input.Session.UserID == "" || (input.Session.ID == "" && input.Session.AgentGrant == nil) || !service.validIdempotencyKey(input.IdempotencyKey) || input.NotBefore.IsZero() || input.NotAfter.IsZero() || !isUTC(input.NotBefore) || !isUTC(input.NotAfter) || !input.NotBefore.Before(input.NotAfter) {
		return false
	}
	request := protocol.NewOperationRequestV1()
	request.OperationID = uuid.NewString()
	request.Operation = input.Operation
	request.Target = input.Target
	request.CaskUpgradePolicy = input.CaskUpgradePolicy
	request.TargetSnapshotDigest = base64.RawURLEncoding.EncodeToString(make([]byte, sha256.Size))
	creator := uuid.NewString()
	request.Creator = protocol.OperationRequestCreatorV1{Kind: "console-user", UserID: &creator}
	_, err := protocol.BuildOperationBytesV1(request)
	return err == nil
}

func (service *Service) validIdempotencyKey(value string) bool {
	return value != "" && utf8.ValidString(value) && !strings.ContainsRune(value, '\x00') && uint64(len(value)) <= service.limits.CursorUTF8Bytes
}

func endpointUUIDs(values []string) ([]uuid.UUID, error) {
	ids := make([]uuid.UUID, 0, len(values))
	for _, value := range values {
		id, err := canonicalid.ParseOr(value, ErrUnavailable)
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func isUTC(value time.Time) bool {
	_, offset := value.Zone()
	return offset == 0
}

func (service *Service) resolveTargets(ctx context.Context, tx pgx.Tx, selector TargetSelector) ([]string, *GroupProvenance, error) {
	groupSelected := selector.GroupID != "" || selector.GroupRevision != 0
	if groupSelected == (len(selector.EndpointIDs) > 0) {
		return nil, nil, ErrInvalid
	}
	if groupSelected {
		frozen, err := service.groups.ResolveRevisionTx(ctx, tx, selector.GroupID, selector.GroupRevision)
		if err != nil {
			if errors.Is(err, groups.ErrNotFound) || errors.Is(err, groups.ErrInvalid) {
				return nil, nil, ErrConflict
			}
			return nil, nil, ErrUnavailable
		}
		if len(frozen.EndpointIDs) == 0 {
			return nil, nil, ErrConflict
		}
		if uint64(len(frozen.EndpointIDs)) > service.limits.MaximumTargets {
			return nil, nil, TargetLimitError{Count: uint64(len(frozen.EndpointIDs)), Maximum: service.limits.MaximumTargets}
		}
		return frozen.EndpointIDs, &GroupProvenance{GroupID: frozen.GroupID, Revision: frozen.Revision, Name: frozen.Name, MembershipDigest: frozen.MembershipDigest}, nil
	}
	ids, err := canonicalIDs(selector.EndpointIDs, service.limits.MaximumTargets)
	if err != nil {
		return nil, nil, err
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM managed_endpoints WHERE id=ANY($1::uuid[]) AND status='active'`, ids).Scan(&count); err != nil {
		return nil, nil, ErrUnavailable
	}
	if count != len(ids) {
		return nil, nil, ErrConflict
	}
	return ids, nil, nil
}

func (service *Service) Cancel(ctx context.Context, session auth.Session, scheduleID, idempotencyKey string) (Schedule, error) {
	if service == nil || ctx == nil || !service.validIdempotencyKey(idempotencyKey) {
		return Schedule{}, ErrInvalid
	}
	userID, sessionID, err := canonicalSession(session)
	if err != nil {
		return Schedule{}, ErrForbidden
	}
	agent := scheduleAgent(session)
	parsed, err := canonicalUUID(scheduleID)
	if err != nil {
		return Schedule{}, ErrNotFound
	}
	var result Schedule
	err = storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return ErrUnavailable
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := requireSession(ctx, tx, agent, userID, sessionID, now, authz.OperationsCancel); err != nil {
			return err
		}
		idem := sha256.Sum256([]byte("brewmdm.operation-schedule.cancel/v1\x00" + idempotencyKey))
		fp := sha256.Sum256([]byte("brewmdm.operation-schedule.cancel-request/v1\x00" + scheduleID))
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(encode($1::bytea,'hex'),0))`, idem[:]); err != nil {
			return ErrUnavailable
		}
		var prior []byte
		var at time.Time
		err = tx.QueryRow(ctx, `SELECT request_fingerprint,cancelled_at FROM operation_schedule_cancel_receipts WHERE idempotency_digest=$1`, idem[:]).Scan(&prior, &at)
		if err == nil {
			if !bytes.Equal(prior, fp[:]) {
				return ErrConflict
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		replayed := err == nil
		project, err := requireStoredScheduleScope(ctx, tx, agent, userID, sessionID, now, parsed, auth.OperationFor("operation-schedules.cancel", authz.OperationsCancel))
		if err != nil {
			return err
		}
		if replayed {
			result, err = loadScheduleForView(ctx, tx, parsed, project)
			result.Replayed = err == nil
			return err
		}
		var state string
		if err := tx.QueryRow(ctx, `SELECT state FROM operation_schedules WHERE id=$1 FOR UPDATE`, parsed).Scan(&state); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return ErrUnavailable
		}
		if state != "pending" {
			return ErrConflict
		}
		reason := "cancelled"
		if _, err := tx.Exec(ctx, `UPDATE operation_schedules SET state='cancelled',terminal_reason=$2,terminal_at=$3 WHERE id=$1`, parsed, reason, now); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO operation_schedule_cancel_receipts(idempotency_digest,request_fingerprint,schedule_id,cancelled_at)VALUES($1,$2,$3,$4)`, idem[:], fp[:], parsed, now); err != nil {
			return ErrUnavailable
		}
		entry, err := audit.NewOperationScheduleCancelled(userID.String(), parsed.String(), now)
		if err != nil || service.appender.Append(ctx, tx, entry) != nil {
			return ErrUnavailable
		}
		if err := auth.RecordAgentResource(ctx, tx, parsed.String()); err != nil {
			return ErrUnavailable
		}
		result, err = loadScheduleForView(ctx, tx, parsed, project)
		return err
	})
	if err != nil {
		return Schedule{}, err
	}
	return result, nil
}

func (service *Service) RunNextDue(ctx context.Context) (bool, error) {
	if service == nil || ctx == nil {
		return false, ErrInvalid
	}
	// Scan only schedules due at the start of this poll. A deferral advances
	// a local cursor, never the stored window. End each transaction before
	// taking another schedule lock, including after late tap checks.
	var cursor scheduledb.LockNextDueOperationScheduleParams
	var deferredErr error
	for {
		worked, reason, err := service.runDueAfter(ctx, &cursor)
		if err != nil {
			return false, err
		}
		if reason == "" {
			return worked, deferredErr
		}
		// A recovered storage fault must still reach the supervisor, even
		// when an unrelated schedule can commit in its own transaction.
		if reason == obs.DeliveryDeferredUnavailable {
			deferredErr = ErrUnavailable
		}
	}
}

func (service *Service) runDueAfter(ctx context.Context, cursor *scheduledb.LockNextDueOperationScheduleParams) (bool, obs.DeliveryDeferralReason, error) {
	worked := false
	var deferred obs.DeliveryDeferralReason
	err := storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return errors.Join(ErrUnavailable, err)
		}
		if !cursor.Now.Valid {
			cursor.Now = pgtype.Timestamptz{Time: now, Valid: true}
		}
		// The supervisor needs the underlying database error to distinguish
		// a demoted primary from a hard failure. Even an empty poll locks rows.
		next, err := scheduledb.New(tx).LockNextDueOperationSchedule(ctx, *cursor)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return errors.Join(ErrUnavailable, err)
		}
		if !next.ID.Valid || !next.CreatorUserID.Valid || !next.NotBefore.Valid || !next.NotAfter.Valid {
			return ErrUnavailable
		}
		deferDispatch := func(decision auth.Delivery) {
			worked = false
			deferred = obs.DeliveryDeferralReason(decision.Reason)
			cursor.AfterTime, cursor.AfterID = next.NotBefore, next.ID
		}
		id := uuid.UUID(next.ID.Bytes)
		creator := uuid.UUID(next.CreatorUserID.Bytes)
		commandKind, packageKind, identity := next.CommandKind, next.PackageKind, next.PackageIdentity
		policyText := scheduleTextPointer(next.CaskUpgradePolicy)
		notAfter := next.NotAfter.Time
		worked = true
		rows, err := tx.Query(ctx, `SELECT endpoint_id::text FROM operation_schedule_targets WHERE schedule_id=$1 ORDER BY endpoint_id`, id)
		if err != nil {
			return ErrUnavailable
		}
		ids := []string{}
		for rows.Next() {
			var value string
			if rows.Scan(&value) != nil {
				rows.Close()
				return ErrUnavailable
			}
			ids = append(ids, value)
		}
		rows.Close()
		if rows.Err() != nil {
			return ErrUnavailable
		}
		var tokenUse uuid.NullUUID
		if err := tx.QueryRow(ctx, `SELECT e.id FROM api_agent_resource_effects r
			JOIN api_token_audit_events e ON e.id = r.use_event_id
			WHERE r.resource_id = $1 AND e.operation = 'use' AND e.request_operation = 'POST /api/v1/operation-schedules'
			ORDER BY e.occurred_at DESC, e.id DESC LIMIT 1`, id).Scan(&tokenUse); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if !now.Before(notAfter) {
			if err := service.terminalize(ctx, tx, id, now, "expired", "window-expired"); err != nil {
				return err
			}
			if len(ids) > 0 {
				if firstEndpoint, err := canonicalUUID(ids[0]); err == nil {
					expiredPending := auth.Pending{
						RequestID: id,
						UserID:    creator,
						TokenUse:  tokenUse,
						Target:    devicescope.Target{Kind: devicescope.TargetEndpoint, ID: firstEndpoint},
						ExpiresAt: notAfter,
					}
					expiredDecision := auth.Delivery{
						Result:   auth.Close,
						Reason:   string(audit.AccessDeliveryExpired),
						Evidence: auth.Evidence{Target: expiredPending.Target, TokenUse: tokenUse},
					}
					if entry, err := auth.DeliveryAuditEntry(expiredPending, expiredDecision, now); err != nil || service.appender.Append(ctx, tx, entry) != nil {
						return ErrUnavailable
					}
				}
			}
			return nil
		}
		if len(ids) == 0 {
			return service.terminalize(ctx, tx, id, now, "failed", "materialization-conflict")
		}
		endpoints, err := endpointUUIDs(ids)
		if err != nil {
			return ErrUnavailable
		}
		fetchDeadline, _ := ctx.Deadline()
		dispatchOp := auth.OperationFor("operation-schedules.dispatch", authz.OperationsCreate)
		// One schedule is one dispatch. Check every frozen endpoint under
		// the same requester locks, group lease and delivery budget.
		allowedPending := auth.Pending{
			RequestID: id,
			UserID:    creator,
			TokenUse:  tokenUse,
			Operation: dispatchOp,
			// Saved checks require FOR UPDATE on the creator. Take it before
			// the materialisation advisory lock, never upgrade behind it.
			LockRequesterForUpdate: service.savedChecks != nil,
			Target:                 devicescope.Target{Kind: devicescope.TargetEndpoint, ID: endpoints[0]},
			AdditionalEndpoints:    endpoints[1:],
			ExpiresAt:              notAfter,
		}
		allowedDecision, err := auth.CheckDelivery(ctx, tx, allowedPending, fetchDeadline)
		if err != nil {
			return ErrUnavailable
		}
		switch allowedDecision.Result {
		case auth.Defer:
			deferDispatch(allowedDecision)
			return nil
		case auth.Close:
			if allowedDecision.Reason == string(audit.AccessDeliveryExpired) {
				if err := service.terminalize(ctx, tx, id, now, "expired", "window-expired"); err != nil {
					return err
				}
			} else {
				if err := service.terminalize(ctx, tx, id, now, "failed", "creator-authority-unavailable"); err != nil {
					return err
				}
			}
			if entry, err := auth.DeliveryAuditEntry(allowedPending, allowedDecision, now); err != nil || service.appender.Append(ctx, tx, entry) != nil {
				return ErrUnavailable
			}
			return nil
		case auth.Allow:
		default:
			return ErrUnavailable
		}
		if service.windowGate != nil {
			var overridden bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM operation_schedule_maintenance_overrides WHERE schedule_id=$1)`, id).Scan(&overridden); err != nil {
				return ErrUnavailable
			}
			if !overridden {
				decision, err := service.windowGate.EvaluateSubjectsInTx(ctx, tx, now.UTC(), ids)
				if err != nil {
					return ErrUnavailable
				}
				if decision.Blocked {
					if decision.WindowID == "" || decision.NextOpen.IsZero() || !decision.NextOpen.After(now) {
						return ErrUnavailable
					}
					if !decision.NextOpen.Before(notAfter) {
						return service.terminalize(ctx, tx, id, now, "expired", "window-expired")
					}
					if _, err := tx.Exec(ctx, `UPDATE operation_schedules SET not_before=$2 WHERE id=$1`, id, decision.NextOpen.UTC()); err != nil {
						return ErrUnavailable
					}
					if _, err := tx.Exec(ctx, `INSERT INTO operation_schedule_maintenance_state(schedule_id,window_id,deferred_until,reason) VALUES($1,$2,$3,$4)
						ON CONFLICT(schedule_id) DO UPDATE SET window_id=EXCLUDED.window_id,deferred_until=EXCLUDED.deferred_until,reason=EXCLUDED.reason`, id, decision.WindowID, decision.NextOpen.UTC(), decision.Reason); err != nil {
						return ErrUnavailable
					}
					if _, err := tx.Exec(ctx, `INSERT INTO operation_schedule_maintenance_deferrals(id,schedule_id,window_id,subject_id,reason,observed_at,deferred_until) VALUES($1,$2,$3,$4,$5,$6,$7)`, uuid.New(), id, decision.WindowID, nullableSubjectID(decision.SubjectID), decision.Reason, now, decision.NextOpen.UTC()); err != nil {
						return ErrUnavailable
					}
					return nil
				}
			}
		}
		group, err := loadGroupProvenance(ctx, tx, id, targetplatform.FullGroup)
		if err != nil {
			return err
		}
		op, target, err := storedTarget(commandKind, packageKind, identity)
		if err != nil {
			return ErrUnavailable
		}
		caskUpgradePolicy, err := parseCaskUpgradePolicy(policyText)
		if err != nil || !validScheduleOperation(op, target, caskUpgradePolicy) {
			return ErrUnavailable
		}
		// Keep the operation's creator, idempotency, materialization, policy and target
		// locks ahead of the saved checks, without writing the operation yet.
		start, err := service.prepareWork(ctx, tx, now, id, dueWork{creator: creator.String(), operation: op, target: target, caskUpgradePolicy: caskUpgradePolicy, endpointIDs: ids, group: group, expiresAt: notAfter})
		if err != nil {
			return service.settleMaterializationFailure(ctx, tx, id, now, err)
		}
		// A tap that was there at creation can be gone now, so the creator must
		// still be able to add it.
		adds, err := command.InstallAddsTap(ctx, tx, op, target, endpoints)
		if err != nil {
			return ErrUnavailable
		}
		if adds {
			tapPending := auth.Pending{
				RequestID:              id,
				UserID:                 creator,
				TokenUse:               tokenUse,
				Operation:              dispatchOp,
				FleetCapability:        authz.SoftwareManage,
				LockRequesterForUpdate: service.savedChecks != nil,
				Target:                 devicescope.Target{Kind: devicescope.TargetEndpoint, ID: endpoints[0]},
				ExpiresAt:              notAfter,
			}
			tapDecision, err := auth.CheckDelivery(ctx, tx, tapPending, fetchDeadline)
			if err != nil {
				return ErrUnavailable
			}
			switch tapDecision.Result {
			case auth.Defer:
				deferDispatch(tapDecision)
				return nil
			case auth.Close:
				if tapDecision.Reason == string(audit.AccessDeliveryExpired) {
					if err := service.terminalize(ctx, tx, id, now, "expired", "window-expired"); err != nil {
						return err
					}
				} else {
					if err := service.terminalize(ctx, tx, id, now, "failed", "creator-authority-unavailable"); err != nil {
						return err
					}
				}
				if entry, err := auth.DeliveryAuditEntry(tapPending, tapDecision, now); err != nil || service.appender.Append(ctx, tx, entry) != nil {
					return ErrUnavailable
				}
				return nil
			case auth.Allow:
				allowedPending = tapPending
				allowedDecision = tapDecision
			}
		}
		var persistChecks func() ([]vettedcommand.Run, error)
		if service.savedChecks != nil {
			persistChecks, err = service.savedChecks.PrepareScheduleInTx(ctx, tx, now, id.String(), creator.String())
			if errors.Is(err, policy.ErrPolicyNotFound) {
				worked, err = service.deferSavedCheckPolicy(ctx, tx, id, notAfter)
				return err
			}
			if err != nil {
				return service.settleMaterializationFailure(ctx, tx, id, now, err)
			}
		}
		work, err := start()
		if err != nil {
			// Expiry and invalid input are decided before any operation is
			// inserted. Other errors must roll the whole transaction back.
			if errors.Is(err, command.ErrExpired) || errors.Is(err, command.ErrInvalid) {
				return service.settleMaterializationFailure(ctx, tx, id, now, err)
			}
			return ErrUnavailable
		}
		if persistChecks != nil {
			if _, err := persistChecks(); err != nil {
				return ErrUnavailable
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE operation_schedules SET state='materialized',operation_id=$2,campaign_id=$3,terminal_at=$4 WHERE id=$1`, id, work.operation, work.campaign, now); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `DELETE FROM operation_schedule_maintenance_state WHERE schedule_id=$1`, id); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO operation_schedule_materialization_receipts(schedule_id,outcome,operation_id,campaign_id,recorded_at) VALUES($1,'materialized',$2,$3,$4)`, id, work.operation, work.campaign, now); err != nil {
			return ErrUnavailable
		}
		entry, err := audit.NewOperationScheduleMaterialized(audit.Server(), id.String(), work.operation, work.campaign, now)
		if err != nil || service.appender.Append(ctx, tx, entry) != nil {
			return ErrUnavailable
		}
		if deliveryEntry, err := auth.DeliveryAuditEntry(allowedPending, allowedDecision, now); err != nil || service.appender.Append(ctx, tx, deliveryEntry) != nil {
			return ErrUnavailable
		}
		return nil
	})
	return worked, deferred, err
}

type dueWork struct {
	creator           string
	operation         protocol.HomebrewPolicyOperationV1
	target            protocol.HomebrewPackageReferenceV1
	caskUpgradePolicy *protocol.HomebrewCaskUpgradePolicyV1
	endpointIDs       []string
	group             *GroupProvenance
	expiresAt         time.Time
}

// startedWork names the operation or the campaign that a schedule started.
type startedWork struct{ operation, campaign *uuid.UUID }

// prepareWork locks what the work of a due schedule needs and writes nothing yet.
// One operation carries it, or a campaign with one stage when the schedule names
// more devices than an operation may.
func (service *Service) prepareWork(ctx context.Context, tx pgx.Tx, now time.Time, id uuid.UUID, due dueWork) (func() (startedWork, error), error) {
	idem := sha256.Sum256([]byte("brewmdm.operation-schedule.materialize/v1\x00" + id.String()))
	fp := sha256.Sum256([]byte("brewmdm.operation-schedule.materialize-request/v1\x00" + id.String()))
	if uint64(len(due.endpointIDs)) > protocol.OperationCommandOperationTargets {
		var group *campaign.GroupProvenance
		if due.group != nil {
			group = &campaign.GroupProvenance{GroupID: due.group.GroupID, Revision: due.group.Revision, Name: due.group.Name, MembershipDigest: due.group.MembershipDigest}
		}
		persist, err := service.campaigns.PrepareScheduledInTx(ctx, tx, now, campaign.ScheduledInput{CreatorUserID: due.creator, IdempotencyDigest: idem[:], RequestFingerprint: fp[:], Operation: due.operation, Target: due.target, CaskUpgradePolicy: due.caskUpgradePolicy, TargetEndpointIDs: due.endpointIDs, Group: group, ExpiresAt: due.expiresAt})
		if err != nil {
			return nil, err
		}
		return func() (startedWork, error) {
			created, err := persist()
			return startedWork{campaign: &created}, err
		}, nil
	}
	var group *command.GroupProvenance
	if due.group != nil {
		group = &command.GroupProvenance{GroupID: due.group.GroupID, Revision: due.group.Revision, Name: due.group.Name, MembershipDigest: due.group.MembershipDigest}
	}
	persist, err := service.commands.PrepareMaterializationInTx(ctx, tx, now, command.MaterializeInput{CreatorUserID: due.creator, IdempotencyDigest: idem[:], RequestFingerprint: fp[:], Operation: due.operation, Target: due.target, CaskUpgradePolicy: due.caskUpgradePolicy, TargetEndpointIDs: due.endpointIDs, GroupProvenance: group, ExpiresAt: due.expiresAt})
	if err != nil {
		return nil, err
	}
	return func() (startedWork, error) {
		created, err := persist()
		if err != nil {
			return startedWork{}, err
		}
		operation, err := canonicalUUID(created.Request.OperationID)
		return startedWork{operation: &operation}, err
	}, nil
}

func (service *Service) settleMaterializationFailure(ctx context.Context, tx pgx.Tx, id uuid.UUID, now time.Time, err error) error {
	if tx.Conn().PgConn().TxStatus() != 'T' {
		return ErrUnavailable
	}
	switch {
	case errors.Is(err, command.ErrExpired):
		closedAt, clockErr := storepkg.DatabaseNow(ctx, tx)
		if clockErr != nil {
			return ErrUnavailable
		}
		return service.terminalize(ctx, tx, id, closedAt, "expired", "window-expired")
	case errors.Is(err, vettedcommand.ErrForbidden):
		return service.terminalize(ctx, tx, id, now, "failed", "creator-authority-unavailable")
	case errors.Is(err, command.ErrConflict), errors.Is(err, command.ErrInvalid):
		return service.terminalize(ctx, tx, id, now, "failed", "materialization-conflict")
	default:
		return ErrUnavailable
	}
}

// A missing effective policy may arrive on a later device fetch. Give other
// schedules a turn without extending or expiring this schedule's window early.
func (service *Service) deferSavedCheckPolicy(ctx context.Context, tx pgx.Tx, id uuid.UUID, notAfter time.Time) (bool, error) {
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return false, ErrUnavailable
	}
	if !now.Before(notAfter) {
		return true, service.terminalize(ctx, tx, id, now, "expired", "window-expired")
	}
	retryAt := now.Add(time.Duration(protocol.OutboxRuntimeV1PollIntervalSeconds) * time.Second)
	if last := notAfter.Add(-time.Microsecond); retryAt.After(last) {
		retryAt = last
	}
	if !retryAt.After(now) {
		return false, nil
	}
	if _, err := tx.Exec(ctx, `UPDATE operation_schedules SET not_before=$2 WHERE id=$1`, id, retryAt); err != nil {
		return false, ErrUnavailable
	}
	return true, nil
}

func (service *Service) terminalize(ctx context.Context, tx pgx.Tx, id uuid.UUID, now time.Time, state, reason string) error {
	if _, err := tx.Exec(ctx, `UPDATE operation_schedules SET state=$2,terminal_reason=$3,terminal_at=$4 WHERE id=$1 AND state='pending'`, id, state, reason, now); err != nil {
		return ErrUnavailable
	}
	outcome := "failed"
	if state == "expired" {
		outcome = "expired"
	}
	if _, err := tx.Exec(ctx, `INSERT INTO operation_schedule_materialization_receipts(schedule_id,outcome,reason,recorded_at) VALUES($1,$2,$3,$4)`, id, outcome, reason, now); err != nil {
		return ErrUnavailable
	}
	auditState, auditReason, err := scheduleTerminalAuditCoordinates(state, reason)
	if err != nil {
		return err
	}
	entry, err := audit.NewOperationScheduleTerminated(audit.Server(), id.String(), auditState, auditReason, now)
	if err != nil || service.appender.Append(ctx, tx, entry) != nil {
		return ErrUnavailable
	}
	return nil
}

func scheduleTerminalAuditCoordinates(state, reason string) (audit.OperationScheduleTerminalState, audit.OperationScheduleTerminalReason, error) {
	switch {
	case state == "failed" && reason == "creator-authority-unavailable":
		return audit.OperationScheduleFailedState, audit.OperationScheduleCreatorAuthorityUnavailable, nil
	case state == "failed" && reason == "materialization-conflict":
		return audit.OperationScheduleFailedState, audit.OperationScheduleMaterializationConflict, nil
	case state == "expired" && reason == "window-expired":
		return audit.OperationScheduleExpiredState, audit.OperationScheduleWindowExpired, nil
	default:
		return "", "", ErrUnavailable
	}
}

func loadSchedule(ctx context.Context, tx pgx.Tx, id uuid.UUID) (Schedule, error) {
	return loadScheduleForView(ctx, tx, id, targetplatform.FullGroup)
}

func loadScheduleForView(ctx context.Context, tx pgx.Tx, id uuid.UUID, project targetplatform.GroupProjection) (Schedule, error) {
	stored, err := scheduledb.New(tx).GetOperationSchedule(ctx, pgtype.UUID{Bytes: id, Valid: true})
	if errors.Is(err, pgx.ErrNoRows) {
		return Schedule{}, ErrNotFound
	}
	if err != nil || !stored.ID.Valid || !stored.CreatorUserID.Valid || !stored.NotBefore.Valid || !stored.NotAfter.Valid || !stored.CreatedAt.Valid {
		return Schedule{}, ErrUnavailable
	}
	result := Schedule{
		ID: uuid.UUID(stored.ID.Bytes).String(), CreatorUserID: uuid.UUID(stored.CreatorUserID.Bytes).String(),
		Operation: stored.CommandKind, PackageKind: stored.PackageKind, PackageIdentity: stored.PackageIdentity,
		NotBefore: stored.NotBefore.Time, NotAfter: stored.NotAfter.Time, State: stored.State,
		CreatedAt: stored.CreatedAt.Time, EndpointIDs: []string{},
	}
	if stored.TerminalReason.Valid {
		value := stored.TerminalReason.String
		result.TerminalReason = &value
	}
	var deferredWindowID *uuid.UUID
	var deferredUntil *time.Time
	err = tx.QueryRow(ctx, `SELECT maintenance_state.window_id,maintenance_window.name,maintenance_state.deferred_until,maintenance_state.reason FROM operation_schedule_maintenance_state maintenance_state JOIN maintenance_windows maintenance_window ON maintenance_window.id=maintenance_state.window_id WHERE maintenance_state.schedule_id=$1`, id).Scan(&deferredWindowID, &result.DeferredByWindowName, &deferredUntil, &result.DeferralReason)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Schedule{}, ErrUnavailable
	}
	operation, _, err := storedTarget(result.Operation, result.PackageKind, result.PackageIdentity)
	if err != nil {
		return Schedule{}, err
	}
	result.CaskUpgradePolicy, err = parseCaskUpgradePolicy(scheduleTextPointer(stored.CaskUpgradePolicy))
	if err != nil || !validScheduleOperation(operation, protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1(result.PackageKind), Identity: result.PackageIdentity}, result.CaskUpgradePolicy) {
		return Schedule{}, ErrUnavailable
	}
	result.Operation = string(operation)
	result.NotBefore = result.NotBefore.UTC()
	result.NotAfter = result.NotAfter.UTC()
	result.CreatedAt = result.CreatedAt.UTC()
	if stored.OperationID.Valid {
		value := uuid.UUID(stored.OperationID.Bytes).String()
		result.OperationID = &value
	}
	if stored.CampaignID.Valid {
		value := uuid.UUID(stored.CampaignID.Bytes).String()
		result.CampaignID = &value
	}
	if stored.TerminalAt.Valid {
		value := stored.TerminalAt.Time.UTC()
		result.TerminalAt = &value
	}
	if deferredWindowID != nil {
		value := deferredWindowID.String()
		result.DeferredByWindowID = &value
	}
	if deferredUntil != nil {
		value := deferredUntil.UTC()
		result.DeferredUntil = &value
	}
	rows, err := tx.Query(ctx, `SELECT endpoint_id::text FROM operation_schedule_targets WHERE schedule_id=$1 ORDER BY endpoint_id`, id)
	if err != nil {
		return Schedule{}, ErrUnavailable
	}
	for rows.Next() {
		var endpointID string
		if rows.Scan(&endpointID) != nil {
			rows.Close()
			return Schedule{}, ErrUnavailable
		}
		result.EndpointIDs = append(result.EndpointIDs, endpointID)
	}
	rows.Close()
	if rows.Err() != nil {
		return Schedule{}, ErrUnavailable
	}
	result.Group, err = loadGroupProvenance(ctx, tx, id, project)
	if err != nil {
		return Schedule{}, err
	}
	return result, nil
}

func schedulePolicyText(value *protocol.HomebrewCaskUpgradePolicyV1) pgtype.Text {
	if value == nil {
		return pgtype.Text{}
	}
	return pgtype.Text{String: string(*value), Valid: true}
}

func scheduleTextPointer(value pgtype.Text) *string {
	if !value.Valid {
		return nil
	}
	result := value.String
	return &result
}

func loadGroupProvenance(ctx context.Context, tx pgx.Tx, scheduleID uuid.UUID, project targetplatform.GroupProjection) (*GroupProvenance, error) {
	var groupID uuid.UUID
	var revision int64
	var name string
	var digest []byte
	err := tx.QueryRow(ctx, `SELECT group_id,revision,name_snapshot,membership_digest FROM operation_schedule_group_provenance WHERE schedule_id=$1`, scheduleID).Scan(&groupID, &revision, &name, &digest)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil || revision <= 0 || len(digest) != sha256.Size {
		return nil, ErrUnavailable
	}
	skipped, visible, err := project(ctx, tx, groupID.String(), uint64(revision))
	if err != nil {
		return nil, ErrUnavailable
	}
	if !visible {
		return nil, nil
	}
	return &GroupProvenance{GroupID: groupID.String(), Revision: uint64(revision), Name: name, MembershipDigest: base64.RawURLEncoding.EncodeToString(digest), Skipped: skipped}, nil
}

func scheduleFingerprint(input CreateInput) [sha256.Size]byte {
	value := struct {
		Operation           string
		Target              protocol.HomebrewPackageReferenceV1
		CaskUpgradePolicy   *protocol.HomebrewCaskUpgradePolicyV1 `json:"CaskUpgradePolicy,omitempty"`
		Selector            TargetSelector
		NotBefore, NotAfter string
	}{string(input.Operation), input.Target, input.CaskUpgradePolicy, input.Selector, input.NotBefore.UTC().Format(time.RFC3339Nano), input.NotAfter.UTC().Format(time.RFC3339Nano)}
	raw, _ := json.Marshal(value)
	return sha256.Sum256(raw)
}

func canonicalSelector(selector TargetSelector, maximum uint64) (TargetSelector, error) {
	groupSelected := selector.GroupID != "" || selector.GroupRevision != 0
	if groupSelected == (len(selector.EndpointIDs) > 0) {
		return TargetSelector{}, ErrInvalid
	}
	if groupSelected {
		groupID, err := canonicalUUID(selector.GroupID)
		if err != nil || selector.GroupRevision == 0 || selector.GroupRevision >= uint64(math.MaxInt64) {
			return TargetSelector{}, ErrInvalid
		}
		return TargetSelector{GroupID: groupID.String(), GroupRevision: selector.GroupRevision}, nil
	}
	ids, err := canonicalIDs(selector.EndpointIDs, maximum)
	if err != nil {
		return TargetSelector{}, err
	}
	return TargetSelector{EndpointIDs: ids}, nil
}
func canonicalIDs(values []string, maximum uint64) ([]string, error) {
	if len(values) == 0 {
		return nil, ErrInvalid
	}
	if uint64(len(values)) > maximum {
		return nil, TargetLimitError{Count: uint64(len(values)), Maximum: maximum}
	}
	seen := map[string]struct{}{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		id, err := canonicalUUID(value)
		if err != nil {
			return nil, ErrInvalid
		}
		canonical := id.String()
		if _, ok := seen[canonical]; ok {
			return nil, ErrInvalid
		}
		seen[canonical] = struct{}{}
		result = append(result, canonical)
	}
	sort.Strings(result)
	return result, nil
}
func canonicalUUID(value string) (uuid.UUID, error) { return canonicalid.ParseOr(value, ErrInvalid) }
func canonicalSession(value auth.Session) (uuid.UUID, uuid.UUID, error) {
	user, err := canonicalUUID(value.UserID)
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	if value.AgentGrant != nil {
		if value.ID != "" || value.Scope != "" {
			return uuid.Nil, uuid.Nil, ErrInvalid
		}
		return user, uuid.Nil, nil
	}
	session, err := canonicalUUID(value.ID)
	return user, session, err
}

// scheduleAgent returns the admitted agent grant that issues a request in
// place of a browser session, or nil.
func scheduleAgent(value auth.Session) *auth.Session {
	if value.AgentGrant == nil {
		return nil
	}
	return &value
}
func requireSession(ctx context.Context, tx pgx.Tx, agent *auth.Session, user, session uuid.UUID, now time.Time, capability authz.Capability) error {
	if err := command.RequireOperationWriteAuthority(ctx, tx, agent, user, session, now, capability); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return ErrUnavailable
	}
	return nil
}

func resolveScheduleActor(ctx context.Context, tx pgx.Tx, agent *auth.Session, owner, session uuid.UUID, now time.Time) (auth.Actor, error) {
	if agent != nil {
		principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, owner, auth.LockNone)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return auth.Actor{}, ErrForbidden
			}
			return auth.Actor{}, ErrUnavailable
		}
		return auth.Actor{Principal: principal, TokenUse: agent.AgentUseID()}, nil
	}
	principal, err := auth.ResolveSessionPrincipal(ctx, tx, owner, session, now, auth.LockNone)
	if err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return auth.Actor{}, ErrForbidden
		}
		return auth.Actor{}, ErrUnavailable
	}
	return auth.Actor{Principal: principal}, nil
}

func requireScheduleCreateTargetScope(ctx context.Context, tx pgx.Tx, agent *auth.Session, owner, session uuid.UUID, now time.Time, provenance *GroupProvenance, endpoints []uuid.UUID) error {
	actor, err := resolveScheduleActor(ctx, tx, agent, owner, session, now)
	if err != nil {
		return err
	}
	var targets []devicescope.Target
	if provenance != nil {
		groupID, err := canonicalUUID(provenance.GroupID)
		if err != nil {
			return ErrInvalid
		}
		targets = []devicescope.Target{{Kind: devicescope.TargetGroupRevision, ID: groupID, Revision: provenance.Revision}}
	} else {
		targets = make([]devicescope.Target, len(endpoints))
		for i, id := range endpoints {
			targets[i] = devicescope.Target{Kind: devicescope.TargetEndpoint, ID: id}
		}
	}
	decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor("operation-schedules.create", authz.OperationsCreate), targets...)
	if err != nil {
		return ErrUnavailable
	}
	if decision.Result != auth.Permit {
		return ErrForbidden
	}
	return nil
}

// requireStoredScheduleScope resolves scheduleID to every affected target and
// requires op to cover all of them before mutating the schedule. A schedule
// with zero readable targets hides as ErrNotFound.
func requireStoredScheduleScope(ctx context.Context, tx pgx.Tx, agent *auth.Session, owner, session uuid.UUID, now time.Time, scheduleID uuid.UUID, op auth.Operation) (targetplatform.GroupProjection, error) {
	actor, err := resolveScheduleActor(ctx, tx, agent, owner, session, now)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT endpoint_id FROM operation_schedule_targets WHERE schedule_id=$1 ORDER BY endpoint_id`, scheduleID)
	if err != nil {
		return nil, ErrUnavailable
	}
	endpoints, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, ErrUnavailable
	}
	// Erasure can leave a terminal receipt with no surviving targets. With
	// no targets Decide requires fleet authority; scoped replays stay hidden.
	targets := make([]devicescope.Target, len(endpoints))
	for i, id := range endpoints {
		targets[i] = devicescope.Target{Kind: devicescope.TargetEndpoint, ID: id}
	}
	decision, err := auth.Decide(ctx, tx, actor, op, targets...)
	if err != nil {
		return nil, ErrUnavailable
	}
	if decision.Result == auth.Permit {
		return targetplatform.VisibleGroup(owner, decision.Qualified), nil
	}
	anyVisible, err := auth.AnyReadableTargets(ctx, tx, actor, targets...)
	if err != nil {
		return nil, ErrUnavailable
	}
	if !anyVisible {
		return nil, ErrNotFound
	}
	return nil, ErrForbidden
}
func decodeDigest(value string) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, ErrInvalid
	}
	return decoded, nil
}

func nullableSubjectID(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func storedTarget(commandKind, packageKind, identity string) (protocol.HomebrewPolicyOperationV1, protocol.HomebrewPackageReferenceV1, error) {
	var op protocol.HomebrewPolicyOperationV1
	switch commandKind {
	case "homebrew-install":
		op = protocol.HomebrewPolicyOperationV1Install
	case "homebrew-upgrade":
		op = protocol.HomebrewPolicyOperationV1Upgrade
	case "homebrew-uninstall":
		op = protocol.HomebrewPolicyOperationV1Uninstall
	default:
		return "", protocol.HomebrewPackageReferenceV1{}, ErrUnavailable
	}
	kind := protocol.HomebrewPackageKindV1(packageKind)
	if kind != protocol.HomebrewPackageKindV1Formula && kind != protocol.HomebrewPackageKindV1Cask {
		return "", protocol.HomebrewPackageReferenceV1{}, ErrUnavailable
	}
	return op, protocol.HomebrewPackageReferenceV1{Kind: kind, Identity: identity}, nil
}

func parseCaskUpgradePolicy(value *string) (*protocol.HomebrewCaskUpgradePolicyV1, error) {
	if value == nil {
		return nil, nil
	}
	policy := protocol.HomebrewCaskUpgradePolicyV1(*value)
	if policy != protocol.HomebrewCaskUpgradePolicyV1SkipSelfUpdating && policy != protocol.HomebrewCaskUpgradePolicyV1IncludeSelfUpdating {
		return nil, ErrUnavailable
	}
	return &policy, nil
}

func validScheduleOperation(operation protocol.HomebrewPolicyOperationV1, target protocol.HomebrewPackageReferenceV1, caskUpgradePolicy *protocol.HomebrewCaskUpgradePolicyV1) bool {
	request := protocol.NewOperationRequestV1()
	request.OperationID = uuid.NewString()
	request.Operation = operation
	request.Target = target
	request.CaskUpgradePolicy = caskUpgradePolicy
	request.TargetSnapshotDigest = base64.RawURLEncoding.EncodeToString(make([]byte, sha256.Size))
	creator := uuid.NewString()
	request.Creator = protocol.OperationRequestCreatorV1{Kind: "console-user", UserID: &creator}
	_, err := protocol.BuildOperationBytesV1(request)
	return err == nil
}
